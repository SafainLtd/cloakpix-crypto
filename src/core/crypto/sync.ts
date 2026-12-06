import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import type { AESEncryptionKey } from "expo-crypto";

import { open, seal, syncOpKey, syncVaultId } from "./keys";
import { openSealedBox, sealToPublicKey } from "./sealedBox";

/**
 * Cryptographic envelopes for multi-device vault sync:
 *
 * 1. Op-log batches (`sealSyncBatch` / `openSyncBatch`):
 *    Each device appends immutable sealed files (`ops/<deviceId>/<seq>.cpxo`) so two devices never write to
 *    the same file. Sealed with `syncOpKey(master)` (HKDF-derived, domain-separated from `index.enc` and
 *    per-item keys). Format: "CPXO" || version (0x01) || AES-256-GCM(nonce || ciphertext || tag).
 *    Additional authenticated data binds `(vaultId, deviceId, seq)` so files cannot be swapped across vaults,
 *    devices or sequence positions. Each payload links to the SHA-256 hash of the previous sealed batch
 *    (`prevHash`), so missing, truncated or replayed files are caught before applying ops.
 *
 * 2. In-person QR pairing (`sealPairingOffer` / `openPairingOffer`):
 *    The joining device generates an ephemeral X-Wing keypair (`newSealingKeyPair` in sealedBox.ts) and shows
 *    its public key. The existing device seals the vault's master key and sync vault id to that public key
 *    (context "cloakpix:pair:v1"). A photo of either QR alone reveals nothing, and the exchange stays secure
 *    unless both ML-KEM-768 and X25519 are broken.
 */

const OP_MAGIC = utf8ToBytes("CPXO");
const OP_VERSION = 1;
const OP_AAD_PREFIX = "cloakpix:sync-op:v1:";
const SNAPSHOT_MAGIC = utf8ToBytes("CPXS");
const SNAPSHOT_VERSION = 1;
const SNAPSHOT_AAD_PREFIX = "cloakpix:sync-snapshot:v1:";
const PAIR_CONTEXT = "cloakpix:pair:v1";

export type SyncBatchHeader = {
  vaultId: string;
  deviceId: string;
  seq: number;
};

export type SyncBatchPayload<Op> = {
  v: 1;
  deviceId: string;
  seq: number;
  /** SHA-256 hex of the previous sealed batch bytes from this device, or null for seq === 1. */
  prevHash: string | null;
  ops: Op[];
};

export type PairingOffer = {
  v: 1;
  /** Vault master key (32 bytes, hex). */
  masterHex: string;
  /** Opaque remote folder id (`syncVaultId(master)`). */
  vaultId: string;
  /** ISO timestamp when the offer was created, so expired offers can be rejected by the receiver. */
  createdAt: string;
};

function batchAad({ vaultId, deviceId, seq }: SyncBatchHeader): string {
  if (!vaultId || !deviceId || !Number.isInteger(seq) || seq < 1) {
    throw new Error("Invalid sync batch coordinates");
  }
  return `${OP_AAD_PREFIX}${vaultId}:${deviceId}:${seq}`;
}

function encodeJson(value: unknown): Uint8Array {
  return new TextEncoder().encode(JSON.stringify(value));
}

function decodeJson<T>(bytes: Uint8Array): T {
  return JSON.parse(new TextDecoder().decode(bytes)) as T;
}

/** SHA-256 hex digest of a sealed batch's raw bytes, used as `prevHash` in the next batch from that device. */
export function batchHash(sealedBytes: Uint8Array): string {
  return bytesToHex(sha256(sealedBytes));
}

/** Seals one per-device op batch with AES-256-GCM bound to `(vaultId, deviceId, seq)`. */
export async function sealSyncBatch<Op>(
  opKey: AESEncryptionKey,
  vaultId: string,
  payload: SyncBatchPayload<Op>,
): Promise<Uint8Array> {
  if (payload.v !== 1 || !Number.isInteger(payload.seq) || payload.seq < 1) {
    throw new Error("Invalid sync batch payload");
  }
  if (payload.seq === 1 && payload.prevHash !== null) {
    throw new Error("First sync batch must have prevHash === null");
  }
  if (payload.seq > 1 && (!payload.prevHash || !/^[0-9a-f]{64}$/.test(payload.prevHash))) {
    throw new Error("Subsequent sync batches require a 64-char hex prevHash");
  }
  const aad = batchAad({ vaultId, deviceId: payload.deviceId, seq: payload.seq });
  const ciphertext = await seal(encodeJson(payload), opKey, aad);
  return concatBytes(OP_MAGIC, Uint8Array.of(OP_VERSION), ciphertext);
}

/**
 * Opens and validates a sealed op batch against its expected `(vaultId, deviceId, seq)` and `expectedPrevHash`.
 * Throws if tampered, misfiled, replayed, or broken in the hash chain.
 */
export async function openSyncBatch<Op>(
  opKey: AESEncryptionKey,
  expected: SyncBatchHeader & { prevHash?: string | null },
  sealedBytes: Uint8Array,
): Promise<{ payload: SyncBatchPayload<Op>; hash: string }> {
  if (sealedBytes.length <= OP_MAGIC.length + 1) throw new Error("Truncated sync batch");
  for (let i = 0; i < OP_MAGIC.length; i++) {
    if (sealedBytes[i] !== OP_MAGIC[i]) throw new Error("Not a Cloakpix sync batch");
  }
  const version = sealedBytes[OP_MAGIC.length];
  if (version !== OP_VERSION) throw new Error(`Unsupported sync batch version: ${version}`);

  const aad = batchAad(expected);
  const plaintext = await open(sealedBytes.subarray(OP_MAGIC.length + 1), opKey, aad);
  const payload = decodeJson<SyncBatchPayload<Op>>(plaintext);

  if (
    typeof payload !== "object" ||
    payload === null ||
    payload.v !== 1 ||
    payload.deviceId !== expected.deviceId ||
    payload.seq !== expected.seq ||
    !Array.isArray(payload.ops)
  ) {
    throw new Error("Malformed sync batch payload");
  }
  if (expected.prevHash !== undefined && payload.prevHash !== expected.prevHash) {
    throw new Error("Sync batch hash chain mismatch");
  }
  if (payload.seq === 1 && payload.prevHash !== null) {
    throw new Error("First sync batch cannot reference a previous hash");
  }
  if (payload.seq > 1 && (typeof payload.prevHash !== "string" || !/^[0-9a-f]{64}$/.test(payload.prevHash))) {
    throw new Error("Invalid prevHash in sync batch");
  }

  return { payload, hash: batchHash(sealedBytes) };
}

/** Seals a compacted CRDT replica snapshot with AES-256-GCM bound to `vaultId`. */
export async function sealSyncSnapshot<State>(
  opKey: AESEncryptionKey,
  vaultId: string,
  state: State,
): Promise<Uint8Array> {
  if (!vaultId) throw new Error("Invalid sync vaultId");
  const aad = `${SNAPSHOT_AAD_PREFIX}${vaultId}`;
  const ciphertext = await seal(encodeJson({ v: SNAPSHOT_VERSION, vaultId, state }), opKey, aad);
  return concatBytes(SNAPSHOT_MAGIC, Uint8Array.of(SNAPSHOT_VERSION), ciphertext);
}

/** Opens and validates a compacted CRDT replica snapshot bound to `vaultId`. */
export async function openSyncSnapshot<State>(
  opKey: AESEncryptionKey,
  vaultId: string,
  sealedBytes: Uint8Array,
): Promise<State> {
  if (sealedBytes.length <= SNAPSHOT_MAGIC.length + 1) throw new Error("Truncated sync snapshot");
  for (let i = 0; i < SNAPSHOT_MAGIC.length; i++) {
    if (sealedBytes[i] !== SNAPSHOT_MAGIC[i]) throw new Error("Not a Cloakpix sync snapshot");
  }
  const version = sealedBytes[SNAPSHOT_MAGIC.length];
  if (version !== SNAPSHOT_VERSION) throw new Error(`Unsupported sync snapshot version: ${version}`);
  const aad = `${SNAPSHOT_AAD_PREFIX}${vaultId}`;
  const plaintext = await open(sealedBytes.subarray(SNAPSHOT_MAGIC.length + 1), opKey, aad);
  const parsed = decodeJson<{ v: number; vaultId: string; state: State }>(plaintext);
  if (parsed.v !== SNAPSHOT_VERSION || parsed.vaultId !== vaultId || !parsed.state) {
    throw new Error("Sync snapshot metadata mismatch");
  }
  return parsed.state;
}

/** Seals a pairing offer (master key + sync vault id) to the joining device's ephemeral X-Wing public key. */
export async function sealPairingOffer(recipientPublicKey: Uint8Array, offer: PairingOffer): Promise<Uint8Array> {
  if (offer.v !== 1 || !/^[0-9a-f]{64}$/.test(offer.masterHex) || !/^[0-9a-f]{32}$/.test(offer.vaultId)) {
    throw new Error("Invalid pairing offer");
  }
  const plaintext = encodeJson(offer);
  try {
    return await sealToPublicKey(recipientPublicKey, plaintext, PAIR_CONTEXT);
  } finally {
    plaintext.fill(0);
  }
}

/** Opens a pairing offer using the joining device's ephemeral X-Wing private key. */
export async function openPairingOffer(recipientPrivateKey: Uint8Array, sealed: Uint8Array): Promise<PairingOffer> {
  const plaintext = await openSealedBox(recipientPrivateKey, sealed, PAIR_CONTEXT);
  try {
    const offer = decodeJson<PairingOffer>(plaintext);
    if (
      typeof offer !== "object" ||
      offer === null ||
      offer.v !== 1 ||
      typeof offer.masterHex !== "string" ||
      !/^[0-9a-f]{64}$/.test(offer.masterHex) ||
      typeof offer.vaultId !== "string" ||
      !/^[0-9a-f]{32}$/.test(offer.vaultId) ||
      typeof offer.createdAt !== "string"
    ) {
      throw new Error("Malformed pairing offer");
    }
    return offer;
  } finally {
    plaintext.fill(0);
  }
}

export { syncOpKey, syncVaultId };
