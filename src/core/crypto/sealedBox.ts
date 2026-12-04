import { x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { ml_kem768_x25519 as xwing } from "@noble/post-quantum/hybrid.js";
import { AESEncryptionKey, getRandomBytes } from "expo-crypto";

import { open, seal } from "./keys";

/**
 * Sealing to a public key, for data written while no vault is open (the wrong-passcode photo). Anyone can seal
 * with the public key; only the holder of the private key (kept inside one vault's encrypted index) can open.
 *
 * v2 (new keys): X-Wing, the hybrid of ML-KEM-768 (FIPS 203) and X25519 (draft-connolly-cfrg-xwing-kem), so a box
 * stays sealed unless both are broken. Per message: (ciphertext, shared) = X-Wing.Encaps(recipient, 64 fresh random
 * bytes); key = HKDF-SHA256(shared, salt = ciphertext, info = "cloakpix:sealed-box:v2:" + context, 32 bytes); then
 * AES-256-GCM (`seal`, with `context` as additional data). Output: "CSB2" ‖ X-Wing ciphertext (1120) ‖ nonce ‖
 * ciphertext ‖ tag. Private key: 0x02 ‖ the 32-byte X-Wing seed. Public key: 1216 bytes.
 *
 * v1 (X25519 only, still read and sealed to so older keys keep working): a fresh X25519 key pair; shared =
 * X25519(ephemeral, recipient); key = HKDF-SHA256(shared, salt = ephemeral public ‖ recipient public, info =
 * "cloakpix:sealed-box:v1:" + context, 32 bytes); then AES-256-GCM. Output: ephemeral public key (32) ‖ nonce ‖
 * ciphertext ‖ tag. Private and public keys: 32 bytes.
 *
 * The private key says which version it is, so a box is only ever opened as its key's version.
 */
const INFO_V1 = "cloakpix:sealed-box:v1:";
const INFO_V2 = "cloakpix:sealed-box:v2:";
const KEY_V2 = 0x02;
const MAGIC_V2 = utf8ToBytes("CSB2");
const XWING_SEED = 32;
const XWING_PUBLIC = 1216;
const XWING_CIPHERTEXT = 1120;
const XWING_COINS = 64;

export type SealingKeyVersion = 1 | 2;

/** A new v2 (X-Wing) key pair. */
export function newSealingKeyPair() {
  const seed = getRandomBytes(XWING_SEED);
  try {
    const { secretKey, publicKey } = xwing.keygen(seed);
    const privateKey = concatBytes(Uint8Array.of(KEY_V2), secretKey);
    secretKey.fill(0);
    return { privateKey, publicKey };
  } finally {
    seed.fill(0);
  }
}

export function sealingKeyVersion(privateKey: Uint8Array): SealingKeyVersion {
  if (privateKey.length === 32) return 1;
  if (privateKey.length === 1 + XWING_SEED && privateKey[0] === KEY_V2) return 2;
  throw new Error("Unknown sealing key");
}

export function sealingPublicKey(privateKey: Uint8Array) {
  return sealingKeyVersion(privateKey) === 1 ? x25519.getPublicKey(privateKey) : xwing.getPublicKey(privateKey.subarray(1));
}

async function boxKey(shared: Uint8Array, salt: Uint8Array, info: string, context: string) {
  let bytes: Uint8Array | undefined;
  try {
    bytes = hkdf(sha256, shared, salt, utf8ToBytes(info + context), 32);
    return await AESEncryptionKey.import(bytes);
  } finally {
    shared.fill(0);
    bytes?.fill(0);
  }
}

export async function sealToPublicKey(recipientPublic: Uint8Array, plaintext: Uint8Array, context: string) {
  if (recipientPublic.length === XWING_PUBLIC) {
    const coins = getRandomBytes(XWING_COINS);
    let key: AESEncryptionKey;
    let cipherText: Uint8Array;
    try {
      const encapsulated = xwing.encapsulate(recipientPublic, coins);
      cipherText = encapsulated.cipherText;
      key = await boxKey(encapsulated.sharedSecret, cipherText, INFO_V2, context);
    } finally {
      coins.fill(0);
    }
    return concatBytes(MAGIC_V2, cipherText, await seal(plaintext, key, context));
  }
  if (recipientPublic.length !== 32) throw new Error("Unknown sealing public key");
  const ephemeral = getRandomBytes(32);
  let key: AESEncryptionKey;
  let ephemeralPublic: Uint8Array;
  try {
    ephemeralPublic = x25519.getPublicKey(ephemeral);
    const shared = x25519.getSharedSecret(ephemeral, recipientPublic);
    key = await boxKey(shared, concatBytes(ephemeralPublic, recipientPublic), INFO_V1, context);
  } finally {
    ephemeral.fill(0);
  }
  return concatBytes(ephemeralPublic, await seal(plaintext, key, context));
}

/** Throws if the key is wrong (sealed to someone else, or to the other version) or the data was changed. */
export async function openSealedBox(privateKey: Uint8Array, sealed: Uint8Array, context: string) {
  if (sealingKeyVersion(privateKey) === 1) {
    const ephemeralPublic = sealed.subarray(0, 32);
    const shared = x25519.getSharedSecret(privateKey, ephemeralPublic);
    const key = await boxKey(shared, concatBytes(ephemeralPublic, x25519.getPublicKey(privateKey)), INFO_V1, context);
    return open(sealed.subarray(32), key, context);
  }
  const start = MAGIC_V2.length;
  const end = start + XWING_CIPHERTEXT;
  if (sealed.length <= end || MAGIC_V2.some((byte, i) => sealed[i] !== byte)) throw new Error("Not a v2 sealed box");
  const cipherText = sealed.subarray(start, end);
  // ML-KEM rejects implicitly: a box sealed to another key gives a random secret here, so `open` fails.
  const key = await boxKey(xwing.decapsulate(cipherText, privateKey.subarray(1)), cipherText, INFO_V2, context);
  return open(sealed.subarray(end), key, context);
}
