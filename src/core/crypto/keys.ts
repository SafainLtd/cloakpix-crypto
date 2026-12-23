import { hkdf } from "@noble/hashes/hkdf.js";
import { pbkdf2Async } from "@noble/hashes/pbkdf2.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { AESEncryptionKey, AESSealedData, aesDecryptAsync, aesEncryptAsync, getRandomBytes } from "expo-crypto";
import * as SecureStore from "expo-secure-store";

import { argon2id, deleteHardwareKey, hardwareKeyLevel, hardwareKeyMix, nativeOpenBytes, nativeSealBytes } from "../../../modules/vault-native";

// Caches raw 32-byte key material per AESEncryptionKey so native crypto calls never serialize on
// expo-crypto's shared AsyncFunctionQueue. Wiped on vault lock via forgetAllKeyBytes().
let cachedRawKeys = new WeakMap<AESEncryptionKey, Uint8Array>();
const activeRawKeys = new Set<Uint8Array>();
// Incremented by forgetAllKeyBytes(). A read of a key's bytes that was still waiting when the cache was wiped finds a
// different epoch when it resumes: it zeroes what it read and throws instead of caching it, so no raw key read before
// a lock is cached after it.
let keyEpoch = 0;

/**
 * Thrown when forgetAllKeyBytes() (a lock or wipe) ran while a key's raw bytes were being read. The caller's work
 * stops; nothing was cached. Treated as a cancellation (`isCancelledError` in src/core/vault/store.ts).
 */
export class KeyForgottenError extends Error {
  constructor() {
    super("Key bytes were wiped while being read");
    this.name = "KeyForgottenError";
  }
}

export async function rawKeyBytes(key: AESEncryptionKey): Promise<Uint8Array> {
  const existing = cachedRawKeys.get(key);
  if (existing) return existing;
  const epoch = keyEpoch;
  const raw = (await key.bytes()) as Uint8Array;
  if (epoch !== keyEpoch) {
    raw.fill(0);
    throw new KeyForgottenError();
  }
  // Two reads of the same key can overlap. Keep one copy, so forgetKeyBytes(key) zeroes every copy handed out.
  const cached = cachedRawKeys.get(key);
  if (cached) {
    raw.fill(0);
    return cached;
  }
  cachedRawKeys.set(key, raw);
  activeRawKeys.add(raw);
  return raw;
}

/**
 * Checks key bytes in the same step as the native call they go to: a key a lock wiped while its caller waited
 * (forgetKeyBytes zeroes the one shared cached copy in place) throws KeyForgottenError instead of encrypting with
 * 32 zero bytes, which anyone could undo, or failing to decrypt as if the file were damaged. The native modules copy
 * the bytes when called, so nothing can zero them after this check.
 */
export function assertLiveKeyBytes(...keys: Uint8Array[]): void {
  for (const raw of keys) {
    let any = 0;
    for (let i = 0; i < raw.length; i++) any |= raw[i];
    if (raw.length === 0 || any === 0) throw new KeyForgottenError();
  }
}

/** Zeroes and discards the cached raw bytes for a single key (e.g. a per-item or wrapping key). */
export function forgetKeyBytes(key: AESEncryptionKey | null | undefined): void {
  if (!key) return;
  const raw = cachedRawKeys.get(key);
  if (raw) {
    raw.fill(0);
    activeRawKeys.delete(raw);
    cachedRawKeys.delete(key);
  }
}

/**
 * Zeroes and discards all cached raw AES key bytes, and makes every read of a key's bytes still in flight throw
 * KeyForgottenError instead of caching. Call only when locking or wiping a vault.
 */
export function forgetAllKeyBytes(): void {
  keyEpoch++;
  for (const raw of activeRawKeys) raw.fill(0);
  activeRawKeys.clear();
  cachedRawKeys = new WeakMap();
}

/**
 * Which key derivation made a vault's keys. Recorded next to each wrapped key on disk.
 *
 * - 3 (passcodes, since Nov 25 2026): v2's Argon2id, then the phone's hardware key (Secure Enclave /
 *   StrongBox / TEE, modules/vault-native). Every passcode-wrapped key is written with it.
 * - 2: Argon2id, native. Recovery phrases use it. A passcode vault on v2 (made before v3, or on a
 *   phone with no hardware key) is moved to v3 the next time it's opened with its passcode.
 * - 1: PBKDF2-HMAC-SHA256 in JS, 4,000 rounds. Only read, to open vaults made before v2; a v1 vault is
 *   moved to the current derivation the next time it's opened (src/features/vault/session.ts).
 */
export type KdfVersion = 1 | 2 | 3;

/**
 * Key material for one vault, derived from a passcode (or recovery phrase) plus this device's secret.
 *
 * - `wrapKey` encrypts ("wraps") the vault's random master key.
 * - `locator` names the vault's folder on disk. It comes from the same derivation, so the app
 *   can only find a vault by knowing its passcode: there is no list of vaults anywhere.
 */
export type DerivedSecrets = { wrapKey: AESEncryptionKey; locator: string; kdf: KdfVersion };

// Argon2id, RFC 9106. A 6-digit passcode has only a million values, so a slow hash can't make it strong on
// its own. The real protection is that guesses can only be tested on this phone: v3 needs the phone's
// hardware key for every guess (bindToHardware), and every version needs the device secret below, which
// never leaves this phone's Keychain / Keystore. The cost matters for each guess that is made: it has to
// fill 128 MiB of memory four times over, and needing that much memory per guess is what keeps it slow on
// the graphics cards attackers use, not just on phones. 4 lanes, one thread each. Measured 106 ms on an
// M1 Pro (simulator); lanes on a phone's efficiency cores run several times slower, so roughly 0.5–1 s on
// a mid-range phone. Changing these values means a new KdfVersion.
export const KDF_V2_PARAMS = { iterations: 4, memoryKiB: 128 * 1024, parallelism: 4, length: 64 } as const;
// v1, kept only to open vaults made before v2. Light, because it ran in JS.
const KDF_V1_PBKDF2_ROUNDS = 4_000;

const DEVICE_SECRET_KEY = "cloakpix.device-secret.v1";
const secureOptions = { keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY };

let deviceSecret: Uint8Array | null = null;
let deviceSecretPending: Promise<Uint8Array> | null = null;
let deviceSecretGeneration = 0;

/** 32 random bytes created on first use and kept in the Keychain / Keystore (this device only). */
async function getDeviceSecret(): Promise<Uint8Array> {
  if (deviceSecret) return deviceSecret;
  if (deviceSecretPending) return deviceSecretPending;
  const generation = deviceSecretGeneration;
  const load = (async () => {
    const stored = await SecureStore.getItemAsync(DEVICE_SECRET_KEY, secureOptions);
    if (stored) {
      const secret = hexToBytes(stored);
      if (generation === deviceSecretGeneration) deviceSecret = secret;
      return secret;
    }
    const created = getRandomBytes(32);
    await SecureStore.setItemAsync(DEVICE_SECRET_KEY, bytesToHex(created), secureOptions);
    if (generation === deviceSecretGeneration) deviceSecret = created;
    return created;
  })();
  deviceSecretPending = load;
  try {
    return await load;
  } finally {
    if (deviceSecretPending === load) deviceSecretPending = null;
  }
}

export async function forgetDeviceSecret() {
  deviceSecretGeneration++;
  deviceSecretPending = null;
  deviceSecret?.fill(0);
  deviceSecret = null;
  await SecureStore.deleteItemAsync(DEVICE_SECRET_KEY, secureOptions);
}

/** Deletes the device's hardware key on full erase so prior passcode derivations cannot be recomputed. */
export async function forgetHardwareKey() {
  await deleteHardwareKey().catch(() => {});
}

/** The slow part: Argon2id (v2, and the first step of v3) or v1's PBKDF2. 64 bytes. */
async function stretch(secret: string, purpose: "passcode" | "recovery", kdf: 1 | 2): Promise<Uint8Array> {
  const device = await getDeviceSecret();
  const salt = concatBytes(device, utf8ToBytes(`cloakpix:${purpose}:v${kdf}`));
  return kdf === 2
    ? argon2id(utf8ToBytes(secret), salt, KDF_V2_PARAMS)
    : pbkdf2Async(sha256, utf8ToBytes(secret), salt, { c: KDF_V1_PBKDF2_ROUNDS, dkLen: 64, asyncTick: 16 });
}

/**
 * v3's step after Argon2id. The Argon2id output goes through this phone's hardware key, which never
 * leaves the Secure Enclave / StrongBox / TEE, and both are hashed together (HKDF-SHA256). Without the
 * chip's answer the result can't be worked out, so a passcode guess can only be tested on this phone,
 * one at a time, even by someone holding a full copy of its storage and the device secret.
 */
async function bindToHardware(stretched: Uint8Array): Promise<Uint8Array> {
  const chip = await hardwareKeyMix(stretched);
  const ikm = concatBytes(stretched, chip);
  const out = hkdf(sha256, ikm, utf8ToBytes("cloakpix:passcode:v3"), utf8ToBytes("wrap-key+locator"), 64);
  ikm.fill(0);
  chip.fill(0);
  return out;
}

/** Splits 64 bytes of key material into the wrapping key and the folder name, then wipes them. */
async function secretsFrom(out: Uint8Array, kdf: KdfVersion): Promise<DerivedSecrets> {
  const wrapKey = await AESEncryptionKey.import(out.slice(0, 32));
  const locator = bytesToHex(sha256(out.slice(32))).slice(0, 32);
  out.fill(0);
  return { wrapKey, locator, kdf };
}

let passcodeKdf: 2 | 3 | null = null;

/** The derivation passcodes are written with: v3 wherever the phone has a hardware key (every iPhone and Android phone), else v2. */
export async function currentPasscodeKdf(): Promise<2 | 3> {
  passcodeKdf ??= (await hardwareKeyLevel()) ? 3 : 2;
  return passcodeKdf;
}

/**
 * A passcode's keys: the current derivation first, then each version in `older` that's below it,
 * newest first, for finding vaults made before the current one. Only the first is ever written.
 * v2 comes free with v3 (they share the Argon2id run); v1 is its own, lighter run.
 */
export async function deriveFromPasscode(passcode: string, older: readonly KdfVersion[] = []): Promise<[DerivedSecrets, ...DerivedSecrets[]]> {
  const current = await currentPasscodeKdf();
  const versions = [current, ...[...new Set(older)].filter((v) => v < current).sort((a, b) => b - a)];
  const argon = await stretch(passcode, "passcode", 2);
  const keys: DerivedSecrets[] = [];
  try {
    for (const kdf of versions) {
      if (kdf === 3) keys.push(await secretsFrom(await bindToHardware(argon), 3));
      else if (kdf === 2) keys.push(await secretsFrom(argon.slice(), 2));
      else keys.push(await secretsFrom(await stretch(passcode, "passcode", 1), 1));
    }
    return keys as [DerivedSecrets, ...DerivedSecrets[]];
  } finally {
    argon.fill(0);
  }
}

/**
 * Recovery phrases stay on v2: their ~132 bits (99 bits on older 9-word vaults) can't be guessed anyway, and
 * leaving the hardware key out means the phrase still opens the vault if that key is ever lost. Everything written uses this.
 */
export const deriveFromRecoveryPhrase = async (words: string[]) => secretsFrom(await stretch(normalizePhrase(words), "recovery", 2), 2);

/** The v1 derivation, only for finding recovery files made before v2. Never used to write. */
export const deriveLegacyFromRecoveryPhrase = async (words: string[]) => secretsFrom(await stretch(normalizePhrase(words), "recovery", 1), 1);

export function normalizePhrase(words: string[]) {
  return words.map((w) => w.trim().toLowerCase()).filter(Boolean).join(" ");
}

/** A fresh random 256-bit master key for a new vault. */
export async function newMasterKey() {
  return AESEncryptionKey.generate();
}

/**
 * Every item (photo, video, file) gets its own random 256-bit key. It's stored only wrapped by the
 * vault's master key, bound to the item's id so a wrapped key can't be moved to another item.
 */
export type ItemKey = { key: AESEncryptionKey; wrapped: Uint8Array };

export async function newItemKey(master: AESEncryptionKey, itemId: string): Promise<ItemKey> {
  const epoch = keyEpoch;
  const key = await AESEncryptionKey.generate();
  const raw = (await key.bytes()) as Uint8Array;
  if (epoch !== keyEpoch) {
    raw.fill(0);
    throw new KeyForgottenError();
  }
  const copy = raw.slice();
  cachedRawKeys.set(key, copy);
  activeRawKeys.add(copy);
  try {
    return { key, wrapped: await seal(raw, master, `item-key:${itemId}`) };
  } finally {
    raw.fill(0);
  }
}

/** Throws if the master key is wrong or the wrapped key was changed or belongs to another item. */
export async function unwrapItemKey(wrapped: Uint8Array, master: AESEncryptionKey, itemId: string): Promise<AESEncryptionKey> {
  const raw = await open(wrapped, master, `item-key:${itemId}`);
  try {
    return await AESEncryptionKey.import(raw);
  } finally {
    raw.fill(0);
  }
}

/** AES-256-GCM. Output is nonce ‖ ciphertext ‖ tag. `context` is bound in as additional data. */
export async function seal(plaintext: Uint8Array, key: AESEncryptionKey, context: string): Promise<Uint8Array> {
  const raw = await rawKeyBytes(key);
  assertLiveKeyBytes(raw);
  const native = await nativeSealBytes(plaintext, raw, context);
  if (native) return native;
  const sealed = await aesEncryptAsync(plaintext, key, { additionalData: utf8ToBytes(context) });
  return (await sealed.combined("bytes")) as Uint8Array;
}

/** Throws if the key is wrong or the data was changed. */
export async function open(combined: Uint8Array, key: AESEncryptionKey, context: string): Promise<Uint8Array> {
  const raw = await rawKeyBytes(key);
  assertLiveKeyBytes(raw);
  const native = await nativeOpenBytes(combined, raw, context);
  if (native) return native;
  const sealed = AESSealedData.fromCombined(combined);
  return (await aesDecryptAsync(sealed, key, { additionalData: utf8ToBytes(context), output: "bytes" })) as Uint8Array;
}

export const DURESS_MASTER_KEY_CONTEXT = "duress-master-key";

export async function wrapMasterKey(master: AESEncryptionKey, wrapKey: AESEncryptionKey, context = "master-key"): Promise<string> {
  const raw = (await master.bytes()) as Uint8Array;
  try {
    return bytesToHex(await seal(raw, wrapKey, context));
  } finally {
    raw.fill(0);
    forgetKeyBytes(wrapKey);
  }
}

/** Returns null when the wrapping key is wrong (wrong passcode, phrase, or key purpose). */
export async function unwrapMasterKey(wrapped: string, wrapKey: AESEncryptionKey, context = "master-key"): Promise<AESEncryptionKey | null> {
  try {
    const raw = await open(hexToBytes(wrapped), wrapKey, context);
    try {
      return await AESEncryptionKey.import(raw);
    } finally {
      raw.fill(0);
    }
  } catch {
    return null;
  } finally {
    forgetKeyBytes(wrapKey);
  }
}

/** Wraps a vault's master key for an emergency (duress) passcode, bound in GCM AAD to "duress-master-key". */
export async function wrapDuressMasterKey(master: AESEncryptionKey, wrapKey: AESEncryptionKey): Promise<string> {
  return wrapMasterKey(master, wrapKey, DURESS_MASTER_KEY_CONTEXT);
}

/** Unwraps an emergency passcode's key.json, or null if not wrapped with "duress-master-key" / wrong passcode. */
export async function unwrapDuressMasterKey(wrapped: string, wrapKey: AESEncryptionKey): Promise<AESEncryptionKey | null> {
  return unwrapMasterKey(wrapped, wrapKey, DURESS_MASTER_KEY_CONTEXT);
}

/** HKDF-SHA256 of a vault's master key for one purpose. Only someone holding that master key can work it out. */
async function fromMasterKey(master: AESEncryptionKey, purpose: string, length: number) {
  const ikm = (await master.bytes()) as Uint8Array;
  const out = hkdf(sha256, ikm, utf8ToBytes("cloakpix:vault-subkey:v1"), utf8ToBytes(purpose), length);
  ikm.fill(0);
  return out;
}

/**
 * Seals an emergency passcode's record (src/features/vault/duress.ts). Derived from the vault's own master
 * key, so the vault can find its emergency passcode's folder without that passcode, and the record can't be
 * opened as the vault's index.
 */
export async function duressRecordKey(master: AESEncryptionKey) {
  const bytes = await fromMasterKey(master, "duress-record", 32);
  const key = await AESEncryptionKey.import(bytes);
  bytes.fill(0);
  return key;
}

/**
 * Names the vault Face ID was turned on in, without the vault's folder name or key: kept next to the
 * Face ID switch, it can be checked before Face ID is used (an emergency passcode keeps Face ID only if it
 * belongs to the vault it opens) and means nothing to anyone without that vault's master key.
 */
export async function biometricTag(master: AESEncryptionKey) {
  return bytesToHex(await fromMasterKey(master, "face-id-tag", 16));
}

/**
 * Recognises a vault again after it locks, without keeping its key or its folder name (128 bits, hex): an import
 * cut short by locking (src/features/vault/import.ts) carries on only in the vault with the same tag. One-way, the
 * same across passcode changes, and held in memory only: never written to disk, the Keychain or the network.
 */
export async function vaultMatchTag(master: AESEncryptionKey) {
  return bytesToHex(await fromMasterKey(master, "vault-match-tag", 16));
}

/**
 * Seals the Face ID folder hint (`cloakpix.biometric-locator.v1`) so the Keychain entry reveals nothing
 * about which vault folder Face ID opens until after Face ID unlocks the master key.
 */
export async function biometricHintKey(master: AESEncryptionKey) {
  const bytes = await fromMasterKey(master, "face-id-hint", 32);
  const key = await AESEncryptionKey.import(bytes);
  bytes.fill(0);
  return key;
}

/**
 * Opaque identifier for a vault in a shared sync destination (128 bits, hex). Derived from the master key
 * so synced devices land on the same remote folder without exposing local locators or passcodes.
 */
export async function syncVaultId(master: AESEncryptionKey) {
  return bytesToHex(await fromMasterKey(master, "sync-vault-id", 16));
}

/**
 * Dedicated AES-256-GCM key for sealing per-device sync op-log envelopes, domain-separated from `index.enc`
 * and item keys.
 */
export async function syncOpKey(master: AESEncryptionKey) {
  const bytes = await fromMasterKey(master, "sync-op-key", 32);
  const key = await AESEncryptionKey.import(bytes);
  bytes.fill(0);
  return key;
}

export async function exportKeyHex(key: AESEncryptionKey) {
  return key.encoded("hex");
}

export async function importKeyHex(hex: string) {
  return AESEncryptionKey.import(hex, "hex");
}

export function randomId() {
  return bytesToHex(getRandomBytes(12));
}

export { bytesToHex, hexToBytes, utf8ToBytes };
