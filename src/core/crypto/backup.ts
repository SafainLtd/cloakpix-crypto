import { concatBytes } from "@noble/hashes/utils.js";
import { AESEncryptionKey, getRandomBytes } from "expo-crypto";

import { argon2id } from "../../../modules/vault-native";
import { bytesToHex, hexToBytes, normalizePhrase, open, seal, utf8ToBytes } from "./keys";

/**
 * The key that opens a vault's backup file. It comes from the recovery phrase alone: Argon2id over the
 * twelve words (or nine on older vaults) with a random salt kept in the backup, and no device secret or
 * hardware key, so the backup opens on any phone. The passcode never goes near it: a 6-digit passcode has a
 * million values and would be guessed offline in minutes, while the phrase's ~132 bits (99 bits on older
 * vaults) can't be, even with Argon2id this light.
 *
 * Anyone with the backup file AND the phrase can open it without the phone. That's the trade-off the
 * Backup screen states.
 */

const CONTEXT = "cloakpix:backup:v1";
const MASTER_KEY_CONTEXT = "backup-master-key";

/** Argon2id parameters recorded in each backup (v2's cost, 32-byte output). */
export type BackupKdf = { alg: "argon2id"; version: 19; iterations: number; memoryKiB: number; parallelism: number };

export const BACKUP_KDF: BackupKdf = { alg: "argon2id", version: 19, iterations: 4, memoryKiB: 128 * 1024, parallelism: 4 };

/** What a backup records so the phrase can open it: the KDF, its salt and the wrapped master key. */
export type BackupKeyInfo = { kdf: BackupKdf; salt: string; wrap: string };

/**
 * A backup file comes from outside the app, so its parameters are checked before running them: a file
 * asking for gigabytes of memory or thousands of passes would freeze or crash the phone.
 */
export function isUsableBackupKdf(kdf: unknown, salt: unknown): kdf is BackupKdf {
  if (!kdf || typeof kdf !== "object" || typeof salt !== "string") return false;
  const k = kdf as Record<string, unknown>;
  const int = (v: unknown, min: number, max: number) => typeof v === "number" && Number.isInteger(v) && v >= min && v <= max;
  return (
    k.alg === "argon2id" &&
    k.version === 19 &&
    int(k.iterations, 1, 16) &&
    int(k.memoryKiB, 8 * 1024, 256 * 1024) &&
    int(k.parallelism, 1, 8) &&
    /^[0-9a-f]{32,128}$/.test(salt) &&
    salt.length % 2 === 0
  );
}

async function backupKey(words: string[], kdf: BackupKdf, salt: Uint8Array): Promise<AESEncryptionKey> {
  const out = await argon2id(utf8ToBytes(normalizePhrase(words)), concatBytes(salt, utf8ToBytes(CONTEXT)), {
    iterations: kdf.iterations,
    memoryKiB: kdf.memoryKiB,
    parallelism: kdf.parallelism,
    length: 32,
  });
  const key = await AESEncryptionKey.import(out);
  out.fill(0);
  return key;
}

/** A fresh salt, and the master key wrapped with the key the phrase derives from it. */
export async function newBackupKeyInfo(words: string[], master: AESEncryptionKey): Promise<BackupKeyInfo> {
  const salt = getRandomBytes(16);
  const key = await backupKey(words, BACKUP_KDF, salt);
  const raw = (await master.bytes()) as Uint8Array;
  try {
    const wrap = bytesToHex(await seal(raw, key, MASTER_KEY_CONTEXT));
    return { kdf: BACKUP_KDF, salt: bytesToHex(salt), wrap };
  } finally {
    raw.fill(0);
  }
}

/** The master key inside a backup, or null if the phrase doesn't open it. */
export async function openBackupMasterKey(words: string[], info: BackupKeyInfo): Promise<AESEncryptionKey | null> {
  try {
    const key = await backupKey(words, info.kdf, hexToBytes(info.salt));
    const raw = await open(hexToBytes(info.wrap), key, MASTER_KEY_CONTEXT);
    try {
      return await AESEncryptionKey.import(raw);
    } finally {
      raw.fill(0);
    }
  } catch {
    return null;
  }
}

/** True if two keys hold the same bytes (used to check a phrase belongs to the open vault). */
export async function sameKey(a: AESEncryptionKey, b: AESEncryptionKey) {
  const [x, y] = (await Promise.all([a.bytes(), b.bytes()])) as [Uint8Array, Uint8Array];
  try {
    if (x.length !== y.length) return false;
    let diff = 0;
    for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
    return diff === 0;
  } finally {
    x.fill(0);
    y.fill(0);
  }
}
