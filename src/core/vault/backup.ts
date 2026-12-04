import { sha256 } from "@noble/hashes/sha2.js";
import { CryptoDigestAlgorithm, digest, type AESEncryptionKey } from "expo-crypto";
import { Directory, File, FileMode, type FileHandle } from "expo-file-system";

import { isUsableBackupKdf, type BackupKeyInfo } from "@/core/crypto/backup";
import { bytesToHex, open, randomId, seal, type KdfVersion } from "@/core/crypto/keys";
import { tempFolder, vaultFolder, vaultsFolder, writeBytesAtomic } from "./store";

/**
 * A vault's backup file. Little-endian throughout, the same on iPhone and Android:
 *
 *   "CPXB"                         magic
 *   u32 n, n bytes                 header, ASCII JSON: { v: 1, created, kdf, salt, wrap } (BackupHeader)
 *   for each file in the vault folder (except key.json and backup.enc):
 *     u16 n, n bytes               its path inside the vault folder, e.g. "index.enc", "b/<id>", "t/<id>"
 *     u32 low, u32 high            its size
 *     size bytes                   the file exactly as it is on disk (already sealed with per-item keys
 *                                  or the master key, so nothing is encrypted again)
 *   u16 0                          end of files
 *   u32 n, n bytes                 manifest, sealed with the master key: every path, size and hash
 *
 * `wrap` is the master key wrapped by the recovery phrase's backup key (core/crypto/backup.ts). The
 * manifest makes the whole file tamper-evident: a file added, removed, swapped or cut short is caught
 * before a restore puts anything in place. A file's hash is SHA-256 over the SHA-256 of each 1 MB chunk
 * (native digests, so large videos hash quickly). Files are streamed in 1 MB chunks both ways.
 */

const MAGIC = [0x43, 0x50, 0x58, 0x42]; // "CPXB"
const FORMAT_VERSION = 1;
const CHUNK = 1024 * 1024;
const MAX_HEADER = 64 * 1024;
const MAX_MANIFEST = 64 * 1024 * 1024;
const MANIFEST_CONTEXT = "backup-manifest";
const SETTINGS_CONTEXT = "backup-settings";

/** The vault's backup settings, inside its folder and sealed with its master key. Never copied into a backup. */
const SETTINGS_FILE = "backup.enc";
const NOT_COPIED = new Set(["key.json", SETTINGS_FILE, "local.enc", "sync.enc"]);
// One to four path segments of plain characters, none starting with a dot (so never "." or "..").
const SAFE_PATH = /^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}(\/[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}){0,3}$/;

export type BackupHeader = BackupKeyInfo & { v: 1; created: string };
type ManifestEntry = { p: string; n: number; h: string };
type Manifest = { v: 1; files: ManifestEntry[] };

export type Progress = (done: number, total: number) => void;

export class BackupFileError extends Error {
  readonly reason: "not-a-backup" | "newer" | "damaged" | "cancelled";
  constructor(reason: BackupFileError["reason"]) {
    super(`Backup: ${reason}`);
    this.reason = reason;
  }
}

/**
 * SAF providers may supply a pipe, which FileHandle (and readableStream) cannot seek.
 * Expo's native copy falls back to bounded input/output streams for these providers.
 * Keep that local encrypted copy through header verification and unpacking; the caller owns cleanup.
 */
export async function prepareRestoreSource(uri: string, cancelled: () => boolean = () => false): Promise<{ uri: string; temporary: boolean }> {
  if (!uri.startsWith("content://")) return { uri, temporary: false };
  const target = new File(tempFolder(), `restore-${randomId()}.cpx`);
  try {
    if (cancelled()) throw new BackupFileError("cancelled");
    await new File(uri).copy(target);
    if (cancelled()) throw new BackupFileError("cancelled");
    return { uri: target.uri, temporary: true };
  } catch (error) {
    if (target.exists) target.delete();
    throw error;
  }
}

// --- small helpers -------------------------------------------------------------------------

const u16 = (n: number) => new Uint8Array([n & 0xff, (n >>> 8) & 0xff]);
const u32 = (n: number) => new Uint8Array([n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff]);
const readU16 = (b: Uint8Array) => b[0] | (b[1] << 8);
const readU32 = (b: Uint8Array) => (b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)) >>> 0;

function ascii(text: string) {
  if (typeof TextEncoder !== "undefined") return new TextEncoder().encode(text);
  const bytes = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) bytes[i] = text.charCodeAt(i) & 0x7f;
  return bytes;
}

function fromAscii(bytes: Uint8Array) {
  if (typeof TextDecoder !== "undefined") return new TextDecoder().decode(bytes);
  let text = "";
  for (let i = 0; i < bytes.length; i += 8192) text += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return text;
}

/** JSON with every non-ASCII character escaped, so it round-trips through bytes without a UTF-8 codec. */
const asciiJson = (value: unknown) => JSON.stringify(value).replace(/[\u007f-￿]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);

/** Reads exactly `length` bytes, or throws if the file ends first. */
async function readExact(handle: FileHandle, length: number): Promise<Uint8Array> {
  if (length === 0) return new Uint8Array(0);
  const first = await handle.readBytes(length);
  if (first.length === length) return first;
  const out = new Uint8Array(length);
  out.set(first);
  let at = first.length;
  while (at < length) {
    const more = await handle.readBytes(length - at);
    if (!more.length) throw new BackupFileError("damaged");
    out.set(more, at);
    at += more.length;
  }
  return out;
}

/** Hashes a file chunk by chunk, the same way when writing and reading a backup (and verifying synced blobs). */
export class ChunkHasher {
  private digests: Uint8Array[] = [];
  async add(chunk: Uint8Array) {
    this.digests.push(new Uint8Array(await digest(CryptoDigestAlgorithm.SHA256, chunk as Uint8Array<ArrayBuffer>)));
  }
  hex() {
    const all = new Uint8Array(this.digests.length * 32);
    this.digests.forEach((d, i) => all.set(d, i * 32));
    return bytesToHex(sha256(all));
  }
}

/** Every file in a vault's folder that goes into a backup, with its path inside the folder. */
function filesToCopy(dir: Directory, prefix = "", depth = 0): { path: string; file: File }[] {
  const out: { path: string; file: File }[] = [];
  for (const entry of dir.list()) {
    const path = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry instanceof Directory) {
      if (depth < 3) out.push(...filesToCopy(entry, path, depth + 1));
    } else if (!NOT_COPIED.has(path) && SAFE_PATH.test(path)) {
      out.push({ path, file: entry });
    }
  }
  // index.enc first, so a restore reads the list of items before their files.
  return out.sort((a, b) => (a.path === "index.enc" ? -1 : b.path === "index.enc" ? 1 : a.path < b.path ? -1 : 1));
}

/** How many bytes a backup of this vault takes, roughly (its files plus a little framing). */
export function backupSize(locator: string) {
  return filesToCopy(vaultFolder(locator)).reduce((n, { file }) => n + file.size + 300, 1024);
}

/** A neutral file name: the date, nothing about which vault or how many there are. */
export function backupFileName(date = new Date()) {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `backup-${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}.bak`;
}

// --- writing ------------------------------------------------------------------------------

/**
 * Writes the vault's backup to a new temporary file (deleted on lock and launch) and returns it.
 * `keepGoing` is checked between chunks; when it returns false (the vault locked) the file is deleted.
 */
export async function writeBackup(
  locator: string,
  master: AESEncryptionKey,
  key: BackupKeyInfo,
  { onProgress, keepGoing }: { onProgress?: Progress; keepGoing: () => boolean },
): Promise<File> {
  const files = filesToCopy(vaultFolder(locator));
  const total = files.reduce((n, { file }) => n + file.size, 0);
  const created = new Date().toISOString().slice(0, 10);
  const header: BackupHeader = { v: FORMAT_VERSION, created, kdf: key.kdf, salt: key.salt, wrap: key.wrap };

  const folder = new Directory(tempFolder(), randomId());
  folder.create({ idempotent: true });
  const target = new File(folder, backupFileName());
  target.create({ overwrite: true });
  const output = target.open(FileMode.WriteOnly);
  const manifest: Manifest = { v: 1, files: [] };
  let done = 0;
  try {
    const headerBytes = ascii(asciiJson(header));
    await output.writeBytes(new Uint8Array(MAGIC));
    await output.writeBytes(u32(headerBytes.length));
    await output.writeBytes(headerBytes);

    for (const { path, file } of files) {
      // A file deleted since the list was made (an item deleted meanwhile) is left out.
      if (!file.exists) continue;
      const input = file.open(FileMode.ReadOnly);
      try {
        const size = input.size ?? 0;
        const name = ascii(path);
        await output.writeBytes(u16(name.length));
        await output.writeBytes(name);
        await output.writeBytes(u32(size % 0x100000000));
        await output.writeBytes(u32(Math.floor(size / 0x100000000)));
        const hasher = new ChunkHasher();
        let left = size;
        while (left > 0) {
          if (!keepGoing()) throw new BackupFileError("cancelled");
          const chunk = await readExact(input, Math.min(CHUNK, left));
          await hasher.add(chunk);
          await output.writeBytes(chunk);
          left -= chunk.length;
          done += chunk.length;
          onProgress?.(done, total);
        }
        manifest.files.push({ p: path, n: size, h: hasher.hex() });
      } finally {
        input.close();
      }
    }

    await output.writeBytes(u16(0));
    const sealed = await seal(ascii(asciiJson(manifest)), master, MANIFEST_CONTEXT);
    await output.writeBytes(u32(sealed.length));
    await output.writeBytes(sealed);
  } catch (error) {
    output.close();
    if (folder.exists) folder.delete();
    throw error;
  }
  output.close();
  if (!keepGoing()) {
    if (folder.exists) folder.delete();
    throw new BackupFileError("cancelled");
  }
  return target;
}

/** Deletes a backup made by writeBackup (it sits in a temporary folder of its own). */
export function deleteBackupFile(file: File) {
  const folder = file.parentDirectory;
  if (folder.exists) folder.delete();
}

// --- reading ------------------------------------------------------------------------------

/** Reads and checks a backup's header. Throws BackupFileError("not-a-backup" | "newer") for anything else. */
export async function readBackupHeader(uri: string): Promise<{ header: BackupHeader; size: number }> {
  let input: FileHandle;
  try {
    input = new File(uri).open(FileMode.ReadOnly);
  } catch {
    throw new BackupFileError("not-a-backup");
  }
  try {
    const size = input.size ?? 0;
    const magic = await readExact(input, 4);
    if (!MAGIC.every((m, i) => magic[i] === m)) throw new BackupFileError("not-a-backup");
    const length = readU32(await readExact(input, 4));
    if (length > MAX_HEADER) throw new BackupFileError("not-a-backup");
    let header: BackupHeader;
    try {
      header = JSON.parse(fromAscii(await readExact(input, length))) as BackupHeader;
    } catch {
      throw new BackupFileError("not-a-backup");
    }
    if (typeof header !== "object" || header === null || typeof header.v !== "number") throw new BackupFileError("not-a-backup");
    if (header.v > FORMAT_VERSION) throw new BackupFileError("newer");
    if (!isUsableBackupKdf(header.kdf, header.salt) || typeof header.wrap !== "string" || !/^[0-9a-f]{80,200}$/.test(header.wrap)) {
      throw new BackupFileError("not-a-backup");
    }
    return { header, size };
  } catch (error) {
    throw error instanceof BackupFileError && error.reason === "newer" ? error : new BackupFileError("not-a-backup");
  } finally {
    input.close();
  }
}

/**
 * Copies a backup's files into a new temporary folder and checks every one against the sealed manifest
 * (and that the index opens). Nothing is put in place here; installRestoredVault() does that.
 * Returns the folder. On any problem the folder is deleted; cancellation is reported as BackupFileError("cancelled").
 */
export async function unpackBackup(uri: string, master: AESEncryptionKey, onProgress?: Progress, cancelled: () => boolean = () => false): Promise<Directory> {
  const staging = new Directory(tempFolder(), randomId());
  staging.create({ idempotent: true });
  const input = new File(uri).open(FileMode.ReadOnly);
  try {
    const total = input.size ?? 0;
    const magic = await readExact(input, 4);
    if (!MAGIC.every((m, i) => magic[i] === m)) throw new BackupFileError("damaged");
    const headerLength = readU32(await readExact(input, 4));
    if (headerLength > MAX_HEADER) throw new BackupFileError("damaged");
    await readExact(input, headerLength);

    const found = new Map<string, { n: number; h: string }>();
    for (;;) {
      if (cancelled()) throw new BackupFileError("cancelled");
      const nameLength = readU16(await readExact(input, 2));
      if (nameLength === 0) break;
      const path = fromAscii(await readExact(input, nameLength));
      if (!SAFE_PATH.test(path) || NOT_COPIED.has(path) || found.has(path)) throw new BackupFileError("damaged");
      const sizeBytes = await readExact(input, 8);
      const size = readU32(sizeBytes.subarray(0, 4)) + readU32(sizeBytes.subarray(4, 8)) * 0x100000000;
      // Some document providers may not report a size (total 0); the manifest still catches a bad one.
      if (total > 0 && size > total) throw new BackupFileError("damaged");

      const parts = path.split("/");
      let dir = staging;
      for (const part of parts.slice(0, -1)) {
        dir = new Directory(dir, part);
        if (!dir.exists) dir.create({ idempotent: true });
      }
      const target = new File(dir, parts[parts.length - 1]);
      target.create({ overwrite: true });
      const output = target.open(FileMode.WriteOnly);
      const hasher = new ChunkHasher();
      try {
        let left = size;
        while (left > 0) {
          if (cancelled()) throw new BackupFileError("cancelled");
          const chunk = await readExact(input, Math.min(CHUNK, left));
          await hasher.add(chunk);
          await output.writeBytes(chunk);
          left -= chunk.length;
          onProgress?.(input.offset ?? 0, total);
        }
      } finally {
        output.close();
      }
      found.set(path, { n: size, h: hasher.hex() });
    }

    const manifestLength = readU32(await readExact(input, 4));
    if (manifestLength > MAX_MANIFEST) throw new BackupFileError("damaged");
    let manifest: Manifest;
    try {
      manifest = JSON.parse(fromAscii(await open(await readExact(input, manifestLength), master, MANIFEST_CONTEXT))) as Manifest;
    } catch {
      throw new BackupFileError("damaged");
    }
    if (manifest.files.length !== found.size) throw new BackupFileError("damaged");
    for (const entry of manifest.files) {
      const got = found.get(entry.p);
      if (!got || got.n !== entry.n || got.h !== entry.h) throw new BackupFileError("damaged");
    }
    const index = new File(staging, "index.enc");
    if (!index.exists) throw new BackupFileError("damaged");
    try {
      await open(await index.bytes(), master, "index");
    } catch {
      throw new BackupFileError("damaged");
    }
    if (cancelled()) throw new BackupFileError("cancelled");
    return staging;
  } catch (error) {
    if (staging.exists) staging.delete();
    throw error instanceof BackupFileError ? error : new BackupFileError("damaged");
  } finally {
    input.close();
  }
}

/**
 * Puts an unpacked backup in place as the vault at `locator`, with its master key wrapped by the new
 * passcode's key. key.json is written first, inside the unpacked folder, so the vault appears whole
 * in one move: a restore cut off before the move leaves no half-made vault behind.
 */
export async function installRestoredVault(staging: Directory, locator: string, wrapped: string, kdf: KdfVersion) {
  // The same shape as store.ts's key.json.
  await new File(staging, "key.json").write(JSON.stringify({ v: 1, kdf, wrap: wrapped }));
  const target = new Directory(vaultsFolder(), locator);
  if (target.exists) throw new Error("A vault already uses this folder.");
  await staging.move(target);
}

// --- the vault's backup settings -----------------------------------------------------------

export type BackupSettings = { v: 1; lastBackupAt: string | null; key: BackupKeyInfo };

export async function readBackupSettings(locator: string, master: AESEncryptionKey): Promise<BackupSettings | null> {
  const file = new File(vaultFolder(locator), SETTINGS_FILE);
  if (!file.exists) return null;
  try {
    return JSON.parse(fromAscii(await open(await file.bytes(), master, SETTINGS_CONTEXT))) as BackupSettings;
  } catch {
    return null;
  }
}

/** `null` turns backups off for this vault (forgets the saved backup key). */
export async function writeBackupSettings(locator: string, master: AESEncryptionKey, settings: BackupSettings | null) {
  const file = new File(vaultFolder(locator), SETTINGS_FILE);
  if (!settings) {
    if (file.exists) file.delete();
    return;
  }
  await writeBytesAtomic(file, await seal(ascii(asciiJson(settings)), master, SETTINGS_CONTEXT));
}
