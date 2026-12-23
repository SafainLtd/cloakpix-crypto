import { getRandomBytes, type AESEncryptionKey } from "expo-crypto";
import { Directory, File, FileMode, Paths } from "expo-file-system";

import { assertLiveKeyBytes, bytesToHex, forgetKeyBytes, open, randomId, rawKeyBytes, seal, unwrapItemKey, utf8ToBytes, type ItemKey, type KdfVersion } from "@/core/crypto/keys";
import {
  cancelAllNativeOperations,
  cancelNativeOperation,
  excludeFromBackup,
  nativeCloseAllVideoStreams,
  nativeCloseVideoStream,
  nativeCheckFile,
  nativeCreateEncryptedThumbnail,
  nativeDecryptFile,
  nativeDecryptThumbnailImage,
  nativeEncryptFile,
  nativeListFileNames,
  nativeListFileSizes,
  nativeOpenVideoStream,
  protectFileComplete,
  writeFileAtomic,
  type NativeImageRef,
  type NativeVideoStream,
} from "../../../modules/vault-native";

/**
 * On-disk layout, inside the app's private Documents folder:
 *
 *   vaults/<locator>/key.json    the master key, wrapped by the passcode-derived key
 *   vaults/<locator>/index.enc   the encrypted list of items and folders (synced vault state)
 *   vaults/<locator>/local.enc   optional: device-local state (backup folder ref, intruder keys, kept originals)
 *   vaults/<locator>/held.enc    optional: held item ids kept by cleanup even when unlisted (copied into backups)
 *   vaults/<locator>/search.enc  optional: on-device photo search index (labels and OCR text, by item id)
 *   vaults/<locator>/b/<id>      each item's contents: its own key (wrapped), then 1 MB encrypted chunks
 *   vaults/<locator>/t/<id>      each item's thumbnail: the same wrapped key, then the encrypted image
 *   vaults/<locator>/backup.enc  optional: this vault's backup settings (core/vault/backup.ts)
 *   recovery/<locator>.json      the master key wrapped by the recovery-phrase key, + which vault
 *
 * An emergency passcode's folder has the same layout (see writeDuressRecord). A folder with no key.json is
 * left from a wipe and is deleted in the background (purgeShreddedFolders).
 *
 * Locators come from the key derivation, so nothing here can be matched to a passcode without it.
 * key.json and the recovery files record which derivation (`kdf`, see KdfVersion) made their key;
 * files from before v2 have none and count as v1.
 * `vaults/` and `recovery/` are excluded from iCloud and computer backups: without this phone's
 * device secret the files can't be opened anywhere else.
 * Decrypted copies (for full-screen viewing and video playback) go to the cache folder and are
 * deleted when the vault locks.
 */

export const LOCAL_STATE_FILE = "local.enc";
export const HELD_FILES_FILE = "held.enc";
export const SEARCH_INDEX_FILE = "search.enc";
export const SYNC_STATE_FILE = "sync.enc";

const vaultsRoot = () => new Directory(Paths.document, "vaults");
const recoveryRoot = () => new Directory(Paths.document, "recovery");
const intruderRoot = () => new Directory(Paths.document, "intruder");
const tempRoot = () => new Directory(Paths.cache, "open");
const vaultDir = (locator: string) => new Directory(Paths.document, "vaults", locator);

/** Writes bytes atomically via sibling temp file + fsync + rename when native support is available. */
export async function writeBytesAtomic(file: File, bytes: Uint8Array) {
  if (await writeFileAtomic(file.uri, bytes)) return;
  await file.write(bytes);
}

const writeJsonAtomic = (file: File, value: unknown) => writeBytesAtomic(file, utf8ToBytes(JSON.stringify(value)));

const CHUNK_SIZE = 1024 * 1024;
/** Per chunk on disk: a 4-byte length, the 12-byte nonce and the 16-byte GCM tag. */
const CHUNK_OVERHEAD = 32;
// "CPX2": the item's wrapped key, then chunks sealed with that key.
// "CPX1" (builds before Nov 25 2026): chunks sealed with the vault's master key. Still read, never written.
const MAGIC = [0x43, 0x50, 0x58, 0x32];
const MAGIC_V1 = [0x43, 0x50, 0x58, 0x31];
// Thumbnails written since CPX2 start with "CPT2" and the wrapped item key. Older ones are a bare
// sealed image (sealed with the master key), which is tried if the new layout doesn't open.
const THUMB_MAGIC = [0x43, 0x50, 0x54, 0x32];

const startsWith = (bytes: Uint8Array, magic: number[]) => magic.every((m, i) => bytes[i] === m);

function concat(...parts: Uint8Array[]) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

export type StoredIndex<Item, Folder> = {
  v: 1;
  items: Item[];
  folders: Folder[];
  /** Sealed with the master key and context "recovery-phrase"; absent in older vaults. */
  recoveryPhrase?: string;
};

function ensure(dir: Directory) {
  if (!dir.exists) dir.create({ intermediates: true, idempotent: true });
  return dir;
}

/** `vaults/` or `recovery/`, created if needed and kept out of backups. */
function ensureRoot(dir: Directory) {
  if (!dir.exists) {
    dir.create({ intermediates: true, idempotent: true });
    excludeFromBackup(dir.uri);
  }
  return dir;
}

const ensureVaultDir = (locator: string) => {
  ensureRoot(vaultsRoot());
  return ensure(vaultDir(locator));
};

/**
 * Marks the vault folders as excluded from iCloud and computer backups. Run at launch, so folders made
 * by builds before the exclusion are covered too. On Android it's a no-op (allowBackup is off).
 */
export function excludeVaultsFromBackup() {
  for (const dir of [vaultsRoot(), recoveryRoot(), intruderRoot()]) {
    if (dir.exists) excludeFromBackup(dir.uri);
  }
}

/**
 * For backups (core/vault/backup.ts): a vault's folder, the vaults root (created if needed and kept out of
 * OS backups) and the folder for temporary copies (deleted on lock and on launch, and marked
 * NSFileProtectionComplete on iOS so crash leftovers are unreadable while the phone is locked).
 */
export const vaultFolder = (locator: string) => vaultDir(locator);
export const vaultsFolder = () => ensureRoot(vaultsRoot());
export const tempFolder = () => {
  const dir = ensure(tempRoot());
  protectFileComplete?.(dir.uri);
  return dir;
};

type KeyFile = { v: 1; kdf?: KdfVersion; wrap: string };
type RecoveryFile = { v: 1; kdf?: KdfVersion; vault: string; wrap: string };

// --- vault keys --------------------------------------------------------------------------

/** A folder without key.json is never a vault: it's left from a wipe and waiting to be deleted. */
export function anyVaultExists() {
  return vaultKeyFiles().length > 0;
}

/**
 * How many vaults are on this device. Only for the free-plan vault limit; never shown. An emergency
 * passcode's folder looks like a vault on disk, so it's counted too.
 */
export function countVaults() {
  return vaultKeyFiles().length;
}

export function vaultExists(locator: string) {
  return new File(vaultDir(locator), "key.json").exists;
}

/** `kdf`: the derivation that made the key wrapping it (the current passcode derivation). */
export async function writeWrappedKey(locator: string, wrapped: string, kdf: KdfVersion) {
  const file = new File(ensureVaultDir(locator), "key.json");
  await writeJsonAtomic(file, { v: 1, kdf, wrap: wrapped } satisfies KeyFile);
}

export async function readWrappedKey(locator: string): Promise<string | null> {
  const file = new File(vaultDir(locator), "key.json");
  if (!file.exists) return null;
  try {
    const data = JSON.parse(await file.text()) as Partial<KeyFile>;
    return typeof data.wrap === "string" ? data.wrap : null;
  } catch {
    return null;
  }
}

/** Which derivation wrapped this vault's key, or null if there's no vault here. */
export async function vaultKdf(locator: string): Promise<KdfVersion | null> {
  const file = new File(vaultDir(locator), "key.json");
  if (!file.exists) return null;
  try {
    return (JSON.parse(await file.text()) as Partial<KeyFile>).kdf ?? 1;
  } catch {
    return null;
  }
}

/** `wrapped` must come from the current (v2) recovery derivation; the file records that. */
export async function writeRecoveryPointer(recoveryLocator: string, vaultLocator: string, wrapped: string) {
  const file = new File(ensureRoot(recoveryRoot()), `${recoveryLocator}.json`);
  await writeJsonAtomic(file, { v: 1, kdf: 2, vault: vaultLocator, wrap: wrapped } satisfies RecoveryFile);
}

export async function readRecoveryPointer(recoveryLocator: string): Promise<{ vault: string; wrap: string } | null> {
  const file = new File(recoveryRoot(), `${recoveryLocator}.json`);
  if (!file.exists) return null;
  try {
    const data = JSON.parse(await file.text()) as Partial<RecoveryFile>;
    return typeof data.vault === "string" && typeof data.wrap === "string" ? { vault: data.vault, wrap: data.wrap } : null;
  } catch {
    return null;
  }
}

export function deleteRecoveryPointer(recoveryLocator: string) {
  const file = new File(recoveryRoot(), `${recoveryLocator}.json`);
  if (file.exists) file.delete();
}

/** A new passcode (after recovery, or changed in Settings) means a new locator, so the vault's folder moves there. */
export function moveVault(from: string, to: string) {
  if (from === to) return;
  const dir = vaultDir(from);
  dir.rename(to);
}

// --- moving vaults to the current KDF ----------------------------------------------------------

async function readJsonFiles<T>(files: File[]): Promise<{ file: File; data: T }[]> {
  const settled = await Promise.all(
    files.map(async (file) => {
      try {
        return { file, data: JSON.parse(await file.text()) as T };
      } catch {
        // One damaged metadata file must never prevent other vaults from opening.
        return null;
      }
    }),
  );
  return settled.filter((entry): entry is { file: File; data: T } => entry !== null);
}

function vaultKeyFiles() {
  const root = vaultsRoot();
  if (!root.exists) return [];
  return root
    .list()
    .filter((entry): entry is Directory => entry instanceof Directory)
    .map((dir) => new File(dir, "key.json"))
    .filter((file) => file.exists);
}

function recoveryFiles() {
  const root = recoveryRoot();
  if (!root.exists) return [];
  return root.list().filter((entry): entry is File => entry instanceof File && entry.name.endsWith(".json"));
}

/** Every derivation some vault's key is wrapped with. An older one is only worth trying while it's here. */
export async function vaultKdfsOnDisk(): Promise<KdfVersion[]> {
  return [...new Set((await readJsonFiles<KeyFile>(vaultKeyFiles())).map(({ data }) => data.kdf ?? 1))];
}

/** True while any recovery file was made with the v1 derivation. */
export async function legacyRecoveryPointersRemain() {
  return (await readJsonFiles<RecoveryFile>(recoveryFiles())).some(({ data }) => (data.kdf ?? 1) < 2);
}

/**
 * Points recovery files at a vault's new folder: when the passcode changes, and when a vault moves to the
 * current derivation after a passcode unlock. A v1 recovery file keeps its v1 wrap (the phrase isn't known
 * then; its high entropy doesn't need a slow hash) until the phrase is next used.
 */
export async function retargetRecoveryPointers(from: string, to: string) {
  for (const { file, data } of await readJsonFiles<RecoveryFile>(recoveryFiles())) {
    if (data.vault === from) await writeJsonAtomic(file, { ...data, vault: to });
  }
}

/**
 * Finds the vault whose index this master key opens and returns both its folder name and the
 * already-decrypted index, so biometric unlock never decrypts index.enc twice. Throws KeyForgottenError
 * (src/core/crypto/keys.ts) if a lock wiped the key bytes while they were being read: the search has no
 * answer then, and the folder it was trying may be the one.
 */
export async function openVaultByMasterKey<I, F>(
  key: AESEncryptionKey,
  likely?: string,
): Promise<{ locator: string; index: StoredIndex<I, F> } | null> {
  const keyFiles = vaultKeyFiles();
  const ordered = likely ? [...keyFiles.filter((f) => f.parentDirectory.name === likely), ...keyFiles.filter((f) => f.parentDirectory.name !== likely)] : keyFiles;
  for (const keyFile of ordered) {
    const indexFile = new File(keyFile.parentDirectory, "index.enc");
    if (!indexFile.exists) continue;
    try {
      const bytes = await open(await indexFile.bytes(), key, "index");
      return {
        locator: keyFile.parentDirectory.name,
        index: JSON.parse(asciiText(bytes)) as StoredIndex<I, F>,
      };
    } catch (error) {
      if (isKeyForgottenError(error)) throw error;
      // Another vault's index.
    }
  }
  return null;
}

/**
 * Finds the vault whose index this master key opens. For when a saved folder name may be out of date:
 * Face ID set up before the vault's passcode changed or it moved to a newer locator (another vault can
 * take the old folder since), or a move that was cut off. `likely`, the saved name, is tried first.
 * Throws KeyForgottenError as openVaultByMasterKey does.
 */
export async function findVaultByMasterKey(key: AESEncryptionKey, likely?: string): Promise<string | null> {
  const found = await openVaultByMasterKey<unknown, unknown>(key, likely);
  return found ? found.locator : null;
}

// --- index -------------------------------------------------------------------------------

/**
 * Writes the index. Each item's JSON is kept, keyed by the item object, so a save after a small change (a
 * favourite, a move, a note's text) only turns the changed items into JSON: in a vault of 10,000 items that
 * was most of each save's JavaScript time. So callers must replace an item to change it, never edit it in place.
 */
export async function writeIndex<I, F>(locator: string, key: AESEncryptionKey, index: StoredIndex<I, F>) {
  const bytes = asciiBytes(indexJson(index));
  const file = new File(ensureVaultDir(locator), "index.enc");
  await writeBytesAtomic(file, await seal(bytes, key, "index"));
}

const itemJson = new WeakMap<object, string>();

/** The same text as `asciiJson(index)`, with each item's JSON reused from earlier saves. */
function indexJson<I, F>(index: StoredIndex<I, F>): string {
  const fields: string[] = [];
  for (const [name, value] of Object.entries(index)) {
    if (value === undefined) continue; // as JSON.stringify leaves it out
    fields.push(`${asciiJson(name)}:${name === "items" ? itemsJson(value as unknown[]) : asciiJson(value)}`);
  }
  return `{${fields.join(",")}}`;
}

function itemsJson(items: unknown[]) {
  const parts: string[] = [];
  for (const item of items) {
    if (typeof item !== "object" || item === null) return asciiJson(items);
    let json = itemJson.get(item);
    if (json === undefined) {
      json = asciiJson(item);
      itemJson.set(item, json);
    }
    parts.push(json);
  }
  return `[${parts.join(",")}]`;
}

export async function readIndex<I, F>(locator: string, key: AESEncryptionKey): Promise<StoredIndex<I, F>> {
  const file = new File(vaultDir(locator), "index.enc");
  // Every published vault (and duress folder) writes index.enc before key.json; a missing index is tamper/damage, never an empty vault.
  if (!file.exists) throw new Error("Missing vault index");
  const bytes = await open(await file.bytes(), key, "index");
  return JSON.parse(asciiText(bytes)) as StoredIndex<I, F>;
}

/** Device-local vault state (backup folder ref, intruder keys, kept originals). Sealed with the master key; never backed up or synced. */
export async function writeLocalState(locator: string, key: AESEncryptionKey, state: unknown) {
  const bytes = jsonBytes(state);
  const file = new File(ensureVaultDir(locator), LOCAL_STATE_FILE);
  await writeBytesAtomic(file, await seal(bytes, key, "local-state"));
}

export async function readLocalState<T>(locator: string, key: AESEncryptionKey): Promise<T | null> {
  const file = new File(vaultDir(locator), LOCAL_STATE_FILE);
  if (!file.exists) return null;
  const bytes = await open(await file.bytes(), key, "local-state");
  return JSON.parse(asciiText(bytes)) as T;
}

/**
 * Held item ids whose files cleanup keeps even when `index.enc` doesn't list them (and whether the index listed
 * nothing with no cleanup run since). Sealed with the master key; copied into backups so a restored vault keeps them.
 * Deleted when empty.
 */
export async function writeHeldFiles(locator: string, key: AESEncryptionKey, data: unknown | null) {
  const file = new File(ensureVaultDir(locator), HELD_FILES_FILE);
  if (data === null) {
    if (file.exists) file.delete();
    return;
  }
  await writeBytesAtomic(file, await seal(jsonBytes(data), key, "held-files"));
}

export async function readHeldFiles<T>(locator: string, key: AESEncryptionKey): Promise<T | null> {
  const file = new File(vaultDir(locator), HELD_FILES_FILE);
  if (!file.exists) return null;
  const bytes = await open(await file.bytes(), key, "held-files");
  return JSON.parse(asciiText(bytes)) as T;
}

/** On-device photo search index (labels and OCR text, keyed by item id). Kept out of `index.enc` so OCR never rewrites the main index. */
export async function writeSearchIndex(locator: string, key: AESEncryptionKey, data: unknown | null) {
  const file = new File(ensureVaultDir(locator), SEARCH_INDEX_FILE);
  if (data === null) {
    if (file.exists) file.delete();
    return;
  }
  await writeBytesAtomic(file, await seal(jsonBytes(data), key, "search-index"));
}

export async function readSearchIndex<T>(locator: string, key: AESEncryptionKey): Promise<T | null> {
  const file = new File(vaultDir(locator), SEARCH_INDEX_FILE);
  if (!file.exists) return null;
  const bytes = await open(await file.bytes(), key, "search-index");
  return JSON.parse(asciiText(bytes)) as T;
}

/** Device-local sync replica state (HLC, cursors, pending ops). Sealed with master key; excluded from backups. */
export async function writeSyncState(locator: string, key: AESEncryptionKey, state: unknown | null) {
  const file = new File(ensureVaultDir(locator), SYNC_STATE_FILE);
  if (state === null) {
    if (file.exists) file.delete();
    return;
  }
  await writeBytesAtomic(file, await seal(jsonBytes(state), key, "sync-state"));
}

export async function readSyncState<T>(locator: string, key: AESEncryptionKey): Promise<T | null> {
  const file = new File(vaultDir(locator), SYNC_STATE_FILE);
  if (!file.exists) return null;
  const bytes = await open(await file.bytes(), key, "sync-state");
  return JSON.parse(asciiText(bytes)) as T;
}

/** Returns the File handle for a vault item's encrypted content (`b/<id>`) or thumbnail (`t/<id>`). */
export function vaultBlobFile(locator: string, kind: "b" | "t", id: string): File {
  return new File(vaultDir(locator), kind, id);
}

/**
 * Ensures `vaults/<locator>/<kind>` exists and atomically moves a downloaded staging file into place as `<id>`, done
 * when this returns (moveSync: File.move is asynchronous, so a caller could report the file installed before it was).
 */
export function installDownloadedBlob(locator: string, kind: "b" | "t", id: string, staged: File): void {
  const dir = ensure(new Directory(ensureVaultDir(locator), kind));
  const target = new File(dir, id);
  if (target.exists) target.delete();
  staged.moveSync(target);
}

/** Encodes JSON as UTF-8 bytes directly when TextEncoder is present, skipping the ASCII-escape regex scan. */
function jsonBytes(value: unknown): Uint8Array {
  if (typeof TextEncoder !== "undefined") return new TextEncoder().encode(JSON.stringify(value));
  return asciiBytes(asciiJson(value));
}

/** JSON with every non-ASCII character escaped, so it round-trips through bytes without a UTF-8 codec. */
function asciiJson(value: unknown) {
  return JSON.stringify(value).replace(/[\u007f-￿]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

// The index is several MB in a vault of thousands of photos. Converting it a character at a time in JavaScript
// took ~0.3 s each way for 10,000 items on an M1-class chip (longer on older phones), on every save and every
// unlock; the engine's built-in codec takes a few ms. For ASCII, which asciiJson guarantees, its UTF-8 bytes are
// the same bytes, so files read and write exactly as before. The loops stay for engines without the codec.

function asciiBytes(ascii: string): Uint8Array {
  if (typeof TextEncoder !== "undefined") return new TextEncoder().encode(ascii);
  const bytes = new Uint8Array(ascii.length);
  for (let i = 0; i < ascii.length; i++) bytes[i] = ascii.charCodeAt(i);
  return bytes;
}

function asciiText(bytes: Uint8Array): string {
  if (typeof TextDecoder !== "undefined") return new TextDecoder().decode(bytes);
  let text = "";
  for (let i = 0; i < bytes.length; i += 8192) text += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return text;
}

// --- item contents ------------------------------------------------------------------------

function u32(n: number) {
  return new Uint8Array([n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff]);
}

function readU32(b: Uint8Array) {
  return (b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)) >>> 0;
}

export class CancelledError extends Error {
  constructor() {
    super("Operation cancelled");
    this.name = "CancelledError";
  }
}

/** A lock wiped the key bytes while they were being read (KeyForgottenError in src/core/crypto/keys.ts). */
function isKeyForgottenError(error: unknown) {
  return !!error && typeof error === "object" && (error as { name?: string }).name === "KeyForgottenError";
}

export function isCancelledError(error: unknown): boolean {
  if (error instanceof CancelledError) return true;
  if (isKeyForgottenError(error)) return true;
  if (error && typeof error === "object") {
    const e = error as { code?: string; name?: string; message?: string };
    if (e.code === "ERR_CANCELLED" || e.name === "AbortError" || e.name === "CancelledError") return true;
    if (typeof e.message === "string" && e.message.includes("Operation cancelled")) return true;
  }
  return false;
}

export type EncryptFileOptions = {
  master?: AESEncryptionKey;
  signal?: AbortSignal;
};

/**
 * Encrypts a file into the vault with its own key, in 1 MB chunks, so large videos never sit in
 * memory whole. The file starts with the item key wrapped by the master key. Each chunk is bound to
 * the item id, its position and whether it is the last one, so chunks can't be reordered, swapped
 * between items or cut off without decryption failing.
 * Returns the plaintext bytes it encrypted. A source that holds fewer bytes than its size said rejects
 * ("Source ended early") instead of sealing empty chunks.
 */
export async function encryptFileInto(
  locator: string,
  itemKey: ItemKey,
  id: string,
  sourceUri: string,
  options?: EncryptFileOptions,
): Promise<number> {
  if (options?.signal?.aborted) throw new CancelledError();
  const blobsDir = ensure(new Directory(ensureVaultDir(locator), "b"));
  const dest = new File(blobsDir, id);

  // Fast path: run the entire 1 MiB chunk loop in native code on the concurrent worker pool,
  // avoiding ~5 JS↔native calls and ~4 MB of buffer copies per megabyte.
  if (options?.master && typeof rawKeyBytes === "function" && typeof nativeEncryptFile === "function") {
    const opId = options.signal ? randomId() : null;
    const onAbort = opId ? () => cancelNativeOperation?.(opId) : undefined;
    if (onAbort && options.signal) options.signal.addEventListener("abort", onAbort, { once: true });
    try {
      const [masterRaw, itemRaw] = await Promise.all([rawKeyBytes(options.master), rawKeyBytes(itemKey.key)]);
      assertLiveKeyBytes(masterRaw, itemRaw);
      const nativeSize = await nativeEncryptFile(sourceUri, dest.uri, masterRaw, id, itemRaw, itemKey.wrapped, opId);
      if (nativeSize !== null) return nativeSize;
    } finally {
      if (onAbort && options.signal) options.signal.removeEventListener("abort", onAbort);
    }
  }

  const source = new File(sourceUri);
  const size = source.size;
  // Write to a sibling temp file first so an interrupted import or crash never leaves a truncated blob at `b/<id>`.
  const temp = new File(blobsDir, `.tmp-${id}-${randomId()}`);
  temp.create({ overwrite: true });
  const input = source.open(FileMode.ReadOnly);
  const output = temp.open(FileMode.WriteOnly);
  let outputClosed = false;
  let read = 0;
  try {
    await output.writeBytes(new Uint8Array(MAGIC));
    await output.writeBytes(u32(itemKey.wrapped.length));
    await output.writeBytes(itemKey.wrapped);
    let index = 0;
    do {
      if (options?.signal?.aborted) throw new CancelledError();
      const chunk = await input.readBytes(CHUNK_SIZE);
      if (!chunk.length && read < size) throw new Error("Source ended early");
      read += chunk.length;
      const last = read >= size;
      const sealed = await seal(chunk, itemKey.key, `${id}:${index}:${last ? 1 : 0}`);
      await output.writeBytes(u32(sealed.length));
      await output.writeBytes(sealed);
      index++;
    } while (read < size);
    output.close();
    outputClosed = true;
    if (dest.exists) dest.delete();
    temp.rename(id);
  } catch (error) {
    if (!outputClosed) output.close();
    try {
      if (temp.exists) temp.delete();
    } catch {
      // Already deleted or never created.
    }
    throw error;
  } finally {
    input.close();
  }
  return read;
}

export type DecryptToTempOptions = {
  signal?: AbortSignal;
  background?: boolean;
};

/**
 * Decrypts an item to a temporary file (deleted on lock) and returns its URI. The copy gets a random
 * name, or `fileName` (in a folder of its own) when it's going to be shared.
 * Supports cancellation via `options.signal` between chunks.
 */
export async function decryptToTemp(
  locator: string,
  master: AESEncryptionKey,
  id: string,
  extension: string,
  fileName?: string,
  options?: DecryptToTempOptions,
): Promise<string> {
  if (options?.signal?.aborted) throw new CancelledError();
  const source = new File(vaultDir(locator), "b", id);
  const root = tempFolder();
  let target: File;
  if (fileName) {
    const sub = ensure(new Directory(root, randomId()));
    protectFileComplete?.(sub.uri);
    target = new File(sub, fileName);
  } else {
    target = new File(root, `${randomId()}.${extension || "bin"}`);
  }

  // Fast path: native chunked decryption on interactive or background queue with per-chunk cancel.
  if (typeof rawKeyBytes === "function" && typeof nativeDecryptFile === "function") {
    const opId = options?.signal ? randomId() : null;
    const onAbort = opId ? () => cancelNativeOperation?.(opId) : undefined;
    if (onAbort && options?.signal) options.signal.addEventListener("abort", onAbort, { once: true });
    try {
      const masterRaw = await rawKeyBytes(master);
      assertLiveKeyBytes(masterRaw);
      const handled = await nativeDecryptFile(source.uri, target.uri, masterRaw, id, opId, options?.background ?? false);
      if (handled) return target.uri;
    } finally {
      if (onAbort && options?.signal) options.signal.removeEventListener("abort", onAbort);
    }
  }

  const size = source.size;
  target.create({ overwrite: true });
  protectFileComplete?.(target.uri);
  const input = source.open(FileMode.ReadOnly);
  const output = target.open(FileMode.WriteOnly);
  let unwrappedItemKey: AESEncryptionKey | null = null;
  try {
    const magic = await input.readBytes(4);
    let key: AESEncryptionKey;
    if (magic.length === 4 && startsWith(magic, MAGIC)) {
      const wrappedLenBytes = await input.readBytes(4);
      if (wrappedLenBytes.length !== 4) throw new Error("Truncated Cloakpix file");
      const wrappedLen = readU32(wrappedLenBytes);
      if (wrappedLen < 28 || wrappedLen > 256) throw new Error("Damaged Cloakpix file");
      const wrapped = await input.readBytes(wrappedLen);
      if (wrapped.length !== wrappedLen) throw new Error("Truncated Cloakpix file");
      key = await unwrapItemKey(wrapped, master, id);
      unwrappedItemKey = key;
    } else if (magic.length === 4 && startsWith(magic, MAGIC_V1)) {
      key = master;
    } else {
      throw new Error("Not a Cloakpix file");
    }
    let index = 0;
    while ((input.offset ?? size) < size) {
      if (options?.signal?.aborted) throw new CancelledError();
      const lenBytes = await input.readBytes(4);
      if (lenBytes.length !== 4) throw new Error("Truncated Cloakpix file");
      const length = readU32(lenBytes);
      if (length < 28 || length > CHUNK_SIZE + 28) throw new Error("Damaged Cloakpix file");
      const sealed = await input.readBytes(length);
      if (sealed.length !== length) throw new Error("Truncated Cloakpix file");
      const last = (input.offset ?? size) >= size;
      await output.writeBytes(await open(sealed, key, `${id}:${index}:${last ? 1 : 0}`));
      index++;
    }
    if (index === 0) throw new Error("Truncated Cloakpix file");
  } catch (error) {
    output.close();
    target.delete();
    throw error;
  } finally {
    if (unwrappedItemKey) forgetKeyBytes?.(unwrappedItemKey);
    input.close();
  }
  output.close();
  return target.uri;
}

export type CheckFileOptions = {
  /** Open every chunk. Otherwise only the first and the last are opened (the length is always checked). */
  full: boolean;
  signal?: AbortSignal;
};

/**
 * Reads an item's encrypted contents back without writing anything out, and throws unless the file holds exactly
 * `plainBytes` bytes that open with the item's own key (unwrapped from the file with `master`, bound to `id`).
 * The file's length must match `plainBytes` in 1 MB chunks; then every chunk (`full`) or the first and last is opened.
 * Only CPX2 files pass. Plaintext is zeroed after each chunk.
 */
export async function checkItemFile(locator: string, master: AESEncryptionKey, id: string, plainBytes: number, options: CheckFileOptions): Promise<void> {
  if (options.signal?.aborted) throw new CancelledError();
  if (!Number.isSafeInteger(plainBytes) || plainBytes < 0) throw new Error("Damaged Cloakpix file");
  const source = new File(vaultDir(locator), "b", id);

  if (typeof rawKeyBytes === "function" && typeof nativeCheckFile === "function") {
    const opId = options.signal ? randomId() : null;
    const onAbort = opId ? () => cancelNativeOperation?.(opId) : undefined;
    if (onAbort && options.signal) options.signal.addEventListener("abort", onAbort, { once: true });
    try {
      const masterRaw = await rawKeyBytes(master);
      if (options.signal?.aborted) throw new CancelledError();
      assertLiveKeyBytes(masterRaw);
      const handled = await nativeCheckFile(source.uri, masterRaw, id, plainBytes, options.full, opId);
      // Only an explicit true passes; null means the call isn't built in (the JS path below runs instead).
      if (handled === true) return;
      if (handled !== null) throw new Error("Damaged Cloakpix file");
    } finally {
      if (onAbort && options.signal) options.signal.removeEventListener("abort", onAbort);
    }
  }

  if (!source.exists) throw new Error("Missing Cloakpix file");
  const fileSize = source.size;
  const input = source.open(FileMode.ReadOnly);
  let key: AESEncryptionKey | null = null;
  try {
    const magic = await input.readBytes(4);
    if (magic.length !== 4 || !startsWith(magic, MAGIC)) throw new Error("Not a Cloakpix file");
    const lenBytes = await input.readBytes(4);
    if (lenBytes.length !== 4) throw new Error("Truncated Cloakpix file");
    const wrappedLen = readU32(lenBytes);
    if (wrappedLen < 28 || wrappedLen > 256) throw new Error("Damaged Cloakpix file");
    const wrapped = await input.readBytes(wrappedLen);
    if (wrapped.length !== wrappedLen) throw new Error("Truncated Cloakpix file");
    key = await unwrapItemKey(wrapped, master, id);

    const count = Math.max(1, Math.ceil(plainBytes / CHUNK_SIZE));
    const lastPlain = plainBytes - (count - 1) * CHUNK_SIZE;
    const header = 8 + wrappedLen;
    const stride = CHUNK_SIZE + CHUNK_OVERHEAD;
    if (fileSize !== header + (count - 1) * stride + lastPlain + CHUNK_OVERHEAD) throw new Error("Damaged Cloakpix file");

    const indices = options.full ? Array.from({ length: count }, (_, i) => i) : count === 1 ? [0] : [0, count - 1];
    for (const index of indices) {
      if (options.signal?.aborted) throw new CancelledError();
      const last = index === count - 1;
      const plainLength = last ? lastPlain : CHUNK_SIZE;
      input.offset = header + index * stride;
      const chunkLen = await input.readBytes(4);
      if (chunkLen.length !== 4) throw new Error("Truncated Cloakpix file");
      if (readU32(chunkLen) !== plainLength + 28) throw new Error("Damaged Cloakpix file");
      const sealed = await input.readBytes(plainLength + 28);
      if (sealed.length !== plainLength + 28) throw new Error("Truncated Cloakpix file");
      const plain = await open(sealed, key, `${id}:${index}:${last ? 1 : 0}`);
      const length = plain.length;
      plain.fill(0);
      if (length !== plainLength) throw new Error("Damaged Cloakpix file");
    }
    if (options.signal?.aborted) throw new CancelledError();
  } finally {
    if (key) forgetKeyBytes?.(key);
    input.close();
  }
}

/**
 * Decrypts only the first chunk of an item's content file (`b/<id>`) in memory (zero plaintext on disk),
 * returning up to `maxBytes` of plaintext along with the exact plaintext byte length computed from the
 * chunked file size without decrypting remaining chunks. Supports both CPX2 (per-item key) and legacy CPX1.
 * Throws if the file is missing, truncated, damaged, or fails authentication; zeroes the chunk buffer and
 * forgets any unwrapped item key before returning.
 */
export async function readItemHead(
  locator: string,
  master: AESEncryptionKey,
  id: string,
  maxBytes = 65536,
  signal?: AbortSignal,
): Promise<{ head: Uint8Array; plainBytes: number }> {
  if (signal?.aborted) throw new CancelledError();
  const source = new File(vaultDir(locator), "b", id);
  if (!source.exists) throw new Error("Missing Cloakpix file");
  const fileSize = source.size;
  const input = source.open(FileMode.ReadOnly);
  let unwrappedItemKey: AESEncryptionKey | null = null;
  try {
    const magic = await input.readBytes(4);
    let key: AESEncryptionKey;
    let header: number;
    if (magic.length === 4 && startsWith(magic, MAGIC)) {
      const wrappedLenBytes = await input.readBytes(4);
      if (wrappedLenBytes.length !== 4) throw new Error("Truncated Cloakpix file");
      const wrappedLen = readU32(wrappedLenBytes);
      if (wrappedLen < 28 || wrappedLen > 256) throw new Error("Damaged Cloakpix file");
      const wrapped = await input.readBytes(wrappedLen);
      if (wrapped.length !== wrappedLen) throw new Error("Truncated Cloakpix file");
      key = await unwrapItemKey(wrapped, master, id);
      unwrappedItemKey = key;
      header = 8 + wrappedLen;
    } else if (magic.length === 4 && startsWith(magic, MAGIC_V1)) {
      key = master;
      header = 4;
    } else {
      throw new Error("Not a Cloakpix file");
    }
    if (signal?.aborted) throw new CancelledError();

    const body = fileSize - header;
    if (body < CHUNK_OVERHEAD) throw new Error("Truncated Cloakpix file");

    const lenBytes = await input.readBytes(4);
    if (lenBytes.length !== 4) throw new Error("Truncated Cloakpix file");
    const chunkLen = readU32(lenBytes);
    if (chunkLen < 28 || chunkLen > CHUNK_SIZE + 28) throw new Error("Damaged Cloakpix file");
    const sealed = await input.readBytes(chunkLen);
    if (sealed.length !== chunkLen) throw new Error("Truncated Cloakpix file");
    const isSingleChunk = (input.offset ?? fileSize) >= fileSize;
    const plain = await open(sealed, key, `${id}:0:${isSingleChunk ? 1 : 0}`);
    try {
      let plainBytes: number;
      if (isSingleChunk) {
        plainBytes = plain.length;
      } else {
        const stride = CHUNK_SIZE + CHUNK_OVERHEAD;
        if (plain.length !== CHUNK_SIZE || body <= stride) throw new Error("Damaged Cloakpix file");
        const fullBeforeLast = Math.floor((body - 1) / stride);
        const lastBody = body - fullBeforeLast * stride;
        if (lastBody < CHUNK_OVERHEAD) throw new Error("Truncated Cloakpix file");
        plainBytes = fullBeforeLast * CHUNK_SIZE + (lastBody - CHUNK_OVERHEAD);
      }
      const limit = Math.max(0, Math.min(plain.length, maxBytes));
      return { head: plain.slice(0, limit), plainBytes };
    } finally {
      plain.fill(0);
    }
  } finally {
    if (unwrappedItemKey) forgetKeyBytes?.(unwrappedItemKey);
    input.close();
  }
}

/**
 * Generates and encrypts a CPT2 thumbnail completely in memory on the native worker pool without
 * writing a plaintext JPEG to disk. Returns true if handled natively, false to fall back to JS.
 */
export async function createEncryptedThumbnailNative(
  locator: string,
  master: AESEncryptionKey,
  itemKey: ItemKey,
  id: string,
  sourceUri: string,
  maxShortSide: number,
  quality: number,
): Promise<boolean> {
  const dest = new File(ensure(new Directory(ensureVaultDir(locator), "t")), id);
  const [masterRaw, itemRaw] = await Promise.all([rawKeyBytes(master), rawKeyBytes(itemKey.key)]);
  assertLiveKeyBytes(masterRaw, itemRaw);
  const ok = await nativeCreateEncryptedThumbnail(sourceUri, dest.uri, masterRaw, id, itemRaw, itemKey.wrapped, maxShortSide, quality);
  return ok === true;
}

/**
 * Decrypts a thumbnail directly into a native image SharedRef (UIImage / Bitmap) off the JS thread,
 * avoiding base64 encoding and JS byte copies. With `maxShortSide` (pixels), it's decoded with its short side at that
 * size where the build can (see nativeDecryptThumbnailImage); otherwise as stored. Returns undefined when native
 * decoding isn't available.
 */
export async function readThumbnailImage(
  locator: string,
  master: AESEncryptionKey,
  id: string,
  maxShortSide?: number,
): Promise<NativeImageRef | null | undefined> {
  const file = new File(vaultDir(locator), "t", id);
  const masterRaw = await rawKeyBytes(master);
  assertLiveKeyBytes(masterRaw);
  return nativeDecryptThumbnailImage(file.uri, masterRaw, id, maxShortSide);
}

/** Opens a zero-disk random-access video stream for an encrypted item, or null if unsupported. */
export async function openVaultVideoStream(
  locator: string,
  master: AESEncryptionKey,
  id: string,
  extension: string,
): Promise<NativeVideoStream | null> {
  const file = new File(vaultDir(locator), "b", id);
  const masterRaw = await rawKeyBytes(master);
  assertLiveKeyBytes(masterRaw);
  return nativeOpenVideoStream(file.uri, masterRaw, id, extension);
}

export const closeVaultVideoStream = nativeCloseVideoStream;
export const closeAllVaultVideoStreams = nativeCloseAllVideoStreams;
export { cancelAllNativeOperations };

/** Lists bare filenames in `vaults/<locator>/<kind>` off the JS thread when native support exists. */
export async function listVaultSubdirNames(locator: string, kind: "b" | "t"): Promise<string[]> {
  const dir = new Directory(vaultDir(locator), kind);
  if (!dir.exists) return [];
  const native = await nativeListFileNames(dir.uri);
  if (native !== null) return native;
  return dir.list().map((entry) => entry.name);
}

/**
 * Every file in `dir` and its subfolders (`maxDepth` levels down), with its path inside `dir` and its size, read
 * off the JS thread in one native call per folder. Null on builds without that call.
 */
export async function listFilesWithSizes(dir: Directory, maxDepth: number): Promise<{ path: string; size: number }[] | null> {
  const files: { path: string; size: number }[] = [];
  const walk = async (folder: Directory, prefix: string, depth: number): Promise<boolean> => {
    const listed = await nativeListFileSizes(folder.uri);
    if (!listed) return false;
    listed.names.forEach((name, i) => files.push({ path: prefix ? `${prefix}/${name}` : name, size: listed.sizes[i] ?? 0 }));
    if (depth >= maxDepth) return true;
    for (const sub of listed.dirs) {
      if (!(await walk(new Directory(folder, sub), prefix ? `${prefix}/${sub}` : sub, depth + 1))) return false;
    }
    return true;
  };
  return (await walk(dir, "", 0)) ? files : null;
}

/** Writes the thumbnail sealed with the item's own key, with that key (wrapped) in front, atomically. */
export async function writeThumbnail(locator: string, itemKey: ItemKey, id: string, jpeg: Uint8Array) {
  const file = new File(ensure(new Directory(ensureVaultDir(locator), "t")), id);
  const sealed = await seal(jpeg, itemKey.key, `thumb:${id}`);
  await writeBytesAtomic(file, concat(new Uint8Array(THUMB_MAGIC), u32(itemKey.wrapped.length), itemKey.wrapped, sealed));
}

/**
 * Decrypts an item's thumbnail JPEG. Once `signal` is aborted, the master key isn't used again: the read stops with
 * CancelledError at its next step (a key read after the caller's vault closed would cache that key's bytes again).
 */
export async function readThumbnail(locator: string, master: AESEncryptionKey, id: string, signal?: AbortSignal): Promise<Uint8Array | null> {
  const file = new File(vaultDir(locator), "t", id);
  if (!file.exists) return null;
  const bytes = await file.bytes();
  if (signal?.aborted) throw new CancelledError();
  if (startsWith(bytes, THUMB_MAGIC)) {
    try {
      // slice() copies, so the native side never gets a view with an offset into a larger buffer.
      const length = readU32(bytes.slice(4, 8));
      const key = await unwrapItemKey(bytes.slice(8, 8 + length), master, id);
      try {
        return await open(bytes.slice(8 + length), key, `thumb:${id}`);
      } finally {
        forgetKeyBytes?.(key);
      }
    } catch (error) {
      // Stopped by a lock: don't read the master key again after it.
      if (isKeyForgottenError(error)) throw error;
      if (signal?.aborted) throw new CancelledError();
      // A thumbnail from before per-item keys whose random nonce happens to start with "CPT2".
    }
  }
  return open(bytes, master, `thumb:${id}`);
}

export function deleteItemFiles(locator: string, id: string) {
  for (const file of [new File(vaultDir(locator), "b", id), new File(vaultDir(locator), "t", id)]) {
    if (file.exists) file.delete();
  }
}

// --- emergency passcodes and wipes ---------------------------------------------------------------

/**
 * An emergency (duress) passcode's folder: key.json wraps the master key of the vault it opens (with the
 * "duress-master-key" label), and index.enc holds `duress.vault` plus random padding matching a new real
 * vault's index size (with its sealed 12-word recovery phrase), sealed with `duressRecordKey(master)`.
 * Written index first, so a folder cut off before its key.json is never opened as a vault.
 */
export async function writeDuressRecord(locator: string, recordKey: AESEncryptionKey, vault: string) {
  // 90..126 random bytes (180..252 hex chars) → sealed index.enc is ~302..374 bytes, matching a fresh empty vault.
  const padBytes = 90 + (getRandomBytes(1)[0] % 37);
  const pad = bytesToHex(getRandomBytes(padBytes));
  await writeIndex(locator, recordKey, { v: 1, items: [], folders: [], duress: { vault }, pad } as StoredIndex<never, never>);
}

/**
 * The vault folder an emergency passcode's record names, or null if this folder isn't one sealed with `recordKey`.
 * Throws KeyForgottenError if a lock wiped the key bytes while they were being read (no answer either way).
 */
export async function readDuressRecord(locator: string, recordKey: AESEncryptionKey): Promise<string | null> {
  if (!new File(vaultDir(locator), "index.enc").exists) return null;
  try {
    const record = (await readIndex<never, never>(locator, recordKey)) as { duress?: { vault?: unknown } };
    return typeof record.duress?.vault === "string" ? record.duress.vault : null;
  } catch (error) {
    if (isKeyForgottenError(error)) throw error;
    return null;
  }
}

/** Every folder with a key, by name: vaults and emergency passcodes alike. */
export function vaultLocators() {
  return vaultKeyFiles().map((file) => file.parentDirectory.name);
}

/**
 * Every vault gets a recovery file, so an emergency passcode's folder gets one too, or it would stand out
 * as the folder no recovery file names. Its wrap is random bytes the length of a real one (AES-GCM output
 * looks random), under a random name no phrase derives.
 */
export async function writeDecoyRecoveryPointer(vaultLocator: string) {
  const file = new File(ensureRoot(recoveryRoot()), `${bytesToHex(getRandomBytes(16))}.json`);
  // A wrapped master key: 12-byte nonce, 32-byte key, 16-byte tag.
  await file.write(JSON.stringify({ v: 1, kdf: 2, vault: vaultLocator, wrap: bytesToHex(getRandomBytes(60)) } satisfies RecoveryFile));
}

/** Deletes the recovery files that name this folder. */
export async function deleteRecoveryPointersTo(vaultLocator: string) {
  for (const { file, data } of await readJsonFiles<RecoveryFile>(recoveryFiles())) {
    if (data.vault === vaultLocator) file.delete();
  }
}

/**
 * Crypto-shredding: deletes the key.json of every folder not in `keep`, and every recovery file that doesn't
 * name one of them. Those were the only places the other vaults' master keys were stored (Face ID's copy is
 * the session's job), so their files can't be opened from this moment, even before they're deleted.
 * Quick (a few small files), and safe to run again if it was cut off.
 */
export async function shredVaultsExcept(keep: ReadonlySet<string>) {
  for (const keyFile of vaultKeyFiles()) {
    if (!keep.has(keyFile.parentDirectory.name)) keyFile.delete();
  }
  for (const file of recoveryFiles()) {
    let vault: unknown = null;
    try {
      vault = (JSON.parse(await file.text()) as RecoveryFile).vault;
    } catch {
      // Unreadable: it can't name a kept vault.
    }
    if (typeof vault !== "string" || !keep.has(vault)) file.delete();
  }
}

/** Removes one folder's key, so it's purged like any shredded folder. For turning an emergency passcode off. */
export function deleteVaultKey(locator: string) {
  const file = new File(vaultDir(locator), "key.json");
  if (file.exists) file.delete();
}

// Shredded folders waiting to be deleted, one file at a time, without holding up the app.
const purgeQueue: Directory[] = [];
let purging = false;

const nextTick = () => new Promise<void>((resolve) => setTimeout(resolve, 0));

async function deleteSlowly(dir: Directory) {
  let count = 0;
  const walk = async (folder: Directory) => {
    for (const entry of folder.list()) {
      if (entry instanceof Directory) await walk(entry);
      else entry.delete();
      if (++count % 16 === 0) await nextTick();
    }
    folder.delete();
  };
  await walk(dir);
}

/**
 * Deletes every folder under vaults/ that has no key.json (shredded by a wipe, or a turned-off emergency
 * passcode). Each is first renamed to a random name (shorter than a locator, so no passcode can land on it),
 * which frees its locator at once: a vault made later with the same passcode starts in a clean folder.
 * The files are then deleted in the background. Folders left by a cut-off purge are picked up at launch.
 */
export function purgeShreddedFolders() {
  const root = vaultsRoot();
  if (!root.exists) return;
  for (const entry of root.list()) {
    if (!(entry instanceof Directory) || new File(entry, "key.json").exists) continue;
    if (purgeQueue.some((queued) => queued.name === entry.name)) continue;
    const name = entry.name.length === 32 ? randomId() : entry.name;
    if (name !== entry.name) entry.rename(name);
    purgeQueue.push(new Directory(root, name));
  }
  if (purging) return;
  purging = true;
  void (async () => {
    try {
      while (purgeQueue.length) {
        const dir = purgeQueue[0];
        try {
          if (dir.exists) await deleteSlowly(dir);
        } catch {
          // Tried again at the next launch.
        }
        purgeQueue.shift();
      }
    } finally {
      purging = false;
    }
  })();
}

// --- housekeeping ---------------------------------------------------------------------------

/** Deletes every decrypted temporary copy. Called on lock and on launch. */
export function wipeTemp() {
  const dir = tempRoot();
  if (!dir.exists) return;
  try {
    dir.delete();
  } catch {
    try {
      for (const entry of dir.list()) {
        try {
          entry.delete();
        } catch {
          // Busy handle: retried on next lock or launch.
        }
      }
    } catch {
      // Directory unavailable; retried on next launch.
    }
  }
}

/** Dev reset: removes every vault and recovery pointer on this device. */
export function wipeEverything() {
  for (const dir of [vaultsRoot(), recoveryRoot(), tempRoot()]) {
    if (dir.exists) dir.delete();
  }
}

export function deleteTempFile(uri: string) {
  const file = new File(uri);
  if (file.exists) file.delete();
  // A named copy for sharing sits in a folder of its own; remove that too.
  const folder = file.parentDirectory;
  const trim = (u: string) => u.replace(/\/+$/, "");
  if (trim(folder.uri) !== trim(tempRoot().uri) && folder.uri.startsWith(tempRoot().uri) && folder.exists) folder.delete();
}

