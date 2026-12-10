import { requireOptionalNativeModule, type SharedRefType } from "expo";

export type NativeImageRef = SharedRefType<"image">;
export type NativeVideoStream = { streamId: string; uri: string };
export type DeviceThermalAndPower = { lowPowerMode: boolean; thermalBlocked: boolean };

type VaultNativeModule = {
  securityClock(): SecurityClock;
  cancelOperation?(opId: string): void;
  cancelAllOperations?(): void;
  deviceThermalAndPower?(): DeviceThermalAndPower;
  argon2id(password: Uint8Array, salt: Uint8Array, iterations: number, memoryKiB: number, parallelism: number, length: number): Promise<Uint8Array>;
  hardwareKeyLevel(): Promise<HardwareKeyLevel | null>;
  hardwareKeyMix(input: Uint8Array): Promise<Uint8Array>;
  deleteHardwareKey(): Promise<void>;
  sealBytes?(plaintext: Uint8Array, key: Uint8Array, context: string): Promise<Uint8Array>;
  openBytes?(combined: Uint8Array, key: Uint8Array, context: string): Promise<Uint8Array>;
  encryptFile?(
    sourceUri: string,
    destUri: string,
    masterKey: Uint8Array,
    itemId: string,
    itemKey: Uint8Array | null,
    wrappedKey: Uint8Array | null,
    opId: string | null,
  ): Promise<number>;
  decryptFile?(sourceUri: string, destUri: string, masterKey: Uint8Array, itemId: string, opId: string | null): Promise<void>;
  decryptFileBackground?(sourceUri: string, destUri: string, masterKey: Uint8Array, itemId: string, opId: string | null): Promise<void>;
  checkFile?(sourceUri: string, masterKey: Uint8Array, itemId: string, plainSize: number, full: boolean, opId: string | null): Promise<boolean>;
  createEncryptedThumbnail?(
    sourceUri: string,
    destUri: string,
    masterKey: Uint8Array,
    itemId: string,
    itemKey: Uint8Array,
    wrappedKey: Uint8Array,
    maxShortSide: number,
    quality: number,
  ): Promise<boolean>;
  decryptThumbnailImage?(sourceUri: string, masterKey: Uint8Array, itemId: string): Promise<NativeImageRef | null>;
  decryptThumbnailImageSized?(sourceUri: string, masterKey: Uint8Array, itemId: string, maxShortSide: number): Promise<NativeImageRef | null>;
  openVideoStream?(sourceUri: string, masterKey: Uint8Array, itemId: string, ext: string): Promise<NativeVideoStream | null>;
  closeVideoStream?(streamId: string): void;
  closeAllVideoStreams?(): void;
  listFileNames?(dirUri: string): Promise<string[]>;
  listFileSizes?(dirUri: string): Promise<FolderListing>;
  writeFileAtomic(uri: string, data: Uint8Array): Promise<void>;
  excludeFromBackup(uri: string): boolean;
  isExcludedFromBackup(uri: string): boolean;
  protectFileComplete?(uri: string): boolean;
  imageHasLocation(uri: string): Promise<boolean>;
  videoHasLocation(uri: string): Promise<boolean>;
  removeImageLocation(uri: string): Promise<boolean>;
};

/**
 * Where the phone keeps the key for the passcode's hardware step: the Secure Enclave (iPhone), StrongBox
 * or the TEE (Android), or "software" (the Simulator, emulators, Android phones without secure hardware).
 */
export type HardwareKeyLevel = "secure-enclave" | "strongbox" | "tee" | "software";

// Optional so the web bundle still loads; there's no native code (and no vault) on web.
const VaultNative = requireOptionalNativeModule<VaultNativeModule>("VaultNative");

/** Native elapsed time including sleep, paired with an OS boot identifier. Never sent off-device. */
export type SecurityClock = { uptimeMs: number; bootId: string };
const runtimeBootId = `runtime-${Math.random().toString(36).slice(2)}`;

export function securityClock(): SecurityClock {
  if (VaultNative?.securityClock) return VaultNative.securityClock();
  // Web / an older development binary: process-local monotonic time. Persisted waits rearm on
  // every new JS runtime, so missing native support cannot turn a date change into a bypass.
  return { uptimeMs: globalThis.performance?.now() ?? 0, bootId: runtimeBootId };
}

/** Cancels an in-flight native encryptFile / decryptFile operation between chunks. */
export function cancelNativeOperation(opId: string): void {
  VaultNative?.cancelOperation?.(opId);
}

/** Cancels all in-flight native file encrypt/decrypt operations (called on vault lock/erase). */
export function cancelAllNativeOperations(): void {
  VaultNative?.cancelAllOperations?.();
}

/** Reports whether the device is currently in Low Power Mode or under heavy thermal throttling. */
export function deviceThermalAndPower(): DeviceThermalAndPower {
  try {
    return VaultNative?.deviceThermalAndPower?.() ?? { lowPowerMode: false, thermalBlocked: false };
  } catch {
    return { lowPowerMode: false, thermalBlocked: false };
  }
}

export type Argon2Params = { iterations: number; memoryKiB: number; parallelism: number; length: number };

/** Argon2id (RFC 9106, version 0x13), run natively off the JS thread. Throws where the module isn't built in. */
export function argon2id(password: Uint8Array, salt: Uint8Array, p: Argon2Params): Promise<Uint8Array> {
  if (!VaultNative) throw new Error("Argon2id isn't available on this platform.");
  return VaultNative.argon2id(password, salt, p.iterations, p.memoryKiB, p.parallelism, p.length);
}

/** Where this phone's hardware key lives (made on first use on Android), or null if there's none (web). */
export async function hardwareKeyLevel(): Promise<HardwareKeyLevel | null> {
  return VaultNative ? VaultNative.hardwareKeyLevel() : null;
}

/**
 * 32 bytes that only this phone's hardware key can work out from `input` (at least 32 bytes). The key
 * is made on first use and never leaves the Secure Enclave / Keystore. Throws where there's no key.
 */
export function hardwareKeyMix(input: Uint8Array): Promise<Uint8Array> {
  if (!VaultNative) throw new Error("There's no hardware key on this platform.");
  return VaultNative.hardwareKeyMix(input);
}

/** Deletes the phone's hardware key on full erase so prior derivations can never be recomputed. */
export async function deleteHardwareKey(): Promise<void> {
  if (VaultNative?.deleteHardwareKey) await VaultNative.deleteHardwareKey();
}

/** Native AES-256-GCM seal on the interactive queue (off Expo's shared serial queue), or null if unavailable. */
export async function nativeSealBytes(plaintext: Uint8Array, key: Uint8Array, context: string): Promise<Uint8Array | null> {
  if (!VaultNative?.sealBytes) return null;
  return VaultNative.sealBytes(plaintext, key, context);
}

/** Native AES-256-GCM open on the interactive queue (off Expo's shared serial queue), or null if unavailable. */
export async function nativeOpenBytes(combined: Uint8Array, key: Uint8Array, context: string): Promise<Uint8Array | null> {
  if (!VaultNative?.openBytes) return null;
  return VaultNative.openBytes(combined, key, context);
}

/**
 * Native chunked CPX2 file encryption on the background worker pool. Returns the plaintext bytes it read and sealed
 * (it rejects "Source ended early" if the source holds fewer than its size said), or null if unavailable.
 */
export async function nativeEncryptFile(
  sourceUri: string,
  destUri: string,
  masterKey: Uint8Array,
  itemId: string,
  itemKey: Uint8Array | null,
  wrappedKey: Uint8Array | null,
  opId: string | null = null,
): Promise<number | null> {
  if (!VaultNative?.encryptFile) return null;
  return VaultNative.encryptFile(sourceUri, destUri, masterKey, itemId, itemKey, wrappedKey, opId);
}

/** Native chunked CPX2/CPX1 file decryption on the interactive (default) or background queue. Returns true if handled natively. */
export async function nativeDecryptFile(
  sourceUri: string,
  destUri: string,
  masterKey: Uint8Array,
  itemId: string,
  opId: string | null = null,
  background = false,
): Promise<boolean> {
  const fn = background ? VaultNative?.decryptFileBackground : VaultNative?.decryptFile;
  if (!fn) return false;
  await fn(sourceUri, destUri, masterKey, itemId, opId);
  return true;
}

/**
 * Reads an item's CPX2 file back natively without writing anything: its wrapped key must open for `itemId`, its
 * length must match `plainSize` bytes in 1 MB chunks, and every chunk (`full`) or the first and last must open.
 * Resolves true when it does; rejects when it doesn't. Null where the call isn't built in.
 */
export async function nativeCheckFile(
  sourceUri: string,
  masterKey: Uint8Array,
  itemId: string,
  plainSize: number,
  full: boolean,
  opId: string | null = null,
): Promise<boolean | null> {
  if (!VaultNative?.checkFile) return null;
  return VaultNative.checkFile(sourceUri, masterKey, itemId, plainSize, full, opId);
}

/** Generates and encrypts a CPT2 thumbnail entirely in memory without writing a plaintext JPEG to disk. */
export async function nativeCreateEncryptedThumbnail(
  sourceUri: string,
  destUri: string,
  masterKey: Uint8Array,
  itemId: string,
  itemKey: Uint8Array,
  wrappedKey: Uint8Array,
  maxShortSide: number,
  quality: number,
): Promise<boolean | null> {
  if (!VaultNative?.createEncryptedThumbnail) return null;
  return VaultNative.createEncryptedThumbnail(sourceUri, destUri, masterKey, itemId, itemKey, wrappedKey, maxShortSide, quality);
}

/**
 * The largest short side passed to the sized decode. Stored thumbnails are far smaller, and anything at or above their
 * size decodes as stored, so this changes nothing for real sizes. It keeps absurd values out of the native Int: Swift
 * traps (ends the app) converting a number above Int.max.
 */
const MAX_THUMBNAIL_SHORT_SIDE = 16384;

/**
 * Decrypts a CPT2/CPT1 thumbnail directly into a native image SharedRef (UIImage / Bitmap) for expo-image. With
 * `maxShortSide` (pixels), it's decoded with its short side at that size (iOS: or one pixel over) when the stored image
 * is bigger and the build has the sized decode (ImageIO downsampling on iOS, inSampleSize and a scale on Android);
 * otherwise as stored. Sizes are rounded up to whole pixels and capped at MAX_THUMBNAIL_SHORT_SIDE. Undefined where
 * native decoding isn't available.
 */
export async function nativeDecryptThumbnailImage(
  sourceUri: string,
  masterKey: Uint8Array,
  itemId: string,
  maxShortSide?: number,
): Promise<NativeImageRef | null | undefined> {
  const side =
    maxShortSide !== undefined && Number.isFinite(maxShortSide) && maxShortSide > 0
      ? Math.min(Math.ceil(maxShortSide), MAX_THUMBNAIL_SHORT_SIDE)
      : 0;
  if (side > 0 && typeof VaultNative?.decryptThumbnailImageSized === "function") {
    return VaultNative.decryptThumbnailImageSized(sourceUri, masterKey, itemId, side);
  }
  if (!VaultNative?.decryptThumbnailImage) return undefined;
  // Never a fourth argument: Expo rejects calls with more arguments than the native function takes.
  return VaultNative.decryptThumbnailImage(sourceUri, masterKey, itemId);
}

/**
 * True when this build can decode a thumbnail at a requested short side (decryptThumbnailImageSized). Without it,
 * nativeDecryptThumbnailImage decodes thumbnails as stored whatever size is asked for.
 */
export function canDecodeThumbnailsAtSize(): boolean {
  return typeof VaultNative?.decryptThumbnailImageSized === "function";
}

/** Opens a zero-disk random-access streaming video reader for an encrypted CPX2/CPX1 file. */
export async function nativeOpenVideoStream(
  sourceUri: string,
  masterKey: Uint8Array,
  itemId: string,
  ext: string,
): Promise<NativeVideoStream | null> {
  if (!VaultNative?.openVideoStream) return null;
  return VaultNative.openVideoStream(sourceUri, masterKey, itemId, ext);
}

/** Closes one active video stream and zeroes its cached chunks. */
export function nativeCloseVideoStream(streamId: string): void {
  VaultNative?.closeVideoStream?.(streamId);
}

/** Closes all active video streams (called on vault lock, switch, or erase). */
export function nativeCloseAllVideoStreams(): void {
  VaultNative?.closeAllVideoStreams?.();
}

/** Lists bare file names in a directory on the background worker queue, or null if unavailable. */
export async function nativeListFileNames(dirUri: string): Promise<string[] | null> {
  if (!VaultNative?.listFileNames) return null;
  return VaultNative.listFileNames(dirUri);
}

/** A folder's files (`names`, with `sizes` in bytes in the same order) and subfolders (`dirs`). */
export type FolderListing = { names: string[]; sizes: number[]; dirs: string[] };

/** Lists a folder's files with their sizes off the JS thread; null on builds without it. */
export async function nativeListFileSizes(dirUri: string): Promise<FolderListing | null> {
  if (!VaultNative?.listFileSizes) return null;
  return VaultNative.listFileSizes(dirUri);
}

/** Writes a file via a sibling temporary file + fsync + atomic rename when native support is present. */
export async function writeFileAtomic(uri: string, data: Uint8Array): Promise<boolean> {
  if (!VaultNative?.writeFileAtomic) return false;
  await VaultNative.writeFileAtomic(uri, data);
  return true;
}

/** iOS: keeps a file or folder (and everything in it) out of iCloud and computer backups. Android: no-op (allowBackup is off). */
export function excludeFromBackup(uri: string): boolean {
  return VaultNative?.excludeFromBackup(uri) ?? false;
}

export function isExcludedFromBackup(uri: string): boolean {
  return VaultNative?.isExcludedFromBackup(uri) ?? false;
}

/** iOS: applies NSFileProtectionComplete so decrypted temp files are unreadable whenever the phone is locked. */
export function protectFileComplete(uri: string): boolean {
  try {
    return VaultNative?.protectFileComplete?.(uri) ?? false;
  } catch {
    return false;
  }
}

/**
 * Reads a photo or video back with the platform's own readers (ImageIO / AVFoundation on iOS,
 * ExifInterface / MediaMetadataRetriever on Android) and says whether it still has location.
 * null where there's no native module (web).
 */
export async function nativeHasLocation(uri: string, kind: "photo" | "video"): Promise<boolean | null> {
  if (!VaultNative) return null;
  return kind === "photo" ? VaultNative.imageHasLocation(uri) : VaultNative.videoHasLocation(uri);
}

/**
 * iOS: rewrites a photo's metadata without location through ImageIO, copying the compressed image
 * data as it is. Resolves true if it replaced the file. Android and web: always false.
 */
export async function rewriteImageWithoutLocation(uri: string): Promise<boolean> {
  return VaultNative ? VaultNative.removeImageLocation(uri) : false;
}
