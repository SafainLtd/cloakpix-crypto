import { requireOptionalNativeModule } from "expo";

type VaultNativeModule = {
  securityClock(): SecurityClock;
  argon2id(password: Uint8Array, salt: Uint8Array, iterations: number, memoryKiB: number, parallelism: number, length: number): Promise<Uint8Array>;
  hardwareKeyLevel(): Promise<HardwareKeyLevel | null>;
  hardwareKeyMix(input: Uint8Array): Promise<Uint8Array>;
  deleteHardwareKey(): Promise<void>;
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
