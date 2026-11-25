import { requireOptionalNativeModule } from "expo";

type VaultNativeModule = {
  argon2id(password: Uint8Array, salt: Uint8Array, iterations: number, memoryKiB: number, parallelism: number, length: number): Promise<Uint8Array>;
  hardwareKeyLevel(): Promise<HardwareKeyLevel | null>;
  hardwareKeyMix(input: Uint8Array): Promise<Uint8Array>;
  excludeFromBackup(uri: string): boolean;
  isExcludedFromBackup(uri: string): boolean;
};

/**
 * Where the phone keeps the key for the passcode's hardware step: the Secure Enclave (iPhone), StrongBox
 * or the TEE (Android), or "software" (the Simulator, emulators, Android phones without secure hardware).
 */
export type HardwareKeyLevel = "secure-enclave" | "strongbox" | "tee" | "software";

// Optional so the web bundle still loads; there's no native code (and no vault) on web.
const VaultNative = requireOptionalNativeModule<VaultNativeModule>("VaultNative");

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

/** iOS: keeps a file or folder (and everything in it) out of iCloud and computer backups. Android: no-op (allowBackup is off). */
export function excludeFromBackup(uri: string): boolean {
  return VaultNative?.excludeFromBackup(uri) ?? false;
}

export function isExcludedFromBackup(uri: string): boolean {
  return VaultNative?.isExcludedFromBackup(uri) ?? false;
}
