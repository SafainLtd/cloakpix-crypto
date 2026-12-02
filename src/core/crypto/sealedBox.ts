import { x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { AESEncryptionKey, getRandomBytes } from "expo-crypto";

import { open, seal } from "./keys";

/**
 * Sealing to a public key, for data written while no vault is open (the wrong-passcode photo). Anyone can seal
 * with the public key; only the holder of the private key (kept inside one vault's encrypted index) can open.
 *
 * Per message: a fresh X25519 key pair; shared = X25519(ephemeral, recipient); key = HKDF-SHA256(shared,
 * salt = ephemeral public ‖ recipient public, info = "cloakpix:sealed-box:v1:" + context, 32 bytes); then
 * AES-256-GCM (`seal`, with `context` as additional data). Output: ephemeral public key (32) ‖ nonce ‖ ciphertext ‖ tag.
 */
const INFO = "cloakpix:sealed-box:v1:";

export function newSealingKeyPair() {
  const privateKey = getRandomBytes(32);
  return { privateKey, publicKey: x25519.getPublicKey(privateKey) };
}

export function sealingPublicKey(privateKey: Uint8Array) {
  return x25519.getPublicKey(privateKey);
}

async function boxKey(shared: Uint8Array, ephemeralPublic: Uint8Array, recipientPublic: Uint8Array, context: string) {
  const bytes = hkdf(sha256, shared, concatBytes(ephemeralPublic, recipientPublic), utf8ToBytes(INFO + context), 32);
  shared.fill(0);
  const key = await AESEncryptionKey.import(bytes);
  bytes.fill(0);
  return key;
}

export async function sealToPublicKey(recipientPublic: Uint8Array, plaintext: Uint8Array, context: string) {
  const ephemeral = getRandomBytes(32);
  let key: Awaited<ReturnType<typeof boxKey>>;
  let ephemeralPublic: Uint8Array;
  try {
    ephemeralPublic = x25519.getPublicKey(ephemeral);
    key = await boxKey(x25519.getSharedSecret(ephemeral, recipientPublic), ephemeralPublic, recipientPublic, context);
  } finally {
    ephemeral.fill(0);
  }
  return concatBytes(ephemeralPublic, await seal(plaintext, key, context));
}

/** Throws if the key is wrong (sealed to someone else) or the data was changed. */
export async function openSealedBox(privateKey: Uint8Array, sealed: Uint8Array, context: string) {
  const ephemeralPublic = sealed.subarray(0, 32);
  const key = await boxKey(x25519.getSharedSecret(privateKey, ephemeralPublic), ephemeralPublic, x25519.getPublicKey(privateKey), context);
  return open(sealed.subarray(32), key, context);
}
