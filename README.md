# Cloakpix crypto

The encryption code from [Cloakpix](https://cloakpix.com), a photo and file vault for iPhone and Android.
A vault app asks you to trust it with your most private photos, so this code is public: you can check how
Cloakpix protects files instead of taking our word for it.

This is the part of the app that makes keys, encrypts files and uses the phone's security chip. The rest of
the app (screens, the unlock flow, purchases) isn't here. Files are copied unchanged from the app, at the
same paths, and each commit here names the app commit it came from.

## What's here

| Path | What it does |
| --- | --- |
| [`src/core/crypto/README.md`](src/core/crypto/README.md) | **Start here.** How the keys fit together, the KDF versions, and the known limits |
| [`src/core/crypto/keys.ts`](src/core/crypto/keys.ts) | Passcode → keys (Argon2id, then the security chip, then HKDF), AES-256-GCM, master and per-file keys |
| [`src/core/crypto/phrase.ts`](src/core/crypto/phrase.ts) | The twelve-word recovery phrase (nine-word phrases from older vaults still open) |
| [`src/core/crypto/backup.ts`](src/core/crypto/backup.ts) | The key that opens a backup file, from the recovery phrase alone |
| [`src/core/crypto/sealedBox.ts`](src/core/crypto/sealedBox.ts) | X-Wing (ML-KEM-768 + X25519, post-quantum hybrid) + HKDF-SHA256 + AES-256-GCM sealed boxes for wrong-passcode photos |
| [`src/core/crypto/sync.ts`](src/core/crypto/sync.ts) | Multi-device sync: sealed change batches (`CPXO`) and the X-Wing pairing offer |
| [`src/core/vault/store.ts`](src/core/vault/store.ts) | What's on disk: wrapped keys, the encrypted index, files sealed in 1 MB chunks, emergency passcodes and wipes |
| [`src/core/vault/backup.ts`](src/core/vault/backup.ts) | The backup file format, with a sealed manifest that catches any change |
| [`src/core/vault/sync.ts`](src/core/vault/sync.ts) | How synced changes merge, and the layout of the shared sync folder |
| [`modules/vault-native/ios/HardwareKey.swift`](modules/vault-native/ios/HardwareKey.swift) | The Secure Enclave key (iPhone) |
| [`modules/vault-native/android/src/main/java/expo/modules/vaultnative/HardwareKey.kt`](modules/vault-native/android/src/main/java/expo/modules/vaultnative/HardwareKey.kt) | The Keystore key: StrongBox, or the TEE (Android) |
| [`modules/vault-native/`](modules/vault-native/) | The rest of the native Expo module: Argon2id bindings, backup exclusion, monotonic timers and atomic file writes |
| [`modules/vault-native/cpp/argon2/`](modules/vault-native/cpp/argon2/) | The Argon2 reference C code from its authors (upstream commit `f57e61e`), under its own license |

## How it works, in short

- Every photo, video and file is encrypted on the phone with **AES-256-GCM**. Each gets its own random
  256-bit key, stored only wrapped by the vault's master key and bound to the item's id.
- Big files are sealed in **1 MB chunks**, each bound to its item, its position and whether it's the last
  chunk, so chunks can't be swapped, reordered or cut off.
- The vault's **master key** (random, 256 bits) is stored only wrapped. The key that wraps it comes from
  the passcode:
  1. **Argon2id** (128 MiB, 4 passes, 4 lanes), salted with a 32-byte secret kept in the Keychain /
     Keystore for this device only.
  2. The **phone's security chip**, with a key that can't be exported. On iPhone: P-256 ECDH in the
     Secure Enclave, against a point hashed from the Argon2id output. On Android: HMAC-SHA256 with a
     Keystore key in StrongBox, or the TEE on phones without it.
  3. **HKDF-SHA256** over both, giving the wrapping key and the name of the vault's folder.

  Without step 2, a guess can't be checked, so passcode guesses can only be made on the phone itself, even
  by someone with a full copy of its storage and the device secret.
- There's no list of vaults. A vault is found only by deriving its folder name from a passcode, which is
  what keeps a decoy vault deniable inside the app.
- A **recovery phrase** of twelve BIP-39 words (about 132 bits; nine words on older vaults) unwraps a second copy of the master key.
- **Backups are optional, one file per vault.** A backup opens on any phone with the recovery phrase alone
  (Argon2id over the phrase with a random salt, no device secret or chip), never with the passcode. Its
  files stay exactly as they were sealed on the phone, and a manifest sealed with the master key catches a
  file added, removed, swapped or cut short.

The same thing in plain English: [cloakpix.com/security](https://cloakpix.com/security/).

## Good to know

- **Not audited yet.** No independent firm has reviewed this code so far. When one does, the report will
  be linked here.
- **AI reviews.** AI models review this code, and every finding is checked by hand. The reports, with
  each model's score and what is still open, are in [`reviews/`](reviews/). Latest:
  [4 December 2026](reviews/2026-12-04-ai-review.md).
- **It builds inside the app only.** This is app source and an Expo native module, not a standalone
  library. It uses `expo-crypto` (the platform's AES-GCM), `@noble/hashes` (SHA-256, HKDF, and PBKDF2 for
  vaults from the first test builds), `@noble/post-quantum` and `@noble/curves` (X-Wing and X25519 sealed boxes), `@scure/bip39` (the word list) and Apple CryptoKit / Android Keystore.
- **Known limits** are listed at the end of [`src/core/crypto/README.md`](src/core/crypto/README.md).

## Report a security problem

See [SECURITY.md](SECURITY.md). Please don't open a public issue for a vulnerability.

## License

Copyright 2026 Safain Labs Ltd. Licensed under the [Apache License 2.0](LICENSE).

`modules/vault-native/cpp/argon2/` is the Argon2 reference code by Daniel Dinu, Dmitry Khovratovich,
Jean-Philippe Aumasson and Samuel Neves, under CC0 1.0 or Apache 2.0 at your option
(see [its LICENSE](modules/vault-native/cpp/argon2/LICENSE)).
