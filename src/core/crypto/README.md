# Encryption layer

`keys.ts` (key derivation and AES-GCM), `phrase.ts` (recovery words), `backup.ts` (the backup key),
`sealedBox.ts` (X-Wing post-quantum sealed boxes), `sync.ts` (sync envelopes and pairing offers),
`../vault/store.ts` (files on disk), `../vault/backup.ts` (backup files) and `../vault/sync.ts` (sync CRDT).
Argon2id, the hardware key, bulk AES-256-GCM file/thumbnail crypto, zero-disk streaming video playback,
backup exclusion, monotonic timers and atomic writes are native, in the local Expo module `modules/vault-native`.
Screens never import these directly; they go through `src/features/vault/*`.

**Open source.** This folder, `src/core/vault/store.ts`, `src/core/vault/backup.ts`, `src/core/vault/sync.ts` and `modules/vault-native`
are published under Apache-2.0 at [github.com/SafainLtd/cloakpix-crypto](https://github.com/SafainLtd/cloakpix-crypto),
at the same paths. After changing any of them, commit on main and run `scripts/publish-crypto.sh` from the app
repo (the public repo's README, SECURITY and LICENSE live in `oss/cloakpix-crypto/`). Nothing else is
published, so keep this README to how the encryption works: business notes go in `docs/`.

## How it works

1. **Device secret.** 32 random bytes created on first use and kept in the iOS Keychain / Android
   Keystore with `WHEN_UNLOCKED_THIS_DEVICE_ONLY`. It never leaves the phone, so a copy of the app's
   files can't be attacked anywhere else.
2. **Passcode → keys (KDF v3).**
   - **Argon2id** (RFC 9106, version 0x13) with 128 MiB of memory, 4 passes and 4 lanes, salted with the
     device secret + `cloakpix:passcode:v2`, gives 64 bytes `A`. It runs natively (`modules/vault-native/cpp/argon2`,
     based on upstream commit `f57e61e`, with an ARM64 NEON fast path in `ref.c` gated by `__aarch64__` and
     `!ARGON2_FORCE_REF`), one thread per lane. Its output is bit-identical to the reference C code and
     `@noble/hashes`' argon2id.
   - **Hardware key** (`hardwareKeyMix`): `A` goes through a key that never leaves the phone's security
     chip, giving 32 bytes `H`. iOS: a P-256 key in the Secure Enclave (CryptoKit, created with
     `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` + `.privateKeyUsage`, so it works only while the phone
     is unlocked); `H` = ECDH x-coordinate of the key × `HashToPoint(A)` (try-and-increment on SHA-256,
     16 candidates a round, `modules/vault-native/ios/HardwareKey.swift`). The point must come from a
     hash: with a point of known discrete log `s`, `s × publicKey` would give the same answer without the
     chip. Android: an HMAC-SHA256 Keystore key, in StrongBox where the phone has it and the TEE
     otherwise (`HardwareKey.kt`); `H` = HMAC(key, `A`). About 12 ms in the Secure Enclave.
   - **HKDF-SHA256**(`A ‖ H`, salt `cloakpix:passcode:v3`, info `wrap-key+locator`) gives 64 bytes: a
     256-bit key that wraps the vault's master key, and a **locator** that names the vault's folder.

   This is 2HashDH: without the chip's answer, neither the key nor the locator can be computed, so every
   guess has to run on this phone, even for someone with a copy of its storage and the device secret.
   There is no list of vaults: the app finds a vault only by deriving its locator from a passcode, which
   is what makes a decoy vault deniable inside the app. The locator is as costly to test as the key, so
   it gives no shortcut. The Simulator has no Secure Enclave; there the key is a software P-256 key in
   the Keychain, only so the same code runs. Emulators use Keystore's software key.
3. **Master key.** Each vault has a random 256-bit master key, stored only wrapped (AES-256-GCM) by the
   passcode key in `vaults/<locator>/key.json`, and by the recovery key in `recovery/<locator>.json`.
4. **Everything encrypted with AES-256-GCM** natively in `modules/vault-native` (CryptoKit on iOS, JCA
   `AES/GCM/NoPadding` on Android; falls back to `expo-crypto` where the native module isn't present). The master
   key seals the index of items and folders (`index.enc`), device-local settings (`local.enc`), on-device search
   metadata (`search.enc`), sync replica state (`sync.enc`), and any held item ids (`held.enc`, deleted when empty
   and copied into backups). Every item gets its **own random 256-bit key**, stored
   only wrapped by the master key (bound to the item's id) at the start of its content file and its thumbnail
   file. That key seals the thumbnail (generated and decrypted directly in memory on the native worker pools) and
   the item's contents in 1 MB chunks. Each chunk is bound to its item, position and "last chunk" flag as
   additional data, so chunks can't be swapped, reordered or cut off. Files written before per-item keys (`CPX1`,
   sealed with the master key) are still read. Before a photo-library original is deleted after an import, its item
   is read back without writing anything (`checkFile`, `checkItemFile` in `store.ts`): its key must unwrap for that
   item's id, the file must be exactly as long as the item's size gives, and its chunks must open (every chunk up to
   50 MB, else the first and last). Recovering held files reads only chunk 0 in memory (`readItemHead` in `store.ts`)
   to inspect file signatures and compute plaintext size without writing anything to disk, zeroing the buffer and
   forgetting the unwrapped key before returning.
5. **Recovery phrase.** Twelve words from the BIP-39 English list (~132 bits; vaults created earlier use
   nine words, ~99 bits, and still open), run through Argon2id with the device secret
   (`cloakpix:recovery:v2`, no hardware key), unwrap the master key. Leaving the chip out means the phrase
   still opens the vault if the hardware key is ever lost. Recovering moves the vault to the new passcode's
   locator. New vaults also save the words inside `index.enc`, sealed with the master key and the
   `recovery-phrase` context. Settings requires passcode re-entry to show them again; displayed words are
   cleared on lock and screen exit. Older vaults without this field still need their written copy.
6. **Changing the passcode** (`changePasscode` in `features/vault/session.ts`): the current passcode is
   checked (wrong tries count toward the lockout). Then the vault's recovery file is pointed at the new
   locator (its wrap and `kdf` are left as they are), the folder is renamed to it, and the master key is
   wrapped with the new passcode's key. Nothing is re-encrypted. Until the rename the old passcode still
   opens the vault; after it, the recovery phrase does (a recovery file naming a missing folder is
   resolved by master key, as below). Face ID needs no change: it holds the master key, and a saved
   folder name that's out of date is resolved the same way.
7. **Face ID / fingerprint.** Turning it on stores that vault's master key in a Keychain / Keystore item
   that needs a biometric check to read (`requireAuthentication`). Other vaults are never stored there.
   A folder hint (`cloakpix.biometric-locator.v1`, sealed with `biometricHintKey(master)`) is kept alongside
   the switch so passcode changes avoid scanning other vaults without revealing which folder Face ID belongs
   to before Face ID succeeds. Unlocking opens the vault whose `index.enc` that key opens, trying the
   decrypted folder hint first. The hint alone isn't trusted: it goes out of date when the vault moves, and
   another vault can take the old folder (one made with the old passcode). If no vault opens with the key,
   Face ID is turned off.
8. **Lockout** (failed attempts and the wait) is kept in secure storage, so restarting the app doesn't reset it.
   "Erase after 10 wrong passcodes" and emergency passcodes build on it: see the section below.
9. **Decrypted copies & streaming video.** Encrypted videos stream directly from their 1 MB chunks in memory
   via `modules/vault-native` (`AVAssetResourceLoaderDelegate` on iOS, `ContentProvider` on Android), writing
   zero plaintext to disk (falling back to `Caches/open/` only where streaming isn't available). Full-size
   photo viewing and exported copies live in `Caches/open/` and are deleted on lock, when the viewer or share
   sheet closes, and on launch; locking also cancels any in-flight native file decrypt/encrypt operations and
   zeroes the raw key bytes cached for native crypto (`forgetAllKeyBytes` in `keys.ts`). A read of a key's bytes
   still in flight when the vault locks is zeroed when it returns and its work stops, so no key read before a lock
   is cached after it. An import a lock cuts short keeps no key either: it's matched to its vault again by
   `vaultMatchTag(master)` (HKDF, `vault-match-tag`, 128 bits), held in memory only, so it carries on only in the
   vault it came from. On iOS, `Caches/open/`, its subfolders and every decrypted file carry `NSFileProtectionComplete`
   (`protectFileComplete` in `modules/vault-native`), so a copy left by a crash is unreadable while the phone
   is locked. An exported copy keeps the item's name, in a folder of its own. Before it's shared, its location
   is removed in place (unless Remove location when sharing is off); the iOS ImageIO fallback writes its
   temporary file next to the copy, in the same folder, so it's deleted with it. The vault's encrypted copy
   keeps its location.
10. **Vaults stay out of OS backups.** iOS: `vaults/`, `recovery/` and `intruder/` carry `NSURLIsExcludedFromBackupKey` (set
   when they're created and again on every launch), so they stay out of iCloud and computer backups. Android:
   `allowBackup: false` and Android 12+ data-extraction rules exclude every app-storage domain from
   cloud backup and device transfer. The files couldn't be opened from an OS backup anyway (the device secret is
   `THIS_DEVICE_ONLY`); leaving them out saves iCloud space and keeps a restored phone from showing a vault no
   passcode opens. The only way a vault leaves the phone is the optional backup below.

## Backups (optional, per vault)

Settings → Backup makes one file per vault that opens on any phone with the vault's **recovery phrase alone**.
Off until the person turns it on. Code: `backup.ts` (key), `../vault/backup.ts` (file format),
`src/features/vault/backup.ts` (turning on, making, restoring).

- **Phrase only, never the passcode.** A 6-digit passcode has a million values; anything it opened offline would
  be cracked in minutes. So the passcode path (chip, device secret) stays phone-only, and the backup key is
  Argon2id over the twelve words (or nine on older vaults) (128 MiB, 4 passes, 4 lanes, 32 bytes), salted with
  16 random bytes kept in the backup + `cloakpix:backup:v1`, with **no device secret and no hardware key**.
  ~132 bits (99 bits on older vaults) can't be guessed even offline. That key wraps the master key
  (AES-256-GCM, context `backup-master-key`).
- **Trade-off, stated in the app:** anyone with the backup file *and* the recovery phrase can open it without
  the phone.
- **Turning it on** asks for the phrase. It's checked by unwrapping this vault's recovery file (`recovery/…json`,
  v1 files too) and comparing the master key with the open vault's, so another vault's phrase gets the same
  "doesn't match" as a typo. Then a fresh salt is drawn and the phrase-wrapped master key is saved in
  `vaults/<locator>/backup.enc`, sealed with the master key (context `backup-settings`), with the last backup
  date. Later backups reuse it and don't ask for the phrase. Turning backups off deletes `backup.enc`. The
  setting lives inside the vault, so a decoy shows nothing about other vaults.
- **The file** (`backup-YYYY-MM-DD.bak`, a neutral name: no vault count, nothing about decoys). Little-endian:
  `CPXB`, u32 + ASCII JSON header `{ v: 1, created, kdf, salt, wrap }`, then every file in the vault's folder
  except `key.json` and `backup.enc` (u16 + path, u64 size, the bytes exactly as on disk: they're already
  sealed with per-item keys and the master key, so nothing is encrypted again), u16 0, then a manifest sealed
  with the master key (context `backup-manifest`) listing each path, size and hash (SHA-256 over the native
  SHA-256 of each 1 MB chunk). Files are streamed in 1 MB chunks both ways; videos never sit in memory whole.
  The format is the same on iPhone and Android.
- **Saving (manual and automatic).** For a manual backup without a folder set, a single-file v1 `.bak`
  archive is written to `Caches/open/` (deleted on lock and on launch), shared with the system share sheet
  (Save to Files / iCloud Drive / Google Drive / AirDrop / a computer) inside `withAutoLockPaused`, then
  deleted. The vault must still be open when the sheet closes (`isVaultOpen()`); writing stops if it locks.
  The share sheet doesn't report whether the file was saved, so the date is recorded when it closes. For
  automatic folder backups, the person picks a folder (iCloud Drive, Files, Google Drive, or a folder on
  the device); Cloakpix keeps a security-scoped bookmark (iOS) or persisted SAF tree URI (Android) inside
  `local.enc`, and maintains one incremental v2 backup folder (`backup-<tag>/`) per vault: `header.json`,
  sealed `manifest.enc`, immutable blobs under `files/b/` and `files/t/`, and hash-versioned metadata under
  `files/meta/`. Immutable blobs are uploaded before metadata and `manifest.enc` is swapped atomically last,
  so an interrupted backup leaves the previous committed backup intact and restorable.
- **Restoring** ("Restore from a backup" on the welcome and recover screens): pick a v1 `.bak` file or a v2
  backup folder, type the phrase, set a new 6-digit passcode. The header's KDF parameters are bounds-checked
  first (a file can't ask for gigabytes of memory). The phrase unwraps the master key; a vault this key
  already opens on this phone is refused (it would give two vaults one phrase). The files are unpacked into
  a temporary folder and checked against the manifest and the index before anything is put in place (for v2
  folder backups, `index.enc` and `manifest.enc` are strict while individual missing or damaged media blobs
  are skipped rather than failing the whole restore). Then this phone's recovery file is written for the
  same phrase (v2, this phone's device secret), `key.json` is written with the new passcode's key (current
  KDF, v3) inside the unpacked folder, and the folder moves into `vaults/<locator>` in one step. Backups
  stay on for the restored vault. Free-plan limits don't apply (they only stop adding).
- **Wipes don't reach backup files.** The emergency passcode and "Erase after 10 wrong passcodes" shred the
  vaults on this phone; a backup file saved elsewhere still opens with its recovery phrase. An emergency
  passcode's folder never opens with a restored master key (its index is sealed with a derived key), so it
  isn't mistaken for the vault being restored.

## Emergency passcode and erasing

Code: `src/features/vault/duress.ts` (emergency passcode), `src/features/vault/wipe.ts` (wiping, crash-safe),
`src/features/security/eraseAfterFailures.ts` (the setting), and the hooks in `unlock` / `countFailedAttempt`
(`src/features/vault/session.ts`). Shredding and purging are in `../vault/store.ts`.

### Emergency (duress) passcode — Pro

Set from inside a vault (Settings → Passcode & unlock → Emergency passcode). Typed on the lock screen, it opens
that vault and destroys every other vault on the phone.

- **Stored like a vault.** The passcode is derived like any other (KDF v3), giving a locator and a wrap key.
  `vaults/<its locator>/key.json` wraps the master key of the vault it opens with its own AES-GCM additional
  data label (`duress-master-key`, instead of `master-key`), so `key.json` itself cryptographically identifies
  the folder as an emergency passcode without any plaintext flag. `index.enc` holds an empty index plus
  `duress.vault` (that vault's folder when it was set) and random padding sized to match a new real vault's
  index (~302–374 bytes sealed), sealed with `duressRecordKey(master)` (HKDF of the master key,
  `cloakpix:vault-subkey:v1` / `duress-record`), not with the master key. A decoy recovery file (random name,
  random 60-byte wrap, `vault` = the folder) is written next to it, because every real vault has a recovery
  file and a folder that none names would stand out.
- **Found the same way as any passcode.** `unlock` derives the locator and unwraps `key.json`: normal vaults
  unwrap with `master-key`, emergency passcodes with `duress-master-key`. Because the label lives inside
  `key.json`'s authenticated encryption — and `readIndex` throws if `index.enc` is missing — deleting or
  swapping `index.enc` cannot turn an emergency passcode into an empty vault or skip the wipe. Legacy emergency
  passcodes written before `duress-master-key` still work via the `duressRecordKey` fallback and are upgraded
  in place on use. There's no list, flag or setting that says one exists.
- **What happens.** The vault it opens is found by its master key (`findVaultByMasterKey`, the saved folder
  first), so it still works after that vault's passcode changes or it's recovered with its phrase. Then
  `wipeVaults` keeps that vault and the emergency passcode's folder, and destroys the rest (below). The vault
  opens like any unlock: same screen, no extra prompt or message, the lockout count cleared. The extra work
  is a failed and a successful decrypt of two small indexes and a few file deletes, next to Argon2id's
  0.5–1 s, so the timing is close to a normal unlock. The emergency passcode keeps working afterwards.
- **Face ID.** The Face ID switch (`cloakpix.biometrics.v1`) now holds `biometricTag(master)` of the vault it
  opens (HKDF, `face-id-tag`) instead of `"1"`, so a wipe can tell whether Face ID belongs to the kept vault
  without a biometric check. If it does, it stays on; otherwise (or with a switch set before this change)
  Face ID's copy of the master key is deleted and Face ID is off.
- **Setting, changing, turning off.** Each needs the open vault's master key, not the emergency passcode: the
  vault finds its own emergency passcode's folder by trying `duressRecordKey(master)` on every folder's
  index. Setting one requires this vault's passcode first, and replaces any earlier one (the new folder is
  written, record first, then key.json, then the old one removed). Turning off deletes its key.json and
  decoy recovery file, then the folder. The screen never says whether one is set, so a person browsing a
  vault can't tell. An emergency passcode can't be any vault's passcode or another vault's emergency
  passcode, and a passcode that's in use as one can't be used for a new vault or a passcode change.
- **Recovery phrase.** The kept vault's phrase works as before. A vault's emergency passcode has no phrase.

### Wiping (`wipeVaults`)

1. What to keep (folder names, and whether Face ID stays) is written to the Keychain / Keystore
   (`cloakpix.pending-wipe.v1`, this device only).
2. **Crypto-shredding.** Every other folder's `key.json` is deleted, every recovery file that doesn't name a
   kept folder is deleted, and Face ID's copy of a master key unless it's kept. Those were the only places
   the other vaults' master keys were stored; each item's key is wrapped by its vault's master key, so from
   here nothing of theirs can be decrypted, even with the right passcode or phrase. This is a few small
   files, so it's done before the vault opens.
3. The note from step 1 is deleted. The shredded folders (no key.json) are renamed to random names shorter
   than a locator, which frees their locators at once, and their files are deleted in the background, a
   few at a time so the app doesn't stall.

Cut off at any point: before step 1 nothing has happened (and nothing has opened). During step 2 the note is
still there, and the next launch finishes the wipe in `hydrate`, before the lock screen appears. During step
3, every folder without a key.json is purged at the next launch. A folder without a key.json is never a
vault (every write path gives a folder its key.json before anything can open it), so `anyVaultExists` and
`countVaults` ignore them.

### Security timers and transient authorization

Lockout delays and the passcode-check idle reset use native monotonic elapsed time, including sleep,
paired with a boot identifier (`modules/vault-native`, `features/security/securityTime.ts`). Changing the
wall clock cannot shorten or lengthen an active wait. A reboot or an unknown/legacy clock record preserves
the attempt count and rearms an active delay capped at 15 minutes (expired waits are cleared once they end).
The 24-hour probe-counter reset requires measured idle time in the same known boot; time spent across an
unverified reboot is not credited. On iOS, where `kern.bootsessionuuid` may be sandbox-restricted, the boot
identifier falls back to `kern.boottime` with small NTP drift tolerance, or a process identifier as a last
resort.

Pending Recovery / Restore master keys are discarded on background and screen exit, including while the
app is already locked or still in setup. Async verification, unpacking and index reads check cancellation
before publishing authorization or opening a vault. An interrupted disk commit finishes key publication
for consistency but never grants an unlocked session; the next entry requires authentication.

### Erase after 10 wrong passcodes — free, off by default

- **Where the setting lives.** One device-wide flag in the Keychain / Keystore
  (`cloakpix.erase-after-failures.v1`, `WHEN_UNLOCKED_THIS_DEVICE_ONLY`), next to the lockout count. The
  lock screen needs it before any vault is open, and a per-vault setting stored outside the vaults would
  show how many vaults there are. It reads the same in every vault and says nothing about how many exist.
- **When it fires.** The 10th wrong passcode in a row (the same persisted count as the lockout: the lock
  screen, and the current-passcode step of changing a passcode or setting an emergency passcode). The waits
  still apply (30 s after the 5th, up to 15 min). From the 5th wrong try the lock screen says how many tries
  are left before everything is erased, so the owner isn't caught out.
- **What it does.** `wipeVaults` with nothing kept, then the device secret and hardware key are deleted (so
  no passcode or phrase derives the old keys again), the lockout is reset, the setting is turned off, and the
  app returns to setup. The disguise is left as it is.
- With the calculator disguise, only a 6-digit number followed by = with no sum pending counts as a try.

### What a forensic copy can still show

- **An extra folder.** An emergency passcode's folder looks like a vault that has never held anything:
  key.json, a small index.enc and a recovery file. It adds one to the folder count (see "Folder count on
  disk" below), and file dates show when it was made. It's counted by the free-plan vault limit too.
- **That a wipe happened**, for a while: folders with random 24-character names and no key.json until the
  background purge ends, and `cloakpix.pending-wipe.v1` in the Keychain if the wipe was cut off before the
  next launch. Face ID being off afterwards (when it belonged to another vault) is also a change someone
  could notice.
- **Deleted files.** On iOS each file has its own Data Protection key, thrown away when the file is deleted,
  so a deleted key.json can't be read back from flash. Android's file-based encryption works per file too,
  but Cloakpix can't promise that a deleted file's blocks are unreadable on every phone.
- **A copy taken before.** Shredding can't reach a copy of the storage made before the emergency passcode was
  used. The device secret and hardware key stay (the kept vault needs them), so files put back from such a
  copy would open with their passcodes again. "Erase after 10 wrong passcodes" deletes the device secret, so
  it doesn't have this gap.
- **The settings.** `cloakpix.erase-after-failures.v1` shows the setting is on. Whether an emergency passcode
  exists can't be told without a passcode.

## Sealing to a public key (`sealedBox.ts`)

Used for the wrong-passcode photo, which the lock screen writes while no vault is open. A vault that turns it on
makes a key pair: the private key goes in that vault's encrypted index, the public key in one device-wide
Keychain/Keystore item. Only the vault holding the private key can open a photo; other vaults can't tell which
vault that is.

**v2 (since 2026-12-03): X-Wing**, the hybrid of ML-KEM-768 (FIPS 203) and X25519
([draft-connolly-cfrg-xwing-kem](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)). It stays secure
unless both are broken, so a copy of the phone's storage taken today can't be opened later by a quantum computer
that breaks X25519. Each photo: (ciphertext, shared) = X-Wing.Encaps(recipient public key, 64 fresh random bytes);
key = HKDF-SHA256(shared, salt = ciphertext, info = "cloakpix:sealed-box:v2:" + context); then AES-256-GCM with the
context as additional data. Stored: `CSB2` ‖ X-Wing ciphertext (1120 bytes) ‖ nonce ‖ ciphertext ‖ tag. The private
key is `0x02` ‖ the 32-byte X-Wing seed; the public key (1216 bytes) is kept base64 in
`cloakpix.intruderPhoto.key.v2`. X-Wing comes from `@noble/post-quantum` (`ml_kem768_x25519`), HKDF from
`@noble/hashes`.

**v1: X25519 alone**, for keys made before v2 (32-byte private key, public key hex in
`cloakpix.intruderPhoto.key.v1`). Each photo is sealed with a fresh X25519 key pair: shared = X25519(ephemeral,
recipient), key = HKDF-SHA256(shared, salt = ephemeral public ‖ recipient public, info = "cloakpix:sealed-box:v1:" +
context), then AES-256-GCM. Stored: ephemeral public key ‖ nonce ‖ ciphertext ‖ tag.

The private key's length and first byte say its version, and a box is only ever opened as its key's version.
**Upgrade:** when a vault with a v1 key is next unlocked, it makes a v2 key and saves it next to the old one, moves
the device-wide public key to v2 if it owns it, reseals each photo the old key opens to the new key (atomic writes),
then drops the old key. Each step is safe to cut off: photos open with either key until the last step, and the
next unlock carries on. Until its vault is unlocked, a phone keeps sealing new photos with the v1 key.

## KDF versions and migration

`key.json` and each recovery file record `kdf` (files without it are v1).

- **v3** (since 2026-11-25): Argon2id + hardware key + HKDF as above. Every passcode-wrapped key is
  written with it, on any phone with a hardware key (`currentPasscodeKdf()`; `hardwareKeyLevel()` is null
  only on web).
- **v2**: Argon2id alone. Recovery files are written with it. Passcode keys on v2 are only read.
- **v1**: PBKDF2-HMAC-SHA256 in JS (`@noble/hashes`), 4,000 rounds, `cloakpix:<purpose>:v1`. Only read.

`deriveFromPasscode(passcode, older)` returns the current derivation first, then each older one asked
for. v2 is free alongside v3 (same Argon2id run, so one unlock costs one Argon2id and one chip call);
v1 is its own run. `src/features/vault/session.ts` asks for an older version only while some `key.json`
on disk still records it (`vaultKdfsOnDisk()`):

- **Passcode unlock** of an older vault: the master key is re-wrapped with the current key, the folder is
  renamed to the current locator, and its recovery file is pointed at the new folder. So the older
  locator, which can be tested without the chip (v2) or cheaply (v1), doesn't stay on disk. A v1
  recovery file keeps its v1 wrap and locator until the phrase is next used (the phrase isn't known at
  unlock; its high entropy doesn't need a slow hash).
- **Recovery phrase** matching a v1 recovery file: the new passcode's key and a fresh v2 recovery file
  are written, and the v1 recovery file is deleted.
- **Face ID / fingerprint** can't migrate (no passcode). For a vault on an older derivation it asks for
  the passcode once instead of opening, so a vault doesn't stay on it for as long as Face ID keeps
  working. After a migration, Face ID's saved folder name is stale; the vault is found by trying its
  master key on each folder's `index.enc`. (That name sits in the biometric-protected item next to the
  master key, so it's no use to someone who can't pass Face ID.)
- Every step is safe to cut off: a folder renamed before its new key was written still opens (each
  older key is tried on all of the passcode's folders), and a recovery file naming a folder that moved
  is resolved the same way, by master key.

## Known limits / next steps

- **Passcode length.** The hardware key forces every guess onto the phone itself, but a 6-digit passcode
  is still only a million guesses. Someone with code running on the unlocked phone (a jailbreak or root
  exploit) can skip the app's lockout and call the chip directly: at Argon2id's 0.1–1 s a guess, all
  million take days, not seconds, and can't be spread over more machines. Longer passcodes would push
  that to years. Unlike the iOS key, the Android key isn't yet limited to an unlocked phone
  (`setUnlockedDeviceRequired`); that needs testing on phones without a screen lock first.
- **Folder count on disk.** Inside the app nothing shows how many vaults exist, but someone with the raw
  files (jailbreak, forensic copy) can count the folders under `vaults/`, and the `kdf` field and file
  dates show which vaults were opened since an update. Padding with dummy folders would hide the count.
- **Streaming playback.** Videos stream directly from encrypted 1 MB chunks in memory via
  `modules/vault-native` (`AVAssetResourceLoaderDelegate` on iOS, `ContentProvider` on Android) with zero
  plaintext on disk, falling back to a temporary file in `Caches/open/` only on platforms without native
  streaming.
- **Automatic backups and sync.** Automatic backups write incrementally to a folder the person chose (such as
  iCloud Drive, Files, or Google Drive) when the vault is opened on a weekly schedule. Multi-device sync
  (`sync.ts`, `../vault/sync.ts`) pairs devices in person with an X-Wing sealed offer (`cloakpix:pair:v1`) and
  exchanges per-device hash-chained AES-256-GCM op batches (`CPXO` v1, sealed with `syncOpKey(master)` and AAD
  bound to `vaultId`, `deviceId` and `seq`), per-device compacted snapshots (`ops/<deviceId>/snapshot.cpxs`,
  `CPXS` v1) with permanent compact tombstones, and sharded encrypted blobs in the chosen cloud folder while
  unlocked. Background backups and sync while locked are not built.
- **Manual backups record the date when the share sheet closes**, even if the person cancelled it there (the
  share sheet doesn't say). Automatic backups write directly to the chosen folder and only record success
  after the file is written.
