## Findings

### 1. Legacy passcode records permit offline guessing after device-secret disclosure
**Severity:** Critical  
**Confidence:** High — the v1 and v2 derivations and the on-disk locator calculation are explicit.  
**Location:** `src/core/crypto/keys.ts:39–44,88–95,112–117,133–146`; `src/core/vault/store.ts:138–145,215–234`; `src/core/crypto/README.md:275–304`.  
**Scenario:** A phone still has a v1 or v2 vault, or an attacker has a snapshot from before migration. With the app files and the 32-byte device secret, the attacker can test passcode guesses against the locator and confirm a match against the wrapped master key, without calling the hardware key. V1 costs 4,000 PBKDF2 rounds per guess; v2 costs the fixed Argon2id run.  
**Why it matters:** This directly violates the assumed offline-guessing guarantee. The README acknowledges the legacy exposure, but migration on unlock does not protect unopened vaults or historical copies.  
**Suggested fix:** Treat legacy unlock as an explicit migration exception, retire it after a defined transition, and report which vaults are actually hardware-bound. If an old snapshot may have been exposed, rewrapping the same master key is insufficient: rotate it and re-encrypt current data. No migration can retroactively secure the snapshot itself.

### 2. Valid old ciphertext is accepted as current
**Severity:** High  
**Confidence:** High — the read paths authenticate the bytes and their purpose, but have no trusted revision to compare.  
**Location:** `src/core/vault/store.ts:143–155,275–286,320–334,459–487,506–520`; `src/core/crypto/README.md:237–243`.  
**Scenario:** Replace `index.enc` with an earlier authentic copy from the same vault. `readIndex` accepts the old index, including old item or deletion state. An old complete blob or thumbnail for the same item ID also authenticates; replacing a complete file preserves its valid final-chunk tag. Restoring an old folder and wrap at its old locator can also restore an earlier passcode path while the device and hardware secrets are unchanged, subject to the private unlock logic.  
**Why it matters:** GCM rejects modification of a ciphertext, not substitution with an authentic previous version. The README documents pre-wipe snapshot restoration, but the same problem affects ordinary writes and deletes.  
**Suggested fix:** Commit authenticated file revisions and blob digests under a vault generation whose latest committed value is anchored outside the attacker-writable filesystem. Make the anchor and disk commit crash-recoverable. If the platform cannot provide such an anchor, state the rollback limit explicitly.

### 3. The filesystem reveals additional vaults and gives clues about duress
**Severity:** High  
**Confidence:** High for the directory and size disclosures; medium for UI and timing signals because the session code is absent.  
**Location:** `src/core/vault/store.ts:8–18,125–135,215–228,257–270,537–568,584–596,630–639`; `src/core/crypto/README.md:159–175,228–245,314–316`.  
**Scenario:** After being shown one vault, a person with a filesystem copy sees another keyed directory, its `b/` and `t/` counts, and a plaintext recovery pointer to it. Two snapshots reveal which directories changed or disappeared. The duress pad removes the old fixed size, but for a 32-character ASCII target locator the writer still produces only even `index.enc` lengths from 302 through 374 bytes, from a slightly biased distribution. It does not sample the real empty-vault writer’s distribution. A duress unlock that must find a moved target can also read multiple full indexes and delete many files, rather than doing the two small decryptions described in the README.  
**Why it matters:** The raw storage is not deniable under the requested threat model. An extra keyed directory does not by itself prove that it is a duress record, but the layout reveals more than the opened vault, and padding alone does not establish indistinguishability.  
**Suggested fix:** Narrow the claim to the UI if that is the actual guarantee. A forensic-deniability design needs indistinguishable dummy slots, padded allocation and metadata, and a strategy for repeated snapshots and observable writes. Test free-plan limits and unlock timing in the private UI as well.

### 4. An unauthenticated recovery pointer controls what gets shredded
**Severity:** High  
**Confidence:** High that the wrong record can be kept or deleted; subsequent recovery depends on what encrypted files survive and on the private recovery flow.  
**Location:** `src/core/vault/store.ts:170–183,246–249,571–596`; `src/core/crypto/keys.ts:208–228`.  
**Scenario:** Before a duress wipe, a disk writer changes a hidden vault’s recovery JSON `vault` field to the kept locator, leaving its authentic `wrap` untouched. `shredVaultsExcept` preserves that recovery wrap and deletes the hidden vault’s `key.json`. Conversely, a stale pointer naming a pre-move locator can cause the recovery wrap for a kept vault to be deleted.  
**Why it matters:** Completion of shredding does not establish that the other vault’s recovery key path was removed. If its encrypted files survive or are reintroduced, the retained wrap is still usable with the phrase and device secret.  
**Suggested fix:** Base destructive decisions on an authenticated stable vault identity, not a mutable locator hint. Authenticate the recovery-to-vault association with a key available to the wipe routine, and define how a pending move is reconciled before shredding.

### 5. Malformed local metadata still breaks discovery or multiplies derivations
**Severity:** Medium  
**Confidence:** High — these are ordinary JSON values that pass the shared reader and are used outside its `try` block.  
**Location:** `src/core/vault/store.ts:148–185,201–213,231–249,571–575`; `src/core/crypto/keys.ts:133–143`.  
**Scenario:** A `key.json` containing `null` is accepted by `readJsonFiles`, then throws at `data.kdf` in `vaultKdfsOnDisk`. A null recovery file can similarly break legacy detection, retargeting, or pointer deletion. Distinct unsupported numeric KDF values below the current version survive deduplication and each fall into the v1 branch. If the session uses these scans as documented, one malformed record can interrupt discovery for otherwise healthy vaults or trigger extra derivations.  
**Why it matters:** The direct-reader catches do not isolate damage in the shared enumeration paths. The purported `KdfVersion` type provides no runtime validation.  
**Suggested fix:** Use one bounded parser per record type. Require an object, supported format and purpose-specific KDF versions, exact wrap encoding and length, and a canonical locator. Map an **absent** KDF to v1 only in the explicit legacy format. Validate and deduplicate versions again at the derivation API boundary.

### 6. Plaintext temp-file protection is best effort, not enforced
**Severity:** Medium  
**Confidence:** High for the ignored failures and crash leftovers; access to a leftover depends on OS state and the attacker’s filesystem access.  
**Location:** `src/core/vault/store.ts:114–117,443–458,475–496,661–679`; `modules/vault-native/index.ts:81–88`; `modules/vault-native/ios/VaultNativeModule.swift:114–118`; `modules/vault-native/ios/LocationRemover.swift:48–57,232–235`; `modules/vault-native/android/src/main/java/expo/modules/vaultnative/VaultNativeModule.kt:86–90`.  
**Scenario:** On iOS, if protection setup fails for the temp directory and file, the wrapper returns `false` and decryption proceeds. A crash after a chunk is written can leave plaintext with the default protection class. Even when complete protection succeeds, it does not hide a leftover from someone who can read the app’s files while the phone is unlocked. Android’s protection hook is a no-op, and the ImageIO rewrite temp has no explicit protection check of its own.  
**Why it matters:** Viewing or sharing can leave plaintext outside the vault’s encryption boundary. Relaunch cleanup is not crash-time deletion, and deletion inside the app cannot recall a copy retained by a share recipient.  
**Suggested fix:** On iOS, create plaintext outputs with complete protection and fail before writing if protection cannot be established, including rewrite temps. Prefer streamed viewing where possible. Callers should cancel in-flight work on lock, suppress late results, clean up on launch and lock, and make the share boundary explicit.

### 7. Several commits are not atomic or durable, and interrupted writes can leave wraps behind
**Severity:** Medium  
**Confidence:** High for the delete-before-move windows, direct writes, and ignored iOS errors; power-loss outcomes depend on the filesystem.  
**Location:** `src/core/vault/store.ts:41–47,342–348,401–424,565–568,584–596`; `src/core/vault/backup.ts:361–366`; `modules/vault-native/ios/VaultNativeModule.swift:83–98`; `modules/vault-native/android/src/main/java/expo/modules/vaultnative/VaultNativeModule.kt:66–83`.  
**Scenario:** An overwrite deletes an existing blob, then the app dies before renaming or moving its replacement. The index can now point to no blob. The decoy recovery file and staged restore `key.json` still use direct writes; the latter is not published at its final location until the directory move, which limits but does not fix the problem. On iOS, a synchronization failure can still be followed by a successful rename. On either platform, process death before rename can leave a complete sibling wrap temp that shredding does not enumerate. Neither native writer syncs the parent directory after rename.  
**Why it matters:** Atomic visibility of one file is not durability of a vault transaction. A crash can lose an item, leave inconsistent key metadata, or retain a wrap the app thinks it has shredded.  
**Suggested fix:** Use true same-volume replacement without pre-deleting. Propagate sync errors, make directory-entry durability explicit where supported, and journal multi-file changes. Clean or account for staging and wrap temps before declaring a wipe or restore complete. Do not silently fall back to a direct write for security-critical metadata.

### 8. Backup framing is not fully authenticated or checked
**Severity:** Low  
**Confidence:** High — header validation and the end of unpacking are explicit.  
**Location:** `src/core/vault/backup.ts:169–183,239–263,281–298,326–347`; `src/core/crypto/backup.ts:33–54,73–85`.  
**Scenario:** Change a valid backup header’s version from `1` to `0`, change `created`, or append bytes after the sealed manifest. The relevant readers accept those changes. Reordering whole file records is also accepted because the manifest is matched as a map. None of these changes lets an outsider alter a listed file’s authenticated contents or make the original master wrap open with a cheaper KDF.  
**Why it matters:** The backup authenticates a set of staged files, not the entire serialized archive as the README claims. In particular, version and date are not trustworthy.  
**Suggested fix:** Require exactly supported versions, authenticate the canonical header and any ordering the format promises, validate manifest schema and uniqueness, and require end-of-file after the manifest. Keep resource limits in place before authentication.

### 9. A backup can authenticate an inconsistent snapshot
**Severity:** Medium  
**Confidence:** High for the core behavior; whether ordinary users can encounter it depends on caller serialization.  
**Location:** `src/core/vault/backup.ts:129–141,161–214,334–347,361–366`.  
**Scenario:** The writer copies `index.enc` first. If an item is deleted before its blob is copied, the writer skips the missing blob and seals a manifest for the resulting file set. Restore checks that this set matches the manifest and that the index decrypts, but does not check that the index’s required blobs are present. It can install a vault with a visible item whose contents are gone.  
**Why it matters:** A backup made and restored successfully can still lose user data. A manifest over the bytes copied is not proof that they came from one vault generation.  
**Suggested fix:** Take backups from a stable snapshot, or verify that the generation did not change and retry. On restore, validate the authenticated index schema and its required file inventory before publishing.

### 10. The pairing offer encrypts the master key but does not authenticate the sender
**Severity:** High  
**Confidence:** High for the primitive’s properties; the security of the real pairing ceremony depends on the omitted callers.  
**Location:** `src/core/crypto/sync.ts:139–173`; `src/core/crypto/sealedBox.ts:51–58,72–114`.  
**Scenario:** A photo of an honest QR alone does not decrypt an honest response. But someone with the recipient’s public QR can create a different offer and, if the joining UI accepts it as the intended sender’s, enroll that phone into a vault controlled by the wrong party. Conversely, if the existing phone is persuaded to accept a substituted recipient QR, it seals the real master key to the wrong recipient. The core only checks that `createdAt` is a string, does not recompute `vaultId`, and accepts the legacy X25519 box path despite pairing being specified as X-Wing.  
**Why it matters:** A sealed box authenticates ciphertext to a recipient, not who sent it or whom the user meant to pair. The material transferred is the vault master key, not a narrowly scoped sync credential.  
**Suggested fix:** Require X-Wing specifically and authenticate the exchange in both directions, using a trusted in-person scan or a user-verified transcript code. Bind both roles, keys, a fresh session challenge and the intended vault into the transcript. Enforce expiry and single use, recompute `vaultId`, and discard ephemeral secrets after completion or cancellation.

### 11. The sync hash chain cannot prove that the cloud showed the latest history
**Severity:** High  
**Confidence:** High — the receiver only verifies files it sees, and its cursor has no freshness anchor in this bundle.  
**Location:** `src/core/vault/sync.ts:160–178,569–610`; `src/core/vault/store.ts:320–334`; `src/core/crypto/sync.ts:100–136`.  
**Scenario:** The cloud hides the last batch containing an item purge, or hides the whole device directory. A fresh device accepts the older prefix with the item still present. A device that has already applied the purge does not undo it merely because the cloud hid the batch, but receives no evidence that the remote history is incomplete. If its local encrypted replica and cursor are also restored to an older snapshot, the cloud can keep it at that point. Listing errors are treated as empty listings.  
**Why it matters:** The chain detects a gap when a later batch is visible and rejects bad links. It cannot detect a missing suffix or distinguish “up to date” from “being shown an old view.”  
**Suggested fix:** Persist trusted device identities and high-water `(seq, hash)` checkpoints independently of the mutable cloud folder and rollbackable replica. Transfer a trusted checkpoint at pairing and use independent head comparison or a witness for freshness. Report incomplete and unavailable separately from up to date.

### 12. A crash or concurrent push can fork an honest device’s log
**Severity:** Medium  
**Confidence:** High for the publication window; the private caller may already have an outbox that closes it.  
**Location:** `src/core/vault/sync.ts:508–538,581–610`; `src/core/crypto/sync.ts:76–93`; `src/core/vault/store.ts:320–334`.  
**Scenario:** A batch reaches the cloud, a peer applies it, and the writer crashes before persisting the returned cursor. A retry from the old state seals a new envelope at the same sequence and path. Even if the operations are identical, a fresh nonce gives different sealed bytes and a different chain hash. The peer that saw the first envelope skips the replaced sequence and rejects its successor. Two pushes based on the same state create the same problem.  
**Why it matters:** An atomic write is not an immutable append. Honest retries can strand receivers on incompatible chain histories.  
**Suggested fix:** Serialize pushes per device. Persist a durable outbox containing the exact sealed bytes, sequence, and prior hash *before* upload. Make retries byte-identical, use create-if-absent or compare the already published bytes, and reconcile before advancing. Commit applied ops and cursors together on the receiving side.

### 13. Sync does not require a commitment to the current blob
**Severity:** Medium  
**Confidence:** High for the core API gap; whether the private downloader enforces the missing checks is unknown.  
**Location:** `src/core/vault/sync.ts:77–98,105–112,129–140,224–239,481–485`; `src/core/vault/store.ts:337–348,459–487,506–520`.  
**Scenario:** A cloud writer substitutes an older authentic blob or thumbnail for the same item ID after a rewrite. If there is no expected digest, or the downloader does not check it, the old file is installed and decrypts with the expected item context. Arbitrary garbage can also replace a good local file if installation happens before verification; it is only rejected later on read. The op model makes hashes optional and does not let `item.update` advance a blob hash.  
**Why it matters:** Sharding is a layout convention, not blob authentication or freshness. Valid chunk tags do not prove that a blob is the revision the op log selected.  
**Suggested fix:** Make blob IDs immutable, or commit a digest, length, and revision for each content file and thumbnail in authenticated ops. Verify staged ciphertext against that commitment before atomically replacing anything locally. Treat missing or mismatched blobs as incomplete sync, not a successful install.

### 14. Note conflict copies do not converge across delivery orders
**Severity:** Medium  
**Confidence:** High — the two delivery orders produce different materialized states in the shown code.  
**Location:** `src/core/vault/sync.ts:204–207,247–288,322–326,408–413`.  
**Scenario:** Two replicas receive the same pair of concurrent note edits and the same purge. A replica that sees both edits first makes a conflict copy; the later purge tombstones only the original ID. A replica that receives the purge first suppresses the conflict copy. Both have applied the same authentic operations, but only one displays the old note text.  
**Why it matters:** This contradicts the claimed order independence and makes retained text depend on delivery order. A cloud writer does not need to forge an op to influence that order across device logs.  
**Suggested fix:** Derive conflict copies from convergent edit history or explicit replicated operations, and define whether a purge also tombstones derivative copies. Test convergence across permutations of delivery, including purges and multi-generation edits.

### 15. Android’s location check still misses standard place metadata
**Severity:** Medium  
**Confidence:** High for the checker’s blind spots; actual disclosure requires the JS remover to leave the field and the private caller to share the file.  
**Location:** `modules/vault-native/android/src/main/java/expo/modules/vaultnative/LocationCheck.kt:13–37`; `modules/vault-native/android/src/main/java/expo/modules/vaultnative/VaultNativeModule.kt:92–99`.  
**Scenario:** A photo retains an IPTC IIM city field, or an XMP Photoshop `City` property whose namespace is bound to a different XML prefix. With no EXIF GPS, the native check reports no location: it does not inspect IPTC IIM and matches literal prefixes for those XMP place properties.  
**Why it matters:** A negative check is not independent evidence that the outgoing file is clean. Android has no native rewrite fallback here.  
**Suggested fix:** Parse XMP by namespace URI and local name and inspect IPTC IIM place fields through a bounded, format-aware reader. Distinguish “clean” from “could not verify.” If removal is enabled, callers should not share an unverifiable result as clean.

### 16. A v3 label does not certify hardware-backed protection
**Severity:** Medium  
**Confidence:** High that software-backed keys are accepted; offline extraction depends on the platform and the attacker’s access.  
**Location:** `src/core/crypto/keys.ts:120–125`; `modules/vault-native/ios/HardwareKey.swift:27–33,55–78`; `modules/vault-native/android/src/main/java/expo/modules/vaultnative/HardwareKey.kt:47–85`.  
**Scenario:** A device reports `software`, which is truthy and selects v3. A simulator snapshot that includes the software private key and device secret can compute the entire derivation off-device. Android also accepts software Keystore; that does not mean the 32-byte device secret alone reveals the HMAC key, but it does remove the claimed chip boundary. If iOS reports no Secure Enclave while the native KDF remains available, the selector chooses v2.  
**Why it matters:** A format version is being used as a proxy for a security property it does not establish. Simulator and emulator exceptions are documented; a production fallback still needs an explicit policy.  
**Suggested fix:** Require a verified hardware-backed level for production vaults that promise chip binding. Fail closed or clearly label a separately supported degraded mode, and test provisioning and key loss on real devices.

## Answers to the 11 questions

1. **Hardware-key construction.** On a supported physical iPhone, this is a reasonable 2HashDH-style construction, not a claim of conformance to a standard hash-to-curve suite. The hash input is a fixed domain label, fixed-width big-endian counter, and `A`; `0x02 || x` is a compressed SEC1 encoding selecting the even root. CryptoKit must reject invalid encodings and non-points; P-256 has cofactor one and the encoding cannot represent infinity. Choosing one sign does not weaken the ECDH x-coordinate, and the code does not expose a known discrete log. It tries all 16 candidates but is not demonstrably constant-time, including the retry path. Under the usual P-256 assumptions, the public key and copied enclave blob do not provide an off-device way to compute `H`. Android HMAC is a keyed PRF alternative, not DH; the conclusion depends on actual hardware backing. Neither construction prevents oracle use by code running with the app’s privileges on the phone.

2. **GCM key/nonce repetition.** Assuming the pinned Expo implementation generates a fresh 96-bit CSPRNG nonce on every `seal`, I see no deterministic repeat caused by retries, rewrites, crashes, or passcode changes. Cursors and chunk indices are AAD, not nonce counters. Copying existing ciphertext during backup, restore, or sync is not a new encryption. Random nonces *can* collide: the approximate probability after \(q\) encryptions under one key is \(q(q-1)/2^{97}\). Count usage across all contexts and devices sharing a key, including restored replicas and passcode-key reuse; no aggregate budget or rotation policy is shown.

3. **Context binding.** Content chunks bind item ID, ordinal, and final flag; thumbnails and item-key wraps use distinct labels. Ordinary cross-item, content/thumbnail, index/item, and independent-vault swaps fail. The vault boundary is the master key, not the folder name: restored or synced copies with that master are deliberately the same cryptographic domain. Same-item historical files remain valid, and the content/thumbnail pair is not authenticated as one revision. Missing thumbnails are treated as absent; a missing index is now an error.

4. **Domain separation.** Passcode, recovery, backup, sealed-box versions, and the master-derived subkeys have distinct derivation domains. The v3 wrap key and locator come from disjoint output halves. **Not every use has its own AES key:** the master directly serves index, local/search/sync state, item-key wraps, backup settings and manifests, and legacy media. A per-item key serves content and thumbnail. Their distinct AAD prevents ordinary cross-purpose substitution, but does not partition nonce usage. Use purpose-specific subkeys in a new format if independent keys are a requirement.

5. **Parsing and downgrade.** CPX content parsing bounds chunk lengths and checks framing; CPXO checks magic, version, and authenticated coordinates. Local key/recovery discovery still mishandles `null` and unchecked KDF values. Backup headers bound KDF costs but admit unsupported lower versions; their permitted maximum of 256 MiB and 16 passes also warrants testing on low-memory devices. Thumbnail, index, and CPXO reads still need input-size limits before whole-file allocation. Editing a v3 KDF label or a backup’s Argon2 parameters does not transform an existing wrap into a weaker valid one; it can cause extra work or failure. Replaying a genuine legacy record is a different matter. Authenticated JSON still needs schema validation, especially ops received from paired devices.

6. **Recovery and backup.** New phrases contain about **131.95 bits** if the Expo RNG is sound: 12 ordered draws without replacement from 2,048 words. These are words from the BIP-39 list, not a BIP-39 checksum mnemonic. Legacy nine-word phrases have about 99 bits if generated comparably. Local v2 recovery uses full-cost Argon2id plus the device secret, not the chip; legacy v1 uses PBKDF2. A portable backup is intentionally an offline phrase verifier, with a fresh salt at setup and Argon2id at 128 MiB, four passes, four lanes. It is not a passcode verifier. A disclosed phrase plus its backup *does* open the vault off-device, and a local wipe cannot revoke either an external backup or a paired device’s master key.

7. **Deniability.** No for raw storage. Keyed directories, plaintext recovery links, item/thumbnail counts and sizes, modification times, and optional files reveal structure. A larger index scan or wipe can also affect timing, and the free-plan limit can expose additional slots if the private UI makes its outcome observable. The new padding stops the exact 113-byte fingerprint, not forensic classification. UI-only deniability and what unlock errors look like cannot be certified from this bundle.

8. **Crash safety and shredding.** Some metadata uses sibling-temp replacement, but complete vault transactions are not established. Blob replacement has a delete-before-move gap; restore writes its staged key directly; and iOS ignores sync failures. Decryption writes plaintext incrementally, so a crash can leave a partial or full plaintext file. Shredding depends on the private pending-wipe transaction, deletes based on a mutable recovery hint, and does not account for all wrap temps. It cannot erase copies already outside the phone.

9. **Randomness, comparisons, zeroing, and logs.** The cryptographic paths use Expo randomness or platform key generation. The `Math.random` in `modules/vault-native/index.ts:29` is a fallback boot identifier, not key material. `sameKey` avoids early byte mismatch (`src/core/crypto/backup.ts:88–99`), but JS does not give a constant-time guarantee. The code wipes several raw buffers and Android’s Argon2 password/output copies; it does not wipe every JS/native copy, immutable phrase or key string, or imported key object. The JS device secret stays cached until `forgetDeviceSecret`. I found no explicit secret logging in the bundle; URI-bearing errors can include filenames if private callers log or report them.

10. **Multi-device sync.** With the key kept secret, a cloud-only writer cannot read or forge CPXO payloads, move a batch to another authenticated coordinate, or make an intact receiver with a trusted cursor reapply an already-seen sequence. It can drop files, hide a suffix or whole log, present stale history to a fresh or rolled-back receiver, and interfere with blobs as described above. Stable vault, device, and item IDs, per-device sequence counts, content/thumbnail linkage, and ciphertext equality leak beyond sizes and timing. All paired devices share the op key, so a member can impersonate another device cryptographically; there is no per-device signature or revocation in this core. A stolen QR alone does not decrypt an honest exchange, but the callers must authenticate the pairing transcript, enforce one-time X-Wing sessions, persist the outbox and trusted heads, validate op schemas and sizes, and verify committed blob hashes before installation. The transport must not treat a cloud listing as proof of completeness.

11. **Other paid-audit priorities.** Test clock skew and replica convergence: `receiveHlc` clamps the *local clock update*, but LWW still compares the original remote timestamps (`src/core/vault/sync.ts:61–70,181–183,220–237`). A mis-set paired phone can therefore make a field resist normal edits until timestamps catch up. Also verify release RNG and AES behavior on both platforms, fault-inject the private wipe/restore/passcode-change flows, and test actual OS backup policies. The Android module’s backup-exclusion functions return `true`; they do not verify the packaged manifest or extraction rules.

## Earlier findings A–G

- **A — Partial.** New wraps distinguish duress at `src/core/crypto/keys.ts:206–239`, and `src/core/vault/store.ts:281–286` rejects a missing index. The original missing-index-as-empty bug is fixed in the core. The private caller must honor the authenticated role even when the record is missing or swapped, and the legacy fallback remains caller-dependent (`src/core/crypto/README.md:153–158`). No new confusion between the two wrap labels found.
- **B — Partial.** `src/core/vault/store.ts:537–541,565–568` removes the fixed 113-byte marker and adds a recovery lookalike. The replacement introduces a restricted, slightly biased size distribution; there is still no demonstrated match to real empty vaults or protection against folder counting.
- **C — Partial.** `src/core/vault/store.ts:443–458` applies protection before writing, but `modules/vault-native/index.ts:81–88` suppresses failure and callers ignore it. Crash leftovers still exist until cleanup, and the native rewrite sibling has no explicit protection check (`modules/vault-native/ios/LocationRemover.swift:48–57,232–235`). No evidence that successful complete protection itself regressed.
- **D — Partial.** Direct readers catch parse failures and null dereferences, but `src/core/vault/store.ts:148–185,201–249,571–575` still lets invalid values reach the scans, and `src/core/crypto/keys.ts:133–143` can turn unsupported versions into extra v1 work. No evidence that the direct-reader fix introduced this remaining scan defect.
- **E — Missing.** `src/core/vault/store.ts:143–155,275–286,459–487,506–520` accepts authentic old records; sync cursors in `src/core/vault/store.ts:320–334` are also rollbackable. The new duress label and atomic writers do not add freshness.
- **F — Partial.** Thumbnails use the atomic helper at `src/core/vault/store.ts:499–503`; the decoy recovery write (`src/core/vault/store.ts:565–568`), staged restore key (`src/core/vault/backup.ts:361–366`), and ignored iOS sync errors (`modules/vault-native/ios/VaultNativeModule.swift:83–98`) remain. Atomic wrap writes also introduce sibling temp artifacts that must be accounted for in shredding.
- **G — Partial.** `modules/vault-native/android/src/main/java/expo/modules/vaultnative/LocationCheck.kt:24–37` accepts a generic prefix for GPS names, but place-name matching still uses fixed prefixes and omits IPTC IIM. No new disclosure mechanism established; the independent check remains incomplete.

## Score

**Score: 2/10** — Finding 1 sets the critical band because a legacy vault’s passcode can be tested off-device from the app files and device secret, contrary to the assumed guarantee.

## Open questions

- Does private unlock determine a new duress role from the wrap before reading the record, and what happens if a legacy duress folder contains a genuine normal index opened by the same master? Does any error path show the vault without completing the wipe?
- Does the private session serialize backups, blob replacement, passcode changes, and wipe operations? How are pending creation, wrap temps, and late asynchronous results handled after a crash or lock?
- What do the actual pairing UI and cloud adapters authenticate? Do they pin a head at pairing, keep byte-identical retries in an outbox, require blob commitments, and cap listings, downloads, op counts, and decoded field sizes?
- Do the pinned Expo versions guarantee a CSPRNG and fresh 96-bit AES-GCM nonces in every supported runtime? Do native bridge tests cover offset byte views used by CPXO and sealed-box parsing?
- Do the packaged Android backup rules and tested iOS backup/Data Protection behavior match the README? Are imported filenames validated as single path components, and does sharing fail closed on metadata-verification errors?
- Are automatic-backup filenames scoped per vault when two vaults select the same destination, and can plan-limit behavior, lock errors, or telemetry disclose state about a vault other than the one opened?