You are an experienced applied cryptographer doing a security review of the encryption layer of a mobile photo-vault app (Expo / React Native, iOS and Android). The code below is open source (Apache-2.0). The README in the bundle describes the design and its claims; treat it as the spec and check the code against it.

Primitives come from @noble/hashes, @noble/curves, @noble/post-quantum (X-Wing = ml_kem768_x25519), @scure/bip39, expo-crypto (platform AES-256-GCM, random bytes) and the reference Argon2 C code (vendored, not included: do not review Argon2 itself, only how it is called). Screens and session logic live in private code that is not included; when a finding depends on how a caller uses an API here, say so.

Threat model to assume:
- An attacker with a full copy of the app's files (and, separately, one who also has the device secret from the Keychain/Keystore) must not be able to open a vault or test passcode guesses off the device.
- An attacker who can modify files on disk must not be able to make the app accept tampered, swapped, reordered or truncated data.
- Someone holding the unlocked phone, or forcing the owner to open a decoy vault, must not be able to tell that another vault exists from what the app stores.
- Backups, recovery phrases and exported/decrypted copies must not weaken the above.

Specific questions — answer each one explicitly:
1. Is the hardware-key step (Argon2id output A → HashToPoint(A) → ECDH with a Secure Enclave P-256 key on iOS; HMAC with a Keystore key on Android; then HKDF) sound as a 2HashDH-style construction? Check the try-and-increment hash-to-point code, point validation, encoding, and whether anything lets an attacker compute H without the chip.
2. Can an AES-GCM key/nonce pair ever repeat (including on rewrites, retries, crashes, backup/restore, passcode change)?
3. Is every ciphertext bound to its context (item id, chunk index, last-chunk flag, file type, vault)? Can blobs be swapped between items, vaults, files, or between the index and items?
4. Are key derivations domain-separated (salts/info strings) so no two uses share a key?
5. Are lengths, versions, magic bytes and KDF parameters parsed safely? Can an attacker downgrade the KDF version or parameters by editing files?
6. Recovery phrase and backup paths: entropy, KDF strength, and whether they create an easier offline attack than the passcode path.
7. Does anything on disk (file names, sizes, counts, timestamps, folder structure, error behaviour, timing) reveal how many vaults exist or that a decoy is a decoy?
8. Atomic writes, deletes and shredding: can a crash leave plaintext, a half-written key file, or an unrecoverable vault?
9. Randomness, constant-time comparisons, zeroing of secrets, and anything logged.
10. Multi-device sync (`src/core/crypto/sync.ts`, `src/core/vault/sync.ts`, new since the last review): pairing offer, op-log format (CPXO), hash chain, sequence numbers, blob sharding in a shared cloud folder. Can someone with write access to the shared cloud folder (or a stolen pairing QR) read, forge, replay, reorder, roll back or drop ops or blobs, or learn anything beyond sizes and timing? The QR exchange and network transport live in private code that is not included; say what the callers must do for this to be safe.
11. Anything else you would flag in a paid audit.


## Earlier findings to re-check
A review of an earlier version (December 2026) found the issues below. The code has since been changed to fix them. For each one, say whether the fix in this code is complete, partial or missing, with file:line, and whether the fix introduced a new problem.
A. An emergency (duress) passcode could be disarmed: deleting or swapping its folder's `index.enc` made the passcode open an empty vault instead of wiping the others, because a missing index read as empty and the folder's role was decided only by what the index contained. (Fix intended: emergency keys wrapped with AAD "duress-master-key"; missing index.enc is an error.)
B. An emergency-passcode folder's index.enc had a fixed small size (113 bytes) and no item folders, so it could be told apart from a real new vault in a forensic copy. (Fix intended: padding to a new empty vault's size.)
C. Decrypted temporary copies (Caches/open) got iOS's default file protection and survived a crash until next launch.
D. A key.json or recovery file containing `null`, or unchecked `kdf` values, made unlock throw for every vault or forced extra derivations.
E. Old copies of index.enc, item files or key.json could be put back unnoticed (rollback).
F. Some writes (thumbnails, decoy recovery pointer, restored key.json) weren't atomic; iOS ignored fsync errors.
G. The Android location check used the same fixed XMP prefixes as the JS remover and skipped IPTC place fields.

Rules for findings:
- Only report a finding if you can name the exact file and line(s) and a concrete failure scenario: what input or state, and what goes wrong. Speculation without a scenario goes in a short separate "open questions" list, not in findings.
- Do not report style issues.
- Say how confident you are (high / medium / low) and why.

Output format (Markdown):
## Findings
For each: `### N. <title>` then **Severity** (critical / high / medium / low / info), **Confidence**, **Location** (file:line), **Scenario**, **Why it matters**, **Suggested fix**.
## Answers to the 11 questions
One short paragraph each.
## Earlier findings A–G
One line each: complete / partial / missing, with file:line.
## Score
## Open questions
Bullets.


## Scoring scale
After the findings, give one overall score for this code as it stands, using exactly this scale (pick the highest band the code fully meets; whole or half numbers):
- 10: no findings above info.
- 9: no findings above low; every low is documented in the README or trivial.
- 8: no findings above low, but some lows are undocumented.
- 7: at most one medium, with limited real-world impact.
- 5–6: several mediums, or one medium that defeats a stated README claim.
- 3–4: any high.
- 1–2: any critical (a vault can be opened, or a stated guarantee fails, without the passcode).
Write it as `**Score: N/10**` followed by one sentence naming the finding(s) that set the band.

The code follows, each file with line numbers.
