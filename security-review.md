# Security review: algorithm strength and post-quantum cryptography

*Analysis only — nothing here is implemented. Date: 2026-12-06. Sources:
`SPEC.md`, `CLAUDE.md`, `src/smartlock.rs`.*

**Bottom line:** the algorithms themselves are strong. The weak point is how
much guessing the security-question answers can withstand. Post-quantum
cryptography (PQC) has almost nothing to protect in the vault format, because
the format has no public-key cryptography in it. The one useful PQC change is
in the network connection (TLS).

## 1. Are the default algorithms strong enough?

| Part | Algorithm and settings | Verdict |
|---|---|---|
| Data cipher | AES-256-CBC with PKCS#7 padding, 256-bit random master key | **Cipher is strong.** The mode is weak: there is no MAC, so anyone holding the file can tamper with it undetected. `SPEC.md` already documents this. |
| Password hashing (key derivation) | PBKDF2-HMAC-SHA256, 600,000 iterations, 16-byte random salts | **Meets the current OWASP minimum**, but not memory-hard, so GPUs crack it cheaply. |
| Answer pre-hash | `SHA-256(answer + base64(salt0))` | Fine. Unusual but adds no weakness. |
| IVs and salts | Fresh on every write; `salt0` doubles as the IV for `qs` | Fine, because the key changes along with the salt. |
| Smart Lock | 2,000,000 PBKDF2 iterations over **one** answer, held only in RAM, 8-hour limit | Acceptable for a memory-only feature. The weakest key by design. |
| Server | argon2 for account passwords, 256-bit session tokens, rustls/ring | Fine. |
| Breach check (HIBP) | SHA-1 with a 5-character prefix | Fine. SHA-1 is only an index here, not a security function. |

### The real weakness: answer entropy

The cipher is never the limit. The limit is how many guesses an attacker needs.

- **Speed of an attack.** Rough benchmark: one RTX 4090 runs about 8.8 million
  PBKDF2-SHA256 guesses per second at 999 iterations. At 600,000 iterations that
  becomes **about 15,000 guesses per second per GPU**.
  - 2³⁰ guesses (about 1 billion) take roughly 20 hours on one GPU.
  - 2⁴⁰ guesses take roughly 2 GPU-years — about one week on 100 rented GPUs.
  - Comfortable protection needs about **60 bits or more** across all answers.
- **Typical answers are guessable.** A pet name, street or city carries roughly
  10–25 bits against a stranger, and far fewer against someone who knows the
  user or has read their social media.
- **Normalization removes a little more entropy.** Lowercasing, removing
  spaces and dashes, and transliteration all shrink the guessing space slightly.
- **The first answer can be tested on its own.** A correct `answer0` decrypts
  `qs` into valid JSON, so an attacker can confirm it without guessing anything
  else. That reveals only the remaining questions, not the vault, but it helps a
  targeted attacker.
  - The remaining answers are attacked together as one concatenated secret,
    which is good.
  - With only 2 questions, the master key is protected by **one** answer.
- **Joined answers can collide.** Answers are concatenated with no separator,
  so `"ab"+"c"` equals `"a"+"bc"`. The loss is minor.
- **Iteration count has no floor.** Changing `params.iterations` can't weaken
  an existing vault (a different count gives a different key). A minimum on
  read would still be a cheap safety check.

### Recommended for format v1.0

`SPEC.md` already plans v1.0. Extend that plan with:

1. **Switch to Argon2id**, e.g. 64–256 MiB of memory and 3 passes. Being
   memory-hard, it costs a GPU attacker roughly 100–1000× more per guess than
   PBKDF2 at the same delay for the user. This is the biggest single gain. It
   must be ported to every client:
   - **Browser:** WebCrypto has no Argon2, so it needs a WASM build, and the
     page's CSP must allow `'wasm-unsafe-eval'`.
   - **Dart:** pure-Dart Argon2 is slow on phones; `cryptography_flutter` is not
     known to accelerate it — needs checking.
2. **Use authenticated encryption (AEAD).** `SPEC.md` plans AES-256-GCM.
   Because the master key is long-lived in vaults with attachments,
   **XChaCha20-Poly1305** (192-bit random nonces) or **AES-256-GCM-SIV** would
   tolerate nonce mistakes better.
3. **Add key commitment**, e.g. store `HMAC(key, "askrypt-commit")` beside each
   blob. GCM and Poly1305 do not commit to a key, which enables partitioning
   oracle attacks on password-derived keys. Askrypt has no such oracle today;
   commitment prevents one later.
4. **Raise the bar on answers in the UI.** Show a strength estimate, require a
   minimum total answer length, default to 3 or more questions. Of the four,
   this does the most for real users.

## 2. Post-quantum cryptography

### Why the vault format already resists quantum attacks

Quantum computers break **public-key** cryptography (RSA, elliptic curves,
Diffie-Hellman) using Shor's algorithm. The vault uses none of these: it is
purely symmetric (AES-256, SHA-256, PBKDF2).

- **AES-256.** Grover's algorithm reduces it to about 128-bit effective
  security — still more than enough. CNSA 2.0 mandates AES-256 for this reason.
- **SHA-256 and HMAC.** Not meaningfully affected.
- **Answer guessing.** Grover's square-root speedup on brute-forcing PBKDF2
  needs very deep, serial quantum circuits — not practical. Low-entropy answers
  fall to **classical** GPUs much sooner.

So "harvest now, decrypt later" does not threaten stored vaults: a ciphertext
captured today is still protected by AES-256.

### Where public-key cryptography actually exists today

| Place | Current crypto | Quantum risk | Action |
|---|---|---|---|
| Browser → Caddy (TLS) | ECDHE key exchange | Recorded traffic could be decrypted later: vault blobs (still AES-protected), emails, vault names, session tokens, the account password at login. | Recent Caddy (Go 1.24+) negotiates **X25519MLKEM768** by default; Chrome and Firefox support it. **Verify it is negotiated.** |
| Desktop `ureq` client, rustls/ring | X25519 only | Same as above | Hybrid key exchange in rustls needs the **aws-lc-rs** provider (or `rustls-post-quantum`); ring has no ML-KEM. Conflicts with the "`ring` must be the only provider" rule — relax it for the client or wait for ring support. |
| Mobile `package:http` (Dart's BoringSSL) | Depends on the Dart SDK | Same as above | Check what Dart's TLS stack negotiates; not directly controllable. |
| Google sign-in tokens (RS256) | RSA signatures | Live forgery only once a working quantum computer exists; not "decrypt later". | Up to Google. |
| HIBP and SMTP connections | TLS | Low | None. |

**Hybrid TLS is the one quantum-related change worth making soon.** It is a
configuration/dependency change, does not touch the vault format, and protects
metadata and account credentials against traffic recorded today.

### Where PQC would belong in the vault format

Only with a feature that needs public-key cryptography:

- **Sharing** a vault or entry with another user (encrypt the master key to the
  recipient's public key).
- **Device enrollment or recovery keys** (wrap the master key to a device key
  pair or a printed recovery key, as an alternative to answers).
- **Signed vaults** (prove who wrote a vault; stronger evidence than a MAC).

If any of these is built, design it post-quantum from the start, always hybrid:

- **Key exchange:** ML-KEM-768 + X25519 (e.g. X-Wing, or HPKE with the hybrid
  KEM) wrapping the 32-byte master key.
- **Signatures:** ML-DSA-65 + Ed25519.
- **Size cost:** ML-KEM-768 ciphertext ≈ 1.1 KB, ML-DSA-65 signature ≈ 3.3 KB —
  negligible for a vault.
- **Library availability across the three clients:**
  - **Rust:** good — RustCrypto `ml-kem`/`ml-dsa`, or aws-lc-rs.
  - **Browser:** no ML-KEM/ML-DSA in stable WebCrypto yet; needs a JS/WASM
    library such as `@noble/post-quantum`.
  - **Dart:** no known mature, audited ML-KEM library. The main blocker.

Adding ML-KEM to the vault format with no public-key feature to support would
only add complexity and porting risk, with no security gain.

## Suggested priorities

1. **Now:** strengthen answer quality in the UI (strength meter, minimum
   length, 3+ questions). Largest real-world effect.
2. **Now:** confirm the server's TLS negotiates X25519MLKEM768; decide whether
   to move the desktop client to aws-lc-rs for hybrid TLS.
3. **Format v1.0:** Argon2id, AEAD (XChaCha20-Poly1305 or AES-GCM-SIV) with key
   commitment, `params` bound as associated data, minimum KDF cost on read.
4. **Only with a sharing, recovery or signing feature:** hybrid ML-KEM and
   ML-DSA. Pick the Dart library before committing to the design.

## Not checked

- Random-number sources in the Dart and JS ports (should be `Random.secure()`
  and `crypto.getRandomValues`).
- Whether the Dart AES implementation is constant-time; table-based pure-Dart
  AES leaks cache timing, which matters little on a phone.

Both are worth a quick check before any v1.0 work.
