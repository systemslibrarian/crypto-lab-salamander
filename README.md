# Salamander — key commitment in AEAD

**One AES-GCM ciphertext that decrypts to two different valid plaintexts under two different keys — both tags verifying, both readers convinced.** A browser teaching demo of *key commitment* and the *invisible-salamanders* attack.

> Not production crypto — a teaching demo. Everything runs real AES-GCM in your browser via WebCrypto; every forgery is accepted by WebCrypto's own verifier. Nothing is simulated or faked.

## What It Is

AES-GCM (SP 800-38D) is an **AEAD**: successful authenticated decryption gives probabilistic integrity assurance for the supplied key, nonce, ciphertext, associated data, and tag. It does not independently prove a sender, the historical origin of the bytes, or which key uniquely owns the record. Almost every secure connection on the internet relies on AEAD.

AES-GCM is **not key-committing**. In the main exhibit's block-aligned, empty-AAD case, its tag is `T = GHASH_H(C ‖ L) ⊕ E_K(J0)`, where `L` encodes the zero AAD length and ciphertext length. The general construction hashes padded AAD, padded ciphertext, and both encoded lengths. Given two keys you get two `H = E_K(0¹²⁸)` values and two tag equations that share the same ciphertext blocks. Leave one ciphertext block free and "both tags must match" becomes a single linear equation over **GF(2¹²⁸)** — solve it, and one ciphertext verifies under both keys, decrypting to two different messages.

The security model this breaks: any system that treats a verifying tag as proof of *which* key, or *which* message, was really sent. It is a **"system fails, primitive holds"** result — AES-GCM's integrity guarantee is intact; the guarantee callers *assumed* was never given.

- **Primitives:** AES-GCM (SP 800-38D); GHASH as a polynomial over GF(2¹²⁸); HMAC-SHA-256 (fix panel); SHA-256 (folk-fix).
- **Attack:** invisible salamanders / key non-commitment (Dodis, Grubbs, Ristenpart, Woodage, *Fast Message Franking*, [CRYPTO 2018](https://doi.org/10.1007/978-3-319-96884-1_6), pp. 155–186; full version [ePrint 2019/016](https://eprint.iacr.org/2019/016)); the Facebook Messenger message-franking finding.
- **Security model:** teaching demo, per-session in-memory keys, no backend, no persistence.

## Exhibits

1. **The two-key ciphertext** — type the message each reader should see; forge one real ciphertext+tag; watch WebCrypto accept it under both keys. The **cryptographic result** (each tag verifies, honestly green) and the **security verdict** (ALARM: key ambiguity) are rendered as two separate indicators — never collapsed. A "flip one ciphertext byte" control shows the tag still detects tampering: integrity holds, commitment is simply absent.
2. **Two pictures, one ciphertext** — the dramatic form: one ciphertext, two keys, two different images, both tags verified. Each reader's card shows the coherent image their key reveals *and* the region they don't own rendered as noise — that noise is literally `KS₁ ⊕ KS₂`.
3. **The catch: why not two arbitrary messages?** — the honesty exhibit. Try to force both readers to see chosen text at the *same* offset and hit the wall: `P₁ ⊕ P₂ = KS₁ ⊕ KS₂` is a fixed pad, so you get exactly one free message per offset. This is *why* the attack gives each reader its own offset.
4. **The math, stepped** — the GCM tag as a polynomial in `H`, the two hash subkeys, and the single GF(2¹²⁸) linear equation, solved with a real field inverse. The two tags are shown byte-for-byte **differing before** the solve and **identical after**. Steps reveal on click, never on a timer.
5. **The blind moderator** — the abuse-reporting scenario: one attachment, the recipient is harassed and reports it, the service decrypts the same bytes and sees something harmless. Both tags verify; the report can't be substantiated. The original Facebook Messenger blind spot.
6. **The fix: commit to the key** — one actual two-key counterexample against "hash the key into the AAD", plus two **ordinary honest-encryption/random-wrong-key controls** for constant-prefix padding and an illustrative HMAC tag. Bare GCM also normally rejects a random wrong key, so those controls do not establish added commitment or show a defense stopping the displayed forgery. Each row identifies its evidence kind and verifier outcomes; no successful control is a commitment proof.

   Key binding is computational under cryptographic assumptions, not a guarantee that different keys always yield different outputs. The cited AES-GCM padding analysis gives about 64-bit commitment security for this one 128-bit zero block; two blocks target 128 bits. The custom `HMAC(K, nonce)` illustration does not implement the paper's analyzed generic transform with separately derived encryption and commitment keys. No binding proof for that custom construction is claimed here.
7. **Which AEADs are affected** — per construction, without generalizing: AES-GCM, ChaCha20-Poly1305, and AES-GCM-SIV are not committing; Ascon is a sponge AEAD whose committing security is construction-specific. Includes the bridge from two keys to the **partitioning-oracle** key-search attack.

## When to Use It

- **Use** committing / key-binding AEADs when a ciphertext's key identity matters: message franking and abuse reporting, key rotation and multi-recipient envelopes, password-based encryption, subscription/DRM, or any partitioning-oracle-exposed protocol.
- **Do NOT** rely on a bare AES-GCM (or ChaCha20-Poly1305, or AES-GCM-SIV) tag as evidence that a ciphertext belongs to one specific key. It never was. Panel 6 explains candidate defenses and their evidence limits; use an analyzed committing transform for production.

## Live Demo

<https://systemslibrarian.github.io/crypto-lab-salamander/> — forge two-key ciphertexts with your own messages, step through the GF(2¹²⁸) solve, run the abuse scenario, and distinguish the AAD-hash counterexample from two ordinary defense controls. All in-browser; no data leaves the page.

## What Can Go Wrong

- **Reading "tag verified" as "authentic sender/message."** The core mistake this lab exists to correct.
- **The AAD folk-fix.** Hashing the key into the AAD *looks* like binding but only adds a constant to each tag equation — the collision still solves. The demo forges right through it.
- **Confusing key commitment with nonce misuse.** The nonce here is fine; it is reused across *keys*, which is legitimate. AES-GCM-SIV is nonce-misuse resistant and still does not commit. Repetition can reveal plaintext equality, RFC 8452 recommends random nonces rather than intentional reuse, and its quantitative usage limits still apply.
- **Over-generalizing.** "AEADs are broken" is false. Committing is a specific property; state it per construction.

## Real-World Usage

- **Facebook Messenger message franking** — the motivating break: a single attachment could be abusive to the recipient yet decrypt to something innocuous during moderation, defeating abuse reporting.
- **Partitioning-oracle attacks** (Len–Grubbs–Ristenpart, USENIX Security 2021) — key non-commitment turned into password/PSK recovery against Shadowsocks and others.
- **The fix landscape** — Albertini et al., *How to Abuse and Fix Authenticated Encryption Without Key Commitment* (USENIX Security 2022); Bellare–Hoang committing-AEAD transforms; ongoing CFRG key-commitment work.

## How to Run Locally

```bash
npm install
npm run dev        # http://localhost:5173/crypto-lab-salamander/
npm test           # unit tests + spec KATs
npm run build      # type-check + production build
npm run test:a11y  # WCAG 2.1 AA gate (dark, desktop/380px) against the built site
```

## Related Demos

- [nonce-collision](https://github.com/systemslibrarian/crypto-lab-nonce-collision) — nonce *reuse* under one key (the failure this lab is **not** about). Shares the GF(2¹²⁸) field arithmetic.
- [nonce-guard](https://github.com/systemslibrarian/crypto-lab-nonce-guard) — AES-GCM-SIV and nonce-misuse resistance.
- [commit-gate](https://github.com/systemslibrarian/crypto-lab-commit-gate) — Pedersen / hash commitments (committing to a *value*, a different mechanism from committing an AEAD to its *key*).

8. **Attack Challenge: build one ciphertext for two contexts** — students write the forgery themselves in the shared Crypto Lab student runner (`crypto-lab-hidden-bit`, pinned at a reviewed commit), and the page's checker decrypts what they submit. The same program then meets a committing scheme. Five exercises use the commitment games of Bellare and Hoang ([*Efficient Schemes for Committing Authenticated Encryption*](https://doi.org/10.1007/978-3-031-07085-3_29), EUROCRYPT 2022):
   - two given keys against AES-GCM (CMT-1 broken), then against CAU-C1 (CMT-1 holds);
   - a 24-bit-tag CAU-C1 broken by a birthday search over keys;
   - two associated-data strings with one CAU-C1 ciphertext (CMT-3 broken), then against CAU-C4 = HtE[CAU-C1] (CMT-4 holds).

   The game, the predictions and the checker's 14 tested mutations are in [docs/attack-challenge.md](docs/attack-challenge.md).

## Build & Verify

Real crypto only: AES-GCM, AES-CTR (for raw block / keystream access), HMAC-SHA-256, and SHA-256 all come from WebCrypto. GF(2¹²⁸), GHASH, and the tag are hand-rolled so the polynomial is inspectable, then checked against the spec.

- **54 unit tests** (Vitest), including **3 GCM known-answer tests** from [McGrew–Viega Appendix B, Test Cases 1–3](https://csrc.nist.rip/groups/ST/toolkit/BCM/documents/proposedmodes/gcm/gcm-spec.pdf), verified both as tags matching those vectors and as full ciphertext+tag matching WebCrypto. [NIST SP 800-38D](https://doi.org/10.6028/NIST.SP.800-38D) is cited separately for the standardized construction and authentication-assurance guidance. Also included are a **50-pair property test** (the forgery holds across random keys/nonces), a raw-payload region test (the image path), the keystream-difference constraint, and failed/ambiguous defense-evidence controls.
- KAT / core files: [`ghash.test.ts`](src/crypto/ghash.test.ts) (GCM KATs), [`gf128.test.ts`](src/crypto/gf128.test.ts) (field arithmetic + inverse), [`salamander.test.ts`](src/crypto/salamander.test.ts) (the two-key forgery, verified by WebCrypto), [`commit.test.ts`](src/crypto/commit.test.ts) (actual counterexample and ordinary controls), [`commit-evidence.test.ts`](src/crypto/commit-evidence.test.ts) (failed/ambiguous controls never become commitment proofs).
- The Attack Challenge's CAU-C1 and CAU-C4 ([`cau.ts`](src/crypto/cau.ts)) are hand-rolled on this page's GHASH and WebCrypto's AES and HMAC. They are held to vectors from a separate Python implementation; no published CAU-C1 test vectors exist to check them against. The tests also check that CAU-C1's ciphertext body equals WebCrypto's GCM body. The challenge's public AES oracle uses `@noble/ciphers` AES-ECB, so a program can run thousands of keys within the runner's time limit. It is checked against FIPS-197 and WebCrypto. [`npm run test:student-mutations`](mutations/check-student-challenge.mjs) breaks the checker and the constructions 14 ways, and each break must fail a named test.
- **CI gates the deploy on two Playwright suites:** a functional suite ([`e2e/forge.spec.ts`](e2e/forge.spec.ts)) asserting the forgery, verdict separation, tamper rejection, tag-equality visual, and evidence labels; and an **accessibility gate** (`@axe-core/playwright`) scanning the production build for zero WCAG 2.1 A/AA violations in the configured **dark** theme at desktop and 380px. Either failing blocks the Pages deploy.

```bash
npm test && npm run build && npm run test:a11y
```

## What's Real vs. Simulated

- **Real:** every AES-GCM encryption/decryption and tag verification; the GF(2¹²⁸) collision solve; the two-image forgery (two procedural glyphs recovered **byte-exact as RGB**, both tags verified); the fix-panel verifiers. Forgeries are accepted by WebCrypto itself.
- **Simulated / scoped:** each reader's payload sits at its own block offset, and each reader is pointed at its region (a 4-byte marker for text, a known region boundary for images). The original attack folded both payloads into a **single self-describing file** using format slack (e.g. JPEG/PNG comment segments) so one decoder renders each side; that's more file-format engineering on the same root cause. This demo implements no CFRG draft in full and is not an AEAD zoo.
- **What it does NOT prove:** that AES-GCM's confidentiality or integrity is broken (they aren't), that this recovers any key, or that "AEADs" in general lack commitment. It proves exactly one thing: a verifying AES-GCM tag does not commit to the key.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Research review extension 31 October 2026

R20261031-11: A source-linked comparison separates authenticity, full-context commitment, passive leakage, restricted differential faults, stronger stuck-at faults and combined fault-then-leak models. A complete claim needs type, location, count, timing, leakage and allowed decryption queries. The comparison grants no implementation a physical-security verdict.

## Citation review 15 November 2026

The *Fast Message Franking* reference was given as "CRYPTO 2018/2019". There is one conference version: Dodis, Grubbs, Ristenpart and Woodage, *Fast Message Franking: From Invisible Salamanders to Encryptment*, CRYPTO 2018, LNCS, pp. 155–186 ([DOI 10.1007/978-3-319-96884-1_6](https://doi.org/10.1007/978-3-319-96884-1_6)); the IACR accepted-papers list for Crypto 2018 (Santa Barbara, 19–23 August 2018) carries it, and the "2019" is the full version posted as [ePrint 2019/016](https://eprint.iacr.org/2019/016). Both the README and `src/ui/abuse.ts` now say so.
