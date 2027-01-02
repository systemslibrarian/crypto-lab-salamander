# Salamander — key commitment in AEAD

**One AES-GCM ciphertext that decrypts to two different valid plaintexts under two different keys — both tags verifying, both readers convinced.** A browser teaching demo of *key commitment* and the *invisible-salamanders* attack.

> Not production crypto — a teaching demo. The headline and image forgeries run real AES-GCM in your browser and are accepted by WebCrypto's own verifier. The Challenge's custom CAU controls are separate tested constructions, not WebCrypto modes.

## What It Is

AES-GCM (SP 800-38D) is an **AEAD**: successful authenticated decryption gives probabilistic integrity assurance for the supplied key, nonce, ciphertext, associated data, and tag. It does not independently prove a sender, the historical origin of the bytes, or which key uniquely owns the record. Almost every secure connection on the internet relies on AEAD.

AES-GCM is **not key-committing**. In the main exhibit's block-aligned, empty-AAD case, its tag is `T = GHASH_H(C ‖ L) ⊕ E_K(J0)`, where `L` encodes the zero AAD length and ciphertext length. The general construction hashes padded AAD, padded ciphertext, and both encoded lengths. Given two keys you get two `H = E_K(0¹²⁸)` values and two tag equations that share the same ciphertext blocks. Leave one ciphertext block free and "both tags must match" becomes a single linear equation over **GF(2¹²⁸)** — solve it, and one ciphertext verifies under both keys, decrypting to two different messages.

The security model this breaks: any system that treats a verifying tag as proof of *which* key, or *which* message, was really sent. It is a **"system fails, primitive holds"** result — AES-GCM's integrity guarantee is intact; the guarantee callers *assumed* was never given.

- **Primitives:** AES-GCM (SP 800-38D); GHASH as a polynomial over GF(2¹²⁸); HMAC-SHA-256 (fix panel; the franking commitment and the server's reporting tag in panel 7, checked against RFC 4231); SHA-256 (folk-fix; the attachment digest in panel 7).
- **Attack:** invisible salamanders / key non-commitment (Dodis, Grubbs, Ristenpart, Woodage, *Fast Message Franking*, [CRYPTO 2018](https://doi.org/10.1007/978-3-319-96884-1_6), pp. 155–186; full version [ePrint 2019/016](https://eprint.iacr.org/2019/016)); the Facebook Messenger message-franking finding.
- **Security model:** teaching demo, per-session in-memory keys, no backend, no persistence.
- **Challenge:** write `def build_input() -> bytes:` in Python, run it against five fresh commitment games, inspect the measured result, and optionally compare the same program in JavaScript.

## Exhibits

1. **The two-key ciphertext** — type the message each reader should see; forge one real ciphertext+tag; watch WebCrypto accept it under both keys. The **cryptographic result** (each tag verifies, honestly green) and the **security verdict** (ALARM: key ambiguity) are rendered as two separate indicators — never collapsed. A "flip one ciphertext byte" control shows the tag still detects tampering: integrity holds, commitment is simply absent.
2. **Two pictures, one ciphertext** — the dramatic form: one ciphertext, two keys, two different images, both tags verified. Each reader's card shows the coherent image their key reveals *and* the region they don't own rendered as noise — that noise is literally `KS₁ ⊕ KS₂`.
3. **The catch: why not two arbitrary messages?** — the honesty exhibit. Try to force both readers to see chosen text at the *same* offset and hit the wall: `P₁ ⊕ P₂ = KS₁ ⊕ KS₂` is a fixed pad, so you get exactly one free message per offset. This is *why* the attack gives each reader its own offset.
4. **The math, stepped** — the GCM tag as a polynomial in `H`, the two hash subkeys, and the single GF(2¹²⁸) linear equation, solved with a real field inverse. The two tags are shown byte-for-byte **differing before** the solve and **identical after**. Steps reveal on click, never on a timer.
5. **The blind moderator** — the abuse-reporting scenario: one attachment, the recipient is harassed and reports it, the service decrypts the same bytes and sees something harmless. Both tags verify; the report can't be substantiated. The original Facebook Messenger blind spot.
6. **The fix: commit to the key** — one actual two-key counterexample against "hash the key into the AAD", plus two **ordinary honest-encryption/random-wrong-key controls** for constant-prefix padding and an illustrative HMAC tag. Bare GCM also normally rejects a random wrong key, so those controls do not establish added commitment or show a defense stopping the displayed forgery. Each row identifies its evidence kind and verifier outcomes; no successful control is a commitment proof.

   Key binding is computational under cryptographic assumptions, not a guarantee that different keys always yield different outputs. The cited AES-GCM padding analysis gives about 64-bit commitment security for this one 128-bit zero block; two blocks target 128 bits. The custom `HMAC(K, nonce)` illustration does not implement the paper's analyzed generic transform with separately derived encryption and commitment keys. No binding proof for that custom construction is claimed here.
7. **Franking done right** — the honest construction, as the [Messenger Secret Conversations Technical Whitepaper](https://about.fb.com/wp-content/uploads/2016/07/messenger-secret-conversations-technical-whitepaper.pdf) (version 2.0, 18 May 2017) describes it and as Grubbs, Lu and Ristenpart ([CRYPTO 2017](https://doi.org/10.1007/978-3-319-63697-9_3), Figure 3) formalise it. The sender picks a fresh 256-bit franking key K_f, puts it inside the record, and commits: `C2 = HMAC-SHA-256(K_f, record)`. The record (with K_f) is AES-GCM-encrypted end to end; C2 travels outside, and the server tags it with the conversation context, `a = HMAC-SHA-256(K_FB, C2 ‖ md)`. The recipient displays a message only if its opening matches C2. A report sends the record, K_f and the context; the server recomputes C2 and checks `a`. Four parts, every badge computed:
   - **A.** one message sent, delivered and reported: the honest report is accepted; a swapped message (same K_f and tag) and a re-attributed sender are refused;
   - **B.** GLR's receiver- and sender-binding games (Figure 5), played by the two views of one salamander ciphertext: the adversary wins r-BIND against AES-GCM taken as a committing AEAD and loses against the HMAC commitment; it wins s-BIND against a client that skips the C2 check and loses against CtE2, whose decryption runs Ver;
   - **C.** the same two-key attachment as panels 1–5, franked honestly: both AES-GCM tags still verify, but one C2 admits one opening, so either the recipient is shown the abusive view and a report proves it, or the recipient's check discards it;
   - **D.** the scoped negative claim: *franking binds a report to the bytes that were franked, not to an attachment those bytes only point at.* The 2017 attachment path (Dodis et al., Section 3 and Figure 1) is replayed: the franked message carries an attachment id, an AES-GCM key and a SHA-256 digest; the sender sends the same id twice with two keys; all ten enforced checks pass, the recipient is shown the abusive attachment, and the report — one plaintext per id, as the 2017 server built it — holds only the innocuous one. The same report without deduplication (Facebook's server-side fix) holds both.

   A verified report proves that this exact message was sent by that sender in that conversation. It does not prove the message is abusive or true, and a report hands the reported message to the server in plaintext.
8. **Which AEADs are affected** — per construction, without generalizing: AES-GCM, ChaCha20-Poly1305, and AES-GCM-SIV are not committing; Ascon is a sponge AEAD whose committing security is construction-specific. Includes the bridge from two keys to the **partitioning-oracle** key-search attack.
9. **Challenge: build one ciphertext for two contexts** — students write the construction in Python using the shared Crypto Lab runner (`crypto-lab-hidden-bit` release `2026.12.10.1`, Pyodide `314.0.8`), and the checker decrypts what they submit. Python is selected by default; Salamander retains its authorized JavaScript toggle. Five exercises use Bellare and Hoang’s commitment games ([doi:10.1007/978-3-031-07085-3_29](https://doi.org/10.1007/978-3-031-07085-3_29)):
   - two given keys against AES-GCM (CMT-1 broken), then against CAU-C1 (CMT-1 holds);
   - a 24-bit-tag CAU-C1 broken by a birthday search over keys;
   - two associated-data strings with one CAU-C1 ciphertext (CMT-3 broken), then against CAU-C4 = HtE[CAU-C1] (CMT-4 holds).

   The contract, predictions, source trail and checker mutations are in [docs/attack-challenge.md](docs/attack-challenge.md). The [take-home kit](python/README.md) plays the same five games with the same rules, limits and result words, using `cryptography` for AES; it runs the student's program in a separate Python process.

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

- **Facebook Messenger message franking** — the motivating break: a single attachment could be abusive to the recipient yet decrypt to something innocuous during moderation, defeating abuse reporting. The text-message franking itself (the whitepaper's HMAC commitment, GLR's CtE2) was not what broke; the attachment was AES-GCM, referenced by id from a franked message, and the report kept one plaintext per id. Panel 7 replays that path.
- **Partitioning-oracle attacks** (Len–Grubbs–Ristenpart, USENIX Security 2021) — the authors built password/PSK recovery against Shadowsocks and separately surveyed early nonconforming OPAQUE implementations as potentially vulnerable; those are different kinds of evidence.
- **The fix landscape** — Albertini et al., *How to Abuse and Fix Authenticated Encryption Without Key Commitment* (USENIX Security 2022); Bellare–Hoang committing-AEAD transforms; ongoing CFRG key-commitment work.

## How to Run Locally

```bash
npm install
npm run dev        # http://localhost:4668/crypto-lab-salamander/
npm test           # unit tests + spec KATs
npm run test:python # native Python kit and independent fixtures
npm run build      # type-check + production build
npm run test:a11y  # WCAG 2.1 AA gate (dark, desktop/380px) against the built site
npm run test:franking-vectors    # panel 7's expected values, re-derived in Python
npm run test:franking-mutations  # panel 7's 18 mechanism mutations, each killed by a named test
```

## Build & Verify

Real crypto only: AES-GCM, AES-CTR (for raw block / keystream access), HMAC-SHA-256, and SHA-256 all come from WebCrypto. GF(2¹²⁸), GHASH, and the tag are hand-rolled so the polynomial is inspectable, then checked against the spec.

- **101 unit tests** (Vitest), including **3 GCM known-answer tests** from [McGrew–Viega Appendix B, Test Cases 1–3](https://csrc.nist.gov/projects/block-cipher-techniques/bcm/modes-development), verified both as tags matching those vectors and as full ciphertext+tag matching WebCrypto. [NIST SP 800-38D](https://doi.org/10.6028/nist.sp.800-38d) is cited separately for the standardized construction and authentication-assurance guidance. Also included are a **50-pair property test** (the forgery holds across random keys/nonces), a raw-payload region test (the image path), fixed Python serializations, 76 decisions that the page and the kit must make alike, the keystream-difference constraint, Further reading pins, and failed/ambiguous defense-evidence controls. Panel 7 adds 30 of them: the [RFC 4231](https://doi.org/10.17487/rfc4231) HMAC-SHA-256 test cases 1–4, 6 and 7 (cases 6 and 7 exceed one block), two franking-flow vectors — record, C2, C1, md and the server tag — that [`scripts/franking-vectors.py`](scripts/franking-vectors.py) derives independently in Python (no published vectors exist for the flow), and the binding games, the salamander tie-in and the attachment replay, with every fail-closed path a named test. The native kit adds **21 Python tests** over the same fixtures and solution/control pairs, including programs that try to reach the game through the kit's runner.
- KAT / core files: [`ghash.test.ts`](src/crypto/ghash.test.ts) (GCM KATs), [`gf128.test.ts`](src/crypto/gf128.test.ts) (field arithmetic + inverse), [`salamander.test.ts`](src/crypto/salamander.test.ts) (the two-key forgery, verified by WebCrypto), [`commit.test.ts`](src/crypto/commit.test.ts) (actual counterexample and ordinary controls), [`commit-evidence.test.ts`](src/crypto/commit-evidence.test.ts) (failed/ambiguous controls never become commitment proofs).
- The Challenge's CAU-C1 and CAU-C4 ([`cau.ts`](src/crypto/cau.ts)) are hand-rolled on this page's GHASH and WebCrypto's AES and HMAC. Browser TypeScript and native [`python/oracle.py`](python/oracle.py) independently reproduce the shared multi-block [`vectors.json`](python/fixtures/vectors.json); no published CAU-C1 test vectors exist to check them against. The tests also check that CAU-C1's ciphertext body equals WebCrypto's GCM body. The public AES oracle uses `@noble/ciphers` AES-ECB in the browser and `cryptography` in the kit. [`npm run test:student-mutations`](mutations/check-student-challenge.mjs) breaks the checker, the constructions and the game rules 25 ways, and each break must fail a named test. [`npm run test:franking-mutations`](mutations/check-franking.mjs) breaks panel 7's commitment, tags, checks and verdicts 18 ways (15 owned by unit tests, 3 by the browser claims suite, including deleting the negative-claim sentence); each must build, move the bundle hash and fail its named test.
- **CI gates the deploy on 30 Playwright tests:** the headline forgery and claims, the standard Challenge identity and lifecycle, real Python success/control runs, named fail-closed paths, the initially visible Further reading list, panel 7's claims (each re-derived with `node:crypto`, including the negative-claim fixture), and an **accessibility gate** (`@axe-core/playwright`) scanning the production build for zero WCAG 2.1 A/AA violations in both palettes at desktop and 380px. Any failure blocks the Pages deploy.

```bash
npm test
npm run test:python
npm run build
npm run test:a11y
```

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Two-key salamander forgery, Two visual views, Shared-ciphertext constraint, Abuse-reporting failure, Challenge, Honest message franking.** Yevgeniy Dodis, Paul Grubbs, Thomas Ristenpart and Joanne Woodage, “Fast Message Franking: From Invisible Salamanders to Encryptment,” Advances in Cryptology – CRYPTO 2018, 2018, pp. 155–186. [doi:10.1007/978-3-319-96884-1_6](https://doi.org/10.1007/978-3-319-96884-1_6). Two-key salamander forgery: The Collide-GCM subsection and Figure 2 give the two-known-key GCM collision method that motivates the lab’s one-ciphertext, two-plaintext construction. Two visual views: The search and file-format subsection explains how self-describing files can carry two views; the lab’s separately declared image regions are a conceptual reconstruction, not the paper’s attachment bytes. Shared-ciphertext constraint: The Collide-GCM subsection makes the two plaintexts share the relation fixed by the common ciphertext and the two CTR keystreams; arbitrary independent payloads are not promised. Abuse-reporting failure: The introduction and Section 3 separate ordinary tag validity from the sender-binding property needed by message-franking abuse reports. Challenge: The Collide-GCM subsection supplies the known-key construction used by the first exercise; its protocol consequences stay separate from ordinary AEAD forgery. Honest message franking: Section 3 and its Figure 1 give the attachment franking path and the report step that kept one plaintext per attachment id; the lab’s replay follows that figure with its own byte layout.
- **Honest message franking.** Paul Grubbs, Jiahui Lu and Thomas Ristenpart, “Message Franking via Committing Authenticated Encryption,” Advances in Cryptology – CRYPTO 2017, 2017, pp. 66–97. [doi:10.1007/978-3-319-63697-9_3](https://doi.org/10.1007/978-3-319-63697-9_3). Figure 3 gives Facebook’s franking protocol, Figure 5 the sender- and receiver-binding games, and Figure 12 the commit-then-encrypt schemes CtE1 and CtE2; the exhibit runs CtE2 with the HMAC commitment, as deployed.
- **Honest message franking.** Facebook, “Messenger Secret Conversations Technical Whitepaper,” version 2.0, 18 May 2017. [Official source (no DOI)](https://about.fb.com/wp-content/uploads/2016/07/messenger-secret-conversations-technical-whitepaper.pdf). The Franking section defines the franking key carried inside the message, the franking tag over the serialized message, the server’s reporting tag over that tag and the conversation context, and the recipient’s check before display; the Attachments section describes the message that carries an attachment’s id, key and hash.
- **Commitment repairs, Challenge.** Mihir Bellare and Viet Tung Hoang, “Efficient Schemes for Committing Authenticated Encryption,” Advances in Cryptology – EUROCRYPT 2022, 2022, pp. 845–875. [doi:10.1007/978-3-031-07085-3_29](https://doi.org/10.1007/978-3-031-07085-3_29). Commitment repairs: Figure 8 and its commitment theorem define CAU-C1 and the Davies–Meyer argument; Section 3 gives the hash-then-encrypt route to fuller context commitment. Challenge: Section 3 defines the commitment games used by the checker, while Figure 8 and its commitment theorem support the CAU-C1 exercises and their assumptions.
- **Commitment repairs, Affected constructions and partitioning oracles.** Ange Albertini, Thai Duong, Shay Gueron, Stefan Kölbl, Atul Luykx and Sophie Schmieg, “How to Abuse and Fix Authenticated Encryption Without Key Commitment,” 31st USENIX Security Symposium, 2022, pp. 3291–3308. [Official source (no DOI)](https://www.usenix.org/conference/usenixsecurity22/presentation/albertini). Commitment repairs: Section 5 analyzes padding and explicit key-binding repairs under stated assumptions; a finite failed control is not promoted to a proof. Affected constructions and partitioning oracles: Sections 3–5 show that commitment failures and fixes are construction-specific, including algebra that differs between GCM, Poly1305-based schemes and GCM-SIV.
- **Commitment attacks beyond GCM.** Sanketh Menda, Julia Len, Paul Grubbs and Thomas Ristenpart, “Context Discovery and Commitment Attacks: How to Break CCM, EAX, SIV, and More,” Advances in Cryptology – EUROCRYPT 2023, 2023, pp. 379–407. [doi:10.1007/978-3-031-30634-1_13](https://doi.org/10.1007/978-3-031-30634-1_13). Breaks commitment for CCM, EAX and SIV, three schemes the affected-AEADs exhibit does not list, and adds the context-discovery attacks of its title: more evidence for that exhibit’s rule that commitment is stated construction by construction.
- **GCM assurance and scope, GCM equation and vectors.** M J Dworkin, “Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC,” NIST Special Publication 800-38D, 2007. [doi:10.6028/nist.sp.800-38d](https://doi.org/10.6028/nist.sp.800-38d). GCM assurance and scope: Sections 5 and 7 define authenticated decryption as plaintext or FAIL for the supplied key, nonce, associated data, ciphertext and tag; they do not assert sender identity or a unique key. GCM equation and vectors: Sections 6 and 7 define GHASH, its padding, the length block and the full GCM tag computation summarized by the displayed equation.
- **GCM equation and vectors.** David A. McGrew and John Viega, “The Galois/Counter Mode of Operation (GCM),” submission to NIST, original work 2004, revised specification posted 2005. [Official source (no DOI)](https://csrc.nist.gov/projects/block-cipher-techniques/bcm/modes-development). Appendix B supplies the numbered known-answer vectors used by the lab’s independent fixture tests.
- **Honest message franking.** M. Nystrom, “Identifiers and Test Vectors for HMAC-SHA-224, HMAC-SHA-256, HMAC-SHA-384, and HMAC-SHA-512,” RFC 4231, 2005. [doi:10.17487/rfc4231](https://doi.org/10.17487/rfc4231). Section 4 supplies the HMAC-SHA-256 known answers, test cases 1–4, 6 and 7, that check the commitment primitive; cases 6 and 7 exceed one SHA-256 block.
- **Affected constructions and partitioning oracles, What this lab does not show.** S. Gueron, A. Langley and Y. Lindell, “AES-GCM-SIV: Nonce Misuse-Resistant Authenticated Encryption,” RFC 8452, 2019. [doi:10.17487/rfc8452](https://doi.org/10.17487/rfc8452). Affected constructions and partitioning oracles: Section 9 states the nonce-repetition policy and equality leakage of GCM-SIV; misuse resistance does not by itself imply key commitment. What this lab does not show: Section 9 treats nonce repetition under one key, which is a different question from the two-key commitment game demonstrated here.
- **Commitment, leakage and fault scope.** Chandranan Dhar, Jordan Ethan, Ravindra Jejurikar, Mustafa Khairallah, Eik List and Sougata Mandal, “Context-Committing Security of Leveled Leakage-Resilient AEAD,” IACR Transactions on Symmetric Cryptology 2024(2), 2024, pp. 348–370. [doi:10.46586/tosc.v2024.i2.348-370](https://doi.org/10.46586/tosc.v2024.i2.348-370). The introduction states the component and key-relationship assumptions behind its leakage-resilient context-commitment constructions.
- **Commitment, leakage and fault scope.** Sayandeep Saha, Mustafa Khairallah and Thomas Peyrin, “Exploring Integrity of AEADs with Faults: Definitions and Constructions,” IACR Transactions on Symmetric Cryptology 2022(4), 2022, pp. 291–324. [doi:10.46586/tosc.v2022.i4.291-324](https://doi.org/10.46586/tosc.v2022.i4.291-324). Sections 5–7 keep the fault type, injection location, timing and idealized-hash assumptions attached to each integrity result.
- **Commitment, leakage and fault scope.** Thomas Peters, Sayandeep Saha, Yaobin Shen and François-Xavier Standaert, “On Constructing AEs with Leakage and Faults,” IACR Transactions on Symmetric Cryptology 2025(4), 2025, pp. 199–230. [doi:10.46586/tosc.v2025.i4.199-230](https://doi.org/10.46586/tosc.v2025.i4.199-230). The introduction distinguishes stuck-at, differential and combined leakage-and-fault models and their separate query restrictions.
- **Affected constructions and partitioning oracles.** Julia Len, Paul Grubbs and Thomas Ristenpart, “Partitioning Oracle Attacks,” 30th USENIX Security Symposium, 2021, pp. 195–212. [Official source (no DOI)](https://www.usenix.org/conference/usenixsecurity21/presentation/len). The introduction and attack sections require both a manageable candidate-key set and a useful acceptance signal; this does not amount to brute-forcing arbitrary AES keys.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [AEGIS Gate](https://systemslibrarian.github.io/crypto-lab-aegis-gate/)
- [Nonce Guard](https://systemslibrarian.github.io/crypto-lab-nonce-guard/)
- [Nonce Collision](https://systemslibrarian.github.io/crypto-lab-nonce-collision/)
- [Ascon](https://systemslibrarian.github.io/crypto-lab-ascon/)
- [Commit Gate](https://systemslibrarian.github.io/crypto-lab-commit-gate/)

<!-- END GENERATED RELATED DEMOS -->

## What's Real vs. Simulated

- **Real:** every AES-GCM encryption/decryption and tag verification; every franking commitment, server tag, recipient check and report check in panel 7 (WebCrypto HMAC-SHA-256, AES-GCM and SHA-256); the GF(2¹²⁸) collision solve; the two-image forgery (two procedural glyphs recovered **byte-exact as RGB**, both tags verified); the fix-panel verifiers. Forgeries are accepted by WebCrypto itself.
- **Simulated / scoped (panel 7):** the record layout (marker ‖ length ‖ body ‖ K_f) and the context encoding are this lab's own, because neither source publishes bytes; the server, its key store and its report builder are in-page functions; the attachment replay follows Dodis et al.'s Figure 1 and the whitepaper's Attachments section, with text payloads standing in for images.
- **Simulated / scoped:** each reader's payload sits at its own block offset, and each reader is pointed at its region (a 4-byte marker for text, a known region boundary for images). The original attack folded both payloads into a **single self-describing file** using format slack (e.g. JPEG/PNG comment segments) so one decoder renders each side; that's more file-format engineering on the same root cause. This demo implements no CFRG draft in full and is not an AEAD zoo.
- **What it does NOT prove:** that AES-GCM's confidentiality or integrity is broken (they aren't), that this recovers any key, or that "AEADs" in general lack commitment. It proves exactly one thing: a verifying AES-GCM tag does not commit to the key.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Research review extension 31 October 2026

R20261031-11: A source-linked comparison separates authenticity, full-context commitment, passive leakage, restricted differential faults, stronger stuck-at faults and combined fault-then-leak models. A complete claim needs type, location, count, timing, leakage and allowed decryption queries. The comparison grants no implementation a physical-security verdict.

## Citation review 15 November 2026

The *Fast Message Franking* reference was given as "CRYPTO 2018/2019". There is one conference version: Dodis, Grubbs, Ristenpart and Woodage, *Fast Message Franking: From Invisible Salamanders to Encryptment*, CRYPTO 2018, LNCS, pp. 155–186 ([DOI 10.1007/978-3-319-96884-1_6](https://doi.org/10.1007/978-3-319-96884-1_6)); the IACR accepted-papers list for Crypto 2018 (Santa Barbara, 19–23 August 2018) carries it, and the "2019" is the full version posted as [ePrint 2019/016](https://eprint.iacr.org/2019/016). Both the README and `src/ui/abuse.ts` now say so.
