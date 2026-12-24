# Challenge: one ciphertext, two contexts

Worksheet for instructors and students. The challenge is the **Challenge**
section of the live page. This file states the games and the predictions with
their sources, and explains how the checker itself is tested.

## The games (Bellare and Hoang, EUROCRYPT 2022)

“The paper” below is Mihir Bellare and Viet Tung Hoang, “Efficient Schemes for
Committing Authenticated Encryption”, doi:10.1007/978-3-031-07085-3_29. The games are
in its §3. (Numbers such as CL2704 are entries in this lab’s own paper catalog.)

Each level ℓ fixes what a ciphertext must commit to, called WiC_ℓ: WiC₁ = K,
WiC₃ = (K, N, A), WiC₄ = (K, N, A, M).

- **CMTD-ℓ:** produce a ciphertext C and two tuples (Kᵢ, Nᵢ, Aᵢ, Mᵢ) whose WiC_ℓ
  values differ, such that C decrypts to Mᵢ under each tuple.
- **CMT-ℓ:** produce two such tuples that encrypt to the same C.

The two forms are equivalent for tidy schemes, and every scheme here is tidy.
The checker decides the first three exercises by decrypting (CMTD) and the last
two by encrypting (CMT), and it records both verdicts in the exported JSON. The
tests require the two verdicts to agree on every worked and known-bad answer.

Python programs use the canonical `def build_input() -> bytes:` entry point.
The first two exercises return `c || m1 || m2` (64 bytes); the truncated-tag
exercise returns `key1 || key2 || aad1 || aad2 || c || m1 || m2` (115 bytes);
the associated-data exercises return `aad1 || aad2` (64 bytes, two 32-byte
strings). The JavaScript toggle retains the equivalent named-record form.

## The constructions

| Scheme | Level met | Level broken here | Source |
|---|---|---|---|
| AES-GCM | none | CMT-1 | The paper, §1, citing earlier attacks |
| CAU-C1[AES, GHASH, 128] | CMT-1 | CMT-3 | Thm 5.1 (CMT-1). The CMT-3 break is derived and tested by this lab, not stated in the paper. |
| CAU-C1 with a 24-bit tag | CMT-1 only to about 2¹² work | CMT-1 | The paper, discussion after Thm 5.1 |
| CAU-C4 = HtE[CAU-C1, H] | CMT-4 | — | Thm 3.1 |

CAU-C1 (the paper, Fig. 8) is GCM with one change: the tag is S = E_K(V) ⊕ V, where
V = pad(N) ⊕ GHASH_L(A, C) and L = E_K(0). HtE's H is HMAC-SHA-256 keyed by K over
N ‖ A, truncated to 128 bits. The paper writes HMAC-SHA256(K‖N‖A)[1:k], and
reading K as the HMAC key is this lab's choice.

## Exercises and predictions, written before the code

| Exercise | Worked program | Predicted success |
|---|---|---|
| GCM, two given keys | solve the tag equation for one free block | 1 (fails only if H₁ = H₂: 2⁻¹²⁸) |
| CAU-C1, same task | the same program | 0 |
| CAU-C1, 24-bit tag | birthday search over 8192 keys, then steer A | 0.865 (2048: 0.117; 4096: 0.393; 12288: 0.989) |
| CAU-C1, same key, two ADs | GHASH collision with d₀ = d₁ · H⁻¹ | 1 |
| CAU-C4, same task | the same program | 0 |

The birthday figures assume AES behaves as an ideal cipher:
success ≈ 1 − exp(−q(q−1)/2²⁵). Zero wins in n games is not a proof of security,
only a 95% upper bound of about 3.8/n on this program's success rate.

The AES oracle's 16,384-block budget counts work done **through the oracle**.
A program that carries its own AES is bounded only by the time limit: 4 seconds
per game in Python, 2 seconds in JavaScript. One game allows 1,024 oracle calls.

## How the checker is tested

`src/crypto/cmt-challenge.test.ts` checks the following:

- **The AES oracle.** It matches FIPS-197 C.1 and WebCrypto.
- **The constructions.** CAU-C1 and CAU-C4 reproduce vectors from a separate
  Python implementation over multi-block inputs. CAU-C1's body equals WebCrypto's
  GCM body. Its GHASH reproduces WebCrypto's GCM tag under GCM's tag rule.
- **The worked programs.** They reach the outcomes in the table above.
- **Answers that must lose:**
  - an honest single encryption;
  - stated messages that do not match the decryptions;
  - equal keys;
  - equal associated data;
  - an inversion program that would beat CAU-C1 without its feed-forward;
  - a pair that collides on 8 tag bits but not on 24.
- **Game rules.** Parameters are fresh in every game and come from the browser's
  secure random source, so a replayed winning answer loses. The AES budget is
  exactly 16,384 blocks. Errors are fatal. No answer is scored while a query is
  outstanding.

`src/crypto/cmt-decisions.test.ts` and the take-home kit's `tests/test_kit.py` play
the same 76 cases from `python/fixtures/decisions.json`: wins, near misses, wrong
formats, wrong calls and budget limits. The page and the kit must give the same
result and the same words. The answers in that file were computed with separate
Python code.

`npm run test:student-mutations` applies 25 mutations to the checker, the
constructions and the game. Each breaks the success check, not the display, and
each must be caught by its named owning assertion. The evidence is in
`docs/evidence/student-challenge-mutations.json` and in each CI run's artifact.

## What this cannot show

- A full-length tag collision. With a 128-bit tag that takes about 2⁶⁴ work.
- CL2704's succinct commitment (doi:10.1007/978-3-031-68385-5_10).
- CL7844's EwC (doi:10.1007/978-981-96-0947-5_11). It needs a 256-bit-block cipher,
  which WebCrypto does not offer.
- OCH (CL5195, doi:10.1145/3719027.3765224). It is built on the Areion
  permutation, which WebCrypto does not offer. Its own paper equates its context
  commitment with the paper's CMT-4.

## Further reading

- Two-key salamander forgery and the visual/abuse-reporting exhibits — Yevgeniy Dodis, Paul Grubbs, Thomas Ristenpart and Joanne Woodage, “Fast Message Franking: From Invisible Salamanders to Encryptment,” *Advances in Cryptology – CRYPTO 2018*, 2018, pp. 155–186. [doi:10.1007/978-3-319-96884-1_6](https://doi.org/10.1007/978-3-319-96884-1_6).
- Challenge and commitment repairs — Mihir Bellare and Viet Tung Hoang, “Efficient Schemes for Committing Authenticated Encryption,” *Advances in Cryptology – EUROCRYPT 2022*, 2022, pp. 845–875. [doi:10.1007/978-3-031-07085-3_29](https://doi.org/10.1007/978-3-031-07085-3_29).
- Affected constructions and fixes — Ange Albertini, Thai Duong, Shay Gueron, Stefan Kölbl, Atul Luykx and Sophie Schmieg, “How to Abuse and Fix Authenticated Encryption Without Key Commitment,” *31st USENIX Security Symposium*, 2022, pp. 3291–3308. [USENIX publication (no DOI)](https://www.usenix.org/conference/usenixsecurity22/presentation/albertini).
- GCM assurance and the tag equation — M J Dworkin, “Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC,” *NIST Special Publication 800-38D*, 2007. [doi:10.6028/nist.sp.800-38d](https://doi.org/10.6028/nist.sp.800-38d).
- GCM known-answer vectors — David A. McGrew and John Viega, “The Galois/Counter Mode of Operation (GCM),” submission to NIST, original work 2004, revised specification posted 2005. [NIST mode-development page (no DOI)](https://csrc.nist.gov/projects/block-cipher-techniques/bcm/modes-development).
- GCM-SIV nonce scope — S. Gueron, A. Langley and Y. Lindell, “AES-GCM-SIV: Nonce Misuse-Resistant Authenticated Encryption,” *RFC 8452*, 2019. [doi:10.17487/rfc8452](https://doi.org/10.17487/rfc8452).
- Leakage-resilient context commitment — Chandranan Dhar, Jordan Ethan, Ravindra Jejurikar, Mustafa Khairallah, Eik List and Sougata Mandal, “Context-Committing Security of Leveled Leakage-Resilient AEAD,” *IACR Transactions on Symmetric Cryptology* 2024(2), 2024, pp. 348–370. [doi:10.46586/tosc.v2024.i2.348-370](https://doi.org/10.46586/tosc.v2024.i2.348-370).
- Fault-integrity scope — Sayandeep Saha, Mustafa Khairallah and Thomas Peyrin, “Exploring Integrity of AEADs with Faults: Definitions and Constructions,” *IACR Transactions on Symmetric Cryptology* 2022(4), 2022, pp. 291–324. [doi:10.46586/tosc.v2022.i4.291-324](https://doi.org/10.46586/tosc.v2022.i4.291-324).
- Combined leakage-and-fault scope — Thomas Peters, Sayandeep Saha, Yaobin Shen and François-Xavier Standaert, “On Constructing AEs with Leakage and Faults,” *IACR Transactions on Symmetric Cryptology* 2025(4), 2025, pp. 199–230. [doi:10.46586/tosc.v2025.i4.199-230](https://doi.org/10.46586/tosc.v2025.i4.199-230).
- Partitioning-oracle requirements — Julia Len, Paul Grubbs and Thomas Ristenpart, “Partitioning Oracle Attacks,” *30th USENIX Security Symposium*, 2021, pp. 195–212. [USENIX publication (no DOI)](https://www.usenix.org/conference/usenixsecurity21/presentation/len).
