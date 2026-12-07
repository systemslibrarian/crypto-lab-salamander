# Attack Challenge: one ciphertext, two contexts

Worksheet for instructors and students. The challenge is the **Attack Challenge**
section of the live page. This file states the games and the predictions with
their sources, and explains how the checker itself is tested.

## The games (Bellare and Hoang, EUROCRYPT 2022)

Master Catalog CL2697, doi:10.1007/978-3-031-07085-3_29, §3.

Each level ℓ fixes what a ciphertext must commit to, called WiC_ℓ: WiC₁ = K,
WiC₃ = (K, N, A), WiC₄ = (K, N, A, M).

- **CMTD-ℓ:** produce a ciphertext C and two tuples (Kᵢ, Nᵢ, Aᵢ, Mᵢ) whose WiC_ℓ
  values differ, such that C decrypts to Mᵢ under each tuple.
- **CMT-ℓ:** produce two such tuples that encrypt to the same C.

The two forms are equivalent for tidy schemes, and every scheme here is tidy.
The checker computes both on every answer. The tests require the two verdicts
to agree on every worked and known-bad answer.

## The constructions

| Scheme | Level met | Level broken here | Source |
|---|---|---|---|
| AES-GCM | none | CMT-1 | CL2697 §1, citing earlier attacks |
| CAU-C1[AES, GHASH, 128] | CMT-1 | CMT-3 | Thm 5.1 (CMT-1). The CMT-3 break is derived and tested by this lab, not stated in the paper. |
| CAU-C1 with a 24-bit tag | CMT-1 only to about 2¹² work | CMT-1 | CL2697, discussion after Thm 5.1 |
| CAU-C4 = HtE[CAU-C1, H] | CMT-4 | — | Thm 3.1 |

CAU-C1 (CL2697 Fig. 8) is GCM with one change: the tag is S = E_K(V) ⊕ V, where
V = pad(N) ⊕ GHASH_L(A, C) and L = E_K(0). HtE's H is HMAC-SHA-256 keyed by K over
N ‖ A, truncated to 128 bits. The paper writes HMAC-SHA256(K‖N‖A)[1:k], and
reading K as the HMAC key is this lab's choice.

## Exercises and predictions, written before the code

| Exercise | Worked program | Predicted success |
|---|---|---|
| GCM, two given keys | solve the tag equation for one free block | 1 (fails only if H₁ = H₂: 2⁻¹²⁸) |
| CAU-C1, same task | the same program | 0 |
| CAU-C1, 24-bit tag | birthday search over 8192 keys, then steer A | 0.865 (2048: 0.118; 4096: 0.393; 12288: 0.989) |
| CAU-C1, same key, two ADs | GHASH collision with d₀ = d₁ · H⁻¹ | 1 |
| CAU-C4, same task | the same program | 0 |

The birthday figures assume AES behaves as an ideal cipher:
success ≈ 1 − exp(−q(q−1)/2²⁵). Zero wins in n games is not a proof of security,
only a 95% upper bound of about 3.8/n on this program's success rate.

The AES oracle's 16,384-block budget counts work done **through the oracle**.
A program that carries its own AES is bounded only by the runner's time limit.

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
- **Game rules.** Parameters are fresh in every game, so a replayed winning answer
  loses. The AES budget is enforced. Errors are fatal. No answer is scored while
  a query is outstanding.

`npm run test:student-mutations` applies 14 mutations to the checker, the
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
  commitment with CL2697's CMT-4.
