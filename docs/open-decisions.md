# Open decisions — Salamander

**Status: resolved 2026-12-11 (option A).** The owner approved the
recommendation. This file keeps the record of the decision. Source of the blocker: `tools/challenge-manifest.json` in
the crypto-lab hub repo (`accuracy.blocker` for `salamander`).

## 1. `gcmTag` is wrong for empty ciphertext with nonempty AAD

**Behavior.** `gcmTag` builds GHASH blocks as
`toBlocks2(aad) ‖ toBlocks(ct) ‖ L`. `toBlocks` pads empty input to one zero
block, so an empty ciphertext adds a zero block between the AAD and the length
block. With empty AAD that extra leading zero block is harmless (GHASH starts
at zero). With nonempty AAD, every AAD term is multiplied by an extra H, so the
tag is wrong.

Confirmed independently: for a random key, nonce and 20-byte AAD with empty
plaintext, the helper's block layout does not match the tag from the
`cryptography` package's AES-GCM, and the corrected layout (no padding block
for empty ciphertext) does.

The helper is **not used by any panel or by the Challenge**. Only
`src/crypto/ghash.test.ts` calls it, with nonempty ciphertext and empty AAD. The
CAU constructions use `ghashAC` (`src/crypto/cau.ts:31`), which already omits
the padding block. Nothing students see today is affected. This is a latent
bug in an exported function.

The doc comment also says "for empty AAD", but the signature accepts AAD.

**Where.**
- `src/crypto/ghash.ts:57–64`: `gcmTag` and its comment.
- `src/crypto/ghash.ts:11–20`: `toBlocks` pads empty input to one block (correct for its other callers).
- `src/crypto/ghash.ts:66–70`: `toBlocks2`, the non-padding variant already used for AAD.
- `src/crypto/cau.ts:31–34`: `ghashAC`, the correct form.

**Options.**

A. **Repair the helper (the blocker's proposal).** Use the non-padding split
for the ciphertext too, or call `ghashAC`. Fix the comment. Add a known-answer
test for empty ciphertext with nonempty AAD (a GMAC case) against a reference
library or published vector.
*For students:* no visible change. Any future panel that uses the helper is
correct from the start. All displayed attacks and vectors are unchanged.

B. **Delete the helper.** Remove `gcmTag` and move its one test onto `ghashAC`.
*For students:* no visible change. One fewer place for GHASH to be built
differently.

C. **Leave it and document the restriction.** Rename or comment it as
"nonempty ciphertext only".
*For students:* none, but the trap stays in the code.

**Resolution.** Option A was implemented: `gcmTag` now uses the non-padding split for the ciphertext as well as the AAD, and its comment describes the full A ‖ C ‖ L input. `src/crypto/ghash.test.ts` adds McGrew–Viega Test Case 4 (with AAD) and a GMAC case (empty plaintext, 16-byte AAD), each checked against the fixed tag and WebCrypto. Reverting the fix makes the GMAC case fail. No displayed attack or vector changed.

**Recommendation (as recorded).** A. It is a one-line repair with a test that proves it, and
the function stays available for the visible-polynomial explanations its
comment describes. B is equally safe if no future use is planned.
