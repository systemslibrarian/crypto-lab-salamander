# Decisions — panel 7, "Franking done right" (2027-01-01)

Roadmap row: *Salamander | the honest message-franking construction (check the existing franking topic
first) | replaces Moderation Wire (96 papers)*. Checked first: panels 1–5 show franking being broken and
panel 6 shows key commitment, but no panel ran franking done right. This extension adds it as panel 7.

## Sources read, and what each one fixed

- **Messenger Secret Conversations Technical Whitepaper**, version 2.0, 18 May 2017, fetched from
  `https://about.fb.com/wp-content/uploads/2016/07/messenger-secret-conversations-technical-whitepaper.pdf`
  (Facebook also serves version 1.0 of 8 July 2016; its Franking section is word-for-word the same apart
  from a typo and the page number). Not in the Master Catalog; no DOI. Read: Franking, Reporting abuse,
  Attachments. Used for the exact layout: a 256-bit random N_F is added to the message structure, the whole
  structure is serialized into M, `T_F = HMAC-SHA256(N_F, M)`, `R_F = HMAC-SHA256(K_F, T_F ‖ context)`, the
  recipient verifies T_F before display and discards on failure, and a report carries the plaintext, R_F,
  N_F and context.
- **Grubbs, Lu and Ristenpart, CRYPTO 2017** (Master Catalog CL280, the ePrint 2017/664 text). Figure 3
  (the same protocol, written `C2 = HMAC(K_f, M ‖ K_f)`), Figure 5 (s-BIND and r-BIND), Section 5.4 (GCM,
  taken as a compactly committing AEAD with the tag as commitment and the key as opening, is not receiver
  binding), Figure 12 and Section 6 (CtE1 puts C2 in the AEAD's associated data; Facebook's scheme is CtE2,
  which does not, with an HMAC commitment and empty associated data; GLR analyse CtE2 because it is
  deployed, and recommend CtE1).
- **Dodis, Grubbs, Ristenpart and Woodage, CRYPTO 2018** (Master Catalog EP2019-0016, the ePrint 2019/016
  text). Section 3 and Figure 1: the attachment path and the report step.
- **RFC 4231** (fetched from rfc-editor.org; DOI checked in OpenAlex and Crossref; not in the Master
  Catalog). Section 4 HMAC-SHA-256 rows for test cases 1–4, 6 and 7; case 5 is a truncation case and is
  not used.
- Tyagi et al., *Asymmetric Message Franking* (CRYPTO 2019) is **not** mentioned on the page, so it is
  not cited.

## Corrections to the brief

1. **The commitment is not `HMAC(K_f, message)`.** Both the whitepaper (K_f inside the serialized M) and
   GLR Figure 3 (`HMAC(K_f, M ‖ K_f)`) put the franking key inside the committed string. The lab does the
   same: `C2 = HMAC-SHA-256(K_f, record)` with `record = marker ‖ len ‖ body ‖ K_f`.
2. **Candidate negative claim (c) was wrong as worded.** "A deployed scheme that puts C2 outside the AEAD
   but forgets to bind C2 to the ciphertext is exactly the Facebook attachment bug" — no. Not binding C2 as
   associated data is the CtE2-versus-CtE1 difference, which GLR prove secure for Facebook's text
   messages (under an assumption on HMAC keyed with its own input). Dodis et al. are explicit that the
   attachment attack violates *sender binding* at the system level and leaves CtE2's properties intact:
   attachments were AES-GCM under a sender-chosen key; a franked metadata message carried `id ‖ K_a ‖ D_a`
   with `D_a = SHA-256(N_a ‖ C_a)`; the sender sent the same id twice with two keys; both messages were
   validly franked; the server's report added a plaintext for an id only the first time it saw that id, so
   the innocuous decryption went into the report and the abusive one did not. Facebook fixed it
   server-side (no deduplication by id); Dodis et al. argue for a committing AEAD for attachments instead.
3. The brief's candidates (a) and (b) are true and are stated on the page as scope, in one visible note:
   a verified report proves what was sent by whom in which conversation, not that it is abusive or true;
   and a report hands the reported message to the server in plaintext.

## The negative claim, and its fixture

*Franking binds a report to the bytes that were franked, not to an attachment those bytes only point at.*
Part D replays Dodis et al.'s Figure 1. Ten enforced checks render (`data-enforced="true"`), all pass; the
recipient is shown the abusive attachment; the report holds only the innocuous one; the limitation is a
visible paragraph (`#frank-limit`), not a disclosure. The construction has no failure code to raise, and
the page says so instead of inventing one. `e2e/franking.spec.ts` asserts the three §4.1d points and
re-derives the path with `node:crypto`; two runner mutations prove it bites (breaking a check inside the
fixture fails assertion 2; deleting the limitation sentence fails assertion 3).

## Implementation choices

- **Record layout and context encoding are the lab's own**, because neither source publishes bytes:
  `record = "FRK1" ‖ len ‖ body ‖ K_f`, zero-padded to blocks; `md = len16 ‖ sender ‖ len16 ‖ recipient ‖
  u64be(timestamp)`, length-prefixed so `C2 ‖ md` splits one way.
- **The committed string in part C is the whole decrypted plaintext**, garbage region and collision block
  included, which is the whitepaper's "entire data structure serialized into M" for a two-key ciphertext.
- **Part B plays GLR's games with the salamander views** so the r-BIND contrast is the same two openings
  against two commitments: the GCM tag (win) and the HMAC franking tag (loss). s-BIND is played against a
  client that skips Ver (win) and CtE2-Dec, which runs it (loss) — GLR: "A CE scheme can generically meet
  sender binding by running Ver during Dec".
- **CtE1 is described, not implemented.** The difference from CtE2 matters only against a malleable
  commitment (GLR's CSBad), which would be a separate exhibit.
- **The panel is inserted as 7**, after the key-commitment fix and before the AEAD table, so the story reads
  break → key commitment → franking done right → which AEADs. "Which AEADs are affected" becomes 8 and the
  Challenge 9 in the strip. No other panel's content changed. The GLR reading-list note, which no panel
  cited before, was rewritten to what panel 7 uses; the Dodis et al. note gained a panel 7 clause.
- **Sources outside the Master Catalog** (the whitepaper, RFC 4231) carry `catalogId: null` and a
  lab-local `sourceId`, and `src/reading.ts` resolves exhibit notes by `catalogId ?? sourceId`. A pseudo
  catalog id would have claimed a catalog row that does not exist.

## KATs and expected values

- HMAC-SHA-256: RFC 4231 test cases 1–4, 6, 7, copied from the RFC into `src/crypto/franking.test.ts`
  (cases 3, 4, 6 and 7 exceed one 64-byte block in key or data).
- No published vectors exist for the franking flow. `scripts/franking-vectors.py` derives two cases (a
  15-byte and a 40-byte body) with Python's `hmac` and `cryptography`'s AES-GCM from the construction as
  stated above, never from the TypeScript output, and `npm run test:franking-vectors` (CI) fails if
  `src/crypto/franking-vectors.json` differs from a fresh derivation. It passes on Python 3.13 and 3.14.
- The browser claims suite re-derives every part from the page's raw values with `node:crypto`, using its
  own record and context parsers.

## Mutations

`mutations/check-franking.mjs` is a second runner beside `check-student-challenge.mjs`, not an extension
of it: that runner's header scopes it to the Challenge, its evidence file and CI artifact are named for
the Challenge, and the README quotes its count (25). The new runner follows the same patch/anchor shape
and adds Playwright owners, so a mutation the browser suite owns is run against `vite preview` of the
mutated build (`MUTATION_PORT`, default 4668, `--strictPort`). Each kill requires the owner to pass at
baseline in the same run, the anchor to occur once and change the file, a typechecking build whose
hash over every built script moved, and an assertion failure in the named owner (connection, module and
web-server errors are refused). 18 mutations, 15 unit-owned and 3 browser-owned, all killed.

Two first drafts did not discriminate and were fixed in the tests rather than by weakening the mutation:
the "two accepted openings" test altered a strategy whose rejection was already forced by a later branch,
and a mutation written as `if (false && …)` did not typecheck (TypeScript narrowing), which the runner
correctly refused as DOES NOT BUILD.

## Baseline state found before the change

- Unit 71/71; Python kit 21/21 on 3.13 and on 3.14 (3.14 needed `cryptography` installed in a scratch
  venv; the system 3.14 has none); runner-pin 6/6; reading check clean; student mutations 25/25.
- Playwright 23/24 on the first run: `challenge states pass the lab's accessibility gate at 380px` timed
  out at the 5-second default waiting for a Pyodide step to reach `step`, while another session's builds
  held the load average above 3 on two CPUs. Re-run alone on the same commit it passed (10.8 s). Recorded
  as load sensitivity, not a lab defect; CI retries once.
