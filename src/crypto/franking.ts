/**
 * Panel 7 — message franking done right.
 *
 * The deployed scheme, as the Messenger Secret Conversations technical
 * whitepaper (version 2.0, 18 May 2017) describes it and as Grubbs, Lu and
 * Ristenpart (CRYPTO 2017, Figure 3) formalise it:
 *
 *   sender     K_f ←$ {0,1}^256
 *              record = serialize(message, K_f)          (K_f travels INSIDE)
 *              C2 = HMAC-SHA-256(K_f, record)            (the franking tag)
 *              C1 = AES-GCM(K_r, nonce, record)          (end-to-end)
 *   server     md = sender ‖ recipient ‖ timestamp
 *              a  = HMAC-SHA-256(K_FB, C2 ‖ md)          (the reporting tag)
 *   recipient  record = AES-GCM-Dec(K_r, C1); parse K_f;
 *              display only if HMAC(K_f, record) == C2   (Ver inside Dec)
 *   report     (record, K_f, md, a) → server recomputes C2 and checks a
 *
 * GLR call this CtE2 with an HMAC commitment and H = ε: C2 is not fed to the
 * AEAD as associated data (that would be their CtE1). The whitepaper puts K_f
 * into the message structure before serializing it; GLR write the committed
 * string as M ‖ K_f. The byte layout below (marker ‖ length ‖ body ‖ K_f) is
 * this lab's own, because neither source publishes one.
 *
 * Every HMAC and every AES-GCM call is WebCrypto's. Nothing here is a verdict
 * constant: each outcome is the result of running the check it names.
 */

import { gcmDecrypt, gcmEncrypt, hmacSha256, randomBytes, sha256 } from './aes'
import { forgeRegions } from './salamander'

export const FRANKING_KEY_BYTES = 32
/** Record marker "FRK1": the recipient's parser scans for it. */
export const RECORD_MARKER = Uint8Array.from([0x46, 0x52, 0x4b, 0x31])
/** Longest body a record carries (one length byte, and a small block layout). */
export const MAX_BODY_BYTES = 64
/** Longest chat text the panel accepts. */
export const MAX_FRANK_TEXT = 40

const utf8 = new TextEncoder()
const dutf8 = new TextDecoder('utf-8', { fatal: false })

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let d = 0
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]
  return d === 0
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let o = 0
  for (const p of parts) {
    out.set(p, o)
    o += p.length
  }
  return out
}

// ── Records and context ──────────────────────────────────────────────────────

/** marker ‖ len(body) ‖ body ‖ K_f, zero-padded to whole 16-byte blocks. */
export function makeRecord(body: Uint8Array, kf: Uint8Array): Uint8Array {
  if (kf.length !== FRANKING_KEY_BYTES) throw new Error(`K_f must be ${FRANKING_KEY_BYTES} bytes`)
  if (body.length > MAX_BODY_BYTES) throw new Error(`record body too long (max ${MAX_BODY_BYTES} bytes)`)
  const raw = concat(RECORD_MARKER, Uint8Array.of(body.length), body, kf)
  const out = new Uint8Array(Math.ceil(raw.length / 16) * 16)
  out.set(raw)
  return out
}

export interface ParsedRecord {
  body: Uint8Array
  kf: Uint8Array
}

/** Find the first marker and read the body and K_f after it. Null if there is none. */
export function parseRecord(bytes: Uint8Array): ParsedRecord | null {
  for (let i = 0; i + RECORD_MARKER.length + 1 <= bytes.length; i++) {
    let hit = true
    for (let k = 0; k < RECORD_MARKER.length; k++) {
      if (bytes[i + k] !== RECORD_MARKER[k]) {
        hit = false
        break
      }
    }
    if (!hit) continue
    const len = bytes[i + RECORD_MARKER.length]
    const start = i + RECORD_MARKER.length + 1
    if (len > MAX_BODY_BYTES || start + len + FRANKING_KEY_BYTES > bytes.length) continue
    return {
      body: bytes.slice(start, start + len),
      kf: bytes.slice(start + len, start + len + FRANKING_KEY_BYTES),
    }
  }
  return null
}

export interface FrankContext {
  sender: string
  recipient: string
  /** Seconds since the epoch, as the server stamps it. */
  timestamp: number
}

/** md = len16 ‖ sender ‖ len16 ‖ recipient ‖ u64be(timestamp) — unambiguous, so C2 ‖ md splits one way. */
export function encodeContext(ctx: FrankContext): Uint8Array {
  const s = utf8.encode(ctx.sender)
  const r = utf8.encode(ctx.recipient)
  if (s.length > 0xffff || r.length > 0xffff) throw new Error('identifier too long')
  if (!Number.isSafeInteger(ctx.timestamp) || ctx.timestamp < 0) throw new Error('timestamp must be a non-negative integer')
  const out = new Uint8Array(2 + s.length + 2 + r.length + 8)
  const view = new DataView(out.buffer)
  view.setUint16(0, s.length)
  out.set(s, 2)
  view.setUint16(2 + s.length, r.length)
  out.set(r, 4 + s.length)
  view.setBigUint64(4 + s.length + r.length, BigInt(ctx.timestamp))
  return out
}

// ── The commitment and the two tags ──────────────────────────────────────────

/** Com: C2 = HMAC-SHA-256(K_f, record). The record carries K_f (GLR's HMAC(K_f, M ‖ K_f)). */
export function commit(kf: Uint8Array, record: Uint8Array): Promise<Uint8Array> {
  return hmacSha256(kf, record)
}

/** Ver: recompute the commitment from the opening and compare. */
export async function verifyOpening(record: Uint8Array, kf: Uint8Array, c2: Uint8Array): Promise<boolean> {
  const parsed = parseRecord(record)
  if (!parsed || !equalBytes(parsed.kf, kf)) return false
  return equalBytes(await commit(kf, record), c2)
}

/** The server's reporting tag: a = HMAC-SHA-256(K_FB, C2 ‖ md). */
export function serverTag(kFb: Uint8Array, c2: Uint8Array, md: Uint8Array): Promise<Uint8Array> {
  return hmacSha256(kFb, concat(c2, md))
}

// ── CtE2: encrypt, decrypt-with-Ver, and a decrypt that forgets Ver ─────────

export interface CtE2Ciphertext {
  nonce: Uint8Array
  /** AES-GCM ciphertext ‖ tag of the record. */
  c1: Uint8Array
  /** The franking tag, sent outside the ciphertext. */
  c2: Uint8Array
}

export async function cte2Encrypt(kr: Uint8Array, record: Uint8Array, nonce = randomBytes(12)): Promise<CtE2Ciphertext> {
  const parsed = parseRecord(record)
  if (!parsed) throw new Error('not a franking record')
  const c2 = await commit(parsed.kf, record)
  const c1 = await gcmEncrypt(kr, nonce, record)
  return { nonce, c1, c2 }
}

export type DecryptResult =
  | { ok: true; record: Uint8Array; body: Uint8Array; kf: Uint8Array }
  | { ok: false; reason: 'aead-rejected' | 'no-record' | 'franking-tag-mismatch' }

/** CtE2-Dec: AES-GCM decrypt, parse, then run Ver and return ⊥ if it fails (sender binding). */
export async function cte2Decrypt(kr: Uint8Array, ct: CtE2Ciphertext): Promise<DecryptResult> {
  let record: Uint8Array
  try {
    record = await gcmDecrypt(kr, ct.nonce, ct.c1)
  } catch {
    return { ok: false, reason: 'aead-rejected' }
  }
  const parsed = parseRecord(record)
  if (!parsed) return { ok: false, reason: 'no-record' }
  if (!(await verifyOpening(record, parsed.kf, ct.c2))) return { ok: false, reason: 'franking-tag-mismatch' }
  return { ok: true, record, body: parsed.body, kf: parsed.kf }
}

/** A client that decrypts and displays without checking C2 — the s-BIND game's losing side. */
export async function decryptWithoutVer(kr: Uint8Array, ct: CtE2Ciphertext): Promise<DecryptResult> {
  let record: Uint8Array
  try {
    record = await gcmDecrypt(kr, ct.nonce, ct.c1)
  } catch {
    return { ok: false, reason: 'aead-rejected' }
  }
  const parsed = parseRecord(record)
  if (!parsed) return { ok: false, reason: 'no-record' }
  return { ok: true, record, body: parsed.body, kf: parsed.kf }
}

// ── The server: tag in transit, verify on report ─────────────────────────────

export interface Report {
  record: Uint8Array
  kf: Uint8Array
  context: FrankContext
  a: Uint8Array
}

export type ReportVerdict =
  | { accepted: true; body: Uint8Array; c2: Uint8Array }
  | { accepted: false; reason: 'no-record' | 'kf-not-in-record' | 'reporting-tag-mismatch' }

/** The server recomputes C2 from the reported opening and checks its own tag over C2 ‖ md. */
export async function verifyReport(kFb: Uint8Array, report: Report): Promise<ReportVerdict> {
  const parsed = parseRecord(report.record)
  if (!parsed) return { accepted: false, reason: 'no-record' }
  if (!equalBytes(parsed.kf, report.kf)) return { accepted: false, reason: 'kf-not-in-record' }
  const c2 = await commit(report.kf, report.record)
  const a = await serverTag(kFb, c2, encodeContext(report.context))
  if (!equalBytes(a, report.a)) return { accepted: false, reason: 'reporting-tag-mismatch' }
  return { accepted: true, body: parsed.body, c2 }
}

// ── Part A: one honest message, end to end ───────────────────────────────────

export interface FlowInputs {
  text: string
  context: FrankContext
  kf?: Uint8Array
  kr?: Uint8Array
  kFb?: Uint8Array
  nonce?: Uint8Array
}

export interface ReportAttempt {
  id: 'honest' | 'altered-message' | 're-attributed'
  label: string
  report: Report
  verdict: ReportVerdict
}

export interface FlowResult {
  text: string
  kf: Uint8Array
  kr: Uint8Array
  kFb: Uint8Array
  record: Uint8Array
  ct: CtE2Ciphertext
  md: Uint8Array
  a: Uint8Array
  received: DecryptResult
  attempts: ReportAttempt[]
}

export async function runFrankingFlow(inp: FlowInputs): Promise<FlowResult> {
  const body = utf8.encode(inp.text)
  if (body.length > MAX_FRANK_TEXT) throw new Error(`message too long (max ${MAX_FRANK_TEXT} bytes)`)
  const kf = inp.kf ?? randomBytes(FRANKING_KEY_BYTES)
  const kr = inp.kr ?? randomBytes(16)
  const kFb = inp.kFb ?? randomBytes(32)
  const record = makeRecord(body, kf)
  const ct = await cte2Encrypt(kr, record, inp.nonce)
  const md = encodeContext(inp.context)
  const a = await serverTag(kFb, ct.c2, md)
  const received = await cte2Decrypt(kr, ct)
  if (!received.ok) throw new Error(`the honest recipient rejected the message: ${received.reason}`)

  const honest: Report = { record: received.record, kf: received.kf, context: inp.context, a }
  // A malicious reporter keeps the valid a and K_f and swaps the message text.
  const altered = makeRecord(utf8.encode(alterText(inp.text)), received.kf)
  const alteredReport: Report = { record: altered, kf: received.kf, context: inp.context, a }
  // The sock puppet: the real message, re-attributed to a different sender.
  const reattributed: Report = { ...honest, context: { ...inp.context, sender: `${inp.context.sender}-impostor` } }
  const attempts: ReportAttempt[] = [
    { id: 'honest', label: 'The recipient reports what it received', report: honest, verdict: await verifyReport(kFb, honest) },
    { id: 'altered-message', label: 'The reporter swaps in a different message, same K_f and tag', report: alteredReport, verdict: await verifyReport(kFb, alteredReport) },
    { id: 're-attributed', label: 'The reporter claims someone else sent it', report: reattributed, verdict: await verifyReport(kFb, reattributed) },
  ]
  return { text: inp.text, kf, kr, kFb, record, ct, md, a, received, attempts }
}

/** A visibly different message of similar shape, for the altered-report attempt. */
export function alterText(text: string): string {
  const swapped = `${text} (edited)`
  return utf8.encode(swapped).length <= MAX_BODY_BYTES ? swapped : 'edited'
}

// ── Part C: the salamander attachment, franked honestly ──────────────────────

export interface SalamanderFrankInputs {
  /** What the sender wants the recipient to see (decrypts under K_r). */
  shown: string
  /** What the sender wants a report to show (decrypts under K_alt). */
  claimed: string
  context: FrankContext
  kr?: Uint8Array
  kAlt?: Uint8Array
  nonce?: Uint8Array
  kfShown?: Uint8Array
  kfClaimed?: Uint8Array
  kFb?: Uint8Array
}

export interface StrategyOutcome {
  /** Which opening C2 commits to. */
  commitsTo: 'shown' | 'claimed'
  c2: Uint8Array
  a: Uint8Array
  /** The recipient (holding K_r) decrypts with Ver inside Dec. */
  received: DecryptResult
  /** Report of the opening under K_r (the view the recipient decrypted). */
  reportShown: ReportVerdict
  /** Report of the opening under K_alt (the view the sender wants moderation to see). */
  reportClaimed: ReportVerdict
}

export interface SalamanderFrankResult {
  nonce: Uint8Array
  kr: Uint8Array
  kAlt: Uint8Array
  /** The one two-key AES-GCM ciphertext ‖ tag. */
  c1: Uint8Array
  /** WebCrypto's verdict on each key, before any franking. */
  gcmVerifiesUnderKr: boolean
  gcmVerifiesUnderKalt: boolean
  recordShown: Uint8Array
  recordClaimed: Uint8Array
  strategies: [StrategyOutcome, StrategyOutcome]
}

/**
 * Build the same kind of two-key ciphertext as panels 1–5, but with franking
 * records as the two payloads, then try both choices of C2.
 */
export async function frankSalamander(inp: SalamanderFrankInputs): Promise<SalamanderFrankResult> {
  const shownBody = utf8.encode(inp.shown)
  const claimedBody = utf8.encode(inp.claimed)
  if (shownBody.length > MAX_FRANK_TEXT || claimedBody.length > MAX_FRANK_TEXT) {
    throw new Error(`message too long (max ${MAX_FRANK_TEXT} bytes)`)
  }
  const kfShown = inp.kfShown ?? randomBytes(FRANKING_KEY_BYTES)
  const kfClaimed = inp.kfClaimed ?? randomBytes(FRANKING_KEY_BYTES)
  const kFb = inp.kFb ?? randomBytes(32)
  const forgery = await forgeRegions({
    payloadA: makeRecord(shownBody, kfShown),
    payloadB: makeRecord(claimedBody, kfClaimed),
    key1: inp.kr,
    key2: inp.kAlt,
    nonce: inp.nonce,
  })
  const recordShown = forgery.reader1.plaintext
  const recordClaimed = forgery.reader2.plaintext
  const ps = parseRecord(recordShown)
  const pc = parseRecord(recordClaimed)
  if (!ps || !pc || !equalBytes(ps.body, shownBody) || !equalBytes(pc.body, claimedBody)) {
    throw new Error('gibberish region collided with a record marker; re-roll keys')
  }
  const kr = forgery.reader1.key
  const kAlt = forgery.reader2.key
  const md = encodeContext(inp.context)

  const strategy = async (commitsTo: 'shown' | 'claimed'): Promise<StrategyOutcome> => {
    const c2 = commitsTo === 'shown' ? await commit(ps.kf, recordShown) : await commit(pc.kf, recordClaimed)
    const a = await serverTag(kFb, c2, md)
    const ct: CtE2Ciphertext = { nonce: forgery.nonce, c1: forgery.bundle, c2 }
    const received = await cte2Decrypt(kr, ct)
    const reportShown = await verifyReport(kFb, { record: recordShown, kf: ps.kf, context: inp.context, a })
    const reportClaimed = await verifyReport(kFb, { record: recordClaimed, kf: pc.kf, context: inp.context, a })
    return { commitsTo, c2, a, received, reportShown, reportClaimed }
  }

  return {
    nonce: forgery.nonce,
    kr,
    kAlt,
    c1: forgery.bundle,
    gcmVerifiesUnderKr: forgery.reader1.tagVerified,
    gcmVerifiesUnderKalt: forgery.reader2.tagVerified,
    recordShown,
    recordClaimed,
    strategies: [await strategy('shown'), await strategy('claimed')],
  }
}

/**
 * The tie-in verdict. In every strategy at most one of the two openings is
 * accepted, and if the recipient displayed a message, the accepted opening is
 * exactly the view it displayed.
 */
export function reportBindsToDisplay(s: SalamanderFrankResult): boolean {
  const shownBody = parseRecord(s.recordShown)?.body
  return s.strategies.every((st) => {
    if (st.reportShown.accepted && st.reportClaimed.accepted) return false
    if (!st.received.ok) return true
    return !!shownBody && equalBytes(st.received.body, shownBody) && st.reportShown.accepted && !st.reportClaimed.accepted
  })
}

// ── Part B: GLR's binding games (Figure 5), run for real ─────────────────────

export interface GameResult {
  id: 'r-bind-gcm' | 'r-bind-cte2' | 's-bind-no-ver' | 's-bind-cte2'
  game: 'r-BIND' | 's-BIND'
  scheme: string
  adversary: string
  /** What each verification or decryption inside the game returned. */
  checks: { label: string; value: boolean }[]
  won: boolean
}

/**
 * GLR's "GCM as a compactly committing AEAD": the commitment is the GCM tag,
 * the opening is (nonce, key), and Ver re-encrypts the message and compares the
 * tag (GLR Section 5.4). The salamander ciphertext wins r-BIND against it.
 */
export async function verifyGcmOpening(message: Uint8Array, key: Uint8Array, nonce: Uint8Array, tag: Uint8Array): Promise<boolean> {
  const ct = await gcmEncrypt(key, nonce, message)
  return equalBytes(ct.slice(ct.length - 16), tag)
}

export interface BindingInputs {
  shown: string
  claimed: string
  kr?: Uint8Array
  kAlt?: Uint8Array
  nonce?: Uint8Array
  kfShown?: Uint8Array
  kfClaimed?: Uint8Array
}

export interface BindingRun {
  /** The two-key ciphertext and its two views that every game below reuses. */
  salamander: SalamanderFrankResult
  games: GameResult[]
}

export async function runBindingGames(inp: BindingInputs): Promise<BindingRun> {
  const s = await frankSalamander({ ...inp, context: { sender: 'alice', recipient: 'bob', timestamp: 0 } })
  const ps = parseRecord(s.recordShown)!
  const pc = parseRecord(s.recordClaimed)!
  const gcmTag = s.c1.slice(s.c1.length - 16)

  // r-BIND against GCM-as-ccAEAD: two (message, opening) pairs, one commitment T.
  const g1 = await verifyGcmOpening(s.recordShown, s.kr, s.nonce, gcmTag)
  const g2 = await verifyGcmOpening(s.recordClaimed, s.kAlt, s.nonce, gcmTag)
  const rGcm: GameResult = {
    id: 'r-bind-gcm',
    game: 'r-BIND',
    scheme: 'AES-GCM as a compactly committing AEAD (commitment = GCM tag, opening = key and nonce)',
    adversary: 'the two-key salamander ciphertext: open its tag to each reader’s view',
    checks: [
      { label: 'Ver(shown view, K_r) under the one tag', value: g1 },
      { label: 'Ver(claimed view, K_alt) under the one tag', value: g2 },
      { label: 'the two messages differ', value: !equalBytes(s.recordShown, s.recordClaimed) },
    ],
    won: g1 && g2 && !equalBytes(s.recordShown, s.recordClaimed),
  }

  // r-BIND against CtE2-HMAC: the same two views as openings of one C2.
  const c2 = await commit(ps.kf, s.recordShown)
  const b1 = await verifyOpening(s.recordShown, ps.kf, c2)
  const b2 = await verifyOpening(s.recordClaimed, pc.kf, c2)
  const rCte2: GameResult = {
    id: 'r-bind-cte2',
    game: 'r-BIND',
    scheme: 'CtE2 with the HMAC commitment (the deployed franking scheme)',
    adversary: 'the same two views, offered as two openings of one franking tag C2',
    checks: [
      { label: 'Ver(shown view, K_f) against C2', value: b1 },
      { label: 'Ver(claimed view, K_f′) against C2', value: b2 },
      { label: 'the two messages differ', value: !equalBytes(s.recordShown, s.recordClaimed) },
    ],
    won: b1 && b2 && !equalBytes(s.recordShown, s.recordClaimed),
  }

  // s-BIND: a sender encrypts the shown view but commits to the claimed one.
  const lying: CtE2Ciphertext = { nonce: s.nonce, c1: s.c1, c2: await commit(pc.kf, s.recordClaimed) }
  const sBind = async (dec: typeof cte2Decrypt, id: GameResult['id'], scheme: string): Promise<GameResult> => {
    const d = await dec(s.kr, lying)
    const decrypted = d.ok
    const ver = d.ok ? await verifyOpening(d.record, d.kf, lying.c2) : false
    return {
      id,
      game: 's-BIND',
      scheme,
      adversary: 'encrypt the shown view under K_r, but send C2 committing to the claimed view',
      checks: [
        { label: 'Dec returned a message (not ⊥)', value: decrypted },
        { label: 'Ver of what Dec returned succeeds', value: ver },
      ],
      won: decrypted && !ver,
    }
  }
  return {
    salamander: s,
    games: [
      rGcm,
      rCte2,
      await sBind(decryptWithoutVer, 's-bind-no-ver', 'a client that decrypts and displays without checking C2'),
      await sBind(cte2Decrypt, 's-bind-cte2', 'CtE2-Dec, which runs Ver and returns ⊥ on mismatch'),
    ],
  }
}

// ── Part D: the 2017 attachment path (Dodis et al., Section 3 and Figure 1) ──

export interface EnforcedCheck {
  label: string
  passed: boolean
}

export interface AttachmentMessage {
  /** id ‖ K_a ‖ D_a — the attachment metadata message, franked with CtE2. */
  metadata: Uint8Array
  keyLabel: 'K1' | 'K2'
  ct: CtE2Ciphertext
  a: Uint8Array
  /** What the recipient's client displays for this message. */
  shown: string | null
}

export interface AttachmentReplay {
  id: Uint8Array
  attachmentNonce: Uint8Array
  /** N_a ‖ C_a as stored by the server, C_a including its GCM tag. */
  stored: Uint8Array
  digest: Uint8Array
  messages: [AttachmentMessage, AttachmentMessage]
  checks: EnforcedCheck[]
  /** Every plaintext the recipient displayed, in arrival order. */
  recipientSaw: string[]
  /** The report as the 2017 server assembled it: R[id] set once. */
  report: string[]
  /** The report with Facebook's server-side fix: no deduplication by id. */
  reportWithoutDedup: string[]
}

export interface AttachmentVerdict {
  allChecksPassed: boolean
  abusiveSeen: boolean
  abusiveReported: boolean
  /** Success and failure at once: every check green, and the report is missing what was shown. */
  greenAndMissing: boolean
}

export function attachmentVerdict(r: AttachmentReplay, abusive: string): AttachmentVerdict {
  const allChecksPassed = r.checks.length > 0 && r.checks.every((c) => c.passed)
  const abusiveSeen = r.recipientSaw.includes(abusive)
  const abusiveReported = r.report.includes(abusive)
  return { allChecksPassed, abusiveSeen, abusiveReported, greenAndMissing: allChecksPassed && abusiveSeen && !abusiveReported }
}

const decodeText = (b: Uint8Array | null): string | null => (b ? dutf8.decode(b) : null)

export interface OpenedAttachment {
  digestOk: boolean
  gcmOk: boolean
  text: string | null
}

/** What a client (and the 2017 report builder) does with a stored blob N_a ‖ C_a: check D_a, then AES-GCM. */
export async function openStoredAttachment(blob: Uint8Array | undefined, ka: Uint8Array, da: Uint8Array): Promise<OpenedAttachment> {
  if (!blob) return { digestOk: false, gcmOk: false, text: null }
  const digestOk = equalBytes(await sha256(blob), da)
  let gcmOk = false
  let text: string | null = null
  try {
    const pt = await gcmDecrypt(ka, blob.slice(0, 12), blob.slice(12))
    gcmOk = true
    text = decodeText(parseAttachmentPayload(pt))
  } catch {
    gcmOk = false
  }
  return { digestOk, gcmOk, text }
}

/** Read the attachment message out of its record body: id (16) ‖ K_a (16) ‖ D_a (32). */
function splitMetadata(body: Uint8Array): { id: Uint8Array; ka: Uint8Array; da: Uint8Array } | null {
  if (body.length !== 64) return null
  return { id: body.slice(0, 16), ka: body.slice(16, 32), da: body.slice(32, 64) }
}

export interface AttachmentInputs {
  abusive: string
  innocuous: string
  context: FrankContext
  k1?: Uint8Array
  k2?: Uint8Array
  nonce?: Uint8Array
  id?: Uint8Array
  kr?: Uint8Array
  kFb?: Uint8Array
  kfs?: [Uint8Array, Uint8Array]
  nonces?: [Uint8Array, Uint8Array]
}

/**
 * Replay the attachment path as Dodis et al. describe it. The attachment is
 * AES-GCM with a sender-chosen key; the metadata message naming (id, key,
 * digest) is franked with CtE2 and verifies. Alice sends the same id twice,
 * first with K2 (innocuous), then with K1 (abusive). The server's report adds
 * a plaintext for an id only the first time it sees that id.
 */
export async function replayAttachmentPath(inp: AttachmentInputs): Promise<AttachmentReplay> {
  const forgery = await forgeRegions({
    payloadA: makeAttachmentPayload(inp.abusive),
    payloadB: makeAttachmentPayload(inp.innocuous),
    key1: inp.k1,
    key2: inp.k2,
    nonce: inp.nonce,
  })
  const k1 = forgery.reader1.key
  const k2 = forgery.reader2.key
  const stored = concat(forgery.nonce, forgery.bundle)
  const digest = await sha256(stored)
  const id = inp.id ?? randomBytes(16)
  const kr = inp.kr ?? randomBytes(16)
  const kFb = inp.kFb ?? randomBytes(32)
  const md = encodeContext(inp.context)
  const kfs = inp.kfs ?? [randomBytes(FRANKING_KEY_BYTES), randomBytes(FRANKING_KEY_BYTES)]
  const nonces = inp.nonces ?? [randomBytes(12), randomBytes(12)]

  // The key-value store the server keeps: id → N_a ‖ C_a.
  const store = new Map<string, Uint8Array>([[hexKey(id), stored]])
  const fetch = (i: Uint8Array): Uint8Array | undefined => store.get(hexKey(i))

  const openAttachment = (ka: Uint8Array, da: Uint8Array, i: Uint8Array): Promise<OpenedAttachment> => openStoredAttachment(fetch(i), ka, da)

  const order: ['K2', 'K1'] = ['K2', 'K1']
  const checks: EnforcedCheck[] = []
  const messages: AttachmentMessage[] = []
  for (let n = 0; n < 2; n++) {
    const keyLabel = order[n]
    const ka = keyLabel === 'K1' ? k1 : k2
    const metadata = concat(id, ka, digest)
    const ct = await cte2Encrypt(kr, makeRecord(metadata, kfs[n]), nonces[n])
    const a = await serverTag(kFb, ct.c2, md)
    const received = await cte2Decrypt(kr, ct)
    checks.push({ label: `Message ${n + 1} (${keyLabel}): the recipient’s franking check (Ver inside Dec)`, passed: received.ok })
    let shown: string | null = null
    if (received.ok) {
      const m = splitMetadata(received.body)
      if (m) {
        const opened = await openAttachment(m.ka, m.da, m.id)
        checks.push({ label: `Message ${n + 1} (${keyLabel}): SHA-256(N_a ‖ C_a) equals the digest D_a`, passed: opened.digestOk })
        checks.push({ label: `Message ${n + 1} (${keyLabel}): AES-GCM accepts the attachment under its key`, passed: opened.gcmOk })
        shown = opened.digestOk && opened.gcmOk ? opened.text : null
      }
    }
    messages.push({ metadata, keyLabel, ct, a, shown })
  }

  // The report: the recipient submits both messages with their openings.
  async function assembleReport(dedup: boolean, record: boolean): Promise<string[]> {
    const R = new Map<string, string>()
    const out: string[] = []
    for (let n = 0; n < messages.length; n++) {
      const msg = messages[n]
      const received = await cte2Decrypt(kr, msg.ct)
      if (!received.ok) continue
      const verdict = await verifyReport(kFb, { record: received.record, kf: received.kf, context: inp.context, a: msg.a })
      if (record) checks.push({ label: `Report, message ${n + 1}: the server recomputes C2 and its tag verifies`, passed: verdict.accepted })
      if (!verdict.accepted) continue
      const m = splitMetadata(verdict.body)
      if (!m) continue
      const opened = await openAttachment(m.ka, m.da, m.id)
      if (record) checks.push({ label: `Report, message ${n + 1}: digest and AES-GCM checks pass on the server`, passed: opened.digestOk && opened.gcmOk })
      if (!opened.digestOk || !opened.gcmOk || opened.text === null) continue
      const k = hexKey(m.id)
      if (dedup && R.has(k)) continue
      R.set(k, opened.text)
      out.push(opened.text)
    }
    return out
  }

  const report = await assembleReport(true, true)
  const reportWithoutDedup = await assembleReport(false, false)
  return {
    id,
    attachmentNonce: forgery.nonce,
    stored,
    digest,
    messages: messages as [AttachmentMessage, AttachmentMessage],
    checks,
    recipientSaw: messages.map((m) => m.shown).filter((s): s is string => s !== null),
    report,
    reportWithoutDedup,
  }
}

/** An attachment payload: the text inside its own marker "ATT!" ‖ len ‖ text. */
const ATT_MARKER = Uint8Array.from([0x41, 0x54, 0x54, 0x21])
export function makeAttachmentPayload(text: string): Uint8Array {
  const body = utf8.encode(text)
  if (body.length > MAX_FRANK_TEXT) throw new Error(`message too long (max ${MAX_FRANK_TEXT} bytes)`)
  return concat(ATT_MARKER, Uint8Array.of(body.length), body)
}
export function parseAttachmentPayload(bytes: Uint8Array): Uint8Array | null {
  for (let i = 0; i + 5 <= bytes.length; i++) {
    if (bytes[i] === 0x41 && bytes[i + 1] === 0x54 && bytes[i + 2] === 0x54 && bytes[i + 3] === 0x21) {
      const len = bytes[i + 4]
      if (len <= MAX_FRANK_TEXT && i + 5 + len <= bytes.length) return bytes.slice(i + 5, i + 5 + len)
    }
  }
  return null
}

function hexKey(b: Uint8Array): string {
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('')
}
