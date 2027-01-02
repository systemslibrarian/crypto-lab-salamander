import { describe, expect, it } from 'vitest'
import { gcmEncrypt, hmacSha256 } from './aes'
import {
  attachmentVerdict,
  commit,
  cte2Decrypt,
  encodeContext,
  frankSalamander,
  makeRecord,
  MAX_FRANK_TEXT,
  openStoredAttachment,
  replayAttachmentPath,
  reportBindsToDisplay,
  runBindingGames,
  runFrankingFlow,
  serverTag,
  verifyOpening,
  verifyReport,
  type FrankContext,
} from './franking'
import vectors from './franking-vectors.json'

const hex = (u: Uint8Array): string => Array.from(u, (b) => b.toString(16).padStart(2, '0')).join('')
const bytes = (h: string): Uint8Array => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16))
const utf8 = new TextEncoder()
const ctx: FrankContext = { sender: 'alice', recipient: 'bob', timestamp: 1483228800 }

// RFC 4231 Section 4, HMAC-SHA-256 rows, copied from the RFC text (test cases 1-4, 6, 7).
// Cases 3, 4, 6 and 7 exceed one 64-byte SHA-256 block in key or data.
const RFC4231 = [
  ['0b'.repeat(20), '4869205468657265', 'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7'],
  ['4a656665', '7768617420646f2079612077616e7420666f72206e6f7468696e673f', '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843'],
  ['aa'.repeat(20), 'dd'.repeat(50), '773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe'],
  ['0102030405060708090a0b0c0d0e0f10111213141516171819', 'cd'.repeat(50), '82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b'],
  ['aa'.repeat(131), '54657374205573696e67204c6172676572205468616e20426c6f636b2d53697a65204b6579202d2048617368204b6579204669727374', '60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54'],
  ['aa'.repeat(131), '5468697320697320612074657374207573696e672061206c6172676572207468616e20626c6f636b2d73697a65206b657920616e642061206c6172676572207468616e20626c6f636b2d73697a6520646174612e20546865206b6579206e6565647320746f20626520686173686564206265666f7265206265696e6720757365642062792074686520484d414320616c676f726974686d2e', '9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2'],
] as const

describe('franking commitment primitive', () => {
  it('HMAC-SHA-256 matches RFC 4231 test cases 1-4, 6 and 7', async () => {
    for (const [key, data, mac] of RFC4231) {
      expect(hex(await hmacSha256(bytes(key), bytes(data)))).toBe(mac)
    }
  })
})

describe('franking flow against independently derived vectors', () => {
  for (const c of vectors.cases) {
    it(`record, C2, C1, md and a match the Python derivation (${c.name})`, async () => {
      const r = await runFrankingFlow({
        text: c.text, context: c.context, kf: bytes(c.kf), kr: bytes(c.kr), kFb: bytes(c.kFb), nonce: bytes(c.nonce),
      })
      expect(hex(r.record)).toBe(c.record)
      expect(hex(r.ct.c2)).toBe(c.c2)
      expect(hex(r.ct.c1)).toBe(c.c1)
      expect(hex(r.md)).toBe(c.md)
      expect(hex(r.a)).toBe(c.a)
    })

    it(`the Python tags for an altered message and an impostor sender are not the issued tag (${c.name})`, async () => {
      const r = await runFrankingFlow({
        text: c.text, context: c.context, kf: bytes(c.kf), kr: bytes(c.kr), kFb: bytes(c.kFb), nonce: bytes(c.nonce),
      })
      const altered = r.attempts.find((x) => x.id === 'altered-message')!
      const impostor = r.attempts.find((x) => x.id === 're-attributed')!
      // The server would have to have issued these tags for the forged reports to pass.
      expect(hex(await serverTag(r.kFb, await commit(r.kf, altered.report.record), r.md))).toBe(c.aForAlteredMessage)
      expect(hex(await serverTag(r.kFb, r.ct.c2, encodeContext(impostor.report.context)))).toBe(c.aForImpostorContext)
      expect(c.aForAlteredMessage).not.toBe(c.a)
      expect(c.aForImpostorContext).not.toBe(c.a)
    })
  }
})

describe('franking flow behaviour', () => {
  it('the honest report is accepted and names the sent message', async () => {
    const r = await runFrankingFlow({ text: 'I will find you', context: ctx })
    const honest = r.attempts.find((x) => x.id === 'honest')!
    expect(honest.verdict.accepted).toBe(true)
    if (honest.verdict.accepted) expect(new TextDecoder().decode(honest.verdict.body)).toBe('I will find you')
  })

  it('FAIL-CLOSED: a report with a different message under the same K_f and tag is refused', async () => {
    const r = await runFrankingFlow({ text: 'I will find you', context: ctx })
    const v = r.attempts.find((x) => x.id === 'altered-message')!.verdict
    expect(v).toEqual({ accepted: false, reason: 'reporting-tag-mismatch' })
  })

  it('FAIL-CLOSED: a report re-attributed to another sender is refused', async () => {
    const r = await runFrankingFlow({ text: 'I will find you', context: ctx })
    const v = r.attempts.find((x) => x.id === 're-attributed')!.verdict
    expect(v).toEqual({ accepted: false, reason: 'reporting-tag-mismatch' })
  })

  it('FAIL-CLOSED: a K_f that is not the one inside the record is refused', async () => {
    const r = await runFrankingFlow({ text: 'hello', context: ctx })
    const wrongKf = new Uint8Array(32).fill(7)
    expect(await verifyReport(r.kFb, { record: r.record, kf: wrongKf, context: ctx, a: r.a })).toEqual({ accepted: false, reason: 'kf-not-in-record' })
  })

  it('FAIL-CLOSED: Ver refuses an opening whose K_f is not the one inside the record', async () => {
    const r = await runFrankingFlow({ text: 'hello', context: ctx })
    const otherKf = new Uint8Array(32).fill(3)
    // A valid HMAC under another key, over the same record, still does not open it.
    expect(await verifyOpening(r.record, otherKf, await commit(otherKf, r.record))).toBe(false)
    expect(await verifyOpening(r.record, r.kf, r.ct.c2)).toBe(true)
  })

  it('FAIL-CLOSED: the recipient discards a message whose C2 does not match its opening', async () => {
    const r = await runFrankingFlow({ text: 'hello', context: ctx })
    const other = await commit(r.kf, makeRecord(utf8.encode('goodbye'), r.kf))
    expect(await cte2Decrypt(r.kr, { ...r.ct, c2: other })).toEqual({ ok: false, reason: 'franking-tag-mismatch' })
  })

  it('FAIL-CLOSED: a tampered C1 is rejected by AES-GCM before franking is checked', async () => {
    const r = await runFrankingFlow({ text: 'hello', context: ctx })
    const c1 = r.ct.c1.slice()
    c1[0] ^= 1
    expect(await cte2Decrypt(r.kr, { ...r.ct, c1 })).toEqual({ ok: false, reason: 'aead-rejected' })
  })

  it('FAIL-CLOSED: a GCM-valid ciphertext that holds no franking record is refused', async () => {
    const kr = new Uint8Array(16).fill(9)
    const nonce = new Uint8Array(12)
    const c1 = await gcmEncrypt(kr, nonce, new Uint8Array(48))
    expect(await cte2Decrypt(kr, { nonce, c1, c2: new Uint8Array(32) })).toEqual({ ok: false, reason: 'no-record' })
  })

  it('FAIL-CLOSED: an over-long message is refused before anything is sent', async () => {
    await expect(runFrankingFlow({ text: 'x'.repeat(MAX_FRANK_TEXT + 1), context: ctx })).rejects.toThrow(/too long/)
  })

  it('context encoding is length-prefixed, so moving bytes between sender and recipient changes md', () => {
    const a = encodeContext({ sender: 'ab', recipient: 'c', timestamp: 1 })
    const b = encodeContext({ sender: 'a', recipient: 'bc', timestamp: 1 })
    expect(hex(a)).toBe('00026162000163' + '0000000000000001')
    expect(hex(a)).not.toBe(hex(b))
  })
})

describe('the salamander attachment through honest franking', () => {
  const inputs = { shown: 'I will find you', claimed: 'thanks, see you!', context: ctx }

  it('both GCM tags still verify, but only the committed view opens C2', async () => {
    const s = await frankSalamander(inputs)
    expect(s.gcmVerifiesUnderKr).toBe(true)
    expect(s.gcmVerifiesUnderKalt).toBe(true)
    const [toShown] = s.strategies
    expect(toShown.received.ok).toBe(true)
    if (toShown.received.ok) expect(new TextDecoder().decode(toShown.received.body)).toBe('I will find you')
    expect(toShown.reportShown.accepted).toBe(true)
    expect(toShown.reportClaimed).toEqual({ accepted: false, reason: 'reporting-tag-mismatch' })
  })

  it('the tie-in verdict holds for both strategies', async () => {
    expect(reportBindsToDisplay(await frankSalamander(inputs))).toBe(true)
  })

  it('FAIL-CLOSED: the tie-in verdict fails if both openings of one C2 were ever accepted', async () => {
    const s = await frankSalamander(inputs)
    // Strategy 2's recipient displayed nothing; had its C2 opened to both views anyway, binding is gone.
    const [first, second] = s.strategies
    const both = { ...s, strategies: [first, { ...second, reportShown: second.reportClaimed }] } as typeof s
    expect(both.strategies[1].received.ok).toBe(false)
    expect(both.strategies[1].reportShown.accepted && both.strategies[1].reportClaimed.accepted).toBe(true)
    expect(reportBindsToDisplay(both)).toBe(false)
  })

  it('committing to the claimed view makes the recipient discard the shown view', async () => {
    const s = await frankSalamander(inputs)
    const [, toClaimed] = s.strategies
    expect(toClaimed.received).toEqual({ ok: false, reason: 'franking-tag-mismatch' })
    expect(toClaimed.reportShown).toEqual({ accepted: false, reason: 'reporting-tag-mismatch' })
    expect(toClaimed.reportClaimed.accepted).toBe(true)
  })
})

describe('GLR binding games, run', () => {
  const inputs = { shown: 'I will find you', claimed: 'thanks, see you!' }

  it('r-BIND: the salamander ciphertext wins against GCM as a committing AEAD', async () => {
    const g = (await runBindingGames(inputs)).games.find((x) => x.id === 'r-bind-gcm')!
    expect(g.checks.map((c) => c.value)).toEqual([true, true, true])
    expect(g.won).toBe(true)
  })

  it('r-BIND: the same two views lose against the HMAC franking commitment', async () => {
    const g = (await runBindingGames(inputs)).games.find((x) => x.id === 'r-bind-cte2')!
    expect(g.checks.map((c) => c.value)).toEqual([true, false, true])
    expect(g.won).toBe(false)
  })

  it('s-BIND: a client that skips Ver lets the lying sender win', async () => {
    const g = (await runBindingGames(inputs)).games.find((x) => x.id === 's-bind-no-ver')!
    expect(g.checks.map((c) => c.value)).toEqual([true, false])
    expect(g.won).toBe(true)
  })

  it('s-BIND: CtE2-Dec runs Ver and returns ⊥, so the lying sender loses', async () => {
    const g = (await runBindingGames(inputs)).games.find((x) => x.id === 's-bind-cte2')!
    expect(g.checks.map((c) => c.value)).toEqual([false, false])
    expect(g.won).toBe(false)
  })
})

describe('the 2017 attachment path (the negative claim)', () => {
  const inputs = { abusive: 'I will find you', innocuous: 'a kitten photo', context: ctx }

  it('every enforced check passes', async () => {
    const r = await replayAttachmentPath(inputs)
    expect(r.checks.length).toBe(10)
    expect(r.checks.filter((c) => !c.passed).map((c) => c.label)).toEqual([])
  })

  it('the recipient saw both views, but the deduplicated report holds only the innocuous one', async () => {
    const r = await replayAttachmentPath(inputs)
    expect(r.recipientSaw).toEqual(['a kitten photo', 'I will find you'])
    expect(r.report).toEqual(['a kitten photo'])
  })

  it('the verdict is green and missing at once', async () => {
    const r = await replayAttachmentPath(inputs)
    expect(attachmentVerdict(r, inputs.abusive)).toEqual({ allChecksPassed: true, abusiveSeen: true, abusiveReported: false, greenAndMissing: true })
  })

  it('without deduplication by id, the report holds both views', async () => {
    const r = await replayAttachmentPath(inputs)
    expect(r.reportWithoutDedup).toEqual(['a kitten photo', 'I will find you'])
  })

  it('FAIL-CLOSED: a stored attachment that no longer matches its digest is flagged', async () => {
    const r = await replayAttachmentPath(inputs)
    const meta = r.messages[0].metadata
    const ka = meta.slice(16, 32)
    const da = meta.slice(32)
    expect((await openStoredAttachment(r.stored, ka, da)).digestOk).toBe(true)
    const tampered = r.stored.slice()
    tampered[20] ^= 1
    const opened = await openStoredAttachment(tampered, ka, da)
    expect(opened.digestOk).toBe(false)
    expect(opened.gcmOk).toBe(false)
  })

  it('FAIL-CLOSED: the verdict is not green when any enforced check failed', async () => {
    const r = await replayAttachmentPath(inputs)
    const broken = { ...r, checks: r.checks.map((c, i) => (i === 3 ? { ...c, passed: false } : c)) }
    expect(attachmentVerdict(broken, inputs.abusive).greenAndMissing).toBe(false)
    expect(attachmentVerdict(broken, inputs.abusive).allChecksPassed).toBe(false)
  })

  it('both franked metadata messages name the same id and digest, with different keys', async () => {
    const [m1, m2] = (await replayAttachmentPath(inputs)).messages
    expect(hex(m1.metadata.slice(0, 16))).toBe(hex(m2.metadata.slice(0, 16)))
    expect(hex(m1.metadata.slice(32))).toBe(hex(m2.metadata.slice(32)))
    expect(hex(m1.metadata.slice(16, 32))).not.toBe(hex(m2.metadata.slice(16, 32)))
  })
})
