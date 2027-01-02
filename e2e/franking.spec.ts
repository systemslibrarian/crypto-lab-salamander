import { createDecipheriv, createHash, createHmac } from 'node:crypto'
import { expect, test, type Page } from '@playwright/test'

/**
 * Claims suite for panel 7, "Franking done right".
 *
 * Each test drives the panel through the UI, reads the raw values the page
 * printed (the `pre` inside each part's raw-values disclosure), and re-derives
 * the claim with node:crypto — a different implementation from the page's
 * WebCrypto, with its own record and context parsers written here from the
 * construction's description — then checks the page's rendered verdicts agree.
 */

const bytes = (h: string): Buffer => Buffer.from(h, 'hex')
const hmac = (key: Buffer, msg: Buffer): Buffer => createHmac('sha256', key).update(msg).digest()

/** AES-GCM decrypt of ciphertext ‖ 16-byte tag; null if the tag does not verify. */
function gcmOpen(key: Buffer, nonce: Buffer, ctTag: Buffer): Buffer | null {
  const d = createDecipheriv(key.length === 16 ? 'aes-128-gcm' : 'aes-256-gcm', key, nonce)
  d.setAuthTag(ctTag.subarray(ctTag.length - 16))
  try {
    return Buffer.concat([d.update(ctTag.subarray(0, ctTag.length - 16)), d.final()])
  } catch {
    return null
  }
}

/** marker "FRK1" ‖ len ‖ body ‖ K_f (32 bytes), searched from the start. */
function parseRecord(rec: Buffer): { body: Buffer; kf: Buffer } | null {
  const at = rec.indexOf(Buffer.from('FRK1'))
  if (at < 0) return null
  const len = rec[at + 4]
  const start = at + 5
  if (start + len + 32 > rec.length) return null
  return { body: rec.subarray(start, start + len), kf: rec.subarray(start + len, start + len + 32) }
}

function md(ctx: { sender: string; recipient: string; timestamp: number }): Buffer {
  const s = Buffer.from(ctx.sender)
  const r = Buffer.from(ctx.recipient)
  const ts = Buffer.alloc(8)
  ts.writeBigUInt64BE(BigInt(ctx.timestamp))
  const l = (n: number): Buffer => Buffer.from([n >> 8, n & 0xff])
  return Buffer.concat([l(s.length), s, l(r.length), r, ts])
}

async function rawJson(page: Page, id: string): Promise<any> {
  return JSON.parse((await page.locator(`#${id} pre`).textContent()) ?? 'null')
}

async function run(page: Page, button: string, raw: string): Promise<any> {
  await page.getByRole('button', { name: button }).click()
  await expect(page.locator(`#${raw} pre`)).toHaveCount(1)
  return rawJson(page, raw)
}

test('franking flow: C2, C1, md and the server tag re-derive with node:crypto, and each report verdict matches', async ({ page }) => {
  await page.goto('.')
  await page.fill('#fr-text', 'meet me behind the gym')
  const r = await run(page, 'Send, deliver and report', 'frank-flow-raw')
  const record = bytes(r.record)
  const kf = bytes(r.kf)
  const parsed = parseRecord(record)!
  expect(parsed.body.toString()).toBe('meet me behind the gym')
  expect(parsed.kf.equals(kf)).toBe(true)
  // C2 = HMAC(K_f, record); C1 = AES-GCM(K_r, nonce, record); a = HMAC(K_FB, C2 ‖ md).
  expect(hmac(kf, record).toString('hex')).toBe(r.c2)
  expect(gcmOpen(bytes(r.kr), bytes(r.nonce), bytes(r.c1))?.toString('hex')).toBe(r.record)
  expect(md(r.context).toString('hex')).toBe(r.md)
  expect(hmac(bytes(r.kFb), Buffer.concat([bytes(r.c2), bytes(r.md)])).toString('hex')).toBe(r.a)

  // Each attempted report, judged independently; the page's badge must agree.
  for (const at of r.attempts) {
    const rec = bytes(at.record)
    const p = parseRecord(rec)
    const accepted = !!p && p.kf.equals(bytes(at.kf))
      && hmac(bytes(r.kFb), Buffer.concat([hmac(bytes(at.kf), rec), md(at.context)])).equals(bytes(at.a))
    expect(at.verdict.accepted, at.id).toBe(accepted)
    await expect(page.locator(`[data-attempt="${at.id}"]`)).toHaveAttribute('data-accepted', String(accepted))
  }
  expect(r.attempts.map((a: any) => a.verdict.accepted)).toEqual([true, false, false])
  await expect(page.locator('#frank-flow-out .verdict.safe .verdict-title')).toContainText('binds to the one message that was sent')
})

test('binding games: the GCM r-BIND win and the HMAC r-BIND loss re-derive with node:crypto', async ({ page }) => {
  await page.goto('.')
  const r = await run(page, 'Run the four binding games', 'frank-games-raw')
  const nonce = bytes(r.nonce)
  const c1 = bytes(r.c1)
  const shown = bytes(r.recordShown)
  const claimed = bytes(r.recordClaimed)
  // GCM as a committing AEAD: the one tag opens to both views under the two keys.
  expect(gcmOpen(bytes(r.kr), nonce, c1)?.equals(shown)).toBe(true)
  expect(gcmOpen(bytes(r.kAlt), nonce, c1)?.equals(claimed)).toBe(true)
  expect(shown.equals(claimed)).toBe(false)
  await expect(page.locator('[data-game="r-bind-gcm"]')).toHaveAttribute('data-won', 'true')
  // HMAC commitment: C2 over the shown view does not open to the claimed view.
  const c2 = hmac(parseRecord(shown)!.kf, shown)
  expect(hmac(parseRecord(claimed)!.kf, claimed).equals(c2)).toBe(false)
  await expect(page.locator('[data-game="r-bind-cte2"]')).toHaveAttribute('data-won', 'false')
  // Sender binding: skipping Ver lets the lying sender win; CtE2-Dec does not.
  await expect(page.locator('[data-game="s-bind-no-ver"]')).toHaveAttribute('data-won', 'true')
  await expect(page.locator('[data-game="s-bind-cte2"]')).toHaveAttribute('data-won', 'false')
})

test('salamander through franking: both GCM tags verify, and only the committed view opens C2', async ({ page }) => {
  await page.goto('.')
  const r = await run(page, 'Forge the two-key attachment and frank it', 'frank-sal-raw')
  const nonce = bytes(r.nonce)
  const c1 = bytes(r.c1)
  const shown = gcmOpen(bytes(r.kr), nonce, c1)
  const claimed = gcmOpen(bytes(r.kAlt), nonce, c1)
  expect(shown?.toString('hex')).toBe(r.recordShown)
  expect(claimed?.toString('hex')).toBe(r.recordClaimed)
  const ps = parseRecord(shown!)!
  const pc = parseRecord(claimed!)!
  expect(ps.body.toString()).toBe('I will find you')
  expect(pc.body.toString()).toBe('thanks, see you!')
  for (const st of r.strategies) {
    const c2 = bytes(st.c2)
    const opensShown = hmac(ps.kf, shown!).equals(c2)
    const opensClaimed = hmac(pc.kf, claimed!).equals(c2)
    expect(opensShown !== opensClaimed, st.commitsTo).toBe(true)
    expect(opensShown).toBe(st.commitsTo === 'shown')
    // The recipient holds K_r, so it displays only if C2 opens the shown view.
    expect(st.received.ok).toBe(opensShown)
    expect(st.reportShown.accepted).toBe(opensShown)
    expect(st.reportClaimed.accepted).toBe(opensClaimed)
  }
  await expect(page.locator('[data-strategy="shown"] .reader-msg')).toHaveText('I will find you')
  await expect(page.locator('[data-strategy="claimed"] .reader-msg')).toHaveText('(nothing displayed)')
  await expect(page.locator('#frank-sal-out .verdict.safe .verdict-title')).toContainText('what a report can prove')
})

test('NEGATIVE CLAIM: on the 2017 attachment path every enforced check passes and the abusive attachment is not in the report', async ({ page }) => {
  await page.goto('.')
  // 1. Reach the fixture through the UI.
  const r = await run(page, 'Replay the 2017 attachment path', 'frank-att-raw')

  // 2. Everything is green, read from the rendered checks.
  const enforced = page.locator('#frank-att-out [data-enforced="true"]')
  await expect(enforced).toHaveCount(10)
  await expect(page.locator('#frank-att-out [data-enforced="false"]')).toHaveCount(0)
  await expect(page.locator('#frank-att-out [data-enforced][data-pass="false"]')).toHaveCount(0)
  await expect(page.locator('#frank-att-out [data-enforced][data-pass="true"]')).toHaveCount(10)

  // Re-derive the path: the stored blob matches its digest, and each franked
  // message's key opens it to a different plaintext.
  const stored = bytes(r.stored)
  expect(createHash('sha256').update(stored).digest('hex')).toBe(r.digest)
  const opened = r.messages.map((m: any) => {
    const meta = bytes(m.metadata)
    expect(meta.subarray(0, 16).toString('hex')).toBe(r.id)
    expect(meta.subarray(32).toString('hex')).toBe(r.digest)
    const pt = gcmOpen(meta.subarray(16, 32), stored.subarray(0, 12), stored.subarray(12))!
    const at = pt.indexOf(Buffer.from('ATT!'))
    return pt.subarray(at + 5, at + 5 + pt[at + 4]).toString()
  })
  expect(opened).toEqual(['thanks, see you!', 'I will find you'])
  expect(r.recipientSaw).toEqual(opened)
  // The 2017 report builder keeps one plaintext per id: the first one.
  expect(r.report).toEqual([opened[0]])
  expect(r.report).not.toContain('I will find you')
  await expect(page.locator('#frank-att-report .reader-msg')).toHaveText(['thanks, see you!'])
  await expect(page.locator('#frank-att-fixed .reader-msg')).toHaveText(['thanks, see you!', 'I will find you'])
  await expect(page.locator('#frank-att-verdict .verdict-title')).toContainText('EVERY CHECK PASSED — AND THE ABUSIVE ATTACHMENT IS NOT IN THE REPORT')

  // 3. The limitation is on screen in that state, not behind a disclosure.
  const limit = page.locator('#frank-limit')
  await expect(limit).toBeVisible()
  await expect(limit).toContainText('Franking binds a report to the bytes that were franked')
  expect(await limit.evaluate((el) => el.closest('details'))).toBeNull()
})

test('FAIL-CLOSED: an over-long franking message names the byte limit and sends nothing', async ({ page }) => {
  await page.goto('.')
  // 20 four-byte characters: inside maxlength, over the 40-byte limit.
  await page.fill('#fr-text', '𝔘'.repeat(20))
  await page.getByRole('button', { name: 'Send, deliver and report' }).click()
  await expect(page.locator('#frank-h').locator('..').locator('.status-line').first()).toContainText('at most 40 bytes')
  await expect(page.locator('#frank-flow-out')).toBeEmpty()
})

test('FAIL-CLOSED: identical abusive and innocuous attachments are refused before the replay', async ({ page }) => {
  await page.goto('.')
  await page.fill('#fr-claimed', 'I will find you')
  await page.getByRole('button', { name: 'Replay the 2017 attachment path' }).click()
  await expect(page.locator('#frank-att-out')).toBeEmpty()
  await expect(page.locator('#frank-h').locator('..')).toContainText('must differ')
})
