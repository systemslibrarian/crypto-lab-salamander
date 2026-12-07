import { expect, test, type Page } from '@playwright/test'
import { readFile } from 'node:fs/promises'
import { boot, NARROW, scan } from './gate'

/**
 * The committing-AE challenge, driven the way a student drives it: the worked
 * programs run in the isolated runner and the page's own checker decides.
 */
async function select(page: Page, id: string): Promise<void> {
  await page.locator('#student-exercise').selectOption(id)
}
async function loadWorked(page: Page): Promise<void> {
  const disclosure = page.locator('#student-worked')
  if ((await disclosure.getAttribute('open')) === null) await disclosure.locator('summary').click()
  await page.locator('#student-load-worked').click()
}
async function runBatch(page: Page, trials: number): Promise<number> {
  await page.locator('#student-trials').fill(String(trials))
  await page.locator('#student-run').click()
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 120_000 })
  await expect(page.locator('#student-completed')).toHaveText(String(trials))
  return Number(await page.locator('#student-wins').textContent())
}

test.describe('committing-AE challenge', () => {
  test.setTimeout(240_000)

  test('the GCM forger wins against GCM and loses against CAU-C1', async ({ page }) => {
    const errors: string[] = []
    page.on('pageerror', (e) => errors.push(e.message))
    await boot(page, 'dark')
    await select(page, 'cmt1-gcm')
    await loadWorked(page)
    await expect(page.locator('#student-reference-values')).toContainText('Success 1')
    expect(await runBatch(page, 10)).toBe(10)
    const download = page.waitForEvent('download')
    await page.locator('#student-export').click()
    const path = await (await download).path()
    if (!path) throw new Error('Export did not create a local download.')
    const report = JSON.parse(await readFile(path, 'utf8'))
    expect(report.counts).toMatchObject({ completed: 10, wins: 10, errors: 0 })

    const source = await page.locator('#student-code').inputValue()
    await select(page, 'cmt1-cau-c1')
    await page.locator('#student-code').fill(source)
    expect(await runBatch(page, 10)).toBe(0)
    expect(errors).toEqual([])
  })

  test('the 24-bit birthday search and the CMT-3 collision reach their predictions', async ({ page }) => {
    await boot(page, 'dark')
    await select(page, 'cmt1-cau-c1-t24')
    await loadWorked(page)
    // Predicted 0.865: 10 games with 5 or fewer wins has probability below 1e-3.
    expect(await runBatch(page, 10)).toBeGreaterThanOrEqual(6)
    await select(page, 'cmt3-cau-c1')
    await loadWorked(page)
    const source = await page.locator('#student-code').inputValue()
    expect(await runBatch(page, 10)).toBe(10)
    await select(page, 'cmt3-cau-c4')
    await page.locator('#student-code').fill(source)
    expect(await runBatch(page, 10)).toBe(0)
  })

  test('invalid oracle calls and malformed answers abort the batch', async ({ page }) => {
    await boot(page, 'dark')
    await select(page, 'cmt1-gcm')
    for (const code of [
      'async function attack(oracle) { await oracle.challenge(null); return { c: new Uint8Array(32) }; }',
      'async function attack(oracle) { try { await oracle.aes(new Uint8Array(31)); } catch {} return { c: new Uint8Array(32), m1: new Uint8Array(16), m2: new Uint8Array(16) }; }',
      'async function attack(oracle) { await oracle.challenge(1); return 0; }',
    ]) {
      await page.locator('#student-code').fill(code)
      await page.locator('#student-run').click()
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error')
      await expect(page.locator('#student-completed')).toHaveText('0')
      await expect(page.locator('#student-errors')).toHaveText('1')
      await expect(page.locator('#student-export')).toBeDisabled()
    }
  })

  for (const viewport of [{ width: 1280, height: 900 }, NARROW]) {
    test(`challenge states pass the lab's accessibility gate at ${viewport.width}px`, async ({ page }) => {
      await page.setViewportSize(viewport)
      await boot(page, 'dark')
      await page.locator('#attack-challenge').scrollIntoViewIfNeeded()
      // The page's own global control styles must not break the runner's layout:
      // the code label keeps a readable width and no control sits on top of it.
      const label = await page.locator('#student-code-label').boundingBox()
      const reset = await page.locator('#student-reset').boundingBox()
      if (!label || !reset) throw new Error('code label or reset button not rendered')
      expect(label.width).toBeGreaterThan(150)
      const overlap = label.x < reset.x + reset.width && reset.x < label.x + label.width && label.y < reset.y + reset.height && reset.y < label.y + label.height
      expect(overlap, 'Restore starter overlaps the code label').toBe(false)
      await scan(page, 'challenge ready')
      await loadWorked(page)
      await page.locator('#student-step').click()
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step')
      await scan(page, 'worked GCM forgery, one committed game')
      await page.locator('#student-code').fill('async function attack(oracle) { await oracle.aes(new Uint8Array(1)); return 0; }')
      await page.locator('#student-run').click()
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error')
      await scan(page, 'oracle error')
    })
  }
})
