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

  test('Challenge uses the standard identity, order, release, lazy runtime, legacy redirects, and kit', async ({ page }) => {
    await boot(page, 'dark')
    await expect(page.locator('#challenge .challenge-title-row h2')).toHaveText('Challenge')
    await expect(page.locator('#challenge .challenge-kind')).toHaveText('Build')
    await expect(page.locator('#challenge .challenge-level')).toHaveText('Advanced')
    await expect(page.locator('input[name="student-language"][value="python"]')).toBeChecked()
    await expect(page.locator('#student-code')).toHaveValue(/def build_input\(\) -> bytes:/)
    await expect(page.locator('#student-python-kit a')).toHaveAttribute('href', 'salamander-python-kit.zip')
    await expect(page.locator('.challenge-callout a')).toHaveAttribute('href', '#challenge')
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1')
    await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8')
    expect(await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
      nodes.map((node) => (node as HTMLElement).dataset.challengePart),
    )).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit'])
    await expect(page.locator('#panels > section').last()).toHaveAttribute('id', 'challenge')
    expect(await page.evaluate(() => performance.getEntriesByType('resource').some((entry) => entry.name.includes('/pyodide/')))).toBe(false)

    for (const legacy of ['#attack-challenge', '#student-adversary']) {
      await page.goto(legacy)
      await expect(page.locator('#challenge')).toBeVisible()
      expect(new URL(page.url()).hash).toBe('#challenge')
    }
  })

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
    // Predicted 0.865: 30 games with 18 or fewer wins has probability 3.0e-4.
    expect(await runBatch(page, 30)).toBeGreaterThanOrEqual(19)
    await select(page, 'cmt3-cau-c1')
    await loadWorked(page)
    const source = await page.locator('#student-code').inputValue()
    expect(await runBatch(page, 10)).toBe(10)
    await select(page, 'cmt3-cau-c4')
    await page.locator('#student-code').fill(source)
    expect(await runBatch(page, 10)).toBe(0)
  })

  test('every exercise asks for a prediction and starts from a program that runs and loses', async ({ page }) => {
    await boot(page, 'dark')
    const predict = page.locator('#student-card .student-card-facts > div', { hasText: 'Predict before you run' }).locator('dd')
    for (const id of ['cmt1-gcm', 'cmt1-cau-c1', 'cmt1-cau-c1-t24', 'cmt3-cau-c1', 'cmt3-cau-c4']) {
      await select(page, id)
      await expect(predict).toContainText('?')
      await expect(page.locator('#student-contract')).not.toContainText('Success')
      await page.locator('#student-step').click()
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step', { timeout: 120_000 })
      await expect(page.locator('#student-wins')).toHaveText('0')
      await expect(page.locator('#student-trial')).toContainText('Not a commitment break')
    }
  })

  test('invalid oracle calls and malformed answers abort the batch and name the cause', async ({ page }) => {
    await boot(page, 'dark')
    await select(page, 'cmt1-gcm')
    for (const [code, cause] of [
      ['def build_input() -> bytes:\n    oracle.challenge(None)\n    return bytes(63)\n', 'exactly 64 serialized bytes'],
      ['def build_input() -> bytes:\n    try:\n        oracle.aes(bytes(31))\n    except Exception:\n        pass\n    return bytes(64)\n', '1 to 128'],
      ['def build_input() -> bytes:\n    oracle.challenge(1)\n    return bytes(64)\n', 'Call oracle.challenge(None) in Python'],
    ] as const) {
      await page.locator('#student-code').fill(code)
      await page.locator('#student-run').click()
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 120_000 })
      await expect(page.locator('#student-state')).toContainText(cause)
      await expect(page.locator('#student-completed')).toHaveText('0')
      await expect(page.locator('#student-errors')).toHaveText('1')
      await expect(page.locator('#student-export')).toBeDisabled()
    }
  })

  test('result lifecycle preserves no-op events, retires edits, reruns freshly, and ignores an active duplicate', async ({ page }) => {
    await boot(page, 'dark')
    await page.locator('input[name="student-language"][value="javascript"]').check()
    await loadWorked(page)
    await page.locator('#student-trials').fill('10')
    await page.locator('#student-run').click()
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete')
    const first = await page.locator('#student-state').getAttribute('data-run-id')
    for (const id of ['student-code', 'student-trials', 'student-prediction']) await page.locator(`#${id}`).dispatchEvent('input')
    await page.locator('#student-exercise').dispatchEvent('change')
    await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', first!)
    await page.locator('#student-trials').fill('11')
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'retired')
    await expect(page.locator('#student-state')).toContainText('Run again')
    await page.locator('#student-trials').fill('10')
    await page.locator('#student-run').click()
    const second = await page.locator('#student-state').getAttribute('data-run-id')
    expect(second).not.toBe(first)
    await page.locator('#student-run').dispatchEvent('click')
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete')
    await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', second!)
    await expect(page.locator('#student-batches-attempted')).toHaveText('2')
  })

  test('FAIL-CLOSED: Python exceptions and wrong return types name their actual cause', async ({ page }) => {
    await boot(page, 'dark')
    for (const [source, message] of [
      ['def build_input() -> bytes:\n    raise ValueError("student test failure")\n', 'ValueError: student test failure'],
      ['def build_input() -> bytes:\n    oracle.challenge(None)\n    return 5\n', 'Python build_input() returns'],
    ] as const) {
      await page.locator('#student-code').fill(source)
      await page.locator('#student-step').click()
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 120_000 })
      await expect(page.locator('#student-state')).toContainText(message)
      await expect(page.locator('#student-completed')).toHaveText('0')
    }
  })

  test('FAIL-CLOSED: Python timeout terminates its worker and a later run recovers', async ({ page }) => {
    await boot(page, 'dark')
    await page.locator('#student-code').fill('def build_input() -> bytes:\n    while True:\n        pass\n')
    await page.locator('#student-step').click()
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 120_000 })
    await expect(page.locator('#student-state')).toContainText(/exceeded its \d+ ms time limit/)
    await page.locator('#student-code').fill('def build_input() -> bytes:\n    oracle.challenge(None)\n    return bytes(64)\n')
    await page.locator('#student-step').click()
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step', { timeout: 120_000 })
    await expect(page.locator('#student-completed')).toHaveText('1')
  })

  test('FAIL-CLOSED: Python runtime-load failure explains the kit fallback and retries', async ({ page }) => {
    await page.route('**/pyodide/pyodide.asm.wasm', (route) => route.abort())
    await boot(page, 'dark')
    await page.locator('#student-step').click()
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 120_000 })
    await expect(page.locator('#student-state')).toContainText(/Python could not be loaded|Python could not start/)
    await expect(page.locator('#student-python-fallback a')).toHaveAttribute('href', 'salamander-python-kit.zip')
    await page.unroute('**/pyodide/pyodide.asm.wasm')
    await page.locator('#student-step').click()
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'step', { timeout: 120_000 })
  })

  test('FAIL-CLOSED: oversized share code names the cap and creates no link', async ({ page }) => {
    await boot(page, 'dark')
    await page.locator('#student-code').fill(`# ${'x'.repeat(9_000)}\ndef build_input() -> bytes:\n    return bytes(64)\n`)
    await page.locator('#student-share').click()
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link')
    await expect(page.locator('#student-share-status')).toContainText('limit is 8,000')
    await expect(page.locator('#student-share-link')).toHaveValue('')
  })

  for (const viewport of [{ width: 1280, height: 900 }, NARROW]) {
    test(`challenge states pass the lab's accessibility gate at ${viewport.width}px`, async ({ page }) => {
      await page.setViewportSize(viewport)
      await boot(page, 'dark')
      await page.locator('#challenge').scrollIntoViewIfNeeded()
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
      await page.locator('#student-code').fill('def build_input() -> bytes:\n    oracle.aes(bytes(1))\n    return bytes(64)\n')
      await page.locator('#student-run').click()
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error')
      await scan(page, 'oracle error')
    })
  }
})
