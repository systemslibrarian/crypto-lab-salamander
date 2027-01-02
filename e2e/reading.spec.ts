import { expect, test } from '@playwright/test'
import { boot } from './gate'

const dois = [
  '10.1007/978-3-319-96884-1_6',
  '10.1007/978-3-319-63697-9_3',
  '10.1007/978-3-031-07085-3_29',
  '10.1007/978-3-031-30634-1_13',
  '10.6028/nist.sp.800-38d',
  '10.17487/rfc4231',
  '10.17487/rfc8452',
  '10.46586/tosc.v2024.i2.348-370',
  '10.46586/tosc.v2022.i4.291-324',
  '10.46586/tosc.v2025.i4.199-230',
]

for (const theme of ['dark', 'light'] as const) {
  test(`Further reading is initially visible outside main in ${theme} theme with pinned links`, async ({ page }) => {
    await boot(page, theme)
    const section = page.locator('#further-reading')
    await expect(section).toBeVisible()
    await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible()
    expect(await section.evaluate((node) => node.closest('main'))).toBeNull()
    await expect(section.locator('ul > li')).toHaveCount(14)
    const links = section.locator('a[href^="https://doi.org/"]')
    await expect(links).toHaveCount(dois.length)
    expect(await links.evaluateAll((nodes) => nodes.map((node) => ({ text: node.textContent, href: (node as HTMLAnchorElement).href })))).toEqual(
      dois.map((doi) => ({ text: `doi:${doi}`, href: `https://doi.org/${doi}` })),
    )
    await expect(section.locator('a', { hasText: 'Official source (no DOI)' })).toHaveCount(4)
  })
}
