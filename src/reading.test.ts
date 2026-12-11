import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { CHALLENGE_RELEASE, readingEntries, renderReadingSection } from 'crypto-lab-hidden-bit/experiments'
import { READING_DATA } from './reading'

const pageSources = [
  readFileSync('src/main.ts', 'utf8'),
  ...['attack', 'images', 'constraint', 'mathstep', 'abuse', 'fix', 'affected', 'property-scope']
    .map((name) => readFileSync(`src/ui/${name}.ts`, 'utf8')),
].join('\n')
const readme = readFileSync('README.md', 'utf8')
const worksheet = readFileSync('docs/attack-challenge.md', 'utf8')

const expectedDois = [
  '10.1007/978-3-319-96884-1_6',
  '10.1007/978-3-031-07085-3_29',
  '10.6028/nist.sp.800-38d',
  '10.17487/rfc8452',
  '10.46586/tosc.v2024.i2.348-370',
  '10.46586/tosc.v2022.i4.291-324',
  '10.46586/tosc.v2025.i4.199-230',
]

describe('Further reading data', () => {
  it('pins the reviewed source set and shared renderer release in data order', () => {
    const entries = readingEntries(READING_DATA)
    expect(entries.flatMap(({ paper }) => paper.doi ? [paper.doi] : [])).toEqual(expectedDois)
    expect(entries.flatMap(({ paper }) => paper.url ? [paper.url] : [])).toEqual([
      'https://www.usenix.org/conference/usenixsecurity22/presentation/albertini',
      'https://csrc.nist.gov/projects/block-cipher-techniques/bcm/modes-development',
      'https://www.usenix.org/conference/usenixsecurity21/presentation/len',
    ])
    const markup = renderReadingSection(READING_DATA)
    expect(markup).toContain(`data-component-release="${CHALLENGE_RELEASE}"`)
    let previous = -1
    for (const { paper } of entries) {
      const marker = paper.doi ? `doi:${paper.doi}` : paper.url!
      const position = markup.indexOf(marker)
      expect(position).toBeGreaterThan(previous)
      previous = position
    }
  })

  it('names real exhibit ids and keeps card-note prose free of decimal fractions', () => {
    for (const id of Object.keys(READING_DATA.exhibits)) {
      expect(pageSources, id).toContain(id)
      for (const entry of READING_DATA.exhibits[id as keyof typeof READING_DATA.exhibits]) {
        expect(entry.why, id).not.toMatch(/\b\d+\.\d+\b/)
      }
    }
  })

  it('keeps the README and worksheet on the same pinned source list', () => {
    for (const { paper } of readingEntries(READING_DATA)) {
      const marker = paper.doi ? `doi:${paper.doi}` : paper.url!
      expect(readme).toContain(marker)
      expect(worksheet).toContain(marker)
    }
    expect(worksheet.trimEnd().endsWith('[USENIX publication (no DOI)](https://www.usenix.org/conference/usenixsecurity21/presentation/len).')).toBe(true)
  })
})

