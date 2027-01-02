import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { EXHIBIT_NOTES, READING_LIST, readingNoteMarkup, withReading } from './reading'

const pageSources = [
  readFileSync('src/main.ts', 'utf8'),
  ...['attack', 'images', 'constraint', 'mathstep', 'abuse', 'fix', 'franking', 'affected', 'property-scope']
    .map((name) => readFileSync(`src/ui/${name}.ts`, 'utf8')),
].join('\n')
const readme = readFileSync('README.md', 'utf8')
const page = readFileSync('index.html', 'utf8')
const worksheet = readFileSync('docs/attack-challenge.md', 'utf8')

const expectedDois = [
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

const officialSources = [
  'https://about.fb.com/wp-content/uploads/2016/07/messenger-secret-conversations-technical-whitepaper.pdf',
  'https://www.usenix.org/conference/usenixsecurity22/presentation/albertini',
  'https://csrc.nist.gov/projects/block-cipher-techniques/bcm/modes-development',
  'https://www.usenix.org/conference/usenixsecurity21/presentation/len',
]

/** The Challenge worksheet's own Further reading: the ten sources the page listed before the
 * 2026-12-23 pass added the message-franking and commitment-attack papers. */
const worksheetSources = [
  'doi:10.1007/978-3-319-96884-1_6',
  'doi:10.1007/978-3-031-07085-3_29',
  'https://www.usenix.org/conference/usenixsecurity22/presentation/albertini',
  'doi:10.6028/nist.sp.800-38d',
  'https://csrc.nist.gov/projects/block-cipher-techniques/bcm/modes-development',
  'doi:10.17487/rfc8452',
  'doi:10.46586/tosc.v2024.i2.348-370',
  'doi:10.46586/tosc.v2022.i4.291-324',
  'doi:10.46586/tosc.v2025.i4.199-230',
  'https://www.usenix.org/conference/usenixsecurity21/presentation/len',
]

const marker = (entry: (typeof READING_LIST)[number]): string => entry.doi ? `doi:${entry.doi}` : entry.officialSource!

describe('Further reading data', () => {
  it('pins the reviewed source set in data order, on the page and in the README', () => {
    expect(READING_LIST.flatMap(({ doi }) => doi ? [doi] : [])).toEqual(expectedDois)
    expect(READING_LIST.flatMap(({ officialSource }) => officialSource ? [officialSource] : [])).toEqual(officialSources)
    for (const text of [page, readme]) {
      const start = text.indexOf('<!-- BEGIN GENERATED FURTHER READING -->')
      const end = text.indexOf('<!-- END GENERATED FURTHER READING -->')
      expect(start).toBeGreaterThan(-1)
      const block = text.slice(start, end)
      let previous = -1
      for (const entry of READING_LIST) {
        const position = block.indexOf(marker(entry))
        expect(position, marker(entry)).toBeGreaterThan(previous)
        previous = position
      }
    }
  })

  it('names real exhibit ids and keeps card-note prose free of decimal fractions', () => {
    for (const id of Object.keys(EXHIBIT_NOTES)) {
      expect(pageSources, id).toContain(id)
      for (const entry of EXHIBIT_NOTES[id as keyof typeof EXHIBIT_NOTES]) {
        expect(entry.why, id).not.toMatch(/\b\d+\.\d+\b/)
      }
    }
  })

  it('draws every exhibit note from a paper in the Further reading list', () => {
    for (const [id, entries] of Object.entries(EXHIBIT_NOTES)) {
      for (const { paper } of entries) {
        const record = READING_LIST.find((entry) => (entry.catalogId ?? entry.sourceId) === paper)
        expect(record, `${id} cites ${paper}`).toBeDefined()
        if (id === 'challenge') continue
        expect(readingNoteMarkup(id as keyof typeof EXHIBIT_NOTES)).toContain(record!.citation.replace(/\.$/, ''))
      }
    }
    const card = withReading('challenge', { construction: '', game: '', budget: '', predict: '' })
    expect(card.links?.map(({ href }) => href)).toEqual([
      'https://doi.org/10.1007/978-3-031-07085-3_29',
      'https://doi.org/10.1007/978-3-319-96884-1_6',
    ])
  })

  it('keeps the README and worksheet on the pinned source list', () => {
    for (const entry of READING_LIST) expect(readme).toContain(marker(entry))
    for (const source of worksheetSources) {
      expect(worksheet).toContain(source)
      expect(READING_LIST.some((entry) => marker(entry) === source), source).toBe(true)
    }
    expect(worksheet.trimEnd().endsWith('[USENIX publication (no DOI)](https://www.usenix.org/conference/usenixsecurity21/presentation/len).')).toBe(true)
  })
})
