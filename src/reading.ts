import {
  withReadingNotes,
  type ReadingData,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments'
import readingList from './reading.json'

/** One record of src/reading.json, the page's Further reading list. That list is written into
 * index.html and README.md by scripts/reading-sync.mjs (npm run reading:write). */
export interface ReadingRecord {
  readonly label: string
  readonly citation: string
  readonly doi: string | null
  readonly catalogId: string | null
  readonly checkedUtc: string
  readonly officialSource?: string
  readonly linkLabel?: string
  readonly noDoiReason?: string
  readonly note: string
}

export const READING_LIST: readonly ReadingRecord[] = readingList

/** Each exhibit panel and the Challenge card also point at papers from inside the panel. They name
 * each paper by its catalog id in the Further reading list, with the short name the link shows and
 * the sentence the panel shows. */
const SHORT_NAMES: Readonly<Record<string, string>> = {
  'EP2019-0016': 'Dodis, Grubbs, Ristenpart and Woodage (CRYPTO 2018)',
  CL2697: 'Bellare and Hoang (EUROCRYPT 2022)',
  CL518: 'Albertini et al. (USENIX Security 2022; no DOI)',
  CL11469: 'NIST SP 800-38D',
  CL18649: 'McGrew and Viega GCM submission (no DOI)',
  CL18990: 'RFC 8452',
  CL1268: 'Dhar et al. (ToSC 2024)',
  CL1271: 'Saha, Khairallah and Peyrin (ToSC 2022)',
  CL1091: 'Peters et al. (ToSC 2025)',
  'EP2020-1491': 'Len, Grubbs and Ristenpart (USENIX Security 2021; no DOI)',
}

export const EXHIBIT_NOTES = {
  'intro-h': [
    { paper: 'CL11469', why: 'Sections 5 and 7 define authenticated decryption as plaintext or FAIL for the supplied key, nonce, associated data, ciphertext and tag; they do not assert sender identity or a unique key.' },
  ],
  'attack-h': [
    { paper: 'EP2019-0016', why: 'The Collide-GCM subsection and Figure 2 give the two-known-key GCM collision method that motivates the lab’s one-ciphertext, two-plaintext construction.' },
  ],
  'img-h': [
    { paper: 'EP2019-0016', why: 'The search and file-format subsection explains how self-describing files can carry two views; the lab’s separately declared image regions are a conceptual reconstruction, not the paper’s attachment bytes.' },
  ],
  'con-h': [
    { paper: 'EP2019-0016', why: 'The Collide-GCM subsection makes the two plaintexts share the relation fixed by the common ciphertext and the two CTR keystreams; arbitrary independent payloads are not promised.' },
  ],
  'math-h': [
    { paper: 'CL11469', why: 'Sections 6 and 7 define GHASH, its padding, the length block and the full GCM tag computation summarized by the displayed equation.' },
    { paper: 'CL18649', why: 'Appendix B supplies the numbered known-answer vectors used by the lab’s independent fixture tests.' },
  ],
  'abuse-h': [
    { paper: 'EP2019-0016', why: 'The introduction and Section 3 separate ordinary tag validity from the sender-binding property needed by message-franking abuse reports.' },
  ],
  'fix-h': [
    { paper: 'CL518', why: 'Section 5 analyzes padding and explicit key-binding repairs under stated assumptions; a finite failed control is not promoted to a proof.' },
    { paper: 'CL2697', why: 'Figure 8 and its commitment theorem define CAU-C1 and the Davies–Meyer argument; Section 3 gives the hash-then-encrypt route to fuller context commitment.' },
  ],
  'aead-h': [
    { paper: 'CL518', why: 'Sections 3–5 show that commitment failures and fixes are construction-specific, including algebra that differs between GCM, Poly1305-based schemes and GCM-SIV.' },
    { paper: 'CL18990', why: 'Section 9 states the nonce-repetition policy and equality leakage of GCM-SIV; misuse resistance does not by itself imply key commitment.' },
    { paper: 'EP2020-1491', why: 'The introduction and attack sections require both a manageable candidate-key set and a useful acceptance signal; this does not amount to brute-forcing arbitrary AES keys.' },
  ],
  'property-scope-h': [
    { paper: 'CL1268', why: 'The introduction states the component and key-relationship assumptions behind its leakage-resilient context-commitment constructions.' },
    { paper: 'CL1271', why: 'Sections 5–7 keep the fault type, injection location, timing and idealized-hash assumptions attached to each integrity result.' },
    { paper: 'CL1091', why: 'The introduction distinguishes stuck-at, differential and combined leakage-and-fault models and their separate query restrictions.' },
  ],
  'scope-h': [
    { paper: 'CL18990', why: 'Section 9 treats nonce repetition under one key, which is a different question from the two-key commitment game demonstrated here.' },
  ],
  challenge: [
    { paper: 'CL2697', why: 'Section 3 defines the commitment games used by the checker, while Figure 8 and its commitment theorem support the CAU-C1 exercises and their assumptions.' },
    { paper: 'EP2019-0016', why: 'The Collide-GCM subsection supplies the known-key construction used by the first exercise; its protocol consequences stay separate from ordinary AEAD forgery.' },
  ],
} as const

function paperFromList(catalogId: string): ReadingPaper {
  const record = READING_LIST.find((entry) => entry.catalogId === catalogId)
  const short = SHORT_NAMES[catalogId]
  if (!record || !short) throw new Error(`An exhibit cites ${catalogId}, which is not in src/reading.json.`)
  return {
    ...(record.doi ? { doi: record.doi } : { url: record.officialSource }),
    cite: record.citation.replace(/\.$/, ''),
    short,
    library: catalogId,
    checkedUtc: `${record.checkedUtc}T00:00:00Z`,
  }
}

const EXHIBIT_READING: ReadingData = {
  papers: Object.fromEntries(Object.keys(SHORT_NAMES).map((id) => [id, paperFromList(id)])),
  exhibits: EXHIBIT_NOTES,
  labels: {},
}

export function withReading(id: keyof typeof EXHIBIT_NOTES, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(EXHIBIT_READING, id, card)
}

const escapeHtml = (value: string): string => value.replace(/[&<>"']/g, (character) => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
})[character]!)

/** Existing exhibit panels consume the shared card-note renderer. */
export function readingNoteMarkup(id: keyof typeof EXHIBIT_NOTES): string {
  const card = withReading(id, { construction: '', game: '', budget: '', predict: '' })
  const notes = card.notes ?? []
  const links = card.links ?? []
  return notes.map((note, index) => {
    const link = links[index]
    return `${escapeHtml(note)}${link ? ` <a href="${escapeHtml(link.href)}">${escapeHtml(link.label)}</a>` : ''}`
  }).join(' ')
}
