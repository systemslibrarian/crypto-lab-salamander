import {
  readingMarkdown,
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments'

/** Relevant sections of every saved catalog source were read before selection.
 * DOI metadata was checked against Crossref on 11 December 2026. The three
 * conference/specification entries without DOIs use their official URLs. */
export const READING_DATA = {
  papers: {
    salamanders: {
      doi: '10.1007/978-3-319-96884-1_6',
      cite: 'Yevgeniy Dodis, Paul Grubbs, Thomas Ristenpart and Joanne Woodage, “Fast Message Franking: From Invisible Salamanders to Encryptment,” Advances in Cryptology – CRYPTO 2018, 2018, pp. 155–186',
      short: 'Dodis, Grubbs, Ristenpart and Woodage (CRYPTO 2018)', library: 'EP2019-0016', checkedUtc: '2026-12-11T00:00:00Z',
    },
    cau: {
      doi: '10.1007/978-3-031-07085-3_29',
      cite: 'Mihir Bellare and Viet Tung Hoang, “Efficient Schemes for Committing Authenticated Encryption,” Advances in Cryptology – EUROCRYPT 2022, 2022, pp. 845–875',
      short: 'Bellare and Hoang (EUROCRYPT 2022)', library: 'CL2697', checkedUtc: '2026-12-11T00:00:00Z',
    },
    abuse: {
      url: 'https://www.usenix.org/conference/usenixsecurity22/presentation/albertini',
      cite: 'Ange Albertini, Thai Duong, Shay Gueron, Stefan Kölbl, Atul Luykx and Sophie Schmieg, “How to Abuse and Fix Authenticated Encryption Without Key Commitment,” 31st USENIX Security Symposium, 2022, pp. 3291–3308',
      short: 'Albertini et al. (USENIX Security 2022; no DOI)', library: 'CL518', checkedUtc: '2026-12-11T00:00:00Z',
    },
    gcm: {
      doi: '10.6028/nist.sp.800-38d',
      cite: 'M J Dworkin, “Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC,” NIST Special Publication 800-38D, 2007',
      short: 'NIST SP 800-38D', library: 'CL11469', checkedUtc: '2026-12-11T00:00:00Z',
    },
    originalGcm: {
      url: 'https://csrc.nist.gov/projects/block-cipher-techniques/bcm/modes-development',
      cite: 'David A. McGrew and John Viega, “The Galois/Counter Mode of Operation (GCM),” submission to NIST, original work 2004, revised specification posted 2005',
      short: 'McGrew and Viega GCM submission (no DOI)', library: 'CL18649', checkedUtc: '2026-12-11T00:00:00Z',
    },
    gcmSiv: {
      doi: '10.17487/rfc8452',
      cite: 'S. Gueron, A. Langley and Y. Lindell, “AES-GCM-SIV: Nonce Misuse-Resistant Authenticated Encryption,” RFC 8452, 2019',
      short: 'RFC 8452', library: 'CL18990', checkedUtc: '2026-12-11T00:00:00Z',
    },
    contextLeakage: {
      doi: '10.46586/tosc.v2024.i2.348-370',
      cite: 'Chandranan Dhar, Jordan Ethan, Ravindra Jejurikar, Mustafa Khairallah, Eik List and Sougata Mandal, “Context-Committing Security of Leveled Leakage-Resilient AEAD,” IACR Transactions on Symmetric Cryptology 2024(2), 2024, pp. 348–370',
      short: 'Dhar et al. (ToSC 2024)', library: 'CL1268', checkedUtc: '2026-12-11T00:00:00Z',
    },
    faults: {
      doi: '10.46586/tosc.v2022.i4.291-324',
      cite: 'Sayandeep Saha, Mustafa Khairallah and Thomas Peyrin, “Exploring Integrity of AEADs with Faults: Definitions and Constructions,” IACR Transactions on Symmetric Cryptology 2022(4), 2022, pp. 291–324',
      short: 'Saha, Khairallah and Peyrin (ToSC 2022)', library: 'CL1271', checkedUtc: '2026-12-11T00:00:00Z',
    },
    leakageFaults: {
      doi: '10.46586/tosc.v2025.i4.199-230',
      cite: 'Thomas Peters, Sayandeep Saha, Yaobin Shen and François-Xavier Standaert, “On Constructing AEs with Leakage and Faults,” IACR Transactions on Symmetric Cryptology 2025(4), 2025, pp. 199–230',
      short: 'Peters et al. (ToSC 2025)', library: 'CL1091', checkedUtc: '2026-12-11T00:00:00Z',
    },
    partitioning: {
      url: 'https://www.usenix.org/conference/usenixsecurity21/presentation/len',
      cite: 'Julia Len, Paul Grubbs and Thomas Ristenpart, “Partitioning Oracle Attacks,” 30th USENIX Security Symposium, 2021, pp. 195–212',
      short: 'Len, Grubbs and Ristenpart (USENIX Security 2021; no DOI)', library: 'EP2020-1491', checkedUtc: '2026-12-11T00:00:00Z',
    },
  },
  exhibits: {
    'intro-h': [
      { paper: 'gcm', why: 'Sections 5 and 7 define authenticated decryption as plaintext or FAIL for the supplied key, nonce, associated data, ciphertext and tag; they do not assert sender identity or a unique key.' },
    ],
    'attack-h': [
      { paper: 'salamanders', why: 'The Collide-GCM subsection and Figure 2 give the two-known-key GCM collision method that motivates the lab’s one-ciphertext, two-plaintext construction.' },
    ],
    'img-h': [
      { paper: 'salamanders', why: 'The search and file-format subsection explains how self-describing files can carry two views; the lab’s separately declared image regions are a conceptual reconstruction, not the paper’s attachment bytes.' },
    ],
    'con-h': [
      { paper: 'salamanders', why: 'The Collide-GCM subsection makes the two plaintexts share the relation fixed by the common ciphertext and the two CTR keystreams; arbitrary independent payloads are not promised.' },
    ],
    'math-h': [
      { paper: 'gcm', why: 'Sections 6 and 7 define GHASH, its padding, the length block and the full GCM tag computation summarized by the displayed equation.' },
      { paper: 'originalGcm', why: 'Appendix B supplies the numbered known-answer vectors used by the lab’s independent fixture tests.' },
    ],
    'abuse-h': [
      { paper: 'salamanders', why: 'The introduction and Section 3 separate ordinary tag validity from the sender-binding property needed by message-franking abuse reports.' },
    ],
    'fix-h': [
      { paper: 'abuse', why: 'Section 5 analyzes padding and explicit key-binding repairs under stated assumptions; a finite failed control is not promoted to a proof.' },
      { paper: 'cau', why: 'Figure 8 and its commitment theorem define CAU-C1 and the Davies–Meyer argument; Section 3 gives the hash-then-encrypt route to fuller context commitment.' },
    ],
    'aead-h': [
      { paper: 'abuse', why: 'Sections 3–5 show that commitment failures and fixes are construction-specific, including algebra that differs between GCM, Poly1305-based schemes and GCM-SIV.' },
      { paper: 'gcmSiv', why: 'Section 9 states the nonce-repetition policy and equality leakage of GCM-SIV; misuse resistance does not by itself imply key commitment.' },
      { paper: 'partitioning', why: 'The introduction and attack sections require both a manageable candidate-key set and a useful acceptance signal; this does not amount to brute-forcing arbitrary AES keys.' },
    ],
    'property-scope-h': [
      { paper: 'contextLeakage', why: 'The introduction states the component and key-relationship assumptions behind its leakage-resilient context-commitment constructions.' },
      { paper: 'faults', why: 'Sections 5–7 keep the fault type, injection location, timing and idealized-hash assumptions attached to each integrity result.' },
      { paper: 'leakageFaults', why: 'The introduction distinguishes stuck-at, differential and combined leakage-and-fault models and their separate query restrictions.' },
    ],
    'scope-h': [
      { paper: 'gcmSiv', why: 'Section 9 treats nonce repetition under one key, which is a different question from the two-key commitment game demonstrated here.' },
    ],
    challenge: [
      { paper: 'cau', why: 'Section 3 defines the commitment games used by the checker, while Figure 8 and its commitment theorem support the CAU-C1 exercises and their assumptions.' },
      { paper: 'salamanders', why: 'The Collide-GCM subsection supplies the known-key construction used by the first exercise; its protocol consequences stay separate from ordinary AEAD forgery.' },
    ],
  },
  labels: {
    'intro-h': 'GCM assurance and scope',
    'attack-h': 'Two-key salamander forgery',
    'img-h': 'Two visual views',
    'con-h': 'Shared-ciphertext constraint',
    'math-h': 'GCM equation and vectors',
    'abuse-h': 'Abuse-reporting failure',
    'fix-h': 'Commitment repairs',
    'aead-h': 'Affected constructions and partitioning oracles',
    'property-scope-h': 'Commitment, leakage and fault scope',
    'scope-h': 'What this lab does not show',
    challenge: 'Challenge',
  },
} as const satisfies ReadingData

export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card)
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA)
}

export function readingListMarkdown(): string {
  return readingMarkdown(READING_DATA)
}

const escapeHtml = (value: string): string => value.replace(/[&<>"']/g, (character) => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
})[character]!)

/** Existing exhibit panels consume the shared card-note renderer. */
export function readingNoteMarkup(id: keyof typeof READING_DATA.exhibits): string {
  const card = withReading(id, { construction: '', game: '', budget: '', predict: '' })
  const notes = card.notes ?? []
  const links = card.links ?? []
  return notes.map((note, index) => {
    const link = links[index]
    return `${escapeHtml(note)}${link ? ` <a href="${escapeHtml(link.href)}">${escapeHtml(link.label)}</a>` : ''}`
  }).join(' ')
}
