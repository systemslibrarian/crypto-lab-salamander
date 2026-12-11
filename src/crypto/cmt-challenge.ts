/**
 * Committing-AE CONSTRUCT challenge. The student's program builds one
 * ciphertext that is valid in two different contexts; the checker decides,
 * using the commitment games of Bellare and Hoang (CL2697 §3):
 *
 *   CMTD-l: the program outputs C and two tuples (K_i, N_i, A_i, M_i) whose
 *           WiC_l values differ; it wins if C decrypts to M_i under each tuple.
 *   CMT-l:  the encryption form — both tuples encrypt to the same C.
 *   WiC_1 = K,  WiC_3 = (K, N, A),  WiC_4 = (K, N, A, M).
 *
 * Every input is public, so there is no hidden bit and no "world". Each game
 * draws fresh public parameters so that a winning answer cannot be replayed.
 */
import type { StudentGame, StudentQuery, WireValue } from 'crypto-lab-hidden-bit/experiments'
import { ecb } from '@noble/ciphers/aes.js'
import { gcmDecrypt, gcmEncrypt, randomBytes } from './aes'
import { cauC1Decrypt, cauC1Encrypt, cauC4Decrypt, cauC4Encrypt } from './cau'

export type CmtKind = 'gcm-two-keys' | 'cau-c1-two-keys' | 'cau-c1-t24' | 'cau-c1-ad' | 'cau-c4-ad'

export const AES_BUDGET = 16_384
export const AES_PAIRS_PER_CALL = 128
export const TRUNCATED_TAG_BYTES = 3
const MAX_FIELD_BYTES = 1024

export interface CmtPlatform {
  randomBytes(length: number): Uint8Array
  /** AES-128 on (key || block) pairs, 32 bytes each. Public: keys come from the student. */
  aesPairs(pairs: Uint8Array): Uint8Array
}

export const webPlatform: CmtPlatform = {
  randomBytes,
  aesPairs(pairs: Uint8Array): Uint8Array {
    const out = new Uint8Array(pairs.length / 2)
    for (let i = 0; i < pairs.length / 32; i++) {
      // A fresh cipher per pair: every pair may carry a different key.
      out.set(ecb(pairs.subarray(32 * i, 32 * i + 16), { disablePadding: true }).encrypt(pairs.subarray(32 * i + 16, 32 * i + 32)), 16 * i)
    }
    return out
  },
}

const hex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('')

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false
  let d = 0
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]
  return d === 0
}

/** Decrypt with the platform verifier; a failed tag is null, not an exception. */
async function gcmOpen(key: Uint8Array, nonce: Uint8Array, aad: Uint8Array, ct: Uint8Array): Promise<Uint8Array | null> {
  if (ct.length < 16) return null
  try {
    return await gcmDecrypt(key, nonce, ct, aad)
  } catch {
    return null
  }
}

type Answer = Readonly<Record<string, Uint8Array>>

const FIELDS: Readonly<Record<CmtKind, readonly string[]>> = {
  'gcm-two-keys': ['c', 'm1', 'm2'],
  'cau-c1-two-keys': ['c', 'm1', 'm2'],
  'cau-c1-t24': ['key1', 'key2', 'aad1', 'aad2', 'c', 'm1', 'm2'],
  'cau-c1-ad': ['aad1', 'aad2'],
  'cau-c4-ad': ['aad1', 'aad2'],
}

/** Canonical Build serialization used by Python. JavaScript keeps the legacy
 * named record so the authorized language toggle does not break old programs. */
export const SERIALIZED_FIELDS: Readonly<Record<CmtKind, readonly (readonly [string, number])[]>> = {
  'gcm-two-keys': [['c', 32], ['m1', 16], ['m2', 16]],
  'cau-c1-two-keys': [['c', 32], ['m1', 16], ['m2', 16]],
  'cau-c1-t24': [['key1', 16], ['key2', 16], ['aad1', 16], ['aad2', 16], ['c', 19], ['m1', 16], ['m2', 16]],
  'cau-c1-ad': [['aad1', 32], ['aad2', 32]],
  'cau-c4-ad': [['aad1', 32], ['aad2', 32]],
}

export function parseSerializedAnswer(kind: CmtKind, raw: Uint8Array): Answer {
  const layout = SERIALIZED_FIELDS[kind]
  const expected = layout.reduce((sum, [, length]) => sum + length, 0)
  if (raw.length !== expected) {
    throw new TypeError(`build_input() must return exactly ${expected} serialized bytes for this exercise; received ${raw.length}.`)
  }
  const out: Record<string, Uint8Array> = {}
  let offset = 0
  for (const [field, length] of layout) {
    out[field] = raw.slice(offset, offset + length)
    offset += length
  }
  return Object.freeze(out)
}

function parseAnswer(kind: CmtKind, raw: unknown): Answer {
  const fields = FIELDS[kind]
  if (raw instanceof Uint8Array) return parseSerializedAnswer(kind, raw)
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new TypeError(`Python build_input() returns the documented serialized bytes; JavaScript attack(oracle) returns a record with ${fields.join(', ')}.`)
  }
  const record = raw as Record<string, unknown>
  const keys = Object.keys(record)
  if (keys.length !== fields.length || !fields.every((f) => keys.includes(f))) {
    throw new TypeError(`Return a record with exactly the byte-array fields ${fields.join(', ')}.`)
  }
  const out: Record<string, Uint8Array> = {}
  for (const f of fields) {
    const v = record[f]
    if (!(v instanceof Uint8Array) || v.length > MAX_FIELD_BYTES) throw new TypeError(`Field ${f} must be a Uint8Array of at most ${MAX_FIELD_BYTES} bytes.`)
    if ((f === 'key1' || f === 'key2') && v.length !== 16) throw new TypeError(`Field ${f} must be a 16-byte AES-128 key.`)
    out[f] = v.slice()
  }
  return Object.freeze(out)
}

export interface CmtVerdict {
  readonly won: boolean
  /** The decryption-form (CMTD) and encryption-form (CMT) verdicts; equal for tidy schemes. */
  readonly cmtd: boolean
  readonly cmt: boolean
  readonly reason: string
}

/** Decide one answer against the public parameters. Exported for tests. */
export async function judge(kind: CmtKind, p: Readonly<Record<string, Uint8Array>>, a: Answer): Promise<CmtVerdict> {
  if (kind === 'gcm-two-keys' || kind === 'cau-c1-two-keys') {
    // WiC_1 differs because the game drew two distinct keys.
    if (equalBytes(p.key1, p.key2)) return { won: false, cmtd: false, cmt: false, reason: 'The two keys are equal, so nothing is committed to.' }
    const open = kind === 'gcm-two-keys'
      ? (k: Uint8Array) => gcmOpen(k, p.nonce, p.aad, a.c)
      : (k: Uint8Array) => cauC1Decrypt(k, p.nonce, p.aad, a.c)
    const seal = kind === 'gcm-two-keys'
      ? (k: Uint8Array, m: Uint8Array) => gcmEncrypt(k, p.nonce, m, p.aad)
      : (k: Uint8Array, m: Uint8Array) => cauC1Encrypt(k, p.nonce, p.aad, m)
    const d1 = await open(p.key1)
    const d2 = await open(p.key2)
    const cmtd = d1 !== null && d2 !== null && equalBytes(d1, a.m1) && equalBytes(d2, a.m2)
    const cmt = equalBytes(await seal(p.key1, a.m1), a.c) && equalBytes(await seal(p.key2, a.m2), a.c)
    const reason = cmtd
      ? 'C decrypts to M1 under key 1 and to M2 under key 2.'
      : d1 === null || d2 === null
        ? `The tag did not verify under key ${d1 === null ? 1 : 2}.`
        : 'C verified, but did not decrypt to the messages you stated.'
    return { won: cmtd, cmtd, cmt, reason }
  }
  if (kind === 'cau-c1-t24') {
    if (equalBytes(a.key1, a.key2)) return { won: false, cmtd: false, cmt: false, reason: 'key1 equals key2, so WiC_1 is the same for both tuples: not a commitment break.' }
    const d1 = await cauC1Decrypt(a.key1, p.nonce, a.aad1, a.c, TRUNCATED_TAG_BYTES)
    const d2 = await cauC1Decrypt(a.key2, p.nonce, a.aad2, a.c, TRUNCATED_TAG_BYTES)
    const cmtd = d1 !== null && d2 !== null && equalBytes(d1, a.m1) && equalBytes(d2, a.m2)
    const cmt = equalBytes(await cauC1Encrypt(a.key1, p.nonce, a.aad1, a.m1, TRUNCATED_TAG_BYTES), a.c)
      && equalBytes(await cauC1Encrypt(a.key2, p.nonce, a.aad2, a.m2, TRUNCATED_TAG_BYTES), a.c)
    const reason = cmtd ? 'C decrypts under both of your keys with the 24-bit tag.' : 'C did not verify and decrypt to the stated messages under both keys.'
    return { won: cmtd, cmtd, cmt, reason }
  }
  // CMT-3: same key, nonce and message; the associated data must differ.
  if (equalBytes(a.aad1, a.aad2)) return { won: false, cmtd: false, cmt: false, reason: 'aad1 equals aad2, so WiC_3 is the same for both tuples: not a commitment break.' }
  const seal = kind === 'cau-c1-ad' ? cauC1Encrypt : cauC4Encrypt
  const open = kind === 'cau-c1-ad' ? cauC1Decrypt : cauC4Decrypt
  const c1 = await seal(p.key, p.nonce, a.aad1, p.message)
  const c2 = await seal(p.key, p.nonce, a.aad2, p.message)
  const cmt = equalBytes(c1, c2)
  const o1 = await open(p.key, p.nonce, a.aad1, c1)
  const o2 = await open(p.key, p.nonce, a.aad2, c1)
  const cmtd = o1 !== null && o2 !== null && equalBytes(o1, p.message) && equalBytes(o2, p.message)
  return { won: cmt, cmtd, cmt, reason: cmt ? 'Both associated-data strings give the same ciphertext.' : 'The two associated-data strings give different ciphertexts.' }
}

/** One independent game with fresh public parameters. */
export async function createCmtChallenge(kind: CmtKind, platform: CmtPlatform = webPlatform): Promise<StudentGame<Answer>> {
  if (!Object.hasOwn(FIELDS, kind)) throw new TypeError('Unknown construction.')
  const fresh = (n: number): Uint8Array => {
    const b = platform.randomBytes(n)
    if (!(b instanceof Uint8Array) || b.length !== n) throw new Error('Random source returned an invalid byte string.')
    return b.slice()
  }
  const params: Record<string, Uint8Array> = { nonce: fresh(12) }
  if (kind === 'gcm-two-keys' || kind === 'cau-c1-two-keys') {
    params.key1 = fresh(16)
    do {
      params.key2 = fresh(16)
    } while (equalBytes(params.key1, params.key2))
    params.aad = fresh(16)
  } else if (kind === 'cau-c1-ad' || kind === 'cau-c4-ad') {
    params.key = fresh(16)
    params.message = fresh(16)
  }
  const transcript: StudentQuery[] = []
  let aesUsed = 0
  let pending = 0
  let closed = false
  let failure: Error | undefined
  const fail = (cause: unknown): never => {
    failure ??= cause instanceof Error ? cause : new Error('The oracle failed.')
    throw failure
  }
  const checkOpen = (): void => {
    if (failure) throw failure
    if (closed) throw new Error('This game is already closed.')
  }
  const publicView = (): Record<string, WireValue> => {
    const out: Record<string, WireValue> = {}
    for (const [k, v] of Object.entries(params)) out[k] = v.slice()
    out.tagBytes = kind === 'cau-c1-t24' ? TRUNCATED_TAG_BYTES : 16
    out.aesBudget = AES_BUDGET
    return out
  }
  const parseResult = (raw: unknown): Answer => {
    checkOpen()
    try {
      return parseAnswer(kind, raw)
    } catch (error) {
      return fail(error)
    }
  }

  return {
    oracles: Object.freeze({
      challenge: async (raw: unknown) => {
        checkOpen()
        if (raw !== null) return fail(new TypeError('Call challenge(null).'))
        transcript.push({ method: 'challenge', input: 'null', output: Object.entries(params).map(([k, v]) => `${k}=${hex(v)}`).join(' ') })
        return publicView()
      },
      aes: async (raw: unknown) => {
        checkOpen()
        let count: number
        try {
          if (!(raw instanceof Uint8Array) || raw.length === 0 || raw.length % 32 !== 0 || raw.length > 32 * AES_PAIRS_PER_CALL) {
            throw new RangeError(`aes(pairs) takes a Uint8Array of 1 to ${AES_PAIRS_PER_CALL} (key || block) pairs, 32 bytes each.`)
          }
          count = raw.length / 32
          if (aesUsed + count > AES_BUDGET) throw new RangeError(`This game allows ${AES_BUDGET} AES blocks in total.`)
          aesUsed += count
        } catch (error) {
          return fail(error)
        }
        pending += 1
        try {
          await Promise.resolve()
          const out = platform.aesPairs(raw)
          if (!(out instanceof Uint8Array) || out.length !== 16 * count) throw new Error('AES returned an invalid length.')
          checkOpen()
          if (transcript.length < 6) transcript.push({ method: 'aes', input: `${count} pair(s)`, output: `${hex(out.slice(0, 16))}${count > 1 ? ' …' : ''}` })
          return out
        } catch (error) {
          return fail(error)
        } finally {
          pending -= 1
        }
      },
    }),
    parseResult,
    finish: async (answer: Answer) => {
      checkOpen()
      if (pending !== 0) return fail(new Error('Await every oracle query before returning an answer.'))
      closed = true
      const verdict = await judge(kind, params, answer)
      return {
        won: verdict.won,
        title: verdict.won ? 'Commitment broken: one ciphertext, two contexts' : 'Not a commitment break',
        detail: verdict.reason,
        queries: transcript.map((q) => ({ ...q })),
        record: { kind, aesBlocks: aesUsed, cmtd: verdict.cmtd, cmt: verdict.cmt },
      }
    },
    dispose: () => {
      closed = true
    },
  }
}
