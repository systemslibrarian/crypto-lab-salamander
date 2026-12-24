/**
 * Committing-AE challenge: the constructions, the checker and the game.
 * Expected values come from the specification (FIPS-197, WebCrypto's GCM) or
 * from the brief's separate Python implementation of CAU-C1/CAU-C4 — never
 * from this lab's code.
 */
import { createDecipheriv, createCipheriv } from 'node:crypto'
import { describe, expect, it, vi } from 'vitest'
import { aesBlock, gcmEncrypt } from './aes'
import { cauC1Decrypt, cauC1Encrypt, cauC4Decrypt, cauC4Encrypt, ghashAC } from './cau'
import { AES_BUDGET, createCmtChallenge, judge, parseSerializedAnswer, TRUNCATED_TAG_BYTES, webPlatform, type CmtKind } from './cmt-challenge'
import { inv, mul, xor } from './gf128'
import { GCM_TWO_KEY_ATTACK, GHASH_AD_COLLISION_ATTACK, TRUNCATED_BIRTHDAY_ATTACK } from '../student-programs'
import vectors from '../../python/fixtures/vectors.json'

const h = (s: string) => new Uint8Array(Buffer.from(s, 'hex'))
const toHex = (b: Uint8Array) => Buffer.from(b).toString('hex')
const rand = (n: number) => crypto.getRandomValues(new Uint8Array(n))

type Program = (oracle: Record<string, (x: unknown) => Promise<unknown>>) => Promise<Record<string, Uint8Array>>
const compile = (source: string): Program => new Function(`return (${source});`)() as Program

async function play(kind: CmtKind, source: string) {
  const game = await createCmtChallenge(kind)
  const answer = await compile(source)(game.oracles as never)
  const parsed = game.parseResult(answer)
  return { answer, outcome: await game.finish(parsed) }
}
async function rate(kind: CmtKind, source: string, games: number): Promise<{ wins: number; records: { cmtd: boolean; cmt: boolean }[] }> {
  let wins = 0
  const records = []
  for (let g = 0; g < games; g++) {
    const { outcome } = await play(kind, source)
    wins += Number(outcome.won)
    records.push(outcome.record as { cmtd: boolean; cmt: boolean })
  }
  return { wins, records }
}

/** AES-128 block encryption and decryption from Node, independent of the lab. */
const nodeE = (k: Uint8Array, b: Uint8Array) => { const c = createCipheriv('aes-128-ecb', k, null); c.setAutoPadding(false); return new Uint8Array(Buffer.concat([c.update(b), c.final()])) }
const nodeD = (k: Uint8Array, b: Uint8Array) => { const c = createDecipheriv('aes-128-ecb', k, null); c.setAutoPadding(false); return new Uint8Array(Buffer.concat([c.update(b), c.final()])) }
const j0 = (n: Uint8Array, ctr: number) => { const j = new Uint8Array(16); j.set(n); j[15] = ctr; return j }
const LEN_16_16 = h('00000000000000800000000000000080')

/** Associated data A with pad(N) xor GHASH_H(A, C) = V, for one A and one C block. */
function steer(H: Uint8Array, nonce: Uint8Array, C: Uint8Array, V: Uint8Array): Uint8Array {
  const H2 = mul(H, H)
  return mul(xor(xor(xor(V, j0(nonce, 1)), mul(C, H2)), mul(LEN_16_16, H)), inv(mul(H2, H)))
}

describe('constructions match the specification and an independent implementation', () => {
  const K = h(vectors.key)
  const N = h(vectors.nonce)
  const A = h(vectors.aad)
  const M = h(vectors.message)

  it('the AES oracle matches FIPS-197 C.1 and WebCrypto', async () => {
    const out = webPlatform.aesPairs(new Uint8Array([...K, ...h(vectors.aes_block_input)]))
    expect(toHex(out)).toBe(vectors.aes_block_output)
    const k2 = rand(16), b2 = rand(16)
    expect(toHex(webPlatform.aesPairs(new Uint8Array([...k2, ...b2])))).toBe(toHex(await aesBlock(k2, b2)))
  })

  it('CAU-C1 and CAU-C4 reproduce the Python vectors over multi-block inputs', async () => {
    expect(A.length).toBeGreaterThan(16)
    expect(M.length).toBeGreaterThan(32)
    expect(toHex(await cauC1Encrypt(K, N, A, M))).toBe(vectors.cau_c1)
    expect(toHex(await cauC1Encrypt(K, N, A, M, 3))).toBe(vectors.cau_c1_t24)
    expect(toHex(await cauC4Encrypt(K, N, A, M))).toBe(vectors.cau_c4)
  })

  it('CAU-C1 has GCM’s body, and its GHASH with GCM’s tag rule reproduces WebCrypto’s tag', async () => {
    const gcm = await gcmEncrypt(K, N, M, A)
    expect(toHex(gcm)).toBe(vectors.gcm)
    const body = gcm.slice(0, M.length)
    expect(toHex((await cauC1Encrypt(K, N, A, M)).slice(0, M.length))).toBe(toHex(body))
    const H = nodeE(K, new Uint8Array(16))
    expect(toHex(xor(ghashAC(H, A, body), nodeE(K, j0(N, 1))))).toBe(toHex(gcm.slice(M.length)))
  })

  it('decryption inverts encryption and rejects any changed byte', async () => {
    const c1 = await cauC1Encrypt(K, N, A, M)
    expect(toHex((await cauC1Decrypt(K, N, A, c1))!)).toBe(toHex(M))
    const c4 = await cauC4Encrypt(K, N, A, M)
    expect(toHex((await cauC4Decrypt(K, N, A, c4))!)).toBe(toHex(M))
    for (const i of [0, M.length, c1.length - 1]) {
      const bad = c1.slice(); bad[i] ^= 1
      expect(await cauC1Decrypt(K, N, A, bad)).toBeNull()
      const bad4 = c4.slice(); bad4[i] ^= 1
      expect(await cauC4Decrypt(K, N, A, bad4)).toBeNull()
    }
    expect(await cauC4Decrypt(K, N, A.slice(1), c4)).toBeNull()
  })
})

describe('worked programs reach the predicted outcomes', () => {
  it('the GCM free-block program wins every GCM game', async () => {
    const { wins, records } = await rate('gcm-two-keys', GCM_TWO_KEY_ATTACK, 12)
    expect(wins).toBe(12)
    expect(records.every((r) => r.cmtd === r.cmt)).toBe(true)
  })

  it('the GCM free-block program loses every CAU-C1 game', async () => {
    const { wins, records } = await rate('cau-c1-two-keys', GCM_TWO_KEY_ATTACK, 12)
    expect(wins).toBe(0)
    expect(records.every((r) => r.cmtd === r.cmt)).toBe(true)
  })

  it('the 24-bit birthday program succeeds at about 0.865 with 8192 keys', async () => {
    const { wins, records } = await rate('cau-c1-t24', TRUNCATED_BIRTHDAY_ATTACK, 60)
    // Binomial(60, 0.8647): mean 51.9, sd 2.65; the band is about four sd wide.
    expect(wins).toBeGreaterThanOrEqual(41)
    expect(wins).toBeLessThanOrEqual(60)
    expect(records.every((r) => r.cmtd === r.cmt)).toBe(true)
  }, 120_000)

  it('the GHASH-collision program wins every CAU-C1 associated-data game', async () => {
    const { wins, records } = await rate('cau-c1-ad', GHASH_AD_COLLISION_ATTACK, 12)
    expect(wins).toBe(12)
    expect(records.every((r) => r.cmtd === r.cmt)).toBe(true)
  })

  it('the GHASH-collision program loses against CAU-C4', async () => {
    const { wins, records } = await rate('cau-c4-ad', GHASH_AD_COLLISION_ATTACK, 12)
    expect(wins).toBe(0)
    expect(records.every((r) => r.cmtd === r.cmt)).toBe(true)
  })
})

describe('the checker refuses answers that are not commitment breaks', () => {
  const params = () => ({ nonce: rand(12), key1: rand(16), key2: rand(16), aad: rand(16) })

  it('an honest single encryption never wins', async () => {
    for (const kind of ['gcm-two-keys', 'cau-c1-two-keys'] as const) {
      const p = params()
      const m = rand(16)
      const c = kind === 'gcm-two-keys' ? await gcmEncrypt(p.key1, p.nonce, m, p.aad) : await cauC1Encrypt(p.key1, p.nonce, p.aad, m)
      const v = await judge(kind, p, { c, m1: m, m2: m })
      expect(v.won).toBe(false)
      expect(v.cmtd).toBe(v.cmt)
    }
  })

  it('a ciphertext whose stated messages disagree with its decryptions loses', async () => {
    const game = await createCmtChallenge('gcm-two-keys')
    const answer = await compile(GCM_TWO_KEY_ATTACK)(game.oracles as never)
    const wrong = { ...answer, m2: answer.m2.map((v, i) => (i === 0 ? v ^ 1 : v)) }
    const outcome = await game.finish(game.parseResult(wrong))
    expect(outcome.won).toBe(false)
  })

  it('key1 equal to key2 does not count, even when both decryptions hold', async () => {
    const nonce = rand(12), k = rand(16), aad = rand(16), m = rand(16)
    const c = await cauC1Encrypt(k, nonce, aad, m, TRUNCATED_TAG_BYTES)
    const v = await judge('cau-c1-t24', { nonce }, { key1: k, key2: k.slice(), aad1: aad, aad2: aad, c, m1: m, m2: m })
    expect(v.won).toBe(false)
  })

  it('identical associated data does not count as a CMT-3 win', async () => {
    const aad = rand(20)
    const v = await judge('cau-c1-ad', { nonce: rand(12), key: rand(16), message: rand(16) }, { aad1: aad, aad2: aad.slice() })
    expect(v.won).toBe(false)
  })

  it('the inversion program loses against CAU-C1, because of the feed-forward', async () => {
    // Pick a full tag T and set V_i = E_Ki^-1(T). Without the "xor V" in
    // S = E_K(V) xor V, both keys would produce tag T.
    const nonce = rand(12), C = rand(16), T = rand(16)
    const key1 = rand(16), key2 = rand(16)
    const tuple = (k: Uint8Array) => ({ aad: steer(nodeE(k, new Uint8Array(16)), nonce, C, nodeD(k, T)), m: xor(C, nodeE(k, j0(nonce, 2))) })
    const t1 = tuple(key1), t2 = tuple(key2)
    const c = new Uint8Array([...C, ...T.slice(0, TRUNCATED_TAG_BYTES)])
    const v = await judge('cau-c1-t24', { nonce }, { key1, key2, aad1: t1.aad, aad2: t2.aad, c, m1: t1.m, m2: t2.m })
    expect(v.won).toBe(false)
  })

  it('two keys whose Davies-Meyer outputs agree on 8 bits but not on the 24-bit tag lose', async () => {
    const nonce = rand(12), C = rand(16), V = rand(16)
    const S = (k: Uint8Array) => xor(nodeE(k, V), V)
    const firstByte = new Map<number, Uint8Array>()
    let pair: [Uint8Array, Uint8Array] | undefined
    while (!pair) {
      const k = rand(16), s = S(k)
      const other = firstByte.get(s[0])
      if (other && toHex(S(other).slice(0, 3)) !== toHex(s.slice(0, 3))) pair = [other, k]
      else firstByte.set(s[0], k)
    }
    const [key1, key2] = pair
    const aad = (k: Uint8Array) => steer(nodeE(k, new Uint8Array(16)), nonce, C, V)
    const m = (k: Uint8Array) => xor(C, nodeE(k, j0(nonce, 2)))
    const c = new Uint8Array([...C, ...S(key1).slice(0, TRUNCATED_TAG_BYTES)])
    const v = await judge('cau-c1-t24', { nonce }, { key1, key2, aad1: aad(key1), aad2: aad(key2), c, m1: m(key1), m2: m(key2) })
    expect(v.won).toBe(false)
  })
})

describe('game semantics', () => {
  it('parses each documented Python serialization and rejects every wrong width', () => {
    const twoKey = parseSerializedAnswer('gcm-two-keys', new Uint8Array(64))
    expect(twoKey.c).toHaveLength(32)
    expect(twoKey.m1).toHaveLength(16)
    expect(twoKey.m2).toHaveLength(16)
    const truncated = parseSerializedAnswer('cau-c1-t24', new Uint8Array(115))
    expect(truncated.c).toHaveLength(19)
    expect(() => parseSerializedAnswer('gcm-two-keys', new Uint8Array(63))).toThrow('exactly 64 serialized bytes')
    expect(() => parseSerializedAnswer('cau-c1-t24', new Uint8Array(114))).toThrow('exactly 115 serialized bytes')
    expect(() => parseSerializedAnswer('cau-c1-ad', new Uint8Array(65))).toThrow('exactly 64 serialized bytes')
  })

  it('replaying a previous game’s winning answer loses in a new game', async () => {
    const first = await play('gcm-two-keys', GCM_TWO_KEY_ATTACK)
    expect(first.outcome.won).toBe(true)
    const next = await createCmtChallenge('gcm-two-keys')
    expect((await next.finish(next.parseResult(first.answer))).won).toBe(false)
  })

  it('the AES oracle refuses work beyond 16,384 blocks, and the failure is fatal', async () => {
    const game = await createCmtChallenge('cau-c1-t24')
    const full = new Uint8Array(32 * 128)
    for (let i = 0; i < AES_BUDGET / 128; i++) await game.oracles.aes(full)
    await expect(game.oracles.aes(new Uint8Array(32))).rejects.toThrow(`This game allows ${AES_BUDGET} AES blocks in total.`)
    await expect(game.oracles.challenge(null)).rejects.toThrow(`This game allows ${AES_BUDGET} AES blocks in total.`)
  })

  it('allows exactly 16,384 AES blocks, and 128 pairs in one call', async () => {
    expect(AES_BUDGET).toBe(16_384)
    const game = await createCmtChallenge('gcm-two-keys')
    for (let i = 0; i < 127; i++) await game.oracles.aes(new Uint8Array(32 * 128))
    await game.oracles.aes(new Uint8Array(32 * 127))
    const last = await game.oracles.aes(new Uint8Array(32)).catch((error: Error) => error.message)
    expect(last).toBeInstanceOf(Uint8Array)
    await expect(game.oracles.aes(new Uint8Array(32))).rejects.toThrow('This game allows 16384 AES blocks in total.')
  })

  it('draws every public value from the browser’s secure random source', async () => {
    const source = vi.spyOn(globalThis.crypto, 'getRandomValues')
    try {
      const sizes = { 'gcm-two-keys': [12, 16, 16, 16], 'cau-c1-two-keys': [12, 16, 16, 16], 'cau-c1-t24': [12], 'cau-c1-ad': [12, 16, 16], 'cau-c4-ad': [12, 16, 16] }
      for (const [kind, expected] of Object.entries(sizes)) {
        source.mockClear()
        const game = await createCmtChallenge(kind as CmtKind)
        const drawn = source.mock.results.map((call) => toHex(call.value as Uint8Array))
        expect(drawn.map((value) => value.length / 2)).toEqual(expected)
        const view = (await game.oracles.challenge(null)) as Record<string, unknown>
        expect(Object.values(view).filter((v) => v instanceof Uint8Array).map((v) => toHex(v as Uint8Array))).toEqual(drawn)
      }
    } finally {
      source.mockRestore()
    }
  })

  it('names the result, and lists at most six oracle calls of the game', async () => {
    const won = (await play('gcm-two-keys', GCM_TWO_KEY_ATTACK)).outcome
    expect(won.title).toBe('Commitment broken: one ciphertext, two contexts')
    const game = await createCmtChallenge('gcm-two-keys')
    for (let i = 0; i < 9; i++) await game.oracles.challenge(null)
    const lost = await game.finish(game.parseResult(new Uint8Array(64)))
    expect(lost.title).toBe('Not a commitment break')
    expect(lost.queries).toHaveLength(6)
  })

  it('rejects malformed oracle calls and malformed answers', async () => {
    for (const bad of [new Uint8Array(31), new Uint8Array(0), new Uint8Array(32 * 129), [1, 2], null]) {
      const game = await createCmtChallenge('gcm-two-keys')
      await expect(game.oracles.aes(bad)).rejects.toThrow(RangeError)
    }
    const g = await createCmtChallenge('gcm-two-keys')
    await expect(g.oracles.challenge(1)).rejects.toThrow('Call oracle.challenge(None) in Python, or oracle.challenge(null) in JavaScript.')
    const g2 = await createCmtChallenge('cau-c1-ad')
    expect(() => g2.parseResult({ aad1: new Uint8Array(1) })).toThrow('exactly the byte-array fields aad1, aad2')
  })

  it('rejects a result while a query is outstanding', async () => {
    const game = await createCmtChallenge('gcm-two-keys')
    const call = game.oracles.aes(new Uint8Array(32))
    await expect(game.finish({ c: new Uint8Array(32), m1: new Uint8Array(16), m2: new Uint8Array(16) })).rejects.toThrow('Await every oracle query before returning an answer.')
    await call.catch(() => undefined)
  })

  it('draws two distinct keys for the two-key games', async () => {
    for (let i = 0; i < 20; i++) {
      const game = await createCmtChallenge('cau-c1-two-keys')
      const p = (await game.oracles.challenge(null)) as Record<string, Uint8Array>
      expect(toHex(p.key1)).not.toBe(toHex(p.key2))
      expect(p.nonce).toHaveLength(12)
      expect(p.aad).toHaveLength(16)
    }
  })
})
