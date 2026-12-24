/**
 * The page and the take-home kit must decide every case alike. The cases are in
 * python/fixtures/decisions.json; python/tests/test_kit.py plays the same ones.
 * Their answers were computed with separate code, not with this lab's.
 */
import { describe, expect, it } from 'vitest'
import decisions from '../../python/fixtures/decisions.json'
import words from '../../python/fixtures/messages.json'
import { createCmtChallenge, webPlatform, type CmtKind } from './cmt-challenge'

interface Call { method: string; argument: unknown; times?: number }
interface Case { name: string; kind: string; calls?: Call[]; answer: unknown; won?: boolean; detail?: string; error?: string }

const bytes = (hex: string) => new Uint8Array(Buffer.from(hex, 'hex'))

/** {"__bytes__": hex} and {"__zeros__": count} become byte arrays. */
function revive(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(revive)
  if (!value || typeof value !== 'object') return value
  const record = value as Record<string, unknown>
  if (typeof record.__bytes__ === 'string') return bytes(record.__bytes__)
  if (typeof record.__zeros__ === 'number') return new Uint8Array(record.__zeros__)
  return Object.fromEntries(Object.entries(record).map(([key, item]) => [key, revive(item)]))
}

/** A game with the fixture's public values: the random source hands them out in the order the game draws them. */
function fixedGame(kind: CmtKind) {
  const draws = Object.values(decisions.parameters[kind]).map(bytes)
  return createCmtChallenge(kind, { ...webPlatform, randomBytes: () => draws.shift()! })
}

async function decide(entry: Case) {
  const game = await fixedGame(entry.kind as CmtKind)
  const failures: string[] = []
  for (const call of entry.calls ?? []) {
    for (let i = 0; i < (call.times ?? 1); i++) await game.oracles[call.method]!(revive(call.argument)).catch((error: Error) => failures.push(error.message))
  }
  try {
    const outcome = await game.finish(game.parseResult(revive(entry.answer)))
    return { failures, won: outcome.won, title: outcome.title, detail: outcome.detail }
  } catch (error) {
    return { failures, error: (error as Error).message }
  }
}

describe('decisions shared with the take-home kit', () => {
  it('every case has its recorded result or refusal', async () => {
    const cases = decisions.cases as unknown as Case[]
    expect(cases).toHaveLength(76)
    for (const entry of cases) {
      const { failures, ...result } = await decide(entry)
      const expected = entry.error !== undefined
        ? { error: entry.error }
        : { won: entry.won, title: words.titles[entry.won ? 'won' : 'lost'], detail: entry.detail }
      expect(result, entry.name).toEqual(expected)
      expect(new Set(failures).size, entry.name).toBe(entry.calls && entry.error ? 1 : 0)
    }
  })
})
