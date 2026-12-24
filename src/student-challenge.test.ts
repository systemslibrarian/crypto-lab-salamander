import { describe, expect, it } from 'vitest'
import { CHALLENGE_RELEASE, PYODIDE_VERSION } from 'crypto-lab-hidden-bit/experiments'
import { readFileSync } from 'node:fs'
import words from '../python/fixtures/messages.json'
import { AES_BUDGET, AES_PAIRS_PER_CALL } from './crypto/cmt-challenge'
import { cmtExercises } from './student-challenge'

const kit = (path: string): string => readFileSync(`python/${path}`, 'utf8')

describe('shared Challenge contract', () => {
  it('pins the approved component and Pyodide releases', () => {
    expect(CHALLENGE_RELEASE).toBe('2026.12.10.1')
    expect(PYODIDE_VERSION).toBe('314.0.8')
  })

  it('uses Build semantics and an executable Python contract in every exercise', () => {
    expect(cmtExercises).toHaveLength(5)
    for (const exercise of cmtExercises) {
      expect(exercise.metric.kind).toBe('build')
      expect(exercise.python?.starter).toMatch(/^def build_input\(\) -> bytes:/)
      expect(exercise.worked?.pythonSource).toMatch(/^def build_input\(\) -> bytes:/)
      expect(exercise.python?.apiHint).toContain('bytes')
      expect(exercise.python?.starter).not.toMatch(/multiply\(|inverse\(|birthday|collision/i)
    }
  })

  it('asks for a prediction without giving the answer, and names no internal catalog number', () => {
    for (const exercise of cmtExercises) {
      expect(exercise.card?.predict).toMatch(/\?/)
      expect(exercise.card?.predict).not.toMatch(/success [01]\b|0\.\d|collision|always|never/i)
      const { card, description, inputHint, apiHint, python, worked } = exercise
      expect(JSON.stringify({ game: card?.game, description, inputHint, apiHint, python, worked })).not.toMatch(/CL\d{3}/)
    }
  })

  it('states the limits that the game enforces', () => {
    expect(words.limits.aes_blocks_per_game).toBe(AES_BUDGET)
    expect(words.limits.aes_pairs_per_call).toBe(AES_PAIRS_PER_CALL)
    expect(words.errors.aes_budget).toContain(String(AES_BUDGET))
    expect(words.errors.aes_input).toContain(`1 to ${AES_PAIRS_PER_CALL} pairs`)
    for (const exercise of cmtExercises) expect(exercise.inputHint).toContain(AES_BUDGET.toLocaleString('en-US'))
  })
})

describe('take-home Python kit', () => {
  it('has the page’s starters, worked programs and helpers', () => {
    const starters = ['gcm_two_keys', 'cau_c1_two_keys', 'cau_c1_t24', 'cau_c1_ad', 'cau_c4_ad']
    const solutions = ['gcm_two_keys', 'gcm_two_keys', 'truncated_birthday', 'ad_collision', 'ad_collision']
    cmtExercises.forEach((exercise, index) => {
      expect(kit(`starters/${starters[index]}.py`)).toBe(exercise.python?.starter)
      expect(kit(`solutions/${solutions[index]}.py`)).toBe(exercise.worked?.pythonSource)
    })
    expect(kit('labkit/helpers.py')).toBe(readFileSync('node_modules/crypto-lab-hidden-bit/python/labkit/helpers.py', 'utf8'))
  })

  it('has the page’s limits per game and per batch', () => {
    const runner = kit('run_game.py')
    expect(runner).toContain('TIME_LIMIT = 4.0 ')
    expect(runner).toContain('MAX_TRIALS = 500 ')
    expect(runner).toContain('MAX_CALLS = 1024 ')
    const shared = readFileSync('node_modules/crypto-lab-hidden-bit/src/student/python/runtime.ts', 'utf8')
    expect(shared).toContain('const DEFAULT_TIMEOUT_MS = 4_000;')
    expect(shared).toContain('seen.size >= 1_024')
    expect(words.limits).toMatchObject({ python_seconds_per_game: 4, oracle_calls_per_game: 1024 })
  })
})
