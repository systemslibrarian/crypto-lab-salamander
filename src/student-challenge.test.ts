import { describe, expect, it } from 'vitest'
import { CHALLENGE_RELEASE, PYODIDE_VERSION } from 'crypto-lab-hidden-bit/experiments'
import { cmtExercises } from './student-challenge'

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
})

