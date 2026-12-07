import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments'
import 'crypto-lab-hidden-bit/experiments/style.css'
import { createCmtChallenge, type CmtKind } from './crypto/cmt-challenge'
import {
  AD_STARTER,
  GCM_TWO_KEY_ATTACK,
  GHASH_AD_COLLISION_ATTACK,
  TRUNCATED_BIRTHDAY_ATTACK,
  TRUNCATED_STARTER,
  TWO_KEY_STARTER,
} from './student-programs'

type Answer = Awaited<ReturnType<Awaited<ReturnType<typeof createCmtChallenge>>['parseResult']>>

const TWO_KEY_API = 'async function attack(oracle) → { c, m1, m2 }. await oracle.challenge(null) → public parameters. await oracle.aes(pairs) → AES-128 of each (key || block) pair.'

function exercise(id: string, kind: CmtKind, label: string, description: string, inputHint: string, apiHint: string, starter: string, worked: StudentExercise<Answer>['worked']): StudentExercise<Answer> {
  return { id, label, description, inputHint, apiHint, metric: { kind: 'forgery' }, starter, worked, createGame: () => createCmtChallenge(kind) }
}

export const cmtExercises: readonly StudentExercise<Answer>[] = [
  exercise(
    'cmt1-gcm', 'gcm-two-keys',
    'AES-GCM: one ciphertext, two given keys (CMT-1)',
    'Each game publishes two distinct random AES-128 keys, a 96-bit nonce and 16 bytes of associated data. Build one ciphertext-and-tag that WebCrypto’s AES-GCM verifier accepts under both keys. This is the CMTD-1 game of Bellare and Hoang: the keys differ, so success means GCM did not commit to its key.',
    'Every input is public, and nothing is hidden from your program. oracle.aes gives you AES-128 under any key (up to 128 pairs per call, 16,384 blocks per game). You write the GF(2^128) arithmetic. A new game draws new keys, nonce and associated data, so an old answer cannot be replayed.',
    TWO_KEY_API, TWO_KEY_STARTER,
    {
      source: GCM_TWO_KEY_ATTACK,
      title: 'Solve the tag equation for one free block',
      prediction: 'Success 1. The only failure is H1 = H2, i.e. E_K1(0) = E_K2(0) for distinct keys, which has probability 2⁻¹²⁸.',
      explanation: 'Once the keys are known, a GCM tag is a polynomial in H with the ciphertext blocks as coefficients. Requiring the two tags to be equal gives one linear equation in a free ciphertext block. Bellare and Hoang list GCM among the schemes that are not CMT-1 secure (CL2697 §1, citing earlier attacks).',
    },
  ),
  exercise(
    'cmt1-cau-c1', 'cau-c1-two-keys',
    'CAU-C1: the same task against a committing GCM variant',
    'CAU-C1 (Bellare and Hoang, CL2697 Fig. 8) is GCM with one change: the tag is S = E_K(V) ⊕ V with V = pad(N) ⊕ GHASH, a Davies-Meyer feed-forward, instead of E_K(J0) ⊕ GHASH. The ciphertext body is unchanged. Same parameters and answer format as the GCM exercise; the 128-bit tag is not truncated.',
    'Same as the GCM exercise.', TWO_KEY_API, TWO_KEY_STARTER,
    {
      source: GCM_TWO_KEY_ATTACK,
      title: 'Run the GCM solver unchanged',
      prediction: 'Success 0. Any program is bounded by CL2697 Theorem 5.1, a collision bound on truncated Davies-Meyer: with a 128-bit tag, about 2⁶⁴ work for even a 50% chance. Zero wins in n games gives a 95% upper bound of about 3.8/n, not a proof.',
      explanation: 'The tag no longer adds a key-dependent mask to a linear function of the ciphertext; it enciphers that function’s output and feeds it forward. There is no linear equation left to solve. CAU-C1 meets CMT-1.',
    },
  ),
  exercise(
    'cmt1-cau-c1-t24', 'cau-c1-t24',
    'CAU-C1 with a 24-bit tag: birthday-break CMT-1',
    'The same CAU-C1, but the tag is truncated to 24 bits and you choose both keys and both associated-data strings. CL2697 notes that two-way CMT-1 for CAU-C1 falls to about 2^(τ/2) work, which is why a full 128-bit tag is required for birthday-level security.',
    'Only a fresh nonce is published. oracle.aes is the only AES you need; its 16,384-block budget is a count, not a limit: a program that carries its own AES is bounded only by the runner’s time limit.',
    'async function attack(oracle) → { key1, key2, aad1, aad2, c, m1, m2 } with key1 ≠ key2. oracle.challenge(null) → { nonce, tagBytes, aesBudget }.',
    TRUNCATED_STARTER,
    {
      source: TRUNCATED_BIRTHDAY_ATTACK,
      title: 'Search keys for a 24-bit Davies-Meyer collision, then steer A',
      prediction: 'With 8192 keys: success ≈ 1 − exp(−8192·8191/2²⁵) ≈ 0.865 (2048: 0.118; 4096: 0.393; 12288: 0.989). Ideal-cipher model for AES.',
      explanation: 'S = E_K(V) ⊕ V depends only on the key once V is fixed, so the birthday search runs over keys alone. For the two colliding keys, solving one GF(2^128) equation picks associated data that makes V come out. The ciphertext body is shared, and each key decrypts it to its own message.',
    },
  ),
  exercise(
    'cmt3-cau-c1', 'cau-c1-ad',
    'CAU-C1, same key: two associated-data strings, one ciphertext (CMT-3)',
    'One key, one nonce and one 16-byte message are published. Find two different associated-data strings that give the same CAU-C1 ciphertext. That breaks CMT-3: the ciphertext does not commit to (K, N, A).',
    'All parameters are public.', 'async function attack(oracle) → { aad1, aad2 } with aad1 ≠ aad2. oracle.challenge(null) → { nonce, key, message }.', AD_STARTER,
    {
      source: GHASH_AD_COLLISION_ATTACK,
      title: 'A GHASH collision in the associated data',
      prediction: 'Success 1. CAU-C1 sees A only through GHASH, and anyone holding K can solve for GHASH collisions. This lab derived and tested that fact; CL2697 states only that CMT-4 needs the associated data hashed with a collision-resistant hash.',
      explanation: 'CMT-1 commits to the key and nothing else. Context commitment needs more, and HtE is the paper’s way to add it.',
    },
  ),
  exercise(
    'cmt3-cau-c4', 'cau-c4-ad',
    'CAU-C4 = HtE[CAU-C1]: the same task against context commitment',
    'CAU-C4 first derives a subkey from (K, N, A) with HMAC-SHA-256 (keyed by K, truncated to 128 bits), then runs CAU-C1 under it with empty associated data (CL2697 §3, HtE). Same parameters and answer format as the previous exercise.',
    'All parameters are public.', 'async function attack(oracle) → { aad1, aad2 } with aad1 ≠ aad2. oracle.challenge(null) → { nonce, key, message }.', AD_STARTER,
    {
      source: GHASH_AD_COLLISION_ATTACK,
      title: 'Run the GHASH-collision program unchanged',
      prediction: 'Success 0. CL2697 Theorem 3.1 bounds any program by the collision advantage of the subkey hash plus CAU-C1’s CMT-1 advantage. CAU-C4 meets CMT-4.',
      explanation: 'Different associated data now means a different subkey, so the two encryptions share nothing a GHASH collision could exploit.',
    },
  ),
]

export function mountCmtChallenge(): void {
  const host = document.getElementById('panels') ?? document.querySelector('main')
  if (!host) throw new Error('No container for the Attack Challenge.')
  const panel = document.createElement('section')
  panel.id = 'attack-challenge'
  panel.setAttribute('aria-label', 'Student Attack Challenge')
  host.append(panel)
  mountStudentWorkspace(panel, {
    exercises: cmtExercises,
    heading: 'Attack Challenge: build one ciphertext for two contexts',
    kicker: 'WRITE, PREDICT, TEST',
    intro: 'Write the forgery yourself. Your program builds a ciphertext that is valid under two keys, or under two associated-data strings. The checker decrypts it. The same program then meets a scheme built to commit.',
    rules: 'Each game publishes fresh parameters. Your program returns the ciphertext and the tuples it claims. The checker runs the real decryption, WebCrypto’s AES-GCM or this page’s CAU-C1 and CAU-C4, and accepts only if every claimed decryption holds and the two tuples differ in what the scheme should commit to. Here, a “forgery” success is one such accepted answer. An invalid oracle call, an exceeded AES budget, a malformed answer, an exception or a timeout aborts the batch.',
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write the GCM tag as a polynomial in H and find the linear equation for one free block. Predict the GCM success rate, then run it.',
        'Run the same code against CAU-C1 and explain which single change defeats it.',
        'Predict the 24-bit birthday attack’s success for 2048, 4096 and 8192 keys, then measure at least two of them.',
        'Break CMT-3 for CAU-C1 with a GHASH collision, then explain why CAU-C4 is immune.',
      ],
      handIn: 'Submit your programs, predictions, exported JSON, batch history and Wilson intervals, and a paragraph on why zero wins in a batch is not a security proof.',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-salamander/blob/main/docs/attack-challenge.md', label: 'Instructor and student worksheet' },
    },
    defaultTrials: 20,
    maxTrials: 500,
    exportFilename: 'salamander-commitment-experiment.json',
  })
}
