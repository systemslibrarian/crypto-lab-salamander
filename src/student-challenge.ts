import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments'
import 'crypto-lab-hidden-bit/experiments/style.css'
import { createCmtChallenge, type CmtKind } from './crypto/cmt-challenge'
import {
  AD_STARTER,
  GCM_TWO_KEY_ATTACK,
  GHASH_AD_COLLISION_ATTACK,
  PYTHON_AD_STARTER,
  PYTHON_GCM_TWO_KEY_ATTACK,
  PYTHON_GHASH_AD_COLLISION_ATTACK,
  PYTHON_TRUNCATED_BIRTHDAY_ATTACK,
  PYTHON_TRUNCATED_STARTER,
  PYTHON_TWO_KEY_STARTER,
  TRUNCATED_BIRTHDAY_ATTACK,
  TRUNCATED_STARTER,
  TWO_KEY_STARTER,
} from './student-programs'
import { withReading } from './reading'
import words from '../python/fixtures/messages.json'

type Answer = Awaited<ReturnType<Awaited<ReturnType<typeof createCmtChallenge>>['parseResult']>>

/** The page and the take-home kit read their words from one file; the menu labels are there too. */
const LABELS = words.exercises

const PUBLIC_INPUTS = 'Every input is public: nothing is hidden from your program. oracle.aes gives AES-128 under any key, up to 128 (key, block) pairs per call and 16,384 blocks per game. You write the GF(2^128) arithmetic yourself. Every game has new random values, so an old answer does not win again.'
const TWO_KEY_API = 'async function attack(oracle) → { c, m1, m2 }, where c is the ciphertext with its 16-byte tag at the end. await oracle.challenge(null) → the public values. await oracle.aes(pairs) → AES-128 of each (key || block) pair.'
const PYTHON_TWO_KEY_API = 'def build_input() -> bytes returns c || m1 || m2, joined in this order: 32 + 16 + 16 bytes. c is 16 ciphertext bytes, then the 16-byte tag. oracle.challenge(None) returns the public values as a dict; oracle.aes(pairs) returns AES-128 of each packed (key, block) pair.'
const PYTHON_AD_API = 'def build_input() -> bytes returns aad1 || aad2: two associated-data strings of exactly 32 bytes each, 64 bytes in all.'

function exercise(
  kind: CmtKind,
  description: string,
  inputHint: string,
  predict: string,
  apiHint: string,
  starter: string,
  pythonStarter: string,
  pythonApiHint: string,
  pythonSource: string,
  worked: NonNullable<StudentExercise<Answer>['worked']>,
): StudentExercise<Answer> {
  const { id, label } = LABELS[kind]
  return {
    id,
    label,
    description,
    inputHint,
    apiHint,
    metric: {
      kind: 'build',
      explanation: 'The success rate is wins divided by completed games: the share of fresh games in which the checker accepted your answer. The interval is a 95% Wilson interval for this program in this game. Zero wins in a sample does not prove that a scheme is secure.',
    },
    card: withReading('challenge', {
      construction: label,
      game: description,
      budget: inputHint,
      predict,
    }),
    starter,
    python: { starter: pythonStarter, apiHint: pythonApiHint },
    worked: { ...worked, pythonSource },
    createGame: () => createCmtChallenge(kind),
  }
}

export const cmtExercises: readonly StudentExercise<Answer>[] = [
  exercise(
    'gcm-two-keys',
    'Each game publishes two different random AES-128 keys, a 96-bit nonce and 16 bytes of associated data. Build one ciphertext with its tag that WebCrypto’s AES-GCM accepts under both keys, and state the message that each key gives. If nobody can do this for a scheme, the scheme commits to its key; Bellare and Hoang call that property CMT-1.',
    PUBLIC_INPUTS,
    'You know both keys. Can you choose a ciphertext block so that both tags come out the same? In what share of games will that work?',
    TWO_KEY_API, TWO_KEY_STARTER, PYTHON_TWO_KEY_STARTER, PYTHON_TWO_KEY_API, PYTHON_GCM_TWO_KEY_ATTACK,
    {
      source: GCM_TWO_KEY_ATTACK,
      title: 'Solve the tag equation for one free block',
      prediction: 'Success 1: a win in every game. The program fails only if H1 = H2, that is E_K1(0) = E_K2(0) for two different keys, which has probability about 2⁻¹²⁸.',
      explanation: 'Once a key is known, its GCM tag is a polynomial in H = E_K(0) with the ciphertext blocks as coefficients. Setting the two tags equal gives one linear equation in the free ciphertext block, and a linear equation in GF(2^128) can be solved with one division. GCM is not CMT-1 secure. This does not break ordinary AES-GCM authentication: the program had to know both keys.',
    },
  ),
  exercise(
    'cau-c1-two-keys',
    'CAU-C1 (Bellare and Hoang, Fig. 8) is GCM with one change, in the tag. GCM’s tag is E_K(J0) ⊕ GHASH, where J0 is the padded nonce. CAU-C1 first computes V = J0 ⊕ GHASH, and its tag is E_K(V) ⊕ V, a step called Davies-Meyer. The ciphertext body is the same. The game and the answer format are those of the GCM exercise, and the tag keeps its full 128 bits.',
    PUBLIC_INPUTS,
    'Will your GCM program still win? Look at the new tag rule: is the tag still a linear function of the ciphertext block?',
    TWO_KEY_API, TWO_KEY_STARTER, PYTHON_TWO_KEY_STARTER, PYTHON_TWO_KEY_API, PYTHON_GCM_TWO_KEY_ATTACK,
    {
      source: GCM_TWO_KEY_ATTACK,
      title: 'Run the GCM program unchanged',
      prediction: 'Success 0 in any batch you can run. By the paper’s commitment theorem, a win needs a collision in truncated Davies-Meyer. With a 128-bit tag that takes about 2⁶⁴ AES calls for an even chance. Zero wins in n games is only a 95% upper bound of about 3.8/n on this program’s success rate, not a proof.',
      explanation: 'GCM adds a mask that depends only on the key and the nonce to a linear function of the ciphertext. CAU-C1 instead encrypts the output of that linear function and adds it back in, so there is no linear equation left to solve. CAU-C1 is CMT-1 secure: it commits to its key.',
    },
  ),
  exercise(
    'cau-c1-t24',
    'This is CAU-C1 again, but only the first 24 bits of the tag are kept, and you choose both keys and both associated-data strings. Build one ciphertext that decrypts under (key1, aad1) and under (key2, aad2). The two keys must be different.',
    'Each game publishes only a fresh nonce. oracle.aes answers at most 16,384 AES blocks per game. That budget counts only oracle calls: a program that carries its own AES is limited only by the time per game.',
    'About how many random keys do you need before two of them give the same 24-bit value? What success rate do you expect with 2,048, 4,096 and 8,192 keys?',
    'async function attack(oracle) → { key1, key2, aad1, aad2, c, m1, m2 } with key1 ≠ key2. await oracle.challenge(null) → { nonce, tagBytes, aesBudget }.',
    TRUNCATED_STARTER, PYTHON_TRUNCATED_STARTER,
    'def build_input() -> bytes returns key1 || key2 || aad1 || aad2 || c || m1 || m2, joined in this order: 16, 16, 16, 16, 19, 16 and 16 bytes (115 in all). c is 16 ciphertext bytes, then the 3-byte tag.',
    PYTHON_TRUNCATED_BIRTHDAY_ATTACK,
    {
      source: TRUNCATED_BIRTHDAY_ATTACK,
      title: 'Search keys for a 24-bit collision, then choose the associated data',
      prediction: 'With 8,192 keys: success ≈ 1 − exp(−8192·8191/2²⁵) ≈ 0.865 (2,048 keys: 0.117; 4,096: 0.393; 12,288: 0.989). This treats AES as an ideal cipher.',
      explanation: 'S = E_K(V) ⊕ V depends only on the key once V is fixed. So the program fixes V and tries random keys until two of them give the same first 24 bits of S: a birthday search. Then, for each of the two keys, one equation in GF(2^128) gives the associated data that leads to this V. Both keys share the ciphertext body, and each decrypts it to its own message. A τ-bit tag falls to about 2^(τ/2) work, which is why the full 128-bit tag matters.',
    },
  ),
  exercise(
    'cau-c1-ad',
    'Each game publishes one key, one nonce and one 16-byte message. Find two different associated-data strings that give the same CAU-C1 ciphertext, tag included. If nobody can do this for a scheme, or do it with two keys or two nonces, the scheme is CMT-3 secure: its ciphertext commits to the key, the nonce and the associated data.',
    PUBLIC_INPUTS,
    'Which part of the CAU-C1 tag depends on the associated data? You know the key: can you change the associated data without changing that part? In what share of games?',
    'async function attack(oracle) → { aad1, aad2 } with aad1 ≠ aad2. await oracle.challenge(null) → { nonce, key, message, tagBytes, aesBudget }.',
    AD_STARTER, PYTHON_AD_STARTER, PYTHON_AD_API, PYTHON_GHASH_AD_COLLISION_ATTACK,
    {
      source: GHASH_AD_COLLISION_ATTACK,
      title: 'A GHASH collision in the associated data',
      prediction: 'Success 1: a win in every game. CAU-C1 uses the associated data only inside GHASH, and anyone who knows K can solve for two inputs with the same GHASH value. This lab worked out and tested this break; it is not quoted from the paper.',
      explanation: 'CAU-C1 commits to its key (CMT-1) but not to the associated data. Committing to the whole context needs one more step, and the paper’s HtE transform is one way to add it. The last exercise tests it.',
    },
  ),
  exercise(
    'cau-c4-ad',
    'CAU-C4 first makes a new key from (K, N, A) with HMAC-SHA-256, using K as the HMAC key and keeping 128 bits. Then it runs CAU-C1 under that new key with empty associated data; the paper calls this step HtE. The game and the answer format are those of the CAU-C1 associated-data exercise.',
    PUBLIC_INPUTS,
    'What happens to your two associated-data strings from the CAU-C1 exercise when each one leads to its own new key? In what share of games will the program win?',
    'async function attack(oracle) → { aad1, aad2 } with aad1 ≠ aad2. await oracle.challenge(null) → { nonce, key, message, tagBytes, aesBudget }.',
    AD_STARTER, PYTHON_AD_STARTER, PYTHON_AD_API, PYTHON_GHASH_AD_COLLISION_ATTACK,
    {
      source: GHASH_AD_COLLISION_ATTACK,
      title: 'Run the GHASH-collision program unchanged',
      prediction: 'Success 0 in any batch you can run. By the paper’s theorem for HtE, a win needs a collision in the hash that makes the new key, or a CMT-1 break of CAU-C1.',
      explanation: 'Different associated data now gives a different key, so a GHASH collision under the old key no longer helps. CAU-C4 is CMT-4 secure: its ciphertext commits to the key, the nonce, the associated data and the message.',
    },
  ),
]

export function mountCmtChallenge(): void {
  const panel = document.getElementById('challenge')
  if (!panel) throw new Error('The Challenge section is missing.')
  mountStudentWorkspace(panel, {
    exercises: cmtExercises,
    kind: 'Build',
    level: 'Advanced',
    goal: 'Build one ciphertext that is valid in two different cryptographic contexts, then measure which constructions commit to their key and associated data.',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    intro: 'In Exhibit 1 the page built one AES-GCM ciphertext that opens under two keys. Here you write the program that builds it. Then you run the same idea against CAU-C1 and CAU-C4, two schemes made to prevent it, and find out what each one ties its ciphertext to. AES-GCM still detects a change made by someone who does not know the key; what it lacks is a tie to one key.',
    rules: 'In Python, build_input() returns one byte string in the format that the exercise states; in JavaScript, attack(oracle) returns a record of byte arrays. In the first three exercises the checker decrypts your ciphertext under both keys: you win if both tags verify and each key gives the message you stated. In the last two it encrypts the published message with both associated-data strings: you win if the two ciphertexts are the same. AES-GCM runs in WebCrypto; CAU-C1 and CAU-C4 are this page’s own tested code. One game allows 16,384 AES blocks and 1,024 oracle calls, and lasts at most 4 seconds in Python or 2 seconds in JavaScript. A wrong call, an answer in the wrong format, a program error or a timeout stops the whole batch and is never counted as a loss.',
    runtimeHint: 'Your program runs in an isolated worker, and every game starts it again with fresh variables. A game that runs too long is stopped, and a later run starts clean.',
    traceHint: 'This shows the first oracle calls of the last game (up to six) and the checker’s decision. A shared link holds only the exercise, the language and your program, never results.',
    languages: ['python', 'javascript'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'For each key, write the GCM tag as a polynomial in H. Which ciphertext block can you still choose? Predict the success rate for GCM, then run your program.',
        'Run the same program against CAU-C1. Which single change in the tag rule makes the difference?',
        'For the 24-bit tag, predict the success rate with 2,048, 4,096 and 8,192 keys, then measure at least two of them.',
        'Find two associated-data strings with the same CAU-C1 ciphertext. Run that program against CAU-C4 and explain the result.',
      ],
      handIn: 'Hand in your programs, your predictions and the exported JSON files (they hold the win counts, the Wilson intervals and how many batches you ran with the same code). Add one paragraph: why does a batch with zero wins not prove that a scheme is secure?',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-salamander/blob/main/docs/attack-challenge.md', label: 'Worksheet for teachers and students (it states the predicted results)' },
    },
    defaultTrials: 20,
    maxTrials: 500,
    pythonKit: { href: 'salamander-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'salamander-commitment-experiment.json',
  })
}
