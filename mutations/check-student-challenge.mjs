/**
 * Committing-AE challenge: every mutation below breaks the CHALLENGER or the
 * CHECKER (never the display), and each must be caught by a named owning
 * assertion in an executed test. Syntax, import and unrelated runtime failures
 * do not count. Adapted from crypto-lab-nonce-collision's runner of the same name.
 *
 * Writes test-results/student-challenge-mutations.json as evidence.
 */
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const temporary = mkdtempSync(join(tmpdir(), 'salamander-challenge-mutations-'));
const CHALLENGE = 'src/crypto/cmt-challenge.ts';
const CAU = 'src/crypto/cau.ts';
const TESTS = ['src/crypto/cmt-challenge.test.ts', 'src/crypto/cmt-decisions.test.ts'];
const digest = (text) => createHash('sha256').update(text).digest('hex');
const originals = Object.fromEntries([CHALLENGE, CAU].map((file) => [file, readFileSync(join(root, file), 'utf8')]));
const lockedRunner = JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8')).packages['node_modules/crypto-lab-hidden-bit'];

const W = 'worked programs reach the predicted outcomes > ';
const C = 'the checker refuses answers that are not commitment breaks > ';
const G = 'game semantics > ';
const D = 'decisions shared with the take-home kit > every case has its recorded result or refusal';
const owners = {
  'equal keys accepted in the truncated game': C + 'key1 equal to key2 does not count, even when both decryptions hold',
  'checker decrypts under the first key only': C + 'an honest single encryption never wins',
  'stated messages ignored': C + 'a ciphertext whose stated messages disagree with its decryptions loses',
  'encryption-form check uses the first key only': C + 'an honest single encryption never wins',
  'CAU-C1 tag reverts to the GCM tag': W + 'the GCM free-block program loses every CAU-C1 game',
  'CAU-C1 drops the Davies-Meyer feed-forward': C + 'the inversion program loses against CAU-C1, because of the feed-forward',
  'HtE subkey ignores the associated data': W + 'the GHASH-collision program loses against CAU-C4',
  'tag truncated to 8 bits': C + 'two keys whose Davies-Meyer outputs agree on 8 bits but not on the 24-bit tag lose',
  'identical associated data accepted for CMT-3': C + 'identical associated data does not count as a CMT-3 win',
  'public parameters repeat across games': G + 'replaying a previous game’s winning answer loses in a new game',
  'AES budget not enforced': G + 'the AES oracle refuses work beyond 16,384 blocks, and the failure is fatal',
  'forgotten sticky failure': G + 'the AES oracle refuses work beyond 16,384 blocks, and the failure is fatal',
  'scored with pending query': G + 'rejects a result while a query is outstanding',
  'AES oracle uses the first key for every pair': W + 'the 24-bit birthday program succeeds at about 0.865 with 8192 keys',
  'message for the second key ignored': C + 'a ciphertext whose stated messages disagree with its decryptions loses',
  'message for the first key ignored': D,
  'only the first associated-data string encrypted': W + 'the GHASH-collision program loses against CAU-C4',
  'second key checked with the first associated data': D,
  'losing answer gets the winning title': G + 'names the result, and lists at most six oracle calls of the game',
  'AES budget one block too small': G + 'allows exactly 16,384 AES blocks, and 128 pairs in one call',
  'AES budget one block too large': G + 'allows exactly 16,384 AES blocks, and 128 pairs in one call',
  'answer longer than its format accepted': D,
  'record with extra fields accepted': D,
  'any argument accepted by challenge': D,
  'public values from Math.random': G + 'draws every public value from the browser’s secure random source',
};

/** [name, [[file, before, after], ...]] — each anchor must occur exactly once. */
const TWO_KEY_CMTD = 'const cmtd = d1 !== null && d2 !== null && equalBytes(d1, a.m1) && equalBytes(d2, a.m2)\n    const cmt = equalBytes(await seal(';
const mutations = [
  ['equal keys accepted in the truncated game', [[CHALLENGE, 'if (equalBytes(a.key1, a.key2)) return', 'if (false && equalBytes(a.key1, a.key2)) return']]],
  ['checker decrypts under the first key only', [[CHALLENGE, TWO_KEY_CMTD, 'const cmtd = d1 !== null && equalBytes(d1, a.m1)\n    const cmt = equalBytes(await seal(']]],
  ['stated messages ignored', [[CHALLENGE, TWO_KEY_CMTD, 'const cmtd = d1 !== null && d2 !== null\n    const cmt = equalBytes(await seal(']]],
  ['encryption-form check uses the first key only', [[CHALLENGE, 'const cmt = equalBytes(await seal(p.key1, a.m1), a.c) && equalBytes(await seal(p.key2, a.m2), a.c)', 'const cmt = equalBytes(await seal(p.key1, a.m1), a.c)']]],
  ['CAU-C1 tag reverts to the GCM tag', [[CAU, 'const S = xor(await aesBlock(key, V), V)', 'const S = xor(await aesBlock(key, j0For(nonce)), xor(V, j0For(nonce)))']]],
  ['CAU-C1 drops the Davies-Meyer feed-forward', [[CAU, 'const S = xor(await aesBlock(key, V), V)', 'const S = await aesBlock(key, V)']]],
  ['HtE subkey ignores the associated data', [[CAU, 'msg.set(aad, nonce.length)', 'msg.set(new Uint8Array(aad.length), nonce.length)']]],
  ['tag truncated to 8 bits', [[CHALLENGE, 'export const TRUNCATED_TAG_BYTES = 3', 'export const TRUNCATED_TAG_BYTES = 1']]],
  ['identical associated data accepted for CMT-3', [[CHALLENGE, 'if (equalBytes(a.aad1, a.aad2)) return', 'if (false && equalBytes(a.aad1, a.aad2)) return']]],
  ['public parameters repeat across games', [
    [CHALLENGE, '  const fresh = (n: number): Uint8Array => {', '  let drawsThisGame = 0\n  const fresh = (n: number): Uint8Array => {'],
    [CHALLENGE, 'const b = platform.randomBytes(n)', 'const b = new Uint8Array(n).fill(++drawsThisGame)'],
  ]],
  ['AES budget not enforced', [[CHALLENGE, 'if (aesUsed + count > AES_BUDGET)', 'if (false)']]],
  ['forgotten sticky failure', [[CHALLENGE, 'if (failure) throw failure', 'if (false) throw failure']]],
  ['scored with pending query', [[CHALLENGE, 'if (pending !== 0) return fail(', 'if (false) return fail(']]],
  ['AES oracle uses the first key for every pair', [[CHALLENGE, 'ecb(pairs.subarray(32 * i, 32 * i + 16)', 'ecb(pairs.subarray(0, 16)']]],
  ['message for the second key ignored', [[CHALLENGE, TWO_KEY_CMTD, 'const cmtd = d1 !== null && d2 !== null && equalBytes(d1, a.m1)\n    const cmt = equalBytes(await seal(']]],
  ['message for the first key ignored', [[CHALLENGE, TWO_KEY_CMTD, 'const cmtd = d1 !== null && d2 !== null && equalBytes(d2, a.m2)\n    const cmt = equalBytes(await seal(']]],
  ['only the first associated-data string encrypted', [[CHALLENGE, 'await seal(p.key, p.nonce, a.aad2, p.message)', 'await seal(p.key, p.nonce, a.aad1, p.message)']]],
  ['second key checked with the first associated data', [[CHALLENGE, 'cauC1Decrypt(a.key2, p.nonce, a.aad2, a.c, TRUNCATED_TAG_BYTES)', 'cauC1Decrypt(a.key2, p.nonce, a.aad1, a.c, TRUNCATED_TAG_BYTES)']]],
  ['losing answer gets the winning title', [[CHALLENGE, 'title: verdict.won ? titles.won : titles.lost', 'title: verdict.won ? titles.won : titles.won']]],
  ['AES budget one block too small', [[CHALLENGE, 'if (aesUsed + count > AES_BUDGET)', 'if (aesUsed + count >= AES_BUDGET)']]],
  ['AES budget one block too large', [[CHALLENGE, 'if (aesUsed + count > AES_BUDGET)', 'if (aesUsed + count > AES_BUDGET + 1)']]],
  ['answer longer than its format accepted', [[CHALLENGE, 'if (raw.length !== expected)', 'if (raw.length < expected)']]],
  ['record with extra fields accepted', [[CHALLENGE, 'keys.length !== fields.length || ', '']]],
  ['any argument accepted by challenge', [[CHALLENGE, 'if (raw !== null) return fail(', 'if (raw === undefined) return fail(']]],
  ['public values from Math.random', [[CHALLENGE, 'const b = platform.randomBytes(n)', 'const b = platform === webPlatform ? Uint8Array.from({ length: n }, () => Math.floor(Math.random() * 256)) : platform.randomBytes(n)']]],
];

const evidence = {
  recordedAt: new Date().toISOString(),
  baselinePassed: 0,
  baselineBuildPassed: false,
  validationCommand: 'npm run build (tsc --noEmit && vite build)',
  sources: Object.fromEntries(Object.entries(originals).map(([file, text]) => [file, digest(text)])),
  testsSha256: Object.fromEntries(TESTS.map((file) => [file, digest(readFileSync(join(root, file), 'utf8'))])),
  runnerSha256: digest(readFileSync(fileURLToPath(import.meta.url), 'utf8')),
  sharedRunner: { resolved: lockedRunner.resolved, integrity: lockedRunner.integrity },
  baselineBundle: undefined,
  mutations: [],
  restoredPassed: 0,
  restored: false,
  allKilled: false,
};

function requireBuild(label) {
  const result = spawnSync('npm', ['run', 'build'], { cwd: temporary, encoding: 'utf8', timeout: 120_000, maxBuffer: 8 * 1024 * 1024 });
  if (result.error || result.status !== 0) throw new Error(`${label} did not typecheck and build: ${result.error ?? result.stdout + result.stderr}`);
}

function builtEntry() {
  const names = readdirSync(join(temporary, 'dist', 'assets')).filter((name) => /^index-[A-Za-z0-9_-]+\.js$/.test(name));
  if (names.length !== 1) throw new Error(`Expected one index-<hash>.js entry after build; found ${names.join(', ') || 'none'}.`);
  const bytes = readFileSync(join(temporary, 'dist', 'assets', names[0]));
  return { name: names[0], sha256: digest(bytes) };
}

function runTests() {
  const reportPath = join(temporary, 'mutation-test-report.json');
  rmSync(reportPath, { force: true });
  const result = spawnSync(process.execPath, [join(root, 'node_modules/vitest/vitest.mjs'), 'run', ...TESTS, '--reporter=json', `--outputFile=${reportPath}`, '--maxWorkers=2'], {
    cwd: temporary, encoding: 'utf8', timeout: 300_000, maxBuffer: 16 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  let report;
  try { report = JSON.parse(readFileSync(reportPath, 'utf8')); }
  catch { throw new Error(`Vitest did not return a test report: ${result.stderr}\n${result.stdout.slice(-1500)}`); }
  const failedAssertions = report.testResults.flatMap((file) => file.assertionResults
    .filter((test) => test.status === 'failed')
    .map((test) => ({ name: test.fullName, messages: test.failureMessages })));
  return { code: result.status, report, failedAssertions };
}

const restoreAll = () => { for (const [file, text] of Object.entries(originals)) writeFileSync(join(temporary, file), text); };

try {
  for (const dir of ['src', 'e2e', 'styles', 'public', 'python', 'scripts']) if (existsSync(join(root, dir))) cpSync(join(root, dir), join(temporary, dir), { recursive: true });
  for (const file of ['package.json', 'tsconfig.json', 'vite.config.ts', 'playwright.config.ts', 'index.html', 'README.md']) cpSync(join(root, file), join(temporary, file));
  symlinkSync(join(root, 'node_modules'), join(temporary, 'node_modules'), 'dir');
  requireBuild('Baseline');
  evidence.baselineBuildPassed = true;
  evidence.baselineBundle = builtEntry();
  const baseline = runTests();
  if (baseline.code !== 0 || baseline.report.numPassedTests < 1) throw new Error('Baseline tests must pass before checking mutations.');
  evidence.baselinePassed = baseline.report.numPassedTests;
  console.log(`Baseline: ${baseline.report.numPassedTests} tests passed.`);
  for (const [name, edits] of mutations) {
    restoreAll();
    for (const [file, before, after] of edits) {
      const current = readFileSync(join(temporary, file), 'utf8');
      if (current.split(before).length !== 2) throw new Error(`Mutation anchor must occur exactly once: ${name}`);
      writeFileSync(join(temporary, file), current.replace(before, after));
    }
    requireBuild(`Mutation ${name}`);
    const mutatedBundle = builtEntry();
    if (mutatedBundle.sha256 === evidence.baselineBundle.sha256) throw new Error(`Mutation ${name} did not change the production bundle.`);
    const result = runTests();
    if (result.code === 0) throw new Error(`SURVIVED: ${name}`);
    const owner = result.failedAssertions.find((test) => test.name.endsWith(owners[name].split(' > ').pop()));
    if (!owner || !owner.messages.some((message) => /AssertionError|promise resolved .*instead of rejecting|expected .* to (throw|be|equal)/s.test(message))) {
      throw new Error(`Mutation ${name} did not fail its named owning assertion (${owners[name]}); failures were: ${result.failedAssertions.map((t) => t.name).join(' | ')}`);
    }
    evidence.mutations.push({
      name,
      owner: owner.name,
      failureMessages: owner.messages.map((m) => m.slice(0, 600)),
      otherFailures: result.failedAssertions.filter((t) => t !== owner).map((t) => t.name),
      typecheckPassed: true,
      buildPassed: true,
      bundle: mutatedBundle,
      mutatedSha256: Object.fromEntries(edits.map(([file]) => [file, digest(readFileSync(join(temporary, file), 'utf8'))])),
      killed: true,
    });
    console.log(`KILLED: ${name} (${owner.name}).`);
  }
  restoreAll();
  requireBuild('Restoration');
  evidence.restoredBundle = builtEntry();
  const restored = runTests();
  evidence.restoredPassed = restored.report.numPassedTests;
  evidence.restored = restored.code === 0 && evidence.restoredPassed === evidence.baselinePassed
    && evidence.restoredBundle.sha256 === evidence.baselineBundle.sha256
    && Object.entries(originals).every(([file, text]) => digest(readFileSync(join(temporary, file), 'utf8')) === digest(text)
      && digest(readFileSync(join(root, file), 'utf8')) === digest(text));
  if (!evidence.restored) throw new Error('The restored tests or original source integrity check failed.');
  evidence.allKilled = evidence.mutations.length === mutations.length;
  console.log(`All ${mutations.length} challenger, construction and checker mutations were detected by executed tests; restored source passes ${evidence.restoredPassed} tests.`);
} finally {
  mkdirSync(join(root, 'test-results'), { recursive: true });
  writeFileSync(join(root, 'test-results/student-challenge-mutations.json'), JSON.stringify(evidence, null, 2) + '\n');
  rmSync(temporary, { recursive: true, force: true });
}
