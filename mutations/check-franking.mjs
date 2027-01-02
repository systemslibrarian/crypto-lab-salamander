/**
 * Panel 7 (franking done right): every mutation below breaks the franking
 * MECHANISM or the check behind a rendered verdict, and each must be caught by
 * its named owning assertion in an executed test. Modelled on
 * check-student-challenge.mjs in this directory, whose evidence and mutation
 * count stay separate; this runner writes its own evidence file.
 *
 * A kill requires all four: the owning test PASSED unmutated in this run; the
 * patch changed the file (its anchor occurs exactly once); the mutated source
 * typechecks and builds, and the built bundle's hash moved; and the owning
 * test then FAILED on an assertion (not a build, import or server error).
 *
 * Owners are either a Vitest test (src/crypto/franking.test.ts) or a Playwright
 * test (e2e/franking.spec.ts, run against `vite preview` of the mutated build on
 * MUTATION_PORT, default 4668, --strictPort so no other server can answer).
 *
 * Writes test-results/franking-mutations.json as evidence.
 */
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const temporary = mkdtempSync(join(tmpdir(), 'salamander-franking-mutations-'));
const PORT = Number(process.env.MUTATION_PORT ?? 4668);
const FRANK = 'src/crypto/franking.ts';
const UI = 'src/ui/franking.ts';
const UNIT = 'src/crypto/franking.test.ts';
const E2E = 'e2e/franking.spec.ts';
const digest = (text) => createHash('sha256').update(text).digest('hex');
const originals = Object.fromEntries([FRANK, UI].map((file) => [file, readFileSync(join(root, file), 'utf8')]));

const U = (name) => ({ suite: 'vitest', name });
const P = (name) => ({ suite: 'playwright', name });
const NEG = 'NEGATIVE CLAIM: on the 2017 attachment path every enforced check passes and the abusive attachment is not in the report';

/** [name, owner, [[file, before, after], ...]] — each anchor must occur exactly once. */
const mutations = [
  ['the commitment covers only the record marker', U('FAIL-CLOSED: a report with a different message under the same K_f and tag is refused'),
    [[FRANK, 'return hmacSha256(kf, record)', 'return hmacSha256(kf, record.subarray(0, 4))']]],
  ['the server tag ignores the conversation context', U('FAIL-CLOSED: a report re-attributed to another sender is refused'),
    [[FRANK, 'return hmacSha256(kFb, concat(c2, md))', 'return hmacSha256(kFb, concat(c2, md.subarray(0, 0)))']]],
  ['the recipient skips Ver inside Dec', U('FAIL-CLOSED: the recipient discards a message whose C2 does not match its opening'),
    [[FRANK, "if (!(await verifyOpening(record, parsed.kf, ct.c2))) return { ok: false, reason: 'franking-tag-mismatch' }",
      "if (!((await verifyOpening(record, parsed.kf, ct.c2)) || true)) return { ok: false, reason: 'franking-tag-mismatch' }"]]],
  ['Ver ignores which K_f the record carries', U('FAIL-CLOSED: Ver refuses an opening whose K_f is not the one inside the record'),
    [[FRANK, 'if (!parsed || !equalBytes(parsed.kf, kf)) return false', 'if (!parsed) return false']]],
  ['the server accepts a K_f the record does not carry', U('FAIL-CLOSED: a K_f that is not the one inside the record is refused'),
    [[FRANK, "if (!equalBytes(parsed.kf, report.kf)) return { accepted: false, reason: 'kf-not-in-record' }\n", '']]],
  ['byte comparison ignores the bytes', U('FAIL-CLOSED: a report with a different message under the same K_f and tag is refused'),
    [[FRANK, 'for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]', 'for (let i = 0; i < a.length; i++) d |= a[i] & 0']]],
  ['the context drops its length prefixes', U('context encoding is length-prefixed, so moving bytes between sender and recipient changes md'),
    [[FRANK, 'view.setUint16(0, s.length)', 'view.setUint16(0, 0)'], [FRANK, 'view.setUint16(2 + s.length, r.length)', 'view.setUint16(2 + s.length, 0)']]],
  ['both salamander strategies commit to the shown view', U('committing to the claimed view makes the recipient discard the shown view'),
    [[FRANK, "const c2 = commitsTo === 'shown' ? await commit(ps.kf, recordShown) : await commit(pc.kf, recordClaimed)",
      'const c2 = await commit(ps.kf, recordShown)']]],
  ['the tie-in verdict allows two accepted openings', U('FAIL-CLOSED: the tie-in verdict fails if both openings of one C2 were ever accepted'),
    [[FRANK, '    if (st.reportShown.accepted && st.reportClaimed.accepted) return false\n', '']]],
  ['GCM Ver compares the first ciphertext block instead of the tag', U('r-BIND: the salamander ciphertext wins against GCM as a committing AEAD'),
    [[FRANK, 'return equalBytes(ct.slice(ct.length - 16), tag)', 'return equalBytes(ct.slice(0, 16), tag)']]],
  ['r-BIND win ignores the second opening', U('r-BIND: the same two views lose against the HMAC franking commitment'),
    [[FRANK, 'won: b1 && b2 && !equalBytes(s.recordShown, s.recordClaimed)', 'won: b1 && !equalBytes(s.recordShown, s.recordClaimed)']]],
  ['s-BIND scores a win when Ver succeeds', U('s-BIND: a client that skips Ver lets the lying sender win'),
    [[FRANK, 'won: decrypted && !ver', 'won: decrypted && ver']]],
  ['the 2017 report builder does not deduplicate by id', U('the recipient saw both views, but the deduplicated report holds only the innocuous one'),
    [[FRANK, 'if (dedup && R.has(k)) continue', 'if (false && dedup && R.has(k)) continue']]],
  ['the attachment digest check always passes', U('FAIL-CLOSED: a stored attachment that no longer matches its digest is flagged'),
    [[FRANK, 'const digestOk = equalBytes(await sha256(blob), da)', 'const digestOk = da.length === 32 && blob.length > 0']]],
  ['the attachment verdict needs only one passing check', U('FAIL-CLOSED: the verdict is not green when any enforced check failed'),
    [[FRANK, 'r.checks.every((c) => c.passed)', 'r.checks.some((c) => c.passed)']]],
  ['the server tag is computed over md then C2', P('franking flow: C2, C1, md and the server tag re-derive with node:crypto, and each report verdict matches'),
    [[FRANK, 'return hmacSha256(kFb, concat(c2, md))', 'return hmacSha256(kFb, concat(md, c2))']]],
  ['the report step checks the server tag against C2 instead of a', P(NEG),
    [[FRANK, 'const verdict = await verifyReport(kFb, { record: received.record, kf: received.kf, context: inp.context, a: msg.a })',
      'const verdict = await verifyReport(kFb, { record: received.record, kf: received.kf, context: inp.context, a: msg.ct.c2 })']]],
  ['the negative-claim limitation is removed from the page', P(NEG),
    [[UI, "'Franking binds a report to the bytes that were franked. Here those bytes are an id, a key and a digest. The ',", "'Here those bytes are an id, a key and a digest. The ',"]]],
];

const evidence = {
  recordedAt: new Date().toISOString(),
  validationCommand: 'npm run build (reading:check, tsc --noEmit, vite build)',
  sources: Object.fromEntries(Object.entries(originals).map(([file, text]) => [file, digest(text)])),
  testsSha256: Object.fromEntries([UNIT, E2E].map((file) => [file, digest(readFileSync(join(root, file), 'utf8'))])),
  runnerSha256: digest(readFileSync(fileURLToPath(import.meta.url), 'utf8')),
  baseline: {},
  baselineBundle: undefined,
  mutations: [],
  restored: false,
  allKilled: false,
};

function requireBuild(label) {
  const result = spawnSync('npm', ['run', 'build'], { cwd: temporary, encoding: 'utf8', timeout: 180_000, maxBuffer: 8 * 1024 * 1024 });
  if (result.error || result.status !== 0) throw new Error(`${label} did not typecheck and build: ${result.error ?? result.stdout + result.stderr}`);
}

/** Hash every built script, so a change in any chunk counts as reaching the browser. */
function bundleHash() {
  const dir = join(temporary, 'dist', 'assets');
  const names = readdirSync(dir).filter((name) => name.endsWith('.js')).sort();
  if (!names.some((name) => /^index-/.test(name))) throw new Error('No index-<hash>.js entry after build.');
  const h = createHash('sha256');
  for (const name of names) h.update(name).update(readFileSync(join(dir, name)));
  return h.digest('hex');
}

function runVitest() {
  const reportPath = join(temporary, 'franking-vitest.json');
  rmSync(reportPath, { force: true });
  const result = spawnSync(process.execPath, [join(root, 'node_modules/vitest/vitest.mjs'), 'run', UNIT, '--reporter=json', `--outputFile=${reportPath}`, '--maxWorkers=1'], {
    cwd: temporary, encoding: 'utf8', timeout: 300_000, maxBuffer: 16 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  let report;
  try { report = JSON.parse(readFileSync(reportPath, 'utf8')); }
  catch { throw new Error(`Vitest did not return a test report: ${result.stderr}\n${result.stdout.slice(-1500)}`); }
  const tests = report.testResults.flatMap((file) => file.assertionResults.map((t) => ({ title: t.title, status: t.status, messages: t.failureMessages })));
  return { code: result.status, tests };
}

function runPlaywright() {
  const reportPath = join(temporary, 'franking-playwright.json');
  const config = join(temporary, 'franking-mutations.playwright.config.mjs');
  writeFileSync(config, `export default {
  testDir: ${JSON.stringify(join(temporary, 'e2e'))},
  testMatch: 'franking.spec.ts',
  retries: 0,
  workers: 1,
  reporter: [['json', { outputFile: ${JSON.stringify(reportPath)} }]],
  outputDir: ${JSON.stringify(join(temporary, 'pw-results'))},
  use: { baseURL: 'http://localhost:${PORT}/crypto-lab-salamander/', colorScheme: 'dark' },
  webServer: {
    command: 'node ${join(root, 'node_modules/vite/bin/vite.js').replaceAll('\\', '/')} preview --port ${PORT} --strictPort',
    cwd: ${JSON.stringify(temporary)},
    url: 'http://localhost:${PORT}/crypto-lab-salamander/',
    reuseExistingServer: false,
    timeout: 60000,
  },
};
`);
  rmSync(reportPath, { force: true });
  const result = spawnSync(process.execPath, [join(root, 'node_modules/@playwright/test/cli.js'), 'test', '--config', config], {
    cwd: temporary, encoding: 'utf8', timeout: 300_000, maxBuffer: 16 * 1024 * 1024, env: { ...process.env, CI: '' },
  });
  if (result.error) throw result.error;
  let report;
  try { report = JSON.parse(readFileSync(reportPath, 'utf8')); }
  catch { throw new Error(`Playwright did not return a test report: ${result.stderr}\n${result.stdout.slice(-1500)}`); }
  if (report.errors?.length) throw new Error(`Playwright reported run errors (server or config, not a kill): ${JSON.stringify(report.errors).slice(0, 1500)}`);
  const tests = [];
  const walk = (suite) => {
    for (const spec of suite.specs ?? []) for (const t of spec.tests) {
      const last = t.results[t.results.length - 1];
      tests.push({ title: spec.title, status: last?.status === 'passed' ? 'passed' : last?.status ?? 'missing', messages: (last?.errors ?? []).map((e) => e.message ?? '') });
    }
    for (const child of suite.suites ?? []) walk(child);
  };
  for (const suite of report.suites ?? []) walk(suite);
  return { code: result.status, tests };
}

const runners = { vitest: runVitest, playwright: runPlaywright };
const NOT_A_KILL = /ERR_CONNECTION_REFUSED|net::ERR|Cannot find module|SyntaxError|Failed to fetch dynamically imported module|webServer/;
const restoreAll = () => { for (const [file, text] of Object.entries(originals)) writeFileSync(join(temporary, file), text); };

try {
  for (const dir of ['src', 'e2e', 'public', 'python', 'scripts']) if (existsSync(join(root, dir))) cpSync(join(root, dir), join(temporary, dir), { recursive: true });
  for (const file of ['package.json', 'tsconfig.json', 'vite.config.ts', 'playwright.config.ts', 'index.html', 'README.md']) cpSync(join(root, file), join(temporary, file));
  symlinkSync(join(root, 'node_modules'), join(temporary, 'node_modules'), 'dir');

  requireBuild('Baseline');
  evidence.baselineBundle = bundleHash();
  // Every owning test must pass unmutated in this same run, and zero tests is a refusal.
  for (const suite of ['vitest', 'playwright']) {
    const base = runners[suite]();
    const passed = base.tests.filter((t) => t.status === 'passed').length;
    if (base.code !== 0 || passed === 0 || passed !== base.tests.length) throw new Error(`Baseline ${suite} must pass with at least one test (passed ${passed} of ${base.tests.length}).`);
    evidence.baseline[suite] = passed;
    console.log(`Baseline ${suite}: ${passed} tests passed.`);
    for (const [name, owner] of mutations.filter(([, o]) => o.suite === suite)) {
      if (!base.tests.some((t) => t.title === owner.name && t.status === 'passed')) throw new Error(`Owner of "${name}" did not pass at baseline: ${owner.name}`);
    }
  }

  for (const [name, owner, edits] of mutations) {
    restoreAll();
    for (const [file, before, after] of edits) {
      const current = readFileSync(join(temporary, file), 'utf8');
      if (current.split(before).length !== 2) throw new Error(`Mutation anchor must occur exactly once: ${name}`);
      writeFileSync(join(temporary, file), current.replace(before, after));
    }
    for (const [file] of edits) if (digest(readFileSync(join(temporary, file), 'utf8')) === digest(originals[file])) throw new Error(`Mutation ${name} did not change ${file}.`);
    requireBuild(`Mutation ${name}`);
    const mutatedBundle = bundleHash();
    if (mutatedBundle === evidence.baselineBundle) throw new Error(`Mutation ${name} did not change the production bundle.`);
    const result = runners[owner.suite]();
    if (result.code === 0) throw new Error(`SURVIVED: ${name}`);
    const hit = result.tests.find((t) => t.title === owner.name);
    if (!hit || hit.status !== 'failed' || hit.messages.length === 0 || hit.messages.every((m) => NOT_A_KILL.test(m))) {
      throw new Error(`Mutation ${name} did not fail its named owning assertion (${owner.suite}: ${owner.name}); failures were: ${result.tests.filter((t) => t.status !== 'passed').map((t) => t.title).join(' | ')}`);
    }
    evidence.mutations.push({
      name,
      suite: owner.suite,
      owner: owner.name,
      failureMessages: hit.messages.map((m) => m.slice(0, 600)),
      otherFailures: result.tests.filter((t) => t.status !== 'passed' && t !== hit).map((t) => t.title),
      bundle: mutatedBundle,
      mutatedSha256: Object.fromEntries(edits.map(([file]) => [file, digest(readFileSync(join(temporary, file), 'utf8'))])),
      killed: true,
    });
    console.log(`KILLED: ${name} (${owner.suite}: ${owner.name}).`);
  }

  restoreAll();
  requireBuild('Restoration');
  const restoredBundle = bundleHash();
  const restoredUnit = runVitest();
  evidence.restored = restoredUnit.code === 0 && restoredBundle === evidence.baselineBundle
    && restoredUnit.tests.filter((t) => t.status === 'passed').length === evidence.baseline.vitest
    && Object.entries(originals).every(([file, text]) => digest(readFileSync(join(temporary, file), 'utf8')) === digest(text)
      && digest(readFileSync(join(root, file), 'utf8')) === digest(text));
  if (!evidence.restored) throw new Error('The restored tests, bundle or original source integrity check failed.');
  evidence.allKilled = evidence.mutations.length === mutations.length;
  console.log(`All ${mutations.length} franking mutations were detected by their owning tests; the restored build matches the baseline bundle.`);
} finally {
  mkdirSync(join(root, 'test-results'), { recursive: true });
  writeFileSync(join(root, 'test-results/franking-mutations.json'), JSON.stringify(evidence, null, 2) + '\n');
  rmSync(temporary, { recursive: true, force: true });
}
