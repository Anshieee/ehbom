// Run only on the synthetic positive cases built by the repair test package.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import {
  mkdtempSync,
  readFileSync as read,
  writeFileSync,
  mkdirSync,
  readdirSync,
  rmSync,
} from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { resolve, join } from 'node:path';

if (
  !process.argv[2] ||
  process.argv.length > 4 ||
  (process.argv[3] && process.argv[3] !== '--summary')
) {
  console.error('Usage: node conformance/methods.mjs PATH_TO_EHBOM [--summary]');
  process.exit(2);
}
const bin = resolve(process.argv[2]);
const dir = mkdtempSync(join(tmpdir(), 'ehbom-methods-'));
const sha = (b) => createHash('sha256').update(b).digest('hex');
const parse = (p) => JSON.parse(read(p));

function cli(command, ...args) {
  const r = spawnSync(bin, [command, ...args, '--json'], { env: { PATH: '' }, timeout: 60000 });
  if (r.error || !r.stdout?.length) throw Error(command + ':NO_RESULT');
  const result = JSON.parse(r.stdout);
  if (
    r.status === 0 ||
    (r.status === 3 && command === 'validate' && result.execution === 'UNSUPPORTED') ||
    (r.status === 1 && ['validate', 'reassess'].includes(command) && result.gate === 'BLOCK')
  )
    return result;
  throw Error(command + ':' + (result.code ?? 'UNEXPECTED_EXIT'));
}

try {
  const go = spawnSync('go', ['test', '-mod=readonly', '-count=1', './internal/repair'], {
    env: { ...process.env, CGO_ENABLED: '0', GOPROXY: 'off', EHBOM_VECTOR_DIR: dir },
    timeout: 120000,
  });
  assert.equal(go.status, 0, 'Go repair fixtures failed');
  const inventory = cli('capabilities').repairMethods;
  const cases = readdirSync(dir)
    .map((name) => parse(join(dir, name)))
    .sort((a, b) => a.method.localeCompare(b.method) || a.candidate.localeCompare(b.candidate));
  // Guard against accidentally dropping a family of methods or its fixtures.
  assert(inventory.length >= 56, 'incomplete repair method inventory');
  assert.equal(new Set(inventory).size, inventory.length, 'duplicate repair method');
  assert(cases.length >= 80, 'missing repair test vectors');
  const rows = [];
  for (const [i, test] of cases.entries()) {
    const row = {
      method: test.method,
      scope: (test.profiles ?? []).join(',') || 'format',
      type: test.outcome === 'EDIT_ONLY' ? 'EDIT_ONLY' : 'DIAGNOSTIC',
    };
    assert(inventory.includes(row.method), 'test vector method missing from capabilities');
    const work = join(dir, String(i));
    mkdirSync(work);
    const file = join(work, 'input'),
      facts = join(work, 'facts'),
      plan = join(work, 'plan'),
      out = join(work, 'bundle'),
      undo = join(work, 'undo');
    writeFileSync(file, Buffer.from(test.raw, 'base64'));
    writeFileSync(facts, Buffer.from(test.facts, 'base64'));
    const declaration = parse(facts);
    assert.equal(declaration.synthetic, true);
    assert.equal(declaration.sourceSha256, sha(read(file)));
    try {
      const before = cli('validate', file, '--profile', row.scope);
      if (before.execution === 'UNSUPPORTED') assert.equal(row.method, 'CORRECT_SPEC_VERSION');
      cli('plan', file, '--profile', row.scope, '--facts', facts, '--out', plan);
      const p = cli('preview', plan);
      assert.equal(p.approvalSha256, sha(read(plan)));
      assert.equal(p.plan.proposal.intent.method, row.method);
      const r = cli(
        'apply',
        file,
        '--facts',
        facts,
        '--plan',
        plan,
        '--accept-plan',
        p.approvalSha256,
        '--out-dir',
        out,
      );
      const receipt = parse(join(out, 'receipt.json'));
      if (row.method === 'ENTER_BOM_URL') {
        assert.equal(r.outcome, 'LOCATOR_CORRECTED');
        assert.deepEqual(receipt.noLongerApplicable, ['bsi:filename']);
      } else assert.equal(r.outcome, row.type === 'EDIT_ONLY' ? 'EDIT_ONLY' : 'RESOLVED');
      if (
        ['REMOVE_TRAILING_COMMA', 'ENTER_DOCUMENT_REVISION'].includes(row.method) &&
        row.scope === 'cra'
      ) {
        assert.equal(r.gate, 'BLOCK');
        assert(receipt.newlyAssessed.includes('cra:CRA-003'));
      }
      assert.equal(sha(read(join(out, 'revised.json'))), test.candidate);
      const proof = join(work, 'reassessment');
      const after = cli('reassess', file, '--bundle', out, '--details', proof);
      assert.equal(sha(read(proof)), sha(read(join(out, 'after.json'))));
      assert.equal(after.gate, r.gate);
      cli('undo', file, '--bundle', out, '--out-dir', undo);
      assert.equal(sha(read(join(undo, 'working.json'))), sha(read(file)));
      assert.equal(sha(read(join(out, 'before.json'))), sha(read(join(undo, 'after.json'))));
      Object.assign(row, { status: 'PASS', before: before.gate, after: after.gate });
    } catch (e) {
      row.status = 'FAIL';
      row.stage = /^[a-z]+:[A-Z_]+$/.test(e.message) ? e.message : 'ASSERTION';
    }
    rows.push(row);
  }
  const passed = rows.filter((r) => r.status === 'PASS');
  const untested = inventory.filter((key) => !passed.some((r) => r.method === key));
  const summary = {
    methods: inventory.length,
    attempts: cases.length,
    passed: passed.length,
    untested,
    rows,
  };
  if (process.argv[3] === '--summary') {
    const failed = rows.filter((row) => row.status === 'FAIL');
    if (failed.length || untested.length) console.error(JSON.stringify({ failed, untested }, null, 2));
    console.log(
      'Verified %d/%d CLI cases covering %d/%d methods.',
      passed.length,
      cases.length,
      inventory.length - untested.length,
      inventory.length,
    );
  } else {
    console.log(JSON.stringify(summary, null, 2));
  }
  if (passed.length !== cases.length || untested.length) process.exitCode = 1;
} finally {
  rmSync(dir, { recursive: true, force: true });
}
