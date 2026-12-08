import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { scan, summarize } from '../src/scanner.js';
import { toSarif } from '../src/sarif.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VULNERABLE = path.join(__dirname, 'fixtures/vulnerable');
const SAFE = path.join(__dirname, 'fixtures/safe');

test('flags every rule on the vulnerable fixture', () => {
  const result = scan({ cwd: VULNERABLE });
  const ids = new Set(result.findings.map((finding) => finding.ruleId));
  for (const id of ['APG001', 'APG002', 'APG003', 'APG004', 'APG005', 'APG006']) {
    assert.ok(ids.has(id), `expected ${id}, got ${[...ids].join(', ')}`);
  }
  assert.ok(result.findings.every((finding) => finding.file && finding.line > 0));
});

test('does not flag the safe fixture', () => {
  const result = scan({ cwd: SAFE });
  assert.equal(result.findings.length, 0, JSON.stringify(result.findings, null, 2));
});

test('summarize counts by severity and rule', () => {
  const result = scan({ cwd: VULNERABLE });
  const summary = summarize(result.findings);
  assert.equal(summary.total, result.findings.length);
  assert.ok(summary.high >= 2);
  assert.ok(summary.byRule.APG001 >= 1);
});

test('SARIF output has the expected shape', () => {
  const result = scan({ cwd: VULNERABLE });
  const sarif = toSarif(result);
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.name, 'aegis-agent-payment-scan');
  assert.ok(sarif.runs[0].tool.driver.rules.length >= 6);
  assert.ok(sarif.runs[0].results.length > 0);
  const first = sarif.runs[0].results[0];
  assert.ok(first.ruleId.startsWith('APG'));
  assert.ok(first.locations[0].physicalLocation.region.startLine > 0);
});

test('CLI exits 1 on high findings when --fail-on high', () => {
  const cli = path.join(__dirname, '../src/cli.js');
  const run = spawnSync(process.execPath, [cli, VULNERABLE, '--format', 'json', '--fail-on', 'high'], {
    encoding: 'utf8'
  });
  assert.equal(run.status, 1, run.stderr);
  const parsed = JSON.parse(run.stdout);
  assert.ok(parsed.findings.length > 0);
  assert.equal(parsed.tool, 'aegis-agent-payment-scan');
});

test('CLI exits 0 on the safe fixture', () => {
  const cli = path.join(__dirname, '../src/cli.js');
  const run = spawnSync(process.execPath, [cli, SAFE, '--format', 'json', '--fail-on', 'high'], {
    encoding: 'utf8'
  });
  assert.equal(run.status, 0, run.stderr);
  const parsed = JSON.parse(run.stdout);
  assert.equal(parsed.findings.length, 0);
});
