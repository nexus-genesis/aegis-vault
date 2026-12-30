/**
 * P1-5 任务 3：生产审计配置闭环测试。
 * 覆盖：缺项枚举、合法配置通过、非法 interval/contract/artifact、assert 抛错、server 严格启动拒绝。
 */
import { test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  auditProductionConfigErrors,
  assertAuditProductionReady,
  __resetAuditForTest,
} from '../src/audit-log.js';

let dir;
afterEach(() => {
  delete process.env.AUDIT_PRODUCTION_STRICT;
  delete process.env.AUDIT_LOG_FILE;
  delete process.env.AUDIT_REQUIRE_DURABLE;
  delete process.env.AUDIT_ANCHOR_INTERVAL_MS;
  delete process.env.AUDIT_ANCHOR_CONTRACT;
  delete process.env.AUDIT_ANCHOR_ARTIFACT;
  __resetAuditForTest();
  try { if (dir) rmSync(dir, { recursive: true, force: true }); } catch { /* best-effort */ }
  dir = null;
});

function validEnv() {
  dir = mkdtempSync(join(tmpdir(), 'audit-prod-cfg-'));
  const artifact = join(dir, 'AuditAnchor.json');
  writeFileSync(artifact, JSON.stringify({ abi: [] }), 'utf8');
  return {
    AUDIT_LOG_FILE: join(dir, 'audit.jsonl'),
    AUDIT_REQUIRE_DURABLE: '1',
    AUDIT_ANCHOR_INTERVAL_MS: '60000',
    AUDIT_ANCHOR_CONTRACT: '0x' + 'ab'.repeat(20),
    AUDIT_ANCHOR_ARTIFACT: artifact,
  };
}

test('[P1-5/任务3] 空配置列出全部生产审计缺项', () => {
  const errors = auditProductionConfigErrors({}, { defaultArtifactPath: join(tmpdir(), 'definitely-missing-artifact.json') });
  assert.equal(errors.length, 5);
  assert.ok(errors.some((e) => /AUDIT_LOG_FILE/.test(e)));
  assert.ok(errors.some((e) => /AUDIT_REQUIRE_DURABLE=1/.test(e)));
  assert.ok(errors.some((e) => /AUDIT_ANCHOR_INTERVAL_MS/.test(e)));
  assert.ok(errors.some((e) => /AUDIT_ANCHOR_CONTRACT/.test(e)));
  assert.ok(errors.some((e) => /artifact not found/i.test(e)));
});

test('[P1-5/任务3] 完整配置通过校验且 assert 返回 ok', () => {
  const env = validEnv();
  assert.deepEqual(auditProductionConfigErrors(env), []);
  assert.deepEqual(assertAuditProductionReady(env), { ok: true });
});

test('[P1-5/任务3] 非法 interval/contract/artifact 被拒绝', () => {
  const env = validEnv();
  env.AUDIT_ANCHOR_INTERVAL_MS = '0';
  env.AUDIT_ANCHOR_CONTRACT = '0x1234';
  env.AUDIT_ANCHOR_ARTIFACT = join(dir, 'missing.json');
  const errors = auditProductionConfigErrors(env);
  assert.equal(errors.length, 3);
  assert.ok(errors.some((e) => /positive integer/.test(e)));
  assert.ok(errors.some((e) => /0x \+ 40 hex/.test(e)));
  assert.ok(errors.some((e) => /artifact not found/i.test(e)));
  env.AUDIT_ANCHOR_INTERVAL_MS = 'abc';
  assert.ok(auditProductionConfigErrors(env).some((e) => /positive integer/.test(e)));
});

test('[P1-5/任务3] assertAuditProductionReady 抛 AUDIT_PRODUCTION_CONFIG_INVALID 并携带 errors', () => {
  let caught;
  try {
    assertAuditProductionReady({}, { defaultArtifactPath: join(tmpdir(), 'missing-artifact.json') });
  } catch (err) {
    caught = err;
  }
  assert.ok(caught);
  assert.equal(caught.code, 'AUDIT_PRODUCTION_CONFIG_INVALID');
  assert.ok(Array.isArray(caught.errors));
  assert.equal(caught.errors.length, 5);
});

test('[P1-5/任务3] AUDIT_PRODUCTION_STRICT=1 时 server 缺审计配置拒绝启动', async () => {
  process.env.AUDIT_PRODUCTION_STRICT = '1';
  const { createServer } = await import('../src/server.js');
  let caught;
  try {
    createServer();
  } catch (err) {
    caught = err;
  }
  assert.ok(caught, 'createServer must fail closed without production audit config');
  assert.equal(caught.code, 'AUDIT_PRODUCTION_CONFIG_INVALID');
});
