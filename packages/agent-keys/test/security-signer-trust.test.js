/**
 * P1-1 安全测试：Signer Worker 信任边界与密钥材料防泄漏。
 *
 * 核心结论：当前架构下父进程在 spawn 时持有 envelope + password，进程隔离
 * 不能抵御“父进程完全失陷”，不得宣称已隔离密钥机密性。这里通过机器可读
 * 威胁模型、文档文本与错误信息脱敏来防止过度承诺与泄露。
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  PQCWallet,
  spawnSigner,
  SIGNER_SECURITY_MODEL,
  redactSignerSecrets
} from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const signerSource = fs.readFileSync(path.join(__dirname, '..', 'src', 'signer.js'), 'utf8');

test('[P1-1] signer security model explicitly marks parent-compromise confidentiality as NOT addressed', () => {
  assert.equal(SIGNER_SECURITY_MODEL.isolation, 'local-child-process');
  assert.equal(SIGNER_SECURITY_MODEL.postInitSignatureMediation, true);
  assert.equal(SIGNER_SECURITY_MODEL.parentCompromiseConfidentiality, 'not-addressed');
  assert.equal(SIGNER_SECURITY_MODEL.kmsBacked, false);
});

test('[P1-1] source threat model does not overclaim "parent fully compromised is addressed"', () => {
  assert.doesNotMatch(signerSource, /Addressed:\s+Parent process fully compromised/i);
  assert.match(signerSource, /NOT ADDRESSED — parent process fully compromised/i);
  assert.match(signerSource, /KMS\/HSM:\s+NOT implemented/i);
});

test('[P1-1] redaction masks passwords and long hex key material', () => {
  const secret = 'correct-horse-battery';
  const keyHex = '0x' + 'ab'.repeat(64);
  const out = redactSignerSecrets(`init failed password=${secret} key=${keyHex}`, [secret]);
  assert.equal(out.includes(secret), false);
  assert.equal(out.includes(keyHex), false);
  assert.match(out, /\[REDACTED\]/);
  assert.match(out, /\[REDACTED_HEX\]/);
});

test('[P1-1] failed signer init error does not echo the password', async () => {
  const wallet = await PQCWallet.generate();
  const password = 'unique-live-password-9f3a';
  const envelope = wallet.exportEncrypted(password);
  await assert.rejects(
    () => spawnSigner({ envelope, password: 'wrong-password-0000' }),
    (err) => {
      assert.equal(String(err.message).includes('wrong-password-0000'), false);
      assert.equal(String(err.message).includes(password), false);
      return true;
    }
  );
});
