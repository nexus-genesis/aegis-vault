/**
 * Task 7 / P1-1 — External KMS/HSM signer adapter tests (mock remote signer)
 *
 * Verifies:
 *   - no envelope/password/private key enters the parent handle;
 *   - remote provider signs exact ML-DSA message and local verification is fail-closed;
 *   - metadata/intent channel guards mirror the local worker (hash/asset-intent refusal);
 *   - client-side spend policy fails closed before provider call;
 *   - HTTP provider enforces TLS (loopback exception), bearer auth, status/timeout errors,
 *     and never leaks the token;
 *   - wrong-key signature is rejected; close() blocks further signing.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';

import {
  generateKeyPair,
  signSync,
  verify,
  generateAddress,
  createExternalSigner,
  createHttpProvider,
  EXTERNAL_SIGNER_SECURITY_MODEL,
  EXTERNAL_SIGNER_SECURITY_MODEL as MODEL,
} from '../src/index.js';

const HASH = '0x' + 'ab'.repeat(32);

async function startMockKms({ token = 'test-token', keyPair, delayMs = 0, statusOverride = null } = {}) {
  const requests = [];
  const server = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => { raw += c; });
    req.on('end', () => {
      if (req.method !== 'POST' || req.url !== '/sign') {
        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'not found' }));
        return;
      }
      const auth = req.headers.authorization || '';
      if (statusOverride) {
        res.writeHead(statusOverride, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'override' }));
        return;
      }
      if (token && auth !== `Bearer ${token}`) {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: `unauthorized token=${auth}` }));
        return;
      }
      let body;
      try { body = JSON.parse(raw); } catch {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'bad json' }));
        return;
      }
      requests.push({ headers: req.headers, body });
      const respond = () => {
        if (res.writableEnded || res.destroyed) return;
        try {
          const sig = signSync(body.message, keyPair.privateKey);
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ signature: '0x' + Buffer.from(sig).toString('hex') }));
        } catch (err) {
          res.writeHead(500, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: err.message }));
        }
      };
      if (delayMs > 0) setTimeout(respond, delayMs);
      else respond();
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    url: `http://127.0.0.1:${port}/sign`,
    requests,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

function makeHandle(provider, keyPair, extra = {}) {
  return createExternalSigner({
    provider,
    keyId: 'tenant-a/key-1',
    publicKey: keyPair.publicKey,
    ...extra,
  });
}

test('security model is explicit: external key custody, no envelope/password', () => {
  assert.equal(MODEL.keyMaterialInProcess, false);
  assert.equal(MODEL.requiresEnvelopeOrPassword, false);
  assert.equal(MODEL.parentCompromiseConfidentiality, 'depends-on-provider-auth-and-key-policy');
  assert.equal(MODEL.localWorkerParentCompromise, 'not-addressed');
  assert.equal(EXTERNAL_SIGNER_SECURITY_MODEL.signatureVerifiedAgainstPublicKey, true);
});

test('external signer signs hash without private key/password in parent handle', async () => {
  const keyPair = await generateKeyPair();
  const mock = await startMockKms({ keyPair });
  const provider = createHttpProvider({ url: mock.url, token: 'test-token' });
  const signer = makeHandle(provider, keyPair);
  try {
    assert.equal(signer.address, generateAddress(keyPair.publicKey));
    assert.equal(signer.privateKey, undefined);
    assert.equal(signer.password, undefined);
    assert.equal(signer.envelope, undefined);
    assert.equal(signer.publicKeyHex, Buffer.from(keyPair.publicKey).toString('hex'));

    const sig = await signer.sign(HASH);
    assert.match(sig, /^0x[0-9a-f]+$/i);
    assert.equal(Buffer.from(sig.slice(2), 'hex').length, 2420);
    const ok = await verify(HASH, Buffer.from(sig.slice(2), 'hex'), keyPair.publicKey);
    assert.equal(ok, true);

    assert.equal(mock.requests.length, 1);
    const body = mock.requests[0].body;
    assert.equal(body.operation, 'sign');
    assert.equal(body.keyId, 'tenant-a/key-1');
    assert.equal(body.scheme, 'ml-dsa-44');
    assert.equal(body.message, HASH);
    assert.equal('password' in body, false);
    assert.equal('privateKey' in body, false);
    assert.equal('envelope' in body, false);
    assert.equal(mock.requests[0].headers.authorization, 'Bearer test-token');
  } finally {
    await signer.close();
    await mock.close();
  }
});

test('signMessage guards refuse hash-shaped and asset-intent payloads before calling provider', async () => {
  const keyPair = await generateKeyPair();
  const mock = await startMockKms({ keyPair });
  const signer = makeHandle(createHttpProvider({ url: mock.url, token: 'test-token' }), keyPair);
  try {
    await assert.rejects(() => signer.signMessage(HASH), /hash-shaped/i);
    await assert.rejects(() => signer.signMessage('ab'.repeat(32)), /hash-shaped/i);
    await assert.rejects(
      () => signer.signMessage(JSON.stringify({ type: 'agent_asset_intent', amount: '1' })),
      /asset-intent/i,
    );
    assert.equal(mock.requests.length, 0);

    const message = JSON.stringify({ action: 'task.submit', taskId: 't-1' });
    const sig = await signer.signMessage(message);
    assert.equal(await verify(message, Buffer.from(sig.slice(2), 'hex'), keyPair.publicKey), true);
    assert.equal(mock.requests.length, 1);
  } finally {
    await signer.close();
    await mock.close();
  }
});

test('signIntent binds amount to signed payload and client-side policy fails closed', async () => {
  const keyPair = await generateKeyPair();
  const mock = await startMockKms({ keyPair });
  const policy = { type: 'limit', maxPerTx: '100', maxDaily: '1000', tierThresholds: { smallThreshold: '1000', largeThreshold: '10000' } };
  const signer = makeHandle(
    createHttpProvider({ url: mock.url, token: 'test-token' }),
    keyPair,
    { policy },
  );
  try {
    const over = { type: 'agent_asset_intent', amount: '101', to: '0xbob', token: 'USDC' };
    await assert.rejects(() => signer.signIntent(over), /exceed|max|limit/i);
    assert.equal(mock.requests.length, 0);

    const missing = { type: 'agent_asset_intent', to: '0xbob' };
    await assert.rejects(() => signer.signIntent(missing), /amount/i);
    assert.equal(mock.requests.length, 0);

    const ok = { type: 'agent_asset_intent', amount: '50', to: '0xbob', token: 'USDC' };
    const sig = await signer.signIntent(ok);
    const payloadStr = JSON.stringify(ok);
    assert.equal(await verify(payloadStr, Buffer.from(sig.slice(2), 'hex'), keyPair.publicKey), true);
    assert.equal(mock.requests.length, 1);
    assert.equal(mock.requests[0].body.message, payloadStr);
  } finally {
    await signer.close();
    await mock.close();
  }
});

test('sign() with policy requires amount (fail-closed) and rejects over-limit before provider', async () => {
  const keyPair = await generateKeyPair();
  const mock = await startMockKms({ keyPair });
  const signer = makeHandle(
    createHttpProvider({ url: mock.url, token: 'test-token' }),
    keyPair,
    { policy: { type: 'limit', maxPerTx: '10', maxDaily: '20', tierThresholds: { smallThreshold: '1000', largeThreshold: '10000' } } },
  );
  try {
    await assert.rejects(() => signer.sign(HASH), /no amount/i);
    await assert.rejects(() => signer.sign(HASH, { amount: '11' }), /exceed|max|limit/i);
    assert.equal(mock.requests.length, 0);
    const sig = await signer.sign(HASH, { amount: '10' });
    assert.equal(await verify(HASH, Buffer.from(sig.slice(2), 'hex'), keyPair.publicKey), true);
  } finally {
    await signer.close();
    await mock.close();
  }
});

test('wrong-key provider signature is rejected fail-closed', async () => {
  const keyPair = await generateKeyPair();
  const other = await generateKeyPair();
  const mock = await startMockKms({ keyPair: other });
  const signer = makeHandle(createHttpProvider({ url: mock.url, token: 'test-token' }), keyPair);
  try {
    await assert.rejects(() => signer.sign(HASH), /does not verify|fail-closed/i);
    assert.equal(mock.requests.length, 1);
  } finally {
    await signer.close();
    await mock.close();
  }
});

test('HTTP provider enforces TLS boundary, auth errors, timeout and token redaction', async () => {
  assert.throws(() => createHttpProvider({ url: 'http://example.com/sign' }), /https/i);
  const keyPair = await generateKeyPair();

  // Wrong bearer token -> 401; token must not leak in error text.
  const mock = await startMockKms({ keyPair });
  try {
    const wrongProvider = createHttpProvider({ url: mock.url, token: 'wrong-secret-token' });
    const signer = makeHandle(wrongProvider, keyPair);
    await assert.rejects(
      () => signer.sign(HASH),
      (err) => /HTTP 401/.test(err.message) && !err.message.includes('wrong-secret-token'),
    );
    await signer.close();
  } finally {
    await mock.close();
  }

  // Slow provider -> timeout error.
  const slowMock = await startMockKms({ keyPair, delayMs: 400 });
  try {
    const signer = makeHandle(createHttpProvider({ url: slowMock.url, token: 'test-token' }), keyPair);
    await assert.rejects(() => signer.sign(HASH, { timeoutMs: 30 }), /timeout/i);
    await signer.close();
  } finally {
    await new Promise((resolve) => setTimeout(resolve, 450));
    await slowMock.close();
  }
});

test('close() blocks further signing', async () => {
  const keyPair = await generateKeyPair();
  const mock = await startMockKms({ keyPair });
  const signer = makeHandle(createHttpProvider({ url: mock.url, token: 'test-token' }), keyPair);
  try {
    await signer.close();
    await assert.rejects(() => signer.sign(HASH), /closed/i);
    await assert.rejects(() => signer.signMessage('hello'), /closed/i);
    await assert.rejects(() => signer.signIntent({ type: 'agent_asset_intent', amount: '1' }), /closed/i);
    await assert.rejects(() => signer.ping(), /closed/i);
    assert.equal(mock.requests.length, 0);
  } finally {
    await mock.close();
  }
});
