#!/usr/bin/env node
/**
 * NexusGenesis — On-chain spend-guard demo (local anvil OR Base Sepolia)
 *
 * Proves that the agent's payment permissions are enforced *in the contract*,
 * not in the agent's process:
 *
 *   - a spend inside the mandate succeeds
 *   - a spend above maxPerTx is rejected on-chain
 *   - a spend above maxDaily  is rejected on-chain
 *   - a tampered amount (sign 0.01, submit 0.06) is rejected on-chain
 *   - a replayed nonce is rejected on-chain
 *   - a human "emergency pause" stops the agent from spending at all
 *
 * The intent digest + signature come from the repo's own code path
 * (packages/chain-eth/src/canonical.js), so this also verifies that the JS
 * signer and the Solidity verifier agree byte-for-byte.
 *
 * Transport: JSON-RPC goes through `curl` (proxy-aware); ethers is used only
 * for offline signing/encoding. No Node fetch, so HTTP(S)_PROXY is honoured.
 *
 * NOTE (honest scope): SmartAccount.sol validates and emits Executed(); it does
 * not yet move ERC20 balances (see "this is where the transfer would happen"
 * in executeFromAgent step 7). This proves the *permission boundary* is
 * on-chain, not the settlement leg.
 *
 * Run (local):
 *   cd contracts/solidity && forge build
 *   cd ../.. && node examples/demo-onchain-guard.mjs
 * (anvil must be on PATH; started on :8545 if not already running)
 *
 * Run (Base Sepolia):
 *   RPC_URL=https://sepolia.base.org DEPLOYER_PK=0x... EMERGENCY_PK=0x... \
 *     node examples/demo-onchain-guard.mjs
 */
import { readFileSync, existsSync } from 'node:fs';
import { spawn, execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { ethers } from 'ethers';
import { hashIntentDigest, signIntentDigest } from '../packages/chain-eth/src/canonical.js';

const __dirname = dirname(fileURLToPath(import.meta.url));

// anvil default account #0 (owner / human) and #1 (emergency key)
const ANVIL_OWNER_PK = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const ANVIL_EMERGENCY_PK = '0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d';
const DEPLOYER_FILE = '/workspace/base-sepolia-deployer.json';

const RPC = process.env.RPC_URL || 'http://127.0.0.1:8545';

const USDC = (n) => BigInt(Math.round(n * 1e6));
const fmt = (v) => (Number(v) / 1e6).toString();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ── JSON-RPC via curl (proxy-aware, no Node fetch) ────────────────────────
function rpc(method, params = []) {
  const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method, params });
  const out = execFileSync('curl', [
    '-sS', '--max-time', '40', '-X', 'POST',
    '-H', 'content-type: application/json',
    '--data-binary', body,
    RPC,
  ], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 });
  const json = JSON.parse(out);
  if (json.error) {
    const err = new Error(json.error.message || 'rpc error');
    err.data = json.error.data;
    err.rpcCode = json.error.code;
    throw err;
  }
  return json.result;
}

async function rpcUp() {
  try { rpc('eth_blockNumber'); return true; } catch { return false; }
}

async function ensureAnvil() {
  if (await rpcUp()) return null;
  const p = spawn('anvil', ['--port', '8545', '--silent'], { stdio: 'ignore' });
  for (let i = 0; i < 40; i++) {
    await sleep(250);
    if (await rpcUp()) return p;
  }
  throw new Error('anvil did not start (needed only for the local run)');
}

async function main() {
  const isLocal = /127\.0\.0\.1|localhost/.test(RPC);
  const anvil = isLocal ? await ensureAnvil() : null;

  const chainId = Number(BigInt(rpc('eth_chainId')));

  let ownerPk = process.env.DEPLOYER_PK;
  let emergencyPk = process.env.EMERGENCY_PK;
  if (isLocal) {
    ownerPk = ownerPk || ANVIL_OWNER_PK;
    emergencyPk = emergencyPk || ANVIL_EMERGENCY_PK;
  } else {
    if (!ownerPk && existsSync(DEPLOYER_FILE)) {
      const f = JSON.parse(readFileSync(DEPLOYER_FILE, 'utf8'));
      ownerPk = f.privateKey;
      emergencyPk = emergencyPk || f.emergencyPrivateKey;
    }
    if (!ownerPk || !emergencyPk) {
      throw new Error('external network needs DEPLOYER_PK and EMERGENCY_PK (or /workspace/base-sepolia-deployer.json)');
    }
  }

  const ownerWallet = new ethers.Wallet(ownerPk);
  const emergencyWallet = new ethers.Wallet(emergencyPk);
  const ownerAddr = ownerWallet.address;
  const emergencyAddr = emergencyWallet.address;

  // ── offline tx plumbing ────────────────────────────────────────────────
  const nonces = new Map();
  async function nextNonce(addr) {
    if (!nonces.has(addr)) {
      nonces.set(addr, Number(BigInt(rpc('eth_getTransactionCount', [addr, 'pending']))));
    }
    const n = nonces.get(addr);
    nonces.set(addr, n + 1);
    return n;
  }

  async function waitReceipt(hash, tries = 90) {
    for (let i = 0; i < tries; i++) {
      const rc = rpc('eth_getTransactionReceipt', [hash]);
      if (rc) return rc;
      await sleep(1000);
    }
    return null;
  }

  async function send(wallet, to, data, gasLimit, value = 0n) {
    const nonce = await nextNonce(wallet.address);
    const gasPrice = BigInt(rpc('eth_gasPrice'));
    const raw = await wallet.signTransaction({
      to: to ?? undefined, data: data ?? '0x', value, nonce, gasLimit,
      chainId, type: 0, gasPrice: (gasPrice * 12n) / 10n,
    });
    const hash = rpc('eth_sendRawTransaction', [raw]);
    const rc = await waitReceipt(hash);
    return { hash, rc, nonce };
  }

  const artifact = JSON.parse(
    readFileSync(join(__dirname, '../contracts/solidity/out/SmartAccount.sol/SmartAccount.json'), 'utf8')
  );

  // ── deploy ─────────────────────────────────────────────────────────────
  const iface = new ethers.Interface(artifact.abi);
  const factory = new ethers.ContractFactory(artifact.abi, artifact.bytecode.object, ownerWallet);
  const deployReq = await factory.getDeployTransaction(ownerAddr, emergencyAddr, USDC(0.2));
  const dep = await send(ownerWallet, null, deployReq.data, 3000000);
  const acctAddr = ethers.getCreateAddress({ from: ownerAddr, nonce: dep.nonce });

  // ── settlement asset ───────────────────────────────────────────────────
  // Use a real token address (env ASSET_TOKEN) or deploy a 6-decimal demo
  // token so the transfer leg is exercised end-to-end on any network.
  let tokenAddr = process.env.ASSET_TOKEN;
  let tokenIface = null;
  if (!tokenAddr) {
    const tokenArtifact = JSON.parse(
      readFileSync(join(__dirname, '../contracts/solidity/out/MockERC20.sol/MockERC20.json'), 'utf8')
    );
    tokenIface = new ethers.Interface(tokenArtifact.abi);
    const tf = new ethers.ContractFactory(tokenArtifact.abi, tokenArtifact.bytecode.object, ownerWallet);
    const tReq = await tf.getDeployTransaction();
    const tRes = await send(ownerWallet, null, tReq.data, 2000000);
    tokenAddr = ethers.getCreateAddress({ from: ownerAddr, nonce: tRes.nonce });
  }

  const BAL_SELECTOR = '0x70a08231'; // balanceOf(address)
  const balanceOf = (who) => {
    const data = BAL_SELECTOR + who.slice(2).toLowerCase().padStart(64, '0');
    const r = rpc('eth_call', [{ to: tokenAddr, data }, 'latest']);
    return r && r !== '0x' ? BigInt(r) : 0n;
  };

  // On a live testnet the emergency key is a bare wallet — give it gas so the
  // break-glass path is actually executable (mirrors real ops: human funds it).
  if (!isLocal) {
    const bal = BigInt(rpc('eth_getBalance', [emergencyAddr, 'latest']));
    if (bal < 30000000000000n) {
      await send(ownerWallet, emergencyAddr, '0x', 21000, 80000000000000n);
    }
  }

  // ── the agent: a separate key that the agent holds ─────────────────────
  const agent = ethers.Wallet.createRandom();

  const now = Date.now();
  const sessionId = ethers.hexlify(ethers.randomBytes(32));
  const session = {
    sessionId,
    agentId: 'demo-agent-001',
    issuedAt: now,
    expiresAt: now + 60 * 60 * 1000, // ms (contract compares ms)
    maxPerTx: USDC(0.05),
    maxDaily: USDC(0.08),
  };
  const CHAIN = 'ethereum';
  const ASSET = 'USDC';
  const RECIPIENT = '0x000000000000000000000000000000000000dEaD';
  const CONTRACT = tokenAddr; // settlement asset (mUSDC by default)
  const METHOD = 'transfer';

  await send(
    ownerWallet,
    acctAddr,
    iface.encodeFunctionData('registerSession', [
      sessionId, session.agentId, agent.address, session.issuedAt, session.expiresAt,
      session.maxPerTx, session.maxDaily, [CHAIN], [ASSET], [CONTRACT], [METHOD], [RECIPIENT],
    ]),
    2000000
  );

  // Fund the smart account and switch settlement ON for this session, so a
  // passing payment actually moves tokens (not just emits an event).
  if (tokenIface) {
    await send(ownerWallet, tokenAddr, tokenIface.encodeFunctionData('mint', [acctAddr, USDC(1)]), 200000);
  } else {
    // External token (real USDC): nobody can mint it — move real balance in.
    const have = balanceOf(ownerAddr);
    if (have < USDC(1)) {
      throw new Error(
        `owner ${ownerAddr} holds ${fmt(have)} USDC, needs ${fmt(USDC(1))}. ` +
        `Fund it (faucet.circle.com → Base Sepolia → USDC) and re-run.`
      );
    }
    const TRANSFER_SELECTOR = '0xa9059cbb';
    const data =
      TRANSFER_SELECTOR +
      acctAddr.slice(2).toLowerCase().padStart(64, '0') +
      USDC(1).toString(16).padStart(64, '0');
    await send(ownerWallet, tokenAddr, data, 120000);
  }
  await send(ownerWallet, acctAddr, iface.encodeFunctionData('enableSettlement', [sessionId, tokenAddr]), 200000);

  const explorer = chainId === 84532 ? 'https://sepolia.basescan.org' : null;
  const link = (h) => (explorer ? `${explorer}/tx/${h}` : h);

  console.log('='.repeat(64));
  console.log(' Aegis Vault 链上支付权限 Demo');
  console.log(` 网络: ${isLocal ? 'anvil (local)' : `Base Sepolia (chainId ${chainId})`}`);
  console.log('='.repeat(64));
  console.log(`合约            ${acctAddr}`);
  if (explorer) console.log(`                ${explorer}/address/${acctAddr}`);
  console.log(`人类 owner      ${ownerAddr}`);
  console.log(`人类 emergency  ${emergencyAddr}`);
  console.log(`Agent EVM       ${agent.address}`);
  console.log(`Session         maxPerTx=${fmt(session.maxPerTx)} USDC  maxDaily=${fmt(session.maxDaily)} USDC`);
  console.log(`账户总额度      ${fmt(USDC(0.2))} USDC / 24h`);
  console.log(`结算资产        ${tokenAddr}${process.env.ASSET_TOKEN ? ' (external)' : ' (demo token)'}`);
  console.log(`初始余额        账户 ${fmt(balanceOf(acctAddr))} / 接收方 ${fmt(balanceOf(RECIPIENT))}`);
  console.log('');

  let sessionNonce = 1;
  let pass = 0;
  let blocked = 0;

  function sign(amountUnits, nonceVal) {
    const payload = {
      sessionId, action: 'transfer', chain: CHAIN, asset: ASSET,
      amount: amountUnits, recipient: RECIPIENT, contract: CONTRACT, method: METHOD,
      nonce: nonceVal, agentId: session.agentId,
      sessionIssuedAt: session.issuedAt, sessionExpiresAt: session.expiresAt,
    };
    // EIP-712 domain binds the digest to this chain + this Smart Account (v2).
    const domain = { chainId, verifyingContract: acctAddr };
    const digest = hashIntentDigest(payload, domain);
    return signIntentDigest(digest, agent.privateKey);
  }

  function toStruct(amountUnits, nonceVal) {
    return {
      sessionId, action: 'transfer', chain: CHAIN, asset: ASSET,
      amount: amountUnits, recipient: RECIPIENT, contractAddr: CONTRACT, method: METHOD,
      nonce: nonceVal, agentId: session.agentId,
      sessionIssuedAt: session.issuedAt, sessionExpiresAt: session.expiresAt,
    };
  }

  function decodeError(err) {
    try {
      const parsed = iface.parseError(err?.data);
      if (parsed) return `${parsed.name}(${parsed.args.map((x) => x.toString()).join(', ')})`;
    } catch {}
    return err?.message || String(err);
  }

  async function attempt(label, amountUnits, { signedAmount = amountUnits, nonceVal = sessionNonce } = {}) {
    const struct = toStruct(amountUnits, nonceVal);
    const signature = sign(signedAmount, nonceVal);
    const data = iface.encodeFunctionData('executeFromAgent', [struct, signature]);

    // eth_call first — surfaces the exact revert reason without paying gas
    let reason = null;
    try {
      rpc('eth_call', [{ to: acctAddr, data }, 'latest']);
    } catch (e) {
      reason = decodeError(e);
    }

    // then a real transaction, so there is an on-chain receipt to point at
    const { hash, rc } = await send(ownerWallet, acctAddr, data, 600000);
    const ok = rc?.status === '0x1';

    console.log(`[${ok ? 'PASS  ' : 'REVERT'}] ${label}`);
    console.log(`         tx     ${link(hash)}`);
    console.log(`         status ${rc ? Number(BigInt(rc.status)) : 'not mined'}   gas ${rc ? Number(BigInt(rc.gasUsed)) : '-'}`);
    console.log(`         余额   账户 ${fmt(balanceOf(acctAddr))} / 接收方 ${fmt(balanceOf(RECIPIENT))}`);
    if (!ok) console.log(`         reason ${reason || '(reverted, no decoded reason)'}`);
    if (ok) { pass++; sessionNonce++; } else { blocked++; }
  }

  console.log('-- 场景 1: 授权范围内的正常支付 --');
  await attempt('0.01 USDC 支付（上限 0.05，额度内）', USDC(0.01));

  console.log('\n-- 场景 2: 超过单笔上限 --');
  await attempt('0.06 USDC 支付（单笔上限 0.05）', USDC(0.06));

  console.log('\n-- 场景 3: 额度内的第二笔（累计 0.05） --');
  await attempt('0.04 USDC 支付（累计 0.05 / 0.08）', USDC(0.04));

  console.log('\n-- 场景 4: 超过日累计上限 --');
  await attempt('0.04 USDC 支付（累计将达 0.09 > 0.08）', USDC(0.04));

  console.log('\n-- 场景 5: 篡改金额（签 0.01，提交 0.06） --');
  await attempt('提交 0.06 USDC，但签名承诺的是 0.01', USDC(0.06), { signedAmount: USDC(0.01) });

  console.log('\n-- 场景 6: 重放已用过的 nonce --');
  await attempt('复用 nonce=1 再发一笔 0.01', USDC(0.01), { nonceVal: 1 });

  console.log('\n-- 场景 7: 人类一键接管（emergency pause） --');
  const pauseRes = await send(emergencyWallet, acctAddr, iface.encodeFunctionData('pause'), 200000);
  console.log(`         emergency 已暂停账户  tx ${link(pauseRes.hash)}`);
  await attempt('暂停后 Agent 再花 0.01 USDC', USDC(0.01), { nonceVal: sessionNonce });
  const resumeRes = await send(ownerWallet, acctAddr, iface.encodeFunctionData('resume'), 200000);
  console.log(`         owner 恢复账户        tx ${link(resumeRes.hash)}`);

  console.log('\n' + '='.repeat(64));
  console.log(`结果: ${blocked} 笔在链上被拒绝，${pass} 笔通过`);
  console.log('说明: 拦截发生在合约 executeFromAgent 内部，Agent 即使持有私钥也无法绕过。');
  console.log('='.repeat(64));

  if (anvil) anvil.kill('SIGTERM');
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
