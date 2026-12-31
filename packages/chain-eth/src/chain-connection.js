/**
 * aegis-chain-eth — Smart Account ON-CHAIN broadcast layer (Sprint 2.3)
 *
 * PURPOSE
 * ───────
 * The JS `SmartAccount` engine (smart-account.js) is a faithful, stateful
 * mirror of the Solidity `SmartAccount` contract. This module closes the loop:
 * it drives the REAL contract on a live chain through ethers.js, so an agent /
 * SDK / MCP can:
 *
 *   - deploy a fresh SmartAccount (deploySmartAccount), or
 *   - attach to an existing one (createChainConnection), and
 *   - broadcast registerSession / executeFromAgent / revoke / pause / freeze
 *     transactions, with on-chain state queries and typed revert decoding.
 *
 * The execution path is IDENTICAL to the JS engine's fail-closed semantics:
 * every check (session validity, whitelist, self-escalation deny-list,
 * allowance surface, per-tx + cumulative ceilings, nonce anti-replay) runs in
 * the contract against the canonical 12-field digest. The JS side here only
 * maps the canonical payload → the contract's `IntentFields` struct and
 * submits the already-signed (r,s,v) signature.
 *
 * SECURITY
 * ────────
 * - The agent signs OFF-CHAIN with `signSmartAccountIntent` (see canonical.js);
 *   this module never holds an agent private key.
 * - `registerSession` / `revokeSession` / `pause` / `freeze` / `resume` /
 *   `unfreeze` / `emergencyReduceLimit` are privileged and MUST be sent from
 *   the owner / emergency signer — enforced by the contract's modifiers
 *   (onlyOwner / onlyEmergency), never trusted here.
 * - `executeFromAgent` can be broadcast by ANY EOA: the contract authenticates
 *   the signature against the session's registered EVM address (INV-002).
 */
import { Contract, ContractFactory, Interface, JsonRpcProvider } from 'ethers';
import { hashIntentDigest } from './canonical.js';

// ─── Struct mapping ───────────────────────────────────────────────────────

/**
 * Map a canonical intent payload → the contract's `IntentFields` struct.
 *
 * The only rename is `payload.contract` → `struct.contractAddr` (the Solidity
 * struct field is `contractAddr` because `contract` is a reserved word).
 * Numeric fields are converted to BigInt; sessionId must be 32-byte hex.
 *
 * @param {object} payload - canonicalizeAssetIntent() / signSmartAccountIntent() payload
 * @returns {object} struct literal accepted by ethers tuple encoding
 */
export function intentToStruct(payload) {
  if (!payload || typeof payload !== 'object') {
    throw new Error('intentToStruct requires a canonical intent payload');
  }
  const sessionId = String(payload.sessionId ?? '').replace(/^0x/i, '');
  if (!/^[0-9a-fA-F]{64}$/.test(sessionId)) {
    throw new Error(`sessionId must be 32-byte hex, got: ${payload.sessionId}`);
  }
  return {
    sessionId: payload.sessionId,
    action: String(payload.action ?? ''),
    chain: String(payload.chain ?? ''),
    asset: String(payload.asset ?? ''),
    amount: BigInt(payload.amount),
    recipient: String(payload.recipient ?? ''),
    contractAddr: String(payload.contract ?? ''),
    method: String(payload.method ?? ''),
    nonce: BigInt(payload.nonce),
    agentId: String(payload.agentId ?? ''),
    sessionIssuedAt: BigInt(payload.sessionIssuedAt),
    sessionExpiresAt: BigInt(payload.sessionExpiresAt),
  };
}

/**
 * Compute the canonical EIP-712 digest for a payload without signing —
 * convenience mirror of SmartAccount.hashIntent (the on-chain view) for
 * cross-checking. The domain must match the target account/chain.
 * @param {object} payload - canonical intent payload
 * @param {{chainId: number|string|bigint, verifyingContract: string}} domain
 * @returns {string} '0x' + 64 hex
 */
export function payloadDigest(payload, domain) {
  return hashIntentDigest(payload, domain);
}

// ─── Revert / error decoding ─────────────────────────────────────────────

/**
 * Normalize a contract call/estimate error into a structured, typed result.
 *
 * ethers v6 surfaces custom errors in ONE of two shapes depending on the RPC
 * path used (single `eth_call` vs. a batched request):
 *
 *   - `err.info.error` — ErrorDescription with `.name` + `.args`, with the raw
 *     payload on `err.revert` (hex string).
 *   - `err.revert` — the ErrorDescription object directly (batch path), with
 *     the raw payload on `err.data`.
 *
 * We reduce all of it to a stable shape so callers can assert on `errorName`
 * instead of string-matching messages.
 *
 * @param {unknown} err - thrown error from a Contract call/estimate/tx
 * @returns {{ ok: false, errorName: string|null, args: unknown[]|null,
 *             revertData: string|null, reason: string }}
 */
export function decodeRevert(err) {
  const info = err?.info ?? err;
  const revert = err?.revert ?? null;
  // ErrorDescription can live on `info.error` (single-call path) or be the
  // whole `err.revert` (batch path).
  const decoded = info?.error ?? (revert && typeof revert === 'object' ? revert : null);
  return {
    ok: false,
    errorName: decoded?.name ?? null,
    args: decoded?.args ?? null,
    revertData: typeof revert === 'string' ? revert : (err?.data ?? null),
    reason: err?.reason ?? err?.message ?? String(err),
  };
}

/**
 * decodeRevert + ABI-aware fallback for BROADCAST-path errors.
 *
 * The pre-flight `eth_estimateGas` revert (what a real node returns when a
 * tx WOULD revert) reaches ethers as a CallException carrying only the RAW
 * revert payload on `err.data` — ethers does NOT decode it into an
 * ErrorDescription on the send path (unlike staticCall). A receipt-level
 * failure (`tx.wait()` on status 0) carries no payload at all.
 *
 * So when decodeRevert yields no errorName, we parse the raw revert data
 * against the contract ABI ourselves.
 *
 * @param {unknown} err - thrown error from a Contract call/estimate/tx
 * @param {ethers.Interface} iface - contract ABI interface
 * @returns {object} decodeRevert shape, with errorName/args decoded when possible
 */
function decodeFailure(err, iface) {
  const base = decodeRevert(err);
  if (base.errorName != null) return base;
  const data = base.revertData;
  if (!iface || typeof data !== 'string' || data === '0x' || data.length < 10) {
    return base;
  }
  try {
    const parsed = iface.parseError(data);
    if (parsed?.name) {
      return { ...base, errorName: parsed.name, args: parsed.args };
    }
  } catch {
    // Unknown error selector — keep the raw shape.
  }
  return base;
}

/** Clamp an env integer to [min, max]; `fallback` when unset/invalid. */
function clampInt(raw, fallback, min, max) {
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.trunc(n)));
}

/** Resolve the provider backing a Contract (runner may be a Signer or a Provider). */
function providerFor(contract) {
  const runner = contract.runner;
  if (runner && typeof runner.getTransactionReceipt === 'function') return runner;
  return runner?.provider ?? null;
}

// ─── Chain connection ─────────────────────────────────────────────────────

/**
 * Smart Account chain connection.
 *
 * Wraps an ethers Contract + optional signer for one deployed SmartAccount.
 * All privileged ops require `signer`; pass an owner/emergency wallet at
 * construction or per-call via `{ signer }`.
 */
export class ChainConnection {
  /**
   * @param {object} opts
   * @param {ethers.Contract} opts.contract - ethers Contract (abi + address + signer)
   * @param {string} opts.address - contract address
   * @param {Function} [opts.audit] - P1-5 审计 sink：特权操作广播前调用
   *   `audit(event)`；抛错或返回 `{ ok:false }` 时拒绝广播（fail-closed）。
   *   未配置时保留旧行为（生产必须由 server/调用方注入）。
   */
  constructor({ contract, address, audit = null }) {
    this.contract = contract;
    this.address = address;
    this.audit = typeof audit === 'function' ? audit : null;
  }

  /**
   * P1-5 任务 3：特权操作广播前写审计。审计失败/缺失 sink 时不抛到外层，
   * 而是返回统一失败对象，让调用方在产生任何链上副作用前停止。
   * @param {string} op
   * @param {object} details
   * @returns {Promise<{ok:false, errorName:string, code:string, reason:string}|null>}
   */
  async _auditBeforeBroadcast(op, details = {}) {
    if (!this.audit) return null;
    const event = {
      tool: 'chain_connection',
      eventType: details.eventType ?? `account.${op}`,
      op,
      accountId: this.address ?? null,
      authorizationId: details.sessionId ?? details.authorizationId ?? null,
      agentId: details.agentId ?? null,
      txId: null,
      ...details,
    };
    try {
      const result = await this.audit(event);
      if (result === false || (result && typeof result === 'object' && result.ok === false)) {
        throw new Error(result?.reason || 'audit sink rejected event');
      }
      return null;
    } catch (err) {
      return {
        ok: false,
        errorName: 'AuditWriteFailed',
        code: 'AUDIT_WRITE_FAILED',
        reason: `audit write failed before ${op}; broadcast refused (fail-closed): ${err?.message || err}`,
        sessionId: details.sessionId,
      };
    }
  }

  // ── Read views ─────────────────────────────────────────────────────────

  async owner() {
    return this.contract.owner();
  }
  async emergencyKey() {
    return this.contract.emergencyKey();
  }
  async paused() {
    return this.contract.paused();
  }
  async frozen() {
    return this.contract.frozen();
  }
  async accountMaxDaily() {
    return this.contract.accountMaxDaily();
  }
  async accountSpentThisWindow() {
    return this.contract.accountSpentThisWindow();
  }
  async sessionLastNonce(sessionId) {
    return this.contract.sessionLastNonce(sessionId);
  }
  async sessionSpentThisWindow(sessionId) {
    return this.contract.sessionSpentThisWindow(sessionId);
  }
  async estimateMaxLoss() {
    return this.contract.estimateMaxLoss();
  }
  async sessionMaxLoss(sessionId) {
    return this.contract.sessionMaxLoss(sessionId);
  }
  /** P1-2 任务 19：当前绑定的 RootIdentityRegistry 地址（未绑定为 0x0）。 */
  async rootRegistry() {
    return this.contract.rootRegistry();
  }
  async sessionRootId(sessionId) {
    return this.contract.sessionRootId(sessionId);
  }
  async isSessionRootActive(sessionId) {
    return this.contract.isSessionRootActive(sessionId);
  }
  async rootSessions(rootId) {
    return this.contract.rootSessions(rootId);
  }

  /** On-chain canonical digest for a payload (cross-check with JS side). */
  async hashIntent(payload) {
    return this.contract.hashIntent(intentToStruct(payload));
  }

  /**
   * EIP-712 domain of THIS connection: the chain id and the account address.
   * Pass this to `signSmartAccountIntent({ ..., domain })` so the agent signs
   * a digest the contract will accept (no cross-chain/cross-account replay).
   * @returns {Promise<{chainId: number, verifyingContract: string}>}
   */
  async domain() {
    const net = await this.contract.runner.provider.getNetwork();
    return { chainId: Number(net.chainId), verifyingContract: await this.contract.getAddress() };
  }

  // ── Privileged: session lifecycle (owner signer) ───────────────────────

  /**
   * Register a session on-chain (owner only).
   * @param {object} opts
   * @param {string} opts.sessionId - 32-byte hex
   * @param {string} opts.agentId
   * @param {string} opts.agentEvmAddress
   * @param {number|bigint|string} opts.issuedAt - ms epoch
   * @param {number|bigint|string} opts.expiresAt - ms epoch
   * @param {string|number|bigint} opts.maxPerTx - session per-tx ceiling
   *   (required; 0 = hard stop)
   * @param {string|number|bigint} opts.maxDaily - session daily ceiling
   *   (required; 0 = hard stop, never "unlimited")
   * @param {object} [opts.whitelist] - { allowedChains?, allowedAssets?,
   *   allowedContracts?, allowedMethods?, allowedRecipients? }
   * @param {ethers.Signer} [opts.signer] - defaults to the connection signer
   * @returns {Promise<{ok: true, txHash, receipt, sessionId} | {ok:false,...}>}
   */
  async registerSession({
    sessionId, agentId, agentEvmAddress, issuedAt, expiresAt,
    maxPerTx, maxDaily, whitelist = {}, signer,
  } = {}) {
    const hex = String(sessionId ?? '').replace(/^0x/i, '');
    if (!/^[0-9a-fA-F]{64}$/.test(hex)) {
      return { ok: false, reason: `sessionId must be 32-byte hex, got: ${sessionId}` };
    }
    // v2 zero semantics: 0 is a hard stop, not "unlimited". A forgotten limit
    // must fail loudly here instead of registering a silently dead session.
    if (maxPerTx === undefined || maxPerTx === null || String(maxPerTx).trim() === '') {
      return { ok: false, reason: 'maxPerTx is required (fail-closed, INV-007)' };
    }
    if (maxDaily === undefined || maxDaily === null || String(maxDaily).trim() === '') {
      return { ok: false, reason: 'maxDaily is required (fail-closed, INV-007)' };
    }
    let perTxBig;
    let dailyBig;
    try {
      perTxBig = BigInt(maxPerTx);
      dailyBig = BigInt(maxDaily);
      if (perTxBig < 0n || dailyBig < 0n) throw new Error('negative');
    } catch {
      return { ok: false, reason: `invalid ceilings: ${maxPerTx}/${maxDaily}` };
    }
    if (perTxBig === 0n && dailyBig === 0n) {
      return { ok: false, reason: 'maxPerTx and maxDaily cannot both be 0 (0 means stop, not unlimited)' };
    }
    const MAX_UINT = (1n << 256n) - 1n;
    if (perTxBig === MAX_UINT || dailyBig === MAX_UINT) {
      return { ok: false, reason: 'type(uint256).max is not a valid ceiling (INV-007)' };
    }
    const w = whitelist || {};
    const arr = (k) => (w[k] === undefined || w[k] === null ? [] : Array.isArray(w[k]) ? w[k] : [w[k]]);
    const auditFail = await this._auditBeforeBroadcast('registerSession', {
      eventType: 'session.register',
      sessionId,
      agentId,
      maxPerTx: String(maxPerTx),
      maxDaily: String(maxDaily),
    });
    if (auditFail) return auditFail;
    const runner = signer ?? this.contract.runner;
    try {
      const tx = await this.contract
        .connect(runner)
        .registerSession(
          sessionId,
          String(agentId),
          agentEvmAddress,
          BigInt(issuedAt),
          BigInt(expiresAt),
          BigInt(maxPerTx),
          BigInt(maxDaily),
          arr('allowedChains'),
          arr('allowedAssets'),
          arr('allowedContracts'),
          arr('allowedMethods'),
          arr('allowedRecipients'),
        );
      const receipt = await tx.wait();
      return { ok: true, txHash: tx.hash, receipt, sessionId };
    } catch (err) {
      return { ok: false, ...decodeFailure(err, this.contract.interface), sessionId };
    }
  }

  /**
   * P1-2 任务 19：绑定根身份注册表（owner 独占，一次性不可更换）。
   * 绑定后本 SmartAccount 禁用 legacy registerSession，只允许
   * registerRootBoundSession；executeFromAgent 实时校验根 active。
   */
  async bindRootRegistry({ registry, signer } = {}) {
    const hex = String(registry ?? '').replace(/^0x/i, '');
    if (!/^[0-9a-fA-F]{40}$/.test(hex) || /^0{40}$/.test(hex)) {
      return { ok: false, reason: `registry must be a non-zero 20-byte address, got: ${registry}` };
    }
    const auditFail = await this._auditBeforeBroadcast('bindRootRegistry', {
      eventType: 'root.registry.bind',
      registry,
    });
    if (auditFail) return auditFail;
    try {
      const tx = await this.contract
        .connect(signer ?? this.contract.runner)
        .bindRootRegistry(registry);
      const receipt = await tx.wait();
      return { ok: true, txHash: tx.hash, receipt, registry };
    } catch (err) {
      return { ok: false, ...decodeFailure(err, this.contract.interface) };
    }
  }

  /**
   * P1-2 任务 19：注册根身份绑定的会话（owner only）。要求 registry 已绑定、
   * rootId 对应记录 active 且 record.ethAddress === agentEvmAddress。
   * 参数与 registerSession 相同，额外必填 rootId。
   */
  async registerRootBoundSession({
    sessionId, agentId, agentEvmAddress, issuedAt, expiresAt,
    maxPerTx, maxDaily, whitelist = {}, rootId, signer,
  } = {}) {
    const sessionHex = String(sessionId ?? '').replace(/^0x/i, '');
    if (!/^[0-9a-fA-F]{64}$/.test(sessionHex)) {
      return { ok: false, reason: `sessionId must be 32-byte hex, got: ${sessionId}` };
    }
    const rootHex = String(rootId ?? '').replace(/^0x/i, '');
    if (!/^[0-9a-fA-F]{64}$/.test(rootHex)) {
      return { ok: false, reason: `rootId must be 32-byte hex, got: ${rootId}` };
    }
    if (maxPerTx === undefined || maxPerTx === null || String(maxPerTx).trim() === '') {
      return { ok: false, reason: 'maxPerTx is required (fail-closed, INV-007)' };
    }
    if (maxDaily === undefined || maxDaily === null || String(maxDaily).trim() === '') {
      return { ok: false, reason: 'maxDaily is required (fail-closed, INV-007)' };
    }
    let perTxBig;
    let dailyBig;
    try {
      perTxBig = BigInt(maxPerTx);
      dailyBig = BigInt(maxDaily);
      if (perTxBig < 0n || dailyBig < 0n) throw new Error('negative');
    } catch {
      return { ok: false, reason: `invalid ceilings: ${maxPerTx}/${maxDaily}` };
    }
    if (perTxBig === 0n && dailyBig === 0n) {
      return { ok: false, reason: 'maxPerTx and maxDaily cannot both be 0 (0 means stop, not unlimited)' };
    }
    const MAX_UINT = (1n << 256n) - 1n;
    if (perTxBig === MAX_UINT || dailyBig === MAX_UINT) {
      return { ok: false, reason: 'type(uint256).max is not a valid ceiling (INV-007)' };
    }
    const w = whitelist || {};
    const arr = (k) => (w[k] === undefined || w[k] === null ? [] : Array.isArray(w[k]) ? w[k] : [w[k]]);
    const auditFail = await this._auditBeforeBroadcast('registerRootBoundSession', {
      eventType: 'session.register',
      sessionId,
      agentId,
      rootId,
      maxPerTx: String(maxPerTx),
      maxDaily: String(maxDaily),
    });
    if (auditFail) return auditFail;
    const runner = signer ?? this.contract.runner;
    try {
      const tx = await this.contract
        .connect(runner)
        .registerRootBoundSession(
          {
            sessionId,
            agentId: String(agentId),
            agentEvmAddress,
            issuedAt: BigInt(issuedAt),
            expiresAt: BigInt(expiresAt),
            maxPerTx: perTxBig,
            maxDaily: dailyBig,
            allowedChains: arr('allowedChains'),
            allowedAssets: arr('allowedAssets'),
            allowedContracts: arr('allowedContracts'),
            allowedMethods: arr('allowedMethods'),
            allowedRecipients: arr('allowedRecipients'),
          },
          rootId,
        );
      const receipt = await tx.wait();
      return { ok: true, txHash: tx.hash, receipt, sessionId, rootId };
    } catch (err) {
      return { ok: false, ...decodeFailure(err, this.contract.interface), sessionId, rootId };
    }
  }

  /**
   * P1-2 任务 19：根撤销/轮换/过期级联（permissionless；仅当 registry 判定根
   * inactive 时可调用），物化标记该根下会话 revoked。
   */
  async cascadeRootRevocation({ rootId, signer } = {}) {
    const rootHex = String(rootId ?? '').replace(/^0x/i, '');
    if (!/^[0-9a-fA-F]{64}$/.test(rootHex)) {
      return { ok: false, reason: `rootId must be 32-byte hex, got: ${rootId}` };
    }
    const auditFail = await this._auditBeforeBroadcast('cascadeRootRevocation', {
      eventType: 'session.revoke',
      rootId,
    });
    if (auditFail) return auditFail;
    try {
      const tx = await this.contract
        .connect(signer ?? this.contract.runner)
        .cascadeRootRevocation(rootId);
      const receipt = await tx.wait();
      return { ok: true, txHash: tx.hash, receipt, rootId };
    } catch (err) {
      return { ok: false, ...decodeFailure(err, this.contract.interface), rootId };
    }
  }

  /**
   * Revoke a session (owner).
   * @returns {Promise<{ok: true, txHash, receipt, sessionId} | {ok:false,...}>}
   */
  async revokeSession({ sessionId, signer } = {}) {
    const auditFail = await this._auditBeforeBroadcast('revokeSession', {
      eventType: 'session.revoke', sessionId,
    });
    if (auditFail) return auditFail;
    try {
      const tx = await this.contract.connect(signer ?? this.contract.runner).revokeSession(sessionId);
      const receipt = await tx.wait();
      return { ok: true, txHash: tx.hash, receipt, sessionId };
    } catch (err) {
      return { ok: false, ...decodeFailure(err, this.contract.interface), sessionId };
    }
  }

  /**
   * Emergency brake: pause (emergency signer).
   * @returns {Promise<{ok: true, txHash, receipt} | {ok:false,...}>}
   */
  async pause({ signer } = {}) {
    const auditFail = await this._auditBeforeBroadcast('pause', { eventType: 'account.pause' });
    if (auditFail) return auditFail;
    try {
      const tx = await this.contract.connect(signer ?? this.contract.runner).pause();
      const receipt = await tx.wait();
      return { ok: true, txHash: tx.hash, receipt };
    } catch (err) {
      return { ok: false, ...decodeFailure(err, this.contract.interface) };
    }
  }

  /**
   * Owner only: resume.
   * @returns {Promise<{ok: true, txHash, receipt} | {ok:false,...}>}
   */
  async resume({ signer } = {}) {
    const auditFail = await this._auditBeforeBroadcast('resume', { eventType: 'account.resume' });
    if (auditFail) return auditFail;
    try {
      const tx = await this.contract.connect(signer ?? this.contract.runner).resume();
      const receipt = await tx.wait();
      return { ok: true, txHash: tx.hash, receipt };
    } catch (err) {
      return { ok: false, ...decodeFailure(err, this.contract.interface) };
    }
  }

  /**
   * Emergency brake: freeze (emergency signer).
   * @returns {Promise<{ok: true, txHash, receipt} | {ok:false,...}>}
   */
  async freeze({ signer } = {}) {
    const auditFail = await this._auditBeforeBroadcast('freeze', { eventType: 'account.freeze' });
    if (auditFail) return auditFail;
    try {
      const tx = await this.contract.connect(signer ?? this.contract.runner).freeze();
      const receipt = await tx.wait();
      return { ok: true, txHash: tx.hash, receipt };
    } catch (err) {
      return { ok: false, ...decodeFailure(err, this.contract.interface) };
    }
  }

  /**
   * Owner only: unfreeze.
   * @returns {Promise<{ok: true, txHash, receipt} | {ok:false,...}>}
   */
  async unfreeze({ signer } = {}) {
    const auditFail = await this._auditBeforeBroadcast('unfreeze', { eventType: 'account.unfreeze' });
    if (auditFail) return auditFail;
    try {
      const tx = await this.contract.connect(signer ?? this.contract.runner).unfreeze();
      const receipt = await tx.wait();
      return { ok: true, txHash: tx.hash, receipt };
    } catch (err) {
      return { ok: false, ...decodeFailure(err, this.contract.interface) };
    }
  }

  /**
   * Emergency reduce-only (emergency signer). Attempts to RAISE a ceiling are
   * rejected on-chain (INV-006) — surfaced here as a typed revert.
   * @returns {Promise<{ok: true, txHash, receipt, sessionId} | {ok:false,...}>}
   */
  async emergencyReduceLimit({ sessionId, maxPerTx, maxDaily, signer } = {}) {
    const auditFail = await this._auditBeforeBroadcast('emergencyReduceLimit', {
      eventType: 'session.limit.reduce',
      sessionId,
      maxPerTx: String(maxPerTx ?? 0),
      maxDaily: String(maxDaily ?? 0),
    });
    if (auditFail) return auditFail;
    try {
      const tx = await this.contract
        .connect(signer ?? this.contract.runner)
        .emergencyReduceLimit(sessionId, BigInt(maxPerTx ?? 0), BigInt(maxDaily ?? 0));
      const receipt = await tx.wait();
      return { ok: true, txHash: tx.hash, receipt, sessionId };
    } catch (err) {
      return { ok: false, ...decodeFailure(err, this.contract.interface), sessionId };
    }
  }

  /**
   * Side-effect-free simulation of an agent execution via `eth_call`
   * (staticCall). The contract runs the FULL fail-closed decision tree; on
   * rejection the revert is decoded into a typed error (errorName/args),
   * exactly like the JS `preview` mode in smart-account.js — but against the
   * REAL on-chain state.
   *
   * @param {object} opts - same as executeFromAgent (signer ignored for eth_call)
   * @returns {Promise<{ok:true, txId} | {ok:false,...}>}
   */
  async simulateExecuteFromAgent({ payload, signature, signer } = {}) {
    let struct;
    try {
      struct = intentToStruct(payload);
    } catch (err) {
      return { ok: false, reason: err.message };
    }
    try {
      const signerForCall = signer ?? this.contract.runner;
      const txId = await this.contract
        .connect(signerForCall)
        .executeFromAgent.staticCall(struct, signature);
      return { ok: true, txId };
    } catch (err) {
      return { ok: false, ...decodeRevert(err) };
    }
  }

  // ── Core: broadcast an agent execution ──────────────────────────────────

  /**
   * Broadcast an agent-signed intent to the chain. The contract re-derives
   * every property from the signed digest (INV-002/003/005/006/007) and
   * authenticates the signature against the session's registered EVM address.
   *
   * The signature MUST come from `signSmartAccountIntent` / `signIntentDigest`
   * (plain raw digest, low-S, 65-byte r||s||v).
   *
   * @param {object} opts
   * @param {object} opts.payload - canonical intent payload
   * @param {string} opts.signature - 65-byte (r||s||v) hex signature
   * @param {ethers.Signer} [opts.signer] - broadcaster EOA (anyone may relay)
   * @param {string|number|bigint} [opts.nonce] - Sprint 6 T4: explicit EOA nonce
   *   override, passed as the ethers tx override. When omitted (default/legacy)
   *   ethers reads a fresh nonce from the node, exactly as before. Only used by
   *   the distributed nonce coordinator (relayer-coordinator.js).
   * @returns {Promise<{ok: true, txHash, receipt, txId, amount, sessionId} | {ok:false,...}>}
   */
  async executeFromAgent({ payload, signature, signer, nonce } = {}) {
    let struct;
    try {
      struct = intentToStruct(payload);
    } catch (err) {
      return { ok: false, reason: err.message };
    }
    try {
      // Sprint 6 T4: an explicit EOA nonce override is appended ONLY when one was
      // coordinated. Passing a trailing `undefined` here would make ethers treat
      // it as a 3rd positional arg and fail to match the 2-arg executeFromAgent
      // fragment ("no matching fragment") — so when nonce is absent we keep the
      // exact legacy 2-arg call.
      const connected = this.contract.connect(signer ?? this.contract.runner);
      const tx = nonce != null
        ? await connected.executeFromAgent(struct, signature, { nonce: BigInt(nonce) })
        : await connected.executeFromAgent(struct, signature);
      let receipt;
      try {
        receipt = await tx.wait();
      } catch (waitErr) {
        // RPC flake AFTER broadcast (T3.2): the tx may still mine. Reconcile by
        // polling the receipt instead of losing the tx — otherwise a later
        // retry would re-broadcast (idempotent at the contract's intent-nonce
        // level, but wasteful and confusing for the operator).
        const reason = waitErr?.reason ?? waitErr?.message ?? String(waitErr);
        const recProvider = providerFor(this.contract);
        const attempts = clampInt(process.env.RELAYER_RECONCILE_ATTEMPTS, 3, 0, 20);
        for (let i = 0; recProvider && i <= attempts; i++) {
          if (i > 0) await new Promise((r) => setTimeout(r, 200));
          try {
            const found = await recProvider.getTransactionReceipt(tx.hash);
            if (found) { receipt = found; break; }
          } catch {
            /* keep polling */
          }
        }
        if (!receipt) return { ok: false, txHash: tx.hash, waitFailed: true, reason };
      }
      // A mined-but-reverted tx is a FAILURE, not a success with status=0 —
      // surface it as such so the ledger/audit don't report a contradiction.
      if (receipt.status === 0) {
        return { ok: false, txHash: tx.hash, receipt, errorName: null, reason: 'transaction reverted on-chain' };
      }
      // The contract emits Executed(sessionId, txId, amount) — decode it for
      // a structured result instead of re-hashing off-chain.
      const parsedLogs = (receipt.logs ?? [])
        .map((l) => {
          try {
            return this.contract.interface.parseLog({ topics: l.topics, data: l.data });
          } catch {
            return null;
          }
        })
        .filter(Boolean);
      const executed = parsedLogs.find((p) => p.name === 'Executed');
      const settled = parsedLogs.find((p) => p.name === 'Settled');
      const validated = parsedLogs.find((p) => p.name === 'Validated');
      return {
        ok: true,
        txHash: tx.hash,
        receipt,
        txId: executed?.args.txId ?? settled?.args.txId ?? validated?.args.txId ?? null,
        amount: executed?.args.amount ?? null,
        sessionId: executed?.args.sessionId ?? null,
        // M-2 v2: Executed only means "policy passed". Settled means a token
        // transfer happened; Validated means validate-only (no value moved).
        settled: Boolean(settled),
        validated: Boolean(validated),
        received: settled ? settled.args.received : null,
        measured: settled ? settled.args.measured : null,
      };
    } catch (err) {
      return { ok: false, ...decodeFailure(err, this.contract.interface) };
    }
  }
}

// ─── Factories ────────────────────────────────────────────────────────────

/**
 * Create a JSON-RPC provider for Smart Account broadcast traffic.
 *
 * ethers v6's AbstractProvider de-duplicates identical requests for 250ms
 * (its `cacheTimeout`). For a broadcast path that is WRONG: after the first
 * tx from an EOA is mined, a follow-up `eth_getTransactionCount(addr,
 * "pending")` issued within that window returns the STALE cached nonce,
 * which the node then rejects ("tx doesn't have the correct nonce").
 *
 * We therefore disable the cache (cacheTimeout: -1) so every populated tx
 * reads a fresh nonce, exactly like a wallet UI would.
 *
 * @param {string} url - JSON-RPC endpoint
 * @returns {ethers.JsonRpcProvider}
 */
export function createChainProvider(url) {
  return new JsonRpcProvider(url, undefined, { cacheTimeout: -1 });
}

/**
 * Deploy a fresh SmartAccount contract.
 *
 * @param {object} opts
 * @param {string|ethers.Provider} opts.provider - URL or ethers Provider
 * @param {ethers.Signer} opts.signer - EOA that pays the deployment
 * @param {object} opts.abi - contract ABI
 * @param {string} opts.bytecode - contract creation bytecode ('0x' + hex)
 * @param {string} opts.owner - owner address
 * @param {string} opts.emergencyKey - emergency address
 * @param {string|number|bigint} [opts.accountMaxDaily=1000000]
 * @returns {Promise<{ok: true, address, connection: ChainConnection, receipt, txHash} | {ok:false,...}>}
 */
export async function deploySmartAccount({
  provider, signer, abi, bytecode, owner, emergencyKey, accountMaxDaily = 1_000_000, audit = null,
} = {}) {
  const signerWithProvider = provider
    ? signer.connect(typeof provider === 'string' ? createChainProvider(provider) : provider)
    : signer;
  const factory = new ContractFactory(abi, bytecode, signerWithProvider);
  try {
    const contract = await factory.deploy(owner, emergencyKey, BigInt(accountMaxDaily));
    const receipt = await contract.deploymentTransaction().wait();
    const address = await contract.getAddress();
    return {
      ok: true,
      address,
      connection: new ChainConnection({ contract, address, audit }),
      receipt,
      txHash: contract.deploymentTransaction().hash,
    };
  } catch (err) {
    // Constructor reverts (NotOwner/NotEmergency/NoAccountCeiling) surface at
    // pre-flight estimateGas with raw data only — decode against the ABI.
    return { ok: false, ...decodeFailure(err, new Interface(abi)) };
  }
}

/**
 * Attach to an already-deployed SmartAccount.
 *
 * @param {object} opts
 * @param {string|ethers.Provider} opts.provider - URL or ethers Provider
 * @param {string} opts.address - deployed contract address
 * @param {object} opts.abi - contract ABI
 * @param {ethers.Signer} [opts.signer] - privileged broadcaster (owner/emergency)
 * @returns {ChainConnection}
 */
export function createChainConnection({ provider, address, abi, signer, audit = null } = {}) {
  const rpc = typeof provider === 'string' ? createChainProvider(provider) : provider;
  const contract = signer ? new Contract(address, abi, signer.connect(rpc)) : new Contract(address, abi, rpc);
  return new ChainConnection({ contract, address, audit });
}

export default {
  ChainConnection,
  createChainConnection,
  createChainProvider,
  deploySmartAccount,
  intentToStruct,
  payloadDigest,
  decodeRevert,
};
