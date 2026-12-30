/**
 * 任务 9（P1-5 / R-P1-5-REVOKE）：MCP 特权刹车工具调用方认证 + 二次审批。
 *
 * 背景：任务 6 暴露了 smart_account_revoke_session / freeze / unfreeze，这些工具
 * 会驱动服务端持有的 owner / emergency 私钥广播链上刹车交易。此前 MCP server
 * 是受信运维通道：任何能调用工具的客户端都能直接触发，没有独立的调用方认证，
 * 也没有第二人审批。
 *
 * 本模块提供两个独立因素（均 fail-closed）：
 *   1. 调用方认证：工具参数 callerToken 必须匹配运维配置的
 *      MCP_BRAKE_CALLER_TOKEN（常量时间比较，错误信息绝不回显 token）。
 *   2. 二次审批：独立审批人（MCP_BRAKE_APPROVER_ADDRESS，必须不同于该 Smart
 *      Account 的 owner / emergency 地址）对精确绑定动作参数的消息做
 *      EIP-191 personal_sign 签名。绑定字段：
 *        domain = aegis-brake-approval-v1
 *        action = revoke_session | freeze | unfreeze
 *        accountId / contractAddress / actor / sessionId / nonce / expiresAt
 *      审批一次性使用（nonce 防重放）、短期有效（默认 5 分钟、上限 1 小时）。
 *
 * 强制策略（任务 14 起默认强制，legacy 单控必须显式 opt-in）：
 *   - `isBrakeProtectionRequired(env, profile)` 默认恒为 true（含 local）；
 *     只有同时满足以下全部条件才允许回退 legacy 单控开发路径：
 *       profile === 'local'
 *       MCP_BRAKE_ALLOW_LEGACY_LOCAL === '1'（显式降级开关）
 *       NODE_ENV !== 'production' 且 AUDIT_PRODUCTION_STRICT !== '1'
 *       MCP_BRAKE_REQUIRE_APPROVAL !== '1'
 *       未配置任何刹车保护 env（approver / callerToken / nonce store）
 *     任一不满足即要求 callerToken 认证 + 独立审批人二次签名，缺配置 fail-closed。
 *   - 生产/严格模式启动 preflight：`assertBrakeProtectionReady()` 要求
 *     MCP_BRAKE_APPROVER_ADDRESS 与 MCP_BRAKE_CALLER_TOKEN 同时配置合法，
 *     且共享 nonce 存储（file 或 redis URL）恰好配置一个，
 *     缺项拒绝启动（BRAKE_PROTECTION_CONFIG_INVALID）。
 *
 * 任务 12/13 补充（防重放存储）：
 *   - `MCP_BRAKE_NONCE_STORE_FILE`：同机/共享卷 SQLite 唯一消费 + 持久化；
 *   - `MCP_BRAKE_NONCE_STORE_REDIS_URL`：跨主机 Redis Lua（ZSET）原子唯一消费；
 *   - 生产/严格 preflight 要求二者恰好配置一个（未配置/同时配置/URL 非法均拒绝启动）。
 *
 * 诚实边界：
 *   - 已用 nonce 集合同机持久化用 SQLite，跨主机用 Redis Lua；Redis 适配器仅用
 *     本地 Lua VM + 内存 Redis 模拟器验证脚本语义，未连接真实 Redis 集群做持久化/
 *     故障切换演练；无上述配置时（仅本地开发）退回当前 MCP server 进程内存 Map。
 *   - callerToken 通过 MCP 工具参数传递（stdio 无 transport header）；在 stdio
 *     同进程受信客户端模型下可用，但日志/模型上下文可能看到参数。HTTP/网关
 *     部署应改用 transport 层 mTLS/Authorization 注入，避免把长期 token 放进
 *     LLM 可见参数；不要把本模块表述为已完成外部安全评审。
 *   - 审批人密钥托管、审批人独立终端与轮换流程属于部署运维工作，本轮以 env
 *     地址 + 离线签名验证协议与测试实现，未接入真实审批 UI/HSM。
 */
import crypto from 'node:crypto';
import { ethers } from 'ethers';

export const BRAKE_APPROVAL_DOMAIN = 'aegis-brake-approval-v1';
export const DEFAULT_BRAKE_APPROVAL_TTL_MS = 5 * 60 * 1000;
export const MAX_BRAKE_APPROVAL_TTL_MS = 60 * 60 * 1000;
export const MIN_CALLER_TOKEN_LENGTH = 16;

export const BRAKE_ACTIONS = Object.freeze([
  'revoke_session', 'freeze', 'unfreeze', 'pause', 'resume', 'emergency_reduce_limit',
]);

function errWithCode(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

function normalizeAddress(value) {
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

/** 验证并规范化 32 字节 sessionId（可选 0x 前缀，输出小写 0x...）。 */
export function normalizeApprovalSessionId(sessionId) {
  if (sessionId === undefined || sessionId === null || sessionId === '') return '';
  const raw = String(sessionId).trim();
  if (!/^(0x)?[0-9a-fA-F]{64}$/.test(raw)) {
    throw errWithCode('APPROVAL_INVALID_SESSION_ID', 'sessionId must be 32-byte hex (0x + 64 hex)');
  }
  return '0x' + raw.replace(/^0x/i, '').toLowerCase();
}

/** 解析审批有效期上限（毫秒）。非法配置 fail-closed。 */
export function resolveBrakeApprovalTtlMs(env = process.env) {
  const raw = env?.MCP_BRAKE_APPROVAL_TTL_MS;
  if (raw === undefined || raw === null || String(raw).trim() === '') {
    return DEFAULT_BRAKE_APPROVAL_TTL_MS;
  }
  const n = Number(raw);
  if (!Number.isInteger(n) || n <= 0 || n > MAX_BRAKE_APPROVAL_TTL_MS) {
    throw errWithCode(
      'BRAKE_PROTECTION_CONFIG_INVALID',
      `MCP_BRAKE_APPROVAL_TTL_MS must be a positive integer <= ${MAX_BRAKE_APPROVAL_TTL_MS}`,
    );
  }
  return n;
}

/**
 * 是否显式选择 local legacy 单控降级（仅本地开发；任务 14）。
 * 需 profile=local、MCP_BRAKE_ALLOW_LEGACY_LOCAL=1、非 production/strict、
 * 未强制 REQUIRE_APPROVAL，且未配置任何刹车保护 env。
 */
export function isLegacyBrakeLocalOptIn(env = process.env, profile = 'local') {
  const e = env || {};
  if (profile !== 'local') return false;
  if (String(e.MCP_BRAKE_ALLOW_LEGACY_LOCAL ?? '') !== '1') return false;
  if (String(e.MCP_BRAKE_REQUIRE_APPROVAL ?? '') === '1') return false;
  if (String(e.NODE_ENV ?? '') === 'production') return false;
  if (String(e.AUDIT_PRODUCTION_STRICT ?? '') === '1') return false;
  if (typeof e.MCP_BRAKE_APPROVER_ADDRESS === 'string' && e.MCP_BRAKE_APPROVER_ADDRESS.trim() !== '') return false;
  if (typeof e.MCP_BRAKE_CALLER_TOKEN === 'string' && e.MCP_BRAKE_CALLER_TOKEN !== '') return false;
  if (typeof e.MCP_BRAKE_NONCE_STORE_FILE === 'string' && e.MCP_BRAKE_NONCE_STORE_FILE.trim() !== '') return false;
  if (typeof e.MCP_BRAKE_NONCE_STORE_REDIS_URL === 'string' && e.MCP_BRAKE_NONCE_STORE_REDIS_URL.trim() !== '') return false;
  return true;
}

/**
 * 是否需要启用调用方认证 + 二次审批（默认 true，fail-closed）。
 * 仅当显式满足 legacy local opt-in 条件时返回 false。
 * @param {Record<string, string|undefined>} [env]
 * @param {string} [profile]
 */
export function isBrakeProtectionRequired(env = process.env, profile = 'local') {
  return !isLegacyBrakeLocalOptIn(env, profile);
}

/**
 * 生产/严格启动 preflight 的配置错误枚举（纯函数）。
 * @param {Record<string, string|undefined>} [env]
 * @returns {string[]}
 */
export function brakeProtectionConfigErrors(env = process.env) {
  const e = env || {};
  const errors = [];

  const approver = typeof e.MCP_BRAKE_APPROVER_ADDRESS === 'string' ? e.MCP_BRAKE_APPROVER_ADDRESS.trim() : '';
  if (!approver) {
    errors.push('MCP_BRAKE_APPROVER_ADDRESS is required (independent approver address, 0x + 40 hex)');
  } else if (!/^0x[0-9a-fA-F]{40}$/.test(approver)) {
    errors.push('MCP_BRAKE_APPROVER_ADDRESS must be a valid address (0x + 40 hex)');
  }

  const token = typeof e.MCP_BRAKE_CALLER_TOKEN === 'string' ? e.MCP_BRAKE_CALLER_TOKEN : '';
  if (!token) {
    errors.push(`MCP_BRAKE_CALLER_TOKEN is required (>= ${MIN_CALLER_TOKEN_LENGTH} chars)`);
  } else if (token.length < MIN_CALLER_TOKEN_LENGTH) {
    errors.push(`MCP_BRAKE_CALLER_TOKEN must be at least ${MIN_CALLER_TOKEN_LENGTH} characters`);
  }

  const ttlRaw = e.MCP_BRAKE_APPROVAL_TTL_MS;
  if (ttlRaw !== undefined && ttlRaw !== null && String(ttlRaw).trim() !== '') {
    const n = Number(ttlRaw);
    if (!Number.isInteger(n) || n <= 0 || n > MAX_BRAKE_APPROVAL_TTL_MS) {
      errors.push(`MCP_BRAKE_APPROVAL_TTL_MS must be a positive integer <= ${MAX_BRAKE_APPROVAL_TTL_MS}`);
    }
  }

  const nonceFile = typeof e.MCP_BRAKE_NONCE_STORE_FILE === 'string'
    ? e.MCP_BRAKE_NONCE_STORE_FILE.trim()
    : '';
  const nonceRedisUrl = typeof e.MCP_BRAKE_NONCE_STORE_REDIS_URL === 'string'
    ? e.MCP_BRAKE_NONCE_STORE_REDIS_URL.trim()
    : '';
  if (!nonceFile && !nonceRedisUrl) {
    errors.push(
      'MCP_BRAKE_NONCE_STORE_FILE or MCP_BRAKE_NONCE_STORE_REDIS_URL is required '
      + '(shared/durable approval nonce store for multi-instance replay protection)',
    );
  } else if (nonceFile && nonceRedisUrl) {
    errors.push(
      'configure exactly one of MCP_BRAKE_NONCE_STORE_FILE or MCP_BRAKE_NONCE_STORE_REDIS_URL '
      + '(ambiguous nonce store configuration, fail-closed)',
    );
  } else if (nonceRedisUrl && !isValidBrakeNonceRedisUrl(nonceRedisUrl)) {
    errors.push('MCP_BRAKE_NONCE_STORE_REDIS_URL must be a valid redis:// or rediss:// URL');
  }
  return errors;
}

/** 校验 Redis nonce 存储 URL 格式（不回显 URL，避免泄露可能的密码）。 */
export function isValidBrakeNonceRedisUrl(value) {
  if (typeof value !== 'string') return false;
  const raw = value.trim();
  if (!raw) return false;
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'redis:' && parsed.protocol !== 'rediss:') return false;
  return Boolean(parsed.hostname);
}

/** 启动/发布 preflight：刹车工具保护配置不完整时 fail-closed 抛错。 */
export function assertBrakeProtectionReady(env = process.env) {
  const errors = brakeProtectionConfigErrors(env);
  if (errors.length > 0) {
    const err = errWithCode(
      'BRAKE_PROTECTION_CONFIG_INVALID',
      `brake tool protection configuration invalid: ${errors.join('; ')}`,
    );
    err.errors = errors;
    throw err;
  }
  return { ok: true };
}

/**
 * 调用方认证（常量时间比较 sha256 摘要；token 不出现在错误消息中）。
 */
export function verifyBrakeCallerToken(providedToken, env = process.env) {
  const expected = typeof env?.MCP_BRAKE_CALLER_TOKEN === 'string' ? env.MCP_BRAKE_CALLER_TOKEN : '';
  if (!expected) {
    throw errWithCode(
      'CALLER_AUTH_NOT_CONFIGURED',
      'MCP_BRAKE_CALLER_TOKEN is not configured; refusing privileged brake tool call (fail-closed)',
    );
  }
  if (expected.length < MIN_CALLER_TOKEN_LENGTH) {
    throw errWithCode(
      'CALLER_AUTH_NOT_CONFIGURED',
      `MCP_BRAKE_CALLER_TOKEN is too short (min ${MIN_CALLER_TOKEN_LENGTH} chars); refusing privileged brake tool call (fail-closed)`,
    );
  }
  if (typeof providedToken !== 'string' || providedToken.length === 0) {
    throw errWithCode('CALLER_AUTH_REQUIRED', 'callerToken is required for privileged brake tools');
  }
  const providedDigest = crypto.createHash('sha256').update(providedToken, 'utf8').digest();
  const expectedDigest = crypto.createHash('sha256').update(expected, 'utf8').digest();
  if (!crypto.timingSafeEqual(providedDigest, expectedDigest)) {
    throw errWithCode('CALLER_AUTH_INVALID', 'callerToken authentication failed');
  }
  return {
    callerId: typeof env?.MCP_BRAKE_CALLER_ID === 'string' && env.MCP_BRAKE_CALLER_ID.trim()
      ? env.MCP_BRAKE_CALLER_ID.trim()
      : 'operator',
  };
}

function normalizeExpiry(value) {
  const n = typeof value === 'string' && /^\d+$/.test(value) ? Number(value) : value;
  if (typeof n !== 'number' || !Number.isSafeInteger(n) || n <= 0) {
    throw errWithCode('APPROVAL_INVALID_EXPIRY', 'approval.expiresAt must be a positive epoch millisecond integer');
  }
  return n;
}

/**
 * 构造待审批消息（审批人用个人签名 personal_sign / ethers.signMessage 签名）。
 * 字段顺序固定、逐行拼接，避免 JSON 键序歧义。
 */
export function buildBrakeApprovalMessage({
  action,
  accountId,
  contractAddress,
  actor,
  sessionId,
  nonce,
  expiresAt,
  params,
} = {}) {
  if (!BRAKE_ACTIONS.includes(action)) {
    throw errWithCode('APPROVAL_INVALID_ACTION', `unsupported brake action: ${action}`);
  }
  if (typeof accountId !== 'string' || accountId.length === 0) {
    throw errWithCode('APPROVAL_INVALID_ACCOUNT', 'accountId is required for brake approval');
  }
  const contract = normalizeAddress(contractAddress);
  if (!/^0x[0-9a-f]{40}$/.test(contract)) {
    throw errWithCode('APPROVAL_INVALID_CONTRACT', 'contractAddress must be 0x + 40 hex for brake approval');
  }
  if (actor !== 'owner' && actor !== 'emergency') {
    throw errWithCode('APPROVAL_INVALID_ACTOR', "actor must be 'owner' or 'emergency'");
  }
  if (typeof nonce !== 'string' || !/^[A-Za-z0-9._:-]{8,128}$/.test(nonce)) {
    throw errWithCode('APPROVAL_INVALID_NONCE', 'approval.nonce must be 8-128 chars of [A-Za-z0-9._:-]');
  }
  const expiry = normalizeExpiry(expiresAt);
  const sid = normalizeApprovalSessionId(sessionId);
  const hasParams = params !== undefined && params !== null && params !== '';
  if (action === 'emergency_reduce_limit') {
    if (!hasParams || typeof params !== 'string' || params.length > 512) {
      throw errWithCode(
        'APPROVAL_INVALID_PARAMS',
        'emergency_reduce_limit approval requires params binding maxPerTx/maxDaily (use brakeReduceLimitApprovalParams)',
      );
    }
  } else if (hasParams) {
    throw errWithCode('APPROVAL_INVALID_PARAMS', `action ${action} does not accept approval params`);
  }
  const lines = [
    BRAKE_APPROVAL_DOMAIN,
    `action:${action}`,
    `accountId:${accountId}`,
    `contractAddress:${contract}`,
    `actor:${actor}`,
    `sessionId:${sid}`,
    `nonce:${nonce}`,
    `expiresAt:${expiry}`,
  ];
  if (hasParams) lines.push(`params:${params}`);
  return lines.join('\n');
}

/**
 * 校验并规范化 emergency_reduce_limit 的十进制上限参数（原子单位字符串/安全整数）。
 */
export function normalizeBrakeReduceLimits({ maxPerTx, maxDaily } = {}) {
  const norm = (value, label) => {
    if (typeof value === 'number') {
      if (!Number.isSafeInteger(value) || value < 0) {
        throw errWithCode('APPROVAL_INVALID_LIMIT', `${label} must be a non-negative safe integer or digit string`);
      }
      return String(value);
    }
    if (typeof value === 'string' && /^\d+$/.test(value.trim())) {
      return BigInt(value.trim()).toString();
    }
    throw errWithCode('APPROVAL_INVALID_LIMIT', `${label} must be a non-negative safe integer or digit string`);
  };
  if (maxPerTx === undefined || maxPerTx === null || maxPerTx === ''
      || maxDaily === undefined || maxDaily === null || maxDaily === '') {
    throw errWithCode('APPROVAL_INVALID_LIMIT', 'maxPerTx and maxDaily are required for emergency_reduce_limit');
  }
  return { maxPerTx: norm(maxPerTx, 'maxPerTx'), maxDaily: norm(maxDaily, 'maxDaily') };
}

/** 构造绑定到审批消息的 canonical params 字符串（字段顺序固定）。 */
export function brakeReduceLimitApprovalParams(limits) {
  const { maxPerTx, maxDaily } = normalizeBrakeReduceLimits(limits);
  return JSON.stringify({ maxPerTx, maxDaily });
}

/**
 * 验证二次审批（签名、绑定参数、时间窗、配置；不消费 nonce）。
 * @param {object} params
 * @param {object} params.approval { nonce, expiresAt, signature }
 * @param {string} params.action revoke_session | freeze | unfreeze
 * @param {string} params.accountId
 * @param {string} params.contractAddress
 * @param {string} params.actor owner | emergency
 * @param {string} [params.sessionId]
 * @param {Record<string, string|undefined>} [params.env]
 * @param {number} [params.now]
 * @param {string[]} [params.forbiddenAddresses] 例如该账户 owner/emergency 地址
 */
export function verifyBrakeApproval({
  approval,
  action,
  accountId,
  contractAddress,
  actor,
  sessionId,
  params,
  env = process.env,
  now = Date.now(),
  forbiddenAddresses = [],
} = {}) {
  const approverRaw = typeof env?.MCP_BRAKE_APPROVER_ADDRESS === 'string'
    ? env.MCP_BRAKE_APPROVER_ADDRESS.trim()
    : '';
  if (!approverRaw || !/^0x[0-9a-fA-F]{40}$/.test(approverRaw)) {
    throw errWithCode(
      'BRAKE_APPROVAL_NOT_CONFIGURED',
      'MCP_BRAKE_APPROVER_ADDRESS is not configured/invalid; refusing privileged brake tool call (fail-closed)',
    );
  }
  const approver = normalizeAddress(approverRaw);
  const forbidden = new Set((forbiddenAddresses || []).map(normalizeAddress).filter(Boolean));
  if (forbidden.has(approver)) {
    throw errWithCode(
      'APPROVER_IS_OPERATION_KEY',
      'configured approver address must be independent from the account owner/emergency operation keys (dual control required)',
    );
  }

  const maxTtlMs = resolveBrakeApprovalTtlMs(env);
  if (!approval || typeof approval !== 'object' || Array.isArray(approval)) {
    throw errWithCode('APPROVAL_REQUIRED', 'approval { nonce, expiresAt, signature } is required for privileged brake tools');
  }
  const { nonce, signature } = approval;
  if (typeof nonce !== 'string' || !/^[A-Za-z0-9._:-]{8,128}$/.test(nonce)) {
    throw errWithCode('APPROVAL_INVALID_NONCE', 'approval.nonce must be 8-128 chars of [A-Za-z0-9._:-]');
  }
  const expiresAt = normalizeExpiry(approval.expiresAt);
  if (expiresAt <= now) {
    throw errWithCode('APPROVAL_EXPIRED', 'brake approval has expired');
  }
  if (expiresAt - now > maxTtlMs) {
    throw errWithCode(
      'APPROVAL_TTL_TOO_LONG',
      `brake approval expires too far in the future (max ${maxTtlMs} ms from now)`,
    );
  }
  if (typeof signature !== 'string' || !/^0x[0-9a-fA-F]{130}$/.test(signature)) {
    throw errWithCode('APPROVAL_INVALID_SIGNATURE', 'approval.signature must be a 65-byte hex signature (0x + 130 hex)');
  }

  let message;
  try {
    message = buildBrakeApprovalMessage({
      action, accountId, contractAddress, actor, sessionId, nonce, expiresAt, params,
    });
  } catch (err) {
    throw err;
  }

  let recovered;
  try {
    recovered = normalizeAddress(ethers.verifyMessage(message, signature));
  } catch {
    throw errWithCode('APPROVAL_INVALID_SIGNATURE', 'brake approval signature is malformed or does not match the bound parameters');
  }
  if (recovered !== approver) {
    throw errWithCode(
      'APPROVAL_SIGNER_MISMATCH',
      `brake approval signer ${recovered} does not match configured approver ${approver}`,
    );
  }
  return {
    ok: true,
    nonce,
    expiresAt,
    approver: recovered,
    action,
    accountId,
    contractAddress: normalizeAddress(contractAddress),
    actor,
    sessionId: normalizeApprovalSessionId(sessionId),
    message,
  };
}

/**
 * 一次性消费审批 nonce（防重放；先清理过期项）。
 * 必须在 verify 后、任何 await 广播之前同步调用，避免并发双用。
 * @param {string} nonce
 * @param {number} expiresAt
 * @param {Map<string, number>} consumedStore
 * @param {number} [now]
 */
export function consumeBrakeApproval(nonce, expiresAt, consumedStore, now = Date.now()) {
  if (!(consumedStore instanceof Map)) {
    throw errWithCode('APPROVAL_STORE_INVALID', 'brake approval nonce store is unavailable (fail-closed)');
  }
  for (const [key, exp] of consumedStore) {
    if (exp <= now) consumedStore.delete(key);
  }
  if (consumedStore.has(nonce)) {
    throw errWithCode('APPROVAL_REPLAYED', 'brake approval nonce has already been used (replay denied)');
  }
  consumedStore.set(nonce, expiresAt);
  return { ok: true, nonce, expiresAt };
}

export default {
  BRAKE_APPROVAL_DOMAIN,
  DEFAULT_BRAKE_APPROVAL_TTL_MS,
  MAX_BRAKE_APPROVAL_TTL_MS,
  MIN_CALLER_TOKEN_LENGTH,
  BRAKE_ACTIONS,
  normalizeApprovalSessionId,
  resolveBrakeApprovalTtlMs,
  isLegacyBrakeLocalOptIn,
  isBrakeProtectionRequired,
  brakeProtectionConfigErrors,
  isValidBrakeNonceRedisUrl,
  assertBrakeProtectionReady,
  verifyBrakeCallerToken,
  buildBrakeApprovalMessage,
  normalizeBrakeReduceLimits,
  brakeReduceLimitApprovalParams,
  verifyBrakeApproval,
  consumeBrakeApproval,
};
