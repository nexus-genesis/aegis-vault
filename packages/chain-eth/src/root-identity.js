/**
 * root-identity.js — PQC 根身份记录（P1-2 方案 B）离线格式与签名校验
 *
 * 与链上 `contracts/solidity/src/RootIdentityRegistry.sol` 配套：
 *   1. 根身份持有人用 ML-DSA 私钥对规范化记录签名（覆盖 rootId/公钥/scheme/
 *      derivationVersion/EVM+Solana 地址/签发与过期时间/supersedes）；
 *   2. 链下 SDK 验证签名后才允许提交到链上 registry；
 *   3. 链上只保存 recordHash 承诺 + 状态机（注册/轮换/撤销）+ 地址声明，
 *      **不在链上验证 ML-DSA 签名**（当前 gas 不可行）。
 *
 * 诚实边界（不得过度宣称）：
 *   - 该记录证明“持有 PQC 根私钥者声明了此 EVM/Solana 地址”，链下验签可确认
 *     声明来自该 PQC 公钥；但它不证明地址由 PQC 公钥**确定性派生**（现有 ETH
 *     派生以 PQC 私钥哈希为种子，公钥无法反推地址）。
 *   - SmartAccount 仍只校验 session.agentEvmAddress；本模块不自动改变会话注册。
 */
import { keccak_256 } from '@noble/hashes/sha3.js';
import { verify as pqcVerify, signSync, PQC_SCHEME_ID, PQC_SCHEME_VERSION } from 'aegis-vault';
import { deriveEthWalletFromPQC } from './eth.js';

export const ROOT_IDENTITY_SCHEME = PQC_SCHEME_ID;
export const ROOT_IDENTITY_SCHEME_VERSION = PQC_SCHEME_VERSION;
export const ROOT_IDENTITY_DERIVATION_VERSION = 1;
export const ROOT_IDENTITY_PUBLIC_KEY_BYTES = 1312;

const KNOWN_SCHEMES = Object.freeze({ [ROOT_IDENTITY_SCHEME]: ROOT_IDENTITY_SCHEME_VERSION });
const KNOWN_DERIVATIONS = new Set([ROOT_IDENTITY_DERIVATION_VERSION]);

function strip0x(v) {
  return String(v ?? '').replace(/^0x/i, '');
}

function normalizeHex(value, expectedBytes, label) {
  const hex = strip0x(value).toLowerCase();
  if (!/^[0-9a-f]*$/.test(hex) || hex.length % 2 !== 0) {
    throw new Error(`${label} must be hex`);
  }
  if (expectedBytes !== undefined && hex.length !== expectedBytes * 2) {
    throw new Error(`${label} must be ${expectedBytes} bytes`);
  }
  return `0x${hex}`;
}

function toBuffer(value, label) {
  if (Buffer.isBuffer(value)) return value;
  if (value instanceof Uint8Array) return Buffer.from(value);
  if (typeof value === 'string') return Buffer.from(strip0x(value), 'hex');
  throw new Error(`${label} must be Buffer/Uint8Array/hex string`);
}

function assertIntegerSeconds(value, label) {
  if (!Number.isInteger(value) || value <= 0) {
    throw new Error(`${label} must be a positive integer (Unix seconds)`);
  }
  return value;
}

function validateScheme(scheme, schemeVersion) {
  if (typeof scheme !== 'string' || !KNOWN_SCHEMES[scheme]) {
    throw new Error(`unsupported PQC scheme: ${scheme}`);
  }
  if (schemeVersion !== KNOWN_SCHEMES[scheme]) {
    throw new Error(`unsupported PQC schemeVersion: ${schemeVersion} for ${scheme}`);
  }
  return true;
}

function validateDerivationVersion(v) {
  if (!Number.isInteger(v) || !KNOWN_DERIVATIONS.has(v)) {
    throw new Error(`unsupported derivationVersion: ${v} (fail-closed)`);
  }
  return v;
}

function canonicalJson(value) {
  if (value === undefined) return 'null';
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    const keys = Object.keys(value).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

/**
 * 计算 rootId = keccak256("aegis-root-identity|scheme|schemeVersion|" || pqcPublicKey)。
 * 与 PQC 公钥、scheme/version 绑定；不依赖派生地址。
 */
export function computeRootId({ pqcPublicKey, scheme = ROOT_IDENTITY_SCHEME, schemeVersion = ROOT_IDENTITY_SCHEME_VERSION } = {}) {
  validateScheme(scheme, schemeVersion);
  const pub = Buffer.from(strip0x(normalizeHex(pqcPublicKey, ROOT_IDENTITY_PUBLIC_KEY_BYTES, 'pqcPublicKey')), 'hex');
  const prefix = Buffer.from(`aegis-root-identity|${scheme}|${schemeVersion}|`, 'utf8');
  return `0x${Buffer.from(keccak_256(Buffer.concat([prefix, pub]))).toString('hex')}`;
}

/**
 * 规范化记录中被 PQC 根密钥签名的载荷（不包含 rootSignature / recordHash）。
 * 显式字段白名单 + 键排序，任何字段篡改都会改变签名消息或 recordHash。
 */
export function canonicalRootIdentityPayload(record) {
  if (!record || typeof record !== 'object') throw new Error('record must be an object');
  validateScheme(record.scheme ?? ROOT_IDENTITY_SCHEME, record.schemeVersion ?? ROOT_IDENTITY_SCHEME_VERSION);
  const derivationVersion = validateDerivationVersion(record.derivationVersion);
  const rootId = normalizeHex(record.rootId, 32, 'rootId');
  const pqcPublicKey = normalizeHex(record.pqcPublicKey, ROOT_IDENTITY_PUBLIC_KEY_BYTES, 'pqcPublicKey');
  const ethAddress = normalizeHex(record.ethAddress, 20, 'ethAddress');
  if (/^0x0{40}$/.test(ethAddress)) throw new Error('ethAddress must not be zero');
  const solRaw = record.solAddress === undefined || record.solAddress === null || record.solAddress === ''
    ? null
    : normalizeHex(record.solAddress, 32, 'solAddress');
  const issuedAt = assertIntegerSeconds(Number(record.issuedAt), 'issuedAt');
  const expiresAt = assertIntegerSeconds(Number(record.expiresAt), 'expiresAt');
  if (expiresAt <= issuedAt) throw new Error('expiresAt must be greater than issuedAt');
  const supersedes = record.supersedes === undefined || record.supersedes === null || record.supersedes === ''
    ? null
    : normalizeHex(record.supersedes, 32, 'supersedes');
  return canonicalJson({
    derivationVersion,
    ethAddress,
    expiresAt,
    issuedAt,
    pqcPublicKey,
    rootId,
    scheme: record.scheme ?? ROOT_IDENTITY_SCHEME,
    schemeVersion: record.schemeVersion ?? ROOT_IDENTITY_SCHEME_VERSION,
    solAddress: solRaw,
    supersedes,
  });
}

/** 链上 registry 使用的 recordHash 承诺（keccak256 规范化记录载荷）。 */
export function hashRootIdentityRecord(record) {
  const payload = canonicalRootIdentityPayload(record);
  return `0x${Buffer.from(keccak_256(Buffer.from(payload, 'utf8'))).toString('hex')}`;
}

/**
 * 构造并用 PQC 根私钥签名的 RootIdentityRecord。
 * @param {object} opts
 * @param {Buffer|Uint8Array|string} opts.pqcPrivateKey
 * @param {Buffer|Uint8Array|string} opts.pqcPublicKey
 * @param {number} [opts.derivationVersion=1]
 * @param {number} opts.issuedAt Unix 秒
 * @param {number} opts.expiresAt Unix 秒
 * @param {string|null} [opts.supersedes=null] 被轮换的旧 rootId
 * @param {string|null} [opts.solAddress=null] 32-byte Solana 地址（hex）
 * @param {string} [opts.scheme]
 * @param {number} [opts.schemeVersion]
 */
export function createRootIdentityRecord({
  pqcPrivateKey,
  pqcPublicKey,
  derivationVersion = ROOT_IDENTITY_DERIVATION_VERSION,
  issuedAt,
  expiresAt,
  supersedes = null,
  solAddress = null,
  scheme = ROOT_IDENTITY_SCHEME,
  schemeVersion = ROOT_IDENTITY_SCHEME_VERSION,
} = {}) {
  if (!pqcPrivateKey) throw new Error('pqcPrivateKey is required');
  if (!pqcPublicKey) throw new Error('pqcPublicKey is required');
  validateScheme(scheme, schemeVersion);
  validateDerivationVersion(derivationVersion);
  const priv = toBuffer(pqcPrivateKey, 'pqcPrivateKey');
  const pubHex = normalizeHex(toBuffer(pqcPublicKey, 'pqcPublicKey').toString('hex'), ROOT_IDENTITY_PUBLIC_KEY_BYTES, 'pqcPublicKey');
  const { address } = deriveEthWalletFromPQC(priv);
  const base = {
    scheme,
    schemeVersion,
    derivationVersion,
    rootId: computeRootId({ pqcPublicKey: pubHex, scheme, schemeVersion }),
    pqcPublicKey: pubHex,
    ethAddress: normalizeHex(address, 20, 'ethAddress'),
    solAddress: solAddress === null || solAddress === undefined || solAddress === ''
      ? null
      : normalizeHex(solAddress, 32, 'solAddress'),
    issuedAt: assertIntegerSeconds(Number(issuedAt), 'issuedAt'),
    expiresAt: assertIntegerSeconds(Number(expiresAt), 'expiresAt'),
    supersedes: supersedes === null || supersedes === undefined || supersedes === ''
      ? null
      : normalizeHex(supersedes, 32, 'supersedes'),
  };
  if (base.expiresAt <= base.issuedAt) throw new Error('expiresAt must be greater than issuedAt');
  const payload = canonicalRootIdentityPayload(base);
  const sig = signSync(Buffer.from(payload, 'utf8'), priv);
  return {
    ...base,
    rootSignature: `0x${Buffer.from(sig).toString('hex')}`,
  };
}

/**
 * 验证 RootIdentityRecord：
 *   - 字段/scheme/derivationVersion 合法；
 *   - rootId 与 PQC 公钥/scheme 一致；
 *   - PQC 根签名对规范化载荷有效；
 *   - 可选时间窗口校验（默认开启，now 为 Unix 秒）。
 * 注意：不验证 ethAddress 是否能由公钥确定性派生（现有派生依赖私钥，公钥无法反推），
 * 只验证该地址被 PQC 根密钥签名声明。
 * @returns {Promise<{ok:boolean, errors:string[], rootId:string|null, recordHash:string|null, ethAddress:string|null}>}
 */
export async function verifyRootIdentityRecord(record, {
  now = Math.floor(Date.now() / 1000),
  checkTime = true,
  expectedRootId = null,
} = {}) {
  const errors = [];
  let rootId = null;
  let recordHash = null;
  let ethAddress = null;
  let payload = null;
  try {
    payload = canonicalRootIdentityPayload(record);
    rootId = normalizeHex(record.rootId, 32, 'rootId');
    ethAddress = normalizeHex(record.ethAddress, 20, 'ethAddress');
    recordHash = hashRootIdentityRecord(record);
    const expected = computeRootId({
      pqcPublicKey: record.pqcPublicKey,
      scheme: record.scheme ?? ROOT_IDENTITY_SCHEME,
      schemeVersion: record.schemeVersion ?? ROOT_IDENTITY_SCHEME_VERSION,
    });
    if (rootId !== expected) errors.push('rootId does not match pqcPublicKey/scheme');
    if (expectedRootId !== null && normalizeHex(expectedRootId, 32, 'expectedRootId') !== rootId) {
      errors.push('rootId does not match expectedRootId');
    }
    if (checkTime) {
      if (now < Number(record.issuedAt)) errors.push('record is not yet valid (issuedAt in the future)');
      if (now > Number(record.expiresAt)) errors.push('record is expired');
    }
    const sigHex = strip0x(record.rootSignature || '');
    if (!/^[0-9a-fA-F]+$/.test(sigHex) || sigHex.length % 2 !== 0) {
      errors.push('rootSignature must be hex');
    } else {
      const sig = Buffer.from(sigHex, 'hex');
      const pub = Buffer.from(strip0x(record.pqcPublicKey), 'hex');
      if (sig.length !== 2420) errors.push('rootSignature must be 2420 bytes');
      if (pub.length !== ROOT_IDENTITY_PUBLIC_KEY_BYTES) errors.push('pqcPublicKey must be 1312 bytes');
      if (errors.length === 0) {
        const ok = await pqcVerify(Buffer.from(payload, 'utf8'), sig, pub);
        if (!ok) errors.push('PQC root signature verification failed');
      }
    }
  } catch (err) {
    errors.push(`invalid root identity record: ${err?.message || err}`);
  }
  return { ok: errors.length === 0, errors, rootId, recordHash, ethAddress };
}

/**
 * 校验记录可用于某个 EVM 会话地址（off-chain gate 的可选增强）：
 * 记录签名/时间有效，且 record.ethAddress === session.agentEvmAddress。
 */
export async function verifyRootIdentityForAddress(record, address, opts = {}) {
  const result = await verifyRootIdentityRecord(record, opts);
  const errors = [...result.errors];
  let target = null;
  try {
    target = normalizeHex(address, 20, 'ethAddress');
    if (target === '0x0000000000000000000000000000000000000000') errors.push('ethAddress must not be zero');
  } catch (err) {
    errors.push(err.message);
  }
  if (result.ethAddress && target && result.ethAddress !== target) {
    errors.push('record ethAddress does not match session agentEvmAddress');
  }
  return { ...result, ok: errors.length === 0, errors, expectedAddress: target };
}

/**
 * 映射为链上 RootIdentityRegistry 调用参数（registerRootIdentity / rotate 的公共字段）。
 * recordHash 是规范化记录的 keccak256 承诺；solAddress 缺省为 bytes32(0)。
 */
export function rootIdentityToRegistryArgs(record) {
  return {
    rootId: normalizeHex(record.rootId, 32, 'rootId'),
    recordHash: hashRootIdentityRecord(record),
    ethAddress: normalizeHex(record.ethAddress, 20, 'ethAddress'),
    solAddress: record.solAddress === null || record.solAddress === undefined || record.solAddress === ''
      ? '0x' + '00'.repeat(32)
      : normalizeHex(record.solAddress, 32, 'solAddress'),
    derivationVersion: Number(record.derivationVersion),
    issuedAt: Number(record.issuedAt),
    expiresAt: Number(record.expiresAt),
    supersedes: record.supersedes === null || record.supersedes === undefined || record.supersedes === ''
      ? null
      : normalizeHex(record.supersedes, 32, 'supersedes'),
  };
}

export default {
  ROOT_IDENTITY_SCHEME,
  ROOT_IDENTITY_SCHEME_VERSION,
  ROOT_IDENTITY_DERIVATION_VERSION,
  ROOT_IDENTITY_PUBLIC_KEY_BYTES,
  computeRootId,
  canonicalRootIdentityPayload,
  hashRootIdentityRecord,
  createRootIdentityRecord,
  verifyRootIdentityRecord,
  verifyRootIdentityForAddress,
  rootIdentityToRegistryArgs,
};
