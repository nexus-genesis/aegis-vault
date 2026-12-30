/**
 * P0-3 / 任务 8：跨主机共享预算账本适配器（Redis，服务端 Lua 原子执行）
 *
 * 为什么需要：
 *   - in-memory / file 账本是单进程（或单文件）语义；
 *   - SQLite 共享账本依赖共享文件系统（同机/共享卷），跨主机部署无法安全共享；
 *   - 跨主机多实例的 `reserve()` 必须把「读状态 → 幂等检查 → 日额度校验 → 写入预占」
 *     放在一个原子临界区里完成，否则两个主机可同时通过日额度（双花）。
 *
 * 实现方式：
 *   - 全部状态（records / idem / spent）存放在单个 Redis key（默认
 *     `aegis:x402:spend:state`）的 JSON 文档中；
 *   - 每个操作通过一次 `EVAL` 执行服务端 Lua 脚本：Redis 单线程原子执行，
 *     读-改-写期间不会穿插其他客户端的命令；
 *   - 金额使用十进制字符串做任意精度比较/加法（Lua 内实现），不经过
 *     Number/双精度，避免大额原子单位精度丢失；
 *   - 接口与 `createInMemorySpendLedger` / `createSqliteSpendLedger` 完全一致
 *     （pending/spent/reserve/markPending/settle/fail/expireStale/lookup/get/list/release），
 *     另提供 `close()`。
 *
 * 客户端契约（无新增 npm 运行时依赖）：
 *   client = {
 *     eval(script, numKeys, ...keysAndArgs) -> Promise<string|object>
 *   }
 *   - 即 ioredis 风格 `eval(script, numKeys, ...args)` 语义；
 *     使用 node-redis v4 时可包装为：
 *       { eval: (script, numKeys, ...args) => client.eval(script, {
 *           keys: args.slice(0, numKeys), arguments: args.slice(numKeys) }) }
 *   - 脚本返回 JSON 字符串；适配器对缺失/非法 JSON/客户端异常一律 fail-closed 抛错，
 *     绝不静默降级到本地内存账本。
 *
 * 诚实边界 / 部署注意：
 *   - 本适配器使用「单 key 全局状态」参考实现，保证原子性优先；所有租户共享一个
 *     Redis key/单 slot，数据量或写入量很大时应按租户/Agent 分片并保持同等原子契约。
 *   - 本轮测试使用本地 Lua VM + 内存 Redis 命令模拟器验证 Lua 脚本语义与并发原子性；
 *     **未连接真实 Redis 服务/集群/哨兵进行集成测试**，生产前需在真实 Redis 上做
 *     持久化（AOF/RDB）、故障切换、超时重试与监控演练；Redis 不可用时账本 fail-closed。
 *   - state JSON 保留历史记录，不自动清理；生产需按保留策略归档/裁剪。
 */

import crypto from 'node:crypto';

const STATES = Object.freeze({
  CREATED: 'CREATED',
  RESERVED: 'RESERVED',
  PENDING: 'PENDING',
  SETTLED: 'SETTLED',
  FAILED: 'FAILED',
  EXPIRED: 'EXPIRED'
});

function normalizeClock(now) {
  return typeof now === 'function' ? now : () => Number(now);
}

function utcDayKey(ms) {
  return new Date(ms).toISOString().slice(0, 10);
}

function atomicAmount(value, label) {
  if (typeof value === 'bigint') {
    if (value < 0n) throw new TypeError(`${label} must be non-negative`);
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new TypeError(`${label} must be a non-negative integer in atomic units (floats are rejected)`);
    }
    return BigInt(value);
  }
  if (typeof value === 'string' && /^\d+$/.test(value)) return BigInt(value);
  throw new TypeError(`${label} must be an integer string, safe integer, or bigint in atomic units`);
}

function cloneRecord(record) {
  return {
    ...record,
    history: Array.isArray(record.history) ? record.history.map((h) => ({ ...h })) : []
  };
}

/**
 * 服务端 Lua 脚本。约定：
 *   KEYS[1] = state key
 *   ARGV[1] = op
 *   ARGV[2] = now (ms)
 *   ARGV[3..] op 参数
 * 所有返回值均为 cjson JSON 字符串。
 */
const SPEND_LEDGER_LUA = `
local function isActive(state)
  return state == 'RESERVED' or state == 'PENDING'
end

local function normDec(s)
  s = tostring(s)
  if not string.match(s, '^[0-9]+$') then
    error('invalid decimal amount')
  end
  s = string.gsub(s, '^0+', '')
  if s == '' then return '0' end
  return s
end

local function decCmp(a, b)
  a = normDec(a)
  b = normDec(b)
  if #a ~= #b then
    if #a < #b then return -1 else return 1 end
  end
  if a == b then return 0 end
  if a < b then return -1 else return 1 end
end

local function decAdd(a, b)
  a = normDec(a)
  b = normDec(b)
  local i = #a
  local j = #b
  local carry = 0
  local rev = {}
  while i >= 1 or j >= 1 or carry > 0 do
    local da = 0
    local db = 0
    if i >= 1 then da = string.byte(a, i) - 48 end
    if j >= 1 then db = string.byte(b, j) - 48 end
    local s = da + db + carry
    rev[#rev + 1] = string.char((s % 10) + 48)
    carry = math.floor(s / 10)
    i = i - 1
    j = j - 1
  end
  local out = {}
  local n = #rev
  for k = 1, n do
    out[k] = rev[n - k + 1]
  end
  return normDec(table.concat(out))
end

local function field(agentId, suffix)
  return tostring(#agentId) .. ':' .. agentId .. ':' .. suffix
end

local function loadState()
  local raw = redis.call('GET', KEYS[1])
  if not raw or raw == false then
    return { records = {}, idem = {}, spent = {} }
  end
  local ok, st = pcall(cjson.decode, raw)
  if not ok or type(st) ~= 'table' then
    error('corrupt spend ledger state')
  end
  st.records = st.records or {}
  st.idem = st.idem or {}
  st.spent = st.spent or {}
  return st
end

local function saveState(st)
  redis.call('SET', KEYS[1], cjson.encode(st))
end

local function pruneState(st, now)
  local expired = 0
  for id, rec in pairs(st.records) do
    if isActive(rec.state) and tonumber(rec.expiresAt) <= now then
      rec.state = 'EXPIRED'
      rec.expiredAt = now
      rec.history[#rec.history + 1] = { state = 'EXPIRED', at = now }
      expired = expired + 1
    end
  end
  return expired
end

local function activeSum(st, agentId)
  local total = '0'
  for id, rec in pairs(st.records) do
    if rec.agentId == agentId and isActive(rec.state) then
      total = decAdd(total, rec.amount)
    end
  end
  return total
end

local function liveByIdem(st, agentId, key)
  if key == '' then return nil end
  local id = st.idem[field(agentId, key)]
  if not id then return nil end
  local rec = st.records[id]
  if not rec then return nil end
  if isActive(rec.state) or rec.state == 'SETTLED' then return rec end
  return nil
end

local function failRecord(rec, now, reason)
  rec.state = 'FAILED'
  rec.failedAt = now
  if reason and reason ~= '' then rec.failReason = reason end
  rec.history[#rec.history + 1] = { state = 'FAILED', at = now }
  return { ok = true, state = 'FAILED' }
end

local op = ARGV[1]
local now = tonumber(ARGV[2])
if not now then error('invalid now') end

local st = loadState()
local expired = pruneState(st, now)
local dirty = expired > 0

if op == 'pending' then
  local agentId = ARGV[3] or ''
  if dirty then saveState(st) end
  return cjson.encode({ amount = activeSum(st, agentId) })
elseif op == 'spent' then
  local agentId = ARGV[3] or ''
  local dayKey = ARGV[4] or ''
  if dirty then saveState(st) end
  return cjson.encode({ amount = st.spent[field(agentId, dayKey)] or '0' })
elseif op == 'reserve' then
  local agentId = ARGV[3] or ''
  local amount = ARGV[4] or ''
  local maxDaily = ARGV[5] or '0'
  local base = ARGV[6] or '0'
  local idempotencyKey = ARGV[7] or ''
  local requestId = ARGV[8] or ''
  local id = ARGV[9] or ''
  local ttl = tonumber(ARGV[10])
  local dayKey = ARGV[11] or ''
  if not ttl or ttl < 0 then error('invalid ttlMs') end
  local amountStr = normDec(amount)
  local maxStr = normDec(maxDaily)
  local baseStr = normDec(base)

  if idempotencyKey ~= '' then
    local existing = liveByIdem(st, agentId, idempotencyKey)
    if existing then
      if dirty then saveState(st) end
      return cjson.encode({
        reserved = false,
        duplicate = true,
        reservationId = existing.id,
        state = existing.state,
        reason = 'duplicate idempotency key "' .. idempotencyKey .. '" already ' .. existing.state .. ' (reservation ' .. existing.id .. ')'
      })
    end
  end

  local settled = st.spent[field(agentId, dayKey)] or '0'
  local held = activeSum(st, agentId)
  local total = decAdd(decAdd(baseStr, settled), decAdd(held, amountStr))
  if maxStr ~= '0' and decCmp(total, maxStr) > 0 then
    if dirty then saveState(st) end
    return cjson.encode({
      reserved = false,
      reason = 'daily cap: ' .. total .. ' > maxDaily ' .. maxStr .. ' (settled + in-flight reservations counted)'
    })
  end

  if id == '' then error('missing reservationId') end
  if st.records[id] then
    if dirty then saveState(st) end
    return cjson.encode({ reserved = false, reason = 'reservation id collision: ' .. id })
  end

  local idemVal = ''
  if idempotencyKey ~= '' then idemVal = idempotencyKey end
  local rec = {
    id = id,
    agentId = agentId,
    amount = amountStr,
    state = 'RESERVED',
    createdAt = now,
    expiresAt = now + ttl,
    idempotencyKey = (idemVal ~= '' and idemVal or nil),
    requestId = (requestId ~= '' and requestId or nil),
    dayKey = dayKey,
    history = {
      { state = 'CREATED', at = now },
      { state = 'RESERVED', at = now }
    }
  }
  st.records[id] = rec
  if idemVal ~= '' then st.idem[field(agentId, idemVal)] = id end
  saveState(st)
  return cjson.encode({
    reserved = true,
    reservationId = id,
    state = 'RESERVED',
    duplicate = false
  })
elseif op == 'markPending' then
  local id = ARGV[4] or ''
  local rec = st.records[id]
  if not rec then
    if dirty then saveState(st) end
    return cjson.encode({ ok = false, reason = 'unknown reservation' })
  end
  if rec.state == 'PENDING' then
    if dirty then saveState(st) end
    return cjson.encode({ ok = true, state = 'PENDING', duplicate = true })
  end
  if rec.state ~= 'RESERVED' then
    if dirty then saveState(st) end
    return cjson.encode({ ok = false, state = rec.state, reason = 'cannot transition ' .. rec.state .. ' -> PENDING' })
  end
  rec.state = 'PENDING'
  rec.pendingAt = now
  rec.history[#rec.history + 1] = { state = 'PENDING', at = now }
  saveState(st)
  return cjson.encode({ ok = true, state = 'PENDING' })
elseif op == 'settle' then
  local id = ARGV[4] or ''
  local actualArg = ARGV[5] or ''
  local dayKey = ARGV[6] or ''
  local rec = st.records[id]
  if not rec then
    if dirty then saveState(st) end
    return cjson.encode({ ok = false, reason = 'unknown reservation' })
  end
  if rec.state == 'SETTLED' then
    if dirty then saveState(st) end
    return cjson.encode({
      ok = true,
      state = 'SETTLED',
      duplicate = true,
      amount = rec.settledAmount or rec.amount
    })
  end
  if not isActive(rec.state) then
    if dirty then saveState(st) end
    return cjson.encode({ ok = false, state = rec.state, reason = 'cannot settle ' .. rec.state })
  end
  local actual = rec.amount
  if actualArg ~= '' then
    actual = normDec(actualArg)
    if decCmp(actual, rec.amount) > 0 then
      if dirty then saveState(st) end
      return cjson.encode({ ok = false, state = rec.state, reason = 'settle amount exceeds reserved amount' })
    end
  end
  rec.state = 'SETTLED'
  rec.settledAt = now
  rec.settledDay = dayKey
  rec.settledAmount = actual
  rec.history[#rec.history + 1] = { state = 'SETTLED', at = now }
  local spentField = field(rec.agentId, dayKey)
  st.spent[spentField] = decAdd(st.spent[spentField] or '0', actual)
  saveState(st)
  return cjson.encode({ ok = true, state = 'SETTLED', amount = actual })
elseif op == 'fail' then
  local id = ARGV[4] or ''
  local reason = ARGV[5] or ''
  local rec = st.records[id]
  if not rec then
    if dirty then saveState(st) end
    return cjson.encode({ ok = false, reason = 'unknown reservation' })
  end
  if rec.state == 'FAILED' then
    if dirty then saveState(st) end
    return cjson.encode({ ok = true, state = 'FAILED', duplicate = true })
  end
  if not isActive(rec.state) then
    if dirty then saveState(st) end
    return cjson.encode({ ok = false, state = rec.state, reason = 'cannot fail ' .. rec.state })
  end
  local result = failRecord(rec, now, reason)
  saveState(st)
  return cjson.encode(result)
elseif op == 'expireStale' then
  if dirty then saveState(st) end
  return cjson.encode({ expired = expired, now = now })
elseif op == 'get' then
  local id = ARGV[4] or ''
  local rec = st.records[id]
  if dirty then saveState(st) end
  if not rec then return 'null' end
  return cjson.encode(rec)
elseif op == 'lookup' then
  local agentId = ARGV[3] or ''
  local key = ARGV[4] or ''
  local rec = liveByIdem(st, agentId, key)
  if dirty then saveState(st) end
  if not rec then return 'null' end
  return cjson.encode(rec)
elseif op == 'list' then
  local agentId = ARGV[3] or ''
  local arr = {}
  for id, rec in pairs(st.records) do
    if rec.agentId == agentId then
      arr[#arr + 1] = rec
    end
  end
  if dirty then saveState(st) end
  return cjson.encode(arr)
elseif op == 'releaseById' then
  local id = ARGV[4] or ''
  local rec = st.records[id]
  if not rec then
    if dirty then saveState(st) end
    return cjson.encode({ ok = false, reason = 'unknown reservation' })
  end
  if isActive(rec.state) then
    local result = failRecord(rec, now, 'released')
    saveState(st)
    return cjson.encode(result)
  end
  if dirty then saveState(st) end
  return cjson.encode({ ok = false, state = rec.state, reason = 'cannot release ' .. rec.state })
elseif op == 'releaseAgent' then
  local agentId = ARGV[3] or ''
  local amount = ARGV[4] or ''
  local target = nil
  for id, rec in pairs(st.records) do
    if rec.agentId == agentId and isActive(rec.state) then
      if amount == '' then
        target = rec
        break
      elseif decCmp(rec.amount, amount) == 0 then
        target = rec
        break
      end
    end
  end
  if not target then
    if dirty then saveState(st) end
    return cjson.encode({ ok = false, reason = 'no matching active reservation' })
  end
  local result = failRecord(target, now, 'released')
  saveState(st)
  return cjson.encode(result)
else
  error('unknown ledger op: ' .. tostring(op))
end
`;

function decodeResponse(raw, op) {
  if (typeof raw !== 'string') {
    // Some clients may return Buffer; accept only exact UTF-8 JSON text.
    if (Buffer.isBuffer(raw)) raw = raw.toString('utf8');
    else throw new Error(`redis spend ledger ${op} returned non-string response (fail-closed)`);
  }
  try {
    const parsed = JSON.parse(raw);
    if (op === 'list' && (parsed === null || typeof parsed !== 'object')) return [];
    return parsed;
  } catch {
    throw new Error(`redis spend ledger ${op} returned malformed JSON (fail-closed)`);
  }
}

/**
 * Shared Redis-backed spend ledger (atomic server-side Lua).
 *
 * @param {{eval: Function}} client ioredis-style client with eval(script, numKeys, ...args)
 * @param {object} [opts]
 * @param {string} [opts.key='aegis:x402:spend:state']
 * @param {number} [opts.ttlMs=300000]
 * @param {Function|number} [opts.now=Date.now]
 * @param {boolean} [opts.quitOnClose=false] call client.quit() from close()
 */
export function createRedisSpendLedger(client, {
  key = 'aegis:x402:spend:state',
  ttlMs = 300_000,
  now = Date.now,
  quitOnClose = false,
} = {}) {
  if (!client || typeof client.eval !== 'function') {
    throw new Error('createRedisSpendLedger requires a Redis client with eval() (fail-closed)');
  }
  if (!key || typeof key !== 'string') {
    throw new Error('createRedisSpendLedger requires a non-empty state key (fail-closed)');
  }
  const clock = normalizeClock(now);
  const nowMs = () => Number(clock());
  let closed = false;

  const run = async (op, args = []) => {
    if (closed) throw new Error('redis spend ledger is closed');
    let raw;
    try {
      raw = await client.eval(SPEND_LEDGER_LUA, 1, key, op, ...args);
    } catch (err) {
      throw new Error(`redis spend ledger ${op} failed (fail-closed): ${err?.message || err}`);
    }
    return decodeResponse(raw, op);
  };

  return {
    backend: 'redis',
    key,

    async pending(agentId, opts = {}) {
      const t = opts?.now ?? nowMs();
      const res = await run('pending', [String(t), String(agentId)]);
      return String(res?.amount ?? '0');
    },

    async spent(agentId, at) {
      const t = typeof at === 'object' && at !== null
        ? (at.now ?? nowMs())
        : (at !== undefined ? Number(at) : nowMs());
      const res = await run('spent', [String(t), String(agentId), utcDayKey(t)]);
      return String(res?.amount ?? '0');
    },

    async reserve(agentId, amount, opts = {}) {
      const t = opts.now ?? nowMs();
      const amountStr = atomicAmount(amount, 'reservation amount').toString();
      const maxBig = atomicAmount(opts.maxDaily ?? 0, 'maxDaily');
      const baseBig = atomicAmount(opts.spentToday ?? 0, 'spentToday');
      const idempotencyKey = opts.idempotencyKey != null && String(opts.idempotencyKey).length > 0
        ? String(opts.idempotencyKey)
        : '';
      const requestId = opts.requestId != null && String(opts.requestId).length > 0
        ? String(opts.requestId)
        : '';
      const id = opts.reservationId != null ? String(opts.reservationId) : `rsv_${crypto.randomUUID()}`;
      const ttl = opts.ttlMs != null ? Number(opts.ttlMs) : Number(ttlMs);
      if (!Number.isFinite(ttl) || ttl < 0) {
        throw new TypeError('ttlMs must be a non-negative finite number');
      }
      return run('reserve', [
        String(t),
        String(agentId),
        amountStr,
        maxBig.toString(),
        baseBig.toString(),
        idempotencyKey,
        requestId,
        id,
        String(ttl),
        utcDayKey(t),
      ]);
    },

    async markPending(reservationId, opts = {}) {
      const t = opts.now ?? nowMs();
      return run('markPending', [String(t), '', String(reservationId)]);
    },

    async settle(reservationId, opts = {}) {
      const t = opts.now ?? nowMs();
      let actualStr = '';
      if (opts.amount !== undefined) {
        actualStr = atomicAmount(opts.amount, 'settle amount').toString();
      }
      return run('settle', [String(t), '', String(reservationId), actualStr, utcDayKey(t)]);
    },

    async fail(reservationId, opts = {}) {
      const t = opts.now ?? nowMs();
      const reason = opts.reason != null ? String(opts.reason) : '';
      return run('fail', [String(t), '', String(reservationId), reason]);
    },

    async expireStale(opts = {}) {
      const t = opts.now ?? nowMs();
      return run('expireStale', [String(t)]);
    },

    async get(reservationId) {
      const t = nowMs();
      const res = await run('get', [String(t), '', String(reservationId)]);
      return res ? cloneRecord(res) : null;
    },

    async lookup(agentId, idempotencyKey) {
      if (idempotencyKey == null || String(idempotencyKey).length === 0) return null;
      const t = nowMs();
      const res = await run('lookup', [String(t), String(agentId), String(idempotencyKey)]);
      return res ? cloneRecord(res) : null;
    },

    async list(agentId) {
      const t = nowMs();
      const res = await run('list', [String(t), String(agentId)]);
      return Array.isArray(res) ? res.map((r) => cloneRecord(r)) : [];
    },

    // Legacy compatibility: release(reservationId) or release(agentId, amount).
    async release(agentIdOrId, amount) {
      const t = nowMs();
      const byId = await run('get', [String(t), '', String(agentIdOrId)]);
      if (byId) {
        return run('releaseById', [String(t), '', String(agentIdOrId)]);
      }
      const amountArg = amount !== undefined ? atomicAmount(amount, 'release amount').toString() : '';
      return run('releaseAgent', [String(t), String(agentIdOrId), amountArg]);
    },

    async close() {
      if (closed) return;
      closed = true;
      if (quitOnClose && typeof client.quit === 'function') {
        await client.quit();
      }
    }
  };
}

export default { createRedisSpendLedger };
