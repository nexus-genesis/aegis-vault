/**
 * P0-3 / 任务 8：跨主机共享预算账本（Redis Lua 原子脚本）测试
 *
 * 测试用内存 Redis 命令模拟器 + 真实 Lua VM（fengari）执行适配器内的 Lua 脚本，
 * 因此断言的是实际脚本语义（原子 reserve、幂等、状态机、任意精度金额、TTL）。
 * 注意：本测试未连接真实 Redis 服务/集群，只验证脚本与协议行为。
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  lua,
  lauxlib,
  lualib,
  to_luastring,
  to_jsstring,
} from 'fengari';
import * as x402 from '../src/index.js';

// ─── 内存 Redis 模拟器（仅 GET/SET，和脚本使用的命令一致） ─────────────
class FakeRedisServer {
  constructor() {
    this.store = new Map();
    this.evalCalls = 0;
  }

  command(cmd, ...args) {
    const name = String(cmd).toUpperCase();
    if (name === 'GET') {
      const key = args[0];
      return this.store.has(key) ? this.store.get(key) : null;
    }
    if (name === 'SET') {
      this.store.set(args[0], args[1]);
      return 'OK';
    }
    throw new Error(`unsupported mock redis command: ${name}`);
  }

  async eval(script, numKeys, ...keysAndArgs) {
    this.evalCalls += 1;
    const keys = keysAndArgs.slice(0, numKeys).map(String);
    const argv = keysAndArgs.slice(numKeys).map(String);
    const L = lauxlib.luaL_newstate();
    lualib.luaL_openlibs(L);
    try {
      installGlobals(L, this, keys, argv);
      const code = to_luastring(script);
      const load = lauxlib.luaL_loadbuffer(L, code, code.length, to_luastring('@redis-spend-ledger'));
      if (load !== lua.LUA_OK) {
        throw new Error(`Lua load error: ${to_jsstring(lua.lua_tolstring(L, -1))}`);
      }
      const status = lua.lua_pcall(L, 0, 1, 0);
      if (status !== lua.LUA_OK) {
        throw new Error(`Lua runtime error: ${to_jsstring(lua.lua_tolstring(L, -1))}`);
      }
      const out = lua.lua_tolstring(L, -1);
      return out === null ? null : to_jsstring(out);
    } finally {
      lua.lua_close(L);
    }
  }
}

function luaToJs(L, idx) {
  const type = lua.lua_type(L, idx);
  if (type === lua.LUA_TNIL) return null;
  if (type === lua.LUA_TBOOLEAN) return lua.lua_toboolean(L, idx);
  if (type === lua.LUA_TNUMBER) return lua.lua_tonumber(L, idx);
  if (type === lua.LUA_TSTRING) return to_jsstring(lua.lua_tolstring(L, idx));
  if (type === lua.LUA_TTABLE) {
    const abs = lua.lua_absindex(L, idx);
    const entries = [];
    lua.lua_pushnil(L);
    while (lua.lua_next(L, abs) !== 0) {
      const k = luaToJs(L, -2);
      const v = luaToJs(L, -1);
      entries.push([k, v]);
      lua.lua_pop(L, 1);
    }
    if (entries.length === 0) return {};
    const numeric = entries.every(([k]) => typeof k === 'number' && Number.isInteger(k) && k >= 1);
    if (numeric) {
      const arr = new Array(entries.length);
      let ok = true;
      for (const [k, v] of entries) {
        if (k < 1 || k > entries.length || arr[k - 1] !== undefined) { ok = false; break; }
        arr[k - 1] = v;
      }
      if (ok && arr.every((v) => v !== undefined)) return arr;
    }
    const obj = {};
    for (const [k, v] of entries) obj[String(k)] = v;
    return obj;
  }
  return null;
}

function pushJs(L, value) {
  if (value === null || value === undefined) {
    lua.lua_pushnil(L);
  } else if (typeof value === 'boolean') {
    lua.lua_pushboolean(L, value);
  } else if (typeof value === 'number') {
    lua.lua_pushnumber(L, value);
  } else if (typeof value === 'string') {
    lua.lua_pushstring(L, to_luastring(value));
  } else if (Array.isArray(value)) {
    lua.lua_newtable(L);
    for (let i = 0; i < value.length; i++) {
      pushJs(L, value[i]);
      lua.lua_rawseti(L, -2, i + 1);
    }
  } else if (typeof value === 'object') {
    lua.lua_newtable(L);
    for (const [k, v] of Object.entries(value)) {
      if (v === undefined) continue;
      pushJs(L, v);
      lua.lua_setfield(L, -2, to_luastring(k));
    }
  } else {
    lua.lua_pushnil(L);
  }
}

function installGlobals(L, server, keys, argv) {
  // KEYS / ARGV
  for (const [name, arr] of [['KEYS', keys], ['ARGV', argv]]) {
    lua.lua_newtable(L);
    arr.forEach((v, i) => {
      lua.lua_pushstring(L, to_luastring(v));
      lua.lua_rawseti(L, -2, i + 1);
    });
    lua.lua_setglobal(L, to_luastring(name));
  }

  // cjson.encode / cjson.decode 桥接到 JS JSON
  lua.lua_newtable(L);
  lua.lua_pushjsfunction(L, (state) => {
    const json = JSON.stringify(luaToJs(state, 1));
    lua.lua_pushstring(state, to_luastring(json));
    return 1;
  });
  lua.lua_setfield(L, -2, to_luastring('encode'));
  lua.lua_pushjsfunction(L, (state) => {
    const raw = to_jsstring(lauxlib.luaL_checklstring(state, 1));
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return lauxlib.luaL_error(state, to_luastring('cjson.decode invalid JSON'));
    }
    pushJs(state, parsed);
    return 1;
  });
  lua.lua_setfield(L, -2, to_luastring('decode'));
  lua.lua_setglobal(L, to_luastring('cjson'));

  // redis.call
  lua.lua_newtable(L);
  lua.lua_pushjsfunction(L, (state) => {
    const argc = lua.lua_gettop(state);
    const args = [];
    for (let i = 1; i <= argc; i++) {
      args.push(to_jsstring(lauxlib.luaL_checklstring(state, i)));
    }
    try {
      const res = server.command(args[0], ...args.slice(1));
      if (res === null || res === undefined) {
        lua.lua_pushboolean(state, false); // Redis Lua nil -> false
      } else if (typeof res === 'number') {
        lua.lua_pushnumber(state, res);
      } else {
        lua.lua_pushstring(state, to_luastring(String(res)));
      }
      return 1;
    } catch (err) {
      return lauxlib.luaL_error(state, to_luastring(String(err?.message || err)));
    }
  });
  lua.lua_setfield(L, -2, to_luastring('call'));
  lua.lua_setglobal(L, to_luastring('redis'));
}

function makeLedger(server, opts = {}) {
  return x402.createRedisSpendLedger(server, opts);
}

// ─── 测试 ────────────────────────────────────────────────────────────────

test('[任务8] Redis 账本：状态机、幂等、部分结算、失败、TTL 过期与参考实现一致', async () => {
  const server = new FakeRedisServer();
  let t = 1_700_000_000_000;
  const ledger = makeLedger(server, { ttlMs: 1_000, now: () => t });

  const r1 = await ledger.reserve('agent-1', '60', {
    maxDaily: '100', idempotencyKey: 'k1', requestId: 'req-1',
  });
  assert.equal(r1.reserved, true);
  assert.match(r1.reservationId, /^rsv_/);
  assert.equal(await ledger.pending('agent-1'), '60');

  // 幂等重复：同 key 返回原 reservationId，不再占用
  const dup = await ledger.reserve('agent-1', '60', { maxDaily: '100', idempotencyKey: 'k1' });
  assert.equal(dup.reserved, false);
  assert.equal(dup.duplicate, true);
  assert.equal(dup.reservationId, r1.reservationId);
  assert.equal(await ledger.pending('agent-1'), '60');

  // 第二个 60 超日额度（60 + 60 > 100）
  const denied = await ledger.reserve('agent-1', '60', { maxDaily: '100', idempotencyKey: 'k2' });
  assert.equal(denied.reserved, false);
  assert.match(denied.reason, /daily cap/);

  // 另一个实例（共享同一 Redis 状态）可见同一预占并推进状态
  const ledger2 = makeLedger(server, { ttlMs: 1_000, now: () => t });
  assert.equal((await ledger2.lookup('agent-1', 'k1')).id, r1.reservationId);
  assert.deepEqual(await ledger2.markPending(r1.reservationId), { ok: true, state: 'PENDING' });
  const settled = await ledger2.settle(r1.reservationId, { amount: '50' });
  assert.deepEqual(settled, { ok: true, state: 'SETTLED', amount: '50' });
  assert.equal(await ledger.pending('agent-1'), '0');
  assert.equal(await ledger.spent('agent-1'), '50');

  // 失败释放：再预占 40，fail 后不占额度
  t += 10;
  const r3 = await ledger.reserve('agent-1', '40', { maxDaily: '100', idempotencyKey: 'k3' });
  assert.equal(r3.reserved, true);
  assert.equal(await ledger.pending('agent-1'), '40');
  assert.equal((await ledger.fail(r3.reservationId, { reason: 'sim-failed' })).ok, true);
  assert.equal(await ledger.pending('agent-1'), '0');

  // TTL 过期：新实例读取时自动 EXPIRED 并释放额度
  const r4 = await ledger.reserve('agent-1', '30', { maxDaily: '100', idempotencyKey: 'k4', ttlMs: 1_000 });
  assert.equal(r4.reserved, true);
  t += 2_000;
  assert.equal(await ledger.pending('agent-1'), '0');
  assert.equal((await ledger.get(r4.reservationId)).state, 'EXPIRED');

  // 事件历史完整可审计
  const rec = await ledger.get(r1.reservationId);
  assert.deepEqual(rec.history.map((h) => h.state), ['CREATED', 'RESERVED', 'PENDING', 'SETTLED']);
  assert.equal((await ledger.list('agent-1')).length, 3);
});

test('[任务8] 两个独立 Redis 账本客户端并发 reserve 不能突破共享日额度', async () => {
  const server = new FakeRedisServer();
  const l1 = makeLedger(server, { ttlMs: 60_000 });
  const l2 = makeLedger(server, { ttlMs: 60_000 });
  const results = await Promise.all(
    Array.from({ length: 10 }, (_, i) => (i % 2 === 0 ? l1 : l2).reserve('agent-shared', '300', {
      maxDaily: '1000', idempotencyKey: `req-${i}`,
    })),
  );
  const reserved = results.filter((r) => r.reserved === true);
  const denied = results.filter((r) => r.reserved === false && !r.duplicate);
  assert.equal(reserved.length, 3, `expected 3 reservations (900<=1000), got ${reserved.length}`);
  assert.equal(denied.length, 7);
  assert.equal(new Set(reserved.map((r) => r.reservationId)).size, 3);
  assert.equal(await l1.pending('agent-shared'), '900');
  assert.equal((await l2.list('agent-shared')).length, 3);
});

test('[任务8] 并发相同 idempotencyKey 只产生一条预占（settle 后仍去重）', async () => {
  const server = new FakeRedisServer();
  const ledgers = [makeLedger(server), makeLedger(server)];
  const results = await Promise.all(
    Array.from({ length: 10 }, (_, i) => ledgers[i % 2].reserve('agent-idem', '40', {
      maxDaily: '100', idempotencyKey: 'shared-key',
    })),
  );
  const reserved = results.filter((r) => r.reserved === true);
  const dups = results.filter((r) => r.duplicate === true);
  assert.equal(reserved.length, 1);
  assert.equal(dups.length, 9);
  assert.ok(dups.every((d) => d.reservationId === reserved[0].reservationId));
  assert.equal(await ledgers[0].pending('agent-idem'), '40');

  const settled = await ledgers[1].settle(reserved[0].reservationId, { amount: '40' });
  assert.equal(settled.ok, true);
  const after = await ledgers[0].reserve('agent-idem', '40', { maxDaily: '100', idempotencyKey: 'shared-key' });
  assert.equal(after.duplicate, true);
  assert.equal(after.reservationId, reserved[0].reservationId);
  assert.equal(await ledgers[0].pending('agent-idem'), '0');
  assert.equal(await ledgers[0].spent('agent-idem'), '40');
});

test('[任务8] 任意精度金额（超过 Number.MAX_SAFE_INTEGER）与跨日 spent 正确', async () => {
  const server = new FakeRedisServer();
  const day1 = Date.UTC(2026, 0, 1, 12, 0, 0);
  const day2 = Date.UTC(2026, 0, 2, 1, 0, 0);
  let t = day1;
  const ledger = makeLedger(server, { ttlMs: 60_000, now: () => t });
  const big = '90071992547409930000';
  const r = await ledger.reserve('agent-big', big, {
    maxDaily: big, idempotencyKey: 'big-1',
  });
  assert.equal(r.reserved, true);
  assert.equal(await ledger.pending('agent-big'), big);

  const over = await ledger.reserve('agent-big', '1', { maxDaily: big, idempotencyKey: 'big-2' });
  assert.equal(over.reserved, false);
  assert.match(over.reason, /daily cap/);

  // 当日内结算：settled 记到结算日；预占释放
  const settled = await ledger.settle(r.reservationId, { amount: big });
  assert.equal(settled.ok, true);
  assert.equal(await ledger.pending('agent-big'), '0');
  assert.equal(await ledger.spent('agent-big'), big); // day1
  // 跨日后日额度重置（参考实现按结算日统计），可再次预占
  t = day2;
  assert.equal(await ledger.spent('agent-big'), '0');
  const nextDay = await ledger.reserve('agent-big', big, { maxDaily: big, idempotencyKey: 'big-3' });
  assert.equal(nextDay.reserved, true);
});

test('[任务8] 非法状态转换、ID 碰撞、release 兼容与未知 reservation fail-closed', async () => {
  const server = new FakeRedisServer();
  let t = 1_700_000_000_000;
  const ledger = makeLedger(server, { ttlMs: 1_000, now: () => t });

  assert.deepEqual(await ledger.markPending('rsv_missing'), { ok: false, reason: 'unknown reservation' });
  assert.deepEqual(await ledger.settle('rsv_missing'), { ok: false, reason: 'unknown reservation' });
  assert.deepEqual(await ledger.fail('rsv_missing'), { ok: false, reason: 'unknown reservation' });
  assert.equal(await ledger.get('rsv_missing'), null);

  const r1 = await ledger.reserve('a1', '10', { maxDaily: '100', reservationId: 'fixed-id' });
  assert.equal(r1.reserved, true);
  const collision = await ledger.reserve('a1', '10', { maxDaily: '100', reservationId: 'fixed-id' });
  assert.equal(collision.reserved, false);
  assert.match(collision.reason, /collision/);

  const r2 = await ledger.reserve('a1', '20', { maxDaily: '100', reservationId: 'id-2' });
  assert.equal(r2.reserved, true);
  // 结算超预占金额拒绝，状态保持 active
  const over = await ledger.settle('fixed-id', { amount: '11' });
  assert.equal(over.ok, false);
  assert.match(over.reason, /exceeds reserved/);
  assert.equal((await ledger.get('fixed-id')).state, 'RESERVED');

  // legacy release(agentId, amount) 释放匹配金额的预占
  const rel = await ledger.release('a1', '20');
  assert.equal(rel.ok, true);
  assert.equal(rel.state, 'FAILED');
  assert.equal((await ledger.get('id-2')).state, 'FAILED');
  assert.equal(await ledger.pending('a1'), '10');

  // release by reservationId
  const rel2 = await ledger.release('fixed-id');
  assert.equal(rel2.ok, true);
  assert.equal(await ledger.pending('a1'), '0');

  // settled 后不能再 fail / settle 幂等
  const r3 = await ledger.reserve('a1', '15', { maxDaily: '100', reservationId: 'id-3' });
  assert.equal(r3.reserved, true);
  assert.deepEqual(await ledger.settle('id-3', { amount: '12' }), { ok: true, state: 'SETTLED', amount: '12' });
  assert.deepEqual(await ledger.settle('id-3', { amount: '12' }), {
    ok: true, state: 'SETTLED', duplicate: true, amount: '12',
  });
  assert.deepEqual(await ledger.fail('id-3'), {
    ok: false, state: 'SETTLED', reason: 'cannot fail SETTLED',
  });
  assert.equal(await ledger.spent('a1'), '12');

  // expireStale 显式调用
  const r4 = await ledger.reserve('a1', '5', { maxDaily: '100', ttlMs: 100 });
  assert.equal(r4.reserved, true);
  t += 200;
  const exp = await ledger.expireStale();
  assert.equal(exp.expired, 1);
  assert.equal(exp.now, t);
  assert.equal((await ledger.get(r4.reservationId)).state, 'EXPIRED');
});

test('[任务8] guardrail 注入 Redis 共享账本：两个实例并发评估不超 maxDaily', async () => {
  const server = new FakeRedisServer();
  const l1 = makeLedger(server);
  const l2 = makeLedger(server);
  const secret = 'redis-ledger-secret';
  const sign = async (preimage) => (await import('node:crypto'))
    .createHmac('sha256', secret).update(preimage).digest('hex');
  const policy = {
    type: 'limit', maxPerTx: '1000', maxDaily: '100',
    tierThresholds: { smallThreshold: '100000', largeThreshold: '200000' },
  };
  const pay = (requestId) => ({
    amount: '60',
    payTo: '0x1111111111111111111111111111111111111111',
    asset: 'USDC',
    chain: 'base',
    purpose: 'api-credits',
    requestId,
    idempotencyKey: requestId,
  });
  const g1 = x402.createX402Guardrail({ agentId: 'agent-g', policy, sign, spendLedger: l1 });
  const g2 = x402.createX402Guardrail({ agentId: 'agent-g', policy, sign, spendLedger: l2 });
  const [r1, r2] = await Promise.all([
    g1.evaluatePayment(pay('req-a')),
    g2.evaluatePayment(pay('req-b')),
  ]);
  const allowed = [r1, r2].filter((r) => r.decision === x402.DECISIONS.ALLOW);
  assert.equal(allowed.length, 1, 'only one 60-unit payment fits shared maxDaily=100');
  assert.equal(await l1.pending('agent-g'), '60');
  assert.equal(await l2.pending('agent-g'), '60');
});

test('[任务8] Redis 不可用/返回非法数据/已关闭时 fail-closed（不静默降级）', async () => {
  assert.throws(() => x402.createRedisSpendLedger(null), /requires a Redis client/i);
  assert.throws(() => x402.createRedisSpendLedger({}), /requires a Redis client/i);

  const failing = { async eval() { throw new Error('ECONNREFUSED 127.0.0.1:6379'); } };
  const bad = makeLedger(failing);
  await assert.rejects(() => bad.reserve('a', '1', { maxDaily: '10' }), /fail-closed.*ECONNREFUSED/);
  await assert.rejects(() => bad.pending('a'), /fail-closed/);

  const malformed = { async eval() { return 'not-json'; } };
  const badJson = makeLedger(malformed);
  await assert.rejects(() => badJson.reserve('a', '1', { maxDaily: '10' }), /malformed JSON.*fail-closed/);

  const nonString = { async eval() { return { reserved: true }; } };
  const badType = makeLedger(nonString);
  await assert.rejects(() => badType.pending('a'), /non-string response.*fail-closed/);

  // 输入金额非法在调用 Redis 前拒绝
  const server = new FakeRedisServer();
  const ledger = makeLedger(server);
  await assert.rejects(() => ledger.reserve('a', '-5', {}), /integer string/);
  await assert.rejects(() => ledger.reserve('a', -5, {}), /non-negative/);
  await assert.rejects(() => ledger.reserve('a', '1.5', {}), /integer string/);
  await assert.rejects(() => ledger.settle('id', { amount: -1 }), /non-negative/);
  assert.equal(server.evalCalls, 0);

  // close 后拒绝所有操作；quitOnClose 可关闭注入客户端
  const closedServer = new FakeRedisServer();
  let quitCalled = 0;
  closedServer.quit = async () => { quitCalled += 1; };
  const closable = makeLedger(closedServer, { quitOnClose: true });
  await closable.close();
  await assert.rejects(() => closable.pending('a'), /closed/);
  await closable.close(); // 幂等
  assert.equal(quitCalled, 1);
});
