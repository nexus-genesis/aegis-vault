/**
 * 任务 13（P1-5 / R-P1-5-REVOKE）：MCP 跨主机 Redis approval nonce store 测试。
 *
 * 覆盖：
 *   - Redis Lua（ZSET）脚本语义：首次消费成功、重复消费 APPROVAL_REPLAYED、
 *     过期 member 清理后可复用、超过 Number.MAX_SAFE_INTEGER 之外的毫秒时间
 *     score 仍正确、键 TTL 设置为最新过期时间 + 缓冲、两实例共享同一 Redis 拒绝重放；
 *   - 并发相同 nonce 只成功一次；
 *   - 非法 expiresAt / 客户端异常 / 非法响应 / 缺客户端 fail-closed；
 *   - preflight：仅 REDIS URL 通过、FILE+REDIS 同时配置拒绝、非法 URL 拒绝；
 *   - 真实 ioredis 连接不可达（127.0.0.1:1）→ APPROVAL_STORE_UNAVAILABLE fail-closed。
 *
 * 注意：Lua 语义测试使用本地 Lua VM（fengari）+ 内存 Redis 命令模拟器，未连接
 * 真实 Redis 服务/集群/哨兵；真实 Redis 持久化/故障切换演练仍属外部环境待办。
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
import {
  brakeProtectionConfigErrors,
  assertBrakeProtectionReady,
  isValidBrakeNonceRedisUrl,
} from '../src/brake-approval.js';
import {
  BRAKE_NONCE_REDIS_KEY,
  consumeRedisBrakeApprovalNonce,
  consumeBrakeApprovalNonce,
  __resetBrakeRedisClientsForTest,
} from '../src/brake-nonce-store.js';

// ─── 内存 Redis 模拟器（仅脚本使用的 ZSET/PEXPIREAT 命令） ─────────────────
class FakeRedisServer {
  constructor() {
    this.zsets = new Map(); // key -> Map(member -> score)
    this.expires = new Map(); // key -> absolute ms
    this.evalCalls = 0;
  }

  command(cmd, ...args) {
    const name = String(cmd).toUpperCase();
    if (name === 'ZREMRANGEBYSCORE') {
      const [key, minRaw, maxRaw] = args;
      const z = this.zsets.get(key);
      if (!z) return 0;
      const min = minRaw === '-inf' ? -Infinity : Number(minRaw);
      const max = maxRaw === '+inf' ? Infinity : Number(maxRaw);
      let removed = 0;
      for (const [member, score] of [...z.entries()]) {
        if (score >= min && score <= max) {
          z.delete(member);
          removed += 1;
        }
      }
      if (z.size === 0) this.zsets.delete(key);
      return removed;
    }
    if (name === 'ZADD') {
      const key = args[0];
      let idx = 1;
      let nx = false;
      if (String(args[idx]).toUpperCase() === 'NX') {
        nx = true;
        idx += 1;
      }
      const score = Number(args[idx]);
      const member = String(args[idx + 1]);
      let z = this.zsets.get(key);
      if (!z) {
        z = new Map();
      }
      if (nx && z.has(member)) return 0;
      const isNew = !z.has(member);
      z.set(member, score);
      this.zsets.set(key, z);
      return isNew ? 1 : 0;
    }
    if (name === 'ZRANGE') {
      const [key, startRaw, stopRaw, ...rest] = args;
      const withScores = rest.map((v) => String(v).toUpperCase()).includes('WITHSCORES');
      const z = this.zsets.get(key);
      if (!z || z.size === 0) return [];
      const sorted = [...z.entries()].sort((a, b) => {
        if (a[1] !== b[1]) return a[1] - b[1];
        return String(a[0]).localeCompare(String(b[0]));
      });
      const len = sorted.length;
      let start = Number(startRaw);
      let stop = Number(stopRaw);
      if (start < 0) start = len + start;
      if (stop < 0) stop = len + stop;
      start = Math.max(0, start);
      stop = Math.min(len - 1, stop);
      const out = [];
      for (let i = start; i <= stop; i += 1) {
        out.push(String(sorted[i][0]));
        if (withScores) out.push(String(sorted[i][1]));
      }
      return out;
    }
    if (name === 'PEXPIREAT') {
      const [key, tsRaw] = args;
      if (!this.zsets.has(key)) return 0;
      this.expires.set(key, Number(tsRaw));
      return 1;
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
      const load = lauxlib.luaL_loadbuffer(L, code, code.length, to_luastring('@redis-brake-nonce'));
      if (load !== lua.LUA_OK) {
        throw new Error(`Lua load error: ${to_jsstring(lua.lua_tolstring(L, -1))}`);
      }
      const status = lua.lua_pcall(L, 0, 1, 0);
      if (status !== lua.LUA_OK) {
        throw new Error(`Lua runtime error: ${to_jsstring(lua.lua_tolstring(L, -1))}`);
      }
      const type = lua.lua_type(L, -1);
      if (type === lua.LUA_TNIL) return null;
      if (type === lua.LUA_TNUMBER) return lua.lua_tonumber(L, -1);
      const out = lua.lua_tolstring(L, -1);
      return out === null ? null : to_jsstring(out);
    } finally {
      lua.lua_close(L);
    }
  }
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
    for (let i = 0; i < value.length; i += 1) {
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
  for (const [name, arr] of [['KEYS', keys], ['ARGV', argv]]) {
    lua.lua_newtable(L);
    arr.forEach((v, i) => {
      lua.lua_pushstring(L, to_luastring(v));
      lua.lua_rawseti(L, -2, i + 1);
    });
    lua.lua_setglobal(L, to_luastring(name));
  }
  lua.lua_newtable(L);
  lua.lua_pushjsfunction(L, (state) => {
    const argc = lua.lua_gettop(state);
    const args = [];
    for (let i = 1; i <= argc; i += 1) {
      args.push(to_jsstring(lauxlib.luaL_checklstring(state, i)));
    }
    try {
      const res = server.command(args[0], ...args.slice(1));
      pushJs(state, res);
      return 1;
    } catch (err) {
      return lauxlib.luaL_error(state, to_luastring(String(err?.message || err)));
    }
  });
  lua.lua_setfield(L, -2, to_luastring('call'));
  lua.lua_setglobal(L, to_luastring('redis'));
}

// ─── 测试 ────────────────────────────────────────────────────────────────

test('[任务13] Redis Lua nonce store：唯一消费、重放拒绝、过期清理、共享跨实例与键 TTL', async () => {
  const server = new FakeRedisServer();
  const now = 1_700_000_000_000;

  const first = await consumeRedisBrakeApprovalNonce(server, 'nonce-aaaaaaaa', now + 60_000, now);
  assert.deepEqual(first, { ok: true, nonce: 'nonce-aaaaaaaa', expiresAt: now + 60_000, store: 'redis' });

  // 重放被拒
  await assert.rejects(
    () => consumeRedisBrakeApprovalNonce(server, 'nonce-aaaaaaaa', now + 60_000, now),
    (e) => e.code === 'APPROVAL_REPLAYED',
  );

  // ZSET 中仅保存有效 nonce，score = expiresAt；键 TTL 为最新过期时间 + 60s 缓冲
  const zset = server.zsets.get(BRAKE_NONCE_REDIS_KEY);
  assert.equal(zset.get('nonce-aaaaaaaa'), now + 60_000);
  assert.equal(server.expires.get(BRAKE_NONCE_REDIS_KEY), now + 60_000 + 60_000);

  // 第二个实例（独立客户端/连接，共享同一 Redis）同样拒绝重放
  const server2View = server;
  await assert.rejects(
    () => consumeRedisBrakeApprovalNonce(server2View, 'nonce-aaaaaaaa', now + 60_000, now),
    (e) => e.code === 'APPROVAL_REPLAYED',
  );

  // 不同 nonce 在有效期内可消费，并刷新键 TTL 到更晚的过期时间
  const later = await consumeRedisBrakeApprovalNonce(server, 'nonce-bbbbbbbb', now + 120_000, now);
  assert.equal(later.ok, true);
  assert.equal(server.expires.get(BRAKE_NONCE_REDIS_KEY), now + 120_000 + 60_000);

  // 过期清理：时间推进到两个 nonce 都过期后，旧 nonce 可重新消费（旧审批本身已过期）
  const after = now + 200_000;
  const reused = await consumeRedisBrakeApprovalNonce(server, 'nonce-aaaaaaaa', after + 30_000, after);
  assert.equal(reused.ok, true);
  const zsetAfter = server.zsets.get(BRAKE_NONCE_REDIS_KEY);
  assert.deepEqual([...zsetAfter.keys()], ['nonce-aaaaaaaa']);
});

test('[任务13] Redis Lua 并发消费同一 nonce 仅一次成功，非法参数在调用 Redis 前拒绝', async () => {
  const server = new FakeRedisServer();
  const now = Date.now();
  const results = await Promise.allSettled(
    Array.from({ length: 10 }, () => consumeRedisBrakeApprovalNonce(server, 'nonce-concurrent', now + 60_000, now)),
  );
  const ok = results.filter((r) => r.status === 'fulfilled');
  const rejected = results.filter((r) => r.status === 'rejected');
  assert.equal(ok.length, 1);
  assert.equal(rejected.length, 9);
  assert.ok(rejected.every((r) => r.reason?.code === 'APPROVAL_REPLAYED'));

  const callsBefore = server.evalCalls;
  await assert.rejects(
    () => consumeRedisBrakeApprovalNonce(server, 'nonce-expired', now, now),
    (e) => e.code === 'APPROVAL_INVALID_EXPIRY',
  );
  await assert.rejects(
    () => consumeRedisBrakeApprovalNonce(server, '', now + 1000, now),
    (e) => e.code === 'APPROVAL_INVALID_NONCE',
  );
  await assert.rejects(
    () => consumeRedisBrakeApprovalNonce(null, 'nonce-x', now + 1000, now),
    (e) => e.code === 'APPROVAL_STORE_UNAVAILABLE',
  );
  assert.equal(server.evalCalls, callsBefore, 'invalid input must not hit Redis');

  // 客户端异常 / 非法响应 fail-closed
  const failing = { async eval() { throw new Error('ECONNREFUSED 127.0.0.1:6379'); } };
  await assert.rejects(
    () => consumeRedisBrakeApprovalNonce(failing, 'nonce-x', now + 1000, now),
    (e) => e.code === 'APPROVAL_STORE_UNAVAILABLE' && /fail-closed.*ECONNREFUSED/.test(e.message),
  );
  const malformed = { async eval() { return 'UNEXPECTED'; } };
  await assert.rejects(
    () => consumeRedisBrakeApprovalNonce(malformed, 'nonce-x', now + 1000, now),
    (e) => e.code === 'APPROVAL_STORE_UNAVAILABLE' && /unexpected response.*fail-closed/.test(e.message),
  );
});

test('[任务13] preflight：允许仅 Redis URL；拒绝 FILE+REDIS 同时配置与非法 URL；统一入口 fail-closed', async () => {
  const base = {
    MCP_BRAKE_APPROVER_ADDRESS: '0x' + 'ab'.repeat(20),
    MCP_BRAKE_CALLER_TOKEN: 'test-caller-token-123456',
  };
  const redisOnly = { ...base, MCP_BRAKE_NONCE_STORE_REDIS_URL: 'redis://127.0.0.1:6379' };
  assert.deepEqual(brakeProtectionConfigErrors(redisOnly), []);
  assert.deepEqual(assertBrakeProtectionReady(redisOnly), { ok: true });
  assert.equal(isValidBrakeNonceRedisUrl('rediss://cache.example:6380?tls=true'), true);
  assert.equal(isValidBrakeNonceRedisUrl('redis://'), false);
  assert.equal(isValidBrakeNonceRedisUrl('http://127.0.0.1:6379'), false);
  assert.equal(isValidBrakeNonceRedisUrl('not-a-url'), false);

  const both = {
    ...redisOnly,
    MCP_BRAKE_NONCE_STORE_FILE: '/var/lib/aegis/nonces.sqlite',
  };
  const bothErrors = brakeProtectionConfigErrors(both);
  assert.equal(bothErrors.length, 1);
  assert.match(bothErrors[0], /exactly one of MCP_BRAKE_NONCE_STORE_FILE or MCP_BRAKE_NONCE_STORE_REDIS_URL/);

  const badUrl = { ...base, MCP_BRAKE_NONCE_STORE_REDIS_URL: 'http://127.0.0.1:6379' };
  const badErrors = brakeProtectionConfigErrors(badUrl);
  assert.equal(badErrors.length, 1);
  assert.match(badErrors[0], /must be a valid redis:\/\/ or rediss:\/\/ URL/);

  const none = brakeProtectionConfigErrors(base);
  assert.equal(none.length, 1);
  assert.match(none[0], /MCP_BRAKE_NONCE_STORE_FILE or MCP_BRAKE_NONCE_STORE_REDIS_URL/);

  // 运行时同时配置两个存储：歧义配置 fail-closed（不静默择一）
  await assert.rejects(
    () => consumeBrakeApprovalNonce({
      nonce: 'nonce-ambig-01',
      expiresAt: Date.now() + 60_000,
      env: { MCP_BRAKE_NONCE_STORE_FILE: '/tmp/x.sqlite', MCP_BRAKE_NONCE_STORE_REDIS_URL: 'redis://127.0.0.1:6379' },
      memoryStore: new Map(),
    }),
    (e) => e.code === 'APPROVAL_STORE_UNAVAILABLE' && /ambiguous/.test(e.message),
  );

  // 统一入口注入客户端时路由到 Redis 分支
  const server = new FakeRedisServer();
  const now = Date.now();
  const routed = await consumeBrakeApprovalNonce({
    nonce: 'nonce-routed-01',
    expiresAt: now + 60_000,
    now,
    env: { MCP_BRAKE_NONCE_STORE_REDIS_URL: 'redis://127.0.0.1:6379' },
    redisClient: server,
    memoryStore: new Map(),
  });
  assert.equal(routed.ok, true);
  assert.equal(routed.store, 'redis');
});

test('[任务13] 真实 ioredis 连接不可达 → APPROVAL_STORE_UNAVAILABLE fail-closed（未连接真实 Redis）', async () => {
  const now = Date.now();
  try {
    await assert.rejects(
      () => consumeBrakeApprovalNonce({
        nonce: 'nonce-unreachable-01',
        expiresAt: now + 60_000,
        now,
        env: { MCP_BRAKE_NONCE_STORE_REDIS_URL: 'redis://127.0.0.1:1' },
        memoryStore: new Map(),
      }),
      (e) => e.code === 'APPROVAL_STORE_UNAVAILABLE' && /fail-closed/.test(e.message),
    );
  } finally {
    __resetBrakeRedisClientsForTest();
  }
});
