/**
 * aegis-guardrail-x402 — x402 payment guardrail middleware (prototype)
 *
 * Positioning (docs/strategy/PRODUCT-POSITIONING-v0.2.md): the guardrail layer
 * that makes x402 rails safe to use. This package does NOT implement x402 —
 * it sits in front of an x402 payment flow and answers one question:
 *
 *   "May this agent move THIS amount to THIS recipient, right now?"
 *
 * Decision path (all policy logic delegated to aegis-vault, fail-closed):
 *   1. checkSpendAllowedTiered()  → allow / hold (timelock) / approval-required / deny
 *   2. On allow: build a canonical authorization snapshot and hand it to the
 *      caller-supplied signer (session key, PQC op key, or remote signer —
 *      the guardrail is signer-agnostic).
 *   3. The signed snapshot is what travels with the payment as evidence for
 *      audit chains, AP2-style mandates and future insurance data feeds.
 *
 * Stage 1 prototype scope: evaluatePayment() + a fetch-style wrapper.
 * Wiring into specific x402 client libraries is intentionally left to the
 * integrator — the decision core is the deliverable, not HTTP plumbing.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { checkSpendAllowedTiered, TIER_MODES } from 'aegis-vault';

export const GUARDRAIL_VERSION = 1;

export const DECISIONS = {
  ALLOW: 'allow',
  HOLD: 'hold',                        // medium tier: timelock window before execution
  APPROVAL_REQUIRED: 'approval-required', // large tier: human sign-off
  DENY: 'deny'
};

/**
 * P0-3: reservation-based daily spend ledger (shared-storage interface).
 *
 * The default in-memory ledger is a per-process reference implementation; a
 * multi-instance deployment injects a shared adapter (Redis, database, …)
 * exposing the same async methods. `createFileSpendLedger()` is a durable
 * single-host reference used to demonstrate restart persistence.
 *
 * Lifecycle:
 *   CREATED → RESERVED → PENDING → SETTLED
 *                    ↘ FAILED / EXPIRED (hold released)
 *
 * Rules:
 *   - `reserve()` is atomic (one synchronous check-and-set per event loop) and
 *     assigns a unique `reservation_id`.
 *   - A reservation counts against the daily cap from creation until it is
 *     settled, failed, or expired; only `settle()` moves it to spent.
 *   - `idempotencyKey` is the opt-in retry key: an active or settled reservation
 *     for the same (agentId, idempotencyKey) is reported as duplicate and never
 *     creates a second hold or a second authorization. When omitted, each
 *     evaluation is a distinct transaction (backward compatible).
 *   - Daily spend resets at 00:00 UTC (`utcDayKey`); active holds still count
 *     until they expire/settle/fail regardless of the day boundary.
 *   - Reservations expire after `ttlMs`; stale holds are reclaimed lazily on
 *     every read/reserve and become state EXPIRED.
 *
 * Shared adapter contract (all methods async):
 *   pending(agentId, { now }?) → amount string
 *   spent(agentId, at?) → amount string (settled in the UTC day of `at`)
 *   reserve(agentId, amount, { maxDaily, spentToday, idempotencyKey, requestId, reservationId, ttlMs, now })
 *     → { reserved, reservationId?, duplicate?, state?, reason? }
 *   markPending(reservationId, { now }?) → { ok, state?, reason? }
 *   settle(reservationId, { amount?, now }?) → { ok, state?, amount?, reason? }
 *   fail(reservationId, { reason?, now }?) → { ok, state?, reason? }
 *   expireStale({ now }?) → { expired, now }
 *   lookup(agentId, requestId) → record | null (idempotency lookup)
 *   get(reservationId) → record | null
 *   list(agentId) → record[]
 *   release(reservationId | agentId, amount?) → legacy compatibility
 */
export const RESERVATION_STATES = Object.freeze({
  CREATED: 'CREATED',
  RESERVED: 'RESERVED',
  PENDING: 'PENDING',
  SETTLED: 'SETTLED',
  FAILED: 'FAILED',
  EXPIRED: 'EXPIRED'
});

const ACTIVE_RESERVATION_STATES = new Set([
  RESERVATION_STATES.RESERVED,
  RESERVATION_STATES.PENDING
]);

function normalizeClock(now) {
  return typeof now === 'function' ? now : () => Number(now);
}

function utcDayKey(ms) {
  return new Date(ms).toISOString().slice(0, 10);
}

function cloneRecord(record) {
  return { ...record, history: Array.isArray(record.history) ? record.history.map((h) => ({ ...h })) : [] };
}

function createLedgerCore({ ttlMs = 300_000, now = Date.now, load = null, save = null } = {}) {
  const clock = normalizeClock(now);
  const records = new Map();

  if (typeof load === 'function') {
    const loaded = load() ?? [];
    for (const record of loaded) {
      if (record && record.id) records.set(record.id, { ...record, history: Array.isArray(record.history) ? record.history : [] });
    }
  }

  const persist = () => {
    if (typeof save === 'function') {
      save([...records.values()].map(cloneRecord));
    }
  };

  const nowMs = () => Number(clock());

  const pruneInternal = (t) => {
    let expired = 0;
    for (const record of records.values()) {
      if (ACTIVE_RESERVATION_STATES.has(record.state) && record.expiresAt <= t) {
        record.state = RESERVATION_STATES.EXPIRED;
        record.expiredAt = t;
        record.history.push({ state: RESERVATION_STATES.EXPIRED, at: t });
        expired += 1;
      }
    }
    if (expired > 0) persist();
    return expired;
  };

  const activeAmount = (agentId) => {
    let sum = 0n;
    for (const record of records.values()) {
      if (record.agentId === agentId && ACTIVE_RESERVATION_STATES.has(record.state)) {
        sum += BigInt(record.amount);
      }
    }
    return sum;
  };

  const settledAmount = (agentId, dayKey) => {
    let sum = 0n;
    for (const record of records.values()) {
      if (record.agentId === agentId
        && record.state === RESERVATION_STATES.SETTLED
        && record.settledDay === dayKey) {
        sum += BigInt(record.settledAmount ?? record.amount);
      }
    }
    return sum;
  };

  const findLiveByRequest = (agentId, idempotencyKey) => {
    let found = null;
    for (const record of records.values()) {
      if (record.agentId !== agentId || record.idempotencyKey !== idempotencyKey) continue;
      if (!ACTIVE_RESERVATION_STATES.has(record.state) && record.state !== RESERVATION_STATES.SETTLED) continue;
      if (!found || record.createdAt >= found.createdAt) found = record;
    }
    return found;
  };

  const failInternal = (record, t, reason) => {
    record.state = RESERVATION_STATES.FAILED;
    record.failedAt = t;
    if (reason) record.failReason = reason;
    record.history.push({ state: RESERVATION_STATES.FAILED, at: t });
    persist();
    return { ok: true, state: RESERVATION_STATES.FAILED };
  };

  const core = {
    async pending(agentId, opts = {}) {
      const t = opts?.now ?? nowMs();
      pruneInternal(t);
      return activeAmount(agentId).toString();
    },

    async spent(agentId, at) {
      const t = typeof at === 'object' && at !== null
        ? (at.now ?? nowMs())
        : (at !== undefined ? Number(at) : nowMs());
      pruneInternal(t);
      return settledAmount(agentId, utcDayKey(t)).toString();
    },

    // Body executes synchronously before the returned promise, so check-and-set
    // is atomic within one event-loop turn (single-process reference).
    async reserve(agentId, amount, opts = {}) {
      const t = opts.now ?? nowMs();
      pruneInternal(t);
      const amountStr = atomicAmount(amount, 'reservation amount').toString();
      const idempotencyRaw = opts.idempotencyKey;
      const idempotencyKey = idempotencyRaw != null && String(idempotencyRaw).length > 0
        ? String(idempotencyRaw)
        : null;
      const requestId = opts.requestId != null && String(opts.requestId).length > 0
        ? String(opts.requestId)
        : null;

      if (idempotencyKey) {
        const existing = findLiveByRequest(agentId, idempotencyKey);
        if (existing) {
          return {
            reserved: false,
            duplicate: true,
            reservationId: existing.id,
            state: existing.state,
            reason: `duplicate idempotency key "${idempotencyKey}" already ${existing.state} (reservation ${existing.id})`
          };
        }
      }

      const a = BigInt(amountStr);
      const max = BigInt(String(opts.maxDaily ?? 0));
      const base = BigInt(String(opts.spentToday ?? '0'));
      const settled = settledAmount(agentId, utcDayKey(t));
      const held = activeAmount(agentId);
      if (max > 0n && base + settled + held + a > max) {
        return {
          reserved: false,
          reason: `daily cap: ${base + settled + held + a} > maxDaily ${max} (settled + in-flight reservations counted)`
        };
      }

      const id = opts.reservationId != null ? String(opts.reservationId) : `rsv_${crypto.randomUUID()}`;
      if (records.has(id)) {
        return { reserved: false, reason: `reservation id collision: ${id}` };
      }
      const record = {
        id,
        agentId,
        amount: amountStr,
        state: RESERVATION_STATES.RESERVED,
        createdAt: t,
        expiresAt: t + (opts.ttlMs != null ? Number(opts.ttlMs) : ttlMs),
        idempotencyKey,
        requestId,
        dayKey: utcDayKey(t),
        history: [
          { state: RESERVATION_STATES.CREATED, at: t },
          { state: RESERVATION_STATES.RESERVED, at: t }
        ]
      };
      records.set(id, record);
      persist();
      return { reserved: true, reservationId: id, state: RESERVATION_STATES.RESERVED, duplicate: false };
    },

    async markPending(reservationId, opts = {}) {
      const t = opts.now ?? nowMs();
      pruneInternal(t);
      const record = records.get(reservationId);
      if (!record) return { ok: false, reason: 'unknown reservation' };
      if (record.state === RESERVATION_STATES.PENDING) return { ok: true, state: RESERVATION_STATES.PENDING, duplicate: true };
      if (record.state !== RESERVATION_STATES.RESERVED) {
        return { ok: false, state: record.state, reason: `cannot transition ${record.state} -> PENDING` };
      }
      record.state = RESERVATION_STATES.PENDING;
      record.pendingAt = t;
      record.history.push({ state: RESERVATION_STATES.PENDING, at: t });
      persist();
      return { ok: true, state: RESERVATION_STATES.PENDING };
    },

    async settle(reservationId, opts = {}) {
      const t = opts.now ?? nowMs();
      pruneInternal(t);
      const record = records.get(reservationId);
      if (!record) return { ok: false, reason: 'unknown reservation' };
      if (record.state === RESERVATION_STATES.SETTLED) {
        return { ok: true, state: RESERVATION_STATES.SETTLED, duplicate: true, amount: record.settledAmount ?? record.amount };
      }
      if (!ACTIVE_RESERVATION_STATES.has(record.state)) {
        return { ok: false, state: record.state, reason: `cannot settle ${record.state}` };
      }
      let actual = record.amount;
      if (opts.amount !== undefined) {
        actual = atomicAmount(opts.amount, 'settle amount').toString();
        if (BigInt(actual) > BigInt(record.amount)) {
          return { ok: false, state: record.state, reason: 'settle amount exceeds reserved amount' };
        }
      }
      record.state = RESERVATION_STATES.SETTLED;
      record.settledAt = t;
      record.settledDay = utcDayKey(t);
      record.settledAmount = actual;
      record.history.push({ state: RESERVATION_STATES.SETTLED, at: t });
      persist();
      return { ok: true, state: RESERVATION_STATES.SETTLED, amount: actual };
    },

    async fail(reservationId, opts = {}) {
      const t = opts.now ?? nowMs();
      pruneInternal(t);
      const record = records.get(reservationId);
      if (!record) return { ok: false, reason: 'unknown reservation' };
      if (record.state === RESERVATION_STATES.FAILED) return { ok: true, state: RESERVATION_STATES.FAILED, duplicate: true };
      if (!ACTIVE_RESERVATION_STATES.has(record.state)) {
        return { ok: false, state: record.state, reason: `cannot fail ${record.state}` };
      }
      return failInternal(record, t, opts.reason);
    },

    async expireStale(opts = {}) {
      const t = opts.now ?? nowMs();
      const expired = pruneInternal(t);
      return { expired, now: t };
    },

    async get(reservationId) {
      const t = nowMs();
      pruneInternal(t);
      const record = records.get(reservationId);
      return record ? cloneRecord(record) : null;
    },

    async lookup(agentId, idempotencyKey) {
      if (idempotencyKey == null || String(idempotencyKey).length === 0) return null;
      const t = nowMs();
      pruneInternal(t);
      const record = findLiveByRequest(agentId, String(idempotencyKey));
      return record ? cloneRecord(record) : null;
    },

    async list(agentId) {
      const t = nowMs();
      pruneInternal(t);
      return [...records.values()].filter((r) => r.agentId === agentId).map(cloneRecord);
    },

    // Legacy compatibility: release(reservationId) or release(agentId, amount).
    async release(agentIdOrId, amount) {
      const t = nowMs();
      if (records.has(agentIdOrId)) {
        const record = records.get(agentIdOrId);
        if (ACTIVE_RESERVATION_STATES.has(record.state)) return failInternal(record, t, 'released');
        return { ok: false, state: record.state, reason: `cannot release ${record.state}` };
      }
      pruneInternal(t);
      const live = [...records.values()].filter(
        (r) => r.agentId === agentIdOrId && ACTIVE_RESERVATION_STATES.has(r.state)
      );
      const target = amount !== undefined
        ? live.find((r) => BigInt(r.amount) === BigInt(String(amount)))
        : live[0];
      if (!target) return { ok: false, reason: 'no matching active reservation' };
      return failInternal(target, t, 'released');
    }
  };

  return core;
}

export function createInMemorySpendLedger({ ttlMs = 300_000, now = Date.now } = {}) {
  return createLedgerCore({ ttlMs, now });
}

/**
 * Durable single-host reference ledger backed by a JSON file (atomic rename on
 * each write). Multiple *processes* writing the same file concurrently are NOT
 * coordinated — use a Redis/database adapter for true multi-instance sharing;
 * this implementation exists to show restart persistence and the interface.
 */
export function createFileSpendLedger(filePath, { ttlMs = 300_000, now = Date.now } = {}) {
  const load = () => {
    if (!fs.existsSync(filePath)) return [];
    const raw = fs.readFileSync(filePath, 'utf8');
    if (!raw.trim()) return [];
    const parsed = JSON.parse(raw);
    const records = Array.isArray(parsed) ? parsed : parsed?.records;
    if (!Array.isArray(records)) {
      throw new Error(`spend ledger file ${filePath} is malformed`);
    }
    return records;
  };
  const save = (list) => {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    const tmp = `${filePath}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify({
      version: 1,
      updatedAt: new Date().toISOString(),
      records: list
    }, null, 2));
    fs.renameSync(tmp, filePath);
  };
  return createLedgerCore({ ttlMs, now, load, save });
}

/**
 * P0-3 shared multi-instance ledger backed by SQLite (node:sqlite, Node >=22.5).
 *
 * Why: in-memory/file ledgers are per-process or single-writer. Multi-instance
 * deployments need an atomic shared store so concurrent `reserve()` calls from
 * different processes cannot both pass the same daily cap (double-spend).
 *
 * Each operation runs inside `BEGIN IMMEDIATE` (SQLite write lock acquired up
 * front) with `busy_timeout`; read-modify-write for idempotency lookup, daily
 * spend sums and reservation insertion is therefore serialized across processes
 * sharing the database file. WAL + synchronous=NORMAL balance durability/perf.
 *
 * Interface: identical async contract to createInMemorySpendLedger /
 * createFileSpendLedger (plus `close()` for tests/graceful shutdown).
 * Fail-closed: if node:sqlite is unavailable or the database cannot be opened,
 * constructing the ledger throws instead of silently degrading to local memory.
 *
 * @param {string} filePath SQLite file path (shared filesystem / same host)
 * @param {object} [opts]
 * @param {number} [opts.ttlMs=300000]
 * @param {Function|number} [opts.now=Date.now]
 * @param {number} [opts.busyTimeoutMs=5000]
 */
export function createSqliteSpendLedger(filePath, {
  ttlMs = 300_000,
  now = Date.now,
  busyTimeoutMs = 5_000,
} = {}) {
  if (!filePath) throw new Error('createSqliteSpendLedger requires a file path (fail-closed)');
  let DatabaseSync;
  try {
    ({ DatabaseSync } = createRequire(import.meta.url)('node:sqlite'));
  } catch {
    throw new Error('sqlite spend ledger requires node:sqlite (Node >= 22.5); refuse to silently degrade to in-memory (fail-closed)');
  }
  const clock = normalizeClock(now);
  const nowMs = () => Number(clock());
  const resolved = filePath === ':memory:' ? ':memory:' : path.resolve(filePath);
  if (resolved !== ':memory:') fs.mkdirSync(path.dirname(resolved), { recursive: true });

  let db;
  try {
    db = new DatabaseSync(resolved);
    // busy_timeout 必须先于 WAL/DDL 设置：多进程同时首次打开时，journal_mode
    // 切换与建表都可能短暂持有写锁，等待而不是直接抛 database is locked。
    db.exec(`PRAGMA busy_timeout = ${Math.max(0, Math.trunc(Number(busyTimeoutMs) || 0))}`);
    db.exec('PRAGMA journal_mode = WAL');
    db.exec('PRAGMA synchronous = NORMAL');
    db.exec(`
      CREATE TABLE IF NOT EXISTS spend_reservations (
        id              TEXT PRIMARY KEY,
        agent_id        TEXT NOT NULL,
        state           TEXT NOT NULL,
        amount          TEXT NOT NULL,
        created_at      INTEGER NOT NULL,
        expires_at      INTEGER NOT NULL,
        idempotency_key TEXT,
        settled_day     TEXT,
        settled_amount  TEXT,
        record_json     TEXT NOT NULL
      )
    `);
    db.exec('CREATE INDEX IF NOT EXISTS idx_spend_agent_state ON spend_reservations(agent_id, state)');
    db.exec('CREATE INDEX IF NOT EXISTS idx_spend_agent_idem ON spend_reservations(agent_id, idempotency_key)');
  } catch (err) {
    try { db?.close(); } catch { /* already closed */ }
    throw new Error(`sqlite spend ledger open failed (fail-closed): ${resolved}: ${err?.message || err}`);
  }

  const stmtGet = db.prepare('SELECT record_json FROM spend_reservations WHERE id = ?');
  const stmtInsert = db.prepare(`
    INSERT INTO spend_reservations
      (id, agent_id, state, amount, created_at, expires_at, idempotency_key, settled_day, settled_amount, record_json)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const stmtUpdate = db.prepare(`
    UPDATE spend_reservations
    SET state = ?, settled_day = ?, settled_amount = ?, record_json = ?
    WHERE id = ?
  `);
  const stmtExpired = db.prepare(`
    SELECT record_json FROM spend_reservations
    WHERE state IN ('RESERVED', 'PENDING') AND expires_at <= ?
    ORDER BY created_at ASC, rowid ASC
  `);
  const stmtActiveAgent = db.prepare(`
    SELECT amount FROM spend_reservations
    WHERE agent_id = ? AND state IN ('RESERVED', 'PENDING')
  `);
  const stmtSettledDay = db.prepare(`
    SELECT settled_amount, amount FROM spend_reservations
    WHERE agent_id = ? AND state = 'SETTLED' AND settled_day = ?
  `);
  const stmtLiveByIdem = db.prepare(`
    SELECT record_json FROM spend_reservations
    WHERE agent_id = ? AND idempotency_key = ? AND state IN ('RESERVED', 'PENDING', 'SETTLED')
    ORDER BY created_at DESC, rowid DESC LIMIT 1
  `);
  const stmtListAgent = db.prepare(`
    SELECT record_json FROM spend_reservations
    WHERE agent_id = ? ORDER BY created_at ASC, rowid ASC
  `);
  const stmtActiveAgentRecords = db.prepare(`
    SELECT record_json FROM spend_reservations
    WHERE agent_id = ? AND state IN ('RESERVED', 'PENDING')
    ORDER BY created_at ASC, rowid ASC
  `);

  const runTx = (fn) => {
    db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      db.exec('COMMIT');
      return result;
    } catch (err) {
      try { db.exec('ROLLBACK'); } catch { /* best-effort */ }
      throw err;
    }
  };

  const parseRecord = (json) => {
    const rec = JSON.parse(json);
    if (!Array.isArray(rec.history)) rec.history = [];
    return rec;
  };

  const getRaw = (id) => {
    const row = stmtGet.get(String(id));
    return row ? parseRecord(row.record_json) : null;
  };

  const saveRecord = (record) => {
    record.history = Array.isArray(record.history) ? record.history : [];
    stmtUpdate.run(
      record.state,
      record.settledDay ?? null,
      record.settledAmount ?? null,
      JSON.stringify(record),
      record.id,
    );
  };

  const insertRecord = (record) => {
    record.history = Array.isArray(record.history) ? record.history : [];
    stmtInsert.run(
      record.id,
      record.agentId,
      record.state,
      record.amount,
      record.createdAt,
      record.expiresAt,
      record.idempotencyKey ?? null,
      record.settledDay ?? null,
      record.settledAmount ?? null,
      JSON.stringify(record),
    );
  };

  const pruneInternal = (t) => {
    const rows = stmtExpired.all(t);
    for (const row of rows) {
      const record = parseRecord(row.record_json);
      record.state = RESERVATION_STATES.EXPIRED;
      record.expiredAt = t;
      record.history.push({ state: RESERVATION_STATES.EXPIRED, at: t });
      saveRecord(record);
    }
    return rows.length;
  };

  const activeAmount = (agentId) => {
    let sum = 0n;
    for (const row of stmtActiveAgent.all(agentId)) sum += BigInt(row.amount);
    return sum;
  };

  const settledAmount = (agentId, dayKey) => {
    let sum = 0n;
    for (const row of stmtSettledDay.all(agentId, dayKey)) {
      sum += BigInt(row.settled_amount ?? row.amount);
    }
    return sum;
  };

  const findLiveByRequest = (agentId, idempotencyKey) => {
    const row = stmtLiveByIdem.get(agentId, idempotencyKey);
    return row ? parseRecord(row.record_json) : null;
  };

  const failRecord = (record, t, reason) => {
    record.state = RESERVATION_STATES.FAILED;
    record.failedAt = t;
    if (reason) record.failReason = reason;
    record.history.push({ state: RESERVATION_STATES.FAILED, at: t });
    saveRecord(record);
    return { ok: true, state: RESERVATION_STATES.FAILED };
  };

  const ledger = {
    backend: 'sqlite',
    file: resolved,

    async pending(agentId, opts = {}) {
      const t = opts?.now ?? nowMs();
      return runTx(() => {
        pruneInternal(t);
        return activeAmount(agentId).toString();
      });
    },

    async spent(agentId, at) {
      const t = typeof at === 'object' && at !== null
        ? (at.now ?? nowMs())
        : (at !== undefined ? Number(at) : nowMs());
      return runTx(() => {
        pruneInternal(t);
        return settledAmount(agentId, utcDayKey(t)).toString();
      });
    },

    async reserve(agentId, amount, opts = {}) {
      const t = opts.now ?? nowMs();
      return runTx(() => {
        pruneInternal(t);
        const amountStr = atomicAmount(amount, 'reservation amount').toString();
        const idempotencyRaw = opts.idempotencyKey;
        const idempotencyKey = idempotencyRaw != null && String(idempotencyRaw).length > 0
          ? String(idempotencyRaw)
          : null;
        const requestId = opts.requestId != null && String(opts.requestId).length > 0
          ? String(opts.requestId)
          : null;

        if (idempotencyKey) {
          const existing = findLiveByRequest(agentId, idempotencyKey);
          if (existing) {
            return {
              reserved: false,
              duplicate: true,
              reservationId: existing.id,
              state: existing.state,
              reason: `duplicate idempotency key "${idempotencyKey}" already ${existing.state} (reservation ${existing.id})`
            };
          }
        }

        const a = BigInt(amountStr);
        const max = BigInt(String(opts.maxDaily ?? 0));
        const base = BigInt(String(opts.spentToday ?? '0'));
        const settled = settledAmount(agentId, utcDayKey(t));
        const held = activeAmount(agentId);
        if (max > 0n && base + settled + held + a > max) {
          return {
            reserved: false,
            reason: `daily cap: ${base + settled + held + a} > maxDaily ${max} (settled + in-flight reservations counted)`
          };
        }

        const id = opts.reservationId != null ? String(opts.reservationId) : `rsv_${crypto.randomUUID()}`;
        if (getRaw(id)) {
          return { reserved: false, reason: `reservation id collision: ${id}` };
        }
        const record = {
          id,
          agentId,
          amount: amountStr,
          state: RESERVATION_STATES.RESERVED,
          createdAt: t,
          expiresAt: t + (opts.ttlMs != null ? Number(opts.ttlMs) : ttlMs),
          idempotencyKey,
          requestId,
          dayKey: utcDayKey(t),
          history: [
            { state: RESERVATION_STATES.CREATED, at: t },
            { state: RESERVATION_STATES.RESERVED, at: t }
          ]
        };
        insertRecord(record);
        return { reserved: true, reservationId: id, state: RESERVATION_STATES.RESERVED, duplicate: false };
      });
    },

    async markPending(reservationId, opts = {}) {
      const t = opts.now ?? nowMs();
      return runTx(() => {
        pruneInternal(t);
        const record = getRaw(reservationId);
        if (!record) return { ok: false, reason: 'unknown reservation' };
        if (record.state === RESERVATION_STATES.PENDING) {
          return { ok: true, state: RESERVATION_STATES.PENDING, duplicate: true };
        }
        if (record.state !== RESERVATION_STATES.RESERVED) {
          return { ok: false, state: record.state, reason: `cannot transition ${record.state} -> PENDING` };
        }
        record.state = RESERVATION_STATES.PENDING;
        record.pendingAt = t;
        record.history.push({ state: RESERVATION_STATES.PENDING, at: t });
        saveRecord(record);
        return { ok: true, state: RESERVATION_STATES.PENDING };
      });
    },

    async settle(reservationId, opts = {}) {
      const t = opts.now ?? nowMs();
      return runTx(() => {
        pruneInternal(t);
        const record = getRaw(reservationId);
        if (!record) return { ok: false, reason: 'unknown reservation' };
        if (record.state === RESERVATION_STATES.SETTLED) {
          return { ok: true, state: RESERVATION_STATES.SETTLED, duplicate: true, amount: record.settledAmount ?? record.amount };
        }
        if (!ACTIVE_RESERVATION_STATES.has(record.state)) {
          return { ok: false, state: record.state, reason: `cannot settle ${record.state}` };
        }
        let actual = record.amount;
        if (opts.amount !== undefined) {
          actual = atomicAmount(opts.amount, 'settle amount').toString();
          if (BigInt(actual) > BigInt(record.amount)) {
            return { ok: false, state: record.state, reason: 'settle amount exceeds reserved amount' };
          }
        }
        record.state = RESERVATION_STATES.SETTLED;
        record.settledAt = t;
        record.settledDay = utcDayKey(t);
        record.settledAmount = actual;
        record.history.push({ state: RESERVATION_STATES.SETTLED, at: t });
        saveRecord(record);
        return { ok: true, state: RESERVATION_STATES.SETTLED, amount: actual };
      });
    },

    async fail(reservationId, opts = {}) {
      const t = opts.now ?? nowMs();
      return runTx(() => {
        pruneInternal(t);
        const record = getRaw(reservationId);
        if (!record) return { ok: false, reason: 'unknown reservation' };
        if (record.state === RESERVATION_STATES.FAILED) {
          return { ok: true, state: RESERVATION_STATES.FAILED, duplicate: true };
        }
        if (!ACTIVE_RESERVATION_STATES.has(record.state)) {
          return { ok: false, state: record.state, reason: `cannot fail ${record.state}` };
        }
        return failRecord(record, t, opts.reason);
      });
    },

    async expireStale(opts = {}) {
      const t = opts.now ?? nowMs();
      return runTx(() => {
        const expired = pruneInternal(t);
        return { expired, now: t };
      });
    },

    async get(reservationId) {
      const t = nowMs();
      return runTx(() => {
        pruneInternal(t);
        const record = getRaw(reservationId);
        return record ? cloneRecord(record) : null;
      });
    },

    async lookup(agentId, idempotencyKey) {
      if (idempotencyKey == null || String(idempotencyKey).length === 0) return null;
      const t = nowMs();
      return runTx(() => {
        pruneInternal(t);
        const record = findLiveByRequest(agentId, String(idempotencyKey));
        return record ? cloneRecord(record) : null;
      });
    },

    async list(agentId) {
      const t = nowMs();
      return runTx(() => {
        pruneInternal(t);
        return stmtListAgent.all(agentId).map((row) => cloneRecord(parseRecord(row.record_json)));
      });
    },

    // Legacy compatibility: release(reservationId) or release(agentId, amount).
    async release(agentIdOrId, amount) {
      const t = nowMs();
      return runTx(() => {
        pruneInternal(t);
        const byId = getRaw(agentIdOrId);
        if (byId) {
          if (ACTIVE_RESERVATION_STATES.has(byId.state)) return failRecord(byId, t, 'released');
          return { ok: false, state: byId.state, reason: `cannot release ${byId.state}` };
        }
        const live = stmtActiveAgentRecords.all(agentIdOrId)
          .map((row) => parseRecord(row.record_json))
          .filter((r) => ACTIVE_RESERVATION_STATES.has(r.state));
        const target = amount !== undefined
          ? live.find((r) => BigInt(r.amount) === BigInt(String(amount)))
          : live[0];
        if (!target) return { ok: false, reason: 'no matching active reservation' };
        return failRecord(target, t, 'released');
      });
    },

    close() {
      try { db.close(); } catch { /* already closed */ }
    }
  };

  return ledger;
}

/**
 * D6: single-use nonce registry backing verifySnapshot() replay protection.
 *
 * A signed authorization snapshot is self-contained evidence, so anyone who
 * observes one can replay it until the VERIFIER records it. This registry is
 * that record: `consume(nonce, expiresAt)` is atomic (check-and-set inside one
 * event-loop turn) and returns false on replay. Entries expire with the
 * snapshot's own `expiresAt`.
 *
 * The default implementation is per-process; a multi-instance verifier must
 * inject a shared (e.g. Redis-backed) store exposing the same
 * `{ consume, has }` shape.
 *
 * @param {object} [options]
 * @param {number} [options.ttlMs=300000] fallback lifetime when `expiresAt`
 *   is absent or already past.
 */
export function createInMemoryNonceRegistry({ ttlMs = 300_000 } = {}) {
  const seen = new Map(); // nonce -> expiresAt (ms)

  const prune = (now) => {
    for (const [nonce, exp] of seen) if (exp <= now) seen.delete(nonce);
  };

  return {
    async consume(nonce, expiresAt) {
      const now = Date.now();
      prune(now);
      if (seen.has(String(nonce))) return false;
      const exp = typeof expiresAt === 'number' && expiresAt > now ? expiresAt : now + ttlMs;
      seen.set(String(nonce), exp);
      return true;
    },
    async has(nonce) {
      prune(Date.now());
      return seen.has(String(nonce));
    },
  };
}

function normalizeAllowlist(value) {
  if (value === undefined || value === null) {
    return { state: 'unconfigured', values: null };
  }
  const list = Array.isArray(value) ? value : [value];
  if (list.length === 0) {
    return { state: 'deny-all', values: new Set() };
  }
  const normalized = list.map((v) => String(v).trim().toLowerCase());
  if (normalized.some((v) => v === '*')) {
    return { state: 'open', values: null };
  }
  return { state: 'allowlist', values: new Set(normalized) };
}

/**
 * P1-3: recipient / asset / chain scoping with four explicit states:
 *   unconfigured — field absent; allowed only in legacy mode. In production
 *                  (or requireScoping:true) it is fail-closed denied.
 *   deny-all     — explicitly []: denied (fail-closed).
 *   open         — explicitly ['*']: allowed (owner opted in explicitly).
 *   allowlist    — explicit entries: must match one of them.
 *
 * `policyScoped` is true whenever any dimension is configured (deny-all,
 * open or allowlist).
 */
function checkScoping(config, { payTo, asset, chain }, { requireScoping = false } = {}) {
  const recipients = normalizeAllowlist(config.allowedRecipients);
  const assets = normalizeAllowlist(config.allowedAssets);
  const chains = normalizeAllowlist(config.allowedChains);
  const scoped = [recipients, assets, chains].some((d) => d.state !== 'unconfigured');
  const dimensions = [
    { label: 'allowedRecipients', dimension: recipients, value: payTo.trim().toLowerCase(), display: payTo },
    { label: 'allowedAssets', dimension: assets, value: asset.trim().toLowerCase(), display: asset },
    { label: 'allowedChains', dimension: chains, value: String(chain ?? '').trim().toLowerCase(), display: chain ?? '(none)' }
  ];
  for (const { label, dimension, value, display } of dimensions) {
    if (dimension.state === 'open') continue;
    if (dimension.state === 'deny-all') {
      return { denied: true, scoped, reason: `${label} is explicitly empty (deny-all, fail-closed)` };
    }
    if (dimension.state === 'unconfigured') {
      if (requireScoping) {
        return { denied: true, scoped, reason: `${label} is not configured (fail-closed)` };
      }
      continue;
    }
    if (!dimension.values.has(value)) {
      return { denied: true, scoped, reason: `${display} is not in ${label} (fail-closed)` };
    }
  }
  return { denied: false, scoped };
}

function canonicalize(obj) {
  // Deterministic JSON: stable key order → the signed preimage is reproducible
  // across processes and verifiable without our JSON implementation quirks.
  // undefined-valued keys are omitted (standard JSON semantics), so
  // `signature` never leaks into signed preimages.
  if (obj === null || typeof obj !== 'object') return JSON.stringify(obj);
  if (Array.isArray(obj)) return `[${obj.map(canonicalize).join(',')}]`;
  const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(obj[k])}`).join(',')}}`;
}

// ─── P0-2: bind an authorization snapshot to the actual settlement ────────
//
// A signed snapshot only proves "the guardrail allowed THIS payment at some
// point". It says nothing about the settlement request a resource server or
// relayer actually executes. These helpers compare every security-relevant
// field before money can move; any mismatch is fail-closed.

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

function compareBindingFields(snapshot, candidate) {
  const errors = [];
  try {
    const expected = atomicAmount(snapshot.amount, 'snapshot.amount');
    const actual = atomicAmount(candidate.amount, 'amount');
    if (actual !== expected) {
      errors.push(`amount "${candidate.amount}" does not match snapshot.amount "${snapshot.amount}"`);
    }
  } catch (err) {
    errors.push(`amount invalid: ${err.message}`);
  }
  if (candidate.asset !== snapshot.asset) {
    errors.push(`asset "${candidate.asset}" does not match snapshot.asset "${snapshot.asset}"`);
  }
  if (candidate.payTo !== snapshot.payTo) {
    errors.push(`payTo "${candidate.payTo}" does not match snapshot.payTo "${snapshot.payTo}"`);
  }
  if ((candidate.chain ?? null) !== (snapshot.chain ?? null)) {
    errors.push(`chain "${candidate.chain ?? null}" does not match snapshot.chain "${snapshot.chain ?? null}"`);
  }
  if ((candidate.purpose ?? null) !== (snapshot.purpose ?? null)) {
    errors.push(`purpose "${candidate.purpose ?? null}" does not match snapshot.purpose "${snapshot.purpose ?? null}"`);
  }
  if ((candidate.requestId ?? null) !== (snapshot.requestId ?? null)) {
    errors.push(`requestId "${candidate.requestId ?? null}" does not match snapshot.requestId "${snapshot.requestId ?? null}"`);
  }
  return errors;
}

function settlementBindingErrors(snapshot, settlement) {
  const errors = compareBindingFields(snapshot, settlement);
  if (settlement.agentId !== snapshot.agentId) {
    errors.push(`agentId "${settlement.agentId}" does not match snapshot.agentId "${snapshot.agentId}"`);
  }
  if (settlement.nonce !== snapshot.nonce) {
    errors.push(`nonce "${settlement.nonce}" does not match snapshot.nonce "${snapshot.nonce}"`);
  }
  if (settlement.expiresAt !== undefined && Number(settlement.expiresAt) !== Number(snapshot.expiresAt)) {
    errors.push(`expiresAt "${settlement.expiresAt}" does not match snapshot.expiresAt "${snapshot.expiresAt}"`);
  }
  return errors;
}

/**
 * Create an x402 payment guardrail.
 *
 * @param {object} options
 * @param {string} options.agentId agent whose spending is being gated
 * @param {object|function} options.policy spend config
 *   ({ type:'limit', maxPerTx, maxDaily, tierThresholds }) or an async
 *   `getPolicy(agentId)` provider for dynamic policy lookups.
 * @param {function} [options.spentToday] async/async-safe `() => string|number`
 *   returning the amount already spent today (defaults to 0).
 * @param {object} [options.spendLedger] atomic daily-cap reservation ledger
 *   ({ pending, reserve, release }, see createInMemorySpendLedger). Defaults to
 *   a per-process in-memory ledger; inject a shared one for multi-instance.
 * @param {function} options.sign `async (preimageString) => signature`
 *   signer-agnostic: session key, PQC op key, remote signer, KMS…
 * @param {number} [options.snapshotTtlMs=300000] snapshot validity (5 min).
 * @returns {{ evaluatePayment: Function, agentId: string }}
 */
export function createX402Guardrail(options = {}) {
  const { agentId, policy, spentToday, sign, snapshotTtlMs = 300_000, spendLedger, now, requireScoping } = options;
  const clock = typeof now === 'function' ? now : () => Date.now();
  const ledger = spendLedger || createInMemorySpendLedger({ ttlMs: snapshotTtlMs, now: clock });
  const failClosedScoping = requireScoping !== undefined
    ? requireScoping === true
    : process.env.NODE_ENV === 'production';
  if (!agentId || typeof agentId !== 'string') {
    throw new TypeError('agentId is required');
  }
  if (typeof sign !== 'function') {
    throw new TypeError('sign(preimage) callback is required — a guardrail that cannot sign cannot produce evidence');
  }

  async function resolvePolicy() {
    const p = typeof policy === 'function' ? await policy(agentId) : policy;
    if (!p || typeof p !== 'object') {
      // fail-closed: no policy = no autonomous spending
      return { type: 'require-approval' };
    }
    return p;
  }

  /**
   * Evaluate a prospective x402 payment.
   * @param {object} payment
   * @param {string|number|bigint} payment.amount smallest-unit amount
   * @param {string} payment.payTo recipient
   * @param {string} payment.asset asset identifier (e.g. 'USDC', 'ETH')
   * @param {string} [payment.chain] chain/network identifier
   * @param {string} [payment.purpose] free-text purpose for the audit trail
   * @param {string} [payment.requestId] caller correlation id (x402 request)
   * @param {string} [payment.idempotencyKey] retry key; duplicates are rejected
   *   without a second hold/authorization (retry after FAILED/EXPIRED is allowed)
   * @returns {Promise<object>} { decision, tier?, reason?, snapshot?, signature?, reservationId? }
   */
  async function evaluatePayment(payment) {
    if (!payment || typeof payment !== 'object') {
      return { decision: DECISIONS.DENY, reason: 'malformed payment (fail-closed)' };
    }
    const { amount, payTo, asset, chain, purpose, requestId, idempotencyKey } = payment;
    const retryKey = idempotencyKey != null && String(idempotencyKey).length > 0
      ? String(idempotencyKey)
      : null;
    if (payTo == null || typeof payTo !== 'string' || payTo.length === 0) {
      return { decision: DECISIONS.DENY, reason: 'payTo required — unaddressed value transfer cannot be authorized' };
    }
    if (asset == null || typeof asset !== 'string' || asset.length === 0) {
      return { decision: DECISIONS.DENY, reason: 'asset required' };
    }

    const spendConfig = await resolvePolicy();

    // P0-3: scope the payment to the recipients / assets / chains the human
    // allowed. A configured list (even empty) is enforced fail-closed.
    const scoping = checkScoping(spendConfig, { payTo, asset, chain }, { requireScoping: failClosedScoping });
    if (scoping.denied) {
      return { decision: DECISIONS.DENY, reason: scoping.reason, policyScoped: scoping.scoped };
    }

    // P0-3: identify a retried transaction BEFORE the cap verdict. A duplicate
    // idempotencyKey must be reported as such even when the original hold
    // already fills the daily cap (and must never reserve a second hold or
    // issue a second authorization).
    if (retryKey && typeof ledger.lookup === 'function') {
      let existing;
      try {
        existing = await ledger.lookup(agentId, retryKey);
      } catch (err) {
        return { decision: DECISIONS.DENY, reason: `spend ledger unavailable: ${err.message} (fail-closed)` };
      }
      if (existing) {
        return {
          decision: DECISIONS.DENY,
          reason: `duplicate idempotency key "${retryKey}" already ${existing.state} (reservation ${existing.id})`,
          duplicate: true,
          reservationId: existing.id,
          reservationState: existing.state
        };
      }
    }

    let spent = '0';
    if (typeof spentToday === 'function') {
      spent = await spentToday(agentId);
    }

    // P0-3: the ledger's own settled total for the current UTC day is
    // authoritative alongside any caller-supplied spentToday (fail-safe: both
    // are counted, so a stale/lost caller total cannot widen the cap).
    let ledgerSettled = '0';
    try {
      if (typeof ledger.spent === 'function') ledgerSettled = await ledger.spent(agentId, clock());
    } catch (err) {
      return { decision: DECISIONS.DENY, reason: `spend ledger unavailable: ${err.message} (fail-closed)` };
    }

    // P0-4: in-flight reservations count as already spent, so concurrent
    // evaluations cannot collectively exceed maxDaily (check-then-act fix).
    let pending = '0';
    try {
      if (typeof ledger.pending === 'function') pending = await ledger.pending(agentId, { now: clock() });
    } catch (err) {
      return { decision: DECISIONS.DENY, reason: `spend ledger unavailable: ${err.message} (fail-closed)` };
    }
    let totalSpent;
    try {
      totalSpent = (
        BigInt(String(spent ?? 0))
        + BigInt(String(ledgerSettled ?? 0))
        + BigInt(String(pending ?? 0))
      ).toString();
    } catch {
      return { decision: DECISIONS.DENY, reason: 'invalid spend totals (fail-closed)' };
    }

    const verdict = checkSpendAllowedTiered(spendConfig, { amount, spentToday: totalSpent });

    if (!verdict.allowed && verdict.requiresApproval) {
      return {
        decision: DECISIONS.APPROVAL_REQUIRED,
        tier: verdict.tier,
        reason: verdict.reason || 'requires human approval'
      };
    }
    if (!verdict.allowed) {
      return { decision: DECISIONS.DENY, tier: verdict.tier, reason: verdict.reason || 'policy denies this spend' };
    }
    if (verdict.tier === TIER_MODES.MEDIUM_TIMELOCK) {
      // Medium tier: permitted in principle, but not executable until the
      // timelock window elapses (and revocable by the human meanwhile).
      return {
        decision: DECISIONS.HOLD,
        tier: verdict.tier,
        reason: 'time-locked: revocable window before execution',
        revocable: true,
        scheduledAt: verdict.scheduledAt,
        timelockMs: verdict.timelockMs
      };
    }

    // P0-4: atomically reserve the amount against the daily cap BEFORE
    // producing evidence. A denied reservation means another (concurrent)
    // evaluation already consumed the headroom — fail closed.
    let reservation = null;
    let reservationId = null;
    if (spendConfig.type === 'limit') {
      try {
        reservation = await ledger.reserve(agentId, amount, {
          maxDaily: spendConfig.maxDaily,
          spentToday: spent,
          idempotencyKey: retryKey,
          requestId: requestId ?? null,
          ttlMs: snapshotTtlMs,
          now: clock(),
        });
      } catch (err) {
        return { decision: DECISIONS.DENY, reason: `spend reservation failed: ${err.message} (fail-closed)` };
      }
      if (!reservation || reservation.reserved === false) {
        const denied = {
          decision: DECISIONS.DENY,
          tier: verdict.tier,
          reason: reservation?.reason || 'daily-cap reservation denied (fail-closed)',
        };
        if (reservation?.duplicate) {
          denied.duplicate = true;
          denied.reservationId = reservation.reservationId ?? null;
          denied.reservationState = reservation.state ?? null;
        }
        return denied;
      }
      reservationId = reservation.reservationId ?? null;
    }

    // Small-auto (or unlimited): build the signed authorization snapshot.
    // The snapshot is SELF-CONTAINED evidence: signature embedded as a field
    // (excluded from the signed preimage), while also returned at top level
    // for callers that prefer the pair form.
    const at = clock();
    const snapshot = {
      v: GUARDRAIL_VERSION,
      kind: 'x402.payment.authorization',
      agentId,
      amount: String(amount),
      asset,
      payTo,
      chain: chain ?? null,
      purpose: purpose ?? null,
      requestId: requestId ?? null,
      tier: verdict.tier,
      decision: DECISIONS.ALLOW,
      policyScoped: scoping.scoped,
      nonce: crypto.randomUUID(),
      at,
      expiresAt: at + snapshotTtlMs
    };
    const preimage = canonicalize({ ...snapshot, signature: undefined });
    let signature;
    try {
      signature = await sign(preimage);
    } catch (err) {
      // Evidence production failed — mark the reservation FAILED and give the
      // daily headroom back. Legacy minimal ledgers without fail() still get
      // the old release(agentId, amount) call.
      if (reservation?.reserved) {
        try {
          if (reservationId && typeof ledger.fail === 'function') {
            await ledger.fail(reservationId, { reason: 'evidence signing failed', now: clock() });
          } else if (typeof ledger.release === 'function') {
            await ledger.release(agentId, amount);
          }
        } catch { /* expiration will reclaim it */ }
      }
      throw err;
    }
    snapshot.signature = signature;

    return {
      decision: DECISIONS.ALLOW,
      tier: verdict.tier,
      snapshot,
      signature,
      snapshotPreimage: preimage,
      reservationId,
      reservationState: reservation?.state ?? null
    };
  }

  function requireLedgerMethod(name) {
    if (typeof ledger[name] !== 'function') {
      throw new TypeError(`spend ledger does not implement ${name}()`);
    }
    return (...args) => ledger[name](...args);
  }

  async function markPending(reservationId, opts = {}) {
    return requireLedgerMethod('markPending')(reservationId, { now: clock(), ...opts });
  }

  async function settle(reservationId, opts = {}) {
    return requireLedgerMethod('settle')(reservationId, { now: clock(), ...opts });
  }

  async function fail(reservationId, opts = {}) {
    return requireLedgerMethod('fail')(reservationId, { now: clock(), ...opts });
  }

  async function expireStale(nowOverride) {
    return requireLedgerMethod('expireStale')({
      now: nowOverride !== undefined ? nowOverride : clock()
    });
  }

  async function getReservation(reservationId) {
    return requireLedgerMethod('get')(reservationId);
  }

  return { agentId, evaluatePayment, markPending, settle, fail, expireStale, getReservation };
}

/**
 * Convenience wrapper for fetch-style x402 clients: evaluate first, and only
 * attach the signed snapshot to the payment when the guardrail allows it.
 *
 * @param {object} guardrail createX402Guardrail() output
 * @param {Function} doPayment `(payment) => Promise<response>` — performs the
 *   actual x402 payment once authorized.
 * @returns {Function} `(payment) => Promise<{ response?, evaluation? }>`
 */
export function withGuardrail(guardrail, doPayment) {
  if (typeof doPayment !== 'function') {
    throw new TypeError('doPayment(payment) callback is required');
  }
  return async function guardedPayment(payment) {
    const evaluation = await guardrail.evaluatePayment(payment);
    if (evaluation.decision !== DECISIONS.ALLOW) {
      return { allowed: false, evaluation };
    }
    const reservationId = evaluation.reservationId ?? null;

    // P0-2: the payment object can be mutated while evaluatePayment() awaits
    // an async signer. Re-check it against the authorized snapshot before it
    // is handed to doPayment — a mismatch must never reach settlement.
    const mismatches = compareBindingFields(evaluation.snapshot, payment ?? {});
    if (mismatches.length > 0) {
      if (reservationId && typeof guardrail.fail === 'function') {
        try { await guardrail.fail(reservationId, { reason: 'payment mutated before execution' }); } catch { /* best effort */ }
      }
      return {
        allowed: false,
        evaluation,
        reason: `payment does not match authorization snapshot: ${mismatches.join('; ')} (fail-closed)`
      };
    }

    // P0-3: RESERVED -> PENDING before execution; a reservation that cannot
    // transition (expired/unknown) must not proceed.
    if (reservationId && typeof guardrail.markPending === 'function') {
      const pendingResult = await guardrail.markPending(reservationId);
      if (!pendingResult || pendingResult.ok !== true) {
        return {
          allowed: false,
          evaluation,
          reason: `reservation cannot enter PENDING: ${pendingResult?.reason ?? pendingResult?.state ?? 'unknown'}`
        };
      }
    }

    let response;
    try {
      response = await doPayment({ ...payment, authorization: evaluation.snapshot, signature: evaluation.signature });
    } catch (err) {
      if (reservationId && typeof guardrail.fail === 'function') {
        try { await guardrail.fail(reservationId, { reason: 'payment execution failed' }); } catch { /* best effort */ }
      }
      throw err;
    }

    // Settlement confirmation: only now does the hold become spent.
    let settlement = null;
    if (reservationId && typeof guardrail.settle === 'function') {
      try {
        settlement = await guardrail.settle(reservationId);
      } catch (err) {
        settlement = { ok: false, reason: err.message };
      }
      if (!settlement || settlement.ok !== true) {
        return {
          allowed: false,
          evaluation,
          response,
          reason: `settlement confirmation failed: ${settlement?.reason ?? settlement?.state ?? 'unknown'}`
        };
      }
    }
    return { allowed: true, evaluation, response, settlement };
  };
}

/**
 * D6: verify a signed x402 authorization snapshot (verifier side).
 *
 * evaluatePayment() proves "this agent was allowed to pay"; this is the
 * counterpart a resource server / audit chain runs before HONOURING the
 * snapshot. Fail-closed checks, in order:
 *   1. shape, decision === allow, signature present
 *   2. not expired (`expiresAt > now`)
 *   3. signature covers the canonical preimage (incl. amount/payTo/expiresAt)
 *   4. the nonce has never been consumed → replay denied
 *
 * Signature verification is verifier-supplied (`verify(preimage, signature)`),
 * mirroring the signer-agnostic design (HMAC, PQC op key, secp256k1, KMS…).
 * Nonce consumption happens AFTER the signature check so an attacker cannot
 * burn a legitimate nonce with a forged snapshot (DoS).
 *
 * @param {object} snapshot snapshot returned by evaluatePayment()
 * @param {object} options
 * @param {function} options.verify `async (preimageString, signature) => boolean`
 * @param {object} [options.nonceRegistry] `{ consume, has }` store — REQUIRED
 *   unless `consumeNonce: false`; an absent registry fails closed
 * @param {boolean} [options.consumeNonce=true] consume the nonce (replay-proof)
 *   or only validate (audit re-validation of the same evidence)
 * @param {number} [options.now=Date.now()] injectable clock
 * @returns {Promise<{valid: boolean, reason?: string, snapshot?: object, preimage?: string}>}
 */
export async function verifySnapshot(snapshot, options = {}) {
  const { verify, nonceRegistry, consumeNonce = true, now = Date.now() } = options;
  if (typeof verify !== 'function') {
    throw new TypeError('verify(preimage, signature) callback is required');
  }
  if (!snapshot || typeof snapshot !== 'object' || Array.isArray(snapshot)) {
    return { valid: false, reason: 'malformed snapshot' };
  }
  if (snapshot.decision !== DECISIONS.ALLOW) {
    return { valid: false, reason: `snapshot decision is ${snapshot.decision ?? '(none)'}, not allow` };
  }
  if (typeof snapshot.signature !== 'string' || snapshot.signature.length === 0) {
    return { valid: false, reason: 'snapshot signature missing' };
  }
  if (typeof snapshot.expiresAt !== 'number' || snapshot.expiresAt <= now) {
    return { valid: false, reason: 'snapshot expired (fail-closed)' };
  }

  const preimage = canonicalize({ ...snapshot, signature: undefined });
  let ok;
  try {
    ok = await verify(preimage, snapshot.signature);
  } catch (err) {
    return { valid: false, reason: `signature verification error: ${err.message} (fail-closed)` };
  }
  if (!ok) return { valid: false, reason: 'invalid snapshot signature' };

  if (consumeNonce) {
    if (typeof snapshot.nonce !== 'string' || snapshot.nonce.length === 0) {
      return { valid: false, reason: 'snapshot nonce missing (replay protection)' };
    }
    if (!nonceRegistry || typeof nonceRegistry.consume !== 'function') {
      return { valid: false, reason: 'nonce registry required for replay protection (fail-closed)' };
    }
    let fresh;
    try {
      fresh = await nonceRegistry.consume(snapshot.nonce, snapshot.expiresAt);
    } catch (err) {
      return { valid: false, reason: `nonce registry error: ${err.message} (fail-closed)` };
    }
    if (!fresh) {
      return { valid: false, reason: `snapshot nonce ${snapshot.nonce} already consumed (replay denied)` };
    }
  }

  return { valid: true, snapshot, preimage };
}

/**
 * P0-2: verify that an actual settlement request matches the signed x402
 * authorization snapshot, field by field.
 *
 * This is the entry a resource server / relayer / audit chain must call before
 * honouring a snapshot. It checks:
 *   - snapshot validity (decision, expiry, signature) WITHOUT consuming the
 *     nonce first, so a malformed settlement cannot burn a legitimate nonce;
 *   - every settlement field bound to the authorization (agentId, amount,
 *     asset, payTo, chain, purpose, requestId, nonce, optional expiresAt);
 *   - replay protection via the nonce registry, consumed only AFTER all field
 *     checks pass.
 *
 * Fail-closed: any missing or mismatched field returns {valid:false, reason}.
 *
 * @param {object} snapshot snapshot returned by evaluatePayment()
 * @param {object} settlement actual settlement request fields
 * @param {object} options
 * @param {function} options.verify `async (preimageString, signature) => boolean`
 * @param {object} [options.nonceRegistry] `{ consume, has }` shared replay store
 * @param {boolean} [options.consumeNonce=true] consume the nonce on success
 * @param {number} [options.now=Date.now()] injectable clock
 * @returns {Promise<{valid:boolean, reason?:string, snapshot?:object, preimage?:string, settlement?:object}>}
 */
export async function verifySettlement(snapshot, settlement, options = {}) {
  const { verify, nonceRegistry, consumeNonce = true, now = Date.now() } = options;
  if (typeof verify !== 'function') {
    throw new TypeError('verify(preimage, signature) callback is required');
  }
  if (!settlement || typeof settlement !== 'object' || Array.isArray(settlement)) {
    return { valid: false, reason: 'malformed settlement' };
  }

  // Validate snapshot signature/expiry/decision without consuming the nonce.
  const snapshotResult = await verifySnapshot(snapshot, {
    verify,
    nonceRegistry,
    consumeNonce: false,
    now
  });
  if (!snapshotResult.valid) {
    return { valid: false, reason: `snapshot invalid: ${snapshotResult.reason}` };
  }

  const mismatches = settlementBindingErrors(snapshot, settlement);
  if (mismatches.length > 0) {
    return {
      valid: false,
      reason: `settlement does not match authorization snapshot: ${mismatches.join('; ')}`
    };
  }

  if (consumeNonce) {
    if (typeof nonceRegistry !== 'object' || nonceRegistry === null || typeof nonceRegistry.consume !== 'function') {
      return { valid: false, reason: 'nonce registry required for replay protection (fail-closed)' };
    }
    let fresh;
    try {
      fresh = await nonceRegistry.consume(snapshot.nonce, snapshot.expiresAt);
    } catch (err) {
      return { valid: false, reason: `nonce registry error: ${err.message} (fail-closed)` };
    }
    if (!fresh) {
      return { valid: false, reason: `snapshot nonce ${snapshot.nonce} already consumed (replay denied)` };
    }
  }

  return { valid: true, snapshot, settlement, preimage: snapshotResult.preimage };
}

export { createRedisSpendLedger } from './redis-ledger.js';
import { createRedisSpendLedger } from './redis-ledger.js';

export default {
  GUARDRAIL_VERSION,
  DECISIONS,
  RESERVATION_STATES,
  createX402Guardrail,
  createInMemorySpendLedger,
  createFileSpendLedger,
  createSqliteSpendLedger,
  createRedisSpendLedger,
  createInMemoryNonceRegistry,
  verifySnapshot,
  verifySettlement,
  withGuardrail
};
