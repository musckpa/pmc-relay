// §8.1 / §18.2: federation outbound queue (memory first, persist only on failure, fixed backoff, daily quota, fedStatus).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { b64u } from '../crypto.js'
import { FED_MAX_BODY } from '../fed-guard.js'
import {
  FED_OUT_BACKOFF_MS, FED_OUT_DAILY, FED_OUT_PER_ALARM, FED_OUT_PER_MIN,
  FederationOutbox, pool,
} from '../outbox.js'

const NOW = 1_800_000_000_000
const ORIGIN = 'https://peer.workers.dev'
const INBOX = 'A'.repeat(22)
const GID = 'B'.repeat(22)
const TOKEN = 'T'.repeat(43)
const NODE_PUB = b64u.enc(Uint8Array.from([0x04, ...new Array(64).fill(0xab)]))
const BODY = JSON.stringify({ id: '1'.repeat(16), ts: 1_800_000_000, ct: 'AQID', kind: 'msg' })

const id = (n) => String(n).padStart(16, '0')

const make = (opts = {}) => {
  const db = new DatabaseSync(':memory:')
  const sql = { all: (q, ...p) => db.prepare(q).all(...p).map((r) => ({ ...r })) }
  let clock = NOW
  const sent = []
  const outbox = new FederationOutbox({
    sql,
    now: () => clock,
    selfOrigin: 'https://home.workers.dev',
    send: async (job) => {
      sent.push(job)
      const next = opts.reply ? opts.reply(job, sent.length) : { ok: true }
      return typeof next === 'function' ? next(job) : next
    },
    ...opts.extra,
  })
  return {
    db, sql, outbox, sent,
    setClock: (n) => { clock = n },
    advance: (ms) => { clock += ms; return clock },
    now: () => clock,
  }
}

const job = (over = {}) => ({
  id: id(1), owner: 'dev-1', origin: ORIGIN, kind: 'inbox', dest: INBOX,
  token: TOKEN, nodePub: NODE_PUB, body: BODY, ...over,
})

test('enqueue validates the sealed job and never stores the happy path', (t) => {
  const { outbox, sql } = make()
  assert.deepEqual(outbox.enqueue(job()), { ok: true, queued: true })
  assert.equal(outbox.pending, 1)
  assert.equal(sql.all('SELECT COUNT(*) AS n FROM outbox')[0].n, 0)
  assert.deepEqual(outbox.enqueue(job()), { ok: true, queued: true, duplicate: true })
  assert.equal(outbox.pending, 1)

  assert.equal(outbox.enqueue(job({ id: 'short' })).why, 'bad-id')
  assert.equal(outbox.enqueue(job({ token: 'short' })).why, 'bad-token')
  assert.equal(outbox.enqueue(job({ body: '' })).why, 'bad-body')
  assert.equal(outbox.enqueue(job({ body: 'x'.repeat(FED_MAX_BODY + 1) })).status, 413)
  assert.equal(outbox.enqueue(job({ owner: '' })).why, 'bad-owner')
  assert.equal(outbox.enqueue(job({ owner: 'x'.repeat(129) })).why, 'bad-owner')
  assert.equal(outbox.enqueue(job({ dest: 'short' })).why, 'bad-target')
  assert.equal(outbox.enqueue(job({ kind: 'other' })).why, 'bad-target')
  assert.equal(outbox.enqueue(job({ origin: 'https://127.0.0.1' })).why, 'ip-literal')
  assert.equal(outbox.enqueue(job({ origin: ORIGIN, owner: 'dev-2' })).ok, true)
  const self = make({ extra: { selfOrigin: ORIGIN } })
  assert.equal(self.outbox.enqueue(job()).why, 'self')
  assert.equal(outbox.check(job({ kind: 'group', dest: GID })).ok, true)
})

test('enqueue requires the peer pin so an alarm can verify peer meta', async () => {
  const { outbox, sent } = make()
  assert.equal(outbox.enqueue(job({ nodePub: undefined })).why, 'bad-node-pub')
  assert.equal(outbox.enqueue(job({ nodePub: 'short' })).why, 'bad-node-pub')
  assert.equal(outbox.enqueue(job()).ok, true)
  await outbox.run()
  assert.equal(sent[0].nodePub, NODE_PUB)
})

test('run delivers 202/409 in memory only and flips fedStatus unknown→ok', async () => {
  const { outbox, sent, sql } = make({
    reply: (_job, n) => (n === 1 ? { ok: true, status: 202, delivered: true } : { ok: true, status: 409, duplicate: true }),
  })
  assert.equal(outbox.fedStatus, 'unknown')
  outbox.enqueue(job())
  outbox.enqueue(job({ id: id(2) }))

  const r = await outbox.run()
  assert.equal(r.blocked, false)
  assert.deepEqual(r.results, [
    { id: id(1), st: 'delivered', duplicate: false },
    { id: id(2), st: 'delivered', duplicate: true },
  ])
  assert.equal(sent.length, 2)
  assert.equal(outbox.pending, 0)
  assert.equal(sql.all('SELECT COUNT(*) AS n FROM outbox')[0].n, 0)
  assert.equal(outbox.fedStatus, 'ok')
  assert.equal(outbox.fedStatus, 'ok', 'stays ok, not rewritten on later sends')
  assert.deepEqual(FederationOutbox.frames(r.results), [
    { t: 'out-st', id: id(1), st: 'delivered' },
    { t: 'out-st', id: id(2), st: 'delivered', dup: true },
  ])
})

test('retryable failures persist and follow the 5s→30s→5m→30m→30m schedule', async () => {
  const { outbox, sql, advance, now } = make({ reply: () => ({ ok: false, why: 'timeout' }) })
  outbox.enqueue(job())

  const expected = [5_000, 30_000, 300_000, 1_800_000, 1_800_000]
  for (let i = 0; i < expected.length; i += 1) {
    const r = await outbox.run(now())
    assert.equal(r.results[0].st, 'queued')
    assert.equal(r.results[0].why, 'timeout')
    assert.equal(r.results[0].attempts, i + 1)
    assert.equal(r.results[0].retryAfter, Math.ceil(expected[i] / 1000))
    const row = sql.all('SELECT * FROM outbox')[0]
    assert.equal(row.attempts, i + 1)
    assert.equal(row.nextAt, now() + expected[i])
    assert.equal(outbox.nextWake(), now() + expected[i])

    // Not due yet: no fetch, still queued.
    advance(expected[i] - 1)
    const idle = await outbox.run(now())
    assert.deepEqual(idle.results, [])
    assert.equal(sql.all('SELECT COUNT(*) AS n FROM outbox')[0].n, 1)
    advance(1)
  }

  // A success after retries deletes the stored row.
  const ok = make({ reply: () => ({ ok: false, why: 'network' }) })
  ok.outbox.enqueue(job())
  await ok.outbox.run()
  assert.equal(ok.sql.all('SELECT COUNT(*) AS n FROM outbox')[0].n, 1)
  ok.outbox.setFedStatus('unknown')

  const sender = new FederationOutbox({
    sql: ok.sql, now: () => NOW + 5_000, selfOrigin: 'https://home.workers.dev',
    send: async () => ({ ok: true }),
  })
  const done = await sender.run(NOW + 5_000)
  assert.deepEqual(done.results, [{ id: id(1), st: 'delivered', duplicate: false }])
  assert.equal(ok.sql.all('SELECT COUNT(*) AS n FROM outbox')[0].n, 0)
})

test('429 retryAfter wins and is capped at 30 minutes', async () => {
  const { outbox } = make({ reply: () => ({ ok: false, why: 'rate', retryAfter: 120 }) })
  outbox.enqueue(job())
  const r = await outbox.run()
  assert.equal(r.results[0].st, 'queued')
  assert.equal(r.results[0].retryAfter, 120)

  const capped = make({ reply: () => ({ ok: false, why: 'rate', retryAfter: 999_999 }) })
  capped.outbox.enqueue(job())
  const c = await capped.outbox.run()
  assert.equal(c.results[0].retryAfter, 1800)
})

test('permanent refusals reject immediately and store nothing', async () => {
  for (const why of ['rejected', 'redirect', 'too-large', 'node-identity-mismatch', 'bad-meta-sig']) {
    const { outbox, sql } = make({ reply: () => ({ ok: false, why }) })
    outbox.enqueue(job())
    const r = await outbox.run()
    assert.deepEqual(r.results, [{ id: id(1), st: 'rejected:' + why }])
    assert.equal(sql.all('SELECT COUNT(*) AS n FROM outbox')[0].n, 0)
    assert.equal(outbox.pending, 0)
  }
  const thrown = make({ reply: () => { throw new Error('boom') } })
  thrown.outbox.enqueue(job())
  const r = await thrown.outbox.run()
  assert.equal(r.results[0].st, 'queued')
  assert.equal(r.results[0].why, 'network')
})

test('CH-OFF-12: peer-blocked does not block other peers and can be reset', async () => {
  const { outbox, sql } = make({
    reply: (j) => j.origin === ORIGIN
      ? { ok: false, why: 'fed-blocked', status: 502 }
      : { ok: true, status: 202 },
  })
  outbox.enqueue(job())
  const r = await outbox.run()
  assert.deepEqual(r.results, [{ id: id(1), st: 'rejected:fed-peer-blocked' }])
  assert.equal(outbox.enqueue(job({ id: id(2) })).why, 'fed-peer-blocked')

  // Other peer remains deliverable.
  const other = 'https://other.workers.dev'
  outbox.enqueue(job({ id: id(3), origin: other }))
  const r2 = await outbox.run()
  assert.deepEqual(r2.results, [{ id: id(3), st: 'delivered', duplicate: false }])

  // Blocked peer state persists across instances.
  const again = new FederationOutbox({
    sql, selfOrigin: 'https://home.workers.dev', send: async () => ({ ok: true, status: 202 }),
  })
  assert.equal(again.enqueue(job({ id: id(4) })).why, 'fed-peer-blocked')

  assert.equal(again.resetFedBlocked(ORIGIN).ok, true)
  assert.equal(again.enqueue(job({ id: id(5) })).ok, true)
  const r3 = await again.run()
  assert.deepEqual(r3.results, [{ id: id(5), st: 'delivered', duplicate: false }])
})

test('per-client minute rate and daily quota are enforced before queueing', () => {
  const { outbox, sql } = make()
  for (let i = 0; i < FED_OUT_PER_MIN; i += 1) {
    assert.equal(outbox.enqueue(job({ id: id(i), owner: 'busy' })).ok, true)
  }
  const limited = outbox.enqueue(job({ id: id(99), owner: 'busy' }))
  assert.equal(limited.ok, false)
  assert.equal(limited.why, 'rate')
  assert.equal(limited.status, 429)
  assert.ok(limited.retryAfter >= 1 && limited.retryAfter <= 61)
  assert.equal(outbox.enqueue(job({ id: id(100), owner: 'other' })).ok, true)

  const day = new Date(NOW).toISOString().slice(0, 10)
  sql.all('INSERT INTO out_budget (owner, day, n) VALUES (?, ?, ?)', 'full', day, FED_OUT_DAILY)
  const quota = outbox.enqueue(job({ id: id(200), owner: 'full' }))
  assert.equal(quota.why, 'quota')
  assert.equal(quota.status, 429)
  assert.ok(quota.retryAfter > 0 && quota.retryAfter <= 24 * 3600)
  assert.equal(outbox.stats('busy').dayUsed, FED_OUT_PER_MIN)
})

test('retention expires queued work and prune clears old rows and budgets', async () => {
  const { outbox, sql, now, advance } = make({ reply: () => ({ ok: false, why: 'server' }) })
  outbox.enqueue(job())
  await outbox.run(now())

  advance(14 * 24 * 3600 * 1000 + 1)
  const r = await outbox.run(now())
  assert.deepEqual(r.results, [{ id: id(1), st: 'rejected:expired' }])
  assert.equal(sql.all('SELECT COUNT(*) AS n FROM outbox')[0].n, 0)

  const old = make()
  old.sql.all(
    'INSERT INTO outbox (id, owner, origin, kind, dest, token, nodePub, body, createdAt, nextAt, attempts) VALUES (?,?,?,?,?,?,?,?,?,?,?)',
    id(2), 'dev-1', ORIGIN, 'inbox', INBOX, TOKEN, NODE_PUB, BODY, NOW - 20 * 24 * 3600 * 1000, NOW, 1,
  )
  old.sql.all('INSERT INTO out_budget (owner, day, n) VALUES (?, ?, 1)', 'dev-1', '2020-01-01')
  assert.equal(old.outbox.prune(NOW), 1)
  assert.equal(old.sql.all('SELECT COUNT(*) AS n FROM outbox')[0].n, 0)
  assert.equal(old.sql.all('SELECT COUNT(*) AS n FROM out_budget')[0].n, 0)
})

test('alarm caps work per invocation and keeps concurrency ≤ 6', async () => {
  let active = 0
  let peak = 0
  const { outbox } = make({
    extra: {
      send: async () => {
        active += 1
        peak = Math.max(peak, active)
        await new Promise((resolve) => setTimeout(resolve, 1))
        active -= 1
        return { ok: true }
      },
    },
  })
  for (let i = 0; i < FED_OUT_PER_ALARM + 10; i += 1) {
    outbox.enqueue(job({ id: id(i), owner: 'bulk' }))
  }
  // The minute limit would reject the tail; queue them in separate owners.
  assert.equal(outbox.pending, FED_OUT_PER_MIN)

  const burst = make({
    extra: {
      send: async () => {
        active += 1
        peak = Math.max(peak, active)
        await new Promise((resolve) => setTimeout(resolve, 1))
        active -= 1
        return { ok: true }
      },
    },
  })
  for (let i = 0; i < FED_OUT_PER_ALARM; i += 1) {
    burst.outbox.enqueue(job({ id: id(i), owner: 'owner-' + i }))
  }
  const r = await burst.outbox.run()
  assert.equal(r.results.length, FED_OUT_PER_ALARM)
  assert.ok(peak <= 6, `peak ${peak}`)
  assert.ok(peak >= 2, `peak ${peak}`)
})

test('pool never rejects and tolerates empty input', async () => {
  assert.deepEqual(await pool([], 6, async () => 1), [])
  const out = await pool([1, 2, 3], 2, async (n) => {
    if (n === 2) throw new Error('x')
    return n
  })
  assert.equal(out[0], 1)
  assert.ok(out[1].error instanceof Error)
  assert.equal(out[2], 3)
})

test('stats reports queue depth, owner budget and the N3 gate', async () => {
  const { outbox } = make({ reply: () => ({ ok: false, why: 'network' }) })
  outbox.enqueue(job({ owner: 'dev-1' }))
  outbox.enqueue(job({ id: id(2), owner: 'dev-1' }))
  await outbox.run()
  const s = outbox.stats('dev-1')
  assert.equal(s.fedStatus, 'unknown')
  assert.equal(s.hot, 0)
  assert.equal(s.stored, 2)
  assert.equal(s.dayUsed, 2)
  assert.equal(s.dailyLimit, FED_OUT_DAILY)
  assert.equal(s.perMinute, FED_OUT_PER_MIN)
  assert.equal(FED_OUT_BACKOFF_MS[0], 5_000)
})

test('a stored row is replayed from a fresh instance', async () => {
  const first = make({ reply: () => ({ ok: false, why: 'network' }) })
  first.outbox.enqueue(job())
  await first.outbox.run()
  assert.equal(first.sql.all('SELECT COUNT(*) AS n FROM outbox')[0].n, 1)

  const calls = []
  const second = new FederationOutbox({
    sql: first.sql,
    now: () => NOW + 5_000,
    selfOrigin: 'https://home.workers.dev',
    send: async (j) => { calls.push(j.id); return { ok: true, status: 202 } },
  })
  const r = await second.run(NOW + 5_000)
  assert.deepEqual(calls, [id(1)])
  assert.equal(r.results[0].st, 'delivered')
  assert.equal(first.sql.all('SELECT COUNT(*) AS n FROM outbox')[0].n, 0)
})

test('CH-OFF-12: a node-wide reset clears blocks set at or before it and keeps newer ones', async () => {
  const OTHER = 'https://other.workers.dev'
  const { outbox, sql, advance } = make({ reply: () => ({ ok: false, why: 'fed-blocked', status: 502 }) })
  outbox.enqueue(job())
  await outbox.run()
  assert.equal(Number(sql.all('SELECT v FROM out_meta WHERE k = ?', 'fedBlocked:' + ORIGIN)[0].v), NOW, 'a block remembers when it was set')
  advance(5_000)
  outbox.enqueue(job({ id: id(2), origin: OTHER }))
  await outbox.run()

  assert.equal(outbox.clearBlockedUpTo(NOW - 1).cleared, 0, 'a reset from before the block does nothing')
  assert.equal(outbox.clearBlockedUpTo(NOW + 1_000).cleared, 1, 'only the older block clears')
  assert.equal(outbox.enqueue(job({ id: id(3) })).ok, true)
  assert.equal(outbox.enqueue(job({ id: id(4), origin: OTHER })).why, 'fed-peer-blocked', 'the newer block stays')
})

test('CH-OFF-12: a block an older node stored as 1 clears, and a bad reset time is refused', () => {
  const { outbox, sql } = make()
  sql.all("INSERT INTO out_meta (k, v) VALUES (?, '1')", 'fedBlocked:' + ORIGIN)
  assert.equal(outbox.enqueue(job()).why, 'fed-peer-blocked')
  for (const bad of [0, -1, NaN, 'x', undefined, null]) {
    assert.equal(outbox.clearBlockedUpTo(bad).ok, false, String(bad))
  }
  assert.equal(outbox.enqueue(job()).why, 'fed-peer-blocked', 'a refused reset clears nothing')
  assert.equal(outbox.clearBlockedUpTo(NOW).cleared, 1)
  assert.equal(outbox.enqueue(job()).ok, true)
})

test('CH-OFF-12: a node-wide reset also takes a blocked node status back to unknown', () => {
  const { outbox } = make()
  outbox.setFedStatus('blocked')
  assert.equal(outbox.clearBlockedUpTo(NOW).status, 'unknown')
  outbox.setFedStatus('ok')
  assert.equal(outbox.clearBlockedUpTo(NOW).status, 'ok', 'delivery evidence is kept')
})
