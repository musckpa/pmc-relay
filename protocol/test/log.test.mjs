import { test } from 'node:test'
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import {
  LOG_GENESIS_H, LOG_MAX_CT, LOG_RETENTION_MS, LOG_PRUNE_GAP_MS, LOG_TAG_RE, LOG_ID_RE, LOG_SYNC_PAGE,
  logHash, parseLogFrame, LogStore,
} from '../log.js'

const makeDb = () => {
  const db = new DatabaseSync(':memory:')
  const sql = { all: (q, ...p) => db.prepare(q).all(...p).map((r) => ({ ...r })) }
  return { db, sql }
}

const makeStore = (opts = {}) => {
  const { db, sql } = makeDb()
  const store = new LogStore({ sql, room: 'r1', now: () => 1_000, ...opts })
  return { db, store }
}

const AUTH = 'C'.repeat(43)
const TAG_A = 'A'.repeat(22)
const TAG_B = 'B'.repeat(22)
const ID_1 = '1'.repeat(16)
const ID_2 = '2'.repeat(16)
const ID_3 = '3'.repeat(16)

const frame = (over = {}) => ({ id: ID_1, epoch: 0, kind: 'app', ct: 'AQIDBA', ...over })

test('hash chain fixed vector matches the client', async () => {
  assert.equal(LOG_GENESIS_H, 'A'.repeat(43))
  assert.equal(
    await logHash(LOG_GENESIS_H, 1, 'AAAAAAAAAAAAAAAAAAAAAA', 'AAAAAAAAAAAAAAAA', 'AQIDBA'),
    'Bvmxraxb7IDsFvzsRnch03v2EFe9BjNsmmF9goSAqiw',
  )
})

test('hash chain rejects malformed inputs', async () => {
  await assert.rejects(() => logHash(LOG_GENESIS_H, -1, TAG_A, ID_1, 'AQ'), /bad-seq/)
  await assert.rejects(() => logHash(LOG_GENESIS_H, 1, 'short', ID_1, 'AQ'), /bad-tag/)
  await assert.rejects(() => logHash(LOG_GENESIS_H, 1, TAG_A, 'short', 'AQ'), /bad-id/)
})

test('frame parser rejects everything ambiguous', () => {
  assert.equal(LOG_TAG_RE.test(TAG_A), true)
  assert.equal(LOG_ID_RE.test(ID_1), true)
  assert.equal(parseLogFrame('not json').ok, false)
  assert.equal(parseLogFrame('[]').ok, false)
  assert.equal(parseLogFrame(JSON.stringify({ t: 'm', id: 'x'.repeat(15), epoch: 0, kind: 'app', ct: 'AQ' })).ok, false)
  assert.equal(parseLogFrame(JSON.stringify({ t: 'm', id: ID_1, epoch: -1, kind: 'app', ct: 'AQ' })).ok, false)
  assert.equal(parseLogFrame(JSON.stringify({ t: 'm', id: ID_1, epoch: 0, kind: 'other', ct: 'AQ' })).ok, false)
  assert.equal(parseLogFrame(JSON.stringify({ t: 'm', id: ID_1, epoch: 0, kind: 'app', ct: '' })).ok, false)
  assert.equal(parseLogFrame(JSON.stringify({ t: 'm', id: ID_1, epoch: 0, kind: 'app', ct: 'x'.repeat(LOG_MAX_CT + 1) })).ok, false)
  assert.equal(parseLogFrame(JSON.stringify({ t: 'sync', after: -1 })).ok, false)
  assert.equal(parseLogFrame(JSON.stringify({ t: 'ack', seq: 1.5 })).ok, false)
  assert.equal(parseLogFrame(JSON.stringify({ t: 'auth', proof: 'short', tag: TAG_A })).ok, false)
  assert.deepEqual(parseLogFrame(JSON.stringify({ t: 'sync', after: 3 })), { ok: true, t: 'sync', after: 3 })
  assert.deepEqual(
    parseLogFrame(JSON.stringify({ t: 'm', id: ID_1, epoch: 7, kind: 'commit', ct: 'AQIDBA' })),
    { ok: true, t: 'm', id: ID_1, epoch: 7, kind: 'commit', ct: 'AQIDBA' },
  )
})

test('auth creates once, compares the hash and never stores the proof', async () => {
  const { db, store } = makeStore()
  assert.equal(await store.checkAuth(AUTH, false), false)
  assert.equal(store.head().exists, false)
  assert.equal(await store.checkAuth(AUTH, true), true)
  assert.equal(await store.checkAuth(AUTH, false), true)
  assert.equal(await store.checkAuth('B'.repeat(43), false), false)
  const meta = db.prepare('SELECT v FROM meta').all().map((r) => r.v)
  assert.equal(meta.includes(AUTH), false)
})

test('append assigns strictly increasing seq and a verifiable hash chain', async () => {
  const { store } = makeStore()
  await store.checkAuth(AUTH, true)
  const a = await store.append({ tag: TAG_A, ...frame() })
  const b = await store.append({ tag: TAG_A, ...frame({ id: ID_2, ct: 'AQIDBAU' }) })
  assert.equal(a.deduped, false)
  assert.equal(a.message.seq, 1)
  assert.equal(b.message.seq, 2)
  assert.equal(a.message.h, await logHash(LOG_GENESIS_H, 1, TAG_A, ID_1, 'AQIDBA'))
  assert.equal(
    b.message.h,
    await logHash(a.message.h, 2, TAG_A, ID_2, 'AQIDBAU'),
  )
  assert.equal(store.head().seqHead, 2)
  assert.equal(store.head().lastH, b.message.h)
})

test('the same id is idempotent, including concurrent appends', async () => {
  const { db, store } = makeStore()
  await store.checkAuth(AUTH, true)
  const [a, b] = await Promise.all([
    store.append({ tag: TAG_A, ...frame() }),
    store.append({ tag: TAG_A, ...frame() }),
  ])
  assert.equal(a.message.seq, b.message.seq)
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM log').get().n, 1)
  assert.equal(store.head().seqHead, 1)
})

test('sync returns only seq > after, in order; ack keeps the max cursor', async () => {
  const { store } = makeStore()
  await store.checkAuth(AUTH, true)
  for (const [i, id] of [ID_1, ID_2, ID_3].entries()) {
    await store.append({ tag: TAG_A, ...frame({ id, ct: 'AQIDBA' + i }) })
  }
  const all = await store.sync(0)
  assert.equal(all.gap, false)
  assert.deepEqual(all.messages.map((m) => m.seq), [1, 2, 3])
  const tail = await store.sync(2)
  assert.deepEqual(tail.messages.map((m) => m.seq), [3])
  assert.deepEqual((await store.sync(3)).messages, [])

  await store.ack(TAG_A, 2)
  assert.equal(store.cursor(TAG_A), 2)
  await store.ack(TAG_A, 1)
  assert.equal(store.cursor(TAG_A), 2)
  await store.ack(TAG_A, 99)
  assert.equal(store.cursor(TAG_A), 3)
})

test('the ring buffer deletes oldest rows and reports a gap', async () => {
  const { store } = makeStore({ maxBytes: 200 })
  await store.checkAuth(AUTH, true)
  for (const [i, id] of [ID_1, ID_2, ID_3].entries()) {
    await store.append({ tag: TAG_A, ...frame({ id, ct: 'AQIDBA' + i }) })
  }
  const r = await store.sync(0)
  assert.equal(r.gap, true)
  assert.ok(r.oldestSeq > 1)
  assert.equal(r.messages[0].seq, r.oldestSeq)
})

test('retention deletes old rows and an emptied log still reports a gap', async () => {
  let now = 1_000
  const { db, store } = makeStore({ now: () => now })
  await store.checkAuth(AUTH, true)
  await store.append({ tag: TAG_A, ...frame() })
  now += LOG_RETENTION_MS + 1
  await store.prune()
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM log').get().n, 0)
  const r = await store.sync(0)
  assert.equal(r.gap, true)
  assert.equal(r.oldestSeq, null)
  assert.deepEqual(r.messages, [])
})

test('the log table stores ciphertext fields only', async () => {
  const { db, store } = makeStore()
  await store.checkAuth(AUTH, true)
  await store.append({ tag: TAG_A, ...frame() })
  const cols = db.prepare('PRAGMA table_info(log)').all().map((r) => r.name).sort()
  assert.deepEqual(cols, ['ct', 'epoch', 'h', 'id', 'kind', 'room', 'seq', 'tag', 'ts'])
})

// opt-6.1 §13 A1: append no longer does SUM() over the whole table / a full-table scan by ts (read-row quota grew linearly with log size).
test('append keeps bytes incrementally and prunes in bounded, throttled passes', async () => {
  const { db } = makeDb()
  const seen = []
  const sql = { all: (q, ...p) => { seen.push(q); return db.prepare(q).all(...p).map((r) => ({ ...r })) } }
  let now = 1_000
  const store = new LogStore({ sql, room: 'r1', now: () => now })
  await store.checkAuth(AUTH, true)
  seen.length = 0
  for (let i = 0; i < 40; i += 1) {
    now += 1_000
    await store.append({ tag: TAG_A, ...frame({ id: String(i).padStart(16, '0'), ct: 'AQIDBA' + i }) })
  }
  assert.equal(seen.filter((q) => /SUM\(/.test(q)).length, 0, 'no full-table byte recount')
  assert.equal(seen.filter((q) => /ts < \?/.test(q)).length, 0, 'no unindexed ts scan')
  // One time-based pass in 40 s of appends (10-minute throttle), reading ≤ one batch.
  assert.equal(seen.filter((q) => /ORDER BY seq ASC LIMIT \?/.test(q)).length, 1)
  // bytes is persisted at least every 32 appends and survives a cold start.
  const stored = Number(db.prepare("SELECT v FROM meta WHERE k = 'bytes'").get().v)
  const actual = db.prepare('SELECT SUM(length(tag) + length(id) + length(ct) + length(h) + 24) AS n FROM log').get().n
  assert.ok(stored > 0 && stored <= actual)
  assert.ok(actual - stored < 9 * 112, 'at most 31 unsaved rows of drift')
})

test('retention prune deletes only the expired prefix and keeps seq_head', async () => {
  let now = 1_000
  const { db, store } = makeStore({ now: () => now })
  await store.checkAuth(AUTH, true)
  await store.append({ tag: TAG_A, ...frame() })
  now += LOG_RETENTION_MS / 2
  await store.append({ tag: TAG_A, ...frame({ id: ID_2 }) })
  now += LOG_RETENTION_MS / 2 + 1
  await store.prune()
  assert.deepEqual(db.prepare('SELECT seq FROM log').all().map((r) => r.seq), [2])
  assert.equal(store.head().seqHead, 2)
  assert.equal(store.head().oldestSeq, 2)
})

// `prune(force)`: the explicit sweep is forced by default (the alarm and every older caller rely on that);
// `false` honours the minimum gap between time-based sweeps, like the automatic one on append/sync.
test('prune() forces the time sweep by default; prune(false) honours the minimum gap', async () => {
  const RETENTION = 60_000
  assert.ok(RETENTION < LOG_PRUNE_GAP_MS, 'the test needs rows to expire inside the gap')
  const make = async () => {
    let now = 1_000
    const { db, store } = makeStore({ now: () => now, retentionMs: RETENTION })
    await store.checkAuth(AUTH, true)
    // The first append runs the automatic sweep, which starts the gap clock at t = 1000.
    await store.append({ tag: TAG_A, ...frame() })
    now += RETENTION + 1 // expired, but far less than LOG_PRUNE_GAP_MS since the last sweep
    return { db, store }
  }
  const count = (db) => db.prepare('SELECT COUNT(*) AS n FROM log').get().n

  let r = await make()
  await r.store.prune(false)
  assert.equal(count(r.db), 1, 'prune(false) is held back by the gap')

  r = await make()
  await r.store.prune()
  assert.equal(count(r.db), 0, 'prune() with no argument still forces the sweep')

  r = await make()
  await r.store.prune(true)
  assert.equal(count(r.db), 0, 'prune(true) forces it')

  // Only the literal `true` forces: a truthy non-boolean must not.
  r = await make()
  await r.store.prune('yes')
  assert.equal(count(r.db), 1, 'a non-boolean does not force')

  // The byte cap is enforced whatever `force` is: same ring-buffer setup as the test above, then an
  // explicit non-forced sweep must not bring back a row the cap already dropped.
  const capped = makeStore({ maxBytes: 200 })
  await capped.store.checkAuth(AUTH, true)
  for (const [i, id] of [ID_1, ID_2, ID_3].entries()) {
    await capped.store.append({ tag: TAG_A, ...frame({ id, ct: 'AQIDBA' + i }) })
  }
  const before = (await capped.store.sync(0)).oldestSeq
  assert.ok(before > 1, 'the cap dropped the oldest rows')
  await capped.store.prune(false)
  const after = await capped.store.sync(0)
  assert.equal(after.oldestSeq, before, 'prune(false) neither restores nor over-deletes')
  assert.equal(after.gap, true)
})

// K12: catch-up paging. more is returned only when the page is full; the last page has more=false; by default (older callers) there is no paging.
test('sync pages at the requested limit and flags more only on a full page', async () => {
  const { store } = makeStore()
  await store.checkAuth(AUTH, true)
  for (let i = 0; i < 5; i += 1) {
    await store.append({ tag: TAG_A, ...frame({ id: String(i).padStart(16, '0'), ct: 'AQIDBA' + i }) })
  }
  const p1 = await store.sync(0, 2)
  assert.deepEqual(p1.messages.map((m) => m.seq), [1, 2])
  assert.equal(p1.more, true)
  const p2 = await store.sync(2, 2)
  assert.deepEqual(p2.messages.map((m) => m.seq), [3, 4])
  assert.equal(p2.more, true)
  const p3 = await store.sync(4, 2)
  assert.deepEqual(p3.messages.map((m) => m.seq), [5])
  assert.equal(p3.more, false)
  const exact = await store.sync(3, 2)
  assert.equal(exact.more, false, 'a full page that reaches the head is the last page')
  const all = await store.sync(0)
  assert.equal(all.messages.length, 5)
  assert.equal(all.more, false)
  assert.equal(LOG_SYNC_PAGE, 200)
})

