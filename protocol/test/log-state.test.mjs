// Chain head of a room log (`hd`: last seq + last hash in ONE meta row). A stored message costs 2 SQLite
// writes instead of 3. These tests count the write statements, and cover the three things a layout change
// can break: a room written by the older layout (two rows), a damaged head row, and a head that is gone.
// "Gone" matters most: restarting the numbering at 1 from the genesis hash would fork the hash chain, so
// `append` refuses (LogStateLostError) while reads keep working.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import {
  LogStore, LogStateLostError, readLogState, logHash, LOG_GENESIS_H, LOG_RETENTION_MS,
} from '../log.js'

const AUTH = 'C'.repeat(43)
const TAG = 'A'.repeat(22)
const ROOM = 'r1'
const frame = (i, over = {}) => ({ id: String(i).padStart(16, '0'), epoch: 0, kind: 'app', ct: 'AQIDBA', ...over })
const append = (store, i, over = {}) => store.append({ tag: TAG, ...frame(i, over) })

const WRITE = /^\s*(INSERT|UPDATE|DELETE|REPLACE)\b/i
const classify = (q) => {
  if (!WRITE.test(q)) return null
  if (/\bmeta\b/.test(q)) return 'meta'
  if (/\bcursors\b/.test(q)) return 'cursors'
  if (/\blog\b/.test(q)) return 'log'
  return 'other'
}

const make = async (opts = {}) => {
  const db = opts.db ?? new DatabaseSync(':memory:')
  const seen = []
  const sql = { all: (q, ...p) => { seen.push(q); return db.prepare(q).all(...p).map((r) => ({ ...r })) } }
  let clock = 1_000
  const mk = (over = {}) => new LogStore({ sql, room: ROOM, now: () => clock, ...opts.store, ...over })
  const store = mk()
  if (opts.create !== false) assert.equal(await store.checkAuth(AUTH, true), true)
  return {
    db, sql, store, mk,
    advance: (ms) => { clock += ms },
    // Write statements `fn` issues, by table, in order.
    writes: async (fn) => {
      seen.length = 0
      const out = await fn()
      return { out, kinds: seen.map(classify).filter((k) => k !== null) }
    },
  }
}

const hdRow = (db) => JSON.parse(db.prepare("SELECT v FROM meta WHERE room = ? AND k = 'hd'").get(ROOM).v)
const metaKeys = (db) => db.prepare('SELECT k FROM meta WHERE room = ? ORDER BY k').all(ROOM).map((r) => r.k)
const metaDump = (db) => JSON.stringify(db.prepare('SELECT k, v FROM meta ORDER BY room, k').all())
const logDump = (db) => JSON.stringify(db.prepare('SELECT seq, id, h FROM log ORDER BY seq').all())
const fill = async (store, n) => {
  let last
  for (let i = 1; i <= n; i += 1) last = await append(store, i)
  return last.message
}
/** What the older layout stored: two rows instead of `hd`. */
const toOlderLayout = (db, { seqHead, lastH }) => {
  db.prepare("DELETE FROM meta WHERE room = ? AND k IN ('hd', 'seq_head', 'last_h')").run(ROOM)
  if (seqHead !== undefined) db.prepare('INSERT INTO meta (room, k, v) VALUES (?, ?, ?)').run(ROOM, 'seq_head', String(seqHead))
  if (lastH !== undefined) db.prepare('INSERT INTO meta (room, k, v) VALUES (?, ?, ?)').run(ROOM, 'last_h', lastH)
}
const nextHash = (prev, seq, i) => logHash(prev, seq, TAG, frame(i).id, frame(i).ct)

test('an append writes 2 rows: the message and ONE head row', async () => {
  const { store, writes } = await make()
  await append(store, 1) // warm-up: the first append also starts the retention clock
  const { out, kinds } = await writes(() => append(store, 2))
  assert.equal(out.message.seq, 2)
  assert.deepEqual(kinds, ['log', 'meta'])
})

test('the head row mirrors seq and last hash, and the two older rows are not written any more', async () => {
  const { db, store } = await make()
  const last = await fill(store, 5)
  assert.deepEqual(hdRow(db), { s: 5, h: last.h })
  assert.deepEqual(store.head(), { exists: true, seqHead: 5, oldestSeq: 1, lastH: last.h })
  const keys = metaKeys(db)
  for (const old of ['seq_head', 'last_h']) assert.ok(!keys.includes(old), `no ${old} row`)
  assert.ok(keys.includes('hd'))
})

test('a new room starts at seq 0 with the genesis hash, in the head row', async () => {
  const { db, store } = await make()
  assert.deepEqual(hdRow(db), { s: 0, h: LOG_GENESIS_H })
  assert.deepEqual(store.head(), { exists: true, seqHead: 0, oldestSeq: null, lastH: LOG_GENESIS_H })
  assert.equal(store.stateLost(), false)
})

test('the chain continues across a restart (a second store over the same database)', async () => {
  const { db, store, mk } = await make()
  const third = await fill(store, 3)
  const woke = mk()
  assert.deepEqual(woke.head(), store.head())
  const fourth = await append(woke, 4)
  assert.equal(fourth.message.seq, 4)
  assert.equal(fourth.message.h, await nextHash(third.h, 4, 4), 'the new hash chains from the old last hash')
  assert.deepEqual(hdRow(db), { s: 4, h: fourth.message.h })
})

test('retention that empties the log keeps a valid head: the next message continues the chain, it is NOT a lost head', async () => {
  const { db, store, advance } = await make()
  const second = (await fill(store, 2))
  advance(LOG_RETENTION_MS + 1)
  await store.prune()
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM log').get().n, 0, 'the log is empty')
  assert.equal(store.stateLost(), false)
  assert.deepEqual(store.head(), { exists: true, seqHead: 2, oldestSeq: null, lastH: second.h })
  const next = await append(store, 3)
  assert.equal(next.message.seq, 3)
  assert.equal(next.message.h, await nextHash(second.h, 3, 3))
})

test('a room written by the older layout (seq_head + last_h) is read as it was, and moved over on its first write', async () => {
  const { db, store, mk } = await make()
  const third = await fill(store, 3)
  toOlderLayout(db, { seqHead: 3, lastH: third.h })
  const old = mk()
  assert.deepEqual(old.head(), { exists: true, seqHead: 3, oldestSeq: 1, lastH: third.h })
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM meta WHERE k = 'hd'").get().n, 0, 'reading alone writes nothing')

  const fourth = await append(old, 4)
  assert.equal(fourth.message.seq, 4)
  assert.equal(fourth.message.h, await nextHash(third.h, 4, 4))
  assert.deepEqual(hdRow(db), { s: 4, h: fourth.message.h })
  const keys = metaKeys(db)
  for (const k of ['seq_head', 'last_h']) assert.ok(!keys.includes(k), `${k} row removed`)
})

test('an older-layout room with last_h missing is rebuilt from the newest stored row, never restarted', async () => {
  const { db, store, mk } = await make()
  const third = await fill(store, 3)
  toOlderLayout(db, { seqHead: 3 }) // last_h lost
  const old = mk()
  assert.deepEqual(old.head(), { exists: true, seqHead: 3, oldestSeq: 1, lastH: third.h })
  assert.equal(old.stateLost(), false)
  const fourth = await append(old, 4)
  assert.equal(fourth.message.seq, 4)
  assert.equal(fourth.message.h, await nextHash(third.h, 4, 4))
  assert.deepEqual(metaKeys(db).filter((k) => k === 'seq_head' || k === 'last_h'), [])
})

const DAMAGED = [
  ['garbage', () => 'garbage'],
  ['empty string', () => ''],
  ['null', () => 'null'],
  ['array', () => '[]'],
  ['negative seq', (h) => JSON.stringify({ s: -1, h })],
  ['fractional seq', (h) => JSON.stringify({ s: 1.5, h })],
  ['no hash', () => JSON.stringify({ s: 3 })],
  ['empty hash', () => JSON.stringify({ s: 3, h: '' })],
  ['hash with a space', () => JSON.stringify({ s: 3, h: 'has space!' })],
]

for (const [name, bad] of DAMAGED) {
  test(`a damaged head row (${name}) with rows still stored is rebuilt from the newest row and the chain continues`, async () => {
    const { db, store, mk } = await make()
    const third = await fill(store, 3)
    db.prepare("UPDATE meta SET v = ? WHERE room = ? AND k = 'hd'").run(bad(third.h), ROOM)
    const woke = mk()
    assert.equal(woke.stateLost(), false)
    assert.deepEqual(woke.head(), { exists: true, seqHead: 3, oldestSeq: 1, lastH: third.h })
    const fourth = await append(woke, 4)
    assert.equal(fourth.message.seq, 4, 'numbering continues')
    assert.equal(fourth.message.h, await nextHash(third.h, 4, 4), 'and the hash chains from the real last hash')
    assert.deepEqual(hdRow(db), { s: 4, h: fourth.message.h }, 'repaired by the write')
  })
}

for (const [name, bad] of DAMAGED) {
  test(`a damaged head row (${name}) AND an empty log: append refuses and writes nothing, reads keep working`, async () => {
    const { db, store, mk } = await make()
    const third = await fill(store, 3)
    db.prepare("UPDATE meta SET v = ? WHERE room = ? AND k = 'hd'").run(bad(third.h), ROOM)
    db.prepare('DELETE FROM log').run()
    const woke = mk()
    assert.equal(woke.stateLost(), true)

    const metaBefore = metaDump(db)
    const logBefore = logDump(db)
    await assert.rejects(
      () => append(woke, 4),
      (e) => e instanceof LogStateLostError && e.code === 'log-state-lost' && e.message === 'log-state-lost',
    )
    assert.equal(metaDump(db), metaBefore, 'no meta write')
    assert.equal(logDump(db), logBefore, 'no row stored')

    // Reads and acks still answer; they never invent a chain.
    assert.deepEqual(woke.head(), { exists: true, seqHead: 0, oldestSeq: null, lastH: LOG_GENESIS_H })
    const page = await woke.sync(0)
    assert.deepEqual(page.messages, [])
    await woke.ack(TAG, 5)
    assert.equal(metaDump(db), metaBefore, 'an ack did not write the head either')
  })
}

test('a head row that is missing entirely is rebuilt when the log has rows and lost when it does not', async () => {
  const a = await make()
  const third = await fill(a.store, 3)
  a.db.prepare("DELETE FROM meta WHERE room = ? AND k = 'hd'").run(ROOM)
  const rebuilt = a.mk()
  assert.equal(rebuilt.stateLost(), false)
  assert.equal((await append(rebuilt, 4)).message.h, await nextHash(third.h, 4, 4))

  const b = await make()
  await fill(b.store, 3)
  b.db.prepare("DELETE FROM meta WHERE room = ? AND k = 'hd'").run(ROOM)
  b.db.prepare('DELETE FROM log').run()
  const lost = b.mk()
  assert.equal(lost.stateLost(), true)
  await assert.rejects(() => append(lost, 4), LogStateLostError)
})

test('a room that does not exist is not "lost"', async () => {
  const { store, sql } = await make({ create: false })
  assert.equal(store.stateLost(), false)
  assert.equal(store.head().exists, false)
  assert.deepEqual(readLogState(sql, ROOM), {
    exists: false, seq: 0, h: LOG_GENESIS_H, legacy: false, recovered: false, lost: false,
  })
})

test('markReady (the group path) writes the head row, and a wipe followed by markReady starts fresh', async () => {
  const { db, store } = await make({ create: false })
  assert.equal(store.head().exists, false)
  store.markReady()
  assert.deepEqual(hdRow(db), { s: 0, h: LOG_GENESIS_H })
  assert.deepEqual(store.head(), { exists: true, seqHead: 0, oldestSeq: null, lastH: LOG_GENESIS_H })
  assert.deepEqual(metaKeys(db).filter((k) => k === 'seq_head' || k === 'last_h'), [])

  await append(store, 1)
  // What a group deletion does: wipe the room's rows, then mark it ready again.
  for (const t of ['log', 'cursors', 'meta']) db.prepare(`DELETE FROM ${t} WHERE room = ?`).run(ROOM)
  store.markReady()
  assert.deepEqual(hdRow(db), { s: 0, h: LOG_GENESIS_H })
  assert.equal(store.stateLost(), false)
})

test('readLogState (what the Node relay HEAD uses) reports every form the same way the store does', async () => {
  const { db, store, sql } = await make()
  const third = await fill(store, 3)
  const base = { exists: true, legacy: false, recovered: false, lost: false }
  assert.deepEqual(readLogState(sql, ROOM), { ...base, seq: 3, h: third.h })

  toOlderLayout(db, { seqHead: 3, lastH: third.h })
  assert.deepEqual(readLogState(sql, ROOM), { ...base, seq: 3, h: third.h, legacy: true })

  toOlderLayout(db, { seqHead: 3 }) // last_h lost
  assert.deepEqual(readLogState(sql, ROOM), { ...base, seq: 3, h: third.h, legacy: true, recovered: true })

  db.prepare('DELETE FROM log').run()
  assert.deepEqual(readLogState(sql, ROOM), { ...base, seq: 0, h: LOG_GENESIS_H, legacy: true, lost: true })
})

test('an ack is clamped to the head read from the head row', async () => {
  const { store } = await make({ store: { ackBatch: 1 } })
  await fill(store, 3)
  await store.ack(TAG, 99)
  assert.equal(store.cursor(TAG), 3)
})

// The head row can lag the newest stored row if the process died between the INSERT and the head write.
// The next seq is then already taken: append must repair from the newest row, once, and keep the chain.
for (const lag of [1, 2]) {
  test(`a head row ${lag} behind the newest stored row is repaired by the next append, and the chain continues`, async () => {
    const { db, store, mk, writes } = await make()
    const msgs = []
    for (let i = 1; i <= 3; i += 1) msgs.push((await append(store, i)).message)
    const behind = msgs[2 - lag] // the head as it was `lag` messages ago
    db.prepare("UPDATE meta SET v = ? WHERE room = ? AND k = 'hd'").run(JSON.stringify({ s: behind.seq, h: behind.h }), ROOM)
    const woke = mk()
    assert.equal(woke.stateLost(), false)

    const { out, kinds } = await writes(() => append(woke, 4))
    assert.equal(out.message.seq, 4, 'numbering continues after the newest stored row')
    assert.equal(out.message.h, await nextHash(msgs[2].h, 4, 4), 'and chains from the newest stored hash, not the stale one')
    assert.deepEqual(hdRow(db), { s: 4, h: out.message.h }, 'the head row is repaired')
    assert.deepEqual(db.prepare('SELECT seq FROM log ORDER BY seq').all().map((r) => r.seq), [1, 2, 3, 4])
    assert.equal(kinds.filter((k) => k === 'log').length, 2, 'the failed INSERT and the repaired one')
    assert.equal(kinds.filter((k) => k === 'meta').length, 1, 'one head write')

    const after = await append(woke, 5)
    assert.equal(after.message.seq, 5)
    assert.equal(after.message.h, await nextHash(out.message.h, 5, 5))
  })
}

test('a client retry of the message stored just before the crash is a duplicate, not a second copy', async () => {
  const { db, store, mk } = await make()
  const msgs = []
  for (let i = 1; i <= 3; i += 1) msgs.push((await append(store, i)).message)
  db.prepare("UPDATE meta SET v = ? WHERE room = ? AND k = 'hd'").run(JSON.stringify({ s: 2, h: msgs[1].h }), ROOM)
  const woke = mk()
  const again = await append(woke, 3)
  assert.equal(again.deduped, true)
  assert.equal(again.message.seq, 3)
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM log').get().n, 3)
  // The duplicate did not touch the head; the next NEW message repairs it.
  assert.deepEqual(hdRow(db), { s: 2, h: msgs[1].h })
  assert.equal((await append(woke, 4)).message.seq, 4)
})

test('an INSERT that fails for another reason is rethrown, nothing is stored, and the room keeps working', async () => {
  const db = new DatabaseSync(':memory:')
  let failNext = false
  const sql = {
    all: (q, ...p) => {
      if (failNext && /^\s*INSERT INTO log\b/i.test(q)) { failNext = false; throw new Error('disk full') }
      return db.prepare(q).all(...p).map((r) => ({ ...r }))
    },
  }
  const store = new LogStore({ sql, room: ROOM, now: () => 1_000 })
  assert.equal(await store.checkAuth(AUTH, true), true)
  const first = (await append(store, 1)).message
  failNext = true
  await assert.rejects(() => append(store, 2), /disk full/)
  assert.deepEqual(db.prepare('SELECT seq FROM log ORDER BY seq').all().map((r) => r.seq), [1])
  assert.deepEqual(hdRow(db), { s: 1, h: first.h }, 'the head did not move')
  const second = await append(store, 2)
  assert.equal(second.message.seq, 2)
  assert.equal(second.message.h, await nextHash(first.h, 2, 2))
})

test('source contract: the head is written only through the head row, and append refuses before it computes a seq', () => {
  const read = (rel) => readFileSync(fileURLToPath(new URL(rel, import.meta.url)), 'utf8')
  const log = read('../log.js')
  assert.equal(/#setMeta\('(seq_head|last_h)'/.test(log), false, 'no direct write of the two older rows')
  assert.equal(/#meta\('(seq_head|last_h)'\)/.test(log), false, 'no direct read of them either')
  assert.equal((log.match(/this\.#setMeta\('hd'/g) ?? []).length, 1, 'exactly one place writes the head row')
  const body = log.slice(log.indexOf('async append('), log.indexOf('async sync('))
  assert.ok(body.indexOf('if (st.lost) throw new LogStateLostError()') > 0)
  assert.ok(body.indexOf('if (st.lost) throw new LogStateLostError()') < body.indexOf('const seq = st.seq + 1'))
  // The repair path: only after a failed INSERT, only when a row already holds the seq, otherwise rethrow.
  assert.match(body, /if \(top === null \|\| top\.seq < seq\) throw e/)
  assert.ok(body.indexOf('} catch (e) {') > body.indexOf('insert(seq, h)'), 'the newest row is read only inside the catch')
  assert.match(body, /this\.#putHd\(out\.seq, out\.h, st\.legacy\)/)

  const node = read('../../relay-node/server.js')
  assert.match(node, /readLogState\(\{ all:/)
  assert.equal(/meta\.get\('(seq_head|last_h)'\)/.test(node), false, 'the Node relay no longer reads the rows itself')

  const group = read('../group.js')
  assert.match(group, /if \(e instanceof LogStateLostError\) return \{ ok: false, code: 'log-state-lost' \}/)
  assert.match(group, /status: r\.code === 'log-state-lost' \? 503 : 409/)
})
