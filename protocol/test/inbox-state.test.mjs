// Inbox state row (`st`): head, byte total and ack cursor share ONE `meta` row, so a stored message
// costs 3 SQLite rows written instead of 4. These tests count the actual write statements, so the saving
// cannot quietly disappear, and they cover the two things a storage-layout change can break: an inbox
// written by the older layout (three rows) and a damaged state row.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { InboxStore, hashDropToken } from '../inbox.js'

const INBOX = 'S'.repeat(22)
const OWNER = { address: '0x' + 'aa'.repeat(20), dh: 'C'.repeat(43) }
const NOW_SEC = 1_800_000_000
const HASH = await hashDropToken('T'.repeat(43))

const WRITE = /^\s*(INSERT|UPDATE|DELETE|REPLACE)\b/i
const classify = (q) => {
  if (!WRITE.test(q)) return null
  if (/\bmeta\b/.test(q)) return 'meta'
  if (/\bcaps\b/.test(q)) return 'caps'
  if (/\binbox\b/.test(q)) return 'inbox'
  return 'other'
}

const make = (opts = {}) => {
  const db = new DatabaseSync(':memory:')
  const log = []
  const sql = { all: (q, ...p) => { log.push(q); return db.prepare(q).all(...p).map((r) => ({ ...r })) } }
  let clock = NOW_SEC * 1000
  const mk = (over = {}) => new InboxStore({ sql, inbox: INBOX, now: () => clock, ...opts, ...over })
  const store = mk()
  assert.equal(store.registerCap({
    capId: 'cap-pair-1', kind: 'pair', hash: HASH, expAt: NOW_SEC + 3600, owner: OWNER,
  }).status, 200)
  // The write statements `fn` issues, by table, in order.
  const writes = (fn) => {
    log.length = 0
    const out = fn()
    return { out, kinds: log.map(classify).filter((k) => k !== null) }
  }
  return { db, store, mk, writes, setClock: (ms) => { clock = ms } }
}

const drop = (store, i, over = {}) => store.drop({
  hash: HASH, id: String(i).padStart(16, '0'), ts: NOW_SEC, ct: 'AQIDBA', kind: 'msg', ...over,
})
const stRow = (db) => JSON.parse(db.prepare("SELECT v FROM meta WHERE k = 'st'").get().v)
const metaKeys = (db) => db.prepare('SELECT k FROM meta ORDER BY k').all().map((r) => r.k)
const actualBytes = (db) => Number(db.prepare(
  'SELECT COALESCE(SUM(length(src) + length(id) + length(kind) + length(ct) + length(capId) + 32), 0) AS n FROM inbox',
).get().n)

test('a stored message writes 3 rows: the message, ONE state row, the cap counter', () => {
  const { store, writes } = make()
  assert.equal(drop(store, 1).status, 202) // warm-up: the first Drop of a day also resets the cap's day counter
  const { out, kinds } = writes(() => drop(store, 2))
  assert.equal(out.status, 202)
  assert.deepEqual(kinds, ['inbox', 'meta', 'caps'])
})

test('the state row mirrors head, byte total and cursor, and the old rows are not written any more', () => {
  const { db, store } = make()
  for (let i = 1; i <= 5; i += 1) assert.equal(drop(store, i).status, 202)
  assert.deepEqual(stRow(db), { h: 5, b: actualBytes(db), c: 0 })
  assert.deepEqual(store.head(), { exists: true, seqHead: 5, floor: 1, cursor: 0, bytes: actualBytes(db) })
  const keys = metaKeys(db)
  for (const old of ['head', 'bytes', 'cursor']) assert.ok(!keys.includes(old), `no ${old} row`)
  assert.ok(keys.includes('st'))
})

test('a new inbox starts with an all-zero state row and no old rows', () => {
  const { db } = make()
  assert.deepEqual(stRow(db), { h: 0, b: 0, c: 0 })
  assert.deepEqual(metaKeys(db).filter((k) => ['head', 'bytes', 'cursor'].includes(k)), [])
})

test('an ack that reclaims rows writes the state row once; one that reclaims nothing writes it once too', () => {
  const { db, store, writes } = make({ deleteAckedLiveRows: true })
  for (let i = 1; i <= 3; i += 1) assert.equal(drop(store, i).status, 202)

  let r = writes(() => store.ack(2))
  assert.equal(r.out.cursor, 2)
  assert.deepEqual(r.kinds, ['inbox', 'meta'], 'the DELETE of the acked rows, then ONE meta write for cursor and bytes together')
  assert.deepEqual(stRow(db), { h: 3, b: actualBytes(db), c: 2 })
  assert.deepEqual(db.prepare('SELECT seq FROM inbox ORDER BY seq').all().map((x) => x.seq), [3])

  r = writes(() => store.ack(2))
  assert.equal(r.out.cursor, 2)
  assert.deepEqual(r.kinds, ['meta'], 'nothing left to reclaim: the cursor goes alone')
  assert.deepEqual(stRow(db), { h: 3, b: actualBytes(db), c: 2 })
})

test('without reclaiming, an ack writes only the cursor, keeps the rows, clamps to head and never goes back', () => {
  const { db, store, writes } = make()
  for (let i = 1; i <= 3; i += 1) assert.equal(drop(store, i).status, 202)
  const bytes = actualBytes(db)
  let r = writes(() => store.ack(100))
  assert.equal(r.out.cursor, 3, 'clamped to the head')
  assert.deepEqual(r.kinds, ['meta'])
  assert.equal(store.ack(1).cursor, 3, 'an older ack never moves the cursor back')
  assert.deepEqual(stRow(db), { h: 3, b: bytes, c: 3 })
  assert.equal(actualBytes(db), bytes, 'no rows were deleted')
  assert.equal(store.ack(-1).status, 400)
  assert.equal(store.ack(1.5).status, 400)
})

test('a new store over the same database (the Durable Object woke up) sees the same counters and carries on', () => {
  const { db, store, mk } = make({ deleteAckedLiveRows: true })
  for (let i = 1; i <= 3; i += 1) assert.equal(drop(store, i).status, 202)
  store.ack(2)
  const woke = mk()
  assert.deepEqual(woke.head(), store.head())
  const next = drop(woke, 4)
  assert.equal(next.status, 202)
  assert.equal(next.seq, 4)
  assert.deepEqual(stRow(db), { h: 4, b: actualBytes(db), c: 2 })
})

test('an inbox written by the older layout is read as it was, and moved over on its first write', () => {
  const { db, store, mk } = make()
  for (let i = 1; i <= 3; i += 1) assert.equal(drop(store, i).status, 202)
  const bytes = stRow(db).b
  // Rewrite the counters the way the older code kept them: three rows, no `st`.
  db.prepare("DELETE FROM meta WHERE k = 'st'").run()
  for (const [k, v] of [['head', 3], ['bytes', bytes], ['cursor', 1]]) {
    db.prepare('INSERT INTO meta (k, v) VALUES (?, ?)').run(k, String(v))
  }
  const old = mk()
  assert.deepEqual(old.head(), { exists: true, seqHead: 3, floor: 1, cursor: 1, bytes })
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM meta WHERE k = 'st'").get().n, 0, 'reading alone writes nothing')

  const next = drop(old, 4)
  assert.equal(next.status, 202)
  assert.equal(next.seq, 4, 'numbering continues from the old head')
  assert.deepEqual(stRow(db), { h: 4, b: actualBytes(db), c: 1 }, 'the old cursor came along')
  const keys = metaKeys(db)
  for (const k of ['head', 'bytes', 'cursor']) assert.ok(!keys.includes(k), `${k} row removed`)
  assert.equal(store.head().exists, true)
})

test('an older-layout inbox with no stored byte total recounts it', () => {
  const { db, store, mk } = make()
  for (let i = 1; i <= 3; i += 1) assert.equal(drop(store, i).status, 202)
  db.prepare("DELETE FROM meta WHERE k = 'st'").run()
  db.prepare('INSERT INTO meta (k, v) VALUES (?, ?)').run('head', '3')
  db.prepare('INSERT INTO meta (k, v) VALUES (?, ?)').run('cursor', '0')
  const old = mk()
  assert.equal(old.head().bytes, actualBytes(db))
  assert.equal(drop(old, 4).seq, 4)
  assert.deepEqual(stRow(db), { h: 4, b: actualBytes(db), c: 0 })
})

for (const bad of ['garbage', '', 'null', '[]', '{"h":"x","b":1,"c":0}', '{"h":-1,"b":1,"c":0}', '{"h":1.5,"b":1,"c":0}', '{"h":3,"b":"zzz","c":0}', '{"h":3,"c":0}']) {
  test(`a damaged state row (${JSON.stringify(bad)}) never hands out a stored seq and recounts bytes`, () => {
    const { db, store, mk } = make()
    for (let i = 1; i <= 3; i += 1) assert.equal(drop(store, i).status, 202)
    db.prepare("UPDATE meta SET v = ? WHERE k = 'st'").run(bad)
    const woke = mk()
    assert.equal(woke.head().seqHead, 3, 'raised to the highest stored seq')
    assert.equal(woke.head().bytes, actualBytes(db))
    const next = drop(woke, 4)
    assert.equal(next.status, 202)
    assert.equal(next.seq, 4)
    assert.deepEqual(stRow(db), { h: 4, b: actualBytes(db), c: 0 }, 'repaired by the next write')
  })
}

test('retention and revoking keep the byte total right and never move head back', () => {
  const { db, store, writes, setClock } = make({ retentionMs: 3_600_000 })
  for (let i = 1; i <= 3; i += 1) assert.equal(drop(store, i).status, 202)
  setClock((NOW_SEC + 7200) * 1000)
  const r = writes(() => store.prune())
  assert.deepEqual(r.kinds, ['inbox', 'meta'])
  assert.equal(actualBytes(db), 0)
  assert.deepEqual(stRow(db), { h: 3, b: 0, c: 0 })
  assert.deepEqual(store.head(), { exists: true, seqHead: 3, floor: 4, cursor: 0, bytes: 0 })

  const other = make()
  for (let i = 1; i <= 3; i += 1) assert.equal(drop(other.store, i).status, 202)
  assert.equal(other.store.revokeCap({ capId: 'cap-pair-1' }).status, 200)
  assert.deepEqual(stRow(other.db), { h: 3, b: 0, c: 0 })
})

test('destroying the inbox removes the state row with the rest', () => {
  const { db, store } = make()
  drop(store, 1)
  store.destroy()
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM meta').get().n, 0)
  assert.equal(store.head().exists, false)
})

// The state row can lag the newest stored row if the process died between the INSERT and the state write.
// The next seq is then already taken: the drop must repair from the newest row, once, and keep the counters exact.
for (const lag of [1, 2]) {
  test(`a state row ${lag} behind the newest stored row is repaired by the next drop; head and bytes come out exact`, async () => {
    const { db, store, mk, writes } = await make()
    for (let i = 1; i <= 3; i += 1) assert.equal(drop(store, i).status, 202)
    // What a crash leaves: the rows are stored, the state row (head AND byte total) still says `lag` fewer.
    const lost = db.prepare(
      `SELECT COALESCE(SUM(length(src) + length(id) + length(kind) + length(ct) + length(capId) + 32), 0) AS n
       FROM inbox WHERE seq > ?`,
    ).get(3 - lag).n
    const st = stRow(db)
    db.prepare("UPDATE meta SET v = ? WHERE k = 'st'").run(JSON.stringify({ h: 3 - lag, b: st.b - Number(lost), c: st.c }))
    const woke = mk()

    const { out, kinds } = writes(() => drop(woke, 4))
    assert.equal(out.status, 202)
    assert.equal(out.seq, 4, 'numbering continues after the newest stored row')
    assert.deepEqual(db.prepare('SELECT seq FROM inbox ORDER BY seq').all().map((r) => r.seq), [1, 2, 3, 4])
    assert.deepEqual(stRow(db), { h: 4, b: actualBytes(db), c: 0 }, 'head repaired and the byte total counted afresh')
    assert.deepEqual(woke.head(), { exists: true, seqHead: 4, floor: 1, cursor: 0, bytes: actualBytes(db) })
    assert.deepEqual(kinds, ['inbox', 'inbox', 'meta', 'caps'], 'the failed INSERT, the repaired one, ONE state write, the cap counter')

    // The inbox carries on normally, and the per-cap byte quota was rebuilt rather than double-counted.
    const next = drop(woke, 5)
    assert.equal(next.status, 202)
    assert.equal(next.seq, 5)
    assert.deepEqual(stRow(db), { h: 5, b: actualBytes(db), c: 0 })
  })
}

test('after a repair, an ack that reclaims rows keeps the byte total exact', async () => {
  const { db, store, mk } = await make({ deleteAckedLiveRows: true })
  for (let i = 1; i <= 3; i += 1) assert.equal(drop(store, i).status, 202)
  const st = stRow(db)
  const lost = db.prepare(
    `SELECT COALESCE(SUM(length(src) + length(id) + length(kind) + length(ct) + length(capId) + 32), 0) AS n FROM inbox WHERE seq > 2`,
  ).get().n
  db.prepare("UPDATE meta SET v = ? WHERE k = 'st'").run(JSON.stringify({ h: 2, b: st.b - Number(lost), c: 0 }))
  const woke = mk()
  assert.equal(drop(woke, 4).seq, 4)
  assert.equal(woke.ack(4).cursor, 4)
  assert.deepEqual(db.prepare('SELECT seq FROM inbox ORDER BY seq').all(), [], 'every acked msg row reclaimed')
  assert.deepEqual(stRow(db), { h: 4, b: 0, c: 4 })
})

test('a message stored just before the crash and sent again is stored again under a new seq (the receiver dedupes by id)', async () => {
  const { db, store, mk } = await make()
  for (let i = 1; i <= 3; i += 1) assert.equal(drop(store, i).status, 202)
  const st = stRow(db)
  db.prepare("UPDATE meta SET v = ? WHERE k = 'st'").run(JSON.stringify({ h: 2, b: st.b, c: 0 }))
  const woke = mk() // the in-memory duplicate cache is empty after a restart
  const again = drop(woke, 3)
  assert.equal(again.status, 202)
  assert.equal(again.seq, 4)
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM inbox WHERE id = ?').get(String(3).padStart(16, '0')).n, 2,
    'two rows carry the same id: the node keeps no durable id index. If one is ever added, this becomes a 409 and this test changes.')
  assert.deepEqual(stRow(db), { h: 4, b: actualBytes(db), c: 0 })
})

test('an INSERT that fails for another reason is rethrown, nothing is stored, and the inbox keeps working', async () => {
  const db = new DatabaseSync(':memory:')
  let failNext = false
  const sql = {
    all: (q, ...p) => {
      if (failNext && /^\s*INSERT INTO inbox\b/i.test(q)) { failNext = false; throw new Error('disk full') }
      return db.prepare(q).all(...p).map((r) => ({ ...r }))
    },
  }
  const store = new InboxStore({ sql, inbox: INBOX, now: () => NOW_SEC * 1000 })
  assert.equal(store.registerCap({
    capId: 'cap-pair-1', kind: 'pair', hash: HASH, expAt: NOW_SEC + 3600, owner: OWNER,
  }).status, 200)
  assert.equal(drop(store, 1).status, 202)
  const before = stRow(db)
  failNext = true
  assert.throws(() => drop(store, 2), /disk full/)
  assert.deepEqual(db.prepare('SELECT seq FROM inbox ORDER BY seq').all().map((r) => r.seq), [1])
  assert.deepEqual(stRow(db), before, 'the state row did not move')
  assert.equal(drop(store, 2).seq, 2)
})

test('source contract: the three counters are written only through the state row, and enqueue writes head and bytes together', () => {
  const src = readFileSync(fileURLToPath(new URL('../inbox.js', import.meta.url)), 'utf8')
  assert.equal(/#setMeta\('(head|bytes|cursor)'/.test(src), false, 'no direct write of the old rows')
  assert.equal((src.match(/this\.#setMeta\('st'/g) ?? []).length, 1, 'exactly one place writes the state row')
  assert.match(src, /this\.#commit\(\{ head: seq, bytes: repaired \? this\.#recount\(\) : this\.#bytes\(\) \+ rowBytes \}\)/)
  // The repair: the newest row is read only inside the catch, and anything but "the seq is taken" is rethrown.
  const drop = src.slice(src.indexOf('  drop(input = {}) {'), src.indexOf('issueVerifyNonce()'))
  assert.match(drop, /if \(top === null \|\| top < seq\) throw e/)
  assert.ok(drop.indexOf('SELECT MAX(seq) AS n FROM inbox') > drop.indexOf('} catch (e) {'), 'the newest row is read only after a failed INSERT')
  assert.match(drop, /if \(!repaired\) this\.#addCapBytes\(cap\.capId, rowBytes\)/)
  assert.equal(/this\.#putBytes\(this\.#bytes\(\) \+ rowBytes\)/.test(src), false, 'enqueue no longer writes bytes separately')
  assert.match(src, /const reclaimed = \(this\.#reclaimAckedRows \|\| this\.#deleteAckedLiveRows\)/)
})
