// Batched room-log cursor writes (design §7.3, G9/C2).
// A per-message cursor write burns the free-tier write budget; acks coalesce
// into one write per 20 messages or 10 seconds of idle time, per member tag.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { LogAckBuffer, LOG_ACK_BATCH, LOG_ACK_IDLE_MS, LogStore } from '../log.js'

const TAG_A = 'A'.repeat(22)
const TAG_B = 'B'.repeat(22)
const AUTH = 'C'.repeat(43)
const ID = (i) => String(i).padStart(16, '0')
const frame = (id) => ({ id, epoch: 0, kind: 'app', ct: 'AQIDBA' })

const makeDb = () => {
  const db = new DatabaseSync(':memory:')
  const writes = { cursors: 0 }
  const raw = db.prepare.bind(db)
  const sql = {
    all: (q, ...p) => {
      if (q.includes('INTO cursors')) writes.cursors += 1
      return raw(q).all(...p).map((r) => ({ ...r }))
    },
  }
  return { db, sql, writes }
}

const makeStore = (opts = {}) => {
  const { db, sql, writes } = makeDb()
  let now = 1_000
  const store = new LogStore({ sql, room: 'r1', now: () => now, ...opts })
  return { db, store, writes, adv: (ms) => { now += ms } }
}

test('ack buffer flushes on the 20th message and keeps tags independent', () => {
  const b = new LogAckBuffer()
  assert.equal(LOG_ACK_BATCH, 20)
  for (let i = 1; i < LOG_ACK_BATCH; i++) assert.equal(b.push(TAG_A, i, 1_000), null)
  assert.equal(b.peek(TAG_A), LOG_ACK_BATCH - 1)
  assert.equal(b.push(TAG_A, LOG_ACK_BATCH, 1_000), LOG_ACK_BATCH)
  assert.equal(b.push(TAG_A, 99, 1_000), null)
  assert.equal(b.push(TAG_B, 3, 1_000), null)
  assert.equal(b.peek(TAG_B), 3)
  assert.equal(b.take(TAG_A), 99)
  assert.equal(b.take(TAG_A), null)
})

test('ack buffer flushes after 10s idle, on push and on maybeFlush', () => {
  assert.equal(LOG_ACK_IDLE_MS, 10_000)
  const b = new LogAckBuffer()
  assert.equal(b.push(TAG_A, 4, 1_000), null)
  assert.equal(b.push(TAG_A, 7, 1_000 + LOG_ACK_IDLE_MS), 7)
  assert.equal(b.push(TAG_A, 8, 1_000 + LOG_ACK_IDLE_MS), null)
  assert.deepEqual(b.maybeFlush(1_000 + 2 * LOG_ACK_IDLE_MS), [[TAG_A, 8]])
  assert.deepEqual(b.maybeFlush(1_000 + 2 * LOG_ACK_IDLE_MS), [])
})

test('LogStore writes one cursor row per batch while cursor() sees buffered acks', async () => {
  const { db, store, writes } = makeStore()
  await store.checkAuth(AUTH, true)
  for (let i = 1; i <= 20; i++) await store.append({ tag: TAG_A, ...frame(ID(i)) })

  for (let i = 1; i < LOG_ACK_BATCH; i++) await store.ack(TAG_A, i)
  assert.equal(writes.cursors, 0)
  assert.equal(store.cursor(TAG_A), LOG_ACK_BATCH - 1)
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM cursors').get().n, 0)

  await store.ack(TAG_A, LOG_ACK_BATCH)
  assert.equal(writes.cursors, 1)
  assert.equal(db.prepare('SELECT last_seq FROM cursors').get().last_seq, LOG_ACK_BATCH)
})

test('LogStore flushes an idle cursor on the next activity and on explicit flush', async () => {
  const { db, store, writes, adv } = makeStore()
  await store.checkAuth(AUTH, true)
  await store.append({ tag: TAG_A, ...frame(ID(1)) })
  await store.append({ tag: TAG_A, ...frame(ID(2)) })

  await store.ack(TAG_A, 1)
  assert.equal(writes.cursors, 0)
  adv(LOG_ACK_IDLE_MS)
  await store.ack(TAG_A, 2)
  assert.equal(writes.cursors, 1)
  assert.equal(db.prepare('SELECT last_seq FROM cursors').get().last_seq, 2)

  await store.ack(TAG_A, 2)
  assert.equal(writes.cursors, 1)
  await store.flushAcks()
  assert.equal(writes.cursors, 2)
})

test('buffered cursors clamp to the head and never regress', async () => {
  const { store } = makeStore()
  await store.checkAuth(AUTH, true)
  await store.append({ tag: TAG_A, ...frame(ID(1)) })
  await store.ack(TAG_A, 99)
  assert.equal(store.cursor(TAG_A), 1)
  await store.flushAcks()
  await store.ack(TAG_A, 0)
  assert.equal(store.cursor(TAG_A), 1)
})
