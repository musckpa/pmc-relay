// §7.7 live-only conversation messages (decision 2026-11-25).
//
// Before MLS a `msg` Drop has no forward secrecy, so the Inbox only relays it
// to a connected hub: with no hub it answers 425 `peer-offline` and stores
// nothing; acknowledged `msg` rows are deleted when the store is configured
// like the production Durable Object. Control messages keep waiting offline.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import {
  InboxStore, hashDropToken,
  INBOX_LIVE_ONLY_KINDS, INBOX_PEER_OFFLINE_STATUS, INBOX_PEER_OFFLINE_RETRY_SEC,
} from '../inbox.js'

const INBOX = 'L'.repeat(22)
const OWNER = { address: '0x' + 'aa'.repeat(20), dh: 'C'.repeat(43) }
const NOW_SEC = 1_800_000_000
const PAIR_TOKEN = 'P'.repeat(43)
const PAIR_HASH = await hashDropToken(PAIR_TOKEN)

const make = async (opts = {}) => {
  const db = new DatabaseSync(':memory:')
  const sql = { all: (q, ...p) => db.prepare(q).all(...p).map((r) => ({ ...r })) }
  const store = new InboxStore({ sql, inbox: INBOX, now: () => NOW_SEC * 1000, ...opts })
  assert.equal(store.registerCap({
    capId: 'cap-pair-live', kind: 'pair', hash: PAIR_HASH, expAt: NOW_SEC + 3600, owner: OWNER,
  }).status, 200)
  return { db, store }
}

const drop = (store, over = {}) => store.drop({
  hash: PAIR_HASH, id: '1'.repeat(16), ts: NOW_SEC, ct: 'AQIDBA', kind: 'msg', ...over,
})

// Worker verifies the HMAC receipt; these protocol tests supply the resulting
// consumed marker directly so the SQL commit path is exercised.
const authorized = (id, hash = PAIR_HASH) => ({
  retryAuthorized: true,
  fastConsumed: { marker: `${hash}:${id}`, exp: NOW_SEC + 60 },
})

const rows = (db) => db.prepare('SELECT seq, kind FROM inbox ORDER BY seq').all().map((r) => ({ ...r }))
const usedToday = (db) => Number(db.prepare('SELECT usedToday FROM caps').get().usedToday)

test('only conversation messages are live-only', () => {
  assert.deepEqual(INBOX_LIVE_ONLY_KINDS, ['msg'])
})

test('a msg Drop for an offline hub is refused with peer-offline and leaves nothing behind', async () => {
  const { db, store } = await make()
  const r = drop(store, { online: false })
  assert.equal(r.status, INBOX_PEER_OFFLINE_STATUS)
  assert.equal(r.error, 'peer-offline')
  assert.equal(r.retryAfter, INBOX_PEER_OFFLINE_RETRY_SEC)
  assert.equal(r.row, undefined)
  assert.deepEqual(rows(db), [], 'no ciphertext stored')
  assert.equal(store.head().seqHead, 0)
  assert.equal(usedToday(db), 0, 'an offline peer costs no daily budget')
})

test('the status is outside every existing client class', () => {
  // 409 = already stored (success), 404/410 = re-plan, 429 = quota, 5xx = failover.
  assert.ok(![409, 404, 410, 429].includes(INBOX_PEER_OFFLINE_STATUS))
  assert.ok(INBOX_PEER_OFFLINE_STATUS >= 400 && INBOX_PEER_OFFLINE_STATUS < 500)
})

test('control messages still wait for an offline hub', async () => {
  const { db, store } = await make()
  const r = drop(store, { kind: 'ctl', online: false })
  assert.equal(r.status, 202)
  assert.deepEqual(rows(db), [{ seq: 1, kind: 'ctl' }])
})

test('a msg Drop for a connected hub is stored and returned as a frame for live push', async () => {
  const { store } = await make()
  const r = drop(store, { online: true })
  assert.equal(r.status, 202)
  assert.deepEqual(r.row, { seq: 1, ts: NOW_SEC, src: 'drop', id: '1'.repeat(16), kind: 'msg', ct: 'AQIDBA', capId: 'cap-pair-live' })
})

test('an already-stored resend is still a 409 success while the peer is offline', async () => {
  const { store } = await make()
  assert.equal(drop(store, { online: true }).status, 202)
  const again = drop(store, { online: false })
  assert.equal(again.status, 409)
  assert.equal(again.deduped, true)
})

test('token checks still come first: an offline peer does not reveal itself to a bad token', async () => {
  const { store } = await make()
  const r = store.drop({ hash: 'Z'.repeat(43), id: '2'.repeat(16), ts: NOW_SEC, ct: 'AQIDBA', kind: 'msg', online: false })
  assert.equal(r.status, 401)
})

test('direct callers that do not pass online keep stored delivery', async () => {
  const { db, store } = await make()
  assert.equal(drop(store).status, 202)
  assert.equal(rows(db).length, 1)
})

test('CH-OFF-06: acked rows are reclaimable (deleteAckedLiveRows reclaims live-only rows)', async () => {
  const { db, store } = await make({ deleteAckedLiveRows: true })
  assert.equal(drop(store, { id: '1'.repeat(16), online: true }).status, 202)
  assert.equal(drop(store, { id: '2'.repeat(16), kind: 'ctl', online: true }).status, 202)
  assert.equal(drop(store, { id: '3'.repeat(16), online: true }).status, 202)
  const before = store.head()

  assert.equal(store.ack(2).cursor, 2)
  assert.deepEqual(rows(db), [{ seq: 2, kind: 'ctl' }, { seq: 3, kind: 'msg' }], 'acked msg reclaimed; acked ctl retained')

  // Sync from the persisted cursor sees no hole and no false gap.
  const s = store.sync(2)
  assert.equal(s.gap, false)
  assert.deepEqual(s.messages.map((m) => m.seq), [3])

  // The running byte total follows the deletion.
  assert.ok(store.head().bytes < before.bytes)
  assert.equal(store.head().bytes, Number(db.prepare('SELECT SUM(length(src) + length(id) + length(kind) + length(ct) + length(capId) + 32) AS n FROM inbox').get().n))

  assert.equal(store.ack(3).cursor, 3)
  assert.deepEqual(rows(db), [{ seq: 2, kind: 'ctl' }], 'msg reclaimed; retained ctl remains until prune/destroy')
  assert.equal(store.sync(3).gap, false)
})

test('without the option, ack keeps rows until retention (§7.3 default)', async () => {
  const { db, store } = await make()
  assert.equal(drop(store, { online: true }).status, 202)
  store.ack(1)
  assert.equal(rows(db).length, 1)
})

test('§7.10 fastMsg: online msg returns 202 pushed, no row/quota, retry stores durably once', async () => {
  const { db, store } = await make({ fastMsg: true })
  const r = drop(store, { online: true })
  assert.equal(r.status, 202)
  assert.equal(r.pushed, true)
  assert.equal(r.ok, true)
  assert.deepEqual(rows(db), [], 'pushed fast path must not store row')
  assert.equal(usedToday(db), 0, 'pushed fast path must not consume daily quota')

  // retry:true with a verified receipt downgrades to durable store
  const d = drop(store, { online: true, retry: true, ...authorized('1'.repeat(16)) })
  assert.equal(d.status, 202)
  assert.equal(d.pushed, undefined)
  assert.equal(d.row.seq, 1)
  assert.deepEqual(rows(db), [{ seq: 1, kind: 'msg' }])
  assert.equal(usedToday(db), 1)

  // duplicate retry is idempotent
  const dup = drop(store, { online: true, retry: true, ...authorized('1'.repeat(16)) })
  assert.equal(dup.status, 409)
  assert.equal(dup.seq, 1)
})

test('§7.10 fastMsg: ctl/fr never get pushed fast path', async () => {
  const { db, store } = await make({ fastMsg: true })
  const ctl = drop(store, { kind: 'ctl', online: true })
  assert.equal(ctl.status, 202)
  assert.equal(ctl.pushed, undefined)
  assert.equal(ctl.row.seq, 1)
  assert.deepEqual(rows(db), [{ seq: 1, kind: 'ctl' }])
})

test('§7.10: retry=true rejected for non-msg kind', async () => {
  const { store } = await make({ fastMsg: true })
  const r = store.drop({ hash: PAIR_HASH, id: '9'.repeat(16), ts: NOW_SEC, ct: 'AQ', kind: 'ctl', retry: true, online: true })
  assert.equal(r.status, 400)
  assert.equal(r.error, 'bad-retry-kind')
})

test('§7.10: retry without a verified receipt is fail-closed', async () => {
  const { db, store } = await make({ fastMsg: true })
  assert.equal(drop(store, { online: true }).pushed, true)
  const r = drop(store, { online: true, retry: true })
  assert.equal(r.status, 401)
  assert.equal(r.error, 'receipt-required')
  assert.deepEqual(rows(db), [])
  assert.equal(usedToday(db), 0)
})

test('§7.10: a consumed receipt cannot authorize a second row', async () => {
  const { db, store } = await make({ fastMsg: true, ratePerMin: 200 })
  const a = drop(store, { online: true, retry: true, ...authorized('a'.repeat(16)) })
  assert.equal(a.status, 202)
  const b = drop(store, {
    id: 'b'.repeat(16), online: true, retry: true, ...authorized('b'.repeat(16)),
    hash: PAIR_HASH,
  })
  assert.equal(b.status, 202)
  const replay = drop(store, {
    id: 'c'.repeat(16), online: true, retry: true,
    retryAuthorized: true, fastConsumed: { marker: `${PAIR_HASH}:${'a'.repeat(16)}`, exp: NOW_SEC + 60 },
  })
  assert.equal(replay.status, 401)
  assert.equal(replay.error, 'receipt-used')
  assert.equal(rows(db).length, 2)
})

test('§7.10: fast downgrade quota is capped per token per day', async () => {
  const { store } = await make({ fastMsg: true, ratePerMin: 200 })
  for (let i = 0; i < 100; i++) {
    const id = String(i + 1000).padStart(16, '0')
    const r = store.drop({ hash: PAIR_HASH, id, ts: NOW_SEC, ct: 'AQ', kind: 'msg', retry: true, online: true, ...authorized(id) })
    assert.equal(r.status, 202, `drop ${i} should store`)
  }
  const overId = String(2000).padStart(16, '0')
  const over = store.drop({ hash: PAIR_HASH, id: overId, ts: NOW_SEC, ct: 'AQ', kind: 'msg', retry: true, online: true, ...authorized(overId) })
  assert.equal(over.status, 429)
  assert.equal(over.error, 'rate')
  assert.equal(over.reason, 'fast-downgrade-quota')
  assert.equal(store.fastStats().downgradeQuota, 1)
})

test('§7.10: group push tokens never use the pushed fast path', async () => {
  const { db, store } = await make({ fastMsg: true })
  const hash = await hashDropToken('G'.repeat(43))
  assert.equal(store.registerCap({
    capId: 'cap-push-1', kind: 'push', hash, expAt: NOW_SEC + 3600, owner: OWNER,
  }).status, 200)
  const r = store.drop({ hash, id: '3'.repeat(16), ts: NOW_SEC, ct: 'AQ', kind: 'push', online: true })
  assert.equal(r.status, 202)
  assert.equal(r.pushed, undefined)
  assert.equal(r.row.seq, 1)
  assert.deepEqual(rows(db), [{ seq: 1, kind: 'push' }])
})

test('§7.10: fast-path observability records counts only, never ids or plaintext', async () => {
  const { store } = await make({ fastMsg: true, ratePerMin: 200 })
  assert.deepEqual(store.fastStats(), { pushed: 0, pushedDuplicates: 0, downgrades: 0, downgradeQuota: 0 })

  const first = drop(store, { online: true })
  assert.equal(first.pushed, true)
  drop(store, { online: true }) // same id: ephemeral duplicate
  const stored = drop(store, { online: true, retry: true, ...authorized('1'.repeat(16)) })
  assert.equal(stored.row.seq, 1)
  assert.deepEqual(store.fastStats(), { pushed: 1, pushedDuplicates: 1, downgrades: 1, downgradeQuota: 0 })

  const stats = store.fastStats()
  const wire = JSON.stringify(stats)
  assert.ok(!wire.includes(PAIR_TOKEN))
  assert.ok(!wire.includes(first.row.ct))
  assert.ok(!wire.includes(first.row.id))
})

test('§7.10: an offline retry consumes no downgrade quota and stores nothing', async () => {
  const { db, store } = await make({ fastMsg: true })
  const offline = drop(store, { online: true })
  assert.equal(offline.pushed, true)
  const auth = authorized('1'.repeat(16))
  const r = drop(store, { online: false, retry: true, ...auth })
  assert.equal(r.status, INBOX_PEER_OFFLINE_STATUS)
  assert.equal(r.error, 'peer-offline')
  assert.deepEqual(rows(db), [])
  const dg = db.prepare('SELECT dgToday FROM caps').get()
  assert.equal(Number(dg.dgToday), 0)

  // A subsequent online retry still has the full daily allowance and marker.
  const stored = drop(store, { online: true, retry: true, ...auth })
  assert.equal(stored.status, 202)
  assert.equal(stored.row.seq, 1)
  assert.equal(Number(db.prepare('SELECT dgToday FROM caps').get().dgToday), 1)
})
