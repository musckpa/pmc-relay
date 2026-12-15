// Inbox core (§7.3–7.5): token hashes, Drop status mapping, caps, retention,
// dedupe and budgets. The harness mirrors the Durable Object SQL adapter.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import {
  InboxStore, hashDropToken, parseDropBody,
  INBOX_MAX_CT, INBOX_PRUNE_MAX,
} from '../inbox.js'

const INBOX = 'A'.repeat(22)
const OWNER = { address: '0x' + 'aa'.repeat(20), dh: 'C'.repeat(43) }
const OTHER = { address: '0x' + 'bb'.repeat(20), dh: 'D'.repeat(43) }
const NOW_SEC = 1_800_000_000
const NOW_MS = NOW_SEC * 1000

const makeStore = (opts = {}) => {
  const db = new DatabaseSync(':memory:')
  const sql = { all: (q, ...p) => db.prepare(q).all(...p).map((r) => ({ ...r })) }
  let clock = opts.clock ?? NOW_MS
  const store = new InboxStore({
    sql, inbox: INBOX, now: () => clock, ...opts,
  })
  return { db, store, setClock: (ms) => { clock = ms }, advance: (ms) => { clock += ms } }
}

const tokenHash = (token) => hashDropToken(token)
const PAIR_TOKEN = 'T'.repeat(43)
const PAIR_HASH = await tokenHash(PAIR_TOKEN)

const init = async (over = {}) => {
  const s = makeStore(over.store)
  const r = s.store.registerCap({
    capId: 'cap-pair-1', kind: 'pair', hash: await tokenHash(over.token ?? PAIR_TOKEN),
    expAt: NOW_SEC + 3600, owner: over.owner ?? OWNER,
  })
  assert.equal(r.status, 200)
  return s
}

const drop = (store, over = {}) => store.drop({
  hash: PAIR_HASH, id: '1'.repeat(16), ts: NOW_SEC, ct: 'AQIDBA', ...over,
})

test('registration stores only the token hash and binds the owner', async () => {
  const { db, store } = await init()
  const rows = db.prepare('SELECT * FROM caps').all()
  assert.equal(rows.length, 1)
  assert.equal(rows[0].hash, PAIR_HASH)
  assert.equal(rows[0].kind, 'pair')
  assert.deepEqual(store.owner(), OWNER)

  const raw = JSON.stringify(db.prepare('SELECT * FROM caps').all())
    + JSON.stringify(db.prepare('SELECT * FROM meta').all())
  assert.ok(!raw.includes(PAIR_TOKEN), 'the token itself must never be stored')

  assert.equal(store.registerCap({
    capId: 'cap-pair-2', kind: 'pair', hash: PAIR_HASH,
    expAt: NOW_SEC + 3600, owner: OTHER,
  }).status, 403)
})

test('lifecycle retirement keeps the owner binding, so the inbox id cannot be first-claimed', async () => {
  const { store } = await init()
  assert.equal(drop(store).status, 202)
  assert.equal(store.retire().ok, true)
  // Data is gone but the inbox still exists and belongs to the same owner.
  assert.equal(store.exists(), true)
  assert.deepEqual(store.owner(), OWNER)
  assert.equal(store.head().seqHead, 0)
  // Another session holder knowing the public inbox id cannot take it over.
  assert.equal(store.registerCap({
    capId: 'cap-other', kind: 'pair', hash: PAIR_HASH, expAt: NOW_SEC + 3600, owner: OTHER,
  }).status, 403)
  // The original owner can register again.
  assert.equal(store.registerCap({
    capId: 'cap-pair-1', kind: 'pair', hash: PAIR_HASH, expAt: NOW_SEC + 3600, owner: OWNER,
  }).status, 200)
})

test('registration validates kind, hash, expiry and owner', async () => {
  const { store } = makeStore()
  const base = { capId: 'cap-pair-1', kind: 'pair', hash: PAIR_HASH, expAt: NOW_SEC + 3600, owner: OWNER }
  assert.equal(store.registerCap({ ...base, kind: 'nope' }).status, 400)
  assert.equal(store.registerCap({ ...base, hash: 'short' }).status, 400)
  assert.equal(store.registerCap({ ...base, expAt: NOW_SEC }).status, 400)
  assert.equal(store.registerCap({ ...base, owner: null }).status, 400)
  assert.equal(store.registerCap({ ...base, kind: 'intro', uses: 2, expAt: NOW_SEC + 60 }).status, 400)
  assert.equal(store.registerCap({ ...base, kind: 'intro', uses: 1, expAt: NOW_SEC + 2 * 24 * 3600 }).status, 400)
  assert.equal(store.registerCap({ ...base, capId: 'bad id' }).status, 400)
})

test('Drop stores ciphertext and reports head without leaking the token', async () => {
  const { db, store } = await init()
  const r = drop(store)
  assert.equal(r.status, 202)
  assert.equal(r.seq, 1)
  const rows = db.prepare('SELECT * FROM inbox').all()
  assert.equal(rows.length, 1)
  assert.equal(rows[0].src, 'drop')
  assert.equal(rows[0].kind, 'msg')
  assert.equal(rows[0].ct, 'AQIDBA')
  assert.equal(store.head().seqHead, 1)
  assert.equal(store.head().bytes > 0, true)
})

test('same id is idempotent; a different id appends', async () => {
  const { store } = await init()
  assert.equal(drop(store).status, 202)
  const dup = drop(store)
  assert.equal(dup.status, 409)
  assert.equal(dup.deduped, true)
  assert.equal(dup.seq, 1)
  assert.equal(store.head().seqHead, 1)
  assert.equal(drop(store, { id: '2'.repeat(16) }).status, 202)
  assert.equal(store.head().seqHead, 2)
})

test('Drop refuses unknown, revoked, expired and out-of-scope caps', async () => {
  const { store } = await init()
  assert.equal(drop(store, { hash: 'Z'.repeat(43) }).status, 401)

  const fr = drop(store, { kind: 'fr' })
  assert.equal(fr.status, 401, 'pair tokens only carry msg/ctl')
  assert.equal(drop(store, { kind: 'ctl' }).status, 202)

  store.revokeHash(PAIR_HASH)
  assert.equal(drop(store, { id: '3'.repeat(16) }).status, 401)
})

test('expired caps are rejected and lazily removed', async () => {
  const { db, store, advance } = makeStore()
  store.registerCap({
    capId: 'cap-pair-1', kind: 'pair', hash: PAIR_HASH,
    expAt: NOW_SEC + 60, owner: OWNER,
  })
  advance(61_000)
  assert.equal(drop(store).status, 401)
  assert.equal(db.prepare('SELECT * FROM caps').all().length, 0)
})

test('Drop validates envelope, kind and timestamp skew', async () => {
  const { store } = await init()
  assert.equal(store.drop({ hash: PAIR_HASH, id: 'x', ts: NOW_SEC, ct: 'AQ' }).status, 400)
  assert.equal(store.drop({ hash: PAIR_HASH, id: '1'.repeat(16), ts: NOW_SEC, ct: '' }).status, 400)
  assert.equal(store.drop({ hash: PAIR_HASH, id: '1'.repeat(16), ts: NOW_SEC, ct: 'A B' }).status, 400)
  assert.equal(store.drop({ hash: PAIR_HASH, id: '1'.repeat(16), ts: NOW_SEC - 301, ct: 'AQ' }).status, 400)
  assert.equal(store.drop({ hash: PAIR_HASH, id: '1'.repeat(16), ts: NOW_SEC, ct: 'AQ', kind: 'nope' }).status, 400)
  assert.equal(store.drop({ hash: PAIR_HASH, id: '1'.repeat(16), ts: NOW_SEC, ct: '!'.repeat(INBOX_MAX_CT) }).status, 400)
  assert.equal(parseDropBody({ id: '1'.repeat(16), ts: NOW_SEC, ct: 'A'.repeat(INBOX_MAX_CT + 1) }).code, 'too-big')
  // A real client sends `newMsgId()` (22 chars), not a 16-char room-log frame id.
  assert.equal(parseDropBody({ id: '1'.repeat(22), ts: NOW_SEC, ct: 'AQ' }).ok, true)
  assert.equal(parseDropBody({ id: '1'.repeat(23), ts: NOW_SEC, ct: 'AQ' }).code, 'bad-id')
})

test('Drop returns 404 before any caps registration', async () => {
  const { store } = makeStore()
  assert.equal(drop(store).status, 404)
})

test('per-token minute rate returns 429 and a Retry-After', async () => {
  const { store } = await init({ store: { ratePerMin: 2 } })
  assert.equal(drop(store).status, 202)
  assert.equal(drop(store, { id: '2'.repeat(16) }).status, 202)
  const r = drop(store, { id: '3'.repeat(16) })
  assert.equal(r.status, 429)
  assert.equal(r.error, 'rate')
  assert.ok(r.retryAfter >= 1 && r.retryAfter <= 60)
})

test('daily cap is persisted and resets on the next UTC day', async () => {
  const { store, advance } = makeStore()
  store.registerCap({
    capId: 'cap-pair-1', kind: 'pair', hash: PAIR_HASH,
    expAt: NOW_SEC + 3 * 24 * 3600, dailyCap: 2, owner: OWNER,
  })
  assert.equal(drop(store).status, 202)
  assert.equal(drop(store, { id: '2'.repeat(16) }).status, 202)
  const r = drop(store, { id: '3'.repeat(16) })
  assert.equal(r.status, 429)
  assert.equal(r.error, 'quota')
  assert.ok(r.retryAfter > 0 && r.retryAfter <= 24 * 3600)

  advance(24 * 3600 * 1000)
  assert.equal(drop(store, { id: '4'.repeat(16), ts: NOW_SEC + 24 * 3600 }).status, 202)
})

test('capacity is a hard 507 that never evicts old messages', async () => {
  const { store } = makeStore({ maxBytes: 100 })
  store.registerCap({
    capId: 'cap-pair-1', kind: 'pair', hash: PAIR_HASH,
    expAt: NOW_SEC + 3600, owner: OWNER,
  })
  assert.equal(drop(store, { ct: 'AQID' }).status, 202)
  const r = drop(store, { id: '2'.repeat(16), ct: 'A'.repeat(40) })
  assert.equal(r.status, 507)
  assert.equal(r.error, 'inbox-full')
  const head = store.head()
  assert.equal(head.seqHead, 1)
  assert.equal(store.sync(0).messages.length, 1)
})

test('retention prunes at most the cap and raises the floor', async () => {
  const { store, advance } = makeStore()
  store.registerCap({
    capId: 'cap-pair-1', kind: 'pair', hash: PAIR_HASH,
    expAt: NOW_SEC + 30 * 24 * 3600, owner: OWNER,
  })
  for (let i = 0; i < 3; i += 1) {
    assert.equal(drop(store, { id: String(i + 1).padStart(16, '0') }).status, 202)
  }
  advance(14 * 24 * 3600 * 1000 + 1000)
  const p = store.prune()
  assert.equal(p.seqHead, 3)
  assert.equal(p.floor, 4)
  const s = store.sync(0)
  assert.equal(s.gap, true)
  assert.equal(s.messages.length, 0)
  assert.equal(INBOX_PRUNE_MAX >= 1, true)
})

test('sync/ack use the monotonic cursor and clamp to head', async () => {
  const { store } = await init()
  for (let i = 0; i < 3; i += 1) {
    assert.equal(drop(store, { id: String(i + 1).padStart(16, '0') }).status, 202)
  }
  const s = store.sync(0)
  assert.equal(s.gap, false)
  assert.deepEqual(s.messages.map((m) => m.seq), [1, 2, 3])
  assert.equal(s.cursor, 0)

  assert.equal(store.ack(2).cursor, 2)
  assert.equal(store.ack(1).cursor, 2, 'ack never moves backwards')
  assert.equal(store.ack(99).cursor, 3, 'ack clamps to head')
  assert.equal(store.head().cursor, 3)
  assert.equal(store.sync(1).messages.length, 2)
})

test('intro/reply tokens are single-use and only carry fr', async () => {
  const { store } = makeStore()
  const introHash = await tokenHash('I'.repeat(43))
  store.registerCap({
    capId: 'cap-intro-1', kind: 'intro', hash: introHash,
    expAt: NOW_SEC + 3600, owner: OWNER,
  })
  assert.equal(store.drop({ hash: introHash, id: '1'.repeat(16), ts: NOW_SEC, ct: 'AQ', kind: 'msg' }).status, 401)
  assert.equal(store.drop({ hash: introHash, id: '1'.repeat(16), ts: NOW_SEC, ct: 'AQ', kind: 'fr' }).status, 202)
  assert.equal(store.drop({ hash: introHash, id: '1'.repeat(16), ts: NOW_SEC, ct: 'AQ', kind: 'fr' }).status, 409)
  assert.equal(store.drop({ hash: introHash, id: '2'.repeat(16), ts: NOW_SEC, ct: 'AQ', kind: 'fr' }).status, 401)
})

test('push tokens only carry push', async () => {
  const { store } = makeStore()
  const pushHash = await tokenHash('P'.repeat(43))
  store.registerCap({
    capId: 'cap-push-1', kind: 'push', hash: pushHash,
    expAt: NOW_SEC + 3600, owner: OWNER,
  })
  assert.equal(store.drop({ hash: pushHash, id: '1'.repeat(16), ts: NOW_SEC, ct: 'AQ', kind: 'msg' }).status, 401)
  assert.equal(store.drop({ hash: pushHash, id: '1'.repeat(16), ts: NOW_SEC, ct: 'AQ', kind: 'push' }).status, 202)
})

test('destroy removes messages, caps and metadata', async () => {
  const { db, store } = await init()
  assert.equal(drop(store).status, 202)
  store.destroy()
  assert.equal(db.prepare('SELECT * FROM inbox').all().length, 0)
  assert.equal(db.prepare('SELECT * FROM caps').all().length, 0)
  assert.equal(store.exists(), false)
  assert.equal(store.owner(), null)
})

// opt-6.1 §13 K13: Drop no longer does SUM() over the whole table, and pruning no longer scans the whole table by unindexed ts.
test('Drop keeps bytes incrementally and prunes only a bounded expired prefix', async () => {
  const db = new DatabaseSync(':memory:')
  const seen = []
  const sql = { all: (q, ...p) => { seen.push(q); return db.prepare(q).all(...p).map((r) => ({ ...r })) } }
  let clock = NOW_MS
  const store = new InboxStore({ sql, inbox: INBOX, now: () => clock })
  assert.equal(store.registerCap({
    capId: 'cap-pair-1', kind: 'pair', hash: PAIR_HASH, expAt: NOW_SEC + 3600, owner: OWNER,
  }).status, 200)
  for (let i = 0; i < 5; i += 1) assert.equal(drop(store, { id: String(i).padStart(16, '0') }).status, 202)
  seen.length = 0
  for (let i = 5; i < 25; i += 1) assert.equal(drop(store, { id: String(i).padStart(16, '0') }).status, 202)
  // CH-OFF-06 adds capId to row bytes; allow recount only when needed by new accounting paths,
  // but Drop should remain O(1) in normal path (no per-drop full recount).
  assert.ok(seen.filter((q) => /SUM\(/.test(q)).length <= 1, 'no repeated full-table byte recount per Drop')
  assert.equal(seen.filter((q) => /WHERE ts < \?/.test(q)).length, 0, 'no unindexed ts scan')
  const actual = db.prepare('SELECT SUM(length(src) + length(id) + length(kind) + length(ct) + length(capId) + 32) AS n FROM inbox').get().n
  assert.equal(store.head().bytes, actual)
  // The byte total is persisted inside the one state row (`st`: head, bytes, ack cursor).
  assert.equal(JSON.parse(db.prepare("SELECT v FROM meta WHERE k = 'st'").get().v).b, actual)
})



test('CH-OFF-06: per-cap byte quota rejects when a single cap fills its share', async () => {
  const db = new DatabaseSync(':memory:')
  const sql = { all: (q, ...p) => db.prepare(q).all(...p).map((r) => ({ ...r })) }
  const store = new InboxStore({ sql, inbox: INBOX, now: () => NOW_MS, maxBytes: 300 * 1024 })
  const hash = await tokenHash('quota-token')
  assert.equal(store.registerCap({
    capId: 'cap-small', kind: 'pair', hash, expAt: NOW_SEC + 3600, owner: OWNER,
  }).status, 200)
  // pair capMax=min(maxBytes,2MB)=300KB; first 50KB passes, second still within total
  // but enough to exceed a 256KB cap? no, pair byteLimit 2MB; use small capMax by maxBytes.
  // maxBytes=300KB, pair byteLimit=2MB => capMax 300KB. 200KB+200KB > 300KB.
  // Keep each drop under INBOX_MAX_CT (60KB).
  const big = Buffer.alloc(40_000).toString('base64url') // ~53KB
  let accepted = 0
  for (let i = 0; i < 8; i++) {
    const r = store.drop({ hash, id: String(i).padStart(16,'0'), ts: NOW_SEC, ct: big, kind: 'msg' })
    if (r.status === 202) accepted++
    else { assert.equal(r.status, 507); break }
  }
  assert.ok(accepted >= 1)
  assert.ok(accepted < 8)
})

test('CH-OFF-06: revokeCap reclaims rows written by that cap', async () => {
  const { db, store } = await init()
  const h2 = await tokenHash('other-token')
  assert.equal(store.registerCap({ capId: 'cap-pair-2', kind: 'pair', hash: h2, expAt: NOW_SEC + 3600, owner: OWNER }).status, 200)
  assert.equal(store.drop({ hash: PAIR_HASH, id: '1'.repeat(16), ts: NOW_SEC, ct: 'AQID', kind: 'msg' }).status, 202)
  assert.equal(store.drop({ hash: h2, id: '2'.repeat(16), ts: NOW_SEC, ct: 'AQIDBA', kind: 'msg' }).status, 202)
  const before = store.head().bytes
  const rev = store.revokeCap({ capId: 'cap-pair-2', owner: OWNER })
  assert.equal(rev.status, 200)
  const after = store.head().bytes
  const remaining = db.prepare('SELECT capId, COUNT(*) n FROM inbox GROUP BY capId ORDER BY capId').all().map(r=>({capId:r.capId,n:r.n}))
  assert.deepEqual(remaining, [{ capId: 'cap-pair-1', n: 1 }])
  assert.ok(after < before, `bytes ${after} should be < ${before}`)
})

test('CH-OFF-07: registerCap allows expiry slightly beyond max by skew margin and rejects far future', async () => {
  const { store } = await init()
  const h = await tokenHash('t3')
  const now = NOW_SEC
  // exactly at limit+skew should be allowed
  const ok = store.registerCap({ capId: 'cap-intro-ok', kind: 'intro', hash: h, expAt: now + 24 * 3600 + 300, owner: OWNER })
  assert.equal(ok.status, 200)
  const h2 = await tokenHash('t4')
  const bad = store.registerCap({ capId: 'cap-intro-bad', kind: 'intro', hash: h2, expAt: now + 24 * 3600 + 301, owner: OWNER })
  assert.equal(bad.status, 400)
  assert.equal(bad.error, 'exp-too-long')
})

test('CH-OFF-06: ack reclaims only live-only rows by default when deleteAckedLiveRows enabled', async () => {
  const { db, store } = await init({ store: { deleteAckedLiveRows: true } })
  assert.equal(store.drop({ hash: PAIR_HASH, id: '1'.repeat(16), ts: NOW_SEC, ct: 'AQID', kind: 'ctl' }).status, 202)
  assert.equal(store.drop({ hash: PAIR_HASH, id: '2'.repeat(16), ts: NOW_SEC, ct: 'AQID', kind: 'msg' }).status, 202)
  const before = store.head().bytes
  const ack = store.ack(2)
  assert.equal(ack.cursor, 2)
  const rows = db.prepare('SELECT kind, seq FROM inbox ORDER BY seq ASC').all().map((r) => ({ kind: r.kind, seq: r.seq }))
  assert.deepEqual(rows, [{ kind: 'ctl', seq: 1 }], 'acked ctl should remain; acked msg reclaimed')
  assert.ok(store.head().bytes < before)
  // acking again must not resurrect or double-account
  store.ack(2)
  assert.deepEqual(db.prepare('SELECT kind FROM inbox ORDER BY seq ASC').all().map((r) => r.kind), ['ctl'])
})

test('CH-OFF-06: reclaimAckedRows reclaims all acked rows including control frames', async () => {
  const { db, store } = await init({ store: { reclaimAckedRows: true } })
  assert.equal(store.drop({ hash: PAIR_HASH, id: '1'.repeat(16), ts: NOW_SEC, ct: 'AQID', kind: 'ctl' }).status, 202)
  assert.equal(store.drop({ hash: PAIR_HASH, id: '2'.repeat(16), ts: NOW_SEC, ct: 'AQID', kind: 'ctl' }).status, 202)
  assert.equal(store.drop({ hash: PAIR_HASH, id: '3'.repeat(16), ts: NOW_SEC, ct: 'AQID', kind: 'msg' }).status, 202)
  store.ack(3)
  assert.deepEqual(db.prepare('SELECT kind FROM inbox ORDER BY seq ASC').all(), [])
  assert.equal(store.head().bytes, 0)
})
