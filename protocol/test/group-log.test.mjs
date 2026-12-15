import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import {
  LOG_GENESIS_H, groupLogHash, LogStore,
} from '../log.js'
import { GroupStore, parseGroupFrame } from '../group.js'
import { b64u } from '../crypto.js'
import { groupCreateBytes, verifyGroupCreate } from '../guard.js'

const makeDb = () => {
  const db = new DatabaseSync(':memory:')
  const sql = { all: (q, ...p) => db.prepare(q).all(...p).map((r) => ({ ...r })) }
  return { db, sql }
}

const TAG = 'A'.repeat(22)
const ID = '1'.repeat(16)
const CT = 'AQIDBA'
const OWNER = 'B'.repeat(87)

/** Independent re-implementation of the documented byte layout. */
const specHash = ({ prev = Buffer.alloc(32), seq = 1, epoch = 0, kind = 'app', tag = TAG, id = ID, ct = CT }) => {
  const u64 = (n) => {
    const b = Buffer.alloc(8)
    b.writeBigUInt64BE(BigInt(n))
    return b
  }
  return createHash('sha256')
    .update(prev)
    .update(u64(seq))
    .update(u64(epoch))
    .update(Buffer.from([kind === 'app' ? 0 : 1]))
    .update(Buffer.from(tag))
    .update(Buffer.from(id))
    .update(Buffer.from(ct))
    .digest('base64url')
}

test('groupLogHash matches the documented byte layout', async () => {
  assert.equal(await groupLogHash(LOG_GENESIS_H, 1, TAG, ID, 0, 'app', CT), specHash({}))
})

test('groupLogHash binds epoch and kind', async () => {
  const app0 = await groupLogHash(LOG_GENESIS_H, 1, TAG, ID, 0, 'app', CT)
  const app1 = await groupLogHash(LOG_GENESIS_H, 1, TAG, ID, 1, 'app', CT)
  const commit0 = await groupLogHash(LOG_GENESIS_H, 1, TAG, ID, 0, 'commit', CT)
  assert.notEqual(app0, app1)
  assert.notEqual(app0, commit0)
  assert.equal(app0.length, 43)
})

test('groupLogHash rejects malformed inputs', async () => {
  await assert.rejects(() => groupLogHash(LOG_GENESIS_H, -1, TAG, ID, 0, 'app', CT))
  await assert.rejects(() => groupLogHash(LOG_GENESIS_H, 1.5, TAG, ID, 0, 'app', CT))
  await assert.rejects(() => groupLogHash(LOG_GENESIS_H, 1, 'short', ID, 0, 'app', CT))
  await assert.rejects(() => groupLogHash(LOG_GENESIS_H, 1, TAG, 'short', 0, 'app', CT))
  await assert.rejects(() => groupLogHash(LOG_GENESIS_H, 1, TAG, ID, -1, 'app', CT))
  await assert.rejects(() => groupLogHash(LOG_GENESIS_H, 1, TAG, ID, 0, 'other', CT))
  await assert.rejects(() => groupLogHash(LOG_GENESIS_H, 1, TAG, ID, 0, 'app', ''))
  await assert.rejects(() => groupLogHash('not-a-hash', 1, TAG, ID, 0, 'app', CT))
})

test('LogStore accepts a custom hashFn and keeps the default', async () => {
  const { sql } = makeDb()
  const seen = []
  const store = new LogStore({
    sql,
    room: 'g1',
    now: () => 1_000,
    hashFn: async (...args) => {
      seen.push(args)
      return 'H'.repeat(43)
    },
  })
  const r = await store.append({ tag: TAG, id: ID, epoch: 3, kind: 'commit', ct: CT })
  assert.equal(r.message.h, 'H'.repeat(43))
  assert.deepEqual(seen[0], [LOG_GENESIS_H, 1, TAG, ID, 3, 'commit', CT])

  // The default path must still be the 1:1 logHash, not the group hash.
  const { sql: sql2 } = makeDb()
  const plain = new LogStore({ sql: sql2, room: 'r1', now: () => 1_000 })
  const p = await plain.append({ tag: TAG, id: ID, epoch: 0, kind: 'app', ct: CT })
  const expected = createHash('sha256')
    .update(Buffer.alloc(32))
    .update((() => { const b = Buffer.alloc(8); b.writeBigUInt64BE(1n); return b })())
    .update(Buffer.from(TAG))
    .update(Buffer.from(ID))
    .update(Buffer.from(CT))
    .digest('base64url')
  assert.equal(p.message.h, expected)
  assert.notEqual(p.message.h, await groupLogHash(LOG_GENESIS_H, 1, TAG, ID, 0, 'app', CT))
})

test('markReady flips exists without moving the head', () => {
  const { sql } = makeDb()
  const store = new LogStore({ sql, room: 'g1', now: () => 1_000 })
  assert.equal(store.head().exists, false)
  store.markReady()
  const h = store.head()
  assert.equal(h.exists, true)
  assert.equal(h.seqHead, 0)
  assert.equal(h.lastH, LOG_GENESIS_H)
  // Idempotent.
  store.markReady()
  assert.equal(store.head().exists, true)
})

test('GroupStore create is idempotent per owner and rejects a different owner', () => {
  const { sql } = makeDb()
  const g = new GroupStore({ sql, gid: 'G'.repeat(22), now: () => 1_000 })
  assert.deepEqual(g.create({ ownerPub: OWNER, ownerTag: TAG }), { created: true })
  assert.equal(g.meta().ownerPub, OWNER)
  assert.equal(g.meta().currentEpoch, 0)
  assert.equal(g.meta().adminSeq, 0)
  assert.equal(g.meta().deleted, false)
  assert.deepEqual(g.create({ ownerPub: OWNER, ownerTag: TAG }), { created: false })
  assert.deepEqual(g.create({ ownerPub: 'C'.repeat(87), ownerTag: TAG }), { created: false, conflict: true })
})

test('GroupStore bumps the epoch only from the current value', () => {
  const { sql } = makeDb()
  const g = new GroupStore({ sql, gid: 'G'.repeat(22), now: () => 1_000 })
  g.create({ ownerPub: OWNER, ownerTag: TAG })
  assert.deepEqual(g.bumpEpoch(0), { ok: true, epoch: 1 })
  assert.deepEqual(g.bumpEpoch(0), { ok: false, code: 'epoch-conflict' })
  assert.deepEqual(g.bumpEpoch(5), { ok: false, code: 'epoch-gap' })
  assert.deepEqual(g.bumpEpoch(1), { ok: true, epoch: 2 })
  assert.equal(g.meta().currentEpoch, 2)
})

test('GroupStore records admin actions idempotently', () => {
  const { sql } = makeDb()
  const g = new GroupStore({ sql, gid: 'G'.repeat(22), now: () => 1_000 })
  g.create({ ownerPub: OWNER, ownerTag: TAG })
  // GRP-01: an admin row only counts while its tag is bound and live.
  g.bindTag({ tag: 'D'.repeat(22), memberPub: 'E'.repeat(87), role: 'admin', exp: 9_999 })
  g.addAdmin({ tag: 'D'.repeat(22), memberPub: 'E'.repeat(87) })
  assert.equal(g.isAdmin('E'.repeat(87)), true)
  assert.equal(g.isAdmin('F'.repeat(87)), false)
  assert.equal(g.adminSet().has('E'.repeat(87)), true)
  // An unbound row (e.g. left over from older code) does not count.
  g.addAdmin({ tag: 'H'.repeat(22), memberPub: 'F'.repeat(87) })
  assert.equal(g.isAdmin('F'.repeat(87)), false)
  assert.equal(g.adminSet().has('F'.repeat(87)), false)

  assert.equal(g.recordAdmin(1, 'h1'), 'new')
  assert.equal(g.recordAdmin(1, 'h1'), 'deduped')
  assert.equal(g.recordAdmin(1, 'h2'), 'replay')
  assert.equal(g.recordAdmin(2, 'h3'), 'new')
})

test('GroupStore keeps one pending key package per tag and bumps kpId', () => {
  const { sql } = makeDb()
  const g = new GroupStore({ sql, gid: 'G'.repeat(22), now: () => 1_000 })
  g.create({ ownerPub: OWNER, ownerTag: TAG })
  const first = g.putKp({ tag: TAG, memberPub: 'E'.repeat(87), exp: 9_999, envelope: 'kp1' })
  const second = g.putKp({ tag: TAG, memberPub: 'E'.repeat(87), exp: 9_999, envelope: 'kp2' })
  assert.equal(second, first + 1)
  assert.equal(g.getKp(TAG).envelope, 'kp2')
  assert.equal(g.listKp().length, 1)
  g.consumeKp(TAG)
  assert.equal(g.getKp(TAG), null)
})

test('GroupStore binds, revokes and applies slow mode', () => {
  const { sql } = makeDb()
  let now = 1_000
  const g = new GroupStore({ sql, gid: 'G'.repeat(22), now: () => now })
  g.create({ ownerPub: OWNER, ownerTag: TAG })
  // `create` binds the owner once so it can reconnect without an invite.
  assert.deepEqual(g.tagBinding(TAG), {
    tag: TAG, memberPub: OWNER, role: 'admin', exp: 4_102_444_800, revoked: false,
  })
  assert.deepEqual(g.bindTag({ tag: TAG, memberPub: 'E'.repeat(87), role: 'member', exp: 9_999 }),
    { ok: false, code: 'tag-bound' })

  const MEMBER_TAG = 'M'.repeat(22)
  assert.deepEqual(g.bindTag({ tag: MEMBER_TAG, memberPub: 'E'.repeat(87), role: 'member', exp: 9_999 }),
    { ok: true, bound: true })
  assert.deepEqual(g.bindTag({ tag: MEMBER_TAG, memberPub: 'F'.repeat(87), role: 'member', exp: 9_999 }),
    { ok: false, code: 'tag-bound' })
  assert.equal(g.tagBinding(MEMBER_TAG).memberPub, 'E'.repeat(87))
  g.revoke(MEMBER_TAG)
  assert.equal(g.isRevoked(MEMBER_TAG), true)

  assert.equal(g.slowOk(MEMBER_TAG), true)
  g.markSent(MEMBER_TAG)
  assert.equal(g.slowOk(MEMBER_TAG), true)          // slow mode still 0
  g.setSlow(5_000)
  assert.equal(g.slowOk(MEMBER_TAG), false)
  now += 5_001
  assert.equal(g.slowOk(MEMBER_TAG), true)
})

test('GroupStore deleteAll wipes the log and marks the group deleted', async () => {
  const { sql } = makeDb()
  const g = new GroupStore({ sql, gid: 'G'.repeat(22), now: () => 1_000 })
  g.create({ ownerPub: OWNER, ownerTag: TAG })
  await g.append({ tag: TAG, id: ID, epoch: 0, kind: 'app', ct: CT })
  assert.equal(g.head().seqHead, 1)
  g.deleteAll()
  assert.equal(g.meta().deleted, true)
  assert.equal(g.head().seqHead, 0)
  assert.equal(g.head().oldestSeq, null)
})

test('verifyGroupCreate binds the gid to the owner key', async () => {
  const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  const pub = b64u.enc(new Uint8Array(await crypto.subtle.exportKey('raw', keys.publicKey)))
  const sig = b64u.enc(new Uint8Array(await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' }, keys.privateKey, groupCreateBytes('G'.repeat(22), pub),
  )))
  assert.deepEqual(await verifyGroupCreate({ gid: 'G'.repeat(22), ownerPub: pub, sig }), { ok: true })
  assert.equal((await verifyGroupCreate({ gid: 'H'.repeat(22), ownerPub: pub, sig })).ok, false)
  assert.equal((await verifyGroupCreate({ gid: 'G'.repeat(22), ownerPub: pub, sig: 'A'.repeat(86) })).ok, false)
  assert.equal((await verifyGroupCreate({ gid: 'short', ownerPub: pub, sig })).why, 'bad-create')
})

test('parseGroupFrame accepts the documented frames and rejects unknown fields', () => {
  assert.deepEqual(parseGroupFrame(JSON.stringify({ t: 'sync', after: 3 })), { ok: true, t: 'sync', after: 3 })
  assert.deepEqual(parseGroupFrame(JSON.stringify({ t: 'ack', seq: 4 })), { ok: true, t: 'ack', seq: 4 })
  assert.equal(parseGroupFrame(JSON.stringify({ t: 'sync', after: 3, x: 1 })).ok, false)
  assert.equal(parseGroupFrame(JSON.stringify({ t: 'sync', after: -1 })).ok, false)
  assert.equal(parseGroupFrame('not json').ok, false)

  const m = parseGroupFrame(JSON.stringify({ t: 'm', id: ID, epoch: 0, kind: 'commit', ct: CT }))
  assert.deepEqual(m, { ok: true, t: 'm', id: ID, epoch: 0, kind: 'commit', ct: CT })
  assert.equal(parseGroupFrame(JSON.stringify({ t: 'm', id: ID, epoch: 0, kind: 'nope', ct: CT })).ok, false)

  assert.equal(parseGroupFrame(JSON.stringify({ t: 'kp', ct: 'AAAA' })).ok, true)
  assert.equal(parseGroupFrame(JSON.stringify({ t: 'kp', ct: 'x'.repeat(16 * 1024 + 1) })).ok, false)
  assert.deepEqual(parseGroupFrame(JSON.stringify({ t: 'welcome-ack' })), { ok: true, t: 'welcome-ack' })
  assert.deepEqual(parseGroupFrame(JSON.stringify({ t: 'kp-list' })), { ok: true, t: 'kp-list' })
})
