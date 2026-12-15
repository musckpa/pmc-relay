// §7.2 / §21.3: single-use hub tickets and sync/ack frames.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { b64u } from '../crypto.js'
import {
  AckBuffer, HUB_ACK_BATCH, HUB_JTI_CACHE, JtiCache, helloFrame, issueHubTicket,
  parseHubFrame, syncFrames, verifyHubTicket,
} from '../hub.js'

const KEY = b64u.enc(new Uint8Array(32).fill(7))
const INBOX = 'A'.repeat(22)
const DH = b64u.enc(new Uint8Array(32).fill(9))
const NOW = 1_800_000_000

const issue = (over = {}) => issueHubTicket({
  key: KEY, inbox: INBOX, deviceKeyHash: DH, now: NOW, ...over,
})

test('hub ticket round-trips and is bound to inbox, device and lifetime', async () => {
  const t = await issue()
  assert.equal(t.ticket.length, 75)
  assert.equal(t.exp, NOW + 30)

  const ok = await verifyHubTicket({ key: KEY, ticket: t.ticket, inbox: INBOX, deviceKeyHash: DH, now: NOW + 1 })
  assert.equal(ok.ok, true)
  assert.equal(ok.jti, t.jti)

  assert.equal((await verifyHubTicket({
    key: KEY, ticket: t.ticket, inbox: 'B'.repeat(22), deviceKeyHash: DH, now: NOW,
  })).why, 'bad-ticket-mac')
  assert.equal((await verifyHubTicket({
    key: KEY, ticket: t.ticket, inbox: INBOX, deviceKeyHash: b64u.enc(new Uint8Array(32).fill(3)), now: NOW,
  })).why, 'bad-ticket-mac')
  assert.equal((await verifyHubTicket({
    key: KEY, ticket: t.ticket, inbox: INBOX, deviceKeyHash: DH, now: NOW - 1,
  })).ok, true)
  const long = await issue({ ttlSec: 60 })
  assert.equal((await verifyHubTicket({
    key: KEY, ticket: long.ticket, inbox: INBOX, deviceKeyHash: DH, now: NOW,
  })).why, 'ticket-too-long')
})

test('hub ticket rejects expiry, tampering and wrong keys', async () => {
  const t = await issue()
  assert.equal((await verifyHubTicket({
    key: KEY, ticket: t.ticket, inbox: INBOX, deviceKeyHash: DH, now: NOW + 30,
  })).why, 'ticket-expired')

  const raw = b64u.dec(t.ticket)
  raw[0] ^= 1
  const tampered = b64u.enc(raw)
  assert.equal((await verifyHubTicket({
    key: KEY, ticket: tampered, inbox: INBOX, deviceKeyHash: DH, now: NOW,
  })).why, 'bad-ticket-mac')

  const other = await issueHubTicket({
    key: b64u.enc(new Uint8Array(32).fill(8)), inbox: INBOX, deviceKeyHash: DH, now: NOW,
  })
  assert.equal((await verifyHubTicket({
    key: KEY, ticket: other.ticket, inbox: INBOX, deviceKeyHash: DH, now: NOW,
  })).why, 'bad-ticket-mac')

  for (const bad of ['', 'x', 'A'.repeat(74), 'A'.repeat(76), '!'.repeat(75)]) {
    assert.equal((await verifyHubTicket({
      key: KEY, ticket: bad, inbox: INBOX, deviceKeyHash: DH, now: NOW,
    })).ok, false)
  }
})

test('a ticket is single use per jti and the cache is bounded', () => {
  const cache = new JtiCache(2)
  assert.equal(cache.claim('a'), true)
  assert.equal(cache.claim('a'), false)
  assert.equal(cache.claim('b'), true)
  assert.equal(cache.claim('c'), true)
  assert.equal(cache.length, 2)
  assert.equal(cache.length <= HUB_JTI_CACHE, true)

  const restored = new JtiCache(2)
  restored.restore(cache.snapshot())
  assert.equal(restored.claim('b'), false)
  assert.equal(restored.claim('c'), false)
  assert.equal(restored.claim('d'), true)
  assert.equal(restored.claim('b'), true)
})

test('acks coalesce into 20 messages or 10 seconds', () => {
  const b = new AckBuffer({ batch: HUB_ACK_BATCH, idleMs: 10_000 })
  for (let i = 1; i < HUB_ACK_BATCH; i += 1) assert.equal(b.push(i, 1000), null)
  assert.equal(b.push(HUB_ACK_BATCH, 1000), HUB_ACK_BATCH)
  assert.equal(b.pending, 0)

  assert.equal(b.push(3, 20_000), null)
  const snap = b.snapshot(20_000)
  assert.deepEqual(snap, { upto: 3, count: 1, since: 20_000 })
  const restored = new AckBuffer({ batch: HUB_ACK_BATCH, idleMs: 10_000 })
  restored.restore(snap)
  assert.equal(restored.maybeFlush(29_999), null)
  assert.equal(restored.maybeFlush(30_000), 3)
  assert.equal(restored.snapshot(30_000), null)
  assert.equal(b.maybeFlush(29_999), null)
  assert.equal(b.maybeFlush(30_000), 3)
  assert.equal(b.take(), null)
})

test('hub frames are validated without throwing', () => {
  assert.deepEqual(parseHubFrame('{"t":"sync","after":4}'), { ok: true, frame: { t: 'sync', after: 4 } })
  assert.deepEqual(parseHubFrame('{"t":"ack","upto":9}'), { ok: true, frame: { t: 'ack', upto: 9 } })
  assert.equal(parseHubFrame('{"t":"sync","after":-1}').why, 'bad-after')
  assert.equal(parseHubFrame('{"t":"ack","upto":1.5}').why, 'bad-upto')
  assert.equal(parseHubFrame('not json').why, 'bad-json')
  assert.equal(parseHubFrame('{"t":"nope"}').why, 'bad-frame')
  assert.equal(parseHubFrame('x'.repeat(64 * 1024 + 1)).why, 'bad-frame')
})

test('out frames accept only the fixed federation shape', () => {
  const id = 'A'.repeat(16)
  const inbox = 'B'.repeat(22)
  const token = 'C'.repeat(43)
  const base = {
    t: 'out', id, ct: 'AQID', kind: 'msg',
    to: { node: 'https://peer.workers.dev', inbox, token },
  }
  assert.deepEqual(parseHubFrame(JSON.stringify(base)), {
    ok: true,
    frame: {
      t: 'out', id, ct: 'AQID', kind: 'msg',
      to: { node: 'https://peer.workers.dev', inbox, token },
    },
  })
  assert.equal(parseHubFrame(JSON.stringify({ ...base, kind: undefined })).frame.kind, 'msg')

  const no = (over) => parseHubFrame(JSON.stringify({ ...base, ...over })).why
  assert.equal(no({ id: 'short' }), 'bad-id')
  assert.equal(no({ ct: '' }), 'bad-ct')
  assert.equal(no({ ct: 'x'.repeat(60 * 1024 + 1) }), 'bad-ct')
  assert.equal(no({ kind: 'x'.repeat(17) }), 'bad-kind')
  assert.equal(no({ to: null }), 'bad-out')
  assert.equal(no({ to: { ...base.to, node: 'http://peer.workers.dev' } }), 'bad-out')
  assert.equal(no({ to: { ...base.to, node: 'https://user:pw@peer.workers.dev' } }), 'bad-out')
  assert.equal(no({ to: { ...base.to, node: 'https://peer.workers.dev/inbox' } }), 'bad-out')
  assert.equal(no({ to: { ...base.to, inbox: 'short' } }), 'bad-out')
  assert.equal(no({ to: { ...base.to, token: 'short' } }), 'bad-out')
  assert.equal(no({ to: { ...base.to, token: undefined } }), 'bad-out')
  // Origin is canonicalised before it reaches the whitelist.
  const upper = parseHubFrame(JSON.stringify({
    ...base, to: { ...base.to, node: 'https://PEER.workers.dev' },
  }))
  assert.equal(upper.frame.to.node, 'https://peer.workers.dev')
})

test('hello and sync read the store through the documented frames', () => {
  const store = {
    head: () => ({ seqHead: 12, floor: 3 }),
    sync: (after) => after < 2
      ? { status: 200, gap: true, floor: 3 }
      : {
        status: 200, gap: false, floor: 3, seqHead: 12,
        messages: [{ seq: 12, src: 'drop', id: 'id-1', ct: 'ct', ts: 5, kind: 'msg', capId: 'cap-1' }],
      },
  }
  assert.deepEqual(helloFrame(store), { t: 'hello', head: 12, floor: 3 })
  assert.deepEqual(syncFrames(store, 1), [{ t: 'gap', floor: 3 }])
  assert.deepEqual(syncFrames(store, 11), [
    { t: 'in', seq: 12, src: 'drop', id: 'id-1', ct: 'ct', ts: 5, kind: 'msg', capId: 'cap-1' },
  ])
  assert.deepEqual(
    syncFrames({ ...store, sync: () => ({ status: 404, error: 'no-inbox' }) }, 0),
    [{ t: 'err', code: 'no-inbox' }],
  )
})

test('syncFrames marks last frame more when backlog remains', () => {
  const store = {
    sync: () => ({
      status: 200, gap: false, floor: 1, seqHead: 20,
      messages: [
        { seq: 11, src: 'drop', id: 'a', ct: 'x', ts: 1, kind: 'msg' },
        { seq: 12, src: 'drop', id: 'b', ct: 'y', ts: 2, kind: 'ctl', capId: 'cap-2' },
      ],
    }),
  }
  assert.deepEqual(syncFrames(store, 10), [
    { t: 'in', seq: 11, src: 'drop', id: 'a', ct: 'x', ts: 1, kind: 'msg' },
    { t: 'in', seq: 12, src: 'drop', id: 'b', ct: 'y', ts: 2, kind: 'ctl', capId: 'cap-2', more: true },
  ])
})
