// CH-OFF-12: the node-level /_fed/reset has no Inbox list to notify; it relies on "the ledger records the time, each Inbox asks for itself".
// This drives the whole path with a real Admission and a real FederationOutbox (separate databases, like separate Inbox DOs).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { b64u } from '../crypto.js'
import { Admission } from '../admission.js'
import { FederationOutbox } from '../outbox.js'

const T0 = 1_800_000_000                       // The ledger uses seconds
const ORIGIN = 'https://peer.workers.dev'
const NODE_PUB = b64u.enc(Uint8Array.from([0x04, ...new Array(64).fill(0xab)]))
const BODY = JSON.stringify({ id: '1'.repeat(16), ts: T0, ct: 'AQID', kind: 'msg' })
const sqlOf = () => {
  const db = new DatabaseSync(':memory:')
  return { all: (q, ...p) => db.prepare(q).all(...p).map((r) => ({ ...r })) }
}
const job = (id) => ({
  id: String(id).padStart(16, '0'), owner: 'dev-1', origin: ORIGIN, kind: 'inbox',
  dest: 'A'.repeat(22), token: 'T'.repeat(43), nodePub: NODE_PUB, body: BODY,
})
/** One Inbox: judged blocked by the peer at `atMs`. */
const blockedInbox = async (atMs) => {
  const outbox = new FederationOutbox({
    sql: sqlOf(), now: () => atMs, selfOrigin: 'https://home.workers.dev',
    send: async () => ({ ok: false, why: 'fed-blocked', status: 502 }),
  })
  outbox.enqueue(job(1))
  await outbox.run()
  assert.equal(outbox.enqueue(job(2)).why, 'fed-peer-blocked')
  return outbox
}

test('one reset in the Ledger clears every Inbox that was blocked before it, and none blocked after', async () => {
  const ledger = new Admission({ sql: sqlOf(), now: () => T0 })
  const a = await blockedInbox(T0 * 1000 + 100)
  const b = await blockedInbox(T0 * 1000 + 900)           // Same second, before the reset
  const later = await blockedInbox((T0 + 60) * 1000)      // A new failure that happens after the reset

  const { resetAt } = ledger.resetFed()
  for (const inbox of [a, b]) {
    const r = inbox.clearBlockedUpTo(ledger.fedResetAt().resetAt)
    assert.equal(r.cleared, 1)
    assert.equal(inbox.enqueue(job(3)).ok, true)
  }
  assert.equal(later.clearBlockedUpTo(resetAt).cleared, 0, 'a failure after the reset is a new failure')
  assert.equal(later.enqueue(job(3)).why, 'fed-peer-blocked')
})

test('an Inbox asking before any reset has happened clears nothing', async () => {
  const ledger = new Admission({ sql: sqlOf(), now: () => T0 })
  const inbox = await blockedInbox(T0 * 1000)
  assert.equal(ledger.fedResetAt().resetAt, 0)
  assert.equal(inbox.clearBlockedUpTo(ledger.fedResetAt().resetAt).ok, false, 'a reset time of 0 is not a reset')
  assert.equal(inbox.enqueue(job(3)).why, 'fed-peer-blocked')
})
