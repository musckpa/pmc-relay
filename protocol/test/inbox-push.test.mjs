// P6 home-push (§9.2): Inbox-side verify challenge and kind:'push' delivery (src = p:<srcTag>).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { InboxStore, hashDropToken } from '../inbox.js'
import { canon } from '../canon.js'

const INBOX = 'A'.repeat(22)
const OWNER = { address: '0x' + 'aa'.repeat(20), dh: 'C'.repeat(43) }
const NOW_SEC = 1_800_000_000
const NOW_MS = NOW_SEC * 1000

const makeStore = async () => {
  const db = new DatabaseSync(':memory:')
  const sql = { all: (q, ...p) => db.prepare(q).all(...p).map((r) => ({ ...r })) }
  const store = new InboxStore({ sql, inbox: INBOX, now: () => NOW_MS })
  store.registerCap({
    capId: 'cap-owner', kind: 'pair', hash: await hashDropToken('O'.repeat(43)),
    expAt: NOW_SEC + 86400, owner: OWNER,
  })
  return { db, store }
}

test('issueVerifyNonce returns a single-use nonce (120s)', async () => {
  const { store } = await makeStore()
  // SRV-02: nonce issuance requires an existing push capability.
  store.registerCap({
    capId: 'cap-push-nonce', kind: 'push', hash: await hashDropToken('N'.repeat(43)),
    expAt: NOW_SEC + 86400, srcTag: 'SRCN', owner: OWNER,
  })
  const r = store.issueVerifyNonce()
  assert.equal(r.ok, true)
  assert.equal(typeof r.nonce, 'string')
  assert.equal(r.ttlSec, 120)
})

test('issueVerifyNonce rejects inboxes without a push capability (SRV-02)', async () => {
  const { store } = await makeStore()
  const r = store.issueVerifyNonce()
  assert.equal(r.status, 404)
  assert.equal(r.error, 'no-push-cap')
})

test('verifyChallenge confirms a registered push token and returns mac', async () => {
  const { store } = await makeStore()
  const pushToken = 'T'.repeat(43)
  const capId = 'cap-push-1'
  assert.equal(store.registerCap({
    capId, kind: 'push', hash: await hashDropToken(pushToken), expAt: NOW_SEC + 86400, srcTag: 'SRC1', owner: OWNER,
  }).status, 200)

  const nonce = store.issueVerifyNonce().nonce
  const r = await store.verifyChallenge({ nonce }, pushToken)
  assert.equal(r.ok, true)
  assert.equal(typeof r.mac, 'string')

  // single-use: reusing the same nonce → 401
  const again = await store.verifyChallenge({ nonce }, pushToken)
  assert.equal(again.status, 401)
})

test('verifyChallenge rejects wrong nonce and unregistered token', async () => {
  const { store } = await makeStore()
  assert.equal((await store.verifyChallenge({ nonce: 'wrong' }, 'T'.repeat(43))).status, 401)
  assert.equal((await store.verifyChallenge({ nonce: null }, 'T'.repeat(43))).status, 401)

  const pushToken = 'T'.repeat(43)
  const nonce = store.issueVerifyNonce().nonce
  // capability not registered → 401
  assert.equal((await store.verifyChallenge({ nonce }, pushToken)).status, 401)
})

test('push drop stamps src = p:<srcTag> (§9.2 #4)', async () => {
  const { store } = await makeStore()
  const pushToken = 'T'.repeat(43)
  assert.equal(store.registerCap({
    capId: 'cap-push-2', kind: 'push', hash: await hashDropToken(pushToken), expAt: NOW_SEC + 86400, srcTag: 'ABC', owner: OWNER,
  }).status, 200)
  const r = store.drop({ hash: await hashDropToken(pushToken), id: 'P'.repeat(16), ts: NOW_SEC, ct: 'AQIDBA', kind: 'push' })
  assert.equal(r.status, 202)
  const row = store.sync(0).messages[0]
  assert.equal(row.src, 'p:ABC')
  assert.equal(row.kind, 'push')
})
