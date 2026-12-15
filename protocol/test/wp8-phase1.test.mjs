// WP8 Phase 1 reproductions for CH-OFF-01/02/04 server-side behavior.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { InboxStore, hashDropToken } from '../inbox.js'

const INBOX = 'W'.repeat(22)
const OWNER = { address: '0x' + 'aa'.repeat(20), dh: 'C'.repeat(43) }
const NOW_SEC = 1_800_000_000
const PAIR_TOKEN = 'P'.repeat(43)
const PAIR_HASH = await hashDropToken(PAIR_TOKEN)

const make = (opts = {}) => {
  const db = new DatabaseSync(':memory:')
  const sql = { all: (q, ...p) => db.prepare(q).all(...p).map((r) => ({ ...r })) }
  const store = new InboxStore({ sql, inbox: INBOX, now: () => NOW_SEC * 1000, ...opts })
  assert.equal(store.registerCap({
    capId: 'cap-pair', kind: 'pair', hash: PAIR_HASH, expAt: NOW_SEC + 3600, owner: OWNER,
  }).status, 200)
  return { db, store }
}

test('CH-OFF-01: drop with millisecond ts is rejected as bad-ts', () => {
  const { store } = make()
  const r = store.drop({ hash: PAIR_HASH, id: 'm-ms-00000000001', ts: NOW_SEC * 1000, ct: 'ct', kind: 'msg', online: true })
  assert.equal(r.status, 400)
  assert.equal(r.error, 'bad-ts')
})

test('CH-OFF-01: resend after 5min with original ts is rejected as bad-ts (server requires fresh ts)', () => {
  const { store } = make()
  const ts = NOW_SEC - 301
  const r = store.drop({ hash: PAIR_HASH, id: 'm-old-0000000001', ts, ct: 'ct', kind: 'msg', online: true })
  assert.equal(r.status, 400)
  assert.equal(r.error, 'bad-ts')
})

test('CH-OFF-04: 429 rate includes retryAfter seconds', () => {
  const { store } = make({ ratePerMin: 1 })
  const ok = store.drop({ hash: PAIR_HASH, id: 'm-rate-000000001', ts: NOW_SEC, ct: 'ct', kind: 'msg', online: true })
  assert.equal(ok.status, 202)
  const limited = store.drop({ hash: PAIR_HASH, id: 'm-rate-000000002', ts: NOW_SEC, ct: 'ct2', kind: 'msg', online: true })
  assert.equal(limited.status, 429)
  assert.equal(limited.error, 'rate')
  assert.equal(typeof limited.retryAfter, 'number')
  assert.ok(limited.retryAfter > 0)
})
