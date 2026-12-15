// P6 home-push (§9.2): GroupStore subscriptions (member signature verification), subs, degraded.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { GroupStore, buildPushEnvelope, subDeleteBytes } from '../group.js'
import { canon } from '../canon.js'
import { b64u, te } from '../crypto.js'

const GID = 'G'.repeat(22)
const TAG = 'm-' + 'a'.repeat(20)
const NOW_SEC = 1_800_000_000

const makeStore = async (gid = GID, tag = TAG) => {
  const db = new DatabaseSync(':memory:')
  const sql = { all: (q, ...p) => db.prepare(q).all(...p).map((r) => ({ ...r })) }
  const store = new GroupStore({ sql, gid, now: () => NOW_SEC * 1000 })
  return { db, store, tag }
}

const bindMember = (store, tag, memberPub) => {
  store.create({ ownerPub: memberPub, ownerTag: tag })
  store.bindTag({ tag, memberPub, exp: NOW_SEC + 86400 })
}

const subSig = async ({ memberPriv, tag, mode = 'home-push', url, inbox, capId, rev, ts }) => {
  // §22.3: tag is `b`, so the signed bytes are the decoded 16-byte value, not
  // the 22-character base64url wire spelling.
  const preimage = canon('sub', [['s', GID], ['b', b64u.dec(tag)], ['s', mode], ['s', url], ['s', inbox], ['s', capId], ['n', rev], ['n', ts]])
  return b64u.enc(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, memberPriv, preimage)))
}

/** Store-level tests skip the network half of §9.2 #3 and activate directly. */
const subscribe = async (store, fields) => {
  const r = await store.putSub(fields)
  if (r.ok) store.markSubVerified(fields.tag)
  return r
}

const subDeleteSig = async ({ memberPriv, tag, ts }) => {
  const preimage = subDeleteBytes({ gid: GID, tag, ts })
  return b64u.enc(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, memberPriv, preimage)))
}

test('putSub verifies member sig over canon("sub", …) and stores the sub', async () => {
  const { store } = await makeStore()
  const { publicKey, privateKey } = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  const memberPub = b64u.enc(new Uint8Array(await crypto.subtle.exportKey('raw', publicKey)))
  bindMember(store, TAG, memberPub)

  const url = 'https://member-home.example.com/in/' + 'h'.repeat(22)
  const r = await subscribe(store, {
    tag: TAG, mode: 'home-push', url, inbox: 'H'.repeat(22), capId: 'cap-m1',
    pushToken: 'P'.repeat(43), srcTag: 'SRC9', rev: 1, ts: NOW_SEC,
    sig: await subSig({ memberPriv: privateKey, tag: TAG, url, inbox: 'H'.repeat(22), capId: 'cap-m1', rev: 1, ts: NOW_SEC }),
  })
  assert.equal(r.ok, true)
  const subs = store.subs()
  assert.equal(subs.length, 1)
  assert.equal(subs[0].tag, TAG)
  assert.equal(subs[0].inbox, 'H'.repeat(22))
  assert.equal(store.degraded(TAG), false)
})

test('sub and subDelete bind the decoded tag bytes, not the wire spelling', async () => {
  const expected = canon('sub', [
    ['s', GID], ['b', b64u.dec(TAG)], ['s', 'off'], ['s', ''], ['s', ''], ['s', ''], ['n', 0], ['n', NOW_SEC],
  ])
  assert.deepEqual(subDeleteBytes({ gid: GID, tag: TAG, ts: NOW_SEC }), expected)
})

test('putSub rejects stale timestamps and non-home-push modes', async () => {
  const { store } = await makeStore()
  const { publicKey, privateKey } = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  const memberPub = b64u.enc(new Uint8Array(await crypto.subtle.exportKey('raw', publicKey)))
  bindMember(store, TAG, memberPub)
  const url = 'https://member-home.example.com/in/' + 'h'.repeat(22)
  const base = { tag: TAG, url, inbox: 'H'.repeat(22), capId: 'cap-m1', pushToken: 'P'.repeat(43), srcTag: 'SRC9', rev: 1 }

  const stale = NOW_SEC - 121
  assert.equal((await subscribe(store, {
    ...base, ts: stale,
    sig: await subSig({ memberPriv: privateKey, tag: TAG, url, inbox: base.inbox, capId: base.capId, rev: base.rev, ts: stale }),
  })).status, 400)
  assert.equal(store.subs().length, 0)

  assert.equal((await subscribe(store, {
    ...base, mode: 'live', ts: NOW_SEC,
    sig: await subSig({ memberPriv: privateKey, tag: TAG, mode: 'live', url, inbox: base.inbox, capId: base.capId, rev: base.rev, ts: NOW_SEC }),
  })).status, 400)
  assert.equal(store.subs().length, 0)
})

test('putSub rejects bad signature with 403 and unbound tag with 409', async () => {
  const { store } = await makeStore()
  const { publicKey, privateKey } = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  const memberPub = b64u.enc(new Uint8Array(await crypto.subtle.exportKey('raw', publicKey)))
  bindMember(store, TAG, memberPub)

  // Correctly imported key, but signed a different canonical form (the url field was changed).
  const rBad = await subscribe(store, {
    tag: TAG, mode: 'home-push', url: 'https://member-home.example.com/in/' + 'h'.repeat(22),
    inbox: 'H'.repeat(22), capId: 'cap-m1', pushToken: 'P'.repeat(43), srcTag: 'SRC9', rev: 1, ts: NOW_SEC,
    sig: await subSig({ memberPriv: privateKey, tag: TAG, url: 'https://other.example.com/in/' + 'h'.repeat(22), inbox: 'H'.repeat(22), capId: 'cap-m1', rev: 1, ts: NOW_SEC }),
  })
  assert.equal(rBad.status, 403)

  // Unregistered tag → 409 not-registered.
  const rNone = await subscribe(store, {
    tag: 'm-' + 'b'.repeat(20), mode: 'home-push', url: 'https://member-home.example.com/in/' + 'h'.repeat(22),
    inbox: 'H'.repeat(22), capId: 'cap-m1', pushToken: 'P'.repeat(43), srcTag: 'SRC9', rev: 1, ts: NOW_SEC,
    sig: await subSig({ memberPriv: privateKey, tag: 'm-' + 'b'.repeat(20), url: 'https://member-home.example.com/in/' + 'h'.repeat(22), inbox: 'H'.repeat(22), capId: 'cap-m1', rev: 1, ts: NOW_SEC }),
  })
  assert.equal(rNone.status, 409)
})

test('delSub removes the member subscription after a valid member signature', async () => {
  const { store } = await makeStore()
  const { publicKey, privateKey } = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  const memberPub = b64u.enc(new Uint8Array(await crypto.subtle.exportKey('raw', publicKey)))
  bindMember(store, TAG, memberPub)
  const url = 'https://member-home.example.com/in/' + 'h'.repeat(22)
  assert.equal((await subscribe(store, {
    tag: TAG, mode: 'home-push', url, inbox: 'H'.repeat(22), capId: 'cap-m1',
    pushToken: 'P'.repeat(43), srcTag: 'SRC9', rev: 1, ts: NOW_SEC,
    sig: await subSig({ memberPriv: privateKey, tag: TAG, url, inbox: 'H'.repeat(22), capId: 'cap-m1', rev: 1, ts: NOW_SEC }),
  })).ok, true)
  store.setPushCursor(TAG, 9)

  const r = await store.delSub({ tag: TAG, ts: NOW_SEC, sig: await subDeleteSig({ memberPriv: privateKey, tag: TAG, ts: NOW_SEC }) })
  assert.equal(r.ok, true)
  assert.equal(r.deleted, true)
  assert.equal(store.subs().length, 0)
  assert.equal(store.pushCursor(TAG), 0)
})

test('delSub rejects a forged signature without removing the subscription', async () => {
  const { store } = await makeStore()
  const { publicKey, privateKey } = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  const memberPub = b64u.enc(new Uint8Array(await crypto.subtle.exportKey('raw', publicKey)))
  bindMember(store, TAG, memberPub)
  const url = 'https://member-home.example.com/in/' + 'h'.repeat(22)
  assert.equal((await subscribe(store, {
    tag: TAG, mode: 'home-push', url, inbox: 'H'.repeat(22), capId: 'cap-m1',
    pushToken: 'P'.repeat(43), srcTag: 'SRC9', rev: 1, ts: NOW_SEC,
    sig: await subSig({ memberPriv: privateKey, tag: TAG, url, inbox: 'H'.repeat(22), capId: 'cap-m1', rev: 1, ts: NOW_SEC }),
  })).ok, true)

  const r = await store.delSub({ tag: TAG, ts: NOW_SEC, sig: await subSig({ memberPriv: privateKey, tag: TAG, url, inbox: 'H'.repeat(22), capId: 'cap-m1', rev: 1, ts: NOW_SEC }) })
  assert.equal(r.status, 403)
  assert.equal(store.subs().length, 1)
})

test('delSub rejects stale timestamps and unbound tags', async () => {
  const { store } = await makeStore()
  const { publicKey, privateKey } = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  const memberPub = b64u.enc(new Uint8Array(await crypto.subtle.exportKey('raw', publicKey)))
  bindMember(store, TAG, memberPub)

  const stale = NOW_SEC - 121
  assert.equal((await store.delSub({ tag: TAG, ts: stale, sig: await subDeleteSig({ memberPriv: privateKey, tag: TAG, ts: stale }) })).status, 400)
  const other = 'm-' + 'b'.repeat(20)
  assert.equal((await store.delSub({ tag: other, ts: NOW_SEC, sig: await subDeleteSig({ memberPriv: privateKey, tag: other, ts: NOW_SEC }) })).status, 409)
})

test('putSub stays pending until the home proves it holds the push token', async () => {
  const { store } = await makeStore()
  const { publicKey, privateKey } = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  const memberPub = b64u.enc(new Uint8Array(await crypto.subtle.exportKey('raw', publicKey)))
  bindMember(store, TAG, memberPub)
  const url = 'https://member-home.example.com/in/' + 'h'.repeat(22)
  const fields = {
    tag: TAG, mode: 'home-push', url, inbox: 'H'.repeat(22), capId: 'cap-m1',
    pushToken: 'P'.repeat(43), srcTag: 'SRC9', rev: 1, ts: NOW_SEC,
  }
  assert.deepEqual(await store.putSub({
    ...fields, sig: await subSig({ memberPriv: privateKey, ...fields }),
  }), { ok: true, pending: true })
  assert.equal(store.subs().length, 0)

  store.markSubVerified(TAG)
  assert.equal(store.subs().length, 1)
  assert.equal(store.subPending(TAG), false)

  // A forged resubscribe must not downgrade the active subscription.
  assert.equal((await store.putSub({
    ...fields, url: 'https://other.example.com/in/' + 'h'.repeat(22), sig: 'A'.repeat(86),
  })).status, 403)
  assert.equal(store.subs().length, 1)
})

test('subscription attempts are capped at five per member per hour', async () => {
  const { store } = await makeStore()
  for (let i = 0; i < 5; i += 1) {
    assert.equal(store.subAttemptAllowed(TAG), true)
    store.recordSubAttempt(TAG)
  }
  assert.equal(store.subAttemptAllowed(TAG), false)
  // Another member is unaffected.
  assert.equal(store.subAttemptAllowed('m-' + 'b'.repeat(20)), true)
})

test('revoke removes the push subscription so a kicked member stops receiving pushes', async () => {
  const { store } = await makeStore()
  const { publicKey, privateKey } = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  const memberPub = b64u.enc(new Uint8Array(await crypto.subtle.exportKey('raw', publicKey)))
  bindMember(store, TAG, memberPub)
  const url = 'https://member-home.example.com/in/' + 'h'.repeat(22)
  assert.equal((await subscribe(store, {
    tag: TAG, mode: 'home-push', url, inbox: 'H'.repeat(22), capId: 'cap-m1',
    pushToken: 'P'.repeat(43), srcTag: 'SRC9', rev: 1, ts: NOW_SEC,
    sig: await subSig({ memberPriv: privateKey, tag: TAG, url, inbox: 'H'.repeat(22), capId: 'cap-m1', rev: 1, ts: NOW_SEC }),
  })).ok, true)
  assert.equal(store.subs().length, 1)

  store.revoke(TAG)
  assert.equal(store.isRevoked(TAG), true)
  assert.equal(store.subs().length, 0)
  assert.equal(store.pushCursor(TAG), 0)
})

test('deleteAll removes push subscriptions instead of leaving them orphaned', async () => {
  const { db, store } = await makeStore()
  db.prepare(`INSERT INTO group_push
    (gid, tag, mode, url, inbox, capId, pushToken, srcTag, rev, degraded, fails)
    VALUES (?, ?, 'home-push', 'https://h.example.com', 'i', 'c', 'p', 's', 1, 0, 0)`)
    .run(GID, TAG)
  store.setPushCursor(TAG, 9)
  store.deleteAll()
  assert.equal(store.subs().length, 0)
  assert.equal(store.pushCursor(TAG), 0)
})

test('recordFail marks degraded after 3 consecutive failures; recordOk clears it', async () => {
  const { store } = await makeStore()
  const { publicKey, privateKey } = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  const memberPub = b64u.enc(new Uint8Array(await crypto.subtle.exportKey('raw', publicKey)))
  bindMember(store, TAG, memberPub)
  const url = 'https://member-home.example.com/in/' + 'h'.repeat(22)
  const r = await subscribe(store, {
    tag: TAG, mode: 'home-push', url, inbox: 'H'.repeat(22), capId: 'cap-m1',
    pushToken: 'P'.repeat(43), srcTag: 'SRC9', rev: 1, ts: NOW_SEC,
    sig: await subSig({ memberPriv: privateKey, tag: TAG, url, inbox: 'H'.repeat(22), capId: 'cap-m1', rev: 1, ts: NOW_SEC }),
  })
  assert.equal(r.ok, true)

  store.recordFail(TAG); store.recordFail(TAG)
  assert.equal(store.degraded(TAG), false)
  store.recordFail(TAG)
  assert.equal(store.degraded(TAG), true)
  assert.equal(store.subs().length, 0)

  store.recordOk(TAG)
  assert.equal(store.degraded(TAG), false)
  assert.equal(store.subs().length, 1)
})

test('pushCursor persists the last pushed log seq and never regresses', async () => {
  const { db, store } = await makeStore()
  db.prepare(`INSERT INTO group_push
    (gid, tag, mode, url, inbox, capId, pushToken, srcTag, rev, degraded, fails)
    VALUES (?, ?, 'home-push', 'https://h.example.com', 'i', 'c', 'p', 's', 1, 0, 0)`)
    .run(GID, TAG)
  assert.equal(store.pushCursor(TAG), 0)
  store.setPushCursor(TAG, 7)
  assert.equal(store.pushCursor(TAG), 7)
  store.setPushCursor(TAG, 3)
  assert.equal(store.pushCursor(TAG), 7)
})

test('buildPushEnvelope carries real group-log frames and the head for gap detection', () => {
  const frames = [1, 2, 3].map((seq) => ({
    t: 'm', seq, tag: TAG, id: 'id-' + seq, epoch: 0, kind: 'app', ct: 'ct-' + seq, h: 'h' + seq,
  }))
  const env = buildPushEnvelope({ messages: frames, head: 5 })
  assert.equal(env.count, 3)
  assert.equal(env.upto, 3)
  assert.equal(env.head, 5)
  const decoded = JSON.parse(new TextDecoder().decode(b64u.dec(env.ct)))
  assert.equal(decoded.v, 1)
  assert.equal(decoded.head, 5)
  assert.deepEqual(decoded.frames.map((f) => f.ct), ['ct-1', 'ct-2', 'ct-3'])
  assert.deepEqual(decoded.frames.map((f) => f.seq), [1, 2, 3])
})

test('buildPushEnvelope drops the tail when the batch would exceed the Inbox ct cap', () => {
  const frames = [1, 2, 3].map((seq) => ({
    seq, id: 'id-' + seq, kind: 'app', ct: 'x'.repeat(40),
  }))
  const env = buildPushEnvelope({ messages: frames, head: 3, maxBytes: 20 })
  // Each frame alone is already too large: no pushable batch.
  assert.equal(env, null)
  const env2 = buildPushEnvelope({ messages: frames, head: 3, maxBytes: 200 })
  assert.ok(env2 && env2.count >= 1 && env2.count <= 3)
  assert.equal(env2.upto, env2.count) // cursor stops at the last included frame
})

test('buildPushEnvelope ignores non-app/non-commit frames and empty input', () => {
  assert.equal(buildPushEnvelope({ messages: [], head: 0 }), null)
  const env = buildPushEnvelope({
    messages: [
      { seq: 1, id: 'a', kind: 'welcome', ct: 'w' },
      { seq: 2, id: 'b', kind: 'commit', ct: 'c' },
    ],
    head: 2,
  })
  assert.equal(env.count, 1)
  assert.equal(env.upto, 2)
})
