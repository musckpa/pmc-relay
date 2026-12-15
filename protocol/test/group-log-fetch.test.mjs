// §9.2/§9.3 stateless recovery: `GET /g/<gid>/log?after=` proves membership
// with an `X-Sig` header over canon('log', [gid, tag, after, ts]). The Group DO
// keeps the tag→memberPub binding, so verification belongs there, not in the
// free Worker (same split as `post`).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { b64u, sha256, te } from '../crypto.js'
import {
  GroupCore, GroupStore, ownerTagFor, postBytes, logBytes,
} from '../group.js'

const GID = 'G'.repeat(22)
const TAG = 'M'.repeat(22)
const NOW_SEC = 1_800_000_000
const NOW_MS = NOW_SEC * 1000

const genP256 = async () => {
  const k = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'],
  )
  return {
    priv: k.privateKey,
    pub: b64u.enc(new Uint8Array(await crypto.subtle.exportKey('raw', k.publicKey))),
  }
}
const sign = async (priv, bytes) => b64u.enc(new Uint8Array(
  await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, priv, bytes),
))

const harness = async () => {
  const db = new DatabaseSync(':memory:')
  const sql = { all: (q, ...p) => db.prepare(q).all(...p).map((r) => ({ ...r })) }
  const clock = { ms: NOW_MS }
  const store = new GroupStore({ sql, gid: GID, now: () => clock.ms })
  const owner = await genP256()
  store.create({ ownerPub: owner.pub, ownerTag: await ownerTagFor(owner.pub) })
  const member = await genP256()
  assert.equal(store.bindTag({ tag: TAG, memberPub: member.pub, exp: NOW_SEC + 3600 }).ok, true)
  const out = []
  const core = new GroupCore({
    store, now: () => clock.ms,
    send: () => {}, broadcast: (f) => out.push(f),
    sendAdmins: () => {}, sendTag: () => {}, closeAll: () => {},
  })
  return { db, store, core, owner, member, out }
}

const xSig = async (member, after, over = {}) => {
  const ts = over.ts ?? NOW_SEC
  const tag = over.tag ?? TAG
  const bytes = await logBytes({ gid: GID, tag, after, ts })
  return `${tag}.${ts}.${await sign(member.priv, bytes)}`
}

const post = async (member, n) => {
  const f = { tag: TAG, id: 'm' + String(n).padStart(15, '0'), epoch: 0, kind: 'app',
    ct: b64u.enc(te.encode('hello-' + n)), ts: NOW_SEC }
  return { ...f, sig: await sign(member.priv, await postBytes({ gid: GID, ...f })) }
}

test('logBytes binds gid, tag, after and ts', async () => {
  const base = await logBytes({ gid: GID, tag: TAG, after: 3, ts: NOW_SEC })
  assert.equal(Buffer.from(base).toString('hex').startsWith('706d632f76322f6c6f6700'), true)
  for (const over of [
    { gid: 'H'.repeat(22) }, { tag: 'N'.repeat(22) }, { after: 4 }, { ts: NOW_SEC + 1 },
  ]) {
    assert.notEqual(b64u.enc(await logBytes({ gid: GID, tag: TAG, after: 3, ts: NOW_SEC, ...over })),
      b64u.enc(base))
  }
  // A tampered after must not be recoverable from a signature made for another cursor.
  assert.notEqual(b64u.enc(await logBytes({ gid: GID, tag: TAG, after: 2, ts: NOW_SEC })),
    b64u.enc(base))
})

test('a signed log fetch returns the log tail after the cursor', async () => {
  const h = await harness()
  await h.core.postFrame(await post(h.member, 1))
  await h.core.postFrame(await post(h.member, 2))
  const r = await h.core.logFetch({ after: 0, xSig: await xSig(h.member, 0) })
  assert.equal(r.status, 200)
  assert.equal(r.seqHead, 2)
  assert.equal(r.gap, false)
  assert.deepEqual(r.messages.map((m) => m.seq), [1, 2])
  assert.deepEqual(r.messages.map((m) => m.ct), [
    b64u.enc(te.encode('hello-1')), b64u.enc(te.encode('hello-2')),
  ])

  const tail = await h.core.logFetch({ after: 1, xSig: await xSig(h.member, 1) })
  assert.deepEqual(tail.messages.map((m) => m.seq), [2])
})

test('a log fetch rejects a missing, malformed or tampered X-Sig', async () => {
  const h = await harness()
  await h.core.postFrame(await post(h.member, 1))
  assert.deepEqual(await h.core.logFetch({ after: 0, xSig: '' }), { status: 400, error: 'bad-sig-header' })
  assert.deepEqual(await h.core.logFetch({ after: -1, xSig: await xSig(h.member, 0) }),
    { status: 400, error: 'bad-after' })
  for (const over of [{ ts: NOW_SEC - 121 }, { ts: NOW_SEC + 121 }]) {
    assert.deepEqual(await h.core.logFetch({ after: 0, xSig: await xSig(h.member, 0, over) }),
      { status: 400, error: 'bad-ts' })
  }
  // Signing for after=0 cannot be used to recover after=1.
  const sig0 = await xSig(h.member, 0)
  assert.deepEqual(await h.core.logFetch({ after: 1, xSig: sig0 }), { status: 401, error: 'bad-sig' })
  const stranger = await genP256()
  assert.deepEqual(await h.core.logFetch({ after: 0, xSig: await xSig(stranger, 0, { tag: 'U'.repeat(22) }) }),
    { status: 401, error: 'unregistered' })
  h.store.revoke(TAG)
  assert.deepEqual(await h.core.logFetch({ after: 0, xSig: await xSig(h.member, 0) }),
    { status: 401, error: 'unregistered' })
})
