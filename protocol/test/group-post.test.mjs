// P6 §9.4 stateless group send: POST /g/<gid>/post with a canon('post') PoP.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { b64u, sha256, te } from '../crypto.js'
import {
  GroupCore, GroupStore, ownerTagFor, postBytes, POST_SKEW_SEC,
} from '../group.js'

const GID = 'G'.repeat(22)
const TAG_M = 'M'.repeat(22)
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
  assert.equal(store.bindTag({ tag: TAG_M, memberPub: member.pub, exp: NOW_SEC + 3600 }).ok, true)

  const out = []
  const core = new GroupCore({
    store, now: () => clock.ms,
    send: () => {}, broadcast: (f) => out.push(f),
    sendAdmins: () => {}, sendTag: () => {}, closeAll: () => {},
  })
  return { db, store, core, owner, member, out, clock }
}

/** LOG_ID_RE: exactly 16 base64url chars. */
const idOf = (n) => 'm' + String(n).padStart(15, '0')

const makePost = async (member, over = {}) => {
  const f = {
    tag: TAG_M, id: idOf(1), epoch: 0, kind: 'app',
    ct: b64u.enc(te.encode('hello')), ts: NOW_SEC,
  }
  return { ...f, ...over }
}
const signed = async (member, over = {}, fieldOver = {}) => {
  const f = await makePost(member, over)
  const bytes = await postBytes({ gid: GID, ...f })
  return { ...f, sig: await sign(member.priv, bytes), ...fieldOver }
}

test('postBytes matches the §22.5 fixed vector byte-for-byte', async () => {
  const gid = '9f2c4e7a1b3d5f60718293a4b5c6d7e8'
  const tag = b64u.enc(new Uint8Array(16).fill(0x11))
  const bytes = await postBytes({
    gid, tag, epoch: 3, kind: 'app', id: 'm-0001', ct: 'ciphertext-demo', ts: 1795000000,
  })
  assert.equal(Buffer.from(bytes).toString('hex'),
    '706d632f76322f706f73740001000000203966326334653761316233643566363037313832393361346235633664376538020000001011111111111111111111111111111111030000000000000003010000000361707001000000066d2d303030310200000020f501336fe8a4c7bb7542567b6e01474f358af02596ac498209445f08f16886b303000000006afd86c0')
  assert.equal(b64u.enc(await sha256(bytes)),
    b64u.enc(Uint8Array.from(Buffer.from(
      '60d4ff337f0b9aadc1cfb19501fc921446e49551846ef4375d7d2bbaf117b869', 'hex'))))
})

test('a valid app post is appended and broadcast, once', async () => {
  const h = await harness()
  const body = await signed(h.member)
  const r = await h.core.postFrame(body)
  assert.equal(r.status, 202)
  assert.equal(r.duplicate, false)
  assert.equal(h.store.head().seqHead, 1)
  assert.equal(h.out.length, 1)
  assert.equal(h.out[0].kind, 'app')

  // Idempotent resend of the same id: 202 duplicate, no second append.
  const again = await h.core.postFrame(body)
  assert.equal(again.status, 202)
  assert.equal(again.duplicate, true)
  assert.equal(h.store.head().seqHead, 1)
})

test('changing any signed field fails verification (tag/epoch/kind/ct/ts/id)', async () => {
  const h = await harness()
  const good = await signed(h.member)
  for (const field of ['epoch', 'kind', 'ct', 'ts', 'id', 'tag', 'sig']) {
    const bad = { ...good }
    if (field === 'epoch') bad.epoch = 1
    if (field === 'kind') bad.kind = 'commit'
    if (field === 'ct') bad.ct = b64u.enc(te.encode('tampered'))
    if (field === 'ts') bad.ts = NOW_SEC + 1
    if (field === 'id') bad.id = idOf(2)
    if (field === 'tag') bad.tag = 'T'.repeat(22)
    if (field === 'sig') bad.sig = b64u.enc(new Uint8Array(64))
    const r = await h.core.postFrame(bad)
    assert.equal(r.status, 401, field)
    assert.equal(r.error, field === 'tag' ? 'unregistered' : 'bad-sig', field)
  }
  assert.equal(h.store.head().seqHead, 0)
})

test('a post from a non-member or a revoked tag is rejected', async () => {
  const h = await harness()
  const stranger = await signed(await genP256(), { tag: 'U'.repeat(22) })
  assert.deepEqual(await h.core.postFrame(stranger), { status: 401, error: 'unregistered' })
  h.store.revoke(TAG_M)
  assert.deepEqual(await h.core.postFrame(await signed(h.member)), { status: 401, error: 'unregistered' })
})

test('malformed bodies and stale timestamps return 400', async () => {
  const h = await harness()
  assert.deepEqual(await h.core.postFrame(null), { status: 400, error: 'bad-post' })
  assert.deepEqual(await h.core.postFrame({ ...await signed(h.member), kind: 'welcome' }),
    { status: 400, error: 'bad-post' })
  const stale = await signed(h.member, { ts: NOW_SEC - POST_SKEW_SEC - 1 })
  assert.deepEqual(await h.core.postFrame(stale), { status: 400, error: 'bad-ts' })
})

test('commit posts are admin-only and only the exact current epoch advances', async () => {
  const h = await harness()
  // A member may sign a commit-shaped post, but is not an admin.
  const fromMember = await signed(h.member, { kind: 'commit' })
  assert.deepEqual(await h.core.postFrame(fromMember), { status: 409, error: 'not-admin' })

  // Signing with the owner key over a tag bound to the member's key fails: the
  // PoP is checked against the tag binding, not the admin set.
  const body = {
    tag: TAG_M, id: idOf(3), epoch: 0, kind: 'commit',
    ct: b64u.enc(te.encode('commit')), ts: NOW_SEC,
  }
  const ownerSigned = { ...body, sig: await sign(h.owner.priv, await postBytes({ gid: GID, ...body })) }
  assert.deepEqual(await h.core.postFrame(ownerSigned), { status: 401, error: 'bad-sig' })

  // `create()` bound the owner's own tag and made it an admin. That key can post
  // a commit at the current epoch, advancing it. A replay is deduped, and a
  // stale-epoch commit is refused.
  const ownerTag = h.store.meta().ownerTag
  const adminBody = { ...body, tag: ownerTag }
  const adminSigned = { ...adminBody, sig: await sign(h.owner.priv, await postBytes({ gid: GID, ...adminBody })) }
  const r = await h.core.postFrame(adminSigned)
  assert.equal(r.status, 202)
  assert.equal(r.duplicate, false)
  assert.equal(h.store.meta().currentEpoch, 1)
  assert.equal(h.out.at(-1).kind, 'commit')

  // A replay no longer matches the current epoch, so it is refused before the
  // log-level id dedup (same ordering as a replayed WS commit).
  assert.deepEqual(await h.core.postFrame(adminSigned), { status: 409, error: 'epoch-conflict' })
  const staleBody = { ...adminBody, id: idOf(4), epoch: 0 }
  const staleSigned = { ...staleBody, sig: await sign(h.owner.priv, await postBytes({ gid: GID, ...staleBody })) }
  assert.deepEqual(await h.core.postFrame(staleSigned), { status: 409, error: 'epoch-conflict' })
})
