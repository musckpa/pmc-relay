// §8.2 / §20.3 / §20.5: node keys, /_meta signatures, one-time owner claim, and the unclaimed gate.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { b64u } from '../crypto.js'
import { parseNodeMeta, verifyNodeMeta } from '../fed-guard.js'
import {
  NODE_BUILD_BYTES, NODE_CORE_FEATURES, NodeState, buildHash, claimBytes, generateNodeKey,
} from '../node.js'

const NOW = 1_800_000_000_000
const HOST = 'demo.workers.dev'
const VER = '1.2.3'
const BUILD = new Uint8Array(NODE_BUILD_BYTES).fill(0x5a)

const make = (opts = {}) => {
  const db = new DatabaseSync(':memory:')
  const sql = { all: (q, ...p) => db.prepare(q).all(...p).map((r) => ({ ...r })) }
  let clock = NOW
  const node = new NodeState({ sql, now: () => clock, ...opts.state })
  return { db, sql, node, setClock: (n) => { clock = n }, now: () => clock }
}

const owner = async () => {
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'],
  )
  return {
    priv: pair.privateKey,
    pub: b64u.enc(await crypto.subtle.exportKey('raw', pair.publicKey)),
  }
}

const signClaim = async (keys, over = {}) => {
  const host = over.host ?? HOST
  const nonce = over.nonce ?? b64u.enc(new Uint8Array(16).fill(7))
  const ts = over.ts ?? Math.floor(NOW / 1000)
  const ownerPub = over.ownerPub ?? keys.pub
  const sig = new Uint8Array(await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' }, keys.priv,
    claimBytes({ host, nonce: b64u.dec(nonce), ts, ownerPub: b64u.dec(ownerPub) }),
  ))
  return { host, nonce, ts, ownerPub, sig: b64u.enc(sig) }
}

const metaFor = (node, over = {}) => node.meta({
  host: HOST, ver: VER, build: BUILD, now: NOW, ...over,
})

test('node key generation and build hashing are stable shapes', async () => {
  const keys = await generateNodeKey()
  assert.equal(b64u.dec(keys.pub).length, 65)
  assert.equal(b64u.dec(keys.pub)[0], 0x04)
  assert.ok(b64u.dec(keys.priv).length > 100)
  assert.match(await buildHash('worker-source'), /^[A-Za-z0-9_-]{43}$/)
  assert.equal(await buildHash('worker-source'), await buildHash('worker-source'))
  assert.notEqual(await buildHash('worker-source'), await buildHash('worker-source '))
})

test('init creates one node key and keeps it across instances', async () => {
  const first = make()
  await first.node.init()
  const pub = first.node.nodePub
  assert.equal(b64u.dec(pub).length, 65)
  assert.equal(first.node.claimed, false)
  assert.equal(first.node.createdAt, Math.floor(NOW / 1000))

  const second = new NodeState({ sql: first.sql, now: first.now })
  await second.init()
  assert.equal(second.nodePub, pub)
  // The database holds the key, not the memory object.
  const stored = first.sql.all('SELECT v FROM node_state WHERE k = ?', 'pub')[0]
  assert.equal(stored.v, pub)
})

test('init refuses a missing or corrupt half of the key instead of rotating', async () => {
  const half = make()
  half.sql.all('INSERT INTO node_state (k, v) VALUES (?, ?)', 'priv', 'AAAA')
  await assert.rejects(() => half.node.init(), /node-key-incomplete/)

  const corrupt = make()
  corrupt.sql.all('INSERT INTO node_state (k, v) VALUES (?, ?)', 'priv', b64u.enc(new Uint8Array(32)))
  corrupt.sql.all('INSERT INTO node_state (k, v) VALUES (?, ?)', 'pub', b64u.enc(new Uint8Array(65).fill(1)))
  await assert.rejects(() => corrupt.node.init(), /node-key-corrupt/)

  const badPoint = make()
  const keys = await generateNodeKey()
  badPoint.sql.all('INSERT INTO node_state (k, v) VALUES (?, ?)', 'priv', keys.priv)
  badPoint.sql.all('INSERT INTO node_state (k, v) VALUES (?, ?)', 'pub', b64u.enc(new Uint8Array(65)))
  await assert.rejects(() => badPoint.node.init(), /node-key-corrupt/)
})

test('/_meta verifies with the pinning client and binds host/ver/build/ts', async () => {
  const { node } = make()
  await node.init()
  const body = await metaFor(node, { name: 'my node', features: ['hub', 'drop', 'guests'] })

  assert.equal(body.proto, 'pmc')
  assert.equal(body.ver, VER)
  assert.equal(body.name, 'my node')
  assert.equal(body.ts, Math.floor(NOW / 1000))
  assert.equal(body.claimed, false)
  assert.deepEqual(body.features, ['hub', 'drop', 'guests'])
  assert.equal(body.nodePub, node.nodePub)

  const parsed = parseNodeMeta(body)
  assert.equal(parsed.ok, true)
  const pin = b64u.enc(b64u.dec(node.nodePub))
  assert.equal((await verifyNodeMeta({
    meta: parsed.meta, origin: 'https://' + HOST, expectNodePub: pin,
    now: Math.floor(NOW / 1000),
  })).ok, true)

  for (const tampered of [
    { ...parsed.meta, ver: '9.9.9' },
    { ...parsed.meta, ts: parsed.meta.ts + 1 },
    { ...parsed.meta, build: new Uint8Array(32) },
  ]) {
    assert.equal((await verifyNodeMeta({
      meta: tampered, origin: 'https://' + HOST, expectNodePub: pin,
      now: Math.floor(NOW / 1000),
    })).why, 'bad-meta-sig')
  }

  assert.equal((await verifyNodeMeta({
    meta: parsed.meta, origin: 'https://' + HOST,
    expectNodePub: b64u.enc((await generateNodeKey()).pub),
    now: Math.floor(NOW / 1000),
  })).why, 'node-identity-mismatch')

  // A different host is a different preimage, so the signature fails.
  const otherHost = await metaFor(node, { host: 'other.workers.dev' })
  const parsedOther = parseNodeMeta(otherHost)
  assert.equal((await verifyNodeMeta({
    meta: parsedOther.meta, origin: 'https://' + HOST,
    expectNodePub: pin, now: Math.floor(NOW / 1000),
  })).why, 'bad-meta-sig')
})

test('meta defaults to the core feature list and validates its inputs', async () => {
  const { node } = make()
  await node.init()
  const body = await metaFor(node)
  assert.deepEqual(body.features, NODE_CORE_FEATURES)

  const deduped = await metaFor(node, { features: ['hub', 'hub', 'drop'] })
  assert.deepEqual(deduped.features, ['hub', 'drop'])

  await assert.rejects(() => metaFor(node, { host: '' }), /bad-host/)
  await assert.rejects(() => metaFor(node, { ver: '' }), /bad-ver/)
  await assert.rejects(() => metaFor(node, { build: new Uint8Array(31) }), /bad-build/)
  await assert.rejects(() => metaFor(node, { build: 'not-b64' }), /bad-build/)
  await assert.rejects(() => metaFor(node, { features: 'hub' }), /bad-features/)
  await assert.rejects(() => metaFor(node, { features: [1] }), /bad-features/)
  await assert.rejects(() => metaFor(node, { features: new Array(33).fill('x') }), /bad-features/)
  await assert.rejects(() => metaFor(node, { name: '' }), /bad-name/)
})

test('an unclaimed node gates every endpoint except meta and claim', async () => {
  const { node } = make()
  await node.init()
  assert.deepEqual(await node.gate(), { ok: false, status: 503, error: 'unclaimed' })
  assert.equal((await node.assertClaimed()).status, 503)
  assert.equal((await metaFor(node)).claimed, false)
})

test('the owner claims once with a fresh signature and it persists', async () => {
  const { node, sql, now } = make()
  await node.init()
  const keys = await owner()
  const claim = await signClaim(keys)

  const out = await node.claim({ ...claim, now: now() })
  assert.deepEqual(out, { ok: true, ownerPub: keys.pub })
  assert.equal(node.claimed, true)
  assert.equal(node.ownerPub, keys.pub)
  assert.deepEqual(await node.gate(), { ok: true })
  assert.deepEqual(await node.assertClaimed(keys.pub), { ok: true })
  assert.equal((await node.assertClaimed((await owner()).pub)).status, 401)

  const meta = await metaFor(node)
  assert.equal(meta.claimed, true)
  assert.equal(parseNodeMeta(meta).ok, true)

  // CH-SRV-04: same owner with a fresh valid signature is idempotent success.
  // Probe/cold-start may fail after first claim; owner must be able to retry.
  const retry = await signClaim(keys, { nowSec: Math.floor(NOW / 1000) + 5 })
  assert.deepEqual(await node.claim({ ...retry, now: () => NOW + 5000 }), {
    ok: true, ownerPub: keys.pub, already: true,
  })

  // Different owner is still rejected.
  const other = await owner('other')
  const otherClaim = await signClaim(other, { nowSec: Math.floor(NOW / 1000) + 6 })
  assert.deepEqual(await node.claim({ ...otherClaim, now: () => NOW + 6000 }), {
    ok: false, why: 'already-claimed', status: 409,
  })

  const again = new NodeState({ sql, now })
  await again.init()
  assert.equal(again.claimed, true)
  assert.equal(again.ownerPub, keys.pub)
  assert.deepEqual(await again.gate(), { ok: true })
})

test('claim rejects bad keys, nonces, timestamps and signatures', async () => {
  const { node, now } = make()
  await node.init()
  const keys = await owner()
  const good = await signClaim(keys)

  assert.equal((await node.claim({ ...good, ownerPub: b64u.enc(new Uint8Array(65)), now: now() })).why, 'bad-owner-pub')
  assert.equal((await node.claim({ ...good, ownerPub: 'short', now: now() })).why, 'bad-owner-pub')
  assert.equal((await node.claim({ ...good, nonce: b64u.enc(new Uint8Array(15)), now: now() })).why, 'bad-nonce')
  assert.equal((await node.claim({ ...good, nonce: b64u.enc(new Uint8Array(33)), now: now() })).why, 'bad-nonce')
  assert.equal((await node.claim({ ...good, ts: 'soon', now: now() })).why, 'bad-ts')
  assert.equal((await node.claim({ ...good, sig: b64u.enc(new Uint8Array(63)), now: now() })).why, 'bad-sig')

  const skew = await signClaim(keys, { ts: Math.floor(NOW / 1000) - 121 })
  assert.equal((await node.claim({ ...skew, now: now() })).why, 'bad-ts')
  const future = await signClaim(keys, { ts: Math.floor(NOW / 1000) + 121 })
  assert.equal((await node.claim({ ...future, now: now() })).why, 'bad-ts')

  // A signature over a different host or nonce must not authorise this claim.
  const wrongHost = await signClaim(keys, { host: 'evil.workers.dev' })
  assert.equal((await node.claim({ ...wrongHost, host: HOST, now: now() })).why, 'bad-claim-sig')
  const wrongNonce = await signClaim(keys, { nonce: b64u.enc(new Uint8Array(16).fill(8)) })
  assert.equal((await node.claim({
    ...wrongNonce, nonce: b64u.enc(new Uint8Array(16).fill(9)), now: now(),
  })).why, 'bad-claim-sig')

  const other = await owner()
  const stolen = await signClaim(other)
  assert.equal((await node.claim({
    ...stolen, ownerPub: keys.pub, now: now(),
  })).why, 'bad-claim-sig')

  assert.equal(node.claimed, false)
})

test('claim accepts the ±120 s boundary and both nonce size limits', async () => {
  const edge = make()
  await edge.node.init()
  const keys = await owner()
  const atEdge = await signClaim(keys, {
    ts: Math.floor(NOW / 1000) - 120, nonce: b64u.enc(new Uint8Array(16)),
  })
  assert.equal((await edge.node.claim({ ...atEdge, now: edge.now() })).ok, true)

  const other = make()
  await other.node.init()
  const future = await signClaim(keys, {
    ts: Math.floor(NOW / 1000) + 120, nonce: b64u.enc(new Uint8Array(32)),
  })
  assert.equal((await other.node.claim({ ...future, now: other.now() })).ok, true)
})

test('resetClaim is explicit and returns the node to the unclaimed gate', async () => {
  const { node, now } = make()
  await node.init()
  const keys = await owner()
  await node.claim({ ...(await signClaim(keys)), now: now() })
  assert.equal(node.claimed, true)
  assert.deepEqual(await node.resetClaim(), { ok: true })
  assert.equal(node.claimed, false)
  assert.equal(node.ownerPub, null)
  assert.equal((await metaFor(node)).claimed, false)
  assert.deepEqual(await node.gate(), { ok: false, status: 503, error: 'unclaimed' })
})
