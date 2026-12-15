// §8.2–§8.4: federation outbound guard (SSRF, nodePub pinning, fixed paths, response cap) and the peer allowlist.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { b64u } from '../crypto.js'
import {
  FED_MAX_BODY, FED_MAX_RESPONSE, PeerBook, federatedDrop, fetchNodeMeta,
  metaBytes, parseNodeMeta, peerPath, validatePeerOrigin, verifyNodeMeta,
} from '../fed-guard.js'

const NOW = 1_800_000_000
const ORIGIN = 'https://peer.workers.dev'
const INBOX = 'A'.repeat(22)
const GID = 'B'.repeat(22)
const TOKEN = 'T'.repeat(43)
const BODY = JSON.stringify({ id: '1'.repeat(16), ts: NOW, ct: 'AQID', kind: 'msg' })

const ctx = (over = {}) => validatePeerOrigin(over.url ?? ORIGIN, {
  selfOrigin: over.selfOrigin ?? 'https://home.workers.dev',
  allowedHosts: over.allowedHosts ?? [],
})

test('peer origins: https, workers.dev, no IP/userinfo/path/port', () => {
  assert.deepEqual(ctx(), { ok: true, origin: ORIGIN, host: 'peer.workers.dev' })
  assert.equal(ctx({ url: 'http://peer.workers.dev' }).why, 'bad-url')
  assert.equal(ctx({ url: 'https://127.0.0.1' }).why, 'ip-literal')
  assert.equal(ctx({ url: 'https://[::1]' }).why, 'ip-literal')
  assert.equal(ctx({ url: 'https://0x7f.1' }).why, 'ip-literal')
  assert.equal(ctx({ url: 'https://2130706433' }).why, 'ip-literal')
  assert.equal(ctx({ url: 'https://user:pw@peer.workers.dev' }).why, 'bad-url')
  assert.equal(ctx({ url: 'https://peer.workers.dev/in/abc' }).why, 'bad-url')
  assert.equal(ctx({ url: 'https://peer.workers.dev?x=1' }).why, 'bad-url')
  assert.equal(ctx({ url: 'https://peer.workers.dev:8443' }).why, 'bad-url')
  assert.equal(ctx({ url: 'https://peer.workers.dev' , selfOrigin: ORIGIN }).why, 'self')
  assert.equal(ctx({ url: 'https://localhost' }).why, 'host-not-allowed')
})

test('custom hosts are opt-in and case-insensitive', () => {
  assert.equal(ctx({ url: 'https://relay.example.com' }).why, 'host-not-allowed')
  assert.equal(ctx({ url: 'https://relay.example.com', allowedHosts: ['relay.example.com'] }).ok, true)
  assert.equal(ctx({ url: 'https://relay.example.com', allowedHosts: ['RELAY.EXAMPLE.COM'] }).ok, true)
  assert.equal(ctx({ url: 'https://evil.workers.dev.evil.com' }).why, 'host-not-allowed')
  assert.equal(ctx({ url: 'https://workers.dev' }).why, 'host-not-allowed')
})

test('peer paths are fixed and validated', () => {
  assert.equal(peerPath('inbox', INBOX), '/in/' + INBOX)
  assert.equal(peerPath('group', GID), '/g/' + GID + '/post')
  assert.equal(peerPath('inbox', 'short'), null)
  assert.equal(peerPath('group', 'short'), null)
  assert.equal(peerPath('other', INBOX), null)
})

const fakeFetch = (status, body = '', headers = {}, inspect = null) => {
  const calls = []
  const fn = async (url, init) => {
    calls.push({ url, init })
    if (inspect) return inspect
    return new Response(body, { status, headers })
  }
  return { calls, fetchFn: fn }
}

test('federatedDrop uses a fixed path and treats 202/409 as stored', async () => {
  const { calls, fetchFn } = fakeFetch(202)
  const ok = await federatedDrop({
    origin: ORIGIN, kind: 'inbox', id: INBOX, token: TOKEN, bodyText: BODY, fetchFn,
  })
  assert.deepEqual(ok, { ok: true, status: 202, delivered: true, duplicate: false })
  assert.equal(calls[0].url, ORIGIN + '/in/' + INBOX)
  assert.equal(calls[0].init.method, 'POST')
  assert.equal(calls[0].init.redirect, 'manual')
  assert.equal(calls[0].init.headers['x-drop'], TOKEN)
  assert.equal(calls[0].init.body, BODY)
  assert.ok(calls[0].init.signal)

  const dup = fakeFetch(409)
  assert.deepEqual(await federatedDrop({
    origin: ORIGIN, kind: 'inbox', id: INBOX, token: TOKEN, bodyText: BODY, fetchFn: dup.fetchFn,
  }), { ok: true, status: 409, delivered: true, duplicate: true })

  const group = fakeFetch(202)
  assert.equal((await federatedDrop({
    origin: ORIGIN, kind: 'group', id: GID, token: TOKEN, bodyText: BODY, fetchFn: group.fetchFn,
  })).ok, true)
  assert.equal(group.calls[0].url, ORIGIN + '/g/' + GID + '/post')
})

test('federatedDrop refuses redirects, oversized bodies and bad targets', async () => {
  const redirect = fakeFetch(302, '', { location: 'https://evil.example.com' })
  assert.equal((await federatedDrop({
    origin: ORIGIN, kind: 'inbox', id: INBOX, token: TOKEN, bodyText: BODY, fetchFn: redirect.fetchFn,
  })).why, 'redirect')

  const big = fakeFetch(202, 'x', { 'content-length': String(FED_MAX_RESPONSE + 1) })
  assert.equal((await federatedDrop({
    origin: ORIGIN, kind: 'inbox', id: INBOX, token: TOKEN, bodyText: BODY, fetchFn: big.fetchFn,
  })).why, 'too-large')

  const streamed = fakeFetch(202, 'x'.repeat(FED_MAX_RESPONSE + 1))
  assert.equal((await federatedDrop({
    origin: ORIGIN, kind: 'inbox', id: INBOX, token: TOKEN, bodyText: BODY, fetchFn: streamed.fetchFn,
  })).why, 'too-large')

  assert.equal((await federatedDrop({
    origin: ORIGIN, kind: 'inbox', id: 'short', token: TOKEN, bodyText: BODY,
  })).why, 'bad-target')
  assert.equal((await federatedDrop({
    origin: ORIGIN, kind: 'inbox', id: INBOX, token: 'short', bodyText: BODY,
  })).why, 'bad-token')
  assert.equal((await federatedDrop({
    origin: ORIGIN, kind: 'inbox', id: INBOX, token: TOKEN, bodyText: 'x'.repeat(FED_MAX_BODY + 1),
  })).why, 'too-large')
  assert.equal((await federatedDrop({
    origin: 'http://peer.workers.dev', kind: 'inbox', id: INBOX, token: TOKEN, bodyText: BODY,
  })).why, 'bad-url')
})

test('federatedDrop enforces host policy and never calls itself', async () => {
  const custom = fakeFetch(202)
  assert.equal((await federatedDrop({
    origin: 'https://relay.example.com', kind: 'inbox', id: INBOX, token: TOKEN,
    bodyText: BODY, fetchFn: custom.fetchFn,
  })).why, 'host-not-allowed')
  assert.equal(custom.calls.length, 0)

  const allowed = fakeFetch(202)
  assert.equal((await federatedDrop({
    origin: 'https://relay.example.com', kind: 'inbox', id: INBOX, token: TOKEN,
    bodyText: BODY, fetchFn: allowed.fetchFn, allowedHosts: ['relay.example.com'],
  })).ok, true)

  const self = fakeFetch(202)
  assert.equal((await federatedDrop({
    origin: ORIGIN, kind: 'inbox', id: INBOX, token: TOKEN, bodyText: BODY,
    fetchFn: self.fetchFn, selfOrigin: ORIGIN,
  })).why, 'self')
  assert.equal(self.calls.length, 0)
})

test('federatedDrop maps rate limits, server errors and Cloudflare 1042', async () => {
  const rate = fakeFetch(429, '', { 'retry-after': '60' })
  assert.deepEqual(await federatedDrop({
    origin: ORIGIN, kind: 'inbox', id: INBOX, token: TOKEN, bodyText: BODY, fetchFn: rate.fetchFn,
  }), { ok: false, why: 'rate', status: 429, retryAfter: 60 })

  // CH-OFF-12: peer-controlled 5xx body must not trigger account/global block.
  const blocked = fakeFetch(502, 'error code: 1042')
  assert.equal((await federatedDrop({
    origin: ORIGIN, kind: 'inbox', id: INBOX, token: TOKEN, bodyText: BODY, fetchFn: blocked.fetchFn,
  })).why, 'server')

  const down = fakeFetch(503, 'down')
  assert.equal((await federatedDrop({
    origin: ORIGIN, kind: 'inbox', id: INBOX, token: TOKEN, bodyText: BODY, fetchFn: down.fetchFn,
  })).why, 'server')

  const rejected = fakeFetch(401, 'nope')
  assert.equal((await federatedDrop({
    origin: ORIGIN, kind: 'inbox', id: INBOX, token: TOKEN, bodyText: BODY, fetchFn: rejected.fetchFn,
  })).why, 'rejected')

  const network = async () => { throw new TypeError('fetch failed') }
  assert.equal((await federatedDrop({
    origin: ORIGIN, kind: 'inbox', id: INBOX, token: TOKEN, bodyText: BODY, fetchFn: network,
  })).why, 'network')

  const timeout = async () => {
    const e = new Error('timeout')
    e.name = 'TimeoutError'
    throw e
  }
  assert.equal((await federatedDrop({
    origin: ORIGIN, kind: 'inbox', id: INBOX, token: TOKEN, bodyText: BODY, fetchFn: timeout,
  })).why, 'timeout')
})

const nodeKeys = async () => {
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'],
  )
  return {
    priv: pair.privateKey,
    raw: new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)),
  }
}

const signedMeta = async (keys, over = {}) => {
  const build = new Uint8Array(32).fill(0xab)
  const ts = over.ts ?? NOW
  const ver = over.ver ?? '1.0.0'
  const host = over.host ?? 'peer.workers.dev'
  const sig = new Uint8Array(await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' }, keys.priv, metaBytes(host, ver, build, ts),
  ))
  return {
    proto: 'pmc', ver, build: b64u.enc(build), claimed: false,
    features: ['hubTicket', 'inbox'], nodePub: b64u.enc(keys.raw), ts,
    sig: b64u.enc(sig), ...over.wire,
  }
}

test('meta parsing and nodePub pinning', async () => {
  const keys = await nodeKeys()
  const parsed = parseNodeMeta(await signedMeta(keys))
  assert.equal(parsed.ok, true)
  assert.equal(parsed.meta.build.length, 32)

  const pin = b64u.enc(keys.raw)
  const ok = await verifyNodeMeta({
    meta: parsed.meta, origin: ORIGIN, expectNodePub: pin, now: NOW,
  })
  assert.equal(ok.ok, true)

  assert.equal((await verifyNodeMeta({
    meta: parsed.meta, origin: ORIGIN, expectNodePub: b64u.enc(new Uint8Array(65).fill(0)),
    now: NOW,
  })).why, 'node-identity-mismatch')

  const tampered = { ...parsed.meta, ver: '9.9.9' }
  assert.equal((await verifyNodeMeta({
    meta: tampered, origin: ORIGIN, expectNodePub: pin, now: NOW,
  })).why, 'bad-meta-sig')

  assert.equal((await verifyNodeMeta({
    meta: parsed.meta, origin: ORIGIN, expectNodePub: pin, now: NOW + 24 * 3600 + 1,
  })).why, 'meta-stale')

  assert.equal((await verifyNodeMeta({
    meta: parsed.meta, origin: ORIGIN, expectNodePub: pin, now: NOW - 121,
  })).why, 'meta-future')

  assert.equal(parseNodeMeta({ ...(await signedMeta(keys)), proto: 'other' }).why, 'bad-meta')
  assert.equal(parseNodeMeta({ ...(await signedMeta(keys)), features: [1] }).why, 'bad-meta')
})

test('fetchNodeMeta applies the same SSRF rules', async () => {
  const keys = await nodeKeys()
  const good = fakeFetch(200, JSON.stringify(await signedMeta(keys)))
  const ok = await fetchNodeMeta({
    origin: ORIGIN, expectNodePub: b64u.enc(keys.raw), now: NOW, fetchFn: good.fetchFn,
  })
  assert.equal(ok.ok, true)
  assert.equal(good.calls[0].url, ORIGIN + '/_meta')
  assert.equal(good.calls[0].init.redirect, 'manual')

  const redirect = fakeFetch(302)
  assert.equal((await fetchNodeMeta({ origin: ORIGIN, now: NOW, fetchFn: redirect.fetchFn })).why, 'redirect')

  const bad = fakeFetch(200, '<html>not json')
  assert.equal((await fetchNodeMeta({ origin: ORIGIN, now: NOW, fetchFn: bad.fetchFn })).why, 'bad-meta')

  const huge = fakeFetch(200, 'x', { 'content-length': '99999' })
  assert.equal((await fetchNodeMeta({ origin: ORIGIN, now: NOW, fetchFn: huge.fetchFn })).why, 'too-large')
})

const book = (opts = {}) => {
  const db = new DatabaseSync(':memory:')
  const sql = { all: (q, ...p) => db.prepare(q).all(...p).map((r) => ({ ...r })) }
  let clock = NOW
  const peers = new PeerBook({
    sql, selfOrigin: 'https://home.workers.dev', now: () => clock, ...opts,
  })
  return { db, peers, setClock: (n) => { clock = n } }
}

const peer = async (over = {}) => {
  const keys = over.keys ?? await nodeKeys()
  return {
    url: ORIGIN, id: INBOX, kind: 'inbox', nodePub: b64u.enc(keys.raw),
    src: 'caps', ...over.args,
  }
}

test('PeerBook stores, updates, lists and removes whitelisted peers', async () => {
  const { peers } = book()
  const p = await peer()
  const added = await peers.put(p)
  assert.equal(added.ok, true)
  assert.equal(peers.has({ url: ORIGIN, id: INBOX }), true)
  assert.equal(peers.has({ url: ORIGIN, id: 'C'.repeat(22) }), false)
  assert.deepEqual(peers.get({ url: ORIGIN, id: INBOX }), added.peer)
  assert.equal(peers.count(), 1)

  const refreshed = await peers.put({ ...p, src: 'manual' })
  assert.equal(refreshed.peer.src, 'manual')
  assert.equal(peers.count(), 1)

  assert.equal(peers.remove({ url: ORIGIN, id: INBOX }), true)
  assert.equal(peers.remove({ url: ORIGIN, id: INBOX }), false)
  assert.equal(peers.list().length, 0)
})

test('PeerBook enforces peer and manual budgets', async () => {
  const { peers } = book({ maxPeers: 2, maxManual: 1 })
  const a = await peer()
  assert.equal((await peers.put(a)).ok, true)
  assert.equal((await peers.put({
    ...a, id: 'C'.repeat(22), src: 'manual',
  })).ok, true)
  assert.equal((await peers.put({
    ...a, id: 'D'.repeat(22),
  })).why, 'peer-limit')

  const { peers: one } = book({ maxPeers: 5, maxManual: 1 })
  assert.equal((await one.put(await peer())).ok, true)
  assert.equal((await one.put({ ...(await peer()), id: 'C'.repeat(22), src: 'manual' })).ok, true)
  assert.equal((await one.put({
    ...(await peer()), id: 'D'.repeat(22), src: 'manual',
  })).why, 'manual-limit')
})

test('PeerBook rejects bad origins, ids and node keys', async () => {
  const { peers } = book()
  assert.throws(() => new PeerBook({
    sql: { all: () => [] }, selfOrigin: 'http://home.workers.dev',
  }), /peer-self-origin-missing/)
  assert.equal((await peers.put({
    ...(await peer()), url: 'https://127.0.0.1',
  })).why, 'ip-literal')
  assert.equal((await peers.put({
    ...(await peer()), url: 'https://home.workers.dev',
  })).why, 'self')
  assert.equal((await peers.put({
    ...(await peer()), url: 'https://relay.example.com',
  })).why, 'host-not-allowed')
  assert.equal((await peers.put({
    ...(await peer()), kind: 'other',
  })).why, 'bad-kind')
  assert.equal((await peers.put({
    ...(await peer()), id: 'short',
  })).why, 'bad-id')
  assert.equal((await peers.put({
    ...(await peer()), nodePub: b64u.enc(new Uint8Array(65)),
  })).why, 'bad-node-pub')
  assert.equal((await peers.put({
    ...(await peer()), src: 'manual-ish',
  })).why, 'bad-src')

  const group = await peer({ args: { kind: 'group', id: GID } })
  assert.equal((await peers.put(group)).ok, true)
  assert.equal(peers.has({ url: ORIGIN, id: GID, kind: 'group' }), true)
  assert.equal(peers.has({ url: ORIGIN, id: GID, kind: 'inbox' }), false)
})
