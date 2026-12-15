// §8.2: before first use, a peer allowlist entry must verify /_meta; on success it is cached and not fetched on every delivery.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import * as guard from '../fed-guard.js'
import { b64u } from '../crypto.js'

const NOW = 1_800_000_000
const ORIGIN = 'https://peer.workers.dev'
const INBOX = 'A'.repeat(22)
const TOKEN = 'T'.repeat(43)
const BODY = JSON.stringify({ id: '1'.repeat(16), ts: NOW, ct: 'AQID', kind: 'msg' })

const nodeKeys = async () => {
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'],
  )
  return {
    priv: pair.privateKey,
    pin: b64u.enc(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))),
  }
}

const metaWire = async (keys, ts = NOW) => {
  const build = new Uint8Array(32).fill(0xab)
  const ver = '1.0.0'
  const sig = new Uint8Array(await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    keys.priv,
    guard.metaBytes('peer.workers.dev', ver, build, ts),
  ))
  return {
    proto: 'pmc', ver, build: b64u.enc(build), claimed: false,
    features: ['drop'], nodePub: keys.pin, ts, sig: b64u.enc(sig),
  }
}

const rig = (keys, over = {}) => {
  const calls = []
  let wire = over.meta ?? null
  const fetchFn = async (url, init) => {
    calls.push({ url, init })
    if (url === ORIGIN + '/_meta') {
      return new Response(JSON.stringify(wire ?? await metaWire(keys)), {
        status: 200, headers: { 'content-type': 'application/json' },
      })
    }
    return new Response('', { status: 202 })
  }
  let clock = NOW
  const sender = new guard.PinnedFederatedDrop({
    fetchFn,
    selfOrigin: 'https://home.workers.dev',
    now: () => clock,
  })
  return {
    calls, sender,
    setMeta: (next) => { wire = next },
    advance: (sec) => { clock += sec },
    metaCalls: () => calls.filter((c) => c.url === ORIGIN + '/_meta').length,
    dropCalls: () => calls.filter((c) => c.url === ORIGIN + '/in/' + INBOX).length,
  }
}

const drop = (pin) => ({
  origin: ORIGIN, expectNodePub: pin, kind: 'inbox', id: INBOX, token: TOKEN, bodyText: BODY,
})

test('PinnedFederatedDrop verifies peer meta once, then reuses the cached pin', async () => {
  assert.equal(typeof guard.PinnedFederatedDrop, 'function')
  const keys = await nodeKeys()
  const r = rig(keys)

  assert.deepEqual(await r.sender.send(drop(keys.pin)), {
    ok: true, status: 202, delivered: true, duplicate: false,
  })
  assert.deepEqual(await r.sender.send(drop(keys.pin)), {
    ok: true, status: 202, delivered: true, duplicate: false,
  })
  assert.equal(r.metaCalls(), 1)
  assert.equal(r.dropCalls(), 2)
  assert.equal(r.calls[0].init.redirect, 'manual')
})

test('PinnedFederatedDrop refuses a Drop when the peer pin no longer matches', async () => {
  const keys = await nodeKeys()
  const other = await nodeKeys()
  const r = rig(keys)

  assert.equal((await r.sender.send(drop(other.pin))).why, 'node-identity-mismatch')
  assert.equal(r.metaCalls(), 1)
  assert.equal(r.dropCalls(), 0)
})

test('PinnedFederatedDrop re-verifies after the cached meta expires', async () => {
  const keys = await nodeKeys()
  const r = rig(keys)
  await r.sender.send(drop(keys.pin))
  assert.equal(r.metaCalls(), 1)

  r.advance(guard.FED_META_MAX_AGE_SEC + 1)
  r.setMeta(await metaWire(keys, NOW + guard.FED_META_MAX_AGE_SEC + 1))
  assert.equal((await r.sender.send(drop(keys.pin))).ok, true)
  assert.equal(r.metaCalls(), 2)
  assert.equal(r.dropCalls(), 2)
})

test('PinnedFederatedDrop shares one in-flight meta check across concurrent Drops', async () => {
  const keys = await nodeKeys()
  const r = rig(keys)

  const results = await Promise.all([
    r.sender.send(drop(keys.pin)),
    r.sender.send(drop(keys.pin)),
    r.sender.send(drop(keys.pin)),
  ])
  assert.ok(results.every((x) => x.ok))
  assert.equal(r.metaCalls(), 1)
  assert.equal(r.dropCalls(), 3)
})
