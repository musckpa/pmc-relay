// Node owner authorization for group creation: bound to the node, group, creator and time; everything else is rejected.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { b64u } from '../crypto.js'
import {
  GROUP_OWNER_AUTH_DOMAIN, GROUP_OWNER_AUTH_SKEW_SEC, groupOwnerAuthBytes, verifyGroupOwnerAuth,
} from '../group-create-auth.js'

const NOW = 1_800_000_000
const HOST = 'relay.example.workers.dev'
const GID = 'g'.repeat(22)
const GROUP_PUB = 'P'.repeat(87)

const keyPair = async () => {
  const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  return { priv: kp.privateKey, pub: b64u.enc(new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey))) }
}
const sign = async (priv, bytes) =>
  b64u.enc(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, priv, bytes)))

const authFor = async (priv, over = {}) => {
  const f = { host: HOST, gid: GID, ownerPub: GROUP_PUB, ts: NOW, ...over }
  return { ts: f.ts, sig: await sign(priv, groupOwnerAuthBytes(f)) }
}
const check = (nodeOwnerPub, auth, over = {}) => verifyGroupOwnerAuth({
  nodeOwnerPub, host: HOST, gid: GID, ownerPub: GROUP_PUB, auth, nowSec: NOW, ...over,
})

test('the signed bytes are the documented layout', () => {
  const text = new TextDecoder().decode(groupOwnerAuthBytes({ host: HOST, gid: GID, ownerPub: GROUP_PUB, ts: NOW }))
  assert.equal(GROUP_OWNER_AUTH_DOMAIN, 'pmc/v1/group-create-owner')
  assert.equal(text, ['pmc/v1/group-create-owner', HOST, GID, GROUP_PUB, NOW].join('|'))
})

test('the node owner key authorises exactly this node, group, creator and moment', async () => {
  const owner = await keyPair()
  const auth = await authFor(owner.priv)
  assert.equal(await check(owner.pub, auth), true)
  assert.equal(await check(owner.pub, auth, { host: 'other.example.workers.dev' }), false, 'another node')
  assert.equal(await check(owner.pub, auth, { gid: 'h'.repeat(22) }), false, 'another group')
  assert.equal(await check(owner.pub, auth, { ownerPub: 'Q'.repeat(87) }), false, 'another creator')
})

test('a key that is not the node owner key is refused', async () => {
  const owner = await keyPair()
  const stranger = await keyPair()
  assert.equal(await check(owner.pub, await authFor(stranger.priv)), false)
})

test('the time window is two minutes either way and not a second more', async () => {
  const owner = await keyPair()
  assert.equal(GROUP_OWNER_AUTH_SKEW_SEC, 120)
  for (const d of [0, 120, -120]) assert.equal(await check(owner.pub, await authFor(owner.priv, { ts: NOW + d })), true, String(d))
  for (const d of [121, -121, 3600, -86400]) {
    assert.equal(await check(owner.pub, await authFor(owner.priv, { ts: NOW + d })), false, String(d))
  }
})

test('a changed timestamp invalidates the signature', async () => {
  const owner = await keyPair()
  const auth = await authFor(owner.priv)
  assert.equal(await check(owner.pub, { ...auth, ts: auth.ts + 1 }), false)
})

test('malformed input is refused without throwing', async () => {
  const owner = await keyPair()
  const good = await authFor(owner.priv)
  const bad = [
    null, undefined, 'x', 7, [], {},
    { ts: NOW }, { sig: good.sig },
    { ...good, extra: 1 },
    { ts: String(NOW), sig: good.sig },
    { ts: NOW + 0.5, sig: good.sig },
    { ts: NOW, sig: good.sig + 'A' },
    { ts: NOW, sig: good.sig.slice(1) },
    { ts: NOW, sig: '!'.repeat(86) },
  ]
  for (const auth of bad) assert.equal(await check(owner.pub, auth), false, JSON.stringify(auth))
  for (const nodeOwnerPub of [undefined, null, '', 'short', 'A'.repeat(88), 7]) {
    assert.equal(await check(nodeOwnerPub, good), false, String(nodeOwnerPub))
  }
  for (const over of [
    { host: '' }, { host: 'HOST.example' }, { host: 'a|b' }, { host: 'a b' }, { host: 7 },
    { gid: 'short' }, { gid: undefined }, { ownerPub: 'short' }, { ownerPub: undefined },
    { nowSec: undefined }, { nowSec: NOW + 0.5 },
  ]) assert.equal(await check(owner.pub, good, over), false, JSON.stringify(over))
})

test('a local node with a port is a valid host', async () => {
  const owner = await keyPair()
  const auth = await authFor(owner.priv, { host: '127.0.0.1:8787' })
  assert.equal(await check(owner.pub, auth, { host: '127.0.0.1:8787' }), true)
  assert.equal(await check(owner.pub, auth, { host: '127.0.0.1:8788' }), false)
})
