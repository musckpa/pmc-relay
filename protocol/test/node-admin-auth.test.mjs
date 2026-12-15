// Audit SRV-01 / §20.12: node-level admin routes (/_status, /node/settings, /guests, /admins, /peers)
// must not rely on "any session + PoP" alone. After verifyMgmtPop passes, authorizeNodeAdmin must also confirm
// that X-Device is the owner public key or an admin public key registered in Admission; ordinary logins must get 403.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { b64u } from '../crypto.js'
import { authorizeNodeAdmin, issuePopToken, mgmtBodyHash, mgmtBytes, verifyMgmtPop } from '../guard.js'

const SECRET = 'r'.repeat(32)
const NOW = 1_800_000_000
const HOST = 'node.example.workers.dev'
const PATH = '/node/settings'
const BODY = '{"mode":"private"}'

const gen = async () => {
  const k = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  return { priv: k.privateKey, pub: b64u.enc(new Uint8Array(await crypto.subtle.exportKey('raw', k.publicKey))) }
}
const sign = async (priv, bytes) => b64u.enc(new Uint8Array(
  await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, priv, bytes),
))
const popHeader = async (device) => {
  const nonce = crypto.getRandomValues(new Uint8Array(16))
  const bytes = mgmtBytes({ method: 'PUT', path: PATH, host: HOST, bodyHash: await mgmtBodyHash(BODY), nonce, ts: NOW })
  return `${b64u.enc(nonce)}.${NOW}.${await sign(device.priv, bytes)}`
}
// The Worker's nodeAdminAuth order: verifyMgmtPop first, then authorizeNodeAdmin (raw X-Device public key).
const nodeAdmin = async ({ device, token, ownerPub, admins = [] }) => {
  const v = await verifyMgmtPop({
    secret: SECRET, token, devicePub: device.pub, header: await popHeader(device),
    method: 'PUT', path: PATH, host: HOST, bodyHash: await mgmtBodyHash(BODY), now: NOW,
  })
  if (!v.ok) return v
  return authorizeNodeAdmin({ devicePub: device.pub, ownerPub, loadAdmins: async () => admins })
}
const sessionFor = (device, address = '0x' + 'bb'.repeat(20)) =>
  issuePopToken(SECRET, { address, devicePub: device.pub, ttlSec: 900, now: NOW })

test('a valid non-owner session + PoP cannot reach /node/settings (403)', async () => {
  const owner = await gen()
  const stranger = await gen()
  const r = await nodeAdmin({ device: stranger, token: await sessionFor(stranger), ownerPub: owner.pub })
  assert.equal(r.ok, false)
  assert.equal(r.status, 403)
  assert.equal(r.why, 'not-node-admin')
})

test('the owner key and registered admin devices are accepted', async () => {
  const owner = await gen()
  const admin = await gen()
  const asOwner = await nodeAdmin({ device: owner, token: await sessionFor(owner), ownerPub: owner.pub })
  assert.deepEqual(asOwner, { ok: true, role: 'owner' })
  // Admission.listAdmins() returns [{ pub, addedAt }]; a string array is also accepted.
  const rows = [{ pub: admin.pub, addedAt: NOW }]
  const asAdmin = await nodeAdmin({ device: admin, token: await sessionFor(admin), ownerPub: owner.pub, admins: rows })
  assert.deepEqual(asAdmin, { ok: true, role: 'admin' })
  assert.deepEqual(
    await authorizeNodeAdmin({ devicePub: admin.pub, ownerPub: owner.pub, loadAdmins: async () => [admin.pub] }),
    { ok: true, role: 'admin' },
  )
})

test('the owner check does not consult the admin list', async () => {
  const owner = await gen()
  let called = false
  const r = await authorizeNodeAdmin({
    devicePub: owner.pub, ownerPub: owner.pub, loadAdmins: async () => { called = true; return [] },
  })
  assert.equal(r.ok, true)
  assert.equal(called, false)
})

test('no OWNER_PUBKEY and no admins: every session is refused (fail closed)', async () => {
  const someone = await gen()
  const r = await nodeAdmin({ device: someone, token: await sessionFor(someone), ownerPub: undefined })
  assert.equal(r.status, 403)
  assert.equal(r.why, 'not-node-admin')
  assert.equal((await authorizeNodeAdmin({ devicePub: someone.pub, ownerPub: '' })).why, 'not-node-admin')
})

test('an unreadable admin list fails closed with 503', async () => {
  const owner = await gen()
  const other = await gen()
  const thrown = await authorizeNodeAdmin({
    devicePub: other.pub, ownerPub: owner.pub, loadAdmins: async () => { throw new Error('do-down') },
  })
  assert.deepEqual(thrown, { ok: false, status: 503, why: 'admins-unavailable' })
  const junk = await authorizeNodeAdmin({ devicePub: other.pub, ownerPub: owner.pub, loadAdmins: async () => null })
  assert.equal(junk.status, 503)
})

test('malformed device keys are refused, and the token address is never used', async () => {
  const owner = await gen()
  assert.equal((await authorizeNodeAdmin({ devicePub: '', ownerPub: owner.pub })).status, 403)
  assert.equal((await authorizeNodeAdmin({ devicePub: 'owner', ownerPub: owner.pub })).status, 403)
  assert.equal((await authorizeNodeAdmin({ devicePub: owner.pub + 'A', ownerPub: owner.pub })).status, 403)
  // A session whose token address looks privileged is still just a stranger device.
  const stranger = await gen()
  const r = await nodeAdmin({ device: stranger, token: await sessionFor(stranger, '0x' + '00'.repeat(19) + '01'), ownerPub: owner.pub })
  assert.equal(r.why, 'not-node-admin')
})

test('private mode: a token forged with the shared RELAY_TOKEN no longer grants node admin', async () => {
  const owner = await gen()
  const friend = await gen()
  // Forged for the friend's own device: PoP passes, node-admin check refuses.
  const own = await nodeAdmin({ device: friend, token: await sessionFor(friend), ownerPub: owner.pub })
  assert.equal(own.why, 'not-node-admin')
  // Forged for the owner's public key: the friend cannot sign the PoP with it.
  const token = await issuePopToken(SECRET, { address: '0x' + 'cc'.repeat(20), devicePub: owner.pub, ttlSec: 900, now: NOW })
  const v = await verifyMgmtPop({
    secret: SECRET, token, devicePub: owner.pub, header: await popHeader(friend),
    method: 'PUT', path: PATH, host: HOST, bodyHash: await mgmtBodyHash(BODY), now: NOW,
  })
  assert.equal(v.ok, false)
  assert.equal(v.why, 'bad-pop-signature')
})
