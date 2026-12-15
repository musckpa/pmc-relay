// PoP for management calls (§22.4): the signature covers method/path/host/body hash and is bound to the session's device.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { b64u } from '../crypto.js'
import { issuePopToken, mgmtBodyHash, mgmtBytes, verifyMgmtPop } from '../guard.js'

const SECRET = 'a'.repeat(32)
const NOW = 1_800_000_000
const ADDRESS = '0x' + 'aa'.repeat(20)
const PATH = '/in/AAAAAAAAAAAAAAAAAAAAAA/caps'
const HOST = 'demo.workers.dev'
const BODY = '{"kind":"pair","capId":"cap-1"}'

const gen = async () => {
  const k = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  return { priv: k.privateKey, pub: b64u.enc(new Uint8Array(await crypto.subtle.exportKey('raw', k.publicKey))) }
}

const sign = async (priv, bytes) => b64u.enc(new Uint8Array(
  await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, priv, bytes),
))

const header = async (device, over = {}) => {
  const nonce = b64u.enc(crypto.getRandomValues(new Uint8Array(16)))
  const ts = over.ts ?? NOW
  const method = over.method ?? 'PUT'
  const path = over.path ?? PATH
  const host = over.host ?? HOST
  const bodyHash = over.bodyHash ?? await mgmtBodyHash(BODY)
  const sig = await sign(device.priv, mgmtBytes({ method, path, host, bodyHash, nonce: b64u.dec(nonce), ts }))
  return `${nonce}.${ts}.${sig}`
}

const verify = async (device, over = {}) => {
  const token = over.token ?? await issuePopToken(SECRET, { address: ADDRESS, devicePub: device.pub, ttlSec: 900, now: NOW })
  const h = over.header ?? (await header(device))
  return verifyMgmtPop({
    secret: SECRET,
    token,
    devicePub: over.devicePub ?? device.pub,
    header: h,
    method: over.method ?? 'PUT',
    path: over.path ?? PATH,
    host: over.host ?? HOST,
    bodyHash: over.bodyHash ?? await mgmtBodyHash(BODY),
    now: over.now ?? NOW,
  })
}

test('valid management PoP returns the session device', async () => {
  const d = await gen()
  const r = await verify(d)
  assert.equal(r.ok, true)
  assert.equal(r.address, ADDRESS.toLowerCase())
  assert.equal(r.dh.length, 43)
})

test('management PoP is bound to method, path, host and body hash', async () => {
  const d = await gen()
  const h = await header(d)
  assert.equal((await verify(d, { header: h, path: '/in/BBBBBBBBBBBBBBBBBBBBBB/caps' })).why, 'bad-pop-signature')
  assert.equal((await verify(d, { header: h, method: 'DELETE' })).why, 'bad-pop-signature')
  assert.equal((await verify(d, { header: h, host: 'evil.example' })).why, 'bad-pop-signature')
  assert.equal((await verify(d, { header: h, bodyHash: await mgmtBodyHash('{}') })).why, 'bad-pop-signature')
})

test('management PoP rejects stale, malformed and wrong-device proofs', async () => {
  const d = await gen()
  const old = await header(d, { ts: NOW - 121 })
  assert.equal((await verify(d, { header: old })).why, 'bad-pop-time')
  assert.equal((await verify(d, { header: 'not-a-header' })).why, 'bad-pop')
  assert.equal((await verify(d, { header: `${'A'.repeat(16)}.${NOW}.x` })).why, 'bad-pop')

  const other = await gen()
  assert.equal((await verify(d, { devicePub: other.pub })).why, 'wrong-device')
  assert.equal((await verify(d, { token: 'p1.bad.token' })).why, 'bad-token')
  assert.equal((await verify(d, { token: 'not-a-pop-token' })).why, 'session-required')
})

test('plain bearer tokens cannot authorize management calls', async () => {
  const d = await gen()
  assert.equal((await verify(d, { token: 'a'.repeat(43) })).why, 'session-required')
})

test('the verified nonce is canonical, so base64url padding-bit aliases share one replay key', async () => {
  const d = await gen()
  const h = await header(d)
  const r = await verify(d, { header: h })
  assert.equal(r.ok, true)
  const [nonceText, ts, sig] = h.split('.')
  assert.equal(r.nonce, b64u.enc(b64u.dec(nonceText)))

  // Flip only the padding bits of the last character: same 16 bytes, different text.
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
  const alias = nonceText.slice(0, -1) + alphabet[alphabet.indexOf(nonceText.at(-1)) ^ 1]
  assert.deepEqual(b64u.dec(alias), b64u.dec(nonceText))
  const r2 = await verify(d, { header: `${alias}.${ts}.${sig}` })
  assert.equal(r2.ok, true)
  assert.equal(r2.nonce, r.nonce, 'both spellings must map to one single-use key')
})
