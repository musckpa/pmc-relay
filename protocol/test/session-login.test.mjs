// Delegated login: the wallet signs SessionDelegation once; later logins are signed by the session key (P-256).
// Uses a real ethers wallet and a real WebCrypto P-256 key through the full guard.verifyLoginStrict path.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { Wallet, TypedDataEncoder } from 'ethers'
import { b64u, te } from '../crypto.js'
import * as G from '../guard.js'
import {
  LOGIN_DELEGATED_PREFIX, SESSION_DOMAIN, SESSION_MAX_SEC, SESSION_SKEW_SEC, SESSION_TYPES,
  coversTime, parseDelegation, verifyDelegation, verifySessionSignature,
} from '../session-delegation.js'

const NODE = 'wss://relay.example.com'
const ORIGIN = 'https://chat.example.com'
const NOW = 1_800_000_000
const W = Wallet.createRandom()

const hex0x = (bytes) => '0x' + [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('')
const newPair = async () => {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify'])
  return { pair, pub: new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)) }
}
const sessionSign = async (privateKey, payload) =>
  b64u.enc(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, te.encode(payload))))

/** A wallet delegating to a fresh session key, the same bytes the client signs. */
const delegate = async ({ wallet = W, nbf = NOW - 10, exp = NOW + 600 } = {}) => {
  const { pair, pub } = await newPair()
  const sig = await wallet.signTypedData(SESSION_DOMAIN, SESSION_TYPES, {
    owner: wallet.address, sessionKey: hex0x(pub), notBefore: nbf, expiry: exp,
  })
  return { pair, pub, ds: { sk: b64u.enc(pub), nbf, exp, sig: sig.toLowerCase() } }
}
const DEVICE = b64u.enc((await newPair()).pub)

/** A delegated login body, with every part overridable so a test breaks exactly one. */
const mk = async (store, over = {}) => {
  const d = over.delegation ?? await delegate()
  const nonce = over.nonce ?? await store.issue(NOW)
  const value = { node: NODE, origin: ORIGIN, nonce, issuedAt: NOW, expiry: NOW + 120, device: '', ...over.value }
  const hash = TypedDataEncoder.hash(G.LOGIN2_DOMAIN, G.LOGIN2_TYPES, value)
  // `'x' in over`, not `??`: a test passes null or 42 on purpose and must get exactly that.
  const sig = 'sig' in over ? over.sig : await sessionSign(over.signWith ?? d.pair.privateKey, LOGIN_DELEGATED_PREFIX + hash)
  return {
    address: over.address ?? W.address, nonce, issuedAt: value.issuedAt, expiry: value.expiry,
    origin: value.origin, device: value.device, sig, ds: 'ds' in over ? over.ds : d.ds, ...over.body,
  }
}
const run = (store, body, o = {}) =>
  G.verifyLoginStrict({ body, node: NODE, originHeader: ORIGIN, nonceStore: store, now: NOW, ...o })

test('a delegated login is accepted and names the wallet address, not the session key', async () => {
  const s = new G.NonceStore()
  const r = await run(s, await mk(s))
  assert.equal(r.ok, true)
  assert.equal(r.address, W.address)
  assert.equal(r.origin, ORIGIN)
})

test('it works with a bound device, and a device-less one is still refused when the node requires one', async () => {
  const s = new G.NonceStore()
  const bound = await run(s, await mk(s, { value: { device: DEVICE } }), { requireDevice: true })
  assert.equal(bound.ok, true)
  assert.equal(bound.device, DEVICE)
  const s2 = new G.NonceStore()
  assert.equal((await run(s2, await mk(s2), { requireDevice: true })).why, 'device-required')
})

test('the nonce is single use, and a refused login does not burn it', async () => {
  const s = new G.NonceStore()
  const b = await mk(s)
  assert.equal((await run(s, b)).ok, true)
  assert.equal((await run(s, b)).why, 'nonce-invalid')
  const s2 = new G.NonceStore()
  const good = await mk(s2)
  const forged = { ...good, sig: await sessionSign((await newPair()).pair.privateKey, 'x') }
  assert.equal((await run(s2, forged)).why, 'bad-signature')
  assert.equal((await run(s2, good)).ok, true, 'the real owner still gets the same nonce')
})

test('every signed field is bound: node, origin, nonce, window and device', async () => {
  for (const [label, over] of [
    ['node', { value: { node: 'wss://other.example.com' } }],
    ['device', { value: { device: DEVICE } }],
    ['expiry', { value: { expiry: NOW + 100 } }],
  ]) {
    const s = new G.NonceStore()
    const good = await mk(s, over)
    // The session signature was made over `over`; the request then claims the default values.
    const body = { ...good, ...(label === 'device' ? { device: '' } : {}), ...(label === 'expiry' ? { expiry: NOW + 120 } : {}) }
    const r = await run(s, body)
    assert.equal(r.why, 'bad-signature', label)
  }
  const s = new G.NonceStore()
  const other = await mk(s, { value: { origin: 'https://other.example.org' } })
  assert.equal((await run(s, { ...other, origin: ORIGIN })).why, 'bad-signature', 'origin')
  const s2 = new G.NonceStore()
  const b = await mk(s2)
  assert.equal((await run(s2, { ...b, nonce: await s2.issue(NOW) })).why, 'bad-signature', 'nonce')
})

test('the login payload carries its own prefix: a bare hash, or a handshake-style payload, is not a login', async () => {
  const hash = (nonce) => TypedDataEncoder.hash(G.LOGIN2_DOMAIN, G.LOGIN2_TYPES, { node: NODE, origin: ORIGIN, nonce, issuedAt: NOW, expiry: NOW + 120, device: '' })
  const d = await delegate()
  for (const [label, payload] of [
    ['bare hash', (n) => hash(n)],
    ['handshake prefix', (n) => 'tpchat/v1/handshake\n' + hash(n)],
    ['no newline', (n) => 'tpchat/v2/login' + hash(n)],
  ]) {
    const s = new G.NonceStore()
    const nonce = await s.issue(NOW)
    const sig = await sessionSign(d.pair.privateKey, payload(nonce))
    assert.equal((await run(s, await mk(s, { delegation: d, nonce, sig }))).why, 'bad-signature', label)
  }
})

test('the session key must be the one the wallet delegated to', async () => {
  const s = new G.NonceStore()
  const d = await delegate()
  const stranger = await newPair()
  assert.equal((await run(s, await mk(s, { delegation: d, signWith: stranger.pair.privateKey }))).why, 'bad-signature')
})

test('a delegation signed by another wallet, or claimed by another address, is refused', async () => {
  const s = new G.NonceStore()
  const evil = Wallet.createRandom()
  const theirs = await delegate({ wallet: evil })
  assert.equal((await run(s, await mk(s, { delegation: theirs }))).why, 'bad-signature', 'the claimed address is not who signed it')
  const s2 = new G.NonceStore()
  const mine = await delegate()
  assert.equal((await run(s2, await mk(s2, { delegation: mine, address: evil.address }))).why, 'bad-signature')
})

test('a delegation signature is bound to its own fields: swapping the session key or the window breaks it', async () => {
  const a = await delegate()
  const b = await newPair()
  for (const [label, ds] of [
    ['session key', { ...a.ds, sk: b64u.enc(b.pub) }],
    ['notBefore', { ...a.ds, nbf: a.ds.nbf - 1 }],
    ['expiry', { ...a.ds, exp: a.ds.exp + 1 }],
  ]) {
    const s = new G.NonceStore()
    assert.equal((await run(s, await mk(s, { delegation: a, ds }))).why, 'bad-signature', label)
  }
})

test('the window must cover the signing time, give or take 30 seconds', async () => {
  const check = async (issuedAt, ok) => {
    const s = new G.NonceStore()
    const d = await delegate({ nbf: NOW - 100, exp: NOW - 40 })
    const r = await run(s, await mk(s, { delegation: d, value: { issuedAt, expiry: issuedAt + 120 } }), { now: issuedAt })
    assert.equal(r.ok === true, ok, `issuedAt ${issuedAt - NOW}`)
    if (!ok) assert.equal(r.why, 'delegation-expired')
  }
  await check(NOW - 40 + SESSION_SKEW_SEC, true)       // exp + 30
  await check(NOW - 40 + SESSION_SKEW_SEC + 1, false)  // exp + 31
  await check(NOW - 100 - SESSION_SKEW_SEC, true)      // nbf - 30
  await check(NOW - 100 - SESSION_SKEW_SEC - 1, false) // nbf - 31
})

test('a delegation longer than an hour, or with a backwards window, is refused outright', async () => {
  for (const [label, over] of [
    ['3601 s', { nbf: NOW - 10, exp: NOW - 10 + SESSION_MAX_SEC + 1 }],
    ['exp == nbf', { nbf: NOW - 10, exp: NOW - 10 }],
    ['exp < nbf', { nbf: NOW, exp: NOW - 5 }],
  ]) {
    const s = new G.NonceStore()
    const d = await delegate(over)
    assert.equal((await run(s, await mk(s, { delegation: d }))).why, 'bad-delegation', label)
  }
  const s = new G.NonceStore()
  assert.equal((await run(s, await mk(s, { delegation: await delegate({ nbf: NOW - 10, exp: NOW - 10 + SESSION_MAX_SEC }) }))).ok, true, 'exactly one hour is fine')
})

test('a malformed delegation is a 400, and nothing is looked up before the shape is right', async () => {
  const d = await delegate()
  const cases = {
    'null': null,
    'string': 'ds',
    'array': [d.ds],
    'extra field': { ...d.ds, extra: 1 },
    'missing sig': { sk: d.ds.sk, nbf: d.ds.nbf, exp: d.ds.exp },
    'short sk': { ...d.ds, sk: d.ds.sk.slice(1) },
    'upper-case hex sig': { ...d.ds, sig: d.ds.sig.replace(/[a-f]/g, (c) => c.toUpperCase()).replace('0X', '0x') },
    'float nbf': { ...d.ds, nbf: 1.5 },
    'string exp': { ...d.ds, exp: String(d.ds.exp) },
  }
  for (const [label, ds] of Object.entries(cases)) {
    const s = new G.NonceStore()
    const r = await run(s, await mk(s, { delegation: d, ds }))
    assert.equal(r.ok, false, label)
    assert.equal(r.status, 400, label)
    assert.equal(r.why, 'bad-delegation', label)
  }
})

test('the session signature must be 86 base64url characters; a wallet-style hex signature next to ds is refused', async () => {
  for (const sig of ['0x' + '11'.repeat(65), 'A'.repeat(85), 'A'.repeat(87), '!'.repeat(86), 42, null]) {
    const s = new G.NonceStore()
    const r = await run(s, await mk(s, { sig }))
    assert.equal(r.why, 'bad-sig-format', String(sig).slice(0, 12))
    assert.equal(r.status, 400)
  }
})

test('revoking a device is never delegated: the wallet has to sign that itself', async () => {
  const s = new G.NonceStore()
  const r = await run(s, await mk(s, { value: { device: DEVICE } }), { kind: 'revoke' })
  assert.equal(r.why, 'delegation-not-allowed')
  assert.equal(r.status, 400)
})

test('a login without ds still goes the wallet way, and a wallet signature cannot be passed off as a session one', async () => {
  const s = new G.NonceStore()
  const nonce = await s.issue(NOW)
  const value = { node: NODE, origin: ORIGIN, nonce, issuedAt: NOW, expiry: NOW + 120, device: '' }
  const sig = await W.signTypedData(G.LOGIN2_DOMAIN, G.LOGIN2_TYPES, value)
  const body = { address: W.address, nonce, issuedAt: NOW, expiry: NOW + 120, origin: ORIGIN, device: '', sig }
  assert.equal((await run(s, body)).ok, true, 'the existing form is untouched')
  const s2 = new G.NonceStore()
  const n2 = await s2.issue(NOW)
  const sig2 = await W.signTypedData(G.LOGIN2_DOMAIN, G.LOGIN2_TYPES, { ...value, nonce: n2 })
  const d = await delegate()
  const mixed = { ...body, nonce: n2, sig: sig2, ds: d.ds }
  assert.equal((await run(s2, mixed)).why, 'bad-sig-format', 'ds present means the signature must be the session key')
})

test('the delegation helpers on their own', async () => {
  const d = await delegate()
  const v = verifyDelegation(d.ds, W.address)
  assert.equal(v.owner, W.address.toLowerCase())
  assert.deepEqual([...v.sessionKey], [...d.pub])
  assert.equal(coversTime(v, NOW, 0), true)
  assert.equal(coversTime(v, NOW + 601, 0), false)
  assert.equal(coversTime(v, Number.NaN, 5), false)
  assert.throws(() => verifyDelegation(d.ds, 'not an address'), { code: 'malformed' })
  assert.throws(() => verifyDelegation(d.ds, Wallet.createRandom().address), { code: 'owner-mismatch' })
  assert.throws(() => parseDelegation(undefined), { code: 'malformed' })
  assert.equal(await verifySessionSignature(d.pub, 'hello', await sessionSign(d.pair.privateKey, 'hello')), true)
  assert.equal(await verifySessionSignature(d.pub, 'hello!', await sessionSign(d.pair.privateKey, 'hello')), false)
  assert.equal(await verifySessionSignature(new Uint8Array(65), 'hello', 'A'.repeat(86)), false, 'a bad key is false, not a throw')
})
