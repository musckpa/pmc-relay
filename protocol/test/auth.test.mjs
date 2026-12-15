// v1 address-signature login: stateless challenge, EIP-712 signature verification, short-lived session token, allowlist.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Wallet } from 'ethers';
import {
  LOGIN_DOMAIN, LOGIN_TYPES, MAX_SIG_WINDOW,
  makeChallenge, checkChallenge, issueToken, verifyToken, verifyLogin, parseAllowlist,
} from '../auth.js';

const SECRET = 'a'.repeat(32);
const NODE = 'wss://relay.example.com';
const NOW = 1_800_000_000;
const W = new Wallet('0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d');
const OTHER = new Wallet('0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba');

const login = async ({ signer = W, signNode = NODE, verifyNode = NODE, now = NOW, expiry = NOW + 300, challenge, address, allowlist = null } = {}) => {
  const chal = challenge ?? await makeChallenge(SECRET, { now });
  const nonce = String(chal).split('.')[0];
  const sig = await signer.signTypedData(LOGIN_DOMAIN, LOGIN_TYPES, { node: signNode, nonce, expiry });
  return verifyLogin({ secret: SECRET, node: verifyNode, body: { address: address ?? await signer.getAddress(), challenge: chal, expiry, sig }, now, allowlist });
};

test('challenge has three parts, round-trips, and is bound to the secret', async () => {
  const c = await makeChallenge(SECRET, { now: NOW });
  assert.equal(c.split('.').length, 3);
  assert.deepEqual(await checkChallenge(SECRET, c, NOW), { ok: true, nonce: c.split('.')[0], exp: NOW + 120 });
  assert.equal((await checkChallenge('b'.repeat(32), c, NOW)).why, 'bad-challenge');
  assert.equal((await checkChallenge(SECRET, 'x', NOW)).why, 'bad-challenge');
  assert.equal((await checkChallenge(SECRET, 'a.b', NOW)).why, 'bad-challenge');
  assert.equal((await checkChallenge(SECRET, 'a'.repeat(201), NOW)).why, 'bad-challenge');
});

test('challenge expires', async () => {
  const c = await makeChallenge(SECRET, { now: NOW, ttlSec: 10 });
  assert.equal((await checkChallenge(SECRET, c, NOW + 10)).why, 'challenge-expired');
  assert.equal((await checkChallenge(SECRET, c, NOW + 9)).ok, true);
});

test('challenge does not accept a re-signed expiry', async () => {
  const c = await makeChallenge(SECRET, { now: NOW });
  const [nonce, , mac] = c.split('.');
  assert.equal((await checkChallenge(SECRET, `${nonce}.${NOW + 9999}.${mac}`, NOW)).why, 'bad-challenge');
});

test('token round-trips and is bound to the secret', async () => {
  const t = await issueToken(SECRET, W.address, { now: NOW, ttlSec: 900 });
  const v = await verifyToken(SECRET, t, NOW);
  assert.equal(v.ok, true);
  assert.equal(v.address, W.address.toLowerCase());
  assert.equal(v.exp, NOW + 900);
  assert.equal((await verifyToken('b'.repeat(32), t, NOW)).why, 'bad-token');
  assert.equal((await verifyToken(SECRET, t, NOW + 900)).why, 'token-expired');
  assert.equal((await verifyToken(SECRET, 'garbage', NOW)).why, 'bad-token');
  assert.equal((await verifyToken(SECRET, 'a.'.repeat(200), NOW)).why, 'bad-token');
});

test('valid login issues a usable token', async () => {
  const r = await login();
  assert.equal(r.ok, true);
  assert.equal(r.address, W.address);
  assert.equal(r.exp, NOW + 900);
  const v = await verifyToken(SECRET, r.token, NOW);
  assert.equal(v.ok, true);
  assert.equal(v.address, W.address.toLowerCase());
});

test('login rejects a signature that names another node', async () => {
  const r = await login({ signNode: 'wss://evil.example.com' });
  assert.equal(r.why, 'bad-signature');
  assert.equal(r.status, 401);
});

test('login rejects expired / too-long / non-integer expiry windows', async () => {
  assert.equal((await login({ expiry: NOW - 1 })).why, 'bad-expiry');
  assert.equal((await login({ expiry: NOW })).why, 'bad-expiry');
  assert.equal((await login({ expiry: NOW + MAX_SIG_WINDOW + 1 })).why, 'bad-expiry');
  assert.equal((await login({ expiry: NOW + MAX_SIG_WINDOW })).ok, true);

  // Non-integer expiry: sign with a valid integer first, then swap the body's expiry for 1.5; the verifier must reject it before checking the signature.
  const chal = await makeChallenge(SECRET, { now: NOW });
  const nonce = String(chal).split('.')[0];
  const sig = await W.signTypedData(LOGIN_DOMAIN, LOGIN_TYPES, { node: NODE, nonce, expiry: NOW + 300 });
  const r = await verifyLogin({ secret: SECRET, node: NODE, body: { address: W.address, challenge: chal, expiry: NOW + 1.5, sig }, now: NOW });
  assert.equal(r.why, 'bad-expiry');
});

test('login rejects a signature from another address', async () => {
  const chal = await makeChallenge(SECRET, { now: NOW });
  const nonce = String(chal).split('.')[0];
  const expiry = NOW + 300;
  const sig = await OTHER.signTypedData(LOGIN_DOMAIN, LOGIN_TYPES, { node: NODE, nonce, expiry });
  const r = await verifyLogin({ secret: SECRET, node: NODE, body: { address: W.address, challenge: chal, expiry, sig }, now: NOW });
  assert.equal(r.why, 'bad-signature');
});

test('login rejects malformed bodies and addresses', async () => {
  assert.equal((await verifyLogin({ secret: SECRET, node: NODE, body: null, now: NOW })).why, 'malformed');
  assert.equal((await verifyLogin({ secret: SECRET, node: NODE, body: { sig: 1 }, now: NOW })).why, 'malformed');
  assert.equal((await verifyLogin({ secret: SECRET, node: NODE, body: { address: '0x1', sig: 'x'.repeat(200) }, now: NOW })).why, 'bad-address');
});

test('login rejects a stale challenge', async () => {
  const chal = await makeChallenge(SECRET, { now: NOW, ttlSec: 1 });
  const r = await login({ challenge: chal, now: NOW + 2 });
  assert.equal(r.why, 'challenge-expired');
});

test('allowlist is lower-cased and enforced', async () => {
  const allow = parseAllowlist(`${W.address}, ${OTHER.address}`);
  assert.equal(allow.size, 2);
  assert.ok(allow.has(W.address.toLowerCase()));
  // CH-SRV-05: empty allowlist must reject everyone, never behave as "no allowlist".
  assert.deepEqual([...parseAllowlist('')], []);
  const r = await login({ allowlist: new Set([OTHER.address.toLowerCase()]) });
  assert.equal(r.status, 403);
  assert.equal(r.why, 'not-allowed');
  const ok = await login({ allowlist: new Set([W.address.toLowerCase()]) });
  assert.equal(ok.ok, true);
});

test('parseAllowlist rejects an invalid address instead of silently dropping it', () => {
  assert.throws(() => parseAllowlist('0xnot-an-address'));
});
