// lib/guard.js — backend defensive verification: wallet login (Login v2), single-use nonce, origin binding, signature malleability, ERC-1271,
// device-bound sessions (proof of possession), group invite tickets and admin actions (P-256), failure backoff, CORS allowlist.
// Principle: nothing from the frontend is trusted — address, origin, time and signature format are all re-verified by the backend; cheap checks first, nonce consumption last and always atomic.
import { verifyTypedData, getAddress, Signature, ZeroAddress, Interface, TypedDataEncoder } from 'ethers';
import { b64u, te, sha256, concat } from './crypto.js';
import { canon as canonV2 } from './canon.js';
import {
  LOGIN_DELEGATED_PREFIX, SESSION_SKEW_SEC, coversTime, isSessionSignature, verifyDelegation, verifySessionSignature,
} from './session-delegation.js';

const nowSec = () => Math.floor(Date.now() / 1000);

// ---------- Spec constants ----------
export const LOGIN2_DOMAIN = { name: 'pmc', version: '2' };                // separate from v1 (version '1'): signatures from the two versions cannot be replayed against each other
export const LOGIN2_TYPES = { Login: [
  { name: 'node', type: 'string' },        // this signature is valid only for this node
  { name: 'origin', type: 'string' },      // frontend origin issuing the login (the wallet shows it to the user; the backend checks it against the Origin header)
  { name: 'nonce', type: 'string' },       // single-use nonce issued by the node
  { name: 'issuedAt', type: 'uint64' },    // signing time
  { name: 'expiry', type: 'uint64' },      // latest valid time for this signature
  { name: 'device', type: 'string' },      // device public key to bind (base64url of raw P-256); empty string = no binding (bearer token). Must be inside the wallet signature, or an interceptor could substitute their own device
] };
// Device revocation: same fields as Login, different type name, so a Login signature cannot be used as a revocation and vice versa (different EIP-712 primaryType → different hash)
export const REVOKE2_TYPES = { RevokeDevice: LOGIN2_TYPES.Login };
export const LOGIN2_LIMITS = { maxWindowSec: 300, skewSec: 60, nonceTtlSec: 120, maxSigLen: 200 };
const SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;

// ---------- Address and origin ----------
export function canonicalAddress(a) {
  if (typeof a !== 'string' || a.length !== 42) throw new Error('bad-address');
  let c; try { c = getAddress(a); } catch { throw new Error('bad-address'); }   // ethers validates the format (and checksum when mixed case); the library's error message is not propagated
  if (c === ZeroAddress) throw new Error('zero-address');
  return c;
}
// Origin normalization: only https, or http://localhost / 127.0.0.1 for local development; no path, credentials or query
export function normalizeOrigin(o, { allowLocalhost = true } = {}) {
  if (typeof o !== 'string' || o.length > 200) return null;
  let u; try { u = new URL(o); } catch { return null; }
  const local = u.hostname === 'localhost' || u.hostname === '127.0.0.1';
  if (u.protocol !== 'https:' && !(allowLocalhost && local && u.protocol === 'http:')) return null;
  if (u.username || u.password || u.search || u.hash || (u.pathname !== '/' && u.pathname !== '')) return null;
  return u.origin;
}
export const parseOrigins = (s) => { const set = new Set(); for (const x of String(s ?? '').split(/[\s,]+/).filter(Boolean)) { const n = normalizeOrigin(x); if (!n) throw new Error('bad-origin-config: ' + x); set.add(n); } return set; };
// CORS: with an allowlist, only echo origins from it (and add Vary); only without an allowlist (open node) is any origin allowed
export function corsFor(origin, allowed) {
  const base = { 'access-control-allow-methods': 'GET,PUT,POST,OPTIONS', 'access-control-allow-headers': 'content-type', vary: 'Origin' };
  if (!allowed || allowed.size === 0) return { ...base, 'access-control-allow-origin': '*' };
  const n = normalizeOrigin(origin ?? '');
  return n && allowed.has(n) ? { ...base, 'access-control-allow-origin': n } : base;
}

// ---------- Signature malleability ----------
// secp256k1 signatures (r, s) and (r, n − s) (with v flipped) recover the same address. That breaks anything that uses a signature for identity or dedupe, so low-s is always required (EIP-2).
export function isLowS(sig) {
  try { return BigInt(Signature.from(sig).s) <= SECP256K1_N / 2n; } catch { return false; }
}

// ---------- Single-use nonce ----------
// Interface: issue(now) → nonce; consume(nonce, now) → boolean (true only for the first, unexpired use; must be atomic)
export class NonceStore {
  #m = new Map(); #ttl;
  constructor({ ttlSec = LOGIN2_LIMITS.nonceTtlSec, max = 50_000 } = {}) { this.#ttl = ttlSec; this.max = max; }
  async issue(now = nowSec()) {
    this.#gc(now);
    if (this.#m.size >= this.max) throw new Error('nonce-store-full');
    const n = b64u.enc(crypto.getRandomValues(new Uint8Array(18)));
    this.#m.set(n, now + this.#ttl); return n;
  }
  async consume(nonce, now = nowSec()) {
    const exp = this.#m.get(nonce);
    if (exp === undefined) return false;
    this.#m.delete(nonce);                                   // delete before checking: a nonce can only ever be seen once
    return exp > now;
  }
  #gc(now) { if (this.#m.size > this.max / 2) for (const [k, e] of this.#m) if (e <= now) this.#m.delete(k); }
}

// ---------- ERC-1271 (contract wallets) ----------
const I1271 = new Interface(['function isValidSignature(bytes32 hash, bytes signature) view returns (bytes4)']);
export const ERC1271_MAGIC = '0x1626ba7e';
// call({ to, data }) → returned hex string; injected by the caller (e.g. eth_call against Base's RPC). This function only encodes, decodes and compares
export async function verifyErc1271({ address, hash, signature, call }) {
  try {
    const out = await call({ to: address, data: I1271.encodeFunctionData('isValidSignature', [hash, signature]) });
    return I1271.decodeFunctionResult('isValidSignature', out)[0].toLowerCase() === ERC1271_MAGIC;
  } catch { return false; }
}

// ---------- Login v2: strict verification ----------
// body: { address, nonce, issuedAt, expiry, origin, sig }. Returns { ok:true, address } or { ok:false, status, why }
export async function verifyLoginStrict({ body, node, originHeader, allowedOrigins = null, allowNoOrigin = false, requireDevice = false, kind = 'login', nonceStore, now = nowSec(), erc1271 = null }) {
  const types = kind === 'revoke' ? REVOKE2_TYPES : LOGIN2_TYPES;
  if (kind === 'revoke') requireDevice = true;                                                // a revocation must name the device
  const L = LOGIN2_LIMITS, no = (status, why) => ({ ok: false, status, why });
  // 1. Shape (cheap, no cryptography)
  if (!body || typeof body !== 'object' || Array.isArray(body)) return no(400, 'malformed');
  const { address, nonce, issuedAt, expiry, origin, sig, device, ds } = body;
  // Delegated login: the signature is by the session key (P-256, 86-char base64url), and the wallet's authorization travels in ds.
  // Device revocation must always be signed by the wallet itself: it is one of the few actions that should force the user to re-authorize.
  const delegated = ds !== undefined;
  if (delegated && kind === 'revoke') return no(400, 'delegation-not-allowed');
  if (delegated) { if (!isSessionSignature(sig)) return no(400, 'bad-sig-format'); }
  else if (typeof sig !== 'string' || sig.length > L.maxSigLen || !/^0x[0-9a-fA-F]+$/.test(sig)) return no(400, 'bad-sig-format');
  if (typeof nonce !== 'string' || nonce.length < 16 || nonce.length > 64 || !/^[A-Za-z0-9_-]+$/.test(nonce)) return no(400, 'bad-nonce-format');
  let addr; try { addr = canonicalAddress(address); } catch (e) { return no(400, e.message); }
  if (typeof device !== 'string' || device.length > 100) return no(400, 'bad-device');
  if (device === '') { if (requireDevice) return no(400, 'device-required'); }
  else { try { await pubKey(device); } catch { return no(400, 'bad-device'); } }               // must be a valid public key on the P-256 curve
  if (!Number.isSafeInteger(issuedAt) || !Number.isSafeInteger(expiry)) return no(400, 'bad-time');
  // 2. Time: signing time must not be in the future (clock skew tolerated) and must not be too old; the validity window is capped
  if (issuedAt > now + L.skewSec) return no(401, 'issued-in-future');
  if (now - issuedAt > L.maxWindowSec) return no(401, 'too-old');
  if (expiry <= now) return no(401, 'expired');
  if (expiry - issuedAt > L.maxWindowSec) return no(401, 'window-too-long');
  // 3. Origin: the origin in the signature must match the Origin header sent by the browser (browser JS cannot forge Origin) and be in the allowlist
  const so = normalizeOrigin(origin ?? '');
  if (!so) return no(400, 'bad-origin');
  if (originHeader) { if (normalizeOrigin(originHeader) !== so) return no(401, 'origin-mismatch'); }
  else if (!allowNoOrigin) return no(401, 'origin-required');
  if (allowedOrigins && allowedOrigins.size && !allowedOrigins.has(so)) return no(403, 'origin-not-allowed');
  // 4. Signature: EIP-712; it is only valid for this node, this origin and this nonce
  const value = { node, origin: so, nonce, issuedAt, expiry, device };
  if (delegated) {
    // Verify the delegation first (wallet-signed, matches the claimed address), then whether the window covers the signing time, and only then the session-key signature.
    let del;
    try { del = verifyDelegation(ds, addr.toLowerCase()); }
    catch (e) { return e && (e.code === 'bad-signature' || e.code === 'owner-mismatch') ? no(401, 'bad-signature') : no(400, 'bad-delegation'); }
    if (!coversTime(del, issuedAt, SESSION_SKEW_SEC)) return no(401, 'delegation-expired');
    const payload = LOGIN_DELEGATED_PREFIX + TypedDataEncoder.hash(LOGIN2_DOMAIN, types, value);
    if (!(await verifySessionSignature(del.sessionKey, payload, sig))) return no(401, 'bad-signature');
  } else if (sig.length === 132) {
    let signer; try { signer = getAddress(verifyTypedData(LOGIN2_DOMAIN, types, value, sig)); } catch { return no(401, 'bad-signature'); }
    if (signer !== addr) return no(401, 'bad-signature');
    if (!isLowS(sig)) return no(401, 'malleable-signature');
  } else if (erc1271) {
    const hash = TypedDataEncoder.hash(LOGIN2_DOMAIN, types, value);
    if (!(await verifyErc1271({ address: addr, hash, signature: sig, call: erc1271 }))) return no(401, 'bad-signature');
  } else return no(401, 'contract-wallet-unsupported');
  // 5. Consume the nonce last (atomically): only a request with a valid signature burns it; a second request with the same nonce always fails
  if (!(await nonceStore.consume(nonce, now))) return no(401, 'nonce-invalid');
  return { ok: true, address: addr, origin: so, device };
}

// ---------- Device-bound session (proof of possession) ----------
// A normal session token is bearer: stolen means usable. This token binds a device public key (P-256), and every use must sign a challenge with the device private key.
const pubKey = (pub) => {
  const b = b64u.dec(pub);
  if (b.length !== 65 || b[0] !== 4) throw new Error('bad-pub');
  return crypto.subtle.importKey('raw', b, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
};
export const p256Verify = async (pub, sig, msg) => { try { return await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, await pubKey(pub), b64u.dec(sig), msg); } catch { return false; } };
const hmacKey = (secret) => crypto.subtle.importKey('raw', te.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);

export const deviceHash = async (devicePub) => b64u.enc(await sha256(b64u.dec(devicePub)));
export const isPopToken = (t) => typeof t === 'string' && t.startsWith('p1.');
export async function issuePopToken(secret, { address, devicePub, ttlSec = 900, now = nowSec() }) {
  const payload = b64u.enc(te.encode(JSON.stringify({ a: address.toLowerCase(), dh: b64u.enc(await sha256(b64u.dec(devicePub))), exp: now + ttlSec })));
  const mac = b64u.enc(new Uint8Array(await crypto.subtle.sign('HMAC', await hmacKey(secret), te.encode('pop|' + payload))));
  return `p1.${payload}.${mac}`;
}
// Check only the token itself (MAC and expiry), not proof of possession
export async function parsePopToken(secret, token, { now = nowSec() } = {}) {
  try {
    const parts = String(token).split('.');
    if (parts.length !== 3 || parts[0] !== 'p1' || token.length > 400) return { ok: false, why: 'bad-token' };
    const [, payload, mac] = parts;
    if (!(await crypto.subtle.verify('HMAC', await hmacKey(secret), b64u.dec(mac), te.encode('pop|' + payload)))) return { ok: false, why: 'bad-token' };
    const p = JSON.parse(new TextDecoder().decode(b64u.dec(payload)));
    if (!(p.exp > now)) return { ok: false, why: 'token-expired' };
    return { ok: true, address: p.a, dh: p.dh, exp: p.exp };
  } catch { return { ok: false, why: 'bad-token' }; }
}
// The client signs these bytes with the device private key: "pmc/v1/pop|<token hash>|<challenge>"
export const popBytes = async (token, challenge) => concat(te.encode('pmc/v1/pop|'), await sha256(te.encode(token)), te.encode('|' + challenge));
// Verify the token and require proof of possession
export async function verifyPopToken(secret, token, { devicePub, challenge, sig, now = nowSec() }) {
  const p = await parsePopToken(secret, token, { now });
  if (!p.ok) return p;
  try {
    if (b64u.enc(await sha256(b64u.dec(devicePub))) !== p.dh) return { ok: false, why: 'wrong-device' };
    if (!(await p256Verify(devicePub, sig, await popBytes(token, challenge)))) return { ok: false, why: 'no-possession-proof' };
    return { ok: true, address: p.address, dh: p.dh, exp: p.exp };
  } catch { return { ok: false, why: 'bad-token' }; }
}

// ---------- Proof of possession for management calls (§22.4) ----------
// Connection PoP is a single-use challenge; management calls use "nonce + time window + canon('mgmt', …)":
// the signature covers method, path+query, host and body hash, so a different path, target or byte fails verification.
export const MGMT_MAX_SKEW_SEC = 120;
export const MGMT_NONCE_BYTES = 16;

export const mgmtBodyHash = (text) => sha256(te.encode(text ?? ''));
export const mgmtBytes = ({ method, path, host, bodyHash, nonce, ts }) => canonV2('mgmt', [
  ['s', String(method)],
  ['s', String(path)],
  ['s', String(host)],
  ['b', bodyHash],
  ['b', nonce],
  ['n', ts],
]);

// X-PoP: <nonce base64url(16 bytes)>.<ts>.<sig base64url(64 bytes)>
export async function verifyMgmtPop({
  secret, token, devicePub, header, method, path, host, bodyHash, now = nowSec(),
}) {
  const no = (why, status = 401) => ({ ok: false, status, why });
  if (typeof token !== 'string' || !isPopToken(token)) return no('session-required');
  if (typeof devicePub !== 'string' || devicePub.length > 100) return no('bad-device');
  if (typeof header !== 'string' || header.length > 300) return no('bad-pop');

  const p = await parsePopToken(secret, token, { now });
  if (!p.ok) return no(p.why);
  let dh;
  try { dh = b64u.enc(await sha256(b64u.dec(devicePub))); } catch { return no('bad-device'); }
  if (dh !== p.dh) return no('wrong-device');

  const parts = header.split('.');
  if (parts.length !== 3) return no('bad-pop');
  const [nonceText, tsText, sig] = parts;
  if (typeof nonceText !== 'string' || !/^[A-Za-z0-9_-]{22}$/.test(nonceText)) return no('bad-pop');
  let nonce;
  try { nonce = b64u.dec(nonceText); } catch { return no('bad-pop'); }
  if (nonce.length !== MGMT_NONCE_BYTES) return no('bad-pop');
  const ts = Number(tsText);
  if (!Number.isSafeInteger(ts) || Math.abs(now - ts) > MGMT_MAX_SKEW_SEC) return no('bad-pop-time');
  if (!(bodyHash instanceof Uint8Array)) return no('bad-body-hash');

  let bytes;
  try { bytes = mgmtBytes({ method, path, host, bodyHash, nonce, ts }); } catch { return no('bad-pop'); }
  if (!(await p256Verify(devicePub, sig, bytes))) return no('bad-pop-signature');
  // Canonical spelling: base64url ignores the padding bits, so one 16-byte nonce
  // has 16 valid spellings. Returning the caller's text would let a captured
  // request be replayed under each alias as a different single-use key.
  return { ok: true, address: p.address, dh, nonce: b64u.enc(nonce), ts };
}

// ---------- Authorization for node-level management (§20.12; audit SRV-01) ----------
// verifyMgmtPop only proves "the device bound to the session signed this call"; it does not prove the caller can manage the node:
// in open mode anyone can log in and get a session. Node-level routes (/_status, /node/settings, /guests,
// /admins, /peers) additionally require X-Device's raw public key to be the owner key (OWNER_PUBKEY), or
// an admin key registered through Admission (≤ 3). Only the device key already verified by PoP is compared; the address in the token is ignored.
const canonDevicePub = (pub) => {
  if (typeof pub !== 'string' || !/^[A-Za-z0-9_-]{87}$/.test(pub)) return null;
  try {
    const b = b64u.dec(pub);
    return b.length === 65 && b[0] === 4 ? b64u.enc(b) : null;
  } catch { return null; }
};
// loadAdmins: async () => Array<string | { pub }>; it should throw when unreadable (fail closed, return 503).
export async function authorizeNodeAdmin({ devicePub, ownerPub, loadAdmins }) {
  const dev = canonDevicePub(devicePub);
  if (dev === null) return { ok: false, status: 403, why: 'not-node-admin' };
  const owner = canonDevicePub(ownerPub);
  if (owner !== null && owner === dev) return { ok: true, role: 'owner' };
  let admins;
  try {
    admins = typeof loadAdmins === 'function' ? await loadAdmins() : [];
  } catch {
    return { ok: false, status: 503, why: 'admins-unavailable' };
  }
  if (!Array.isArray(admins)) return { ok: false, status: 503, why: 'admins-unavailable' };
  for (const a of admins) {
    const pub = canonDevicePub(typeof a === 'string' ? a : a?.pub);
    if (pub !== null && pub === dev) return { ok: true, role: 'admin' };
  }
  return { ok: false, status: 403, why: 'not-node-admin' };
}

// ---------- Group invite tickets and admin actions (P-256; the node needs no ethers and never sees an address) ----------
const SAFE = /^[A-Za-z0-9_\-+/=.:]{1,200}$/;                      // fields must not contain the "|" separator, to keep concatenation unambiguous
const joinFields = (tag, fields) => te.encode([tag, ...fields].join('|'));
export const ticketBytes = (t) => joinFields('pmc/v1/group-ticket', [t.v, t.gid, t.tag, t.memberPub ?? '', t.role, t.exp, t.nonce, t.adminPub]);

// The ticket lifetime is chosen by the signer, but the node hard-caps it at 7 days (P3 §2.8).
export const GROUP_TICKET_MAX_SEC = 7 * 24 * 3600;
// ticket: { v:1, gid, tag, memberPub?, role:'member'|'admin', exp, nonce, adminPub, sig }
// State is supplied by the caller (the Group Durable Object): adminSet (Set<adminPub>), revokedTags, usedNonces
export async function verifyTicket({ ticket: t, gid, adminSet, revokedTags = new Set(), usedNonces = new Set(), now = nowSec() }) {
  if (!t || typeof t !== 'object' || t.v !== 1) return { ok: false, why: 'bad-ticket' };
  for (const k of ['gid', 'tag', 'role', 'nonce', 'adminPub', 'sig']) if (typeof t[k] !== 'string' || !SAFE.test(t[k])) return { ok: false, why: 'bad-ticket' };
  if (t.memberPub != null && (typeof t.memberPub !== 'string' || !SAFE.test(t.memberPub))) return { ok: false, why: 'bad-ticket' };
  if (!['member', 'admin'].includes(t.role) || !Number.isSafeInteger(t.exp)) return { ok: false, why: 'bad-ticket' };
  if (t.gid !== gid) return { ok: false, why: 'wrong-group' };
  if (t.exp <= now) return { ok: false, why: 'expired' };
  if (t.exp > now + GROUP_TICKET_MAX_SEC) return { ok: false, why: 'exp-too-long' };
  if (!adminSet.has(t.adminPub)) return { ok: false, why: 'not-admin' };
  if (revokedTags.has(t.tag)) return { ok: false, why: 'revoked' };
  if (!t.memberPub && usedNonces.has(t.nonce)) return { ok: false, why: 'ticket-used' };         // a link invite can be redeemed only once
  if (!(await p256Verify(t.adminPub, t.sig, ticketBytes(t)))) return { ok: false, why: 'bad-signature' };
  return { ok: true, tag: t.tag, role: t.role, bindsMember: !!t.memberPub };
}
// Challenge signature: proves the connecting party holds the ticket's memberPub (a link invite has no memberPub: the first redeemer's public key gets bound)
export async function verifyMemberProof({ gid, tag, nonce, memberPub, sig }) {
  return p256Verify(memberPub, sig, joinFields('pmc/v1/group-auth', [gid, tag, nonce]));
}
// Admin action: the signature binds group, action, seq and args; seq must strictly increase, so an old signature cannot be replayed
const canon = (v) => JSON.stringify(v, (k, x) => (x && typeof x === 'object' && !Array.isArray(x) ? Object.fromEntries(Object.keys(x).sort().map((y) => [y, x[y]])) : x));
export const adminActionBytes = (a) => joinFields('pmc/v1/group-admin', [a.gid, a.seq, a.action, b64u.enc(te.encode(canon(a.args ?? {})))]);
// Group creation: signed by the owner's device key over `pmc/v1/group-create|<gid>|<ownerPub>`; the node only verifies, it stores no address
export const groupCreateBytes = (gid, ownerPub) => joinFields('pmc/v1/group-create', [gid, ownerPub]);
export async function verifyGroupCreate({ gid, ownerPub, sig }) {
  if (typeof gid !== 'string' || !/^[A-Za-z0-9_-]{22}$/.test(gid)) return { ok: false, why: 'bad-create' };
  if (typeof ownerPub !== 'string' || !/^[A-Za-z0-9_-]{87}$/.test(ownerPub)) return { ok: false, why: 'bad-create' };
  if (typeof sig !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(sig)) return { ok: false, why: 'bad-create' };
  if (!(await p256Verify(ownerPub, sig, groupCreateBytes(gid, ownerPub)))) return { ok: false, why: 'bad-signature' };
  return { ok: true };
}
export async function verifyAdminAction({ action: a, gid, adminSet, lastSeq, ownerOnly = new Set(['setAdmins', 'delete', 'transfer']), ownerPub, revokeTarget = null }) {
  if (!a || a.gid !== gid || typeof a.action !== 'string' || !SAFE.test(a.action) || typeof a.adminPub !== 'string' || typeof a.sig !== 'string') return { ok: false, why: 'bad-action' };
  // CH-GN-03: admin seq must advance by exactly 1. Allowing arbitrary larger
  // safe integers lets one admin burn the seq space and permanently lock group
  // management (owner revoke/setAdmins/delete/transfer become impossible).
  if (!Number.isSafeInteger(a.seq) || a.seq !== lastSeq + 1) return { ok: false, why: 'replay' };
  if (!adminSet.has(a.adminPub)) return { ok: false, why: 'not-admin' };
  if (ownerOnly.has(a.action) && a.adminPub !== ownerPub) return { ok: false, why: 'owner-only' };
  // GRP-02: revoke is target-sensitive. A normal admin may revoke a member or
  // its own tag (leave), but only the owner may revoke another admin's tag,
  // and the owner's own tag can never be revoked by anyone.
  if (a.action === 'revoke' && revokeTarget !== null) {
    if (revokeTarget.owner) return { ok: false, why: 'owner-only' };
    if (revokeTarget.role === 'admin' && a.adminPub !== ownerPub && a.adminPub !== revokeTarget.memberPub) {
      return { ok: false, why: 'owner-only' };
    }
  }
  if (!(await p256Verify(a.adminPub, a.sig, adminActionBytes(a)))) return { ok: false, why: 'bad-signature' };
  return { ok: true, seq: a.seq };
}

// ---------- Failure backoff ----------
// The same key (IP or address) is blocked for 1 minute after 5 failures in the window; each further failure doubles the block, capped at 1 hour; one success clears it
export class FailureTracker {
  #m = new Map(); #o;
  constructor({ threshold = 5, windowSec = 600, baseBlockSec = 60, maxBlockSec = 3600, max = 20_000 } = {}) { this.#o = { threshold, windowSec, baseBlockSec, maxBlockSec }; this.max = max; }
  blocked(key, now = nowSec()) { const e = this.#m.get(key); return e && e.until > now ? { blocked: true, retryAfter: e.until - now } : { blocked: false }; }
  fail(key, now = nowSec()) {
    let e = this.#m.get(key);
    if (!e || now - e.first > this.#o.windowSec) e = { n: 0, first: now, until: 0, strikes: 0 };
    e.n++;
    if (e.n >= this.#o.threshold) { e.strikes++; e.until = now + Math.min(this.#o.maxBlockSec, this.#o.baseBlockSec * 2 ** (e.strikes - 1)); e.n = 0; e.first = now; }
    this.#m.set(key, e);
    if (this.#m.size > this.max) this.#m.delete(this.#m.keys().next().value);
  }
  ok(key) { this.#m.delete(key); }
}
