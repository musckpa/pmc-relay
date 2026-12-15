// lib/auth.js — node-side address-signature login: stateless challenge, EIP-712 verification, short-lived session token
// EOA only (verified offline via ecrecover); contract accounts (ERC-1271) need RPC and are not supported yet.
import { verifyTypedData, getAddress } from 'ethers';
import { b64u, te } from './crypto.js';

export const LOGIN_DOMAIN = { name: 'pmc', version: '1' };
export const LOGIN_TYPES = { Login: [
  { name: 'node', type: 'string' },      // the node's normalized address (wss://host[:port]); the signature is valid only for this node
  { name: 'nonce', type: 'string' },     // challenge issued by the node
  { name: 'expiry', type: 'uint64' },    // expiry of this signature
] };
export const MAX_SIG_WINDOW = 600;       // maximum signature lifetime (seconds)
const nowSec = () => Math.floor(Date.now() / 1000);

const key = (secret) => crypto.subtle.importKey('raw', te.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
const mac = async (secret, data) => b64u.enc(await crypto.subtle.sign('HMAC', await key(secret), te.encode(data)));
const macOk = async (secret, data, m) => { try { return await crypto.subtle.verify('HMAC', await key(secret), b64u.dec(m), te.encode(data)); } catch { return false; } };

export async function makeChallenge(secret, { ttlSec = 120, now = nowSec() } = {}) {
  const body = `${b64u.enc(crypto.getRandomValues(new Uint8Array(16)))}.${now + ttlSec}`;
  return `${body}.${await mac(secret, 'chal|' + body)}`;
}
export async function checkChallenge(secret, chal, now = nowSec()) {
  const p = typeof chal === 'string' ? chal.split('.') : [];
  if (p.length !== 3 || chal.length > 200) return { ok: false, why: 'bad-challenge' };
  const [nonce, exp, m] = p;
  if (!(await macOk(secret, `chal|${nonce}.${exp}`, m))) return { ok: false, why: 'bad-challenge' };
  if (!(Number(exp) > now)) return { ok: false, why: 'challenge-expired' };
  return { ok: true, nonce, exp: Number(exp) };
}

export async function issueToken(secret, address, { ttlSec = 900, now = nowSec() } = {}) {
  const payload = `${address.toLowerCase()}.${now + ttlSec}`;
  return `${b64u.enc(te.encode(payload))}.${await mac(secret, 'tok|' + payload)}`;
}
export async function verifyToken(secret, token, now = nowSec()) {
  try {
    const [p, m] = String(token).split('.');
    if (!p || !m || token.length > 300) return { ok: false, why: 'bad-token' };
    const payload = new TextDecoder().decode(b64u.dec(p));
    if (!(await macOk(secret, 'tok|' + payload, m))) return { ok: false, why: 'bad-token' };
    const [address, exp] = payload.split('.');
    if (!(Number(exp) > now)) return { ok: false, why: 'token-expired' };
    return { ok: true, address, exp: Number(exp) };
  } catch { return { ok: false, why: 'bad-token' }; }
}

// body: { address, challenge, expiry, sig }. Returns { ok, address, token, exp } on success, { ok: false, status, why } on failure
export async function verifyLogin({ secret, node, body, now = nowSec(), allowlist = null, ttlSec = 900 }) {
  if (!body || typeof body !== 'object' || typeof body.sig !== 'string' || body.sig.length > 200 || typeof body.address !== 'string') return { ok: false, status: 400, why: 'malformed' };
  let address; try { address = getAddress(body.address); } catch { return { ok: false, status: 400, why: 'bad-address' }; }
  const c = await checkChallenge(secret, body.challenge, now);
  if (!c.ok) return { ok: false, status: 401, why: c.why };
  if (!Number.isSafeInteger(body.expiry) || body.expiry <= now || body.expiry > now + MAX_SIG_WINDOW) return { ok: false, status: 401, why: 'bad-expiry' };
  let signer;
  try { signer = getAddress(verifyTypedData(LOGIN_DOMAIN, LOGIN_TYPES, { node, nonce: c.nonce, expiry: body.expiry }, body.sig)); }
  catch { return { ok: false, status: 401, why: 'bad-signature' }; }
  if (signer !== address) return { ok: false, status: 401, why: 'bad-signature' };
  if (allowlist && !allowlist.has(address.toLowerCase())) return { ok: false, status: 403, why: 'not-allowed' };
  return { ok: true, address, token: await issueToken(secret, address, { ttlSec, now }), exp: now + ttlSec };
}

export function parseAllowlist(s) {
  // CH-SRV-05: null/undefined means "no allowlist mode"; empty string means
  // allowlist mode with no entries, which must reject everyone, not allow all.
  if (s === null || s === undefined) return null;
  const set = new Set();
  for (const a of String(s).split(/[\s,]+/).filter(Boolean)) set.add(getAddress(a).toLowerCase());
  return set;
}
