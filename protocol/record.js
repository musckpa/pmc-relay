// src/record.js — address-signed records (EIP-712): inbox node records and device bindings
// Uses ethers v6 verifyTypedData (offline EOA verification). Contract accounts (ERC-1271) need RPC and are not supported yet.
import { verifyTypedData, getAddress } from 'ethers';
import { normalizeNode } from './routing.js';

export const DOMAIN = { name: 'pmc', version: '1' };           // no chainId: this is not a transaction and costs no gas
export const TYPES = {
  InboxRecord: [
    { name: 'owner', type: 'address' },
    { name: 'nodes', type: 'string[]' },
    { name: 'version', type: 'uint64' },
    { name: 'expiry', type: 'uint64' },
  ],
  DeviceBinding: [
    { name: 'owner', type: 'address' },
    { name: 'deviceKey', type: 'bytes' },
    { name: 'nonce', type: 'uint64' },
    { name: 'expiry', type: 'uint64' },
  ],
};
export const MAX_NODES = 3;
export const MAX_RECORD_TTL = 30 * 86400;     // inbox record max lifetime: 30 days
export const MAX_BINDING_TTL = 90 * 86400;    // device binding max lifetime: 90 days
const nowSec = () => Math.floor(Date.now() / 1000);
const isU64 = (n) => Number.isSafeInteger(n) && n >= 1;

export async function signInbox(signer, { nodes, version, ttlSec = 7 * 86400, now = nowSec() }) {
  const value = { owner: await signer.getAddress(), nodes, version, expiry: now + ttlSec };
  return { value, sig: await signer.signTypedData(DOMAIN, { InboxRecord: TYPES.InboxRecord }, value) };
}

export function checkInbox(rec, { expectedOwner = null, now = nowSec(), allowInsecure = false, minVersion = 0 } = {}) {
  try {
    const v = rec?.value;
    if (!v || typeof rec.sig !== 'string') return { ok: false, why: 'malformed' };
    const owner = getAddress(v.owner);
    if (expectedOwner && getAddress(expectedOwner) !== owner) return { ok: false, why: 'owner-mismatch' };
    if (!isU64(v.version)) return { ok: false, why: 'bad-version' };
    if (v.version <= minVersion) return { ok: false, why: 'stale-version' };           // anti-rollback
    if (!isU64(v.expiry) || v.expiry <= now) return { ok: false, why: 'expired' };
    if (v.expiry > now + MAX_RECORD_TTL) return { ok: false, why: 'ttl-too-long' };
    if (!Array.isArray(v.nodes) || v.nodes.length > MAX_NODES) return { ok: false, why: 'bad-nodes' };
    const nodes = [];
    for (const n of v.nodes) {                                                          // a public record must not contain keys, path, query or credentials
      const u = typeof n === 'string' && n.length <= 200 ? normalizeNode(n, { allowInsecure }) : null;
      if (!u) return { ok: false, why: 'bad-node-url' };
      nodes.push(u);
    }
    const signer = verifyTypedData(DOMAIN, { InboxRecord: TYPES.InboxRecord }, v, rec.sig);
    if (getAddress(signer) !== owner) return { ok: false, why: 'bad-signature' };
    return { ok: true, owner, version: v.version, expiry: v.expiry, nodes };
  } catch { return { ok: false, why: 'invalid' }; }
}

// Records fetched in parallel from several carriers: take only the valid one with the highest version (for equal versions, the later expiry)
export function pickLatest(records, opts = {}) {
  let best = null;
  for (const rec of records ?? []) {
    const r = checkInbox(rec, opts);
    if (!r.ok) continue;
    if (!best || r.version > best.version || (r.version === best.version && r.expiry > best.expiry)) best = r;
  }
  return best;
}

export async function signBinding(signer, { deviceKey, nonce, ttlSec = 30 * 86400, now = nowSec() }) {
  const value = { owner: await signer.getAddress(), deviceKey, nonce, expiry: now + ttlSec };
  return { value, sig: await signer.signTypedData(DOMAIN, { DeviceBinding: TYPES.DeviceBinding }, value) };
}

export function checkBinding(rec, { expectedOwner = null, now = nowSec(), minNonce = 0 } = {}) {
  try {
    const v = rec?.value;
    if (!v || typeof rec.sig !== 'string') return { ok: false, why: 'malformed' };
    const owner = getAddress(v.owner);
    if (expectedOwner && getAddress(expectedOwner) !== owner) return { ok: false, why: 'owner-mismatch' };
    if (!isU64(v.nonce)) return { ok: false, why: 'bad-nonce' };
    if (v.nonce < minNonce) return { ok: false, why: 'revoked' };                       // a higher nonce was already seen: this binding has been revoked
    if (!isU64(v.expiry) || v.expiry <= now) return { ok: false, why: 'expired' };
    if (v.expiry > now + MAX_BINDING_TTL) return { ok: false, why: 'ttl-too-long' };
    const signer = verifyTypedData(DOMAIN, { DeviceBinding: TYPES.DeviceBinding }, v, rec.sig);
    if (getAddress(signer) !== owner) return { ok: false, why: 'bad-signature' };
    return { ok: true, owner, nonce: v.nonce, deviceKey: v.deviceKey, expiry: v.expiry };
  } catch { return { ok: false, why: 'invalid' }; }
}
