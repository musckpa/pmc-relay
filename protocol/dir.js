// lib/dir.js — directory carrier: the node keeps "address → signed inbox record". It only verifies and stores; it neither trusts nor interprets the content.
import { sha256, te } from './crypto.js';
import { checkInbox } from './record.js';

export const DIR_MAX_BODY = 4096;
const hex = (u8) => [...u8].map((b) => b.toString(16).padStart(2, '0')).join('');
export const dirHash = async (address) => hex(await sha256(te.encode('pmc/v1/dir|' + String(address).toLowerCase())));
export const HASH_RE = /^[0-9a-f]{64}$/;

// Validate one PUT. existing: the currently stored record (or undefined); allowlist: the address set in allowlist mode
export async function validatePut({ hash, bodyText, existing, now, allowInsecure = false, allowlist = null }) {
  if (!HASH_RE.test(hash)) return { ok: false, status: 400, why: 'bad-hash' };
  if (bodyText.length > DIR_MAX_BODY) return { ok: false, status: 413, why: 'too-large' };
  let rec; try { rec = JSON.parse(bodyText); } catch { return { ok: false, status: 400, why: 'bad-json' }; }
  const r = checkInbox(rec, { now, allowInsecure });
  if (!r.ok) return { ok: false, status: 400, why: r.why };
  if ((await dirHash(r.owner)) !== hash) return { ok: false, status: 400, why: 'hash-mismatch' };
  if (allowlist && !allowlist.has(r.owner.toLowerCase())) return { ok: false, status: 403, why: 'not-allowed' };
  if (existing && existing.value.version >= rec.value.version) return { ok: false, status: 409, why: 'stale-version' };
  return { ok: true, record: rec, expiry: r.expiry, version: r.version };
}
