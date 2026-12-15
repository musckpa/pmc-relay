// Verification side of session delegation.
// The wallet signs EIP-712 `SessionDelegation` once, authorizing a session key (P-256, non-extractable) to speak for this address for a period;
// every later signature is made by the session key. The client counterpart lives in src/chat/sessionDelegation.ts; the byte formats on both sides must match field by field.
// This does verification only: the node never holds any key and never signs for anyone.
import { verifyTypedData, getAddress } from 'ethers';
import { b64u, te } from './crypto.js';

export const SESSION_DOMAIN = { name: 'pmc', version: '2' };
export const SESSION_TYPES = { SessionDelegation: [
  { name: 'owner', type: 'address' },
  { name: 'sessionKey', type: 'bytes' },
  { name: 'notBefore', type: 'uint64' },
  { name: 'expiry', type: 'uint64' },
] };
/** Maximum lifetime of one delegation; anything longer is rejected (the client's lease is at most 3540 seconds). */
export const SESSION_MAX_SEC = 3600;
/** Clock skew tolerated when the signing time falls inside the delegation window: both times come from the same device clock, so it can be small. */
export const SESSION_SKEW_SEC = 30;
/**
 * Content signed for login = prefix + EIP-712 hash of the Login typed data (0x-prefixed, 66 chars).
 * The prefix makes it impossible to use a session-key-signed message or a handshake proof ('tpchat/v1/…') as a login, or the reverse.
 */
export const LOGIN_DELEGATED_PREFIX = 'tpchat/v2/login\n';

export class DelegationError extends Error {
  constructor(code) {
    super('delegation-' + code);
    this.name = 'DelegationError';
    this.code = code;
  }
}

const SK_RE = /^[A-Za-z0-9_-]{87}$/;
const ETH_SIG_RE = /^0x[0-9a-f]{130}$/;
const SESSION_SIG_RE = /^[A-Za-z0-9_-]{86}$/;
const ADDRESS_RE = /^0x[0-9a-f]{40}$/;
const FIELDS = 'exp,nbf,sig,sk';

export const isSessionSignature = (sig) => typeof sig === 'string' && SESSION_SIG_RE.test(sig);

/** Exactly four fields, exactly the right shape; one more or one less is rejected, never trimmed. */
export function parseDelegation(raw) {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) throw new DelegationError('malformed');
  if (Object.keys(raw).sort().join(',') !== FIELDS) throw new DelegationError('malformed');
  const { sk, nbf, exp, sig } = raw;
  if (typeof sk !== 'string' || !SK_RE.test(sk)) throw new DelegationError('malformed');
  if (typeof sig !== 'string' || !ETH_SIG_RE.test(sig)) throw new DelegationError('malformed');
  if (!Number.isSafeInteger(nbf) || nbf < 1) throw new DelegationError('malformed');
  if (!Number.isSafeInteger(exp) || exp < 1) throw new DelegationError('malformed');
  return { sk, nbf, exp, sig };
}

const hex0x = (bytes) => {
  let out = '0x';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
};

/**
 * Confirm that `raw` is a delegation signed by `claimedAddress`, nothing more. It does not check the clock: use coversTime for that.
 * Returns { owner (lowercase), nbf, exp, sessionKey (65-byte raw public key) }; throws DelegationError on failure.
 */
export function verifyDelegation(raw, claimedAddress) {
  const d = parseDelegation(raw);
  const owner = typeof claimedAddress === 'string' ? claimedAddress.toLowerCase() : '';
  if (!ADDRESS_RE.test(owner)) throw new DelegationError('malformed');
  if (d.exp <= d.nbf || d.exp - d.nbf > SESSION_MAX_SEC) throw new DelegationError('window');
  let bytes;
  try { bytes = b64u.dec(d.sk); } catch { throw new DelegationError('malformed'); }
  if (bytes.length !== 65 || bytes[0] !== 4) throw new DelegationError('malformed');
  let recovered;
  try {
    recovered = verifyTypedData(
      SESSION_DOMAIN,
      SESSION_TYPES,
      { owner: getAddress(owner), sessionKey: hex0x(bytes), notBefore: d.nbf, expiry: d.exp },
      d.sig,
    ).toLowerCase();
  } catch { throw new DelegationError('bad-signature'); }
  if (recovered !== owner) throw new DelegationError('owner-mismatch');
  return { owner, nbf: d.nbf, exp: d.exp, sessionKey: bytes };
}

/** Whether `atSec` falls inside the delegation window, tolerating `skewSec` seconds on each side. */
export function coversTime(v, atSec, skewSec = SESSION_SKEW_SEC) {
  return Number.isFinite(atSec) && atSec >= v.nbf - skewSec && atSec <= v.exp + skewSec;
}

/** Whether the session key's (P-256) signature over `payload` (UTF-8) is valid. Any error just returns false. */
export async function verifySessionSignature(sessionKey, payload, sig) {
  if (!isSessionSignature(sig)) return false;
  try {
    const key = await crypto.subtle.importKey('raw', sessionKey, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    return await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, b64u.dec(sig), te.encode(payload));
  } catch { return false; }
}
