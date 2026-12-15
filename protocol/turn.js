// lib/turn.js — short-lived TURN credentials (coturn's REST / use-auth-secret format)
// username = <expiry>:<user identity>; credential = base64(HMAC-SHA1(static secret, username)). coturn rejects the credential once it expires.
// This is the self-hosted coturn approach; managed services such as Cloudflare Realtime TURN have their own API and need a separate adapter (not implemented yet).
import { te } from './crypto.js';

const nowSec = () => Math.floor(Date.now() / 1000);
const b64 = (buf) => { let s = ''; for (const b of new Uint8Array(buf)) s += String.fromCharCode(b); return btoa(s); };   // standard base64 (not base64url)

export async function turnCredentials({ secret, urls, user, ttlSec = 3600, now = nowSec() }) {
  const username = `${now + ttlSec}:${user}`;
  const key = await crypto.subtle.importKey('raw', te.encode(secret), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const credential = b64(await crypto.subtle.sign('HMAC', key, te.encode(username)));
  return { iceServers: [{ urls, username, credential }], ttl: ttlSec, exp: now + ttlSec };
}
export const parseTurnUrls = (s) => String(s ?? '').split(/[\s,]+/).filter(Boolean);
