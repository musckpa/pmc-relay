// Cipher Chat — relay Worker
// It does one thing only: forward text frames between the two ends of the same room (the content is end-to-end encrypted ciphertext). It does not parse or store messages.
// Modes (env var RELAY_MODE): private (default, shared key RELAY_TOKEN), allowlist, open (address-signature login).
// open / allowlist: RELAY_TOKEN is the "secret the server uses to issue session tokens" and is not given to users. The protocol matches the Node version item by item.
import { DurableObject } from 'cloudflare:workers';
import * as auth from '../../protocol/auth.js';
import { Limits, FrameBucket } from '../../protocol/limits.js';
import { validatePut, HASH_RE, DIR_MAX_BODY } from '../../protocol/dir.js';
import { normalizeNode } from '../../protocol/routing.js';
import { turnCredentials, parseTurnUrls } from '../../protocol/turn.js';
import * as guard from '../../protocol/guard.js';
import { b64u } from '../../protocol/crypto.js';
import { localDevBypass } from '../../protocol/devSeam.js';
import {
  LogStore, LOG_MAX_FRAME, LOG_MAX_PEERS, parseLogFrame, LOG_RATE, LOG_ROOM_RATE, LOG_SYNC_PAGE,
} from '../../protocol/log.js';
import {
  GroupCore, GroupStore, ownerTagFor, buildPushEnvelope,
  GROUP_ADMIN_BODY_MAX, GROUP_CREATE_BODY_MAX, effectiveGroupMaxMembers,
} from '../../protocol/group.js';
import {
  InboxStore, INBOX_MAX_BODY, INBOX_MAX_BYTES, INBOX_RETENTION_MS,
  INBOX_TOKEN_RE, INBOX_ID_RE, hashDropToken,
  INBOX_PEER_OFFLINE_STATUS, INBOX_PEER_OFFLINE_RETRY_SEC,
} from '../../protocol/inbox.js';
import {
  AckBuffer, JtiCache, helloFrame, issueHubTicket, parseHubFrame, syncFrames, verifyHubTicket,
} from '../../protocol/hub.js';
import { NodeState, buildHash } from '../../protocol/node.js';
import {
  PeerBook, PinnedFederatedDrop, federatedDrop, verifyPushSubscription,
} from '../../protocol/fed-guard.js';
import { FederationOutbox } from '../../protocol/outbox.js';
import { Admission, ADMISSION_DAILY_BUDGET } from '../../protocol/admission.js';
import {
  RowMeter, admitWrite, groupLocalState, maxState, parseQuotaT, parseReservePct, rand01, reportPacing,
} from '../../protocol/quota-core.js';
import { GuestStore, guestNodeOrigin } from '../../protocol/guest.js';
import { HEAD_BATCH_BODY_MAX, parseHeadBatch } from '../../protocol/head-batch.js';
import { verifyGroupOwnerAuth } from '../../protocol/group-create-auth.js';
import { VoiceCore, newConn } from '../../protocol/voice.js';
import { safeCloseCode } from '../../protocol/ws-close.js';
import { routeCors } from '../../protocol/cors.js';
import { readRuntimeConfig, writeRuntimeConfig } from './runtimeConfig.js';
import {
  ensureFastReceiptKey, issueFastReceipt, verifyFastReceipt,
} from '../../protocol/fast-receipt.js';

const MAX_PEERS = 2;            // max concurrent connections per room (1:1 chat)
const MAX_FRAME = 64 * 1024;    // max size of a single text frame (in characters)
const TAG_RE = /^[A-Za-z0-9_-]{16,64}$/;
const WS_AUTH_PROTOCOL_PREFIX = 'tp-relay-auth.';
const WS_POP_PUB_PREFIX = 'tp.pop.pub.';
const WS_POP_N_PREFIX = 'tp.pop.n.';
const WS_POP_S_PREFIX = 'tp.pop.s.';
const WS_PROTO_TOKEN_RE = /^[A-Za-z0-9_-]+$/;
const readWsProtocols = (req) => String(req.headers.get('sec-websocket-protocol') ?? '').split(',').map((s) => s.trim()).filter(Boolean);
const decodeWsProtoValue = (prefix, p) => {
  if (!p.startsWith(prefix)) return null;
  const v = p.slice(prefix.length);
  if (!v || !WS_PROTO_TOKEN_RE.test(v)) return null;
  try { return new TextDecoder().decode(b64u.dec(v)); } catch { return null; }
};
const readWsAuth = (req, url) => {
  const protocols = readWsProtocols(req);
  let token = url.searchParams.get('k') ?? '';
  let tokenProto = null;
  for (const p of protocols) {
    if (!p.startsWith(WS_AUTH_PROTOCOL_PREFIX)) continue;
    const v = decodeWsProtoValue(WS_AUTH_PROTOCOL_PREFIX, p);
    if (v) { token = v; tokenProto = p; break; }
  }
  const pop = { pub: url.searchParams.get('pub') ?? '', pn: url.searchParams.get('pn') ?? '', ps: url.searchParams.get('ps') ?? '' };
  for (const p of protocols) {
    const pub = decodeWsProtoValue(WS_POP_PUB_PREFIX, p); if (pub) pop.pub = pub;
    const pn = decodeWsProtoValue(WS_POP_N_PREFIX, p); if (pn) pop.pn = pn;
    const ps = decodeWsProtoValue(WS_POP_S_PREFIX, p); if (ps) pop.ps = ps;
  }
  return { token, tokenProto, pop, protocols };
};

const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET,PUT,POST,OPTIONS', 'access-control-allow-headers': 'content-type' };

// Inbox CORS also allows the Drop/management headers; when an Origin allowlist is configured, responses still follow it.
const inboxCors = (req, env) => ({
  ...guard.corsFor(req.headers.get('origin'), originsOf(env)),
  'access-control-allow-methods': 'GET,PUT,POST,DELETE,OPTIONS',
  'access-control-allow-headers': 'content-type,x-drop,authorization,x-pop,x-device',
  'access-control-expose-headers': 'retry-after',
});
// §21.2: every response (including errors and preflight) goes through the same route→CORS table.
// The actual method for a preflight is in Access-Control-Request-Method, not OPTIONS itself.
const dropOriginsOf = (env) => guard.parseOrigins(env.DROP_ORIGINS);
const withCors = (req, res, env) => {
  if (!(res instanceof Response) || res.status === 101) return res;
  const url = new URL(req.url);
  const method = req.method === 'OPTIONS'
    ? (req.headers.get('access-control-request-method') ?? 'OPTIONS')
    : req.method;
  let allowed; let drop;
  try { allowed = originsOf(env); drop = dropOriginsOf(env); } catch { return res; }
  const headers = new Headers(res.headers);
  for (const [name, value] of Object.entries(routeCors({
    pathname: url.pathname,
    method,
    origin: req.headers.get('origin'),
    allowedOrigins: allowed,
    dropOrigins: drop,
  }))) headers.set(name, value);
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
};
// §18.1: running out of the DO free quota throws; the front door turns it into 429 + reason, and other exceptions are rethrown as before.
const QUOTA = /Exceeded allowed (volume of requests|duration|rows written|rows read) in Durable Objects free tier/i;
const QUOTA_REASON = { 'volume of requests': 'do-requests', duration: 'do-duration', 'rows written': 'do-rows-written', 'rows read': 'do-rows-read' };
const nextUtcMidnight = () => {
  const d = new Date();
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1);
};
// opt-6.1 §6.2 L4: any route turns a DO quota exception into 429 + reason and reports the fact to the Ledger (AdmissionDO).
const quotaReason = (e) => {
  const msg = String(e?.message ?? e);
  const m = QUOTA.exec(msg);
  if (!m && !/free tier/i.test(msg)) return null;
  return m ? QUOTA_REASON[m[1].toLowerCase()] : 'do-unknown';
};
const quotaResponse = (env, ctx, reason) => {
  const resetAt = nextUtcMidnight();
  const retryAt = resetAt + 10 * 60_000;
  try {
    const stub = env.ADMISSION?.get(env.ADMISSION.idFromName('admission'));
    const p = stub?.fetch('https://admission/', { method: 'POST', body: JSON.stringify({ op: 'observe', dim: reason }) }).catch(() => {});
    if (p && typeof ctx?.waitUntil === 'function') ctx.waitUntil(p);
  } catch {} // a failed report does not affect the response: when quota is exhausted this step itself may fail
  return json({ error: 'quota-exhausted', code: 'quota-exhausted', reason, resetAt, retryAt }, 429,
    { 'retry-after': String(Math.max(1, Math.ceil((retryAt - Date.now()) / 1000))) });
};
// K16: each DO accumulates its own SQLite read/write rows and reports them to the Ledger (AdmissionDO), throttled by quota units.
// On a failed report the delta is put back and sent with the next one; reporting itself costs about 1% of the metered traffic (once per ~300 units).
const reportRows = (env, ctx, meter, src, onGov) => {
  if (!env.ADMISSION || !meter.due()) return;
  const d = meter.take();
  if (!d) return;
  try {
    const stub = env.ADMISSION.get(env.ADMISSION.idFromName('admission'));
    const p = stub.fetch('https://admission/', {
      method: 'POST', body: JSON.stringify({ op: 'meter', ...d, ...(src ? { src } : {}) }),
    }).then((r) => r.json()).then((g) => {
      if (g?.ok) { onGov?.(g); return; }
      meter.restore(d);
    }).catch(() => meter.restore(d));
    ctx.waitUntil(p);
  } catch { meter.restore(d); }
};
const rate429 = (error = 'rate-limited', retryAfter = 60, extra = {}) => {
  const sec = Math.max(1, Math.ceil(Number(retryAfter) || 60));
  return json(
    { error, code: error, retryAfter: sec, ...extra },
    429,
    { 'retry-after': String(sec) },
  );
};
const quota429 = (reason = 'do-unknown', retryAt = nextUtcMidnight() + 10 * 60_000) => {
  const at = Math.max(Date.now() + 1000, Math.floor(Number(retryAt) || 0));
  const retryAfter = Math.max(1, Math.ceil((at - Date.now()) / 1000));
  return json(
    { error: 'quota-exhausted', code: 'quota-exhausted', reason, retryAt: at, resetAt: at, retryAfter },
    429,
    { 'retry-after': String(retryAfter) },
  );
};
const inboxStub = (env, inbox) => { _admissionRecord(env, 'INBOX'); return env.INBOX.get(env.INBOX.idFromName('i:' + inbox)); };
const sessionOf = (req) => {
  const h = req.headers.get('authorization') ?? '';
  return h.startsWith('Bearer ') ? h.slice(7).trim() : (req.headers.get('x-session') ?? '').trim();
};
// ---- Node-level management authorization (opt-6.1 §13.6, §20.12; audits SRV-01, CH-SRV-04, CH-SRV-12) ----
// The deploy wizard generates a P-256 key for the owner; the public key is the node's OWNER_PUBKEY (also recorded in the Node DO after claim).
// The owner signs management calls directly with this key, with no login: Authorization is always `Bearer owner`,
// and the real proof is the X-Pop signature over (method, path including query, host, body hash, nonce, time).
//   - Only the node-level routes below are allowed; per-device routes such as inbox and hub tickets still require a device session.
//   - Order: signature (CPU only) → authorization (reads only) → write nonce. A stranger's request writes nothing on the node.
//   - Authorization = OWNER_PUBKEY, the claimed owner, or an admin registered in Admission (≤3). If it cannot be read, deny (fail closed).
// '/_fed/reset' (CH-OFF-12, see docs/audits/2026-11-25-chat-deep-audit.md): clears the peer block on federated delivery;
// it goes through nodeAdminAuth (owner or admin); see the comment on that route for how it works.
const OWNER_ROUTES = new Set(['/_status', '/node/settings', '/guests', '/admins', '/peers', '/_fed/reset']);
// The only accepted public-key encoding: 87-char base64url, 65 bytes, uncompressed point. Anything else is treated as absent.
const canonPub = (p) => {
  if (typeof p !== 'string' || !/^[A-Za-z0-9_-]{87}$/.test(p)) return '';
  try { const b = b64u.dec(p); return b.length === 65 && b[0] === 4 && b64u.enc(b) === p ? p : ''; } catch { return ''; }
};
const ownerPopAuth = async (env, req, url, bodyText) => {
  // "Not the owner" is 403 (we know you, but you lack permission); everything else (bad signature, bad time, replay) is 401.
  const no = (why, status = why === 'not-owner' ? 403 : 401) => ({ ok: false, status, why });
  const ip = 'ip:' + (req.headers.get('cf-connecting-ip') ?? 'unknown');
  const rl = await limiter(env, ip, { op: 'pop', cfg: limitsCfg(env) });
  if (!rl.ok) return { ok: false, status: 429, why: rl.why, retryAfter: rl.retryAfter };
  const pub = canonPub(req.headers.get('x-device') ?? '');
  const header = req.headers.get('x-pop') ?? '';
  const parts = header.split('.');
  if (pub === '' || header.length > 300 || parts.length !== 3) return no('bad-pop');
  if (!/^[A-Za-z0-9_-]{22}$/.test(parts[0])) return no('bad-pop');
  let nonce;
  try { nonce = b64u.dec(parts[0]); } catch { return no('bad-pop'); }
  if (nonce.length !== 16) return no('bad-pop');
  const ts = Number(parts[1]);
  if (!Number.isSafeInteger(ts) || Math.abs(Math.floor(Date.now() / 1000) - ts) > guard.MGMT_MAX_SKEW_SEC) return no('bad-pop-time');
  let bytes;
  try {
    bytes = guard.mgmtBytes({
      method: req.method, path: url.pathname + url.search, host: url.host,
      bodyHash: await guard.mgmtBodyHash(bodyText), nonce, ts,
    });
  } catch { return no('bad-pop'); }
  if (!(await guard.p256Verify(pub, parts[2], bytes))) return no('bad-pop-signature');

  const envOwner = canonPub(env.OWNER_PUBKEY ?? '');
  let claimedOwner = null;
  if (pub !== envOwner && env.NODE) {
    try {
      const st = await nodeCall(env, { op: 'state' });
      const c = canonPub(st?.ownerPub ?? '');
      if (c !== '') claimedOwner = c;
    } catch { /* if it cannot be read, only the owner from the env var is recognized */ }
  }
  const ownerOk = pub.length > 0 && (pub === envOwner || (claimedOwner !== null && pub === claimedOwner));
  let role = ownerOk ? 'owner' : null;
  if (role === null) {
    // CH-SRV-12: admins registered in Admission can also sign management calls with their own keys.
    const z = await guard.authorizeNodeAdmin({
      devicePub: pub,
      ownerPub: '',
      loadAdmins: async () => {
        const stub = admissionStub(env);
        if (!stub) return [];                      // old deployments have no ADMISSION: owner key only
        const r = await (await stub.fetch('https://admission/', {
          method: 'POST', body: JSON.stringify({ op: 'admins-list' }),
        })).json();
        if (!r?.ok || !Array.isArray(r.admins)) throw new Error('admins-unavailable');
        return r.admins;
      },
    });
    if (z.ok && z.role === 'admin') role = 'admin';
    else if (!z.ok && z.status === 503) return z;
  }
  if (role === null && !ownerOk) return no('not-owner');
  // The nonce must cover the full validity window of ±120 s around the signature timestamp, or a request with a future timestamp could be replayed.
  // Key it by the canonical spelling of the decoded bytes: base64url ignores the
  // padding bits, so the raw text would give one nonce 16 distinct replay keys.
  const fresh = await nonceCall(env, b64u.enc(nonce), { op: 'claim', ttl: 2 * guard.MGMT_MAX_SKEW_SEC });
  if (!fresh.ok) return no('pop-replay');
  const dh = await guard.deviceHash(pub);
  const digest = b64u.dec(dh);
  let address = '0x';
  for (let i = 0; i < 20; i += 1) address += digest[i].toString(16).padStart(2, '0');
  return { ok: true, role, owner: { address, dh } };
};

// Shared session + PoP verification for management calls (caps / head / hub tickets); the nonce is atomically claimed by the NONCE DO.
const mgmtAuth = async (env, req, url, bodyText, secret) => {
  // Direct owner-key signing (see ownerPopAuth above): only for node-level routes; all other routes require a device session.
  if (sessionOf(req) === 'owner') {
    return OWNER_ROUTES.has(url.pathname) ? ownerPopAuth(env, req, url, bodyText) : { ok: false, status: 401, why: 'session-required' };
  }
  const ip = 'ip:' + (req.headers.get('cf-connecting-ip') ?? 'unknown');
  const rl = await limiter(env, ip, { op: 'pop', cfg: limitsCfg(env) });
  if (!rl.ok) return { ok: false, status: 429, why: rl.why, retryAfter: rl.retryAfter };
  if (sessionOf(req) === 'owner') {
    return OWNER_ROUTES.has(url.pathname) ? ownerPopAuth(env, req, url, bodyText) : { ok: false, status: 401, why: 'session-required' };
  }
  // Local browser E2E only (explicit dev var): the app has no UI to mint the
  // device-bound session token a real user pastes from their node. The harness
  // still sends the real PoP headers; this bypass only substitutes the session
  // check with an identity derived from the same x-device key. Every capability,
  // Drop, ECIES and SAS check below remains unchanged.
  if (localDevBypass(env, url)) {
    const pub = req.headers.get('x-device') ?? '';
    if (!/^[A-Za-z0-9_-]{87}$/.test(pub)) return { ok: false, status: 401, why: 'bad-device' };
    let bytes;
    try { bytes = b64u.dec(pub); } catch { return { ok: false, status: 401, why: 'bad-device' }; }
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
    let address = '0x';
    for (let i = 0; i < 20; i += 1) address += digest[i].toString(16).padStart(2, '0');
    return { ok: true, owner: { address, dh: b64u.enc(digest) } };
  }
  const v = await guard.verifyMgmtPop({
    secret,
    token: sessionOf(req),
    devicePub: req.headers.get('x-device') ?? '',
    header: req.headers.get('x-pop') ?? '',
    method: req.method,
    // Management DELETEs carry their target in the query; signing only the
    // pathname would let an observer retarget a captured PoP.
    path: url.pathname + url.search,
    host: url.host,
    bodyHash: await guard.mgmtBodyHash(bodyText),
  });
  if (!v.ok) return v;
  // The nonce must cover the full validity window of ±120 s around the signature timestamp, or a request with a future timestamp could be replayed.
  const fresh = await nonceCall(env, v.nonce, { op: 'claim', ttl: 2 * guard.MGMT_MAX_SKEW_SEC });
  if (!fresh.ok) return { ok: false, status: 401, why: 'pop-replay' };
  return { ok: true, owner: { address: v.address, dh: v.dh } };
};
// Authorization for node-level routes (§20.12; audit SRV-01): first pass mgmtAuth (device session + PoP, or direct owner-key signing),
// then confirm X-Device is the owner or an admin. mgmtAuth only proves "the device bound to this session signed this call";
// in allowlist mode every friend has a session, which must not let them change node settings, issue guest tickets, or add/remove admins.
// `runtime` is currently unused; the parameter is kept so the signature stays consistent with existing tests.
const nodeAdminAuth = async (env, req, url, bodyText, secret, runtime = null) => {
  const a = await mgmtAuth(env, req, url, bodyText, secret);
  if (!a.ok) return a;
  if (a.role !== undefined) return a;                  // direct owner-key signing: ownerPopAuth already authorized it
  const z = await guard.authorizeNodeAdmin({
    devicePub: req.headers.get('x-device') ?? '',
    ownerPub: env.OWNER_PUBKEY,
    loadAdmins: async () => {
      const stub = admissionStub(env);
      if (!stub) return [];                      // old deployments have no ADMISSION: owner key only
      const r = await (await stub.fetch('https://admission/', {
        method: 'POST', body: JSON.stringify({ op: 'admins-list' }),
      })).json();
      if (!r?.ok || !Array.isArray(r.admins)) throw new Error('admins-unavailable');
      return r.admins;
    },
  });
  return z.ok ? { ...a, role: z.role } : z;
};
// WebSocket upgrades carry no Authorization; the Origin allowlist is the only origin proof on the browser side (§21.2, §21.3).
const wsOriginOk = (req, env) => {
  const allowed = originsOf(env);
  if (allowed.size === 0) return true;
  const origin = req.headers.get('origin');
  if (!origin) return env.ALLOW_NO_ORIGIN === '1';
  const n = guard.normalizeOrigin(origin);
  return !!n && allowed.has(n);
};

const enc = new TextEncoder();
const digest = async (s) => new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(s)));
/** §9.4: `ct` ≤ 60 KB plus signed envelope fields; bound before parsing. */
const GROUP_POST_BODY_MAX = 64 * 1024;

// One-click deploy treats .dev.vars.example values as prefill suggestions; even if someone copies an example string verbatim, it must not become a usable key.
// Example strings, values that are too short, and obvious placeholders are all treated as "unset" (fail closed); the node only reports configured:false.
const WEAK_TOKEN_RE = /change-?me|example|placeholder|your[-_]?token|^(.)\1+$/i;
// Not exported: named exports of the Worker entry module are treated as entrypoints.
const relayTokenUsable = (t) => typeof t === 'string' && t.length >= 16 && !WEAK_TOKEN_RE.test(t);

// Compare fixed-length hashes to avoid timing differences from length and character-by-character comparison
async function tokenOk(given, expected) {
  if (!expected || expected.length < 16) return false;   // unset or too short: always reject (secure by default)
  const [a, b] = await Promise.all([digest(given), digest(expected)]);
  return crypto.subtle.timingSafeEqual(a, b);
}

const json = (obj, status = 200, extra = {}) => new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json', ...CORS, ...extra } });
const num = (v, d) => (v === undefined || v === '' || Number.isNaN(Number(v)) ? d : Number(v));
const limitsCfg = (env) => ({
  roomsMax: num(env.LIMIT_ROOMS, 20), roomsWindowSec: num(env.LIMIT_ROOM_WINDOW_SEC, 600), connectsPerMin: num(env.LIMIT_CONNECTS_PER_MIN, 30),
  putsPerHour: num(env.LIMIT_DIR_PUT_PER_HOUR, 30), loginsPerMin: num(env.LIMIT_LOGINS_PER_MIN, 20), popsPerMin: num(env.LIMIT_POP_PER_MIN, 120),
  dropsPerMin: num(env.LIMIT_DROP_PER_MIN, 120),
  logCreatesPerHour: num(env.LIMIT_LOG_CREATES_PER_HOUR, 30),
  authFail: { threshold: num(env.AUTH_FAIL_THRESHOLD, 5), baseBlockSec: num(env.AUTH_FAIL_BLOCK_SEC, 60) },
});
const frameCfg = (env) => ({ burst: num(env.LIMIT_FRAME_BURST, 100), perSec: num(env.LIMIT_FRAMES_PER_SEC, 50), firstFrameSec: num(env.LIMIT_FIRST_FRAME_SEC, 10) });
const turnOn = (env) => !!env.TURN_SECRET && env.TURN_SECRET.length >= 16 && !!env.TURN_URLS;
const dirOn = (env) => (env.RELAY_DIR !== undefined ? env.RELAY_DIR === '1' : (env.RELAY_MODE ?? 'private') !== 'private');
const nodeOf = (env, url) => env.PUBLIC_URL || normalizeNode('https://' + url.host) || '';
// Single-use nonces: the nonce's first character shards them across 16 Durable Objects; issuing and consuming each nonce happen in the same object, and single-threading guarantees consumption is atomic
const nonceStub = (env, nonce) => { _admissionRecord(env, 'NONCE'); return env.NONCE.get(env.NONCE.idFromName('n:' + (nonce.charCodeAt(0) % 16))); };
const nonceCall = async (env, nonce, body) => (await (await nonceStub(env, nonce).fetch('https://nonce/', { method: 'POST', body: JSON.stringify({ nonce, ...body }) })).json());
const issueNonce = async (env, ttl = guard.LOGIN2_LIMITS.nonceTtlSec, prefix = 'n:') => { const n = b64u.enc(crypto.getRandomValues(new Uint8Array(18))); await nonceCall(env, n, { op: 'issue', ttl, prefix }); return n; };
const originsOf = (env) => guard.parseOrigins(env.ALLOWED_ORIGINS);
// Device revocation list: one Durable Object per address (persistent storage), key = device hash
const revokeCall = async (env, addr, body) => { _admissionRecord(env, 'REVOKE'); return (await (await env.REVOKE.get(env.REVOKE.idFromName('r:' + addr.toLowerCase())).fetch('https://revoke/', { method: 'POST', body: JSON.stringify(body) })).json()); };
const limiter = async (env, key, body) => { _admissionRecord(env, 'LIMITER'); return (await (await env.LIMITER.get(env.LIMITER.idFromName(key)).fetch('https://limiter/', { method: 'POST', body: JSON.stringify(body) })).json()); };

// ---- Node identity (§8.2, §20.3): keys and claim state live in the NODE DO; the Worker only caches and gates ----
const nodeStub = (env) => { _admissionRecord(env, 'NODE'); return env.NODE.get(env.NODE.idFromName('node')); };
const nodeCall = async (env, body) => (await (await nodeStub(env).fetch('https://node/', { method: 'POST', body: JSON.stringify(body) })).json());
const guestStub = (env) => { _admissionRecord(env, 'GUESTS'); return env.GUESTS?.get(env.GUESTS.idFromName('guests')); };
const nodeVer = (env) => env.NODE_VERSION ?? '0.1.0';
let nodeBuildCache = null;
const nodeBuild = async (env) => {
  if (nodeBuildCache !== null) return nodeBuildCache;
  const supplied = typeof env.NODE_BUILD === 'string' ? env.NODE_BUILD : '';
  // `build` must be 32 bytes; use it as-is when the deploy pipeline provides it, otherwise hash the version string (detects drift only, it is not a file hash).
  nodeBuildCache = /^[A-Za-z0-9_-]{43}$/.test(supplied) ? supplied : await buildHash('pmc-relay:' + nodeVer(env));
  return nodeBuildCache;
};
const doSql = (ctx) => ({ all: (q, ...p) => [...ctx.storage.sql.exec(q, ...p)] });
const fedHosts = (env) => String(env.FED_HOSTS ?? '').split(/[\s,]+/).filter(Boolean);
// GUESTS is a DO binding (object); the policy mode is a separate GUESTS_MODE string (§7.1):
//   invite (default) | granted | allowlist | open | off. '1' means invite.
const GUESTS_MODES = new Set(['invite', 'granted', 'allowlist', 'open', 'off']);
const guestsMode = (env) => {
  if (!env.GUESTS) return 'off';
  const raw = String(env.GUESTS_MODE ?? 'invite');
  return raw === '1' ? 'invite' : (GUESTS_MODES.has(raw) ? raw : 'invite');
};
const guestsRedeemOn = (env) => ['invite', 'granted'].includes(guestsMode(env));
const guestsManageOn = (env) => ['invite', 'granted', 'allowlist'].includes(guestsMode(env));
const nodeFeatures = (env) => {  const out = ['hub', 'hubTicket', 'drop'];
  if (env.GROUP) out.push('create');
  if (env.FED_OUT === '1') out.push('fedOut');
  if (guestsMode(env) !== 'off') out.push('guests');
  return out;
};
const NODE_OPEN = new Set(['/', '/_meta', '/claim', '/claim/nonce', '/_probe']);
// The unclaimed gate is only enabled when OWNER_PUBKEY is set (the one-click deploy wizard provides it);
// existing CLI deployments lack this secret, so they will not suddenly return 503 everywhere after upgrading.
const nodeGated = (env) => !!env.NODE && typeof env.OWNER_PUBKEY === 'string' && env.OWNER_PUBKEY.length > 0;

// ---- Metering and degradation (§10.3, §25.1): the front door accumulates DO calls per class in isolate memory,
// and flushes to the Admission DO every 100 calls or 5 minutes (whichever comes first) via ctx.waitUntil. These are estimates,
// used only for degradation decisions, not for billing. ----
const admissionStub = (env) => env.ADMISSION?.get(env.ADMISSION.idFromName('admission'));
// §8.5: the outbox's fedStatus is evidence (first delivery or 1042), not a setting. Only states backed by evidence
// are pushed to Admission so the owner's /_status shows the same value; unknown does not overwrite.
const publishFedStatus = async (env, status) => {
  if (status === 'unknown') return;
  const stub = admissionStub(env);
  if (!stub) return;
  try {
    await stub.fetch('https://admission/', {
      method: 'POST', body: JSON.stringify({ op: 'set-fed-status', value: status }),
    });
  } catch {} // a failed status cache does not affect alarm delivery
};
const _admissionFlush = async (_env, _counts) => {
  if (!_env.ADMISSION || _counts.total === 0) return;
  try {
    await _env.ADMISSION.get(_env.ADMISSION.idFromName('admission')).fetch('https://admission/', {
      method: 'POST', body: JSON.stringify({ op: 'add', class: _counts.class, n: _counts.n }),
    });
  } catch {} // a failed estimate does not affect the main path
};
// sampling counts in isolate memory (reset to zero when the object is reclaimed, acceptable)
const _admissionCounts = new Map(); // class -> { n, lastFlush }
const _admissionFlushDue = (now) => {
  const due = [];
  for (const [cls, c] of _admissionCounts) {
    if (c.n >= 100 || now - c.lastFlush >= 5 * 60_000) due.push({ class: cls, n: c.n });
  }
  return due;
};
const _admissionRecord = (env, cls) => {
  if (!env.ADMISSION) return;            // old deployments have no ADMISSION binding: no sampling
  const now = Date.now();
  const c = _admissionCounts.get(cls) ?? { n: 0, lastFlush: now };
  c.n += 1;
  _admissionCounts.set(cls, c);
};
// Called at the end of a request: clears classes that reached the threshold and flushes them to the Admission DO asynchronously with ctx.waitUntil.
// It must be called at the outermost level of the main fetch so early returns from every route are covered too.
const _admissionFlushDueNow = (env, ctx) => {
  if (!env.ADMISSION || typeof ctx?.waitUntil !== 'function') return;
  for (const d of _admissionFlushDue(Date.now())) {
    const c = _admissionCounts.get(d.class);
    if (c) { c.n = 0; c.lastFlush = Date.now(); }
    ctx.waitUntil(_admissionFlush(env, d));
  }
};
const gateCache = new Map();
const gateKey = (env) => env.PUBLIC_URL ?? 'local';
const gateTtl = (claimed) => (claimed ? 60_000 : 5_000);
const clearGate = (env) => gateCache.delete(gateKey(env));
// When unclaimed, only /_meta and /claim* are allowed (§20.3). Claimed is cached for 60 s, unclaimed for only 5 s,
// so claiming takes effect quickly without hitting the DO on every request.
const nodeClaimed = async (env) => {
  if (!env.NODE) return true;                       // old deployments have no NODE binding: do not lock the node out because of that
  const key = gateKey(env), hit = gateCache.get(key), now = Date.now();
  if (hit && now - hit.at < gateTtl(hit.claimed)) return hit.claimed;
  const r = await nodeCall(env, { op: 'state' });
  const claimed = r?.claimed === true;
  gateCache.set(key, { claimed, at: now });
  return claimed;
};

async function readBody(req, max) {                       // return null when over the limit (the caller responds 413)
  const text = await req.text();
  return text.length > max ? null : text;
}

export default {
  // Outermost: no matter how a route early-returns, flush due sampling counts with waitUntil before responding (§10.3).
  async fetch(req, env, ctx) {
    try {
      return withCors(req, await this._fetch(req, env, ctx), env);
    } catch (e) {
      const reason = quotaReason(e);
      if (!reason) throw e;
      return withCors(req, quotaResponse(env, ctx, reason), env);
    } finally {
      _admissionFlushDueNow(env, ctx);
    }
  },
  async _fetch(req, env) {
    const url = new URL(req.url);
    const secret = relayTokenUsable(env.RELAY_TOKEN) ? env.RELAY_TOKEN : undefined;
    // SRV-11: OPTIONS/preflight and mode-independent static routes do not need a
    // runtime-config DO read; every other front-door path reads once with a
    // short isolate cache and records the Admission DO hop for quota accounting.
    if (req.method === 'OPTIONS') {
      if (url.pathname.startsWith('/in/') || url.pathname === '/h/ticket' || url.pathname === '/peers' || url.pathname === '/_probe' || url.pathname === '/_status' || url.pathname === '/guests' || url.pathname === '/guests/redeem' || url.pathname === '/node/settings' || url.pathname === '/admins' || url.pathname === '/_fed/reset') return new Response(null, { status: 204, headers: inboxCors(req, env) });
      if (url.pathname.startsWith('/auth/v2/')) {
        const runtime = await readRuntimeConfig(env, { onAdmissionRead: () => _admissionRecord(env, 'ADMISSION') });
        const mode = runtime.mode;
        env = { ...env, RELAY_MODE: mode, RELAY_ALLOWLIST: runtime.allowlist.join('\n'), GROUP_MAX_MEMBERS: String(runtime.groupMaxMembers) };
        if (mode !== 'private') return new Response(null, { status: 204, headers: guard.corsFor(req.headers.get('origin'), originsOf(env)) });
        return new Response(null, { status: 204, headers: CORS });
      }
      return new Response(null, { status: 204, headers: CORS });
    }
    // Owner overrides in Admission win over deploy-time vars. Rebinding the
    // local `env` keeps every existing auth check on the effective policy.
    // SRV-11: short isolate TTL cache avoids one Admission DO hop per request;
    // cache misses are recorded for quota accounting.
    const runtime = await readRuntimeConfig(env, { onAdmissionRead: () => _admissionRecord(env, 'ADMISSION') });
    env = {
      ...env,
      RELAY_MODE: runtime.mode,
      RELAY_ALLOWLIST: runtime.allowlist.join('\n'),
      GROUP_MAX_MEMBERS: String(runtime.groupMaxMembers),
    };
    const mode = runtime.mode;

    // When unclaimed, only /, /_meta and /claim* are allowed (§20.3); CORS preflight is handled above.
    if (nodeGated(env) && !NODE_OPEN.has(url.pathname) && !(await nodeClaimed(env))) {
      return json({ error: 'unclaimed' }, 503);
    }

    // Node identity (P7): the Worker exposes the signed /_meta; keys are kept by the NODE DO.
    if (url.pathname === '/_meta' && req.method === 'GET') {
      if (!env.NODE) return json({ error: 'node-unavailable' }, 503);
      // Every call makes the single NODE DO sign; without a budget a flood
      // serializes on it and stalls the routes that depend on it.
      const ip = 'ip:' + (req.headers.get('cf-connecting-ip') ?? 'unknown');
      const rl = await limiter(env, ip, { op: 'pop', cfg: limitsCfg(env) });
      if (!rl.ok) return json({ error: rl.why }, 429, { 'retry-after': String(rl.retryAfter) });
      try {
        const body = await nodeCall(env, {
          op: 'meta', host: url.host, ver: nodeVer(env),
          build: await nodeBuild(env), features: nodeFeatures(env),
        });
        return json(body, body?.sig ? 200 : 500, { 'cache-control': 'public, max-age=60' });
      } catch {
        return json({ error: 'node-unavailable' }, 503);
      }
    }

    // Claim (P7): the nonce is issued by the node and single-use; the signature proves possession of the OWNER_PUBKEY private key.
    if (url.pathname === '/claim/nonce' && req.method === 'GET') {
      if (!env.OWNER_PUBKEY) return json({ error: 'claim-disabled' }, 503);
      if (!wsOriginOk(req, env)) return json({ error: 'origin-not-allowed' }, 403);
      const ip = 'ip:' + (req.headers.get('cf-connecting-ip') ?? 'unknown');
      const rl = await limiter(env, ip, { op: 'login', cfg: limitsCfg(env) });
      if (!rl.ok) return rate429(rl.why ?? 'rate-limited', rl.retryAfter, { reason: 'rate-limit' });
      if (runtime.gov?.state === 'frozen') return json({ error: 'quota-frozen', resetAt: runtime.gov?.resetAt ?? 0 }, 429, { 'retry-after': '600' });
      return json({ nonce: await issueNonce(env, 120, 'c:'), ttl: 120 });
    }
    if (url.pathname === '/claim' && req.method === 'POST') {
      if (!env.OWNER_PUBKEY) return json({ error: 'claim-disabled' }, 503);
      if (!env.NODE) return json({ error: 'node-unavailable' }, 503);
      if (!wsOriginOk(req, env)) return json({ error: 'origin-not-allowed' }, 403);
      const ip = 'ip:' + (req.headers.get('cf-connecting-ip') ?? 'unknown');
      const rl = await limiter(env, ip, { op: 'login', cfg: limitsCfg(env) });
      if (!rl.ok) return rate429(rl.why ?? 'rate-limited', rl.retryAfter, { reason: 'rate-limit' });
      const text = await readBody(req, 2048);
      if (text === null) return json({ error: 'too-large' }, 413);
      let body; try { body = JSON.parse(text); } catch { return json({ error: 'bad-json' }, 400); }
      const { ownerPub, nonce, ts, sig } = body ?? {};
      if (ownerPub !== env.OWNER_PUBKEY) return json({ error: 'owner-mismatch' }, 403);
      if (typeof nonce !== 'string' || nonce.length < 16 || nonce.length > 64) {
        return json({ error: 'bad-nonce' }, 400);
      }
      const fresh = await nonceCall(env, nonce, { op: 'consume', prefix: 'c:' });
      if (!fresh.ok) return json({ error: 'nonce-used' }, 401);
      const r = await nodeCall(env, { op: 'claim', ownerPub, host: url.host, nonce, ts, sig });
      if (r?.ok) clearGate(env);
      return json(r, r?.status ?? (r?.ok ? 200 : 401));
    }

    // Peer allowlist (§8.2): only the owner can read/write it with a bound session + management PoP; A_W does not know friends,
    // the allowlist only restricts "where you can reach", it is not proof of identity.
    if (url.pathname === '/peers') {
      const cors = inboxCors(req, env);
      const h = (obj, status = 200, extra = {}) => new Response(JSON.stringify(obj), {
        status, headers: { 'content-type': 'application/json', ...cors, ...extra },
      });
      if (!env.NODE) return h({ error: 'node-unavailable' }, 503);
      const text = req.method === 'PUT' ? await readBody(req, 4096) : '';
      if (text === null) return h({ error: 'too-large' }, 413);
      const auth = await nodeAdminAuth(env, req, url, text, secret);
      if (!auth.ok) {
        const extra = auth.retryAfter ? { 'retry-after': String(auth.retryAfter) } : {};
        return h(auth.status === 429 ? { error: auth.why ?? 'rate-limited', code: auth.why ?? 'rate-limited', reason: 'rate-limit', retryAfter: Number(auth.retryAfter) || 60 } : { error: auth.why ?? 'unauthorized' }, auth.status ?? 401, extra);
      }
      const selfOrigin = nodeOf(env, url);
      if (req.method === 'GET') {
        const r = await nodeCall(env, { op: 'peers-list', selfOrigin });
        return h(r, r?.ok ? 200 : 500);
      }
      if (req.method === 'PUT') {
        let body; try { body = JSON.parse(text); } catch { return h({ error: 'bad-json' }, 400); }
        const r = await nodeCall(env, {
          op: 'peers-put', url: body?.url, id: body?.inbox ?? body?.id,
          kind: body?.kind ?? 'inbox', nodePub: body?.nodePub,
          src: body?.src ?? 'caps', selfOrigin,
        });
        if (!r?.ok) return h({ error: r?.error ?? 'bad-peer' }, /-limit$/.test(r?.error ?? '') ? 409 : 400);
        return h(r);
      }
      if (req.method === 'DELETE') {
        const r = await nodeCall(env, {
          op: 'peers-remove', url: url.searchParams.get('url'),
          id: url.searchParams.get('inbox') ?? url.searchParams.get('id'),
          kind: url.searchParams.get('kind') ?? 'inbox', selfOrigin,
        });
        return h(r, r?.ok ? 200 : 500);
      }
      return h({ error: 'method' }, 405);
    }

    // §7.1, §7.9: guest admission. /guests/redeem is * CORS (no auth required);
    // /guests PUT/DELETE are allow-class and require session + PoP (§22.4).
    if (url.pathname === '/guests/redeem' && req.method === 'POST') {
      const h = (obj, status = 200, extra = {}) => new Response(JSON.stringify(obj), {
        status, headers: { 'content-type': 'application/json', ...inboxCors(req, env), ...extra },
      });
      if (!env.GUESTS) return h({ error: 'guests-unavailable' }, 503);
      if (!guestsRedeemOn(env)) return h({ error: 'guests-mode-disabled' }, 403);
      // Unauthenticated and it runs a P-256 verification on the single GUESTS DO.
      const ip = 'ip:' + (req.headers.get('cf-connecting-ip') ?? 'unknown');
      const rl = await limiter(env, ip, { op: 'login', cfg: limitsCfg(env) });
      if (!rl.ok) return h({ error: rl.why }, 429, { 'retry-after': String(rl.retryAfter) });
      const text = await readBody(req, 4096);
      if (text === null) return h({ error: 'too-large' }, 413);
      let body; try { body = JSON.parse(text); } catch { return h({ error: 'bad-json' }, 400); }
      const { ticket, devicePub, ts, sig } = body ?? {};
      // SRV-06: pass base64url strings across the Worker->DO JSON boundary;
      // GuestDO/GuestStore decode them. Do not JSON-stringify Uint8Arrays.
      if (typeof ticket !== 'string' || typeof devicePub !== 'string' || typeof ts !== 'number' || typeof sig !== 'string') {
        return h({ status: 400, error: 'bad-request' }, 400);
      }
      const r = await (await guestStub(env).fetch('https://guests/', {
        method: 'POST', body: JSON.stringify({ op: 'redeem', ticket, devicePub, ts, sig, node: nodeOf(env, url) }),
      })).json();
      return h(r, r.status);
    }
    if (url.pathname === '/guests') {
      const cors = inboxCors(req, env);
      const h = (obj, status = 200, extra = {}) => new Response(JSON.stringify(obj), {
        status, headers: { 'content-type': 'application/json', ...cors, ...extra },
      });
      if (!env.GUESTS) return h({ error: 'guests-unavailable' }, 503);
      if (!guestsManageOn(env)) return h({ error: 'guests-mode-disabled' }, 403);
      const text = req.method === 'PUT' ? await readBody(req, 4096) : '';
      if (text === null) return h({ error: 'too-large' }, 413);
      const auth = await nodeAdminAuth(env, req, url, text, secret);
      if (!auth.ok) {
        const extra = auth.retryAfter ? { 'retry-after': String(auth.retryAfter) } : {};
        return h(auth.status === 429 ? { error: auth.why ?? 'rate-limited', code: auth.why ?? 'rate-limited', reason: 'rate-limit', retryAfter: Number(auth.retryAfter) || 60 } : { error: auth.why ?? 'unauthorized' }, auth.status ?? 401, extra);
      }
      if (req.method === 'GET') {
        const res = await guestStub(env).fetch('https://guests/', {
          method: 'POST', body: JSON.stringify({ op: 'guests-list' }),
        });
        const r = await res.json().catch(() => null);
        if (!res.ok || r?.ok !== true) {
          return h({ error: r?.error ?? 'guests-unavailable' }, 502);
        }
        return h({ ok: true, allowlist: r?.allowlist ?? [], guests: r?.guests ?? [] });
      }
      if (req.method === 'PUT') {
        let body; try { body = JSON.parse(text); } catch { return h({ error: 'bad-json' }, 400); }
        const r = await (await guestStub(env).fetch('https://guests/', {
          method: 'POST', body: JSON.stringify({ op: 'allowlist-put', devicePub: body?.devicePub }),
        })).json();
        return h(r, r?.error ? 400 : 200);
      }
      if (req.method === 'DELETE') {
        // Two distinct revocations: a device registration, or a redeemed invite.
        const inviteId = url.searchParams.get('inviteId') ?? '';
        const devicePub = url.searchParams.get('devicePub') ?? '';
        if (inviteId) {
          const r = await (await guestStub(env).fetch('https://guests/', {
            method: 'POST', body: JSON.stringify({ op: 'guest-remove', inviteId }),
          })).json();
          return h(r, r?.error ? 400 : 200);
        }
        const r = await (await guestStub(env).fetch('https://guests/', {
          method: 'POST', body: JSON.stringify({ op: 'allowlist-remove', devicePub }),
        })).json();
        return h(r, r?.error ? 400 : 200);
      }
      return h({ error: 'method' }, 405);
    }

    // Node access settings (§7.1 / §9.4): owner session + PoP. Only reads/writes policy, never touches fedStatus.
    if (url.pathname === '/node/settings') {
      const cors = inboxCors(req, env);
      const h = (obj, status = 200, extra = {}) => new Response(JSON.stringify(obj), {
        status, headers: { 'content-type': 'application/json', ...cors, ...extra },
      });
      const text = req.method === 'PUT' ? await readBody(req, 4096) : '';
      if (text === null) return h({ error: 'too-large' }, 413);
      const auth = await nodeAdminAuth(env, req, url, text, secret);
      if (!auth.ok) {
        const extra = auth.retryAfter ? { 'retry-after': String(auth.retryAfter) } : {};
        return h(auth.status === 429 ? { error: auth.why ?? 'rate-limited', code: auth.why ?? 'rate-limited', reason: 'rate-limit', retryAfter: Number(auth.retryAfter) || 60 } : { error: auth.why ?? 'unauthorized' }, auth.status ?? 401, extra);
      }
      if (req.method === 'GET') {
        const cfg = await readRuntimeConfig(env);
        return h({ ok: true, mode: cfg.mode, groupMaxMembers: cfg.groupMaxMembers, allowlist: cfg.allowlist, source: cfg.source });
      }
      if (req.method === 'PUT') {
        let patch; try { patch = JSON.parse(text); } catch { return h({ error: 'bad-json' }, 400); }
        const current = await readRuntimeConfig(env);
        try {
          const saved = await writeRuntimeConfig(env, patch, current);
          return h({
            ok: true, mode: saved.mode, groupMaxMembers: saved.groupMaxMembers,
            allowlist: saved.allowlist, source: saved.source,
          });
        } catch (e) {
          return h({ error: e.code ?? 'config-rejected' }, 400);
        }
      }
      return h({ error: 'method' }, 405);
    }

    // §20.12: admin public keys (≤3). Owner session + PoP, allow CORS. Any admin key can sign management actions.
    if (url.pathname === '/admins') {
      const cors = inboxCors(req, env);
      const h = (obj, status = 200, extra = {}) => new Response(JSON.stringify(obj), {
        status, headers: { 'content-type': 'application/json', ...cors, ...extra },
      });
      if (!env.ADMISSION) return h({ error: 'admission-unavailable' }, 503);
      const text = req.method === 'PUT' ? await readBody(req, 4096) : '';
      if (text === null) return h({ error: 'too-large' }, 413);
      const auth = await nodeAdminAuth(env, req, url, text, secret);
      if (!auth.ok) {
        const extra = auth.retryAfter ? { 'retry-after': String(auth.retryAfter) } : {};
        return h(auth.status === 429 ? { error: auth.why ?? 'rate-limited', code: auth.why ?? 'rate-limited', reason: 'rate-limit', retryAfter: Number(auth.retryAfter) || 60 } : { error: auth.why ?? 'unauthorized' }, auth.status ?? 401, extra);
      }
      if (req.method === 'GET') {
        const r = await (await admissionStub(env).fetch('https://admission/', {
          method: 'POST', body: JSON.stringify({ op: 'admins-list' }),
        })).json();
        return h(r, r?.ok ? 200 : 500);
      }
      if (req.method === 'PUT') {
        if (auth.role !== 'owner') return h({ error: 'owner-only' }, 403);
        let body; try { body = JSON.parse(text); } catch { return h({ error: 'bad-json' }, 400); }
        const r = await (await admissionStub(env).fetch('https://admission/', {
          method: 'POST', body: JSON.stringify({ op: 'admins-put', pub: body?.pub }),
        })).json();
        return h(r, r?.ok === false ? (r.status ?? 400) : 200);
      }
      if (req.method === 'DELETE') {
        if (auth.role !== 'owner') return h({ error: 'owner-only' }, 403);
        const pub = url.searchParams.get('pub') ?? '';
        const r = await (await admissionStub(env).fetch('https://admission/', {
          method: 'POST', body: JSON.stringify({ op: 'admins-remove', pub }),
        })).json();
        return h(r, r?.ok === false ? (r.status ?? 400) : 200);
      }
      return h({ error: 'method' }, 405);
    }
    // ---- Strict login v2: the signature binds the node, frontend origin (checked against the Origin header), single-use nonce and signing time; failure backoff ----
    if (mode !== 'private' && url.pathname === '/auth/v2/challenge' && req.method === 'GET') {
      const ip = 'ip:' + (req.headers.get('cf-connecting-ip') ?? 'unknown');
      const cfg = limitsCfg(env);
      const jh = (obj, status = 200, extra = {}) => new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json', ...guard.corsFor(req.headers.get('origin'), originsOf(env)), ...extra } });
      // SRV-02: issuing a nonce writes to NONCE DO; rate-limit by IP.
      const blk = await limiter(env, ip, { op: 'blocked', cfg }); if (blk.blocked) return jh({ error: 'blocked' }, 429, { 'retry-after': String(blk.retryAfter) });
      const rl = await limiter(env, ip, { op: 'pop', cfg }); if (!rl.ok) return jh({ error: rl.why }, 429, { 'retry-after': String(rl.retryAfter) });
      if (runtime.gov?.state === 'frozen') return jh({ error: 'quota-frozen', resetAt: runtime.gov?.resetAt ?? 0 }, 429, { 'retry-after': '600' });
      return jh({ version: 2, nonce: await issueNonce(env), node: nodeOf(env, url), ttl: guard.LOGIN2_LIMITS.nonceTtlSec });
    }
    // Proof-of-possession challenge: single-use, 60 s; one is fetched per (re)connect, so the limit is looser than for logins
    if (mode !== 'private' && url.pathname === '/auth/v2/pop-challenge' && req.method === 'GET') {
      const ip = 'ip:' + (req.headers.get('cf-connecting-ip') ?? 'unknown'), cfg = limitsCfg(env);
      const jh = (obj, status = 200, extra = {}) => new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json', ...guard.corsFor(req.headers.get('origin'), originsOf(env)), ...extra } });
      const blk = await limiter(env, ip, { op: 'blocked', cfg }); if (blk.blocked) return rate429('blocked', blk.retryAfter, { reason: 'blocked' });
      const rl = await limiter(env, ip, { op: 'pop', cfg }); if (!rl.ok) return rate429(rl.why ?? 'rate-limited', rl.retryAfter, { reason: 'rate-limit' });
      if (runtime.gov?.state === 'frozen') return jh({ error: 'quota-frozen', resetAt: runtime.gov?.resetAt ?? 0 }, 429, { 'retry-after': '600' });
      return jh({ nonce: await issueNonce(env, 60), ttl: 60 });
    }
    // Revoke device: signed by the wallet (RevokeDevice, with the same single-use nonce, origin binding and time window as login); can only revoke devices under your own address.
    // The Worker cannot synchronously close connections scattered across room objects: room objects check the revocation list periodically during message activity (REVOKE_CHECK_SEC, default 30 s) and close them
    if (mode !== 'private' && url.pathname === '/auth/v2/revoke' && req.method === 'POST') {
      const cors = guard.corsFor(req.headers.get('origin'), originsOf(env)), ip = 'ip:' + (req.headers.get('cf-connecting-ip') ?? 'unknown'), cfg = limitsCfg(env);
      const h = (obj, status = 200, extra = {}) => new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json', ...cors, ...extra } });
      const blk = await limiter(env, ip, { op: 'blocked', cfg }); if (blk.blocked) return rate429('blocked', blk.retryAfter, { reason: 'blocked' });
      const rl = await limiter(env, ip, { op: 'login', cfg }); if (!rl.ok) return rate429(rl.why ?? 'rate-limited', rl.retryAfter, { reason: 'rate-limit' });
      const fail = async (status, why) => { await limiter(env, ip, { op: 'fail', cfg }); return h({ error: why }, status); };
      const text = await readBody(req, 2048); if (text === null) return fail(413, 'too-large');
      let body; try { body = JSON.parse(text); } catch { return fail(400, 'bad-json'); }
      const allow = mode === 'allowlist' ? auth.parseAllowlist(env.RELAY_ALLOWLIST) : null;
      const r = await guard.verifyLoginStrict({ body, node: nodeOf(env, url), originHeader: req.headers.get('origin'), allowedOrigins: originsOf(env), allowNoOrigin: env.ALLOW_NO_ORIGIN === '1', kind: 'revoke',
        nonceStore: { consume: async (n) => (await nonceCall(env, n, { op: 'consume' })).ok } });
      if (!r.ok) return fail(r.status, r.why);
      if (allow && !allow.has(r.address.toLowerCase())) return fail(403, 'not-allowed');
      await limiter(env, ip, { op: 'ok', cfg });
      const dh = await guard.deviceHash(r.device);
      await revokeCall(env, r.address, { op: 'add', dh, ttl: num(env.REVOKE_TTL_SEC, 604800) });
      return h({ ok: true, revoked: dh, closed: 0, lazy: true });
    }
    if (mode !== 'private' && url.pathname === '/auth/v2/login' && req.method === 'POST') {
      const cors = guard.corsFor(req.headers.get('origin'), originsOf(env)), ip = 'ip:' + (req.headers.get('cf-connecting-ip') ?? 'unknown'), cfg = limitsCfg(env);
      const h = (obj, status = 200, extra = {}) => new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json', ...cors, ...extra } });
      const blk = await limiter(env, ip, { op: 'blocked', cfg }); if (blk.blocked) return rate429('blocked', blk.retryAfter, { reason: 'blocked' });
      const rl = await limiter(env, ip, { op: 'login', cfg }); if (!rl.ok) return rate429(rl.why ?? 'rate-limited', rl.retryAfter, { reason: 'rate-limit' });
      const fail = async (status, why) => { await limiter(env, ip, { op: 'fail', cfg }); return h({ error: why }, status); };
      const text = await readBody(req, 2048); if (text === null) return fail(413, 'too-large');
      let body; try { body = JSON.parse(text); } catch { return fail(400, 'bad-json'); }
      const allow = mode === 'allowlist' ? auth.parseAllowlist(env.RELAY_ALLOWLIST) : null;
      const r = await guard.verifyLoginStrict({ body, node: nodeOf(env, url), originHeader: req.headers.get('origin'), allowedOrigins: originsOf(env), allowNoOrigin: env.ALLOW_NO_ORIGIN === '1', requireDevice: env.REQUIRE_POP === '1',
        nonceStore: { consume: async (n) => (await nonceCall(env, n, { op: 'consume' })).ok } });
      if (!r.ok) return fail(r.status, r.why);
      if (allow && !allow.has(r.address.toLowerCase())) return fail(403, 'not-allowed');
      if (r.device && (await revokeCall(env, r.address, { op: 'check', dhs: [await guard.deviceHash(r.device)] })).revoked.length) return h({ error: 'device-revoked' }, 403);
      await limiter(env, ip, { op: 'ok', cfg });
      const ttl = num(env.SESSION_TTL_SEC, 900);
      const tok = r.device ? await guard.issuePopToken(secret, { address: r.address, devicePub: r.device, ttlSec: ttl }) : await auth.issueToken(secret, r.address, { ttlSec: ttl });
      return h({ token: tok, exp: Math.floor(Date.now() / 1000) + ttl, address: r.address, bound: !!r.device });
    }

    // Health check: used by the app when adding an endpoint to confirm "this is our relay" and learn which auth to use. Returns no secrets.
    if (url.pathname === '/') return json({ app: 'pmc-relay', v: 1, configured: !!secret && secret.length >= 16, impl: 'worker', mode, dir: dirOn(env), turn: turnOn(env), login2: mode !== 'private', loginDelegation: mode !== 'private', loginV1: mode !== 'private' && env.DISABLE_LOGIN_V1 === '0', pop: mode !== 'private', requirePop: mode !== 'private' && env.REQUIRE_POP === '1', revoke: mode !== 'private', inbox: !!env.INBOX, hub: !!env.INBOX });

    // §10.2: public probe endpoint, used by clients every 30 minutes to tell whether the node is exhausted. It bypasses DOs,
    // only reads Admission's quotaState; tight/exhausted returns 429 + reason.
    if (url.pathname === '/_probe' && req.method === 'GET') {
      if (!env.ADMISSION) return json({ error: 'admission-unavailable' }, 503);
      const st = await (await admissionStub(env).fetch('https://admission/', { method: 'POST', body: JSON.stringify({ op: 'state' }) })).json();
      if (st?.quotaState === 'exhausted') return quota429('node-exhausted', Date.now() + Math.max(1, Number(st?.secondsUntilMidnight ?? 600)) * 1000);
      if (st?.quotaState === 'tight') return quota429('node-tight', Date.now() + Math.max(1, Number(st?.secondsUntilMidnight ?? 600)) * 1000);
      return new Response(null, { status: 204 });
    }

    // CH-OFF-12: clears the "peer blocked" state for federated delivery. Owner or admin (nodeAdminAuth).
    // Each Inbox DO remembers its own blocked peers and there is no Inbox list to notify them one by one; so here only Admission (the ledger)
    // records the "reset time"; the next time an Inbox hits a blocked peer it asks and clears blocks set before that time.
    // So this takes effect at the latest on the next send to that peer, plus up to 30 s; it is not immediate.
    if (url.pathname === '/_fed/reset' && req.method === 'POST') {
      const cors = inboxCors(req, env);
      const h = (obj, status = 200, extra = {}) => new Response(JSON.stringify(obj), {
        status, headers: { 'content-type': 'application/json', ...cors, ...extra },
      });
      if (!env.ADMISSION) return h({ error: 'admission-unavailable' }, 503);
      const text = await readBody(req, 1024);
      if (text === null) return h({ error: 'too-large' }, 413);
      const auth = await nodeAdminAuth(env, req, url, text, secret);
      if (!auth.ok) {
        const extra = auth.retryAfter ? { 'retry-after': String(auth.retryAfter) } : {};
        return h(auth.status === 429 ? { error: auth.why ?? 'rate-limited', code: auth.why ?? 'rate-limited', reason: 'rate-limit', retryAfter: Number(auth.retryAfter) || 60 } : { error: auth.why ?? 'unauthorized' }, auth.status ?? 401, extra);
      }
      const r = await (await admissionStub(env).fetch('https://admission/', {
        method: 'POST', body: JSON.stringify({ op: 'fed-reset' }),
      })).json();
      return h({ ...r, fedOut: env.FED_OUT === '1' }, r?.ok ? 200 : 500);
    }
    // §25.1: owner-only node status, requires session + PoP. Returns quotaState, today's estimated usage,
    // fedStatus, claimed, the admin count and the build hash.
    if (url.pathname === '/_status' && req.method === 'GET') {
      const cors = inboxCors(req, env);
      const h = (obj, status = 200, extra = {}) => new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json', ...cors, ...extra } });
      const text = ''; // GET has no body
      const auth = await nodeAdminAuth(env, req, url, text, secret);
      if (!auth.ok) {
        const extra = auth.retryAfter ? { 'retry-after': String(auth.retryAfter) } : {};
        return h(auth.status === 429 ? { error: auth.why ?? 'rate-limited', code: auth.why ?? 'rate-limited', reason: 'rate-limit', retryAfter: Number(auth.retryAfter) || 60 } : { error: auth.why ?? 'unauthorized' }, auth.status ?? 401, extra);
      }
      let claimed = false;
      let nodePub = null;
      if (env.NODE) {
        const st = await nodeCall(env, { op: 'state' });
        claimed = st?.claimed === true;
        nodePub = st?.nodePub ?? null;
      }
      let admissionState = null;
      if (env.ADMISSION) {
        admissionState = await (await admissionStub(env).fetch('https://admission/', { method: 'POST', body: JSON.stringify({ op: 'state' }) })).json();
      }
      let fedStatus = 'off';
      // `fedOut` means the code is available, not that cross-account delivery
      // works. Until an Inbox outbox actually records a delivery, report
      // `unknown`; only `ok`/`blocked` are evidence (§8.5).
      if (env.FED_OUT === '1') fedStatus = 'unknown';
      if (admissionState?.fedStatus && admissionState.fedStatus !== 'off') {
        fedStatus = admissionState.fedStatus;
      }
      return h({
        ok: true,
        quotaState: admissionState?.quotaState ?? 'unknown',
        today: admissionState?.today ?? { total: 0, byClass: {} },
        dailyBudget: admissionState?.dailyBudget ?? ADMISSION_DAILY_BUDGET,
        fedStatus,
        cpuTight: false,
        claimed,
        nodePub,
        admins: admissionState?.adminCount ?? 0,
        build: await nodeBuild(env),
        estimated: !!admissionState?.estimated,
        // opt-6.1 §6.7: the owner views quota in the app (70 / 90 / 95 against the caps, reset time, raw counts).
        governor: admissionState?.governor ?? null,
      });
    }

    if (mode !== 'private' && env.DISABLE_LOGIN_V1 === '0' && url.pathname === '/auth/challenge' && req.method === 'GET') {
      return json({ challenge: await auth.makeChallenge(secret, { ttlSec: num(env.CHALLENGE_TTL_SEC, 120) }), node: nodeOf(env, url), ttl: num(env.CHALLENGE_TTL_SEC, 120) });
    }
    if (mode !== 'private' && env.DISABLE_LOGIN_V1 === '0' && url.pathname === '/auth/login' && req.method === 'POST') {
      const ip = req.headers.get('cf-connecting-ip') ?? 'unknown';
      const rl = await limiter(env, 'ip:' + ip, { op: 'login', cfg: limitsCfg(env) });
      if (!rl.ok) return rate429(rl.why ?? 'rate-limited', rl.retryAfter, { reason: 'rate-limit' });
      const text = await readBody(req, 2048); if (text === null) return json({ error: 'too-large' }, 413);
      let body; try { body = JSON.parse(text); } catch { return json({ error: 'bad-json' }, 400); }
      const r = await auth.verifyLogin({ secret, node: nodeOf(env, url), body, allowlist: mode === 'allowlist' ? auth.parseAllowlist(env.RELAY_ALLOWLIST) : null, ttlSec: num(env.SESSION_TTL_SEC, 900) });
      return r.ok ? json({ token: r.token, exp: r.exp, address: r.address }) : json({ error: r.why }, r.status);
    }

    // TURN short-term credentials: CH-TX-03 prefers Bearer auth, keeps legacy ?k= fallback.
    if (url.pathname === '/turn-cred' && req.method === 'GET') {
      if (!turnOn(env)) return json({ error: 'turn-not-configured' }, 404);
      const authz = String(req.headers.get('authorization') ?? '');
      const bearer = authz.toLowerCase().startsWith('bearer ') ? authz.slice(7).trim() : '';
      const k = bearer || (url.searchParams.get('k') ?? '');
      let user = 'anon';
      if (mode === 'private') { if (!(await tokenOk(k, secret))) return json({ error: 'forbidden' }, 403); }
      else {
        const v = await auth.verifyToken(secret, k);
        if (!v.ok) return json({ error: v.why }, 401);
        if (mode === 'allowlist' && !auth.parseAllowlist(env.RELAY_ALLOWLIST).has(v.address)) return json({ error: 'not-allowed' }, 403);
        user = v.address;
      }
      const rl = await limiter(env, 'ip:' + (req.headers.get('cf-connecting-ip') ?? 'unknown'), { op: 'login', cfg: limitsCfg(env) });
      if (!rl.ok) return rate429(rl.why ?? 'rate-limited', rl.retryAfter, { reason: 'rate-limit' });
      return json(await turnCredentials({ secret: env.TURN_SECRET, urls: parseTurnUrls(env.TURN_URLS), user, ttlSec: num(env.TURN_TTL_SEC, 3600) }));
    }

    if (dirOn(env) && url.pathname.startsWith('/dir/')) {
      const hash = url.pathname.slice(5);
      if (!HASH_RE.test(hash)) return json({ error: 'bad-hash' }, 400);
      if (req.method === 'GET') {
        // SRV-02: unauthenticated GET can instantiate DIR DOs.
        const ip = req.headers.get('cf-connecting-ip') ?? 'unknown';
        const rl = await limiter(env, 'ip:' + ip, { op: 'pop', cfg: limitsCfg(env) });
        if (!rl.ok) return json({ error: rl.why }, 429, { 'retry-after': String(rl.retryAfter) });
        _admissionRecord(env, 'DIR');
        return env.DIR.get(env.DIR.idFromName('dir:' + hash)).fetch(new Request('https://dir/?op=get', { method: 'GET' }));
      }
      if (req.method === 'PUT') {
        const ip = req.headers.get('cf-connecting-ip') ?? 'unknown';
        const rl = await limiter(env, 'ip:' + ip, { op: 'put', cfg: limitsCfg(env) });
        if (!rl.ok) return rate429(rl.why ?? 'rate-limited', rl.retryAfter, { reason: 'rate-limit' });
        if (runtime.gov?.state === 'frozen') return json({ error: 'quota-frozen', resetAt: runtime.gov?.resetAt ?? 0 }, 429, { 'retry-after': '600' });
        const text = await readBody(req, DIR_MAX_BODY); if (text === null) return json({ error: 'too-large' }, 413);
        _admissionRecord(env, 'DIR'); return env.DIR.get(env.DIR.idFromName('dir:' + hash)).fetch(new Request('https://dir/?op=put&hash=' + hash, { method: 'POST', body: text }));
      }
      return json({ error: 'method' }, 405);
    }

    // Hub (P4.2): first exchange a single-use 30 s ticket, then upgrade the WebSocket; the session token never goes in the URL.
    if (env.INBOX && url.pathname === '/h/ticket') {
      const cors = inboxCors(req, env);
      const h = (obj, status = 200, extra = {}) => new Response(JSON.stringify(obj), {
        status, headers: { 'content-type': 'application/json', ...cors, ...extra },
      });
      const guarded = async (fn) => {
        try { return await fn(); } catch (e) {
          const msg = String(e?.message ?? e);
          const m = QUOTA.exec(msg);
          if (!m && !/free tier/i.test(msg)) throw e;
          const retryAt = nextUtcMidnight() + 10 * 60_000;
          const reason = m ? QUOTA_REASON[m[1].toLowerCase()] : 'do-unknown';
          const q = quota429(reason, retryAt);
          return new Response(q.body, { status: q.status, headers: { ...Object.fromEntries(q.headers), ...cors } });
        }
      };
      if (req.method !== 'POST') return h({ error: 'method' }, 405);
      if (!wsOriginOk(req, env)) return h({ error: 'origin-not-allowed' }, 403);
      if (runtime.gov?.state === 'frozen') return h({ error: 'quota-frozen', resetAt: runtime.gov?.resetAt ?? 0 }, 429, { 'retry-after': '600' });
      const text = await readBody(req, 1024);
      if (text === null) return h({ error: 'too-large' }, 413);
      let body; try { body = JSON.parse(text); } catch { return h({ error: 'bad-json' }, 400); }
      const inbox = body?.inbox;
      if (typeof inbox !== 'string' || !INBOX_ID_RE.test(inbox)) return h({ error: 'bad-inbox' }, 400);
      const auth = await mgmtAuth(env, req, url, text, secret);
      if (!auth.ok) {
        const extra = auth.retryAfter ? { 'retry-after': String(auth.retryAfter) } : {};
        return h(auth.status === 429 ? { error: auth.why ?? 'rate-limited', code: auth.why ?? 'rate-limited', reason: 'rate-limit', retryAfter: Number(auth.retryAfter) || 60 } : { error: auth.why ?? 'unauthorized' }, auth.status ?? 401, extra);
      }
      return guarded(async () => {
        const r = await inboxStub(env, inbox).fetch(`https://inbox/in/${inbox}/ticket`, {
          method: 'POST', body: JSON.stringify({ owner: auth.owner }),
        });
        return h(await r.json(), r.status);
      });
    }
    if (env.INBOX && url.pathname === '/h/ws') {
      if (req.method !== 'GET') return json({ error: 'method' }, 405);
      if ((req.headers.get('upgrade') ?? '').toLowerCase() !== 'websocket') return json({ error: 'upgrade-required' }, 426);
      if (!wsOriginOk(req, env)) return json({ error: 'origin-not-allowed' }, 403);
      const inbox = url.searchParams.get('i') ?? '';
      const ticket = url.searchParams.get('ticket') ?? '';
      if (!INBOX_ID_RE.test(inbox)) return json({ error: 'bad-inbox' }, 400);
      if (ticket.length > 100) return json({ error: 'bad-ticket' }, 400);
      // GRP-05: an unauthenticated ticket attempt still instantiates the Inbox DO.
      const ip = 'ip:' + (req.headers.get('cf-connecting-ip') ?? 'unknown');
      const rl = await limiter(env, ip, { op: 'connect', room: 'h:' + inbox, cfg: limitsCfg(env) });
      if (!rl.ok) return json({ error: rl.why }, 429, { 'retry-after': String(rl.retryAfter) });
      return inboxStub(env, inbox).fetch(
        new Request(`https://inbox/hub/ws?i=${inbox}&ticket=${encodeURIComponent(ticket)}`, req),
      );
    }

    // Inbox (P4.1): Drop only needs the X-Drop capability; caps/head are management calls and need
    // a bound-device session + PoP (§22.4). The Worker only sends the token hash into the DO.
    const inboxDrop = /^\/in\/([A-Za-z0-9_-]{22})$/.exec(url.pathname);
    const inboxCaps = /^\/in\/([A-Za-z0-9_-]{22})\/caps(?:\/([A-Za-z0-9_-]{8,64}))?$/.exec(url.pathname);
    const inboxHead = /^\/in\/([A-Za-z0-9_-]{22})\/head$/.exec(url.pathname);
    const inboxVerify = /^\/in\/([A-Za-z0-9_-]{22})\/verify$/.exec(url.pathname);
    if (env.INBOX && (inboxDrop || inboxCaps || inboxHead || inboxVerify)) {
      const inbox = (inboxDrop ?? inboxCaps ?? inboxHead ?? inboxVerify)[1];
      const cors = inboxCors(req, env);
      const h = (obj, status = 200, extra = {}) => new Response(JSON.stringify(obj), {
        status, headers: { 'content-type': 'application/json', ...cors, ...extra },
      });
      const guarded = async (fn) => {
        try { return await fn(); } catch (e) {
          const msg = String(e?.message ?? e);
          const m = QUOTA.exec(msg);
          if (!m && !/free tier/i.test(msg)) throw e;
          const retryAt = nextUtcMidnight() + 10 * 60_000;
          const reason = m ? QUOTA_REASON[m[1].toLowerCase()] : 'do-unknown';
          const q = quota429(reason, retryAt);
          return new Response(q.body, { status: q.status, headers: { ...Object.fromEntries(q.headers), ...cors } });
        }
      };
      const fail = (m) => {
        const extra = m.retryAfter ? { 'retry-after': String(m.retryAfter) } : {};
        return h(m.status === 429 ? { error: m.why ?? 'rate-limited', code: m.why ?? 'rate-limited' } : { error: m.why ?? 'unauthorized' }, m.status ?? 401, extra);
      };

      if (inboxDrop && req.method === 'DELETE') {
        const auth = await mgmtAuth(env, req, url, '', secret);
        if (!auth.ok) return fail(auth);
        return guarded(async () => {
          const r = await inboxStub(env, inbox).fetch(`https://inbox/in/${inbox}/destroy`, {
            method: 'POST', body: JSON.stringify({ op: 'destroy', owner: auth.owner }),
          });
          return h(await r.json(), r.status);
        });
      }

      if (inboxDrop) {
        if (req.method !== 'POST') return h({ error: 'method' }, 405);
        const ip = 'ip:' + (req.headers.get('cf-connecting-ip') ?? 'unknown');
        const rl = await limiter(env, ip, { op: 'drop', cfg: limitsCfg(env) });
        if (!rl.ok) return rate429(rl.why ?? 'rate-limited', rl.retryAfter, { reason: 'rate-limit' });
        // SRV-10: when node is frozen, reject new drops early (fail-closed for
        // non-essential writes). Account governor state is cached in runtime config.
        const govState = runtime.gov?.state;
        if (govState === 'frozen') {
          return h({ error: 'quota-frozen', resetAt: runtime.gov?.resetAt ?? 0 }, 429, { 'retry-after': '600' });
        }
        const token = req.headers.get('x-drop') ?? '';
        if (!INBOX_TOKEN_RE.test(token)) return h({ error: 'unauthorized' }, 401);
        const text = await readBody(req, INBOX_MAX_BODY);
        if (text === null) return h({ error: 'too-large' }, 413);
        let body; try { body = JSON.parse(text); } catch { return h({ error: 'bad-json' }, 400); }
        return guarded(async () => {
          const hash = await hashDropToken(token);
          const r = await inboxStub(env, inbox).fetch(`https://inbox/in/${inbox}/drop`, {
            method: 'POST',
            body: JSON.stringify({
              hash, id: body?.id, ts: body?.ts, ct: body?.ct, kind: body?.kind ?? 'msg',
              retry: body?.retry === true,
              ...(typeof body?.receipt === 'string' ? { receipt: body.receipt } : {}),
            }),
          });
          const out = await r.json();
          const extra = r.headers.get('retry-after') ? { 'retry-after': r.headers.get('retry-after') } : {};
          return h(out, r.status, extra);
        });
      }

      if (inboxCaps) {
        const capId = inboxCaps[2];
        const text = req.method === 'PUT' ? await readBody(req, 4096) : '';
        if (text === null) return h({ error: 'too-large' }, 413);
        const auth = await mgmtAuth(env, req, url, text, secret);
        if (!auth.ok) return fail(auth);
        if (req.method === 'PUT') {
          if (capId) return h({ error: 'method' }, 405);
          let body; try { body = JSON.parse(text); } catch { return h({ error: 'bad-json' }, 400); }
          return guarded(async () => {
            const r = await inboxStub(env, inbox).fetch(`https://inbox/in/${inbox}/caps`, {
              method: 'POST', body: JSON.stringify({ ...body, owner: auth.owner }),
            });
            const out = await r.json();
            return h(out, r.status);
          });
        }
        if (req.method === 'DELETE') {
          if (!capId) return h({ error: 'bad-cap-id' }, 400);
          return guarded(async () => {
            const r = await inboxStub(env, inbox).fetch(`https://inbox/in/${inbox}/caps/${capId}`, {
              method: 'POST', body: JSON.stringify({ op: 'revoke', owner: auth.owner }),
            });
            const out = await r.json();
            return h(out, r.status);
          });
        }
        return h({ error: 'method' }, 405);
      }

      if (inboxHead) {
        if (req.method !== 'GET') return h({ error: 'method' }, 405);
        const auth = await mgmtAuth(env, req, url, '', secret);
        if (!auth.ok) return fail(auth);
        return guarded(async () => {
          const r = await inboxStub(env, inbox).fetch(`https://inbox/in/${inbox}/head`, {
            method: 'POST', body: JSON.stringify({ op: 'head', owner: auth.owner }),
          });
          const out = await r.json();
          return h(out, r.status);
        });
      }
      // §9.2 #3: `PUT` issues a single-use nonce (the group DO fetches the nonce first),
      // and the group DO uses `X-Drop: <pushToken>` `POST {nonce}` to verify the token is registered.
      if (inboxVerify) {
        // SRV-02: unauthenticated and creates/writes Inbox DO state; rate-limit by IP.
        const ip = 'ip:' + (req.headers.get('cf-connecting-ip') ?? 'unknown');
        const rl = await limiter(env, ip, { op: 'login', cfg: limitsCfg(env) });
        if (!rl.ok) return h({ error: rl.why }, 429, { 'retry-after': String(rl.retryAfter) });
        return guarded(async () => {
          const out = req.method === 'PUT'
            ? await (await inboxStub(env, inbox).fetch(`https://inbox/in/${inbox}/verify`, { method: 'PUT' })).json()
            : await (await inboxStub(env, inbox).fetch(`https://inbox/in/${inbox}/verify`, {
                method: 'POST', body: await readBody(req, 4096),
                headers: { 'x-drop': req.headers.get('x-drop') ?? '' },
              })).json();
          return h(out, out.status ?? (out.ok ? 200 : 401));
        });
      }
      return h({ error: 'method' }, 405);
    }

    // Ciphertext log (§5): one Durable Object per room; HEAD returns status, /ws is the WebSocket.
    // This route is independent of RELAY_MODE: the room capability (auth first frame) is itself the authorization.
    const logWs = /^\/r\/([A-Za-z0-9_-]{16,64})\/ws$/.exec(url.pathname);
    const logHead = /^\/r\/([A-Za-z0-9_-]{16,64})$/.exec(url.pathname);
    if (env.LOG && (logWs || logHead)) {
      if (logWs && req.headers.get('Upgrade') !== 'websocket') return new Response('expected websocket', { status: 426 });
      if (logWs && !wsOriginOk(req, env)) return json({ error: 'origin-not-allowed' }, 403);
      if (logWs) {
        // GRP-05/SRV-02/SRV-09: pre-auth log connections consume DO resources; rate-limit by IP.
        const ip = 'ip:' + (req.headers.get('cf-connecting-ip') ?? 'unknown');
        const rl = await limiter(env, ip, { op: 'connect', room: (logWs ?? logHead)[1], cfg: limitsCfg(env) });
        if (!rl.ok) return json({ error: rl.why }, 429, { 'retry-after': String(rl.retryAfter) });
        // SRV-09: cap unauthenticated room creation attempts by IP.
        const create = url.searchParams.get('create') === '1';
        if (create) {
          const crl = await limiter(env, ip, { op: 'log-create', cfg: limitsCfg(env) });
          if (!crl.ok) return json({ error: crl.why }, 429, { 'retry-after': String(crl.retryAfter) });
        }
        // SRV-09: private nodes require the same node credential as /ws before
        // creating/using 1:1 log rooms. Room capability remains required in-do.
        // Fail closed when no usable token is configured, compare in constant
        // time, and accept the CH-TX-03 subprotocol/Bearer form as /ws does.
        if (mode === 'private') {
          const wsAuth = readWsAuth(req, url);
          if (!(await tokenOk(wsAuth.token, secret))) return json({ error: 'bad-relay-token' }, 401);
        }
      }
      if (logHead && req.method !== 'HEAD') return new Response('not found', { status: 404 });
      if (logHead) {
        const ip = 'ip:' + (req.headers.get('cf-connecting-ip') ?? 'unknown');
        const rl = await limiter(env, ip, { op: 'pop', cfg: limitsCfg(env) });
        if (!rl.ok) return json({ error: rl.why }, 429, { 'retry-after': String(rl.retryAfter) });
      }
      const room = (logWs ?? logHead)[1];
      _admissionRecord(env, 'LOG');
      return env.LOG.get(env.LOG.idFromName(room)).fetch(new Request(url, req));
    }

    // §9.3: foreground polling of warm groups is merged into one HTTP request, ≤ 100 gids per batch.
    // A gid is a 128-bit capability; the head seq only leaks activity volume; a single group still costs one DO HEAD each.
    // SRV-02: this is an unauthenticated fan-out path; rate-limit by IP and count
    // every Group DO lookup so admission/governance can see the load.
    if (env.GROUP && url.pathname === '/heads') {
      if (req.method !== 'POST') return json({ error: 'method' }, 405);
      const ip = 'ip:' + (req.headers.get('cf-connecting-ip') ?? 'unknown');
      const rl = await limiter(env, ip, { op: 'pop', cfg: limitsCfg(env) });
      if (!rl.ok) return json({ error: rl.why }, 429, { 'retry-after': String(rl.retryAfter) });
      const text = await readBody(req, HEAD_BATCH_BODY_MAX);
      if (text === null) return json({ error: 'too-large' }, 413);
      const parsed = parseHeadBatch(text);
      if (!parsed.ok) return json({ error: parsed.error }, parsed.error === 'too-many' ? 413 : 400);
      const heads = {};
      await Promise.all(parsed.gids.map(async (gid) => {
        _admissionRecord(env, 'GROUP');
        const r = await env.GROUP.get(env.GROUP.idFromName(gid)).fetch(`https://group/g/${gid}`, { method: 'HEAD' });
        // Both missing and deleted groups return null so the client can distinguish "not created" from "seq 0".
        heads[gid] = r.status === 200 ? Number(r.headers.get('x-group-seq-head') ?? 0) : null;
      }));
      return json({ heads });
    }

    // Groups (P3): create, admin actions, HEAD and WebSocket. Independent of RELAY_MODE:
    // the invite ticket is itself the authorization; the node only relays ciphertext and routes.
    const groupWs = /^\/g\/([A-Za-z0-9_-]{22})\/ws$/.exec(url.pathname);
    const groupHead = /^\/g\/([A-Za-z0-9_-]{22})$/.exec(url.pathname);
    const groupAdmin = /^\/g\/([A-Za-z0-9_-]{22})\/admin$/.exec(url.pathname);
    const groupSub = /^\/g\/([A-Za-z0-9_-]{22})\/sub$/.exec(url.pathname);
    const groupPost = /^\/g\/([A-Za-z0-9_-]{22})\/post$/.exec(url.pathname);
    const groupLog = /^\/g\/([A-Za-z0-9_-]{22})\/log$/.exec(url.pathname);
    if (env.GROUP && (groupWs || groupHead || groupAdmin || groupSub || groupPost || groupLog)) {
      const gid = (groupWs ?? groupHead ?? groupAdmin ?? groupSub ?? groupPost ?? groupLog)[1];
      const stubUrl = 'https://group' + url.pathname;
      const ip = 'ip:' + (req.headers.get('cf-connecting-ip') ?? 'unknown');
      if (groupAdmin) {
        if (req.method !== 'POST') return json({ error: 'method' }, 405);
        // SRV-02: unauthenticated POST instantiates a Group DO and runs signature work.
        const rl = await limiter(env, ip, { op: 'pop', cfg: limitsCfg(env) });
        if (!rl.ok) return json({ error: rl.why }, 429, { 'retry-after': String(rl.retryAfter) });
        const text = await readBody(req, GROUP_ADMIN_BODY_MAX);
        if (text === null) return json({ error: 'too-large' }, 413);
        _admissionRecord(env, 'GROUP');
        return env.GROUP.get(env.GROUP.idFromName(gid)).fetch(new Request(stubUrl, { method: 'POST', body: text }));
      }
      // §9.4 stateless app/commit send: the DO verifies the member signature.
      if (groupPost) {
        if (req.method !== 'POST') return json({ error: 'method' }, 405);
        // SRV-02: unauthenticated POST instantiates a Group DO and runs signature work.
        const rl = await limiter(env, ip, { op: 'pop', cfg: limitsCfg(env) });
        if (!rl.ok) return json({ error: rl.why }, 429, { 'retry-after': String(rl.retryAfter) });
        const text = await readBody(req, GROUP_POST_BODY_MAX);
        if (text === null) return json({ error: 'too-large' }, 413);
        _admissionRecord(env, 'GROUP');
        return env.GROUP.get(env.GROUP.idFromName(gid)).fetch(new Request(stubUrl, { method: 'POST', body: text }));
      }
      if (groupSub) {
        if (req.method !== 'PUT' && req.method !== 'DELETE') return json({ error: 'method' }, 405);
        const text = await readBody(req, 4096);
        if (text === null) return json({ error: 'too-large' }, 413);
        // SRV-02: unauthenticated sub endpoints can create/modify DO state.
        const rl = await limiter(env, ip, { op: 'login', cfg: limitsCfg(env) });
        if (!rl.ok) return json({ error: rl.why }, 429, { 'retry-after': String(rl.retryAfter) });
        _admissionRecord(env, 'GROUP');
        return env.GROUP.get(env.GROUP.idFromName(gid)).fetch(new Request(stubUrl, { method: req.method, body: text }));
      }
      if (groupHead) {
        if (req.method !== 'HEAD') return json({ error: 'method' }, 405);
        // SRV-02: unauthenticated HEAD can instantiate DO and leak activity shape.
        const rl = await limiter(env, ip, { op: 'pop', cfg: limitsCfg(env) });
        if (!rl.ok) return json({ error: rl.why }, 429, { 'retry-after': String(rl.retryAfter) });
        _admissionRecord(env, 'GROUP');
        return env.GROUP.get(env.GROUP.idFromName(gid)).fetch(new Request(stubUrl, { method: 'HEAD' }));
      }
      // §9.2 catch-up: the Worker only checks the query shape and that X-Sig is present; the signature is verified by the
      // Group DO holding the tag binding (as with /post, the free Worker is spared expensive P-256 work).
      if (groupLog) {
        if (req.method !== 'GET') return json({ error: 'method' }, 405);
        const afterText = url.searchParams.get('after') ?? '';
        if (!/^\d+$/.test(afterText) || !Number.isSafeInteger(Number(afterText))) {
          return json({ error: 'bad-after' }, 400);
        }
        const sig = req.headers.get('x-sig') ?? '';
        if (sig.length === 0 || sig.length > 512) return json({ error: 'bad-sig-header' }, 400);
        const rl = await limiter(env, ip, { op: 'pop', cfg: limitsCfg(env) });
        if (!rl.ok) return json({ error: rl.why }, 429, { 'retry-after': String(rl.retryAfter) });
        _admissionRecord(env, 'GROUP');
        return env.GROUP.get(env.GROUP.idFromName(gid)).fetch(new Request(stubUrl + '?after=' + afterText, {
          method: 'GET', headers: { 'x-sig': sig },
        }));
      }
      if (groupWs) {
        if (req.headers.get('Upgrade') !== 'websocket') return new Response('expected websocket', { status: 426 });
        if (!wsOriginOk(req, env)) return json({ error: 'origin-not-allowed' }, 403);
        // GRP-05: pre-auth group WS upgrade can occupy group sockets; rate-limit.
        const rl = await limiter(env, ip, { op: 'connect', room: gid, cfg: limitsCfg(env) });
        if (!rl.ok) return json({ error: rl.why }, 429, { 'retry-after': String(rl.retryAfter) });
        _admissionRecord(env, 'GROUP');
        return env.GROUP.get(env.GROUP.idFromName(gid)).fetch(new Request(stubUrl, req));
      }
      _admissionRecord(env, 'GROUP');
      return env.GROUP.get(env.GROUP.idFromName(gid)).fetch(new Request(stubUrl, req));
    }

    // Group voice meetings (docs/chat/p2p-chat-voice-room-plan.md §5, §6): one GroupVoice DO per group. Enabled only when both VOICE and GROUP
    // bindings exist (old deployments have no VOICE, so this whole section is skipped). Admission (member signature) happens in the DO; here we only gate origin and rate.
    // Note: this path only forwards /voice. The group DO's internal /voice-member query is not on any Worker route and cannot be reached from outside.
    const voiceRoute = /^\/g\/([A-Za-z0-9_-]{22})\/voice$/.exec(url.pathname);
    if (env.VOICE && env.GROUP && voiceRoute) {
      if (req.headers.get('Upgrade') !== 'websocket') return new Response('expected websocket', { status: 426 });
      if (!wsOriginOk(req, env)) return json({ error: 'origin-not-allowed' }, 403);
      const gid = voiceRoute[1];
      const ip = 'ip:' + (req.headers.get('cf-connecting-ip') ?? 'unknown');
      // Per-IP rate limit: anyone can open a WebSocket to any gid, so it must be gated (same limiter as groupWs).
      const rl = await limiter(env, ip, { op: 'connect', room: gid, cfg: limitsCfg(env) });
      if (!rl.ok) return json({ error: rl.why }, 429, { 'retry-after': String(rl.retryAfter) });
      _admissionRecord(env, 'VOICE');
      return env.VOICE.get(env.VOICE.idFromName(gid)).fetch(new Request('https://voice' + url.pathname, req));
    }

    // Create group (P3 §2.3): verify the owner's P-256 signature first, then authorize per GROUP_MODE.
    // Defaults to owner-only, and fails closed (503) when GROUP_CREATE_KEY is unset.
    // CH-SRV-03/U-1: private mode may reuse RELAY_TOKEN as group create key when
    // GROUP_CREATE_KEY is not configured, because token holders already control the node.
    if (env.GROUP && url.pathname === '/g' && req.method === 'POST') {
      const groupMode = env.GROUP_MODE ?? 'owner-only';
      // opt-6.1 §13.6: one-click-deployed nodes have no GROUP_CREATE_KEY. In private mode RELAY_TOKEN is anyway only in
      // the owner's hands (and those they trust) and can use the whole node, so using it as the group-create key does not widen permissions;
      // in open/allowlist mode RELAY_TOKEN is a server secret and cannot serve as the group-create key; GROUP_CREATE_KEY is still required.
      const createKey = env.GROUP_CREATE_KEY && env.GROUP_CREATE_KEY.length >= 16
        ? env.GROUP_CREATE_KEY
        : (mode === 'private' ? secret : undefined);
      // Owner authorization (2026-12-06): when the node has OWNER_PUBKEY set, a signature by the owner key can authorize group creation,
      // no shared group-create key needed. 'owner' mode accepts only this; the legacy 'owner-only' accepts both, so existing nodes keep working.
      const nodeOwnerPub = typeof env.OWNER_PUBKEY === 'string' ? env.OWNER_PUBKEY : '';
      if (groupMode === 'owner-only' && !createKey && !nodeOwnerPub) {
        return json({ error: 'create-disabled' }, 503);
      }
      if (groupMode === 'owner' && !nodeOwnerPub) {
        return json({ error: 'create-disabled' }, 503);
      }
      const ip = req.headers.get('cf-connecting-ip') ?? 'unknown';
      const rl = await limiter(env, 'ip:' + ip, { op: 'login', cfg: limitsCfg(env) });
      if (!rl.ok) return rate429(rl.why ?? 'rate-limited', rl.retryAfter, { reason: 'rate-limit' });
      const text = await readBody(req, GROUP_CREATE_BODY_MAX);
      if (text === null) return json({ error: 'too-large' }, 413);
      let body; try { body = JSON.parse(text); } catch { return json({ error: 'bad-json' }, 400); }
      const v = await guard.verifyGroupCreate({
        gid: body?.gid, ownerPub: body?.ownerPub, sig: body?.sig,
      });
      if (!v.ok) return json({ error: v.why }, 400);
      const ownerOk = nodeOwnerPub !== '' && await verifyGroupOwnerAuth({
        nodeOwnerPub, host: url.host, gid: body.gid, ownerPub: body.ownerPub, auth: body.ownerAuth,
        nowSec: Math.floor(Date.now() / 1000),
      });
      if (groupMode === 'owner') {
        if (!ownerOk) return json({ error: 'bad-owner-auth' }, 403);
      } else if (groupMode === 'owner-only') {
        if (!ownerOk && !(createKey && await tokenOk(body.key ?? '', createKey))) {
          return json({ error: 'bad-create-key' }, 403);
        }
      } else if (groupMode === 'allowlist') {
        const allowed = new Set(String(env.GROUP_ALLOWLIST ?? '').split(/[\s,]+/).filter(Boolean));
        if (!allowed.has(body.ownerPub)) return json({ error: 'not-allowed' }, 403);
      } else if (groupMode === 'open') {
        const q = await limiter(env, 'ip:' + ip, { op: 'put', cfg: limitsCfg(env) });
        if (!q.ok) return rate429(q.why ?? 'rate-limited', q.retryAfter, { reason: 'rate-limit' });
      } else {
        return json({ error: 'create-disabled' }, 503);
      }
      _admissionRecord(env, 'GROUP');
      const r = await env.GROUP.get(env.GROUP.idFromName(body.gid))
        .fetch('https://group/g/' + body.gid + '/create', {
          method: 'POST', body: JSON.stringify({ gid: body.gid, ownerPub: body.ownerPub }),
        });
      const out = await r.json();
      if (!r.ok) return json(out, r.status);
      return json(
        { ok: true, gid: body.gid, ...(out.created ? {} : { idempotent: true }) },
        out.created ? 201 : 200,
      );
    }

    if (url.pathname === '/ws') {
      if (req.headers.get('Upgrade') !== 'websocket') return new Response('expected websocket', { status: 426 });
      if (!wsOriginOk(req, env)) return new Response('origin-not-allowed', { status: 403 });
      const room = url.searchParams.get('room') ?? '';
      const client = url.searchParams.get('c') ?? '';
      if (!TAG_RE.test(room) || !TAG_RE.test(client)) return new Response('bad request', { status: 400 });
      // CH-TX-03: prefer Sec-WebSocket-Protocol/Bearer auth; keep legacy ?k= fallback.
      const wsAuth = readWsAuth(req, url);
      const k = wsAuth.token;
      let popInfo = null;
      const fwd = new URL(req.url); for (const x of ['k', 'pub', 'pn', 'ps']) fwd.searchParams.delete(x);
      if (wsAuth.tokenProto) fwd.searchParams.set('_wsproto', wsAuth.tokenProto);
      if (mode === 'private') {
        if (!(await tokenOk(k, secret))) return new Response('forbidden', { status: 403 });
      } else {
        let v;
        if (guard.isPopToken(k)) {
          // Bound-device token: must include "the device private key's signature over a single-use challenge". A stolen token alone is useless; the challenge is consumed only after the proof passes
          const ip = 'ip:' + (req.headers.get('cf-connecting-ip') ?? 'unknown'), cfg = limitsCfg(env);
          const blk = await limiter(env, ip, { op: 'blocked', cfg });
          if (blk.blocked) return rate429('blocked', blk.retryAfter, { reason: 'blocked' });
          const pn = wsAuth.pop.pn || url.searchParams.get('pn') || '';
          v = await guard.verifyPopToken(secret, k, { devicePub: wsAuth.pop.pub || url.searchParams.get('pub') || '', challenge: pn, sig: wsAuth.pop.ps || url.searchParams.get('ps') || '' });
          if (!v.ok || !(await nonceCall(env, pn, { op: 'consume' })).ok) { await limiter(env, ip, { op: 'fail', cfg }); return new Response('unauthorized', { status: 401 }); }
          if ((await revokeCall(env, v.address, { op: 'check', dhs: [v.dh] })).revoked.length) return new Response('unauthorized', { status: 401 });      // device already revoked
          await limiter(env, ip, { op: 'ok', cfg }); popInfo = { dh: v.dh, addr: v.address };
        } else {
          if (env.REQUIRE_POP === '1') return new Response('unauthorized', { status: 401 });   // node requires proof of possession: bearer tokens are always rejected
          v = await auth.verifyToken(secret, k);
          if (!v.ok) return new Response('unauthorized', { status: 401 });
        }
        if (mode === 'allowlist' && !auth.parseAllowlist(env.RELAY_ALLOWLIST).has(v.address)) return new Response('forbidden', { status: 403 });
        const q = await limiter(env, 'addr:' + v.address, { op: 'connect', room, cfg: limitsCfg(env) });
        if (!q.ok) return rate429(q.why ?? 'rate-limited', q.retryAfter, { reason: 'connect-limit' });
        const f = frameCfg(env); fwd.searchParams.set('burst', String(f.burst)); fwd.searchParams.set('persec', String(f.perSec)); fwd.searchParams.set('ff', String(f.firstFrameSec));
      }
      if (popInfo) { fwd.searchParams.set('dh', popInfo.dh); fwd.searchParams.set('addr', popInfo.addr); }
      _admissionRecord(env, 'ROOM');
      return env.ROOM.get(env.ROOM.idFromName(room)).fetch(new Request(fwd, req));
    }
    return new Response('not found', { status: 404 });
  },
};

// One object per address (or IP) holding sliding-window counters; kept in memory, counters reset when the object is reclaimed (acceptable for rate limiting)
export class Limiter extends DurableObject {
  limits = null; fails = null;
  async fetch(req) {
    const { op, room, cfg } = await req.json();
    this.limits ??= new Limits(cfg);
    if (op === 'pop') return json(this.limits.checkPop());
    if (op === 'log-create') return json(this.limits.checkLogCreate());
    if (op === 'blocked' || op === 'fail' || op === 'ok') {                          // login failure backoff (keyed by source IP, in the same object as rate limiting)
      this.fails ??= new guard.FailureTracker(cfg.authFail);
      if (op === 'blocked') return json(this.fails.blocked('k'));
      if (op === 'fail') this.fails.fail('k'); else this.fails.ok('k');
      return json({ ok: true });
    }
    const r = op === 'connect' ? this.limits.checkConnect(room) : op === 'login' ? this.limits.checkLogin() : op === 'drop' ? this.limits.checkDrop() : this.limits.checkPut();
    return json(r);
  }
}

// Device revocation list (one object per address, persistent storage): add inserts, check returns the revoked (and unexpired) device hashes among them
export class Revoke extends DurableObject {
  async fetch(req) {
    const { op, dh, dhs, ttl } = await req.json(), now = Math.floor(Date.now() / 1000);
    if (op === 'add') { await this.ctx.storage.put('r:' + dh, now + ttl); return json({ ok: true }); }
    const out = [];
    for (const d of dhs ?? []) {
      const e = await this.ctx.storage.get('r:' + d);
      if (e === undefined) continue;
      if (e <= now) { await this.ctx.storage.delete('r:' + d); continue; }
      out.push(d);
    }
    return json({ revoked: out });
  }
}

// Sharded single-use nonce object: issue writes, consume reads and deletes (read + delete cannot be interleaved by another request inside the input gate, so a nonce can be consumed only once)
export class Nonce extends DurableObject {
  async fetch(req) {
    const { op, nonce, ttl, prefix = 'n:' } = await req.json(), now = Math.floor(Date.now() / 1000);
    // The prefix separates "login challenge n:", "claim c:" and "management PoP m:"; nonces from different protocols must not consume each other.
    const p = prefix === 'c:' ? 'c:' : 'n:';
    const k = p + nonce;
    if (op === 'issue') {
      for (const [kk, exp] of await this.ctx.storage.list({ prefix: p, limit: 20 })) if (exp <= now) await this.ctx.storage.delete(kk);   // also clean up expired ones while here
      await this.ctx.storage.put(k, now + ttl); return json({ ok: true });
    }
    // Management-call PoP nonces are not issued by the node: claim only guarantees the same nonce does not appear twice within 120 s.
    // The `m:` prefix separates them from login challenges' `n:`, so nobody can pre-claim a public login challenge to cause a denial.
    if (op === 'claim') {
      if (typeof nonce !== 'string' || nonce.length < 16 || nonce.length > 64) return json({ ok: false });
      for (const [kk, exp] of await this.ctx.storage.list({ prefix: 'm:', limit: 20 })) if (exp <= now) await this.ctx.storage.delete(kk);
      const mk = 'm:' + nonce;
      if ((await this.ctx.storage.get(mk)) !== undefined) return json({ ok: false });
      await this.ctx.storage.put(mk, now + (ttl ?? 120));
      return json({ ok: true });
    }
    const exp = await this.ctx.storage.get(k);
    if (exp === undefined) return json({ ok: false });
    await this.ctx.storage.delete(k);
    return json({ ok: exp > now });
  }
}

// Directory carrier: one object per address hash, holding the latest signed delivery record. The node only verifies and stores it, never interprets the content.
export class Dir extends DurableObject {
  async fetch(req) {
    const u = new URL(req.url), op = u.searchParams.get('op'), now = Math.floor(Date.now() / 1000);
    let cur = await this.ctx.storage.get('rec');
    if (cur && cur.expiry <= now) { await this.ctx.storage.delete('rec'); cur = undefined; }
    if (op === 'get') return cur ? json(cur.rec) : json({ error: 'not-found' }, 404);
    const cfg = await readRuntimeConfig(this.env);
    const allow = cfg.mode === 'allowlist'
      ? new Set(cfg.allowlist.map((a) => String(a).toLowerCase())) : null;
    const v = await validatePut({ hash: u.searchParams.get('hash'), bodyText: await req.text(), existing: cur?.rec, now,
      allowInsecure: this.env.DIR_ALLOW_INSECURE === '1', allowlist: allow });
    if (!v.ok) return json({ error: v.why }, v.status);
    await this.ctx.storage.put('rec', { rec: v.record, expiry: v.expiry });
    return json({ ok: true, version: v.version });
  }
}

// Node identity: a single object (idFromName('node')) holds nodeKey and claim state; once generated the key never rotates,
// otherwise every peer's pinned nodePub would break (§8.2).
export class Node extends DurableObject {
  #state;
  #ready;
  #peers = null;
  #peerOrigin = null;

  constructor(ctx, env) {
    super(ctx, env);
    this.#state = new NodeState({ sql: doSql(this.ctx) });
    this.#ready = this.ctx.blockConcurrencyWhile(() => this.#state.init());
  }

  // Peer allowlist (§8.2): a node has only one owner, so it lives in the NODE DO rather than in each Inbox.
  #book(selfOrigin) {
    const origin = selfOrigin ?? this.env.PUBLIC_URL;
    if (!this.#peers || this.#peerOrigin !== origin) {
      this.#peers = new PeerBook({
        sql: doSql(this.ctx),
        selfOrigin: origin,
        allowedHosts: fedHosts(this.env),
      });
      this.#peerOrigin = origin;
    }
    return this.#peers;
  }

  async fetch(req) {
    if (req.method !== 'POST') return json({ error: 'method' }, 405);
    let body; try { body = await req.json(); } catch { return json({ error: 'bad-json' }, 400); }
    await this.#ready;

    if (body?.op === 'state') {
      return json({
        ok: true, claimed: this.#state.claimed, nodePub: this.#state.nodePub,
        // Only for internal Worker use (ownerPopAuth); neither /_meta nor /_status returns it.
        ownerPub: this.#state.ownerPub,
        createdAt: this.#state.createdAt,
      });
    }
    if (body?.op === 'meta') {
      try {
        return json(await this.#state.meta({
          host: body.host, ver: body.ver, build: body.build, features: body.features,
        }));
      } catch (e) {
        return json({ error: String(e?.message ?? e) }, 500);
      }
    }
    if (body?.op === 'claim') {
      try {
        const r = await this.#state.claim({
          ownerPub: body.ownerPub, host: body.host, nonce: body.nonce, ts: body.ts, sig: body.sig,
        });
        return json(r, r.status ?? (r.ok ? 200 : 401));
      } catch (e) {
        return json({ error: String(e?.message ?? e) }, 500);
      }
    }

    if (body?.op === 'peer') {
      const book = this.#book(body.selfOrigin);
      const args = { url: body.url, id: body.id, kind: body.kind ?? 'inbox' };
      return json({ ok: true, has: book.has(args), peer: book.get(args) });
    }
    if (body?.op === 'peers-put') {
      const book = this.#book(body.selfOrigin);
      const r = await book.put({
        url: body.url, id: body.id, kind: body.kind ?? 'inbox',
        nodePub: body.nodePub, src: body.src ?? 'caps',
      });
      if (!r.ok) return json({ error: r.why }, /-limit$/.test(r.why) ? 409 : 400);
      return json({ ok: true, peer: r.peer });
    }
    if (body?.op === 'peers-list') {
      return json({ ok: true, peers: this.#book(body.selfOrigin).list() });
    }
    if (body?.op === 'peers-remove') {
      const removed = this.#book(body.selfOrigin).remove({
        url: body.url, id: body.id, kind: body.kind ?? 'inbox',
      });
      return json({ ok: true, removed });
    }
    return json({ error: 'bad-op' }, 400);
  }
}

// §10.3 / §25.1: the single Admission DO object (idFromName('admission')) holds per-class daily
// DO call counts, quotaState, fedStatus and admin keys. The Worker writes only on flush,
// while reads are queried synchronously in /_probe and /_status.
export class AdmissionDO extends DurableObject {
  #admission;

  constructor(ctx, env) {
    super(ctx, env);
    const t = parseQuotaT(env.QUOTA_T);
    this.#admission = new Admission({ sql: doSql(this.ctx), t, reservePct: parseReservePct(env.QUOTA_RESERVE_PCT, t) });
  }

  async fetch(req) {
    if (req.method !== 'POST') return json({ error: 'method' }, 405);
    let body; try { body = await req.json(); } catch { return json({ error: 'bad-json' }, 400); }
    if (body?.op === 'add') return json(this.#admission.add({ class: body.class, n: body.n }));
    if (body?.op === 'state') return json(this.#admission.state());
    // opt-6.1 §6.3: Ledger interface. governor is read-only; observe records platform quota exceptions seen by the front door.
    if (body?.op === 'governor') return json(this.#admission.governor());
    if (body?.op === 'observe') return json(this.#admission.observe({ dim: body.dim }));
    if (body?.op === 'set-fed-status') return json(this.#admission.setFedStatus(body.value));
    if (body?.op === 'fed-reset') return json(this.#admission.resetFed());
    if (body?.op === 'fed-reset-at') return json(this.#admission.fedResetAt());
    if (body?.op === 'admins-put') return json(this.#admission.putAdmin({ pub: body.pub }));
    if (body?.op === 'admins-remove') return json(this.#admission.removeAdmin({ pub: body.pub }));
    if (body?.op === 'admins-list') return json(this.#admission.listAdmins());
    if (body?.op === 'config-get') {
      const config = this.#admission.getNodeConfig();
      // The same call returns governance state: the front door and Group DO already read the config, so no extra DO round trip is needed.
      return json({ ok: true, config, gov: this.#admission.governor() });
    }
    if (body?.op === 'config-set') {
      const r = this.#admission.setNodeConfig(body?.config, body?.base);
      return json({ ...r, ...(r.config ? { config: r.config } : { error: r.why }) }, r.ok ? 200 : 400);
    }
    if (body?.op === 'prune') return json(this.#admission.prune());
    return json({ error: 'bad-op' }, 400);
  }
}

// §7.1, §7.9: guest admission. The single GUESTS DO object (idFromName('guests')) holds:
//  ① redeemed guest records (GuestStore.redeem, 201/409/401/400, §7.9);
//  ② allowlisted guest device public keys (PUT / DELETE /guests, §7.1 allowlist mode).
// The node recognizes device public keys only (not addresses, opt-4 §12 #5).
export class GuestDO extends DurableObject {
  #store;
  #sql;
  #node;
  #ownerPubs;

  constructor(ctx, env) {
    super(ctx, env);
    const sql = doSql(this.ctx);
    this.#sql = sql;
    // CH-SRV-02: the table exists from construction on, so a list/remove before any put never hits a missing table.
    try { sql.all(`CREATE TABLE IF NOT EXISTS guest_allowlist (pub TEXT PRIMARY KEY, addedAt INTEGER NOT NULL)`); } catch {}
    // ownerPubs: issuer public keys trusted by this node (base64url raw P-256, comma- or space-separated)
    // CH-SRV-09: also trust OWNER_PUBKEY so owner panel signed tickets are accepted.
    const raw = String(env.GUEST_OWNER_PUBS ?? '').split(/[\s,]+/).filter(Boolean);
    const ownerPk = String(env.OWNER_PUBKEY ?? env.OWNER_PUBLIC_KEY ?? '').trim();
    if (ownerPk && !raw.includes(ownerPk)) raw.push(ownerPk);
    this.#ownerPubs = raw;
    // SRV-06: do not derive node from ctx.id.name ("guests"); the front door
    // passes the canonical node origin on redeem and we fall back to PUBLIC_URL.
    // Tickets are pinned to `https://host`, so never keep the wss:// form here.
    this.#node = guestNodeOrigin(env.PUBLIC_URL ?? '') || null;
    if (this.#node) this.#store = new GuestStore({ sql, node: this.#node, ownerPubs: this.#ownerPubs });
  }

  #ensure(node) {
    const n = guestNodeOrigin(node);
    if (!n) return false;
    if (this.#store && this.#node === n) return true;
    this.#node = n;
    this.#store = new GuestStore({ sql: this.#sql, node: this.#node, ownerPubs: this.#ownerPubs });
    return true;
  }

  #ensureSchema() {
    this.#sql.all(`CREATE TABLE IF NOT EXISTS guest_allowlist (pub TEXT PRIMARY KEY, addedAt INTEGER NOT NULL)`);
  }

  async fetch(req) {
    try {
    this.#ensureSchema();
    if (req.method !== 'POST') return json({ error: 'method' }, 405);
    let body; try { body = await req.json(); } catch { return json({ error: 'bad-json' }, 400); }
    if (body?.node) this.#ensure(body.node);

    if (body?.op === 'redeem') {
      // SRV-06: Worker forwards base64url strings; GuestStore decodes them.
      // No canonical node means we cannot verify the ticket's node scope, so
      // fail closed instead of throwing on an uninitialised store.
      if (!this.#ensure(body?.node) || !this.#store) {
        return json({ status: 503, error: 'guests-unavailable' }, 503);
      }
      const { ticket, devicePub, ts, sig } = body ?? {};
      const r = await this.#store.redeem({ ticket, devicePub, ts, sig });
      return json(r, r.status);
    }
    if (body?.op === 'allowlist-put') {
      const { devicePub } = body ?? {};
      if (typeof devicePub !== 'string') return json({ error: 'bad-device-pub' }, 400);
      const raw = b64u.dec(devicePub);
      if (!raw || raw.length !== 65 || raw[0] !== 0x04) return json({ error: 'bad-device-pub' }, 400);
      this.#sql.all(`CREATE TABLE IF NOT EXISTS guest_allowlist (pub TEXT PRIMARY KEY, addedAt INTEGER NOT NULL)`);
      this.#sql.all(
        `INSERT INTO guest_allowlist (pub, addedAt) VALUES (?, ?)
         ON CONFLICT (pub) DO UPDATE SET addedAt = excluded.addedAt`,
        devicePub, Math.floor(Date.now() / 1000),
      );
      return json({ ok: true });
    }
    if (body?.op === 'allowlist-remove') {
      const { devicePub } = body ?? {};
      if (typeof devicePub !== 'string') return json({ error: 'bad-device-pub' }, 400);
      const before = this.#sql.all('SELECT COUNT(*) AS n FROM guest_allowlist WHERE pub = ?', devicePub)[0]?.n ?? 0;
      this.#sql.all('DELETE FROM guest_allowlist WHERE pub = ?', devicePub);
      return json({ ok: true, removed: before > 0 ? 1 : 0 });
    }
    if (body?.op === 'allowlist-list') {
      const rows = this.#sql.all('SELECT pub, addedAt FROM guest_allowlist ORDER BY addedAt ASC');
      return json({ ok: true, allowlist: rows.map((r) => ({ pub: r.pub, addedAt: r.addedAt })) });
    }
    if (body?.op === 'guests-list') {
      const rows = this.#sql.all('SELECT pub, addedAt FROM guest_allowlist ORDER BY addedAt ASC');
      return json({
        ok: true,
        allowlist: rows.map((r) => ({ pub: r.pub, addedAt: r.addedAt })),
        guests: this.#store?.listGuests?.() ?? [],
      });
    }
    if (body?.op === 'guest-remove') {
      if (!this.#store) return json({ ok: true, removed: 0 });
      const removed = this.#store.removeInvite(body?.inviteId);
      return json({ ok: true, removed: removed ? 1 : 0 });
    }
    if (body?.op === 'prune') {
      const removed = this.#store?.prune?.() ?? 0;
      return json({ ok: true, removed });
    }
    return json({ error: 'bad-op' }, 400);
    } catch (err) {
      return json({ error: 'guest-do-error', message: err instanceof Error ? err.message : String(err) }, 500);
    }
  }
}

export class Inbox extends DurableObject {
  // K16: SQLite read/write row metering for this DO (excluding Admission itself).
  #meter = new RowMeter();
  #report() {
    try { reportRows(this.env, this.ctx, this.#meter, 'i:' + this.ctx.id.toString(), undefined); } catch {}
  }
  #store = null;
  #inbox = null;
  #jti = new JtiCache();
  #acks = new AckBuffer();
  #jtiLoaded = false;
  #ackLoaded = false;
  #outbox = null;
  #fedResetCheckAt = 0;
  #peerCache = new Map();
  #pinned = null;

  constructor(ctx, env) {
    super(ctx, env);
    // CH-V2-04/DO hibernation: auto-reply pings without waking the DO.
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong'));
  }

  #ensure(inbox) {
    if (!this.#store || this.#inbox !== inbox) {
      const sql = this.#meter.wrap((q, ...p) => this.ctx.storage.sql.exec(q, ...p));
      this.#store = new InboxStore({
        sql,
        inbox,
        maxBytes: num(this.env.INBOX_MAX_BYTES, INBOX_MAX_BYTES),
        retentionMs: num(this.env.INBOX_RETENTION_MS, INBOX_RETENTION_MS),
        // CH-OFF-06: reclaim acked live-only rows; production DO only.
        deleteAckedLiveRows: true,
        // §7.10: opt-in fast path (202 pushed for online 1:1 msg). Default off.
        fastMsg: this.env.INBOX_FAST_MSG === '1' || this.env.INBOX_FAST_MSG === 'true',
      });
      this.#inbox = inbox;
    }
    return this.#store;
  }

  #name() {
    const name = this.ctx.id?.name;
    return name?.startsWith('i:') ? name.slice(2) : name;
  }

  #storeOrNull() {
    const inbox = this.#name();
    if (!inbox || !INBOX_ID_RE.test(inbox)) return null;
    try { return this.#ensure(inbox); } catch { return null; }
  }

  #reply(out) {
    const extra = out.retryAfter ? { 'retry-after': String(out.retryAfter) } : {};
    return json(out, out.status ?? 200, extra);
  }

  #send(ws, obj) {
    try { ws.send(JSON.stringify(obj)); return true; } catch { return false; }
  }

  async #loadJti() {
    if (this.#jtiLoaded) return;
    this.#jtiLoaded = true;
    try {
      const saved = await this.ctx.storage.get('hubJti');
      this.#jti.restore(saved);
    } catch {}
  }

  async #persistJti() {
    try { await this.ctx.storage.put('hubJti', this.#jti.snapshot()); } catch {}
  }

  async #loadAck() {
    if (this.#ackLoaded) return;
    this.#ackLoaded = true;
    try {
      const saved = await this.ctx.storage.get('hubAck');
      this.#acks.restore(saved);
    } catch {}
  }

  async #persistAck() {
    try {
      const snap = this.#acks.snapshot();
      if (snap) await this.ctx.storage.put('hubAck', snap);
      else await this.ctx.storage.delete('hubAck');
    } catch {}
  }

  async #flushAck(store) {
    await this.#loadAck();
    const upto = this.#acks.take();
    if (upto !== null) {
      store.ack(upto);
      await this.#persistAck();
    }
  }

  async #maybeFlushAck(store, now = Date.now()) {
    await this.#loadAck();
    const upto = this.#acks.maybeFlush(now);
    if (upto !== null) {
      store.ack(upto);
      await this.#persistAck();
    }
  }

  // §21.3: the ticket MAC key is generated by the Inbox itself and stored in DO storage, so deployment needs no extra secret.
  async #ticketKey() {
    let key = await this.ctx.storage.get('ticketKey');
    if (typeof key !== 'string' || key.length !== 43) {
      key = b64u.enc(crypto.getRandomValues(new Uint8Array(32)));
      await this.ctx.storage.put('ticketKey', key);
    }
    return key;
  }

  // CH-OFF-12: after the owner hits "unblock" at the node level (Admission records the time), clear this Inbox's peer blocks
  // set before that time. There is no Inbox list to notify one by one, so it only asks when it hits a blocked peer, at most once per 30 s.
  async #syncFedReset() {
    const now = Date.now();
    if (now - this.#fedResetCheckAt < 30_000) return false;
    this.#fedResetCheckAt = now;
    const stub = admissionStub(this.env);
    if (!stub) return false;
    try {
      const r = await (await stub.fetch('https://admission/', {
        method: 'POST', body: JSON.stringify({ op: 'fed-reset-at' }),
      })).json();
      if (!r?.ok || !(Number(r.resetAt) > 0)) return false;
      const c = this.#box().clearBlockedUpTo(r.resetAt);
      return c.ok === true && c.cleared > 0;
    } catch { return false; }
  }

  // Federated outbound queue (§18.2): lives in the Inbox DO; the success path stays in memory; only failures persist and are retried by alarm.
  #box() {
    if (!this.#outbox) {
      this.#outbox = new FederationOutbox({
        sql: doSql(this.ctx),
        selfOrigin: this.env.PUBLIC_URL,
        allowedHosts: fedHosts(this.env),
        send: (job) => this.#federated(job),
      });
    }
    return this.#outbox;
  }

  // §8.2: each Inbox does the peer /_meta identity check only once; the cache key changes when the pin changes.
  #pinnedDrop() {
    if (!this.#pinned) {
      this.#pinned = new PinnedFederatedDrop({
        selfOrigin: this.env.PUBLIC_URL,
        allowedHosts: fedHosts(this.env),
      });
    }
    return this.#pinned;
  }

  async #nodeCall(body) {
    if (!this.env.NODE) return { ok: false, error: 'node-unavailable' };
    const stub = this.env.NODE.get(this.env.NODE.idFromName('node'));
    return await (await stub.fetch('https://node/', { method: 'POST', body: JSON.stringify(body) })).json();
  }

  // The destination allowlist lives in the NODE DO; cached for 30 s, so a removed peer can still receive for up to 30 s.
  // Also fetch that entry's nodePub so an alarm retry can verify the peer's /_meta too.
  async #peerFor(origin, inbox) {
    const key = origin + '|' + inbox, now = Date.now();
    const hit = this.#peerCache.get(key);
    if (hit && now - hit.at < 30_000) return hit.peer;
    const r = await this.#nodeCall({ op: 'peer', url: origin, id: inbox, kind: 'inbox' });
    const peer = r?.has === true && r?.peer ? r.peer : null;
    this.#peerCache.set(key, { peer, at: now });
    return peer;
  }

  // The Drop transport `ts` is recomputed on every retry: the receiver only accepts ±300 s, so resending unchanged would expire.
  // The end-to-end time is inside the ciphertext and unrelated to this transport field.
  async #federated(job) {
    let bodyText = job.body;
    if (job.kind === 'inbox') {
      try {
        const parsed = JSON.parse(bodyText);
        if (parsed && typeof parsed.ts === 'number') {
          bodyText = JSON.stringify({ ...parsed, ts: Math.floor(Date.now() / 1000) });
        }
      } catch { /* non-JSON is rejected by fed-guard */ }
    }
    return this.#pinnedDrop().send({
      origin: job.origin, expectNodePub: job.nodePub,
      kind: 'inbox', id: job.dest, token: job.token, bodyText,
    });
  }

  async #armOutbox(now = Date.now()) {
    const next = this.#box().nextWake(now);
    if (next === null) return;
    const cur = await this.ctx.storage.getAlarm();
    const target = Math.max(next, now + 100);
    if (cur === null || target < cur) await this.ctx.storage.setAlarm(target);
  }

  // Delete after 30 days with no hub connection (§7.3); also drives the federated outbound queue (§18.2).
  async alarm() {
    try { return await this.#alarmInner(); } finally { this.#report(); }
  }

  async #alarmInner() {
    const nowMs = Date.now();
    const box = this.#box();
    const drained = await box.run(nowMs);
    if (box.fedStatus !== 'unknown') await publishFedStatus(this.env, box.fedStatus);
    if (drained.results.length > 0) {
      const frames = FederationOutbox.frames(drained.results);
      const inbox = this.#name();
      for (const ws of this.ctx.getWebSockets()) {
        const att = ws.deserializeAttachment?.();
        if (!att?.authed || (inbox && att.inbox !== inbox)) continue;
        for (const frame of frames) this.#send(ws, frame);
      }
    }
    box.prune(nowMs);

    // #store is null after the DO is reclaimed; rebuild the same inbox from the idFromName name.
    const store = this.#store ?? this.#storeOrNull();
    if (store && store.exists()) await this.#flushAck(store);
    if (!store || !store.exists()) {
      await this.#armOutbox(nowMs);
      return;
    }
    const last = store.lastHubAt();
    const now = Math.floor(nowMs / 1000);
    if (last === null || now - last > 30 * 24 * 3600) {
      // Retire, do not destroy: the owner binding must survive so a peer
      // cannot first-claim the inbox id (it is public in the owner's caps).
      store.retire();
      await this.#armOutbox(nowMs);
      return;
    }
    const next = box.nextWake(nowMs);
    const retain = nowMs + 24 * 3600 * 1000;
    await this.ctx.storage.setAlarm(next === null ? retain : Math.min(next, retain));
  }

  async fetch(req) {
    try { return await this.#fetchInner(req); } finally { this.#report(); }
  }

  async #fetchInner(req) {
    const url = new URL(req.url);

    // Hub WebSocket: the Worker already checked Origin; here we verify the single-use ticket and take over the connection.
    if (url.pathname === '/hub/ws') {
      if (req.method !== 'GET') return json({ error: 'method' }, 405);
      const inbox = url.searchParams.get('i') ?? '';
      const ticket = url.searchParams.get('ticket') ?? '';
      if (!INBOX_ID_RE.test(inbox)) return json({ error: 'bad-inbox' }, 400);
      let store;
      try { store = this.#ensure(inbox); } catch { return json({ error: 'bad-inbox' }, 400); }
      if (!store.exists()) return json({ error: 'no-inbox' }, 404);
      const owner = store.owner();
      if (!owner) return json({ error: 'not-owner' }, 403);

      await this.#loadJti();
      const v = await verifyHubTicket({
        key: await this.#ticketKey(), ticket, inbox, deviceKeyHash: owner.dh,
      });
      if (!v.ok) return json({ error: v.why }, 401);
      if (!this.#jti.claim(v.jti)) return json({ error: 'ticket-used' }, 401);
      await this.#persistJti();

      const tokenProto = url.searchParams.get('_wsproto') || (readWsProtocols(req).find((p) => p.startsWith(WS_AUTH_PROTOCOL_PREFIX)) ?? null);
      const { 0: client, 1: server } = new WebSocketPair();
      this.ctx.acceptWebSocket(server);
      // Keep the hub-device budget attachment pin stable; add the live-auth
      // marker in a second attachment write so §7.10 can identify authorized
      // sockets without rebinding the outbox budget to the socket.
      server.serializeAttachment({ inbox, owner: owner.dh });
      server.serializeAttachment({ inbox, owner: owner.dh, authed: true });
      store.touch();
      await this.ctx.storage.setAlarm(Date.now() + 24 * 3600 * 1000);
      this.#send(server, helloFrame(store));
      return new Response(null, { status: 101, webSocket: client, headers: tokenProto ? { 'Sec-WebSocket-Protocol': tokenProto } : undefined });
    }

    const m = /^\/in\/([A-Za-z0-9_-]{22})\/(drop|caps|head|ticket|verify|destroy)(?:\/([A-Za-z0-9_-]{8,64}))?$/.exec(url.pathname);
    if (!m) return json({ error: 'bad-request' }, 400);
    const [, inbox, op, capId] = m;
    let store;
    try { store = this.#ensure(inbox); } catch { return json({ error: 'bad-inbox' }, 400); }

    try {
      if (op === 'ticket') {
        if (req.method !== 'POST') return json({ error: 'method' }, 405);
        let body; try { body = await req.json(); } catch { return json({ error: 'bad-json' }, 400); }
        if (!store.exists()) return json({ error: 'no-inbox' }, 404);
        if (!store.isOwner(body?.owner)) return json({ error: 'not-owner' }, 403);
        const issued = await issueHubTicket({
          key: await this.#ticketKey(), inbox, deviceKeyHash: body.owner.dh,
        });
        store.touch();
        await this.ctx.storage.setAlarm(Date.now() + 24 * 3600 * 1000);
        return json(issued);
      }
      if (op === 'drop') {
        if (req.method !== 'POST') return json({ error: 'method' }, 405);
        let body; try { body = await req.json(); } catch { return json({ error: 'bad-json' }, 400); }
        // CH-V2-04/CH-OFF-05: push stored Drop to connected hub immediately.
        // Online means an authenticated hub socket for this inbox exists; any
        // other socket must not make live-only messages store-only.
        const online = this.ctx.getWebSockets().some((ws) => {
          const att = ws.deserializeAttachment?.();
          return !!att?.authed && att.inbox === inbox;
        });
        const fastMsg = this.env.INBOX_FAST_MSG === '1' || this.env.INBOX_FAST_MSG === 'true';
        let fastConsumed;
        if (fastMsg && body?.retry === true && (body?.kind ?? 'msg') === 'msg') {
          // §7.10: `retry:true` alone cannot unlock a durable row. Verify the
          // server-authored HMAC receipt first; InboxStore commits the returned
          // marker atomically with the row (and never on offline/quota failures).
          const verified = await verifyFastReceipt({
            key: await ensureFastReceiptKey(this.ctx.storage),
            hash: body.hash, id: body.id, ts: body.ts, ct: body.ct,
            kind: body.kind ?? 'msg', receipt: body.receipt,
            nowSec: Math.floor(Date.now() / 1000),
          });
          if (!verified.ok) return json({ error: verified.code, code: verified.code }, 401);
          fastConsumed = { marker: verified.marker, exp: verified.exp };
        }
        const out = store.drop({
          ...body, online,
          ...(fastConsumed ? { retryAuthorized: true, fastConsumed } : {}),
        });
        if (out.status === 202 && out.row && out.pushed !== true) {
          // CH-V2-04/CH-OFF-05: live push must include capId for pair routing and
          // be delivered to authenticated hub sockets only.
          for (const ws of this.ctx.getWebSockets()) {
            const att = ws.deserializeAttachment?.();
            if (!att?.authed || att.inbox !== inbox) continue;
            this.#send(ws, {
              t: 'in', seq: out.row.seq, src: out.row.src, id: out.row.id,
              ct: out.row.ct, ts: out.row.ts, kind: out.row.kind,
              ...(out.row.capId ? { capId: out.row.capId } : {}),
            });
          }
        }
        if (out.status === 202 && out.pushed === true) {
          // §7.10: ephemeral push to authenticated hub sockets; no durable seq.
          let delivered = false;
          for (const ws of this.ctx.getWebSockets()) {
            const att = ws.deserializeAttachment?.();
            if (!att?.authed || att.inbox !== inbox) continue;
            if (this.#send(ws, {
              t: 'pushed', src: out.row?.src ?? 'drop', id: out.row?.id ?? body.id,
              ct: out.row?.ct ?? body.ct, ts: out.row?.ts ?? body.ts, kind: out.row?.kind ?? body.kind ?? 'msg',
              ...(out.row?.capId ? { capId: out.row.capId } : {}),
            })) delivered = true;
          }
          // The hub socket can close between the DO's online check and this
          // loop. A `202 pushed` with no recipient would force the sender to
          // waste T and a downgrade; report peer-offline so it stays queued.
          if (!delivered) {
            return json({ error: 'peer-offline', code: 'peer-offline', retryAfter: INBOX_PEER_OFFLINE_RETRY_SEC },
              INBOX_PEER_OFFLINE_STATUS, { 'retry-after': String(INBOX_PEER_OFFLINE_RETRY_SEC) });
          }
          const receipt = await issueFastReceipt({
            key: await ensureFastReceiptKey(this.ctx.storage),
            hash: body.hash,
            id: out.row?.id ?? body.id,
            ts: out.row?.ts ?? body.ts,
            ct: out.row?.ct ?? body.ct,
            kind: out.row?.kind ?? body.kind ?? 'msg',
            nowSec: Math.floor(Date.now() / 1000),
          });
          return json({ ok: true, pushed: true, ...(receipt ? { receipt } : {}) });
        }
        return this.#reply(out);
      }
      if (op === 'verify') {
        // §9.2 #3: `PUT` issues a nonce; the group DO verifies with X-Drop: <pushToken> `POST {nonce}`.
        if (req.method === 'PUT') return json(store.issueVerifyNonce());
        if (req.method !== 'POST') return json({ error: 'method' }, 405);
        let body; try { body = await req.json(); } catch { return json({ error: 'bad-json' }, 400); }
        return json(await store.verifyChallenge(body, req.headers.get('x-drop') ?? ''));
      }
      if (op === 'head') {
        let body = {};
        try { body = await req.json(); } catch {}
        if (!store.exists()) return json({ error: 'no-inbox' }, 404);
        if (!store.isOwner(body.owner)) return json({ error: 'not-owner' }, 403);
        // §7.10: owner-only counters for fast-path/downgrade observability.
        // Counts only — no ids, tokens, addresses or ciphertext.
        return json({ ...store.head(), fast: store.fastStats() });
      }
      if (op === 'destroy') {
        if (req.method !== 'POST') return json({ error: 'method' }, 405);
        let body = {};
        try { body = await req.json(); } catch {}
        if (!store.exists()) return json({ error: 'no-inbox' }, 404);
        if (!store.isOwner(body.owner)) return json({ error: 'not-owner' }, 403);
        for (const ws of this.ctx.getWebSockets()) {
          try { ws.close(1001, 'inbox-destroyed'); } catch {}
        }
        return json(store.destroy());
      }
      if (op === 'caps') {
        if (req.method !== 'POST') return json({ error: 'method' }, 405);
        let body; try { body = await req.json(); } catch { return json({ error: 'bad-json' }, 400); }
        if (capId || body.op === 'revoke') {
          if (!capId) return json({ error: 'bad-cap-id' }, 400);
          return this.#reply(store.revokeCap({ capId, owner: body.owner }));
        }
        const out = store.registerCap(body);
        if (out.status === 200) await this.ctx.storage.setAlarm(Date.now() + 24 * 3600 * 1000);
        return this.#reply(out);
      }
      return json({ error: 'not-found' }, 404);
    } catch {
      return json({ error: 'internal' }, 500);
    }
  }

  async webSocketMessage(ws, msg) {
    try { return await this.#wsInner(ws, msg); } finally { this.#report(); }
  }

  async #wsInner(ws, msg) {
    const att = ws.deserializeAttachment();
    // Rebuild inbox/store after hibernation eviction before auth comparison.
    const store = this.#storeOrNull();
    if (!att?.authed || !this.#inbox || att.inbox !== this.#inbox) {
      this.#send(ws, { t: 'err', code: 'unauthorized' });
      try { ws.close(1008, 'unauthorized'); } catch {}
      return;
    }
    if (!store || !store.exists()) {
      this.#send(ws, { t: 'err', code: 'no-inbox' });
      try { ws.close(1011, 'no-inbox'); } catch {}
      return;
    }

    await this.#maybeFlushAck(store);

    if (typeof msg !== 'string') {
      this.#send(ws, { t: 'err', code: 'binary' });
      return;
    }
    const p = parseHubFrame(msg);
    if (!p.ok) {
      this.#send(ws, { t: 'err', code: p.why });
      return;
    }
    const f = p.frame;
    if (f.t === 'sync') {
      for (const out of syncFrames(store, f.after)) this.#send(ws, out);
      return;
    }
    if (f.t === 'ack') {
      await this.#loadAck();
      const upto = this.#acks.push(f.upto);
      if (upto !== null) {
        store.ack(upto);
      }
      await this.#persistAck();
      return;
    }
    if (f.t === 'out') {
      if (this.env.FED_OUT !== '1') {
        this.#send(ws, { t: 'out-st', id: f.id, st: 'rejected:out-unavailable' });
        return;
      }
      const owner = ws.deserializeAttachment()?.owner;
      if (typeof owner !== 'string' || owner.length === 0) {
        this.#send(ws, { t: 'out-st', id: f.id, st: 'rejected:unauthorized' });
        return;
      }
      const peer = await this.#peerFor(f.to.node, f.to.inbox);
      if (!peer) {
        this.#send(ws, { t: 'out-st', id: f.id, st: 'rejected:peer-not-allowed' });
        return;
      }

      const now = Math.floor(Date.now() / 1000);
      const enqueue = () => this.#box().enqueue({
        id: f.id, owner, origin: f.to.node, kind: 'inbox', dest: f.to.inbox, token: f.to.token,
        nodePub: peer.nodePub,
        body: JSON.stringify({ id: f.id, ts: now, ct: f.ct, kind: f.kind }),
      });
      let q = enqueue();
      // When a peer is blocked, first check whether the owner unblocked after that; if so, retry just this once.
      if (!q.ok && q.why === 'fed-peer-blocked' && await this.#syncFedReset()) q = enqueue();
      if (!q.ok) {
        this.#send(ws, { t: 'out-st', id: f.id, st: 'rejected:' + q.why });
        return;
      }
      if (q.duplicate) {
        this.#send(ws, { t: 'out-st', id: f.id, st: 'queued', dup: true });
        return;
      }
      await this.#armOutbox();
      return;
    }
    this.#send(ws, { t: 'out-st', id: f.id, st: 'rejected:out-unavailable' });
  }

  async webSocketClose(_ws) {
    const store = this.#storeOrNull();
    if (store && store.exists()) await this.#flushAck(store);
  }

  async webSocketError(_ws) {
    const store = this.#storeOrNull();
    if (store && store.exists()) await this.#flushAck(store);
  }
}

export class Room extends DurableObject {
  #buckets = new WeakMap(); #lastRevCheck = 0;
  constructor(ctx, env) {
    super(ctx, env);
    // Heartbeats are answered by the runtime automatically and do not wake the Durable Object (it can hibernate while idle, with no duration billing)
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong'));
  }

  #ctl(ws, obj) { try { ws.send('c:' + JSON.stringify(obj)); } catch {} }
  #others(ws) { return this.ctx.getWebSockets().filter((p) => p !== ws); }

  async fetch(req) {
    const q = new URL(req.url).searchParams;
    const c = q.get('c');
    const rate = q.get('burst') ? [Number(q.get('burst')), Number(q.get('persec'))] : null;   // only present in open / allowlist mode
    const firstFrameMs = q.get('ff') ? Number(q.get('ff')) * 1000 : 0;
    const all = this.ctx.getWebSockets();
    const olds = all.filter((p) => p.deserializeAttachment()?.c === c);      // old connections of the same device
    const live = all.filter((p) => p.deserializeAttachment()?.c !== c);      // other devices
    if (live.length >= MAX_PEERS) return new Response('room full', { status: 409 });

    // Same device (same c) reconnecting: the new one replaces the old without waiting for the old to time out.
    // Notify the peer "the old one left" before letting the new one join, guaranteeing the peer sees leave → join in order and re-handshakes;
    // a late close event from the old connection does not notify again (otherwise the peer would be mistaken as offline after the new connection is ready).
    for (const old of olds) {
      old.serializeAttachment({ c, replaced: true });
      this.#ctl(old, { t: 'replaced' });
      try { old.close(4000, 'replaced'); } catch {}
    }
    if (olds.length) for (const p of live) this.#ctl(p, { t: 'peer', state: 'leave', c });

    const { 0: client, 1: server } = new WebSocketPair();
    this.ctx.acceptWebSocket(server);                 // Hibernation API
    // Open / allowlist mode: someone joining a room where another is already waiting must send the first frame (handshake) within the deadline, or be closed.
    // This stops someone from squatting on another's inbox room (the public room name used for first contact by address) without speaking. The one who arrived first is unaffected.
    // Use a timer rather than an alarm: tested on local wrangler dev, calling ws.close() inside an alarm does not deliver the close frame to the client.
    const deadline = rate && live.length > 0 ? Date.now() + firstFrameMs : 0;
    server.serializeAttachment({ c, rate, deadline, dh: q.get('dh') || null, addr: q.get('addr') || null });
    if (deadline) {
      this.ctx.waitUntil(new Promise((res) => setTimeout(() => {
        try { if (server.deserializeAttachment()?.deadline) server.close(1008, 'idle'); } catch {}
        res();
      }, firstFrameMs)));
    }

    const tokenProto = q.get('_wsproto') || (readWsProtocols(req).find((p) => p.startsWith(WS_AUTH_PROTOCOL_PREFIX)) ?? null);
    this.#ctl(server, { t: 'hello', peers: live.map((p) => p.deserializeAttachment().c) });
    for (const p of live) this.#ctl(p, { t: 'peer', state: 'join', c });
    return new Response(null, { status: 101, webSocket: client, headers: tokenProto ? { 'Sec-WebSocket-Protocol': tokenProto } : undefined });
  }

  // Bound-device connections: while there is message activity in the room, check the revocation list every REVOKE_CHECK_SEC (default 30 s); revoked devices are closed immediately (close 4001)
  async #revocationSweep() {
    const now = Date.now(), every = (Number(this.env.REVOKE_CHECK_SEC) || 30) * 1000;
    if (now - this.#lastRevCheck < every) return;
    this.#lastRevCheck = now;
    const byAddr = new Map();
    for (const w of this.ctx.getWebSockets()) { const a = w.deserializeAttachment(); if (a?.dh && a?.addr) (byAddr.get(a.addr) ?? byAddr.set(a.addr, []).get(a.addr)).push([w, a.dh]); }
    for (const [addr, list] of byAddr) {
      const r = await (await this.env.REVOKE.get(this.env.REVOKE.idFromName('r:' + addr)).fetch('https://revoke/', { method: 'POST', body: JSON.stringify({ op: 'check', dhs: [...new Set(list.map((x) => x[1]))] }) })).json();
      for (const [w, dh] of list) if (r.revoked.includes(dh)) { try { w.close(4001, 'revoked'); } catch {} }
    }
  }

  async webSocketMessage(ws, msg) {
    // opt-6.1 §4.6 / H3: the revocation check is not awaited on the message path; its result only affects later forwarding.
    if (Date.now() - this.#lastRevCheck >= (Number(this.env.REVOKE_CHECK_SEC) || 30) * 1000) {
      this.ctx.waitUntil(this.#revocationSweep().catch(() => { /* a failed revocation query does not affect forwarding */ }));
    }
    // Accept text frames only; control messages are emitted only by this object (prefix c:), and forwarded content always gets the d: prefix, so endpoints cannot forge control messages
    if (typeof msg !== 'string') { ws.close(1003, 'text only'); return; }
    const att0 = ws.deserializeAttachment();
    if (att0?.deadline) ws.serializeAttachment({ ...att0, deadline: 0 });          // has spoken, no longer bound by the first-frame deadline
    const rate = att0?.rate;
    if (rate) {                                         // frame rate limit in open / allowlist mode
      let b = this.#buckets.get(ws); if (!b) this.#buckets.set(ws, (b = new FrameBucket({ burst: rate[0], perSec: rate[1] })));
      if (!b.take()) { ws.close(1008, 'rate'); return; }
    }
    if (msg.length > MAX_FRAME) { ws.close(1009, 'too big'); return; }
    for (const p of this.#others(ws)) { try { p.send('d:' + msg); } catch {} }
  }

  webSocketClose(ws, code) {
    const att = ws.deserializeAttachment() ?? {};
    const safe = safeCloseCode(code);
    try { ws.close(safe, 'bye'); } catch {}
    if (att.replaced) return;                          // already notified when replaced
    // a newer connection exists for the same device: do not announce departure
    if (this.ctx.getWebSockets().some((p) => p !== ws && p.deserializeAttachment()?.c === att.c)) return;
    for (const p of this.#others(ws)) this.#ctl(p, { t: 'peer', state: 'leave', c: att.c });
  }

  webSocketError(ws) { try { ws.close(1011, 'error'); } catch {} }
}

// Ciphertext log (§5): one Durable Object per room, storing only tag/epoch/kind/ct plus node-assigned seq/h.
// Shares LogStore with the Node version; the differences are only the SQL adapter (DO SQL) and the WebSocket lifecycle (hibernation).
export class Log extends DurableObject {
  // K16: SQLite read/write row metering for this DO (excluding Admission itself).
  #meter = new RowMeter();
  #report() {
    try { reportRows(this.env, this.ctx, this.#meter, 'l:' + this.ctx.id.toString(), (g) => this.#applyGov(g)); } catch {}
  }
  #store = null;
  #storeRoom = null;
  #roomBucket = null;
  #gov = { state: 'ok', pct: 0, resetAt: 0, reservePct: 98, at: 0 };
  #govFetching = false;

  constructor(ctx, env) {
    super(ctx, env);
    // Heartbeats are answered by the runtime automatically and do not wake the Durable Object (it can hibernate while idle, with no duration billing)
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong'));
  }

  // #store disappears after the DO is reclaimed; the room name lives in the socket attachment so the same store is rebuilt on wake.
  #ensure(room) {
    if (!this.#store) {
      const sql = this.#meter.wrap((q, ...p) => this.ctx.storage.sql.exec(q, ...p));
      this.#store = new LogStore({
        sql,
        room,
        maxBytes: num(this.env.LOG_MAX_BYTES, 20 * 1024 * 1024),
        retentionMs: num(this.env.LOG_RETENTION_MS, 30 * 24 * 3600 * 1000),
      });
      this.#storeRoom = room;
    }
    return this.#store;
  }

  #applyGov(g) {
    if (!g || typeof g.state !== 'string') return;
    this.#gov = {
      state: g.state,
      pct: Number(g.pct) || 0,
      resetAt: Number(g.resetAt) || 0,
      reservePct: Number(g.reservePct) || 98,
      at: Date.now(),
    };
  }

  #refreshGov() {
    if (this.#govFetching || !this.env.ADMISSION || Date.now() - this.#gov.at < 60_000) return;
    this.#govFetching = true;
    const stub = this.env.ADMISSION.get(this.env.ADMISSION.idFromName('admission'));
    this.ctx.waitUntil(stub.fetch('https://admission/', { method: 'POST', body: JSON.stringify({ op: 'governor' }) })
      .then((r) => r.json()).then((g) => this.#applyGov(g)).catch(() => {})
      .finally(() => { this.#govFetching = false; }));
  }

  #quotaGate(kind) {
    const g = this.#gov;
    return admitWrite({ state: g.state, pct: g.pct, kind, reservePct: g.reservePct });
  }

  async #armRetention(ms = 10 * 60 * 1000) {
    const cur = await this.ctx.storage.getAlarm();
    const target = Date.now() + ms;
    if (cur === null || target < cur) await this.ctx.storage.setAlarm(target);
  }

  async alarm() {
    try { return await this.#alarmInner(); } finally { this.#report(); }
  }

  async #alarmInner() {
    const room = this.#storeRoom ?? this.ctx.getWebSockets()[0]?.deserializeAttachment()?.room;
    if (!room) return;
    const store = this.#ensure(room);
    await store.prune(true);
    const h = store.head();
    if (!h.exists || (h.seqHead === 0 && h.oldestSeq === null && this.ctx.getWebSockets().length === 0)) {
      // Empty/expired idle room: drop storage to honor retention (SRV-09).
      try { await this.ctx.storage.deleteAll(); } catch {}
      this.#store = null;
      this.#storeRoom = null;
      return;
    }
    await this.#armRetention();
  }

  #send(ws, obj) {
    try { ws.send(typeof obj === 'string' ? obj : JSON.stringify(obj)); } catch {}
  }

  #take(ws, att) {
    const burst = num(this.env.LOG_RATE_BURST, LOG_RATE.burst);
    const perSec = num(this.env.LOG_RATE_PER_SEC, LOG_RATE.perSec);
    const now = Date.now();
    let tokens = att.tokens ?? burst;
    const last = att.last ?? now;
    tokens = Math.min(burst, tokens + ((now - last) / 1000) * perSec);
    const ok = tokens >= 1;
    if (ok) tokens -= 1;
    // token bucket in the attachment: quota is not reset when the DO wakes from hibernation
    ws.serializeAttachment({ ...att, tokens, last: now, deadline: 0 });
    return ok;
  }

  #roomTake() {
    this.#roomBucket ??= new FrameBucket({
      burst: num(this.env.LOG_ROOM_BURST, LOG_ROOM_RATE.burst),
      perSec: num(this.env.LOG_ROOM_PER_SEC, LOG_ROOM_RATE.perSec),
    });
    return this.#roomBucket.take();
  }

  async fetch(req) {
    try { return await this.#fetchInner(req); } finally { this.#report(); }
  }

  async #fetchInner(req) {
    const url = new URL(req.url);
    const m = /^\/r\/([A-Za-z0-9_-]{16,64})(\/ws)?$/.exec(url.pathname);
    if (!m) return new Response('bad request', { status: 400 });
    const room = m[1];
    const store = this.#ensure(room);

    if (req.method === 'HEAD') {
      const h = store.head();
      if (!h.exists) return new Response(null, { status: 404 });
      return new Response(null, {
        status: 200,
        headers: {
          'x-log-seq-head': String(h.seqHead),
          'x-log-oldest-seq': String(h.oldestSeq ?? 0),
          'x-log-last-h': h.lastH,
        },
      });
    }
    if (!m[2]) return new Response('not found', { status: 404 });
    if (req.headers.get('Upgrade') !== 'websocket') return new Response('expected websocket', { status: 426 });
    if (this.ctx.getWebSockets().length >= LOG_MAX_PEERS) return new Response('log full', { status: 409 });

    const { 0: client, 1: server } = new WebSocketPair();
    this.ctx.acceptWebSocket(server);
    const now = Date.now();
    server.serializeAttachment({
      room, authed: false, tag: null, deadline: now + 10_000,
      tokens: num(this.env.LOG_RATE_BURST, LOG_RATE.burst), last: now,
    });
    // First-frame deadline: a timer rather than an alarm (same as Room: calling ws.close() inside an alarm does not deliver the close frame to the client)
    const firstMs = num(this.env.LOG_FIRST_FRAME_SEC, 10) * 1000;
    this.ctx.waitUntil(new Promise((res) => setTimeout(() => {
      try { if (!server.deserializeAttachment()?.authed) server.close(1008, 'auth'); } catch {}
      res();
    }, firstMs)));
    const tokenProto = url.searchParams.get('_wsproto') || (readWsProtocols(req).find((p) => p.startsWith(WS_AUTH_PROTOCOL_PREFIX)) ?? null);
    return new Response(null, { status: 101, webSocket: client, headers: tokenProto ? { 'Sec-WebSocket-Protocol': tokenProto } : undefined });
  }

  async webSocketMessage(ws, msg) {
    try { return await this.#wsInner(ws, msg); } finally { this.#report(); }
  }

  async #wsInner(ws, msg) {
    const att = ws.deserializeAttachment() ?? {};
    const store = this.#ensure(att.room);
    try {
      if (typeof msg !== 'string') { ws.close(1003, 'text only'); return; }

      if (!att.authed) {
        const f = parseLogFrame(msg);
        if (!f.ok || f.t !== 'auth') { ws.close(1008, 'auth'); return; }
        const ok = await store.checkAuth(f.proof, f.create);
        if (!ok) { this.#send(ws, { t: 'err', code: 'auth' }); ws.close(1008, 'auth'); return; }
        // a new connection with the same tag replaces the old one (multiple tabs / switching phones)
        for (const p of this.ctx.getWebSockets()) {
          if (p === ws) continue;
          if (p.deserializeAttachment()?.tag === f.tag) { try { p.close(1000, 'replaced'); } catch {} }
        }
        ws.serializeAttachment({ ...att, authed: true, tag: f.tag, deadline: 0 });
        const h = store.head();
        this.#send(ws, { t: 'hello', seq_head: h.seqHead, oldest_seq: h.oldestSeq ?? 0, last_h: h.lastH, epoch_hint: 0 });
        return;
      }

      if (msg.length > LOG_MAX_FRAME) { ws.close(1009, 'too big'); return; }
      if (!this.#take(ws, att)) { this.#send(ws, { t: 'err', code: 'rate' }); ws.close(1008, 'rate'); return; }
      const f = parseLogFrame(msg);
      if (!f.ok) { this.#send(ws, { t: 'err', code: f.code ?? 'bad-frame' }); return; }
      if (f.t === 'auth') { this.#send(ws, { t: 'err', code: 'bad-frame' }); return; }
      if (f.t === 'sync') {
        // K12: ≤ 200 rows per page; when a page is full, send {t:'more'} and the client resumes from the last seq.
        const r = await store.sync(f.after, LOG_SYNC_PAGE);
        if (r.gap) this.#send(ws, { t: 'err', code: 'gap', oldest_seq: r.oldestSeq ?? 0, seq_head: r.seqHead });
        for (const m of r.messages) this.#send(ws, m);
        if (r.more) this.#send(ws, { t: 'more', after: r.messages[r.messages.length - 1].seq, seq_head: r.seqHead });
        return;
      }
      if (f.t === 'ack') { await store.ack(att.tag, f.seq); return; }
      if (f.t === 'm') {
        this.#refreshGov();
        if (!this.#roomTake()) { this.#send(ws, { t: 'err', code: 'rate' }); ws.close(1008, 'rate'); return; }
        const gate = this.#quotaGate(f.kind === 'commit' ? 'commit' : 'app');
        if (!gate.ok) { this.#send(ws, { t: 'err', code: 'quota-frozen', resetAt: this.#gov.resetAt }); return; }
        const r = await store.append({ tag: att.tag, id: f.id, epoch: f.epoch, kind: f.kind, ct: f.ct });
        await this.#armRetention();
        // Broadcast to all connections including the sender: only then does the sender learn seq and h
        for (const p of this.ctx.getWebSockets()) this.#send(p, r.message);
      }
    } catch {
      this.#send(ws, { t: 'err', code: 'internal' });
      try { ws.close(1011, 'internal'); } catch {}
    }
  }

  #flushAcks(ws) {
    try {
      const room = ws.deserializeAttachment()?.room;
      if (room) this.ctx.waitUntil(this.#ensure(room).flushAcks());
    } catch {}
  }

  webSocketClose(ws) {
    try { ws.close(1000, 'bye'); } catch {}
    this.#flushAcks(ws);
  }
  webSocketError(ws) {
    try { ws.close(1011, 'error'); } catch {}
    this.#flushAcks(ws);
  }
}

// Groups (P3): one Durable Object per gid. All authoritative state lives in DO SQL;
// connection identity lives only in the socket attachment; after the object is reclaimed, #ensure rebuilds the same store.
// Shares GroupCore with the Node version; the differences are only the WebSocket lifecycle and the SQL adapter.
export class Group extends DurableObject {
  // K16: SQLite read/write row metering for this DO (excluding Admission itself).
  #meter = new RowMeter();
  #report() {
    try { reportRows(this.env, this.ctx, this.#meter, 'g:' + this.ctx.id.toString(), (g) => this.#applyGov(g)); } catch {}
  }
  #store = null;
  #storeGid = null;
  #roomBucket = null;
  // SRV-08: per-tag buckets for stateless /post (no WS attachment to hold them).
  #tagBuckets = null;
  #configEnv = null;
  // opt-6.1 §6.5: local cache of the Ledger state. Hot paths only read it; it is refreshed in the background at most every 60 s.
  #gov = { state: 'ok', level: 'ok', pct: 0, resetAt: 0, reservePct: 98, at: 0 };
  #govFetching = false;
  #govPending = null;
  // §6.6: this group's rows written today and fair cap (brought back by the meter report; restored on the next report after the DO is reclaimed).
  #groupRowsW = 0;
  #groupCap = 0;

  constructor(ctx, env) {
    super(ctx, env);
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong'));
  }

  #ensure(gid) {
    if (!this.#store || this.#storeGid !== gid) {
      const sql = this.#meter.wrap((q, ...p) => this.ctx.storage.sql.exec(q, ...p));
      this.#store = new GroupStore({
        sql,
        gid,
        // opt-6 §4.5 / D13: 14 days / 50 MB (200 MB cap), capacity takes precedence.
        maxBytes: Math.min(num(this.env.GROUP_LOG_MB, 50), 200) * 1024 * 1024,
        retentionMs: num(this.env.GROUP_RETENTION_DAYS, 14) * 24 * 3600 * 1000,
      });
      this.#storeGid = gid;
    }
    return this.#store;
  }

  #send(ws, frame) {
    try { ws.send(typeof frame === 'string' ? frame : JSON.stringify(frame)); } catch {}
  }

  #authed() {
    return this.ctx.getWebSockets().filter((ws) => ws.deserializeAttachment()?.authed === true);
  }

  // ---- §9.2 home-push: for each subscription, do an HTTPS Drop to the member's Inbox. ≤ 6 subrequests per member per day,
  // 3 consecutive failures (429 / timeout) auto-disable it and mark it degraded (the client falls back to live or poll). ----
  async #armPushLoop(store) {
    if (!store.subs().length) return;
    const next = Date.now() + 30_000;
    const cur = await this.ctx.storage.getAlarm();
    if (cur === null || next < cur) await this.ctx.storage.setAlarm(next);
  }

  async #armRetention(ms = 10 * 60 * 1000) {
    const cur = await this.ctx.storage.getAlarm();
    const target = Date.now() + ms;
    if (cur === null || target < cur) await this.ctx.storage.setAlarm(target);
  }

  async #pushLoop(gid) {
    const store = this.#ensure(gid);
    // Paged and budgeted: LogStore.sync defaults to no limit, so one alarm for a
    // big backlog would read the whole log into memory. Leftover pages are picked
    // up by the next alarm (the cursor only advances past what was sent).
    const page = 100;
    let budget = 500;
    for (const sub of store.subs()) {
      if (store.degraded(sub.tag)) continue;
      if (budget <= 0) break;
      const now = Date.now();
      // §9.2: forward the real group-log content, not a placeholder. The
      // per-member push cursor makes this idempotent across alarms; a failed
      // Drop never advances it, so the frames are retried on the next alarm.
      const cursor = store.pushCursor(sub.tag);
      const sync = await store.sync(cursor, Math.min(page, budget));
      budget -= sync.messages.length;
      const envelope = buildPushEnvelope({ messages: sync.messages, head: sync.seqHead });
      if (!envelope) continue; // nothing new (or nothing pushable) for this member
      const out = await federatedDrop({
        origin: new URL(sub.url).origin, kind: 'inbox', id: sub.inbox,
        token: sub.pushToken,
        bodyText: JSON.stringify({
          // A Drop id is 16-22 base64url chars (INBOX_DROP_ID_RE); a UUID is 36
          // and the Inbox rejects it with 400 bad-id, so every push would fail.
          id: b64u.enc(crypto.getRandomValues(new Uint8Array(16))),
          ts: Math.floor(now / 1000), kind: 'push', ct: envelope.ct,
        }),
        selfOrigin: this.env.PUBLIC_URL, allowedHosts: fedHosts(this.env),
      });
      // 202 and 409 both mean the Drop is stored (§7.4); advance only then.
      if (out.ok) {
        store.recordOk(sub.tag);
        store.setPushCursor(sub.tag, envelope.upto);
      } else {
        store.recordFail(sub.tag);
      }
      if (store.failCount(sub.tag) >= 3) store.markDegraded(sub.tag);
    }
    if (store.subs().length) await this.#armPushLoop(store);
  }

  async alarm() {
    try { return await this.#alarmInner(); } finally { this.#report(); }
  }

  async #alarmInner() {
    const gid = this.#storeGid;
    if (gid) {
      const store = this.#ensure(gid);
      await store.prune(true);
      // SRV-09: idle deleted/empty groups should not keep ciphertext forever.
      const h = store.head();
      const meta = store.meta();
      if (meta?.deleted && h.seqHead === 0 && h.oldestSeq === null && this.ctx.getWebSockets().length === 0 && !store.subs().length) {
        try { await this.ctx.storage.deleteAll(); } catch {}
        this.#store = null;
        this.#storeGid = null;
        return;
      }
      // opt-6 §7.6: stop outbound pushes while FROZEN; the cursor does not advance and the alarm resumes after quota resets.
      const refreshing = this.#refreshGov();
      if (this.#gov.at === 0 && refreshing !== null) await refreshing;
      if (this.#effState() === 'frozen') { await this.#armPushLoop(store); }
      else { await this.#pushLoop(gid); }
    }
    await this.#armRetention();
  }

  /** Take the stricter of the account state and this group's fair cap (§6.5, §6.6). */
  #effState() {
    return maxState(this.#gov.state, groupLocalState(this.#groupRowsW, this.#groupCap));
  }

  #quotaFrame() {
    const g = this.#gov;
    const state = this.#effState();
    const level = { ok: 'ok', throttle: 'info', saver: 'warn', frozen: 'crit' }[state] ?? 'ok';
    return { t: 'err', code: 'quota', state, level, resetAt: g.resetAt };
  }

  #applyGov(g) {
    if (!g || typeof g.state !== 'string') return;
    const prev = this.#effState();
    this.#gov = {
      state: g.state, level: typeof g.level === 'string' ? g.level : 'ok',
      pct: Number(g.pct) || 0, resetAt: Number(g.resetAt) || 0,
      reservePct: Number(g.reservePct) || 98, at: Date.now(),
    };
    if (Number.isSafeInteger(g.srcRowsW) && g.srcRowsW >= 0) this.#groupRowsW = g.srcRowsW;
    if (Number.isSafeInteger(g.groupWriteCap) && g.groupWriteCap > 0) this.#groupCap = g.groupWriteCap;
    const pace = reportPacing(this.#gov.pct);
    this.#meter.setPace(pace.reportEvery, pace.reportSec * 1000);
    // State change → broadcast to online members (outbound is free and does not consume seq; old clients treat it as a normal non-fatal error).
    if (prev !== this.#effState()) for (const ws of this.#authed()) this.#send(ws, this.#quotaFrame());
  }

  /**
   * Refresh the cached governor state at most every 60 s. Returns the pending
   * fetch (or null) so a caller with no state yet can wait for it instead of
   * admitting writes against the cold `ok` default: after DO hibernation that
   * default would let a FROZEN account keep writing.
   */
  #refreshGov() {
    if (!this.env.ADMISSION || Date.now() - this.#gov.at < 60_000) return null;
    if (this.#govFetching) return this.#govPending;
    this.#govFetching = true;
    const stub = this.env.ADMISSION.get(this.env.ADMISSION.idFromName('admission'));
    this.#govPending = stub.fetch('https://admission/', { method: 'POST', body: JSON.stringify({ op: 'governor' }) })
      .then((r) => r.json()).then((g) => this.#applyGov(g))
      // A failed read keeps the old state, but backs the next try off by the
      // same 60 s instead of retrying on every message.
      .catch(() => { this.#gov = { ...this.#gov, at: Date.now() }; })
      .finally(() => { this.#govFetching = false; this.#govPending = null; });
    this.ctx.waitUntil(this.#govPending);
    return this.#govPending;
  }

  /** Reserved lane: when FROZEN the app stops writing; commits are allowed up to QUOTA_RESERVE_PCT. */
  #quotaGate(kind) {
    const g = this.#gov;
    // The reserved-lane percentage is based on account usage: when a group exceeds its fair cap, commits can still write up to 98% of the account.
    return admitWrite({ state: this.#effState(), pct: g.pct, kind, reservePct: g.reservePct });
  }

  /** opt-6 §7.2: over-rate is only a soft reject (`rate` + retryMs); disconnect only after > 20 repeats within 60 s. */
  #softReject(ws, perSec) {
    const a = ws.deserializeAttachment() ?? {};
    const now = Date.now();
    const fresh = !a.strikeSince || now - a.strikeSince >= 60_000;
    const strikes = fresh ? 1 : (a.strikes ?? 0) + 1;
    try { ws.serializeAttachment({ ...a, strikes, strikeSince: fresh ? now : a.strikeSince }); } catch {}
    if (strikes > num(this.env.GROUP_RATE_STRIKES, 20)) {
      this.#send(ws, { t: 'err', code: 'rate' });
      try { ws.close(1008, 'rate'); } catch {}
      return;
    }
    const base = Math.ceil(1000 / Math.max(1, perSec));
    this.#send(ws, { t: 'err', code: 'rate', retryMs: base + Math.floor(rand01() * base) });
  }

  // GroupCore gets only four callbacks and does not import Worker APIs; rebuilding on each wake is fine.
  #core(gid) {
    const store = this.#ensure(gid);
    return new GroupCore({
      store,
      now: Date.now,
      env: this.#configEnv ?? this.env,
      send: (conn, frame) => this.#send(conn.ws, frame),
      broadcast: (frame) => {
        for (const ws of this.#authed()) this.#send(ws, frame);
      },
      sendAdmins: (frame) => {
        for (const ws of this.#authed()) {
          const a = ws.deserializeAttachment();
          if (a?.memberPub && store.isAdmin(a.memberPub)) this.#send(ws, frame);
        }
      },
      sendTag: (tag, frame) => {
        for (const ws of this.#authed()) {
          if (ws.deserializeAttachment()?.tag === tag) this.#send(ws, frame);
        }
      },
      replaceTag: (tag, keep) => {
        for (const ws of this.ctx.getWebSockets()) {
          if (ws === keep.ws) continue;
          const a = ws.deserializeAttachment();
          if (a?.tag !== tag) continue;
          try { ws.serializeAttachment({ ...a, replaced: true }); } catch {}
          try { ws.close(1000, 'replaced'); } catch {}
        }
      },
      closeTag: (tag, code, reason) => {
        for (const ws of this.ctx.getWebSockets()) {
          if (ws.deserializeAttachment()?.tag !== tag) continue;
          try { ws.close(code, reason); } catch {}
        }
      },
      closeAll: (code, reason) => {
        for (const ws of this.ctx.getWebSockets()) { try { ws.close(code, reason); } catch {} }
      },
      // §4.6: the challenge lives in the socket attachment (server-side state the client cannot see), so each connection costs 0 row writes.
      // Single-use: take clears it immediately; it expires after 30 s. The attachment survives DO hibernation wake-up.
      chal: {
        put: (conn, nonce) => {
          try {
            const a = conn.ws.deserializeAttachment() ?? {};
            conn.ws.serializeAttachment({ ...a, chal: nonce, chalExp: Date.now() + 30_000 });
          } catch {}
        },
        take: (conn) => {
          try {
            const a = conn.ws.deserializeAttachment() ?? {};
            if (typeof a.chal !== 'string') return null;
            conn.ws.serializeAttachment({ ...a, chal: null, chalExp: 0 });
            return Number(a.chalExp) > Date.now() ? { nonce: a.chal, exp: Number(a.chalExp) } : null;
          } catch { return null; }
        },
      },
    });
  }

  // Per tag 5 messages/s, burst 20 (P3 §2.8); quota in the attachment, not reset on hibernation wake-up.
  #take(ws, att) {
    const burst = num(this.env.GROUP_RATE_BURST, LOG_RATE.burst);
    const perSec = num(this.env.GROUP_RATE_PER_SEC, LOG_RATE.perSec);
    const now = Date.now();
    let tokens = Math.min(burst, (att.tokens ?? burst) + ((now - (att.last ?? now)) / 1000) * perSec);
    const ok = tokens >= 1;
    if (ok) tokens -= 1;
    try { ws.serializeAttachment({ ...att, tokens, last: now, deadline: 0 }); } catch {}
    return ok;
  }

  // SRV-08: stateless /post has no WS attachment; keep per-tag buckets in memory.
  #tagTake(tag) {
    if (typeof tag !== 'string' || tag.length === 0) return false;
    this.#tagBuckets ??= new Map();
    let b = this.#tagBuckets.get(tag);
    if (!b) {
      b = new FrameBucket({
        burst: num(this.env.GROUP_RATE_BURST, LOG_RATE.burst),
        perSec: num(this.env.GROUP_RATE_PER_SEC, LOG_RATE.perSec),
      });
      this.#tagBuckets.set(tag, b);
      if (this.#tagBuckets.size > 512) {
        const first = this.#tagBuckets.keys().next().value;
        if (first) this.#tagBuckets.delete(first);
      }
    }
    return b.take();
  }

  #roomTake() {
    this.#roomBucket ??= new FrameBucket({
      burst: num(this.env.GROUP_ROOM_BURST, LOG_ROOM_RATE.burst),
      perSec: num(this.env.GROUP_ROOM_PER_SEC, LOG_ROOM_RATE.perSec),
    });
    return this.#roomBucket.take();
  }

  async fetch(req) {
    try { return await this.#fetchInner(req); } finally { this.#report(); }
  }

  async #fetchInner(req) {
    const url = new URL(req.url);
    const m = /^\/g\/([A-Za-z0-9_-]{22})(\/create|\/admin|\/sub|\/post|\/log|\/ws|\/voice-member)?$/.exec(url.pathname);
    if (!m) return new Response('bad request', { status: 400 });
    const gid = m[1];
    let store;
    try { store = this.#ensure(gid); } catch { return new Response('bad group', { status: 400 }); }

    if (m[2] === '/create') {
      if (req.method !== 'POST') return new Response('method', { status: 405 });
      const text = await req.text();
      if (text.length > GROUP_CREATE_BODY_MAX) return json({ error: 'too-large' }, 413);
      let body; try { body = JSON.parse(text); } catch { return json({ error: 'bad-json' }, 400); }
      if (!body || body.gid !== gid) return json({ error: 'bad-create' }, 400);
      let r;
      try {
        r = store.create({ ownerPub: body.ownerPub, ownerTag: await ownerTagFor(body.ownerPub) });
      } catch { return json({ error: 'bad-create' }, 400); }
      if (r.conflict) return json({ error: 'gid-taken' }, 409);
      return json({ ok: true, created: r.created }, r.created ? 201 : 200);
    }

    if (m[2] === '/admin') {
      if (req.method !== 'POST') return new Response('method', { status: 405 });
      const text = await req.text();
      if (text.length > GROUP_ADMIN_BODY_MAX) return json({ error: 'too-large' }, 413);
      let action; try { action = JSON.parse(text); } catch { return json({ error: 'bad-json' }, 400); }
      // Admin actions are the reserved lane: allowed up to QUOTA_RESERVE_PCT,
      // not while the app lane is frozen and not ungated.
      const refreshing = this.#refreshGov();
      if (this.#gov.at === 0 && refreshing !== null) await refreshing;
      const gate = this.#quotaGate('commit');
      if (!gate.ok) {
        return json({ error: 'quota-frozen', resetAt: this.#gov.resetAt }, 429,
          { 'retry-after': String(Math.max(1, Math.ceil((this.#gov.resetAt + 600_000 - Date.now()) / 1000))) });
      }
      const r = await this.#core(gid).admin(action);
      return json(r.body, r.status);
    }

    // §9.4 stateless send. The member signs canon('post', …) with its tag's
    // device key; the DO verifies locally so the free Worker spends no CPU.
    if (m[2] === '/post') {
      if (req.method !== 'POST') return json({ error: 'method' }, 405);
      const text = await req.text();
      if (text.length > GROUP_POST_BODY_MAX) return json({ error: 'too-large' }, 413);
      let body; try { body = JSON.parse(text); } catch { return json({ error: 'bad-json' }, 400); }
      this.#refreshGov();
      const gate = this.#quotaGate(body?.kind === 'commit' ? 'commit' : 'app');
      if (!gate.ok) {
        return json({ error: 'quota-frozen', resetAt: this.#gov.resetAt }, 429,
          { 'retry-after': String(Math.max(1, Math.ceil((this.#gov.resetAt + 600_000 - Date.now()) / 1000))) });
      }
      // SRV-08: apply the same per-tag and per-room rate limits as WS appends.
      if (!this.#roomTake()) return json({ error: 'rate' }, 429, { 'retry-after': '1' });
      if (typeof body?.tag !== 'string' || !this.#tagTake(body.tag)) return json({ error: 'rate' }, 429, { 'retry-after': '1' });
      const r = await this.#core(gid).postFrame(body);
      return json(r, r.status);
    }

    // §9.2 catch-up: `X-Sig: <tag>.<ts>.<sig>` is verified by the DO holding the tag binding.
    if (m[2] === '/log') {
      if (req.method !== 'GET') return json({ error: 'method' }, 405);
      const afterText = url.searchParams.get('after') ?? '';
      if (!/^\d+$/.test(afterText)) return json({ error: 'bad-after' }, 400);
      const r = await this.#core(gid).logFetch({
        after: Number(afterText), xSig: req.headers.get('x-sig') ?? '',
      });
      return json(r, r.status);
    }

    // Voice meetings (docs/chat/p2p-chat-voice-room-plan.md §6): the GroupVoice DO asks "is this tag currently a member, admin,
    // or owner" at admission, on every admin action, and every five minutes when re-verifying. Read-only; only DOs in the same Worker can reach it —
    // the Worker's group routes are explicit regexes (groupWs, groupHead, ...), and none forwards this path.
    if (m[2] === '/voice-member') {
      if (req.method !== 'GET') return json({ error: 'method' }, 405);
      return json({ member: store.voiceMember(url.searchParams.get('tag') ?? '') });
    }

    // §9.2: home-push subscription. The member signature (`canon('sub', …)`, §22.3) claims member identity;
    // the group DO stores the token and does an HTTPS Drop to that member's Inbox (≤ 6 subrequests per member per day, §18).
    if (m[2] === '/sub') {
      if (req.method !== 'PUT' && req.method !== 'DELETE') return new Response('method', { status: 405 });
      const text = await req.text();
      if (text.length > 4096) return json({ error: 'too-large' }, 413);
      let body; try { body = JSON.parse(text); } catch { return json({ error: 'bad-json' }, 400); }
      if (!body || typeof body !== 'object' || Array.isArray(body)) return json({ error: 'bad-sub' }, 400);

      // §9.2: unsubscribing is signed by the member over `subDeleteBytes`, carrying only these four fields to avoid smuggling other meanings.
      if (req.method === 'DELETE') {
        const keys = ['gid', 'tag', 'ts', 'sig'];
        if (Object.keys(body).length !== keys.length || keys.some((k) => !Object.prototype.hasOwnProperty.call(body, k))
            || body.gid !== gid) return json({ error: 'bad-sub' }, 400);
        const r = await store.delSub({ tag: body.tag, ts: body.ts, sig: body.sig });
        if (!r.ok) return json({ error: r.error }, r.status);
        return json({ ok: true, deleted: r.deleted });
      }

      if (body.mode !== 'home-push') return json({ error: 'bad-sub' }, 400);
      const r = await store.putSub({
        tag: body.tag, mode: body.mode, url: body.drop?.url, inbox: body.drop?.inbox,
        capId: body.drop?.capId, pushToken: body.drop?.token, srcTag: body.drop?.srcTag,
        rev: body.drop?.rev, ts: body.ts, sig: body.sig,
      });
      if (!r.ok) return json({ error: r.error }, r.status);

      // §9.2 #3: a stored token does not mean that Inbox actually registered it. Rate-limit first, then do a single-use
      // nonce challenge against the member's home; until it passes, `subs()` does not treat this row as pushable.
      if (!store.subAttemptAllowed(body.tag)) {
        store.dropSub(body.tag);
        return rate429('too-many-attempts', 3600, { reason: 'verify-attempts' });
      }
      store.recordSubAttempt(body.tag);
      const proof = await verifyPushSubscription({
        url: body.drop?.url, inbox: body.drop?.inbox, token: body.drop?.token,
        selfOrigin: this.env.PUBLIC_URL, allowedHosts: fedHosts(this.env),
      });
      if (!proof.ok) {
        store.dropSub(body.tag);
        return json({ error: 'verify-failed' }, 403);
      }
      store.markSubVerified(body.tag);
      await this.#armPushLoop(store);
      return json({ ok: true });
    }

    // HEAD returns only existence and seq_head; it leaks no members, roles or epoch.
    if (req.method === 'HEAD') {
      const meta = store.meta();
      if (!meta) return new Response(null, { status: 404, headers: { ...CORS, 'x-group-exists': '0' } });
      if (meta.deleted) return new Response(null, { status: 410, headers: { ...CORS, 'x-group-exists': '0' } });
      return new Response(null, {
        status: 200,
        headers: { ...CORS, 'x-group-exists': '1', 'x-group-seq-head': String(meta.seqHead) },
      });
    }

    if (!m[2]) return new Response('not found', { status: 404 });
    if (req.headers.get('Upgrade') !== 'websocket') return new Response('expected websocket', { status: 426 });
    const meta = store.meta();
    if (!meta || meta.deleted) return new Response('gone', { status: 410 });
    // opt-6.1 §13 A3: only WebSocket connections need the group cap; HEAD (/heads, up to 100 per batch),
    // /post, /log, /sub and /admin no longer hit the Admission DO for this.
    const cfg = await readRuntimeConfig(this.env);
    this.#configEnv = { ...this.env, GROUP_MAX_MEMBERS: String(cfg.groupMaxMembers) };
    if (cfg.gov) this.#applyGov(cfg.gov);
    const maxMembers = cfg.groupMaxMembers;
    // Lowering the cap does not kick anyone (§0.4 #7): bound members must still be able to connect, so the connection cap is never below the current member count.
    const seats = Math.max(maxMembers, Math.min(store.memberCount(), 100));
    const maxConns = Math.min(num(this.env.GROUP_MAX_CONNS, seats), seats);
    const sockets = this.ctx.getWebSockets();
    const authedCount = sockets.filter((s) => s.deserializeAttachment()?.authed === true).length;
    const unauthMax = Math.min(num(this.env.GROUP_UNAUTH_MAX, 4), 8);
    // GRP-05: count only authenticated sockets toward the group seat cap and keep
    // a small, short-lived unauthenticated budget so pre-auth sockets cannot DoS
    // legitimate members.
    if (authedCount >= maxConns) return new Response('group full', { status: 409 });
    const unauth = sockets
      .filter((s) => s.deserializeAttachment()?.authed !== true)
      .sort((a, b) => (a.deserializeAttachment()?.last ?? 0) - (b.deserializeAttachment()?.last ?? 0));
    if (unauth.length >= unauthMax) {
      const victim = unauth[0];
      try { victim?.close(1013, 'unauth-full'); } catch {}
    }

    const { 0: client, 1: server } = new WebSocketPair();
    this.ctx.acceptWebSocket(server);
    const now = Date.now();
    const burst = num(this.env.GROUP_RATE_BURST, LOG_RATE.burst);
    const firstMs = Math.min(num(this.env.GROUP_FIRST_FRAME_SEC, 10), 3) * 1000;
    const cid = crypto.randomUUID();
    server.serializeAttachment({
      gid, cid, authed: false, tag: null, memberPub: null,
      deadline: now + firstMs, tokens: burst, last: now,
    });
    try { this.#core(gid).start({ cid, ws: server, authed: false }); } catch {}
    this.ctx.waitUntil(new Promise((res) => setTimeout(() => {
      try { if (!server.deserializeAttachment()?.authed) server.close(1008, 'auth'); } catch {}
      res();
    }, firstMs)));
    const tokenProto = url.searchParams.get('_wsproto') || (readWsProtocols(req).find((p) => p.startsWith(WS_AUTH_PROTOCOL_PREFIX)) ?? null);
    return new Response(null, { status: 101, webSocket: client, headers: tokenProto ? { 'Sec-WebSocket-Protocol': tokenProto } : undefined });
  }

  async webSocketMessage(ws, msg) {
    try { return await this.#wsInner(ws, msg); } finally { this.#report(); }
  }

  async #wsInner(ws, msg) {
    const att = ws.deserializeAttachment();
    if (!att?.gid) { try { ws.close(1011, 'state'); } catch {} return; }
    if (typeof msg !== 'string') { try { ws.close(1003, 'text only'); } catch {} return; }
    if (msg.length > LOG_MAX_FRAME) { try { ws.close(1009, 'too big'); } catch {} return; }
    if (att.deadline) { try { ws.serializeAttachment({ ...att, deadline: 0 }); } catch {} }
    if (!this.#take(ws, att)) {
      this.#softReject(ws, num(this.env.GROUP_RATE_PER_SEC, LOG_RATE.perSec));
      return;
    }
    // Group throughput 50 messages/s: only appends count; control frames do not consume quota.
    // Decide on the PARSED frame, never on the raw text: JSON key order and
    // escapes are free, so a regex would let `{"id":…,"t":"m"}` skip the gate.
    let frame = null;
    try { const f = JSON.parse(msg); if (f && typeof f === 'object' && !Array.isArray(f)) frame = f; } catch { /* not JSON: never an append */ }
    const isAppend = att.authed && frame?.t === 'm';
    if (isAppend && !this.#roomTake()) {
      this.#softReject(ws, num(this.env.GROUP_ROOM_PER_SEC, LOG_ROOM_RATE.perSec));
      return;
    }
    if (isAppend) {
      const refreshing = this.#refreshGov();
      // No governor state yet (fresh DO or after hibernation): wait for the
      // first read instead of admitting against the cold `ok` default.
      if (this.#gov.at === 0 && refreshing !== null) await refreshing;
      const gate = this.#quotaGate(frame?.kind === 'commit' ? 'commit' : 'app');
      if (!gate.ok) { this.#send(ws, { t: 'err', code: 'quota-frozen', resetAt: this.#gov.resetAt }); return; }
    }
    const conn = { cid: att.cid, authed: att.authed, tag: att.tag, memberPub: att.memberPub, ws };
    try {
      await this.#core(att.gid).message(conn, msg);
    } catch {
      this.#send(ws, { t: 'err', code: 'internal' });
      try { ws.close(1011, 'internal'); } catch {}
      return;
    }
    // GroupCore only mutates conn; identity must be written back to the attachment, or it forgets who it is after hibernation.
    const next = ws.deserializeAttachment() ?? att;
    try {
      ws.serializeAttachment({
        ...next, authed: conn.authed, tag: conn.tag, memberPub: conn.memberPub, deadline: 0,
      });
    } catch {}
    // A just-authenticated offline member: after hello, send the current quota state (§6.8 offline member notification).
    if (!att.authed && conn.authed && this.#effState() !== 'ok') this.#send(ws, this.#quotaFrame());
  }

  webSocketClose(ws) { try { ws.close(1000, 'bye'); } catch {} }
  webSocketError(ws) { try { ws.close(1011, 'error'); } catch {} }
}

// Group voice meetings (docs/chat/p2p-chat-voice-room-plan.md §5–§8): one GroupVoice DO per group.
// All rules live in VoiceCore in protocol/voice.js (pure logic with its own tests); this class only does what it does not:
//   - connection object ownership: the core mutates "the same batch" of objects in place; changed ones are written back to the WebSocket attachment and rebuilt from it when the DO wakes;
//   - send the messages the core wants sent and close the connections it wants closed (write stage as gone before closing so hibernation does not leave it thinking it is still in the meeting);
//   - audio: the core only decides "forward to whom"; this class sends the same bytes out;
//   - alarm: the core says the next due time and this class sets it (only when there is no alarm or it is earlier).
// It does not use this.#meter.wrap (no SQL; meeting records go in KV) or setInterval/setTimeout (DOs hibernate, so timing relies on alarms only).
// A DO holds at most 64 connections at once (50 meeting cap + 4 unadmitted + headroom).
const VOICE_MAX_SOCKETS = 64;

export class GroupVoice extends DurableObject {
  #core = null;
  #gid = null;
  // Node quota (the Admission DO's governor): asked only when someone wants to "start a new meeting", cached 60 s. Ongoing meetings and joins do not consult it.
  #gov = { state: 'ok', at: 0 };
  // id → connection object / WebSocket. The core's getPeers() returns exactly these objects.
  #conns = new Map();
  #sockets = new Map();

  #boot(gid) {
    if (this.#core !== null && this.#gid === gid) return this.#core;
    const env = this.env;
    this.#gid = gid;
    this.#core = new VoiceCore({
      gid,
      store: {
        get: async () => (await this.ctx.storage.get('m')) ?? null,
        put: async (m) => { if (m === null) await this.ctx.storage.delete('m'); else await this.ctx.storage.put('m', m); },
      },
      // Read-only internal query to the group DO (reachable only from DOs inside the Worker; see /voice-member in Group.#fetchInner).
      lookup: async (tag) => {
        _admissionRecord(env, 'GROUP');
        const res = await env.GROUP.get(env.GROUP.idFromName(gid)).fetch(`https://group/g/${gid}/voice-member?tag=${encodeURIComponent(tag)}`);
        if (!res.ok) throw new Error('voice-lookup-' + res.status);
        return (await res.json())?.member ?? null;
      },
      getPeers: () => [...this.#conns.values()],
      maxMembers: Math.min(50, effectiveGroupMaxMembers(env)),
      verify: (pub, sig, bytes) => guard.p256Verify(pub, sig, bytes),
      admitStart: () => this.#admitStart(),
    });
    return this.#core;
  }

  // When quota is exhausted (governor state frozen) no new meetings are opened; other states open as usual. If it cannot be asked (no binding, the other side errors), allow: not knowing is not a reason to deny.
  async #admitStart() {
    const env = this.env;
    if (!env.ADMISSION) return true;
    if (Date.now() - this.#gov.at >= 60_000) {
      _admissionRecord(env, 'ADMISSION');
      const stub = env.ADMISSION.get(env.ADMISSION.idFromName('admission'));
      const g = await (await stub.fetch('https://admission/', { method: 'POST', body: JSON.stringify({ op: 'governor' }) })).json();
      if (g && typeof g.state === 'string') this.#gov = { state: g.state, at: Date.now() };
    }
    return this.#gov.state !== 'frozen';
  }

  // Memory is empty after hibernation wake-up but connections remain: rebuild objects from each connection's attachment.
  #sync() {
    const live = new Set();
    for (const ws of this.ctx.getWebSockets()) {
      const att = ws.deserializeAttachment();
      if (!att?.id) continue;
      live.add(att.id);
      this.#sockets.set(att.id, ws);
      if (!this.#conns.has(att.id)) {
        const { gid: _gid, ...conn } = att;
        this.#conns.set(att.id, conn);
      }
    }
    for (const id of [...this.#conns.keys()]) {
      if (!live.has(id)) { this.#conns.delete(id); this.#sockets.delete(id); }
    }
  }

  #save(id) {
    const ws = this.#sockets.get(id);
    const conn = this.#conns.get(id);
    if (!ws || !conn) return;
    try { ws.serializeAttachment({ ...conn, gid: this.#gid }); } catch {}
  }

  async #apply(fx, sender) {
    for (const o of fx.out) { try { this.#sockets.get(o.to)?.send(o.text); } catch {} }
    // The connection that sent the message is always written back: lastSeenAt changes on every message, but the core only marks dirty on state changes.
    const ids = new Set(fx.dirty);
    if (sender) ids.add(sender.id);
    for (const id of ids) this.#save(id);
    for (const c of fx.close) {
      this.#save(c.id);
      try { this.#sockets.get(c.id)?.close(c.code, c.reason); } catch {}
    }
    await this.#arm();
  }

  async #arm() {
    const at = await this.#core.nextAlarmAt();
    if (at === null) return;
    const cur = await this.ctx.storage.getAlarm();
    if (cur === null || at < cur) await this.ctx.storage.setAlarm(Math.max(at, Date.now() + 100));
  }

  async fetch(req) {
    const url = new URL(req.url);
    const m = /^\/g\/([A-Za-z0-9_-]{22})\/voice$/.exec(url.pathname);
    if (!m) return new Response('bad request', { status: 400 });
    if (req.headers.get('Upgrade') !== 'websocket') return new Response('expected websocket', { status: 426 });
    if (this.ctx.getWebSockets().length >= VOICE_MAX_SOCKETS) return new Response('voice full', { status: 503 });
    const gid = m[1];
    // On alarm wake-up there is no connection to ask for the gid, so remember it.
    if (this.#gid !== gid) await this.ctx.storage.put('gid', gid);
    this.#sync();
    const core = this.#boot(gid);
    const { 0: client, 1: server } = new WebSocketPair();
    this.ctx.acceptWebSocket(server);
    const conn = newConn(crypto.randomUUID());
    server.serializeAttachment({ ...conn, gid });
    this.#conns.set(conn.id, conn);
    this.#sockets.set(conn.id, server);
    await this.#apply(await core.open(conn), conn);
    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws, msg) {
    const att = ws.deserializeAttachment();
    if (!att?.id || typeof att.gid !== 'string') { try { ws.close(1011, 'state'); } catch {} return; }
    if (this.#core === null || !this.#conns.has(att.id)) this.#sync();
    const core = this.#boot(att.gid);
    const conn = this.#conns.get(att.id);
    if (!conn) { try { ws.close(1011, 'state'); } catch {} return; }
    if (typeof msg === 'string') {
      try {
        await this.#apply(await core.message(conn, msg), conn);
      } catch {
        try { ws.close(1011, 'internal'); } catch {}
      }
      return;
    }
    // Binary = audio: the core only decides whom to forward to; the bytes are passed through untouched.
    const r = core.audio(conn, msg);
    for (const id of r.to) { try { this.#sockets.get(id)?.send(msg); } catch {} }
  }

  async alarm() {
    const gid = this.#gid ?? (await this.ctx.storage.get('gid'));
    if (typeof gid !== 'string') return;
    this.#sync();
    await this.#apply(await this.#boot(gid).alarm(), null);
  }

  async #gone(ws) {
    const att = ws.deserializeAttachment();
    try { ws.close(1000, 'bye'); } catch {}
    if (!att?.id || typeof att.gid !== 'string') return;
    const core = this.#boot(att.gid);
    if (!this.#conns.has(att.id)) this.#sync();
    let conn = this.#conns.get(att.id);
    if (!conn) {
      const { gid: _gid, ...rest } = att;
      conn = rest;
      this.#conns.set(att.id, conn);
      this.#sockets.set(att.id, ws);
    }
    // A connection the core closed itself is already gone (its attachment was written too); do not process it as "leaving the meeting" again.
    if (conn.stage !== 'gone') await this.#apply(await core.close(conn), null);
    this.#conns.delete(att.id);
    this.#sockets.delete(att.id);
  }

  async webSocketClose(ws) { await this.#gone(ws); }
  async webSocketError(ws) { await this.#gone(ws); }
}
