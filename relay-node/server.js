#!/usr/bin/env node
// pmc-relay (Node edition) — portable implementation of the same protocol as the Cloudflare Worker version
// Does one thing: forwards text frames between the two ends of a room (the payload is end-to-end encrypted ciphertext). No parsing, no message storage.
//
// Modes (RELAY_MODE):
//   private   (default) shared key: k=<RELAY_TOKEN>. Depends only on ws.
//   allowlist address-signature login, and the address must be in RELAY_ALLOWLIST
//   open      address-signature login, any address can use it, but with rate limits and quotas
//   open / allowlist need ethers (to verify EIP-712 signatures); in these modes RELAY_TOKEN is "the secret the server uses to issue session tokens" and is not given to users.
//
// Protocol (identical item by item to the Worker version, jointly verified by the conformance/ tests):
//   GET /                           health check {"app":"pmc-relay","v":1,"configured":true,"impl":"node","mode":"private"}
//   GET /auth/v2/challenge, POST /auth/v2/login   (open / allowlist) strict login: signature binds the node, frontend origin (checked against the Origin header), single-use nonce, signing time, (optional) device public key; failure backoff
//   GET /auth/v2/pop-challenge      single-use proof-of-possession challenge; a device-bound token must supply pub, pn, ps when upgrading the WebSocket (bearer tokens are always rejected when REQUIRE_POP=1)
//   GET /auth/challenge             (open / allowlist) obtain a challenge
//   POST /auth/login                (open / allowlist) {address, challenge, expiry, sig} → { token, exp, address }
//   GET /turn-cred?k=<key or session token>   TURN short-term credentials (requires TURN_URLS and TURN_SECRET; otherwise 404)
//   GET|PUT /dir/<sha256 hex>       directory carrier: stores inbox records signed by the address (enabled by default in open / allowlist)
//   GET /ws?room=<tag>&c=<id>&k=<key or session token>   upgrade to WebSocket; room and c are 16–64 characters [A-Za-z0-9_-]
//   HEAD /r/<roomId>                Room Log status: x-log-seq-head, x-log-oldest-seq, x-log-last-h; unknown room 404
//   GET /r/<roomId>/ws              upgrade to Room Log WebSocket; the first frame must be auth (room capability)
//   Worker → client: "d:<content>" (forwarded from the peer), "c:<JSON>" (control: hello / peer join|leave / replaced)
//   client → Worker: any text frame (forwarded to the others in the room); the text "ping" returns "pong"
//   Limits: 2 devices per room, 64 KB per message; a 3rd device gets 409; a bad key gets 403 (private) / 401 (open); quota 429; malformed 400; non-WebSocket request 426
//   Reconnecting with the same c → replaces the old connection (old one closes 4000); notify the peer leave first, then join
import http from 'node:http';
import { createHash, timingSafeEqual } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { WebSocketServer } from 'ws';
import { b64u } from '../protocol/crypto.js';
import {
  LogStore, readLogState, LOG_MAX_FRAME, LOG_MAX_PEERS, parseLogFrame,
  LOG_RATE, LOG_ROOM_RATE, LOG_SYNC_PAGE,
} from '../protocol/log.js';
import { FrameBucket } from '../protocol/limits.js';

const MAX_PEERS = 2;
const MAX_FRAME = 64 * 1024;
const TAG_RE = /^[A-Za-z0-9_-]{16,64}$/;
const WS_AUTH_PROTOCOL_PREFIX = 'tp-relay-auth.';
const WS_POP_PUB_PREFIX = 'tp.pop.pub.';
const WS_POP_N_PREFIX = 'tp.pop.n.';
const WS_POP_S_PREFIX = 'tp.pop.s.';
const WS_PROTO_TOKEN_RE = /^[A-Za-z0-9_-]+$/;

const readWsProtocols = (req) => String(req.headers['sec-websocket-protocol'] ?? '').split(',').map((s) => s.trim()).filter(Boolean);
const decodeWsProtoValue = (prefix, p) => {
  if (!p.startsWith(prefix)) return null;
  const v = p.slice(prefix.length);
  if (!v || !WS_PROTO_TOKEN_RE.test(v)) return null;
  try { return Buffer.from(b64u.dec(v)).toString('utf8'); } catch { return null; }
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

const sha = (s) => createHash('sha256').update(s).digest();
// Compare fixed-length hashes; an unset or too-short key is always rejected (secure by default)
const tokenOk = (given, expected) =>
  !!expected && expected.length >= 16 && timingSafeEqual(sha(given), sha(expected));

const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET,PUT,POST,OPTIONS', 'access-control-allow-headers': 'content-type' };

export function createRelay({
  token = process.env.RELAY_TOKEN ?? '', mode = process.env.RELAY_MODE ?? 'private',
  allowlist = process.env.RELAY_ALLOWLIST ?? '', nodeId = process.env.PUBLIC_URL ?? null, allowInsecure = false,
  trustProxy = false, sessionTtlSec = 900, challengeTtlSec = 120, dir = null, dirMax = 10_000,
  limits = {}, heartbeatMs = 30_000,
  turnUrls = process.env.TURN_URLS ?? '', turnSecret = process.env.TURN_SECRET ?? '', turnTtlSec = Number(process.env.TURN_TTL_SEC ?? 3600),
  allowedOrigins = process.env.ALLOWED_ORIGINS ?? '', allowNoOrigin = process.env.ALLOW_NO_ORIGIN === '1',
  // v1 login is the weaker one (bearer tokens, reusable challenge): off unless explicitly opted in with 0.
  disableLoginV1 = process.env.DISABLE_LOGIN_V1 !== '0', requirePop = process.env.REQUIRE_POP === '1', revokeTtlSec = Number(process.env.REVOKE_TTL_SEC ?? 604800),
  authFailThreshold = Number(process.env.AUTH_FAIL_THRESHOLD ?? 5), authFailBlockSec = Number(process.env.AUTH_FAIL_BLOCK_SEC ?? 60),
  log = process.env.LOG_ENABLED !== '0', logDbPath = process.env.LOG_DB_PATH ?? ':memory:',
  logMaxBytes = Number(process.env.LOG_MAX_BYTES ?? 20 * 1024 * 1024),
  logRetentionMs = Number(process.env.LOG_RETENTION_MS ?? 30 * 24 * 3600 * 1000),
  logFirstFrameSec = Number(process.env.LOG_FIRST_FRAME_SEC ?? 10),
  logRate = { burst: Number(process.env.LOG_RATE_BURST ?? LOG_RATE.burst), perSec: Number(process.env.LOG_RATE_PER_SEC ?? LOG_RATE.perSec) },
  logRoomRate = { burst: Number(process.env.LOG_ROOM_BURST ?? LOG_ROOM_RATE.burst), perSec: Number(process.env.LOG_ROOM_PER_SEC ?? LOG_ROOM_RATE.perSec) },
} = {}) {
  if (!['private', 'open', 'allowlist'].includes(mode)) throw new Error('RELAY_MODE must be private, open or allowlist');
  const L = {
    roomsMax: Number(process.env.LIMIT_ROOMS ?? 20), roomsWindowSec: Number(process.env.LIMIT_ROOM_WINDOW_SEC ?? 600),
    connectsPerMin: Number(process.env.LIMIT_CONNECTS_PER_MIN ?? 30), putsPerHour: Number(process.env.LIMIT_DIR_PUT_PER_HOUR ?? 30),
    loginsPerMin: Number(process.env.LIMIT_LOGINS_PER_MIN ?? 20), frameBurst: Number(process.env.LIMIT_FRAME_BURST ?? 100),
    framePerSec: Number(process.env.LIMIT_FRAMES_PER_SEC ?? 50), popsPerMin: Number(process.env.LIMIT_POP_PER_MIN ?? 120), firstFrameSec: Number(process.env.LIMIT_FIRST_FRAME_SEC ?? 10), ...limits,
  };
  const dirOn = dir ?? mode !== 'private';
  const rooms = new Map();                                   // room -> Set<ws>
  const wsProtoByReq = new WeakMap();
  const wss = new WebSocketServer({
    noServer: true,
    maxPayload: 1024 * 1024,
    handleProtocols: (protocols, req) => {
      const wanted = wsProtoByReq.get(req);
      if (wanted && protocols.has(wanted)) return wanted;
      return false;
    },
  });
  const ctl = (ws, o) => { try { ws.send('c:' + JSON.stringify(o)); } catch {} };
  // Count only "open" connections: a connection that is closing (CLOSING) but has not finished the close handshake is not a room member
  const opened = (set) => [...(set ?? [])].filter((p) => p.readyState === 1);

  // Only open / allowlist need ethers: loaded lazily, private mode does not depend on it
  let libsP; const libs = () => (libsP ??= Promise.all([import('../protocol/auth.js'), import('../protocol/limits.js'), import('../protocol/dir.js'), import('../protocol/turn.js'), import('../protocol/guard.js')]).then(([auth, lim, dirlib, turn, guard]) => ({ auth, lim, dirlib, turn, guard })));
  const turnOn = !!turnSecret && turnSecret.length >= 16 && !!turnUrls;
  let allow = null; const allowReady = (async () => { if (mode === 'allowlist') allow = (await libs()).auth.parseAllowlist(allowlist); if (mode === 'allowlist' && !allow?.size) throw new Error('allowlist mode requires RELAY_ALLOWLIST'); })();
  allowReady.catch(() => {});
  // Strict login (/auth/v2, §14): origin allowlist, single-use nonce, failure backoff. Configuration errors (e.g. an invalid origin in ALLOWED_ORIGINS) fail at startup instead of silently allowing traffic
  let allowedSet = null, nonceStore = null, popNonces = null, fails = null;
  // Device revocation list (in memory; cleared on restart. Device-bound tokens expire after 15 minutes by default, so the impact is limited, but it is still a limitation): key = lowercase address + device hash
  const revoked = new Map(), REVOKE_MAX = 50_000;
  const isRevoked = (addr, dh) => { const k = `${addr.toLowerCase()}|${dh}`, e = revoked.get(k); if (e === undefined) return false; if (e <= Math.floor(Date.now() / 1000)) { revoked.delete(k); return false; } return true; };
  const addRevoked = (addr, dh) => { if (revoked.size >= REVOKE_MAX) revoked.delete(revoked.keys().next().value); revoked.set(`${addr.toLowerCase()}|${dh}`, Math.floor(Date.now() / 1000) + revokeTtlSec); };
  const v2Ready = (async () => {
    if (mode === 'private') return;
    const { guard } = await libs();
    allowedSet = guard.parseOrigins(allowedOrigins); nonceStore = new guard.NonceStore(); popNonces = new guard.NonceStore({ ttlSec: 60 });
    fails = new guard.FailureTracker({ threshold: authFailThreshold, baseBlockSec: authFailBlockSec });
  })();
  v2Ready.catch(() => {});

  const limiters = new Map();                                // key -> { lim, last }
  const limiterFor = async (key) => {
    const { lim } = await libs(); let e = limiters.get(key);
    if (!e) limiters.set(key, (e = { lim: new lim.Limits(L), last: 0 }));
    e.last = Date.now(); return e.lim;
  };
  const dirStore = new Map();                                // hash -> { rec, expiry }

  // Room Log (§5): one store per room. In the Node edition all rooms share the same SQLite file,
  // and the schema still carries a room column, using the same statements as the Worker's per-room DO.
  const logs = new Map();                                    // roomId -> { store, sockets:Set<ws>, bucket }
  let logDb = null;
  const logSql = () => {
    logDb ??= new DatabaseSync(logDbPath);
    return { all: (q, ...p) => logDb.prepare(q).all(...p).map((r) => ({ ...r })) };
  };
  const logFor = (room) => {
    let e = logs.get(room);
    if (!e) {
      e = {
        store: new LogStore({ sql: logSql(), room, maxBytes: logMaxBytes, retentionMs: logRetentionMs }),
        sockets: new Set(),
        bucket: new FrameBucket(logRoomRate),
      };
      logs.set(room, e);
    }
    return e;
  };
  // HEAD is an unauthenticated request, so it must not create a store/table (otherwise any roomId could flood the map and DB).
  // If the room is in memory, ask the store; otherwise read the existing database directly (including after a restart before anyone has connected).
  const logHeadOf = (room) => {
    const e = logs.get(room);
    if (e) return e.store.head();
    if (!logDb) { try { logDb = new DatabaseSync(logDbPath); } catch { return null; } }
    if (!logDb.prepare("SELECT 1 AS n FROM sqlite_master WHERE type = 'table' AND name = 'meta'").get()) return null;
    // The same reader the store uses (protocol/log.js), so HEAD and the room can never disagree.
    const st = readLogState({ all: (q, ...p) => logDb.prepare(q).all(...p).map((x) => ({ ...x })) }, room);
    if (!st.exists) return null;
    const oldest = logDb.prepare('SELECT MIN(seq) AS n FROM log WHERE room = ?').get(room);
    return {
      exists: true,
      seqHead: st.seq,
      oldestSeq: oldest?.n === null || oldest?.n === undefined ? null : Number(oldest.n),
      lastH: st.h,
    };
  };

  const ipOf = (req) => (trustProxy ? String(req.headers['x-forwarded-for'] ?? '').split(',')[0].trim() : '') || req.socket.remoteAddress || 'unknown';
  const myNode = async (req) => {
    if (nodeId) return nodeId;
    const { normalizeNode } = await import('../protocol/routing.js');
    return normalizeNode('https://' + (req.headers.host ?? '')) ?? '';
  };
  const send2 = (res, status, obj, headers) => { res.writeHead(status, { 'content-type': 'application/json', ...headers }); res.end(JSON.stringify(obj)); };
  const send = (res, status, obj, extra = {}) => { res.writeHead(status, { 'content-type': 'application/json', ...CORS, ...extra }); res.end(JSON.stringify(obj)); };
  // Request body over the limit: discard the excess data but still return 413 (cutting the connection directly would only show the client a connection reset);
  // only cut the connection when it is clearly flooding (more than 8 times the limit)
  const readBody = (req, max) => new Promise((resolve) => {
    let n = 0, over = false; const chunks = [];
    req.on('data', (c) => { n += c.length; if (n > max * 8) req.destroy(); else if (n > max) over = true; else if (!over) chunks.push(c); });
    req.on('end', () => resolve(over ? null : Buffer.concat(chunks).toString('utf8')));
    req.on('error', () => resolve(null));
  });

  const server = http.createServer(async (req, res) => {
    try {
      const { pathname } = new URL(req.url, 'http://x');
      if (req.method === 'OPTIONS') {
        if (mode !== 'private' && pathname.startsWith('/auth/v2/')) { await v2Ready; res.writeHead(204, (await libs()).guard.corsFor(req.headers.origin, allowedSet)); return res.end(); }
        res.writeHead(204, CORS); return res.end();
      }
      // ---- Strict login v2: signature binds the node, frontend origin, single-use nonce, signing time; origin checked against the browser's Origin header ----
      if (mode !== 'private' && pathname === '/auth/v2/challenge' && req.method === 'GET') {
        await v2Ready; const { guard } = await libs();
        return send2(res, 200, { version: 2, nonce: await nonceStore.issue(), node: await myNode(req), ttl: guard.LOGIN2_LIMITS.nonceTtlSec }, guard.corsFor(req.headers.origin, allowedSet));
      }
      // Proof-of-possession challenge: single use, 60 seconds; one is needed for every (re)connect, so the quota is looser than for login
      if (mode !== 'private' && pathname === '/auth/v2/pop-challenge' && req.method === 'GET') {
        await v2Ready; const { guard } = await libs(); const ip = ipOf(req);
        const blk = fails.blocked(ip); if (blk.blocked) return send2(res, 429, { error: 'blocked' }, { 'retry-after': String(blk.retryAfter) });
        const rl = (await limiterFor('ip:' + ip)).checkPop(); if (!rl.ok) return send2(res, 429, { error: rl.why }, { 'retry-after': String(rl.retryAfter) });
        return send2(res, 200, { nonce: await popNonces.issue(), ttl: 60 }, guard.corsFor(req.headers.origin, allowedSet));
      }
      // Revoke device: signed by the wallet (RevokeDevice, with the same single-use nonce, origin binding and time window as login); only devices under your own address can be revoked. The device's current connections are closed immediately
      if (mode !== 'private' && pathname === '/auth/v2/revoke' && req.method === 'POST') {
        await allowReady; await v2Ready; const { guard } = await libs();
        const cors = guard.corsFor(req.headers.origin, allowedSet), ip = ipOf(req);
        const blk = fails.blocked(ip); if (blk.blocked) return send2(res, 429, { error: 'blocked' }, { ...cors, 'retry-after': String(blk.retryAfter) });
        const rl = (await limiterFor('ip:' + ip)).checkLogin(); if (!rl.ok) return send2(res, 429, { error: rl.why }, { ...cors, 'retry-after': String(rl.retryAfter) });
        const text = await readBody(req, 2048); if (text === null) { fails.fail(ip); return send2(res, 413, { error: 'too-large' }, cors); }
        let body; try { body = JSON.parse(text); } catch { fails.fail(ip); return send2(res, 400, { error: 'bad-json' }, cors); }
        const r = await guard.verifyLoginStrict({ body, node: await myNode(req), originHeader: req.headers.origin, allowedOrigins: allowedSet, allowNoOrigin, kind: 'revoke', nonceStore });
        if (!r.ok) { fails.fail(ip); return send2(res, r.status, { error: r.why }, cors); }
        if (allow && !allow.has(r.address.toLowerCase())) { fails.fail(ip); return send2(res, 403, { error: 'not-allowed' }, cors); }
        fails.ok(ip);
        const dh = await guard.deviceHash(r.device); addRevoked(r.address, dh);
        let closed = 0;
        for (const set of rooms.values()) for (const ws of set) if (ws.meta?.dh === dh && ws.meta.address === r.address.toLowerCase()) { closed++; try { ws.close(4001, 'revoked'); } catch {} }
        return send2(res, 200, { ok: true, revoked: dh, closed }, cors);
      }
      if (mode !== 'private' && pathname === '/auth/v2/login' && req.method === 'POST') {
        await allowReady; await v2Ready; const { auth, guard } = await libs();
        const cors = guard.corsFor(req.headers.origin, allowedSet), ip = ipOf(req);
        const blk = fails.blocked(ip); if (blk.blocked) return send2(res, 429, { error: 'blocked' }, { ...cors, 'retry-after': String(blk.retryAfter) });
        const rl = (await limiterFor('ip:' + ip)).checkLogin(); if (!rl.ok) return send2(res, 429, { error: rl.why }, { ...cors, 'retry-after': String(rl.retryAfter) });
        const text = await readBody(req, 2048); if (text === null) { fails.fail(ip); return send2(res, 413, { error: 'too-large' }, cors); }
        let body; try { body = JSON.parse(text); } catch { fails.fail(ip); return send2(res, 400, { error: 'bad-json' }, cors); }
        const r = await guard.verifyLoginStrict({ body, node: await myNode(req), originHeader: req.headers.origin, allowedOrigins: allowedSet, allowNoOrigin, requireDevice: requirePop, nonceStore });
        if (!r.ok) { fails.fail(ip); return send2(res, r.status, { error: r.why }, cors); }
        if (allow && !allow.has(r.address.toLowerCase())) { fails.fail(ip); return send2(res, 403, { error: 'not-allowed' }, cors); }
        if (r.device && isRevoked(r.address, await guard.deviceHash(r.device))) return send2(res, 403, { error: 'device-revoked' }, cors);
        fails.ok(ip);
        const tok = r.device ? await guard.issuePopToken(token, { address: r.address, devicePub: r.device, ttlSec: sessionTtlSec }) : await auth.issueToken(token, r.address, { ttlSec: sessionTtlSec });
        return send2(res, 200, { token: tok, exp: Math.floor(Date.now() / 1000) + sessionTtlSec, address: r.address, bound: !!r.device }, cors);
      }
      if (pathname === '/') return send(res, 200, { app: 'pmc-relay', v: 1, configured: !!token && token.length >= 16, impl: 'node', mode, dir: dirOn, turn: turnOn, login2: mode !== 'private', loginDelegation: mode !== 'private', loginV1: mode !== 'private' && !disableLoginV1, pop: mode !== 'private', revoke: mode !== 'private', requirePop: mode !== 'private' && requirePop });
      if (pathname === '/ws') { res.writeHead(426); return res.end('expected websocket'); }
      if (log && req.method === 'HEAD') {
        const m = /^\/r\/([A-Za-z0-9_-]{16,64})$/.exec(pathname);
        if (m) {
          const h = logHeadOf(m[1]);
          if (!h?.exists) { res.writeHead(404); return res.end(); }
          res.writeHead(200, {
            'x-log-seq-head': String(h.seqHead),
            'x-log-oldest-seq': String(h.oldestSeq ?? 0),
            'x-log-last-h': h.lastH,
          });
          return res.end();
        }
      }
      if (log && req.method === 'GET' && /^\/r\/[A-Za-z0-9_-]{16,64}\/ws$/.test(pathname)) {
        res.writeHead(426); return res.end('expected websocket');
      }

      if (mode !== 'private' && !disableLoginV1 && pathname === '/auth/challenge' && req.method === 'GET') {
        await allowReady; const { auth } = await libs();
        return send(res, 200, { challenge: await auth.makeChallenge(token, { ttlSec: challengeTtlSec }), node: await myNode(req), ttl: challengeTtlSec });
      }
      if (mode !== 'private' && !disableLoginV1 && pathname === '/auth/login' && req.method === 'POST') {
        await allowReady; const { auth } = await libs();
        const lim = await limiterFor('ip:' + ipOf(req));
        const rl = lim.checkLogin(); if (!rl.ok) return send(res, 429, { error: rl.why }, { 'retry-after': String(rl.retryAfter) });
        const text = await readBody(req, 2048); if (text === null) return send(res, 413, { error: 'too-large' });
        let body; try { body = JSON.parse(text); } catch { return send(res, 400, { error: 'bad-json' }); }
        const r = await auth.verifyLogin({ secret: token, node: await myNode(req), body, allowlist: allow, ttlSec: sessionTtlSec });
        return r.ok ? send(res, 200, { token: r.token, exp: r.exp, address: r.address }) : send(res, r.status, { error: r.why });
      }
      // TURN short-term credentials: CH-TX-03 prefers Bearer auth, keeps legacy ?k= fallback.
      if (pathname === '/turn-cred' && req.method === 'GET') {
        if (!turnOn) return send(res, 404, { error: 'turn-not-configured' });
        await allowReady;
        const authz = String(req.headers.authorization ?? '');
        const bearer = authz.toLowerCase().startsWith('bearer ') ? authz.slice(7).trim() : '';
        const k = bearer || (new URL(req.url, 'http://x').searchParams.get('k') ?? '');
        let user = 'anon';
        if (mode === 'private') { if (!tokenOk(k, token)) return send(res, 403, { error: 'forbidden' }); }
        else {
          const { auth } = await libs(); const v = await auth.verifyToken(token, k);
          if (!v.ok) return send(res, 401, { error: v.why });
          if (allow && !allow.has(v.address)) return send(res, 403, { error: 'not-allowed' });
          user = v.address;
        }
        const rl = (await limiterFor('ip:' + ipOf(req))).checkLogin(); if (!rl.ok) return send(res, 429, { error: rl.why }, { 'retry-after': String(rl.retryAfter) });
        const { turn } = await libs();
        return send(res, 200, await turn.turnCredentials({ secret: turnSecret, urls: turn.parseTurnUrls(turnUrls), user, ttlSec: turnTtlSec }));
      }
      if (dirOn && pathname.startsWith('/dir/')) {
        await allowReady; const { dirlib } = await libs(); const hash = pathname.slice(5);
        if (!dirlib.HASH_RE.test(hash)) return send(res, 400, { error: 'bad-hash' });
        const cur = dirStore.get(hash); const t = Math.floor(Date.now() / 1000);
        if (cur && cur.expiry <= t) dirStore.delete(hash);
        if (req.method === 'GET') { const e = dirStore.get(hash); return e ? send(res, 200, e.rec) : send(res, 404, { error: 'not-found' }); }
        if (req.method === 'PUT') {
          const lim = await limiterFor('ip:' + ipOf(req));
          const rl = lim.checkPut(); if (!rl.ok) return send(res, 429, { error: rl.why }, { 'retry-after': String(rl.retryAfter) });
          const text = await readBody(req, dirlib.DIR_MAX_BODY + 1); if (text === null) return send(res, 413, { error: 'too-large' });
          const v = await dirlib.validatePut({ hash, bodyText: text, existing: dirStore.get(hash)?.rec, now: t, allowInsecure, allowlist: allow });
          if (!v.ok) return send(res, v.status, { error: v.why });
          dirStore.set(hash, { rec: v.record, expiry: v.expiry });
          if (dirStore.size > dirMax) { let k0, e0 = Infinity; for (const [k, e] of dirStore) if (e.expiry < e0) { e0 = e.expiry; k0 = k; } dirStore.delete(k0); }
          return send(res, 200, { ok: true, version: v.version });
        }
        return send(res, 405, { error: 'method' });
      }
      res.writeHead(404); res.end('not found');
    } catch { try { send(res, 500, { error: 'internal' }); } catch {} }
  });

  const refuse = (socket, code, text, headers = {}) => {
    const extra = Object.entries(headers).map(([k, v]) => `${k}: ${v}\r\n`).join('');
    socket.write(`HTTP/1.1 ${code} ${text}\r\nConnection: close\r\nContent-Length: 0\r\n${extra}\r\n`);
    socket.destroy();
  };

  const originAllowed = (req) => {
    const origin = req.headers.origin;
    if (!origin) return allowNoOrigin;
    if (!allowedOrigins) return true;
    return allowedOrigins.split(/[\s,]+/).filter(Boolean).includes(origin);
  };

  server.on('upgrade', async (req, socket, head) => {
    try {
      const url = new URL(req.url, 'http://x');
      const logMatch = log ? /^\/r\/([A-Za-z0-9_-]{16,64})\/ws$/.exec(url.pathname) : null;
      if (logMatch) {
        if (!originAllowed(req)) return refuse(socket, 403, 'Forbidden');
        const room = logMatch[1];
        // SRV-13: do not create/persist a room store before auth; only count
        // already-live sockets here. Store is created on successful auth.
        const existing = logs.get(room);
        if (existing && opened(existing.sockets).length >= LOG_MAX_PEERS) return refuse(socket, 409, 'Conflict');
        wss.handleUpgrade(req, socket, head, (ws) => joinLog(ws, room));
        return;
      }
      if (url.pathname !== '/ws') return refuse(socket, 404, 'Not Found');
      if (!originAllowed(req)) return refuse(socket, 403, 'Forbidden');
      const room = url.searchParams.get('room') ?? '';
      const c = url.searchParams.get('c') ?? '';
      if (!TAG_RE.test(room) || !TAG_RE.test(c)) return refuse(socket, 400, 'Bad Request');
      // CH-TX-03: prefer Sec-WebSocket-Protocol auth; keep legacy ?k= fallback.
      const wsAuth = readWsAuth(req, url);
      const k = wsAuth.token;
      const tokenProto = wsAuth.tokenProto;
      if (tokenProto) wsProtoByReq.set(req, tokenProto);
      let address = null, dh = null;
      if (mode === 'private') {
        if (!tokenOk(k, token)) return refuse(socket, 403, 'Forbidden');
      } else {
        await allowReady; await v2Ready; const { auth, guard } = await libs();
        let v;
        if (guard.isPopToken(k)) {
          // Device-bound token: must include "the device private key's signature over a single-use challenge". Holding only the token (stolen) is useless; the challenge is consumed only after the proof passes
          const ip = ipOf(req), blk = fails.blocked(ip);
          if (blk.blocked) return refuse(socket, 429, 'Too Many Requests', { 'Retry-After': blk.retryAfter });
          const pn = wsAuth.pop.pn || url.searchParams.get('pn') || '';
          v = await guard.verifyPopToken(token, k, { devicePub: wsAuth.pop.pub || url.searchParams.get('pub') || '', challenge: pn, sig: wsAuth.pop.ps || url.searchParams.get('ps') || '' });
          if (!v.ok || !(await popNonces.consume(pn))) { fails.fail(ip); return refuse(socket, 401, 'Unauthorized'); }
          if (isRevoked(v.address, v.dh)) return refuse(socket, 401, 'Unauthorized');       // device already revoked
          fails.ok(ip); dh = v.dh;
        } else {
          if (requirePop) return refuse(socket, 401, 'Unauthorized');                // node requires proof of possession: bearer tokens are always rejected
          v = await auth.verifyToken(token, k);
          if (!v.ok) return refuse(socket, 401, 'Unauthorized');
        }
        if (allow && !allow.has(v.address)) return refuse(socket, 403, 'Forbidden');
        const q = (await limiterFor('addr:' + v.address)).checkConnect(room);
        if (!q.ok) return refuse(socket, 429, 'Too Many Requests', { 'Retry-After': q.retryAfter });
        address = v.address;
      }
      const live = opened(rooms.get(room)).filter((p) => p.meta.c !== c);        // other devices
      if (live.length >= MAX_PEERS) return refuse(socket, 409, 'Conflict');
      const bucket = mode === 'private' ? null : new (await libs()).lim.FrameBucket({ burst: L.frameBurst, perSec: L.framePerSec });
      wss.handleUpgrade(req, socket, head, (ws) => join(ws, room, c, { address, bucket, dh }));
    } catch { try { refuse(socket, 500, 'Internal Server Error'); } catch {} }
  });

  function join(ws, room, c, extra) {
    let set = rooms.get(room);
    if (!set) rooms.set(room, (set = new Set()));
    const olds = [...set].filter((p) => p.meta.c === c);
    const live = opened(set).filter((p) => p.meta.c !== c);

    // Reconnect of the same device: the new connection replaces the old one. Notify the peer that "the old one left" first, then let the new one join,
    // guaranteeing the peer sees leave → join in order and re-handshakes; the old connection's later close event does not notify again.
    for (const old of olds) {
      old.meta.replaced = true;
      ctl(old, { t: 'replaced' });
      set.delete(old);
      try { old.close(4000, 'replaced'); } catch {}
    }
    if (olds.length) for (const p of live) ctl(p, { t: 'peer', state: 'leave', c });

    ws.meta = { room, c, replaced: false, alive: true, ...extra };
    set.add(ws);
    // Open / allowlist mode: someone joining a room where someone is already waiting must send the first frame (handshake) before the deadline, or be closed.
    // This prevents someone from occupying another party's inbox room (the public room name used for first contact with an address) without speaking. Earlier waiters are unaffected.
    if (extra.bucket && live.length > 0) ws.meta.firstTimer = setTimeout(() => { try { ws.close(1008, 'idle'); } catch {} }, L.firstFrameSec * 1000);
    ctl(ws, { t: 'hello', peers: live.map((p) => p.meta.c) });
    for (const p of live) ctl(p, { t: 'peer', state: 'join', c });

    ws.on('pong', () => { ws.meta.alive = true; });
    ws.on('message', (data, isBinary) => {
      if (isBinary) return ws.close(1003, 'text only');
      if (ws.meta.firstTimer) { clearTimeout(ws.meta.firstTimer); ws.meta.firstTimer = null; }
      const text = data.toString();
      if (ws.meta.bucket && !ws.meta.bucket.take()) return ws.close(1008, 'rate');     // frame rate limit in open / allowlist mode
      if (text === 'ping') return ws.send('pong');
      if (text.length > MAX_FRAME) return ws.close(1009, 'too big');
      // Forwarded content always gets a d: prefix; control messages are only sent by this program (c: prefix), endpoints cannot forge them
      for (const p of set) if (p !== ws && p.readyState === 1) p.send('d:' + text);
    });
    ws.on('close', () => {
      clearTimeout(ws.meta.firstTimer);
      set.delete(ws);
      if (set.size === 0 && rooms.get(room) === set) rooms.delete(room);
      if (ws.meta.replaced) return;                                   // already notified when replaced
      if (opened(set).some((p) => p.meta.c === c)) return;            // the same device already has a newer connection
      for (const p of opened(set)) ctl(p, { t: 'peer', state: 'leave', c });
    });
    ws.on('error', () => {});
  }

  function joinLog(ws, room) {
    let e = logs.get(room) ?? null;
    const send = (o) => { try { if (ws.readyState === 1) ws.send(typeof o === 'string' ? o : JSON.stringify(o)); } catch {} };
    ws.meta = { log: true, room, tag: null, authed: false, bucket: new FrameBucket(logRate), alive: true, deadline: null };
    // Do not attach to a store until auth succeeds (SRV-13).
    // First-frame deadline: after connecting, auth must be sent first; do not occupy the room without speaking
    const deadline = setTimeout(() => {
      if (!ws.meta.authed) { try { ws.close(1008, 'auth'); } catch {} }
    }, logFirstFrameSec * 1000);
    deadline.unref?.();
    ws.meta.deadline = deadline;

    ws.on('pong', () => { ws.meta.alive = true; });
    ws.on('message', (data, isBinary) => {
      // Process one frame at a time per connection; async errors must be caught here
      void (async () => {
        try {
          if (isBinary) return ws.close(1003, 'text only');
          const text = data.toString();
          if (!ws.meta.authed) {
            const f = parseLogFrame(text);
            if (!f.ok || f.t !== 'auth') { clearTimeout(deadline); return ws.close(1008, 'auth'); }
            e ??= logFor(room);
            if (opened(e.sockets).length >= LOG_MAX_PEERS) { clearTimeout(deadline); return ws.close(1008, 'room-full'); }
            const ok = await e.store.checkAuth(f.proof, f.create);
            if (!ok) { clearTimeout(deadline); send({ t: 'err', code: 'auth' }); return ws.close(1008, 'auth'); }
            e.sockets.add(ws);
            // A new connection with the same tag replaces the old one (multiple tabs / new phone)
            for (const p of e.sockets) if (p !== ws && p.meta.tag === f.tag) { try { p.close(1000, 'replaced'); } catch {} }
            ws.meta.authed = true;
            ws.meta.tag = f.tag;
            clearTimeout(deadline);
            const h = e.store.head();
            return send({ t: 'hello', seq_head: h.seqHead, oldest_seq: h.oldestSeq ?? 0, last_h: h.lastH, epoch_hint: 0 });
          }
          if (text === 'ping') return send('pong');
          if (text.length > LOG_MAX_FRAME) return ws.close(1009, 'too big');
          if (!ws.meta.bucket.take()) { send({ t: 'err', code: 'rate' }); return ws.close(1008, 'rate'); }
          const f = parseLogFrame(text);
          if (!f.ok) { send({ t: 'err', code: f.code ?? 'bad-frame' }); return; }
          if (f.t === 'auth') return send({ t: 'err', code: 'bad-frame' });
          if (f.t === 'sync') {
            const r = await e.store.sync(f.after, LOG_SYNC_PAGE);
            if (r.gap) send({ t: 'err', code: 'gap', oldest_seq: r.oldestSeq ?? 0, seq_head: r.seqHead });
            for (const m of r.messages) send(m);
            if (r.more) send({ t: 'more', after: r.messages[r.messages.length - 1].seq, seq_head: r.seqHead });
            return;
          }
          if (f.t === 'ack') { await e.store.ack(ws.meta.tag, f.seq); return; }
          if (f.t === 'm') {
            if (!e.bucket.take()) { send({ t: 'err', code: 'rate' }); return ws.close(1008, 'rate'); }
            const r = await e.store.append({ tag: ws.meta.tag, id: f.id, epoch: f.epoch, kind: f.kind, ct: f.ct });
            // Broadcast to all connections including the sender: only this way does the sender get seq and h
            for (const p of e.sockets) {
              if (p.readyState !== 1) continue;
              try { p.send(JSON.stringify(r.message)); } catch {}
            }
          }
        } catch {
          send({ t: 'err', code: 'internal' });
          try { ws.close(1011, 'internal'); } catch {}
        }
      })();
    });
    ws.on('close', () => {
      clearTimeout(deadline);
      if (!e) return;
      e.sockets.delete(ws);
      // §7.3: persist any buffered member cursor before the log store goes idle.
      void e.store.flushAcks().catch(() => {});
      // SRV-13: avoid unbounded in-memory log store growth after failed/short-lived connects.
      if (e.sockets.size === 0) logs.delete(room);
    });
    ws.on('error', () => {});
  }

  // Server-side heartbeat: a connection that misses two rounds is considered dead (half-open connections are common after mobile network switches); also cleans up idle rate limiters
  const hb = setInterval(() => {
    for (const set of rooms.values()) for (const ws of set) {
      if (!ws.meta.alive) { ws.terminate(); continue; }
      ws.meta.alive = false; try { ws.ping(); } catch {}
    }
    for (const e of logs.values()) for (const ws of e.sockets) {
      if (!ws.meta.alive) { ws.terminate(); continue; }
      ws.meta.alive = false; try { ws.ping(); } catch {}
    }
    const t = Date.now(); for (const [k, e] of limiters) if (t - e.last > 3600_000) limiters.delete(k);
  }, heartbeatMs);
  hb.unref();

  return {
    server, rooms, logs, dirStore, ready: Promise.all([allowReady, v2Ready]),
    listen: (port, host = '0.0.0.0') => new Promise((res) => server.listen(port, host, () => {
      const a = server.address();
      res(typeof a === 'object' && a ? a.port : port);
    })),
    close: () => new Promise((res) => {
      clearInterval(hb);
      for (const set of rooms.values()) for (const ws of set) ws.terminate();
      for (const e of logs.values()) for (const ws of e.sockets) { clearTimeout(ws.meta.deadline); ws.terminate(); }
      try { logDb?.close(); } catch {}
      server.close(() => res()); server.closeAllConnections?.();
    }),
  };
}
