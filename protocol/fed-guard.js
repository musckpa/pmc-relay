/**
 * Federation outbound guard (transport-v2 §8.2–§8.4, P5/N3).
 *
 * A node that relays for a client becomes an HTTP client for another node.
 * That is an SSRF surface and an amplification surface, so every rule here is
 * a restriction, not a convenience:
 *
 *   - only `https`, standard port, no userinfo/query/fragment, never an IP
 *     literal, never this node itself;
 *   - host must be `*.workers.dev` unless the owner explicitly listed it in
 *     `FED_HOSTS` (owner takes the DNS risk; the UI marks it yellow);
 *   - the path is built from a whitelisted peer entry and a fixed kind, never
 *     from client input;
 *   - `redirect: "manual"` (any 3xx fails), 8 s timeout, response ≤ 4 KB;
 *   - a peer is pinned by `nodePub` from verified caps; the first use fetches
 *     `/_meta`, verifies `canon('meta', …)` and rejects a mismatch with
 *     `node-identity-mismatch`.
 *
 * The whitelist limits *where* a request can go; it is not an identity proof
 * (§8.2 says so explicitly). A compromised client can only make this node
 * deliver to destinations the owner already accepted, under the daily budget.
 */
import { b64u, sha256, te, hmacMac } from './crypto.js'
import { canon } from './canon.js'
import { GROUP_GID_RE } from './group.js'

export const FED_MAX_RESPONSE = 4 * 1024
export const FED_MAX_BODY = 64 * 1024
export const FED_TIMEOUT_MS = 8_000
export const FED_MAX_PEERS = 300
export const FED_MAX_MANUAL = 20
export const FED_META_MAX_AGE_SEC = 24 * 3600
export const FED_META_FUTURE_SKEW_SEC = 120
export const FED_INBOX_RE = /^[A-Za-z0-9_-]{22}$/
export const FED_TOKEN_RE = /^[A-Za-z0-9_-]{43}$/
export const FED_PEER_KINDS = ['inbox', 'group']
export const FED_PEER_SOURCES = ['caps', 'manual']

const P256_POINT_BYTES = 65
const P256_POINT_PREFIX = 0x04
const BUILD_BYTES = 32
const SIG_BYTES = 64

const bad = (why) => ({ ok: false, why })

const isRecord = (x) => typeof x === 'object' && x !== null && !Array.isArray(x)

/** `https://host[:port]` with no path, credentials, query or fragment. */
const originParts = (value) => {
  if (typeof value !== 'string' || value.length === 0 || value.length > 200) return null
  let url
  try { url = new URL(value) } catch { return null }
  if (url.protocol !== 'https:') return null
  if (url.port !== '') return null
  if (url.username || url.password || url.search || url.hash) return null
  if (url.pathname !== '/' && url.pathname !== '') return null
  return { origin: url.origin, host: url.hostname }
}

/** IPv4 dotted, IPv6 bracket, and the legacy numeric spellings URL accepts. */
const isIpLiteral = (host) => {
  if (host.startsWith('[') || host.includes(':')) return true
  if (/^\d+(\.\d+){0,3}$/.test(host)) return true
  if (/^0x[0-9a-f.]+$/i.test(host)) return true
  if (/^\d+$/.test(host)) return true
  return false
}

const hostAllowed = (host, allowedHosts) => {
  if (allowedHosts.has(host)) return true
  return host.endsWith('.workers.dev') && host.length > '.workers.dev'.length
}

/**
 * Validate a peer origin. `selfOrigin` is this node's own origin; `allowedHosts`
 * is the owner-configured `FED_HOSTS` set (case-insensitive hostnames).
 */
export function validatePeerOrigin(url, options = {}) {
  const { selfOrigin, allowedHosts = [] } = options
  const parts = originParts(url)
  if (!parts) return bad('bad-url')
  if (isIpLiteral(parts.host)) return bad('ip-literal')
  const hosts = new Set(
    (Array.isArray(allowedHosts) ? allowedHosts : [...allowedHosts])
      .map((h) => String(h).trim().toLowerCase()).filter(Boolean),
  )
  if (!hostAllowed(parts.host, hosts)) return bad('host-not-allowed')
  if (selfOrigin !== undefined && selfOrigin !== null) {
    let self
    try { self = new URL(selfOrigin).origin } catch { self = null }
    if (self === null) throw new Error('bad-self-origin')
    if (parts.origin === self) return bad('self')
  }
  return { ok: true, origin: parts.origin, host: parts.host }
}

/** Fixed delivery path: `/in/<22>` or `/g/<gid>/post`. Never a caller path. */
export function peerPath(kind, id) {
  if (kind === 'inbox') {
    if (typeof id !== 'string' || !FED_INBOX_RE.test(id)) return null
    return '/in/' + id
  }
  if (kind === 'group') {
    if (typeof id !== 'string' || !GROUP_GID_RE.test(id)) return null
    return '/g/' + id + '/post'
  }
  return null
}

const readCapped = async (res, max) => {
  const length = Number(res.headers?.get?.('content-length'))
  if (Number.isFinite(length) && length > max) return bad('too-large')
  if (res.body && typeof res.body.getReader === 'function') {
    const reader = res.body.getReader()
    const chunks = []
    let total = 0
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      total += value.byteLength
      if (total > max) {
        try { await reader.cancel() } catch {}
        return bad('too-large')
      }
      chunks.push(value)
    }
    const out = new Uint8Array(total)
    let at = 0
    for (const c of chunks) { out.set(c, at); at += c.byteLength }
    return { ok: true, text: new TextDecoder().decode(out) }
  }
  const text = await res.text()
  if (text.length > max) return bad('too-large')
  return { ok: true, text }
}

const timeoutSignal = (ms) => {
  try { return AbortSignal.timeout(ms) } catch { return undefined }
}

/** Cloudflare returns 1042 (same-zone fetch) or `error code: 10xx` as text. */
export const FED_BLOCKED_RE = /\b1042\b|error code:\s*10\d\d/i

const headersOf = (res) => {
  const value = res.headers?.get?.('retry-after')
  if (value === undefined || value === null) return undefined
  const sec = Number(value)
  return Number.isFinite(sec) && sec >= 0 ? Math.floor(sec) : undefined
}

/**
 * One fixed-path Drop to a peer. The caller supplies only the validated peer
 * origin, the kind/id from the whitelist, and the already-sealed body.
 */
export async function federatedDrop(options) {
  const {
    origin, kind, id, token, bodyText,
    fetchFn = fetch, timeoutMs = FED_TIMEOUT_MS, maxResponse = FED_MAX_RESPONSE,
    selfOrigin, allowedHosts = [],
  } = options
  const path = peerPath(kind, id)
  if (path === null) return bad('bad-target')
  if (typeof token !== 'string' || !FED_TOKEN_RE.test(token)) return bad('bad-token')
  if (typeof bodyText !== 'string' || bodyText.length === 0) return bad('bad-body')
  if (bodyText.length > FED_MAX_BODY) return bad('too-large')

  const check = validatePeerOrigin(origin, { selfOrigin, allowedHosts })
  if (!check.ok) return check
  const parts = originParts(origin)
  if (!parts) return bad('bad-url')

  const signal = timeoutSignal(timeoutMs)

  let res
  try {
    res = await fetchFn(parts.origin + path, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'content-type': 'application/json', 'x-drop': token },
      body: bodyText,
      ...(signal === undefined ? {} : { signal }),
    })
  } catch (e) {
    return bad(e && e.name === 'TimeoutError' ? 'timeout' : 'network')
  }

  if (res.status >= 300 && res.status < 400) return bad('redirect')
  const read = await readCapped(res, maxResponse)
  if (!read.ok) return bad(read.why)

  if (res.status === 202) return { ok: true, status: 202, delivered: true, duplicate: false }
  if (res.status === 409) return { ok: true, status: 409, delivered: true, duplicate: true }
  if (res.status === 429) {
    return { ok: false, why: 'rate', status: 429, retryAfter: headersOf(res) }
  }
  if (res.status >= 500) {
    // CH-OFF-12: a peer can control 5xx body; do not treat arbitrary 10xx-like text
    // as account-level Cloudflare block. Treat as transient server failure.
    return { ok: false, why: 'server', status: res.status }
  }
  return { ok: false, why: 'rejected', status: res.status }
}

const macEqual = (given, expected) => {
  if (typeof given !== 'string' || given.length === 0) return false
  let a; let b
  try { a = b64u.dec(given); b = b64u.dec(expected) } catch { return false }
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i += 1) diff |= a[i] ^ b[i]
  return diff === 0
}

/**
 * §9.2 #3 subscription verification.
 *
 * The group DO holds the member-supplied push token. It asks the member's home
 * for a single-use nonce, then answers with the token; the home returns
 * `HMAC(sha256(token), canon('verify', [inbox, nonce]))`. Because the group DO
 * can also compute that MAC, a matching reply proves the destination Inbox has
 * actually registered this token as a `push` capability. The challenge uses the
 * same host policy as federation, so a forged `sub.url` cannot turn the group
 * DO into an arbitrary HTTP client.
 */
export async function verifyPushSubscription(options) {
  const {
    url, inbox, token,
    fetchFn = fetch, timeoutMs = FED_TIMEOUT_MS, maxResponse = FED_MAX_RESPONSE,
    selfOrigin, allowedHosts = [],
  } = options
  if (typeof inbox !== 'string' || !FED_INBOX_RE.test(inbox)) return bad('bad-inbox')
  if (typeof token !== 'string' || !FED_TOKEN_RE.test(token)) return bad('bad-token')

  const check = validatePeerOrigin(url, { selfOrigin, allowedHosts })
  if (!check.ok) return check
  const endpoint = check.origin + '/in/' + inbox + '/verify'
  const signal = timeoutSignal(timeoutMs)

  const call = async (init) => {
    let res
    try {
      res = await fetchFn(endpoint, {
        ...init, redirect: 'manual', ...(signal === undefined ? {} : { signal }),
      })
    } catch (e) {
      return bad(e && e.name === 'TimeoutError' ? 'timeout' : 'network')
    }
    if (res.status >= 300 && res.status < 400) return bad('redirect')
    const read = await readCapped(res, maxResponse)
    if (!read.ok) return read
    let body
    try { body = JSON.parse(read.text) } catch { return bad('bad-json') }
    return { ok: true, status: res.status, body }
  }

  const issued = await call({ method: 'PUT', headers: { 'content-type': 'application/json' } })
  if (!issued.ok) return issued
  const nonce = issued.body?.nonce
  if (issued.status !== 200 || !isRecord(issued.body) || issued.body.ok !== true
      || typeof nonce !== 'string' || !/^[A-Za-z0-9_-]{22}$/.test(nonce)) {
    return bad('verify-nonce')
  }

  const answered = await call({
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-drop': token },
    body: JSON.stringify({ nonce }),
  })
  if (!answered.ok) return answered
  if (answered.status !== 200 || !isRecord(answered.body) || answered.body.ok !== true) {
    return bad('verify-rejected')
  }

  const h = await sha256(te.encode(token))
  const expected = b64u.enc(await hmacMac(
    h, canon('verify', [['s', inbox], ['b', b64u.dec(nonce)]]),
  ))
  return macEqual(answered.body.mac, expected) ? { ok: true } : bad('verify-mac')
}

export const metaBytes = (host, ver, build, ts) =>
  canon('meta', [['s', host], ['s', ver], ['b', build], ['n', ts]])

const pointOk = (bytes) =>
  bytes instanceof Uint8Array && bytes.length === P256_POINT_BYTES && bytes[0] === P256_POINT_PREFIX

/** Base64URL P-256 point shape used by caps and peer-book pins. */
export function isNodePub(value) {
  if (typeof value !== 'string') return false
  let bytes
  try { bytes = b64u.dec(value) } catch { return false }
  return pointOk(bytes)
}

/** Parse the `/_meta` JSON shape (§12); signature is checked separately. */
export function parseNodeMeta(body) {
  if (!isRecord(body)) return bad('bad-meta')
  if (body.proto !== 'pmc') return bad('bad-meta')
  if (typeof body.ver !== 'string' || body.ver.length === 0 || body.ver.length > 64) {
    return bad('bad-meta')
  }
  let build
  let nodePub
  let sig
  try { build = b64u.dec(body.build) } catch { return bad('bad-meta') }
  try { nodePub = b64u.dec(body.nodePub) } catch { return bad('bad-meta') }
  try { sig = b64u.dec(body.sig) } catch { return bad('bad-meta') }
  if (build.length !== BUILD_BYTES) return bad('bad-meta')
  if (!pointOk(nodePub)) return bad('bad-meta')
  if (sig.length !== SIG_BYTES) return bad('bad-meta')
  if (!Number.isSafeInteger(body.ts) || body.ts < 0) return bad('bad-meta')
  if (typeof body.claimed !== 'boolean') return bad('bad-meta')
  if (!Array.isArray(body.features) || body.features.length > 32
    || body.features.some((f) => typeof f !== 'string' || f.length === 0 || f.length > 64)) {
    return bad('bad-meta')
  }
  return {
    ok: true,
    meta: {
      proto: 'pmc', ver: body.ver, build, nodePub, sig, ts: body.ts,
      claimed: body.claimed, features: [...body.features],
      minClient: typeof body.minClient === 'string' ? body.minClient : undefined,
    },
  }
}

/**
 * Verify a parsed `/_meta` against a pinned `nodePub` and freshness window.
 * Pinning is what detects a `workers.dev` subdomain that changed hands.
 */
export async function verifyNodeMeta(options) {
  const {
    meta, origin, expectNodePub, now,
    maxAgeSec = FED_META_MAX_AGE_SEC, futureSkewSec = FED_META_FUTURE_SKEW_SEC,
  } = options
  const parts = originParts(origin)
  if (!parts) return bad('bad-url')
  if (typeof expectNodePub === 'string' && b64u.enc(meta.nodePub) !== expectNodePub) {
    return bad('node-identity-mismatch')
  }
  if (meta.ts > now + futureSkewSec) return bad('meta-future')
  if (now - meta.ts > maxAgeSec) return bad('meta-stale')

  let key
  try {
    key = await crypto.subtle.importKey(
      'raw', meta.nodePub, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'],
    )
  } catch {
    return bad('bad-meta')
  }
  let ok = false
  try {
    ok = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' }, key, meta.sig,
      metaBytes(parts.host, meta.ver, meta.build, meta.ts),
    )
  } catch { ok = false }
  return ok ? { ok: true, meta } : bad('bad-meta-sig')
}

/** Fetch and verify `/_meta` with the same SSRF rules; used before first use. */
export async function fetchNodeMeta(options) {
  const {
    origin, fetchFn = fetch, expectNodePub, now,
    timeoutMs = FED_TIMEOUT_MS, maxResponse = FED_MAX_RESPONSE,
    selfOrigin, allowedHosts = [],
  } = options
  const check = validatePeerOrigin(origin, { selfOrigin, allowedHosts })
  if (!check.ok) return check
  const parts = originParts(origin)
  if (!parts) return bad('bad-url')

  const signal = timeoutSignal(timeoutMs)
  let res
  try {
    res = await fetchFn(parts.origin + '/_meta', {
      method: 'GET',
      redirect: 'manual',
      headers: { accept: 'application/json' },
      ...(signal === undefined ? {} : { signal }),
    })
  } catch (e) {
    return bad(e && e.name === 'TimeoutError' ? 'timeout' : 'network')
  }
  if (res.status >= 300 && res.status < 400) return bad('redirect')
  if (res.status !== 200) return bad('meta-status')
  const read = await readCapped(res, maxResponse)
  if (!read.ok) return bad(read.why)
  let body
  try { body = JSON.parse(read.text) } catch { return bad('bad-meta') }
  const parsed = parseNodeMeta(body)
  if (!parsed.ok) return parsed
  return verifyNodeMeta({ meta: parsed.meta, origin, expectNodePub, now })
}

/**
 * §8.2: verify a whitelisted peer's signed `/_meta` before its first Drop.
 * A successful pin is cached until the signed meta itself would be stale, and
 * concurrent first sends share one check. The cache key includes the pin, so a
 * peer that is re-added with a different `nodePub` is checked again.
 *
 * This still only proves that the host matches the owner's stored pin. It does
 * not authenticate the friend or make a compromised client harmless.
 */
export class PinnedFederatedDrop {
  #fetchFn
  #selfOrigin
  #allowedHosts
  #now
  #cache = new Map()
  #pending = new Map()

  constructor(options = {}) {
    const {
      fetchFn = fetch, selfOrigin, allowedHosts = [],
      now = () => Math.floor(Date.now() / 1000),
    } = options
    this.#fetchFn = fetchFn
    this.#selfOrigin = selfOrigin
    this.#allowedHosts = allowedHosts
    this.#now = now
  }

  async #verified(origin, expectNodePub) {
    const key = origin + '\u0000' + expectNodePub
    const cachedUntil = this.#cache.get(key)
    if (cachedUntil !== undefined && cachedUntil > this.#now()) return { ok: true }

    const pending = this.#pending.get(key)
    if (pending !== undefined) return pending

    const check = (async () => {
      const meta = await fetchNodeMeta({
        origin, expectNodePub, now: this.#now(), fetchFn: this.#fetchFn,
        selfOrigin: this.#selfOrigin, allowedHosts: this.#allowedHosts,
      })
      if (!meta.ok) return meta
      this.#cache.set(key, meta.meta.ts + FED_META_MAX_AGE_SEC)
      return { ok: true }
    })()
    this.#pending.set(key, check)
    try {
      return await check
    } finally {
      if (this.#pending.get(key) === check) this.#pending.delete(key)
    }
  }

  async send(options) {
    const { origin, expectNodePub, ...drop } = options ?? {}
    const check = validatePeerOrigin(origin, {
      selfOrigin: this.#selfOrigin, allowedHosts: this.#allowedHosts,
    })
    if (!check.ok) return check
    if (!isNodePub(expectNodePub)) return bad('bad-node-pub')
    const verified = await this.#verified(check.origin, expectNodePub)
    if (!verified.ok) return verified
    return federatedDrop({
      ...drop,
      origin: check.origin,
      fetchFn: this.#fetchFn,
      selfOrigin: this.#selfOrigin,
      allowedHosts: this.#allowedHosts,
    })
  }
}

/**
 * Owner-managed destination whitelist (§8.2: ≤300 peers, ≤20 manual).
 * Entries are keyed by (origin, id); `nodePub` is required so the identity
 * pinning has something to compare against.
 */
export class PeerBook {
  #sql
  #selfOrigin
  #allowedHosts
  #maxPeers
  #maxManual
  #now

  constructor(opts) {
    const {
      sql, selfOrigin, allowedHosts = [], maxPeers = FED_MAX_PEERS,
      maxManual = FED_MAX_MANUAL, now = () => Math.floor(Date.now() / 1000),
    } = opts ?? {}
    if (!sql || typeof sql.all !== 'function') throw new Error('peer-sql-missing')
    // `selfOrigin` is optional for read-only users; when present it must be a
    // canonical https origin so `validatePeerOrigin` can reject self-adds.
    if (selfOrigin !== undefined && !originParts(selfOrigin)) throw new Error('peer-self-origin-missing')
    this.#sql = sql
    this.#selfOrigin = selfOrigin
    this.#allowedHosts = allowedHosts
    this.#maxPeers = maxPeers
    this.#maxManual = maxManual
    this.#now = now
    sql.all(`CREATE TABLE IF NOT EXISTS peers (
      origin TEXT NOT NULL, id TEXT NOT NULL, kind TEXT NOT NULL,
      nodePub TEXT NOT NULL, src TEXT NOT NULL, addedAt INTEGER NOT NULL,
      PRIMARY KEY (origin, id, kind)
    )`)
  }

  async #check({ url, id, kind, nodePub, src }) {
    if (typeof id !== 'string') return bad('bad-id')
    if (!FED_PEER_KINDS.includes(kind)) return bad('bad-kind')
    if (!FED_PEER_SOURCES.includes(src)) return bad('bad-src')
    let nodeBytes
    try { nodeBytes = b64u.dec(nodePub) } catch { return bad('bad-node-pub') }
    if (typeof nodePub !== 'string' || !pointOk(nodeBytes)) return bad('bad-node-pub')
    if (peerPath(kind, id) === null) return bad('bad-id')
    const origin = validatePeerOrigin(url, {
      selfOrigin: this.#selfOrigin, allowedHosts: this.#allowedHosts,
    })
    if (!origin.ok) return origin
    try {
      await crypto.subtle.importKey(
        'raw', nodeBytes, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'],
      )
    } catch {
      return bad('bad-node-pub')
    }
    return { ok: true, origin: origin.origin }
  }

  #count(where = '', ...params) {
    const row = this.#sql.all(`SELECT COUNT(*) AS n FROM peers ${where}`, ...params)[0]
    return row ? row.n : 0
  }

  /** Add or refresh one peer; `src: "manual"` has its own smaller budget. */
  async put({ url, id, kind = 'inbox', nodePub, src = 'caps' }) {
    const valid = await this.#check({ url, id, kind, nodePub, src })
    if (!valid.ok) return valid
    const origin = valid.origin
    const existing = this.#sql.all(
      'SELECT * FROM peers WHERE origin = ? AND id = ? AND kind = ?', origin, id, kind,
    )[0]
    if (!existing) {
      if (await this.#count() >= this.#maxPeers) return bad('peer-limit')
      if (src === 'manual' && await this.#count("WHERE src = 'manual'") >= this.#maxManual) {
        return bad('manual-limit')
      }
    }
    const at = this.#now()
    this.#sql.all(
      `INSERT INTO peers (origin, id, kind, nodePub, src, addedAt) VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT (origin, id, kind) DO UPDATE SET
         nodePub = excluded.nodePub, src = excluded.src, addedAt = excluded.addedAt`,
      origin, id, kind, nodePub, src, at,
    )
    return { ok: true, peer: { origin, id, kind, nodePub, src, addedAt: at } }
  }

  /** Is this exact destination whitelisted? */
  has({ url, id, kind = 'inbox' }) {
    const parts = originParts(url)
    if (!parts || peerPath(kind, id) === null) return false
    return this.#sql.all(
      'SELECT 1 AS ok FROM peers WHERE origin = ? AND id = ? AND kind = ?',
      parts.origin, id, kind,
    ).length > 0
  }

  get({ url, id, kind = 'inbox' }) {
    const parts = originParts(url)
    if (!parts || peerPath(kind, id) === null) return null
    const row = this.#sql.all(
      'SELECT * FROM peers WHERE origin = ? AND id = ? AND kind = ?',
      parts.origin, id, kind,
    )[0]
    return row ? { ...row } : null
  }

  list() {
    return this.#sql.all('SELECT * FROM peers ORDER BY addedAt ASC, origin ASC, id ASC')
      .map((row) => ({ ...row }))
  }

  remove({ url, id, kind = 'inbox' }) {
    const parts = originParts(url)
    if (!parts) return false
    const before = this.#count('WHERE origin = ? AND id = ? AND kind = ?', parts.origin, id, kind)
    this.#sql.all('DELETE FROM peers WHERE origin = ? AND id = ? AND kind = ?', parts.origin, id, kind)
    return before > 0
  }

  count() {
    return this.#count()
  }
}
