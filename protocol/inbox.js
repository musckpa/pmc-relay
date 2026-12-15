/**
 * Inbox protocol core (transport-v2 design §7.3–7.5).
 *
 * One inbox per device. The node stores only ciphertext plus the routing
 * metadata it needs (`src`, `kind`, size, time). Drop tokens are capabilities:
 * the inbox keeps `sha256(token)`, never the token itself.
 *
 * The store is synchronous SQL (Node `node:sqlite` in tests, Durable Object
 * SQLite in production). Anything authoritative lives in SQL because a
 * Durable Object may be evicted between two calls. The two deliberate
 * in-memory structures are:
 *
 *   - the 512-entry dedupe LRU (§7.3: eviction may write one duplicate row in
 *     a narrow resend window; clients dedupe by `id` anyway), and
 *   - the per-token minute bucket (§7.4). The daily budget is persisted
 *     because losing it would let a token exceed its quota after eviction.
 */
import { b64u, sha256, te, hmacMac } from './crypto.js'
import { canon } from './canon.js'
import { LOG_B64U_RE } from './log.js'

export const INBOX_ID_RE = /^[A-Za-z0-9_-]{22}$/
/**
 * Drop `id` is the *message* id (`newMsgId()` → 16 random bytes → 22 chars),
 * not the 12-byte room-log frame id (`LOG_ID_RE`, 16 chars). Accept both
 * widths so older 16-char fixtures/peers keep working while a real client's
 * 22-char message ids are no longer rejected as `bad-id`.
 */
export const INBOX_DROP_ID_RE = /^[A-Za-z0-9_-]{16,22}$/
export const INBOX_CAP_ID_RE = /^[A-Za-z0-9_-]{8,64}$/
export const INBOX_TOKEN_RE = /^[A-Za-z0-9_-]{43}$/
export const INBOX_HASH_RE = /^[A-Za-z0-9_-]{43}$/

export const INBOX_MAX_BODY = 64 * 1024
export const INBOX_MAX_CT = 60 * 1024
export const INBOX_MAX_BYTES = 5 * 1024 * 1024
export const INBOX_RETENTION_MS = 14 * 24 * 3600 * 1000
export const INBOX_DEDUPE_SIZE = 512
export const INBOX_PRUNE_MAX = 200
export const INBOX_TS_SKEW_SEC = 300
export const INBOX_SYNC_LIMIT = 200
export const INBOX_SYNC_MAX = 500

/** Per-token/minute default (§7.4); the Worker also caps per source IP. */
export const INBOX_RATE = { perMin: 30 }
/** §7.10: max durable downgrade writes per token per UTC day (opt-in fast path). */
export const INBOX_FAST_DOWNGRADE_DAILY = 100

export const INBOX_MESSAGE_KINDS = ['msg', 'fr', 'push', 'ctl']

/**
 * §7.7 (decision 2026-11-25): before MLS a conversation message has no forward
 * secrecy (it is sealed with a key derived from the long-term pair root key),
 * so the node only RELAYS it to a connected hub and never parks it for an
 * offline device. Control messages (`ctl`, `fr`) and group pushes may still
 * wait in the inbox.
 */
export const INBOX_LIVE_ONLY_KINDS = ['msg']
/**
 * Status for "recipient hub is not connected; nothing was stored". Not in the
 * §7.4 table before this decision. Deliberately outside every existing client
 * class: 409 means "already stored" (success), 404/410 trigger a re-plan, 429
 * a quota cooldown and 5xx a route failover — none of which fit. The sender
 * keeps the message in its own outbox and retries without spending an attempt.
 */
export const INBOX_PEER_OFFLINE_STATUS = 425
export const INBOX_PEER_OFFLINE_RETRY_SEC = 30

const liveOnly = (kind) => INBOX_LIVE_ONLY_KINDS.includes(kind)

/**
 * Token kinds and what each may carry (§7.5). `uses` is a lifetime budget
 * (`null` = bounded only by expiry and the daily budget); `dailyCap` is per
 * UTC day; `maxExpirySec` keeps a compromised registration from lasting
 * forever even if the client asks for it.
 */
export const INBOX_CAP_KINDS = {
  // CH-OFF-06: per-cap byte quota prevents one cap from filling shared inbox.
  // Limits are below inbox total; pair/push allow normal backlog, intro/reply are small.
  pair: { allow: ['msg', 'ctl'], uses: null, dailyCap: 500, maxExpirySec: 365 * 24 * 3600, byteLimit: 2 * 1024 * 1024 },
  intro: { allow: ['fr'], uses: 1, dailyCap: 1, maxExpirySec: 24 * 3600, byteLimit: 128 * 1024 },
  reply: { allow: ['fr'], uses: 5, dailyCap: 5, maxExpirySec: 7 * 24 * 3600, byteLimit: 256 * 1024 },
  push: { allow: ['push'], uses: null, dailyCap: 500, maxExpirySec: 30 * 24 * 3600, byteLimit: 2 * 1024 * 1024 },
}

export const INBOX_CAP_KINDS_LIST = Object.keys(INBOX_CAP_KINDS)

/** `sha256(token)` as base64url; the only form the node ever stores. */
export const hashDropToken = async (token) => b64u.enc(await sha256(te.encode(token)))

const utcDay = (sec) => new Date(sec * 1000).toISOString().slice(0, 10)

const secondsUntilUtcMidnight = (sec) => {
  const d = new Date(sec * 1000)
  const next = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1)
  return Math.max(1, Math.ceil((next - sec * 1000) / 1000))
}

const bad = (status, error, extra = {}) => ({
  status,
  error,
  ...(status === 429 ? { code: error } : {}),
  ...extra,
  ...(status === 429 && extra.retryAfter !== undefined ? { 'retry-after': String(Math.max(1, Math.ceil(Number(extra.retryAfter) || 1))) } : {}),
})

const isRecord = (x) => typeof x === 'object' && x !== null && !Array.isArray(x)

/** Validate the Drop JSON envelope. Ciphertext stays opaque; only shape. */
export function parseDropBody(body) {
  if (!isRecord(body)) return { ok: false, code: 'bad-body' }
  const { id, ts, ct, kind = 'msg', retry } = body
  if (typeof id !== 'string' || !INBOX_DROP_ID_RE.test(id)) return { ok: false, code: 'bad-id' }
  if (!Number.isSafeInteger(ts) || ts < 0) return { ok: false, code: 'bad-ts' }
  if (typeof ct !== 'string' || ct.length === 0) return { ok: false, code: 'bad-ct' }
  if (!LOG_B64U_RE.test(ct)) return { ok: false, code: 'bad-ct' }
  if (ct.length > INBOX_MAX_CT) return { ok: false, code: 'too-big' }
  if (!INBOX_MESSAGE_KINDS.includes(kind)) return { ok: false, code: 'bad-kind' }
  if (retry !== undefined && typeof retry !== 'boolean') return { ok: false, code: 'bad-retry' }
  // §7.10: only 1:1 msg can request pushed->stored downgrade; group/push/ctl/fr never.
  if (retry === true && kind !== 'msg') return { ok: false, code: 'bad-retry-kind' }
  return { ok: true, value: { id, ts, ct, kind, ...(retry === true ? { retry: true } : {}) } }
}

/** A stored counter: a whole number >= 0, or null for anything else (a missing value is not 0). */
const asCount = (v) => {
  if (v === null || v === undefined || v === '') return null
  const n = Number(v)
  return Number.isSafeInteger(n) && n >= 0 ? n : null
}

export class InboxStore {
  #sql
  #inbox
  #now
  #maxBytes
  #retentionMs
  #dedupeSize
  #ratePerMin
  #deleteAckedLiveRows
  #reclaimAckedRows
  #fastMsg
  #dedupe = new Map()
  #pushed = new Set()
  // §7.10 observability: counts only — no ids, tokens, addresses or plaintext.
  // Best-effort and volatile like `#pushed`; it must never drive a decision.
  #fastStats = { pushed: 0, pushedDuplicates: 0, downgrades: 0, downgradeQuota: 0 }
  #minute = new Map()
  /** opt-6.1 §13 K13: running byte total; the full SUM only runs on a cold start. */
  #bytesCache = null
  /** @type {Map<string, number>|null} capId -> bytes */
  #capBytesCache = null

  /**
   * @param {{ sql: { all: (q: string, ...p: any[]) => any[] }, inbox: string,
   *   now?: () => number, maxBytes?: number, retentionMs?: number,
   *   dedupeSize?: number, ratePerMin?: number, deleteAckedLiveRows?: boolean, reclaimAckedRows?: boolean, fastMsg?: boolean }} opts
   *
   * `reclaimAckedRows`/`deleteAckedLiveRows`: delete rows at/below the ack cursor
   * to reclaim bounded inbox bytes. Production turns this on because acked rows
   * are no longer needed for cursor-based resync. Off by default to preserve the
   * plain store §7.3 "rows stay until retention" contract.
   */
  constructor(opts) {
    const {
      sql, inbox, now = Date.now,
      maxBytes = INBOX_MAX_BYTES,
      retentionMs = INBOX_RETENTION_MS,
      dedupeSize = INBOX_DEDUPE_SIZE,
      ratePerMin = INBOX_RATE.perMin,
      deleteAckedLiveRows = false,
      reclaimAckedRows = false,
      fastMsg = false,
    } = opts ?? {}
    if (!sql || typeof sql.all !== 'function') throw new Error('inbox-sql-missing')
    if (typeof inbox !== 'string' || !INBOX_ID_RE.test(inbox)) throw new Error('inbox-id-missing')
    this.#sql = sql
    this.#inbox = inbox
    this.#now = now
    this.#maxBytes = maxBytes
    this.#retentionMs = retentionMs
    this.#dedupeSize = dedupeSize
    this.#ratePerMin = ratePerMin
    this.#deleteAckedLiveRows = deleteAckedLiveRows === true
    this.#reclaimAckedRows = reclaimAckedRows === true
    // §7.10: opt-in fast path. Default off to preserve existing stored semantics.
    this.#fastMsg = fastMsg === true
    sql.all(`CREATE TABLE IF NOT EXISTS inbox (
      seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, src TEXT NOT NULL,
      id TEXT NOT NULL, kind TEXT NOT NULL, ct TEXT NOT NULL,
      capId TEXT NOT NULL DEFAULT ''
    )`)
    try { sql.all('ALTER TABLE inbox ADD COLUMN capId TEXT NOT NULL DEFAULT \'\'') } catch { /* exists */ }
    sql.all(`CREATE TABLE IF NOT EXISTS meta (
      k TEXT PRIMARY KEY, v TEXT NOT NULL
    )`)
    sql.all(`CREATE TABLE IF NOT EXISTS caps (
      capId TEXT PRIMARY KEY, kind TEXT NOT NULL, hash TEXT NOT NULL,
      uses INTEGER, expAt INTEGER NOT NULL, dailyCap INTEGER NOT NULL,
      srcTag TEXT NOT NULL, createdAt INTEGER NOT NULL,
      usedDay TEXT NOT NULL, usedToday INTEGER NOT NULL,
      dgDay TEXT NOT NULL DEFAULT '',
      dgToday INTEGER NOT NULL DEFAULT 0
    )`)
    // §7.10: one-shot downgrade markers commit with their durable row. KV/DO
    // storage is not used here, so hibernation cannot reset the allowance.
    sql.all('CREATE TABLE IF NOT EXISTS fast_consumed (k TEXT PRIMARY KEY, exp INTEGER NOT NULL)')
    try { sql.all("ALTER TABLE caps ADD COLUMN dgDay TEXT NOT NULL DEFAULT ''") } catch { /* exists */ }
    try { sql.all('ALTER TABLE caps ADD COLUMN dgToday INTEGER NOT NULL DEFAULT 0') } catch { /* exists */ }
    sql.all('CREATE INDEX IF NOT EXISTS caps_hash ON caps (hash)')
    sql.all('CREATE INDEX IF NOT EXISTS inbox_cap ON inbox (capId)')
  }

  #meta(k) {
    const r = this.#sql.all('SELECT v FROM meta WHERE k = ?', k)[0]
    return r ? r.v : null
  }

  #setMeta(k, v) {
    this.#sql.all(
      `INSERT INTO meta (k, v) VALUES (?, ?)
       ON CONFLICT (k) DO UPDATE SET v = excluded.v`,
      k, String(v),
    )
  }

  #delMeta(k) {
    this.#sql.all('DELETE FROM meta WHERE k = ?', k)
  }

  /**
   * The three counters that move with traffic (head, bytes, ack cursor) share ONE `meta` row, `st`:
   * `{"h":head,"b":bytes,"c":cursor}`. A stored message therefore costs one meta write, not two
   * (the audit counted 4 SQLite rows written per message; this makes it 3).
   *
   * An inbox written by the older layout (three rows `head`, `bytes`, `cursor`) is read from those
   * rows until its first state write, which moves it over and deletes them. A damaged `st` never
   * hands out a sequence number that is already stored (head is raised to the highest stored seq),
   * and an unknown byte total is recounted.
   */
  #state() {
    const raw = this.#meta('st')
    if (raw !== null) {
      try {
        const v = JSON.parse(raw)
        const h = asCount(v?.h)
        const c = asCount(v?.c)
        const b = v?.b === null ? null : asCount(v?.b)
        if (h !== null && c !== null && (v.b === null || b !== null)) {
          return { head: h, cursor: c, bytes: b, legacy: false }
        }
      } catch { /* damaged: rebuilt below */ }
    }
    const lh = this.#meta('head')
    const lb = this.#meta('bytes')
    const lc = this.#meta('cursor')
    let head = asCount(lh) ?? 0
    if (raw !== null) {
      const top = asCount(this.#sql.all('SELECT MAX(seq) AS n FROM inbox')[0]?.n)
      if (top !== null) head = Math.max(head, top)
    }
    return {
      head,
      cursor: asCount(lc) ?? 0,
      // A damaged state row says nothing trustworthy about bytes.
      bytes: raw !== null || lb === null ? null : asCount(lb),
      legacy: lh !== null || lb !== null || lc !== null,
    }
  }

  /**
   * Write the state row once. Fields not in `patch` keep their stored value; an unknown byte total is
   * counted first. Moves an older-layout inbox over (deleting its three rows) on the way.
   */
  #commit(patch) {
    const cur = this.#state()
    const bytes = Math.max(0, patch.bytes ?? this.#bytesCache ?? this.#bytesOf(cur))
    this.#bytesCache = bytes
    this.#setMeta('st', JSON.stringify({
      h: patch.head ?? cur.head,
      b: bytes,
      c: patch.cursor ?? cur.cursor,
    }))
    if (cur.legacy) this.#sql.all("DELETE FROM meta WHERE k IN ('head', 'bytes', 'cursor')")
  }

  #bytesOf(st) {
    return st.bytes !== null ? st.bytes : this.#recount()
  }

  #headSeq() {
    return this.#state().head
  }

  #floor() {
    const r = this.#sql.all('SELECT MIN(seq) AS n FROM inbox')[0]
    const oldest = r?.n === null || r?.n === undefined ? null : Number(r.n)
    return oldest ?? this.#headSeq() + 1
  }

  #cursor() {
    return this.#state().cursor
  }

  /** Full recount (reads every row); only when no trustworthy value is cached. */
  #recount() {
    const r = this.#sql.all(
      `SELECT COALESCE(SUM(length(src) + length(id) + length(kind) + length(ct) + length(capId) + 32), 0) AS n
       FROM inbox`,
    )[0]
    this.#capBytesCache = null
    return Number(r?.n ?? 0)
  }

  #recountCapBytes() {
    const rows = this.#sql.all(
      "SELECT capId, COALESCE(SUM(length(src) + length(id) + length(kind) + length(ct) + length(capId) + 32), 0) AS b FROM inbox GROUP BY capId",
    )
    const m = new Map()
    for (const r of rows) m.set(String(r.capId ?? ''), Number(r.b ?? 0))
    this.#capBytesCache = m
    return m
  }

  #capBytes() {
    if (this.#capBytesCache === null) this.#recountCapBytes()
    return this.#capBytesCache
  }

  #addCapBytes(capId, delta) {
    const m = this.#capBytes()
    const k = String(capId ?? '')
    const next = Math.max(0, Number(m.get(k) ?? 0) + delta)
    if (next === 0) m.delete(k)
    else m.set(k, next)
  }

  #bytes() {
    if (this.#bytesCache === null) this.#bytesCache = this.#bytesOf(this.#state())
    return this.#bytesCache
  }

  #putBytes(n) {
    this.#commit({ bytes: n })
  }

  #exists() {
    return this.#meta('schema') === '1'
  }

  #row(r) {
    return {
      seq: Number(r.seq), ts: Number(r.ts), src: r.src,
      id: r.id, kind: r.kind, ct: r.ct,
      ...(r.capId ? { capId: r.capId } : {}),
    }
  }

  /**
   * Delete expired rows, at most `INBOX_PRUNE_MAX` per call (§7.3). `ts` has
   * no index, so `WHERE ts < ?` used to scan the whole table whenever few rows
   * had expired. Rows are appended in time order, so the expired rows are a
   * prefix of `seq`: read at most INBOX_PRUNE_MAX rows from the front and stop
   * at the first live one (K13).
   */
  #prune() {
    if (this.#retentionMs <= 0) return
    const cutoff = Math.floor(this.#now() / 1000) - Math.floor(this.#retentionMs / 1000)
    const rows = this.#sql.all(
      `SELECT seq, ts, capId, length(src) + length(id) + length(kind) + length(ct) + length(capId) + 32 AS b
       FROM inbox ORDER BY seq ASC LIMIT ?`,
      INBOX_PRUNE_MAX,
    )
    let last = null
    let freed = 0
    const capFreed = new Map()
    for (const r of rows) {
      if (Number(r.ts) >= cutoff) break
      last = Number(r.seq)
      const b = Number(r.b)
      freed += b
      const capId = String(r.capId ?? '')
      capFreed.set(capId, (capFreed.get(capId) ?? 0) + b)
    }
    if (last === null) return
    this.#sql.all('DELETE FROM inbox WHERE seq <= ?', last)
    this.#putBytes(this.#bytes() - freed)
    if (capFreed.size > 0 && this.#capBytesCache !== null) {
      for (const [capId, b] of capFreed) this.#addCapBytes(capId, -b)
    } else if (capFreed.size > 0) {
      this.#capBytesCache = null
    }
  }

  #remember(id, seq) {
    this.#dedupe.delete(id)
    this.#dedupe.set(id, seq)
    while (this.#dedupe.size > this.#dedupeSize) {
      this.#dedupe.delete(this.#dedupe.keys().next().value)
    }
  }

  #takeMinute(hash, nowMs) {
    const list = (this.#minute.get(hash) ?? []).filter((t) => nowMs - t < 60_000)
    if (list.length >= this.#ratePerMin) {
      this.#minute.set(hash, list)
      return { ok: false, retryAfter: Math.max(1, Math.ceil((list[0] + 60_000 - nowMs) / 1000)) }
    }
    list.push(nowMs)
    this.#minute.set(hash, list)
    return { ok: true }
  }

  /** True when this inbox has been created by a caps registration. */
  exists() {
    return this.#exists()
  }

  /** The bound owner `{address, dh}`, or null before the first caps call. */
  owner() {
    const raw = this.#meta('owner')
    if (raw === null) return null
    try {
      const o = JSON.parse(raw)
      return isRecord(o) && typeof o.address === 'string' && typeof o.dh === 'string' ? o : null
    } catch {
      return null
    }
  }

  isOwner(owner) {
    const cur = this.owner()
    return !!cur && isRecord(owner)
      && typeof owner.address === 'string' && typeof owner.dh === 'string'
      && cur.address === owner.address.toLowerCase() && cur.dh === owner.dh
  }

  head() {
    return {
      exists: this.#exists(),
      seqHead: this.#headSeq(),
      floor: this.#floor(),
      cursor: this.#cursor(),
      bytes: this.#bytes(),
    }
  }

  /** §7.10 fast-path counters (counts only; safe to log/scrape). */
  fastStats() {
    return { ...this.#fastStats }
  }

  /**
   * Register (or replace) a capability hash. The caller must be the owner:
   * the first registration binds `owner = {address, dh}` and every later call
   * has to present the same pair. The inbox id is 128 random bits, so a
   * first-claim binding is unguessable in practice; it also makes ownership
   * explicit instead of implicit in the caps table.
   *
   * @param {{capId?: string, kind?: string, hash?: string, uses?: number|null,
   *   expAt?: number, dailyCap?: number, srcTag?: string,
   *   owner?: {address?: string, dh?: string}}} [input]
   */
  registerCap(input = {}) {
    const { capId, kind, hash, uses, expAt, dailyCap, srcTag = '', owner } = input
    if (!INBOX_CAP_ID_RE.test(capId ?? '')) return bad(400, 'bad-cap-id')
    const spec = INBOX_CAP_KINDS[kind]
    if (!spec) return bad(400, 'bad-cap-kind')
    if (typeof hash !== 'string' || !INBOX_HASH_RE.test(hash)) return bad(400, 'bad-cap-hash')
    if (!Number.isSafeInteger(expAt)) return bad(400, 'bad-exp')
    const now = Math.floor(this.#now() / 1000)
    if (expAt <= now) return bad(400, 'expired')
    // CH-OFF-07: allow client/server clock skew margin below max TTL.
    if (expAt > now + spec.maxExpirySec + INBOX_TS_SKEW_SEC) return bad(400, 'exp-too-long')
    const actualUses = uses === undefined || uses === null ? spec.uses : uses
    if (actualUses !== null && (!Number.isSafeInteger(actualUses) || actualUses < 0 || actualUses > 100000)) {
      return bad(400, 'bad-uses')
    }
    if (spec.uses !== null && actualUses > spec.uses) return bad(400, 'uses-too-high')
    const actualDaily = dailyCap === undefined || dailyCap === null ? spec.dailyCap : dailyCap
    // CH-OFF-06: capability daily quota must not exceed its spec.
    if (!Number.isSafeInteger(actualDaily) || actualDaily < 0 || actualDaily > spec.dailyCap) {
      return bad(400, 'bad-daily-cap')
    }
    if (typeof srcTag !== 'string' || srcTag.length > 64 || !/^[A-Za-z0-9_-]*$/.test(srcTag)) {
      return bad(400, 'bad-src-tag')
    }
    if (!isRecord(owner) || typeof owner.address !== 'string' || typeof owner.dh !== 'string'
      || !INBOX_HASH_RE.test(owner.dh)) {
      return bad(400, 'bad-owner')
    }

    const stored = this.#meta('owner')
    if (stored === null) {
      this.#setMeta('owner', JSON.stringify({ address: owner.address.toLowerCase(), dh: owner.dh }))
      this.#setMeta('schema', '1')
      this.#commit({ head: 0, bytes: 0, cursor: 0 })
    } else {
      let cur
      try { cur = JSON.parse(stored) } catch { return bad(500, 'corrupt-owner') }
      if (cur.address !== owner.address.toLowerCase() || cur.dh !== owner.dh) {
        return bad(403, 'not-owner')
      }
    }

    this.#sql.all(
      `INSERT INTO caps (capId, kind, hash, uses, expAt, dailyCap, srcTag, createdAt, usedDay, usedToday)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
       ON CONFLICT (capId) DO UPDATE SET
         kind = excluded.kind, hash = excluded.hash, uses = excluded.uses,
         expAt = excluded.expAt, dailyCap = excluded.dailyCap, srcTag = excluded.srcTag`,
      capId, kind, hash, actualUses, expAt, actualDaily, srcTag, now, utcDay(now),
    )
    this.#touch()
    return { status: 200, ok: true, capId, kind, expAt }
  }

  /** Revoke by cap id (management path) or by hash (block/remove friend). */
  /** @param {{capId?: string, owner?: {address?: string, dh?: string}}} [input] */
  revokeCap(input = {}) {
    const { capId, owner } = input
    if (!INBOX_CAP_ID_RE.test(capId ?? '')) return bad(400, 'bad-cap-id')
    if (owner !== undefined && !this.isOwner(owner)) return bad(403, 'not-owner')
    // CH-OFF-06: reclaim rows written by revoked cap.
    const r = this.#sql.all(
      `SELECT COALESCE(SUM(length(src)+length(id)+length(kind)+length(ct)+length(capId)+32),0) AS b FROM inbox WHERE capId = ?`,
      capId,
    )[0]
    this.#sql.all('DELETE FROM inbox WHERE capId = ?', capId)
    if (r) {
      this.#putBytes(this.#bytes() - Number(r.b ?? 0))
      this.#addCapBytes(capId, -Number(r.b ?? 0))
    }
    this.#sql.all('DELETE FROM caps WHERE capId = ?', capId)
    return { status: 200, ok: true }
  }

  revokeHash(hash, owner) {
    if (typeof hash !== 'string' || !INBOX_HASH_RE.test(hash)) return bad(400, 'bad-cap-hash')
    if (owner !== undefined && !this.isOwner(owner)) return bad(403, 'not-owner')
    const cap = this.#sql.all('SELECT capId FROM caps WHERE hash = ?', hash)[0]
    if (cap?.capId) {
      const r = this.#sql.all(
        `SELECT COALESCE(SUM(length(src)+length(id)+length(kind)+length(ct)+length(capId)+32),0) AS b FROM inbox WHERE capId = ?`,
        cap.capId,
      )[0]
      this.#sql.all('DELETE FROM inbox WHERE capId = ?', cap.capId)
      if (r) {
        this.#putBytes(this.#bytes() - Number(r.b ?? 0))
        this.#addCapBytes(cap.capId, -Number(r.b ?? 0))
      }
    }
    this.#sql.all('DELETE FROM caps WHERE hash = ?', hash)
    return { status: 200, ok: true }
  }

  /** Record hub activity; used by the 30-day lifecycle alarm (§7.3). */
  touch() {
    this.#touch()
    return { ok: true }
  }

  lastHubAt() {
    const v = this.#meta('lastHubAt')
    return v === null ? null : Number(v)
  }

  #touch() {
    this.#setMeta('lastHubAt', Math.floor(this.#now() / 1000))
  }

  /**
   * Store one ciphertext. Returns the HTTP status the Worker should send:
   * 202 stored, 401/404/409/413/429/507 per §7.4, and 425 `peer-offline` for
   * a live-only kind when `online` is false (§7.7). `hash` is the token hash;
   * the token itself never reaches this layer.
   *
   * `online` is whether the owner's hub is connected right now. It is set by
   * the Durable Object, never by the request body. It defaults to true so
   * direct callers keep the stored-delivery behaviour; production passes it.
   * On 202 the result carries `row` (the stored frame) so the caller can push
   * it to the connected hub at once; the caller must not echo `row` back.
   */
  /**
   * @param {{hash?: string, id?: string, ts?: number, ct?: string, kind?: string, online?: boolean, retry?: boolean, retryAuthorized?: boolean, fastConsumed?: {marker: string, exp: number}}} [input]
   */
  drop(input = {}) {
    const { hash, id, ts, ct, kind = 'msg', online = true, retry, retryAuthorized, fastConsumed } = input
    const body = parseDropBody({ id, ts, ct, kind, retry })
    if (!body.ok) {
      const status = body.code === 'too-big' ? 413 : 400
      return bad(status, body.code)
    }
    // §7.10: an opt-in fast-path downgrade is not authorized by `retry:true`
    // alone. Worker verifies the HMAC receipt first and passes the consumed
    // marker; the marker is written atomically with the row below.
    if (this.#fastMsg && body.value.retry === true && body.value.kind === 'msg' && retryAuthorized !== true) {
      return bad(401, 'receipt-required')
    }
    if (retryAuthorized === true && (
      !fastConsumed || typeof fastConsumed.marker !== 'string' || fastConsumed.marker.length === 0
      || !Number.isSafeInteger(fastConsumed.exp)
    )) {
      return bad(401, 'bad-receipt')
    }
    if (!this.#exists()) return bad(404, 'no-inbox')
    if (typeof hash !== 'string' || !INBOX_HASH_RE.test(hash)) return bad(401, 'unauthorized')

    const nowMs = this.#now()
    const now = Math.floor(nowMs / 1000)
    if (Math.abs(now - ts) > INBOX_TS_SKEW_SEC) return bad(400, 'bad-ts')

    const cap = this.#sql.all('SELECT * FROM caps WHERE hash = ?', hash)[0]
    if (!cap) return bad(401, 'unauthorized')
    if (Number(cap.expAt) <= now) {
      this.#sql.all('DELETE FROM caps WHERE hash = ?', hash)
      return bad(401, 'unauthorized')
    }
    const spec = INBOX_CAP_KINDS[cap.kind]
    if (!spec || !spec.allow.includes(kind)) return bad(401, 'unauthorized')

    // Idempotent resend: same `id` returns the original seq as 409, which the
    // client treats as success (§7.3). Check this before burning a one-shot
    // `uses`: a retry of the already-accepted intro request is still a retry,
    // not a second use. A pruned row is not "delivered", so drop the stale LRU
    // entry and store the message again.
    const seen = this.#dedupe.get(id)
    if (seen !== undefined) {
      const row = this.#sql.all('SELECT seq FROM inbox WHERE seq = ?', seen)[0]
      if (row) return { status: 409, error: 'duplicate', seq: Number(row.seq), deduped: true }
      this.#dedupe.delete(id)
    }

    if (cap.uses !== null && Number(cap.uses) <= 0) {
      this.#sql.all('DELETE FROM caps WHERE hash = ?', hash)
      return bad(401, 'unauthorized')
    }

    const minute = this.#takeMinute(hash, nowMs)
    if (!minute.ok) return { ...bad(429, 'rate', { retryAfter: minute.retryAfter }), reason: 'drop-rate' }

    // §7.10 fast path: online hub + kind:msg + no retry flag => 202 pushed, no storage write.
    // Dedupe/rate apply; daily quota and row bytes do not (no durable write).
    if (this.#fastMsg && online === true && body.value.kind === 'msg' && body.value.retry !== true) {
      if (this.#pushed.has(id)) {
        this.#fastStats.pushedDuplicates += 1
        return { status: 202, ok: true, pushed: true, deduped: true, row: { seq: 0, ts: now, src: 'drop', id, kind, ct, capId: cap.capId ?? '' } }
      }
      this.#fastStats.pushed += 1
      this.#pushed.add(id)
      if (this.#pushed.size > 2048) {
        const first = this.#pushed.values().next().value
        if (first !== undefined) this.#pushed.delete(first)
      }
      return {
        status: 202, ok: true, pushed: true, deduped: false,
        row: { seq: 0, ts: now, src: 'drop', id, kind, ct, capId: cap.capId ?? '' },
      }
    }

    // §7.10: durable downgrade after pushed timeout. The quota is charged only
    // when a row is actually written — peer-offline/quota/full outcomes must
    // never burn the sender's daily downgrade allowance.

    // §7.7: a conversation message goes to a connected hub or nowhere. Checked
    // after the token, the dedupe (an already-stored resend is still a 409
    // success) and the minute bucket (probing an offline peer still costs
    // rate), but before the daily budget and the row write: an offline peer
    // costs the sender no quota and leaves no ciphertext at the node.
    if (online !== true && liveOnly(kind)) {
      return bad(INBOX_PEER_OFFLINE_STATUS, 'peer-offline', {
        retryAfter: INBOX_PEER_OFFLINE_RETRY_SEC,
      })
    }

    // Daily budget is persisted: an eviction must not refill it.
    const day = utcDay(now)
    if (cap.usedDay !== day) {
      this.#sql.all('UPDATE caps SET usedDay = ?, usedToday = 0 WHERE capId = ?', day, cap.capId)
      cap.usedDay = day
      cap.usedToday = 0
    }
    if (Number(cap.usedToday) >= Number(cap.dailyCap)) {
      const retryAfter = secondsUntilUtcMidnight(now)
      return { ...bad(429, 'quota', { retryAfter }), code: 'quota-exhausted', reason: 'daily-cap', retryAt: Math.floor(now) + retryAfter, resetAt: Math.floor(now) + retryAfter }
    }

    this.#prune()
    // §9.2 #4: for group pushes (kind=='push') src is `p:<srcTag>` (leaks neither gid nor tag).
    const src = kind === 'push' ? 'p:' + cap.srcTag : 'drop'
    const rowBytes = ct.length + id.length + kind.length + src.length + (cap.capId ?? '').length + 32
    if (this.#bytes() + rowBytes > this.#maxBytes) {
      return bad(507, 'inbox-full', { retryAfter: 1800 })
    }
    // CH-OFF-06: per-cap byte quota prevents one cap from filling shared inbox.
    const specByteLimit = Number(spec.byteLimit ?? this.#maxBytes)
    const capMax = Math.max(64 * 1024, Math.min(this.#maxBytes, specByteLimit))
    const capUsed = Number(this.#capBytes().get(String(cap.capId ?? '')) ?? 0)
    if (capUsed + rowBytes > capMax) {
      return bad(507, 'inbox-full', { retryAfter: 1800 })
    }

    // §7.10: the one-shot marker, quota charge and row insert are one synchronous
    // step. Offline/quota/full outcomes return above and burn no allowance.
    if (this.#fastMsg && body.value.kind === 'msg' && body.value.retry === true) {
      const used = this.#sql.all('SELECT 1 FROM fast_consumed WHERE k = ?', fastConsumed.marker)[0]
      if (used) return bad(401, 'receipt-used')
      const day = utcDay(now)
      if (cap.dgDay !== day) {
        this.#sql.all('UPDATE caps SET dgDay = ?, dgToday = 0 WHERE capId = ?', day, cap.capId)
        cap.dgDay = day
        cap.dgToday = 0
      }
      if (Number(cap.dgToday ?? 0) >= INBOX_FAST_DOWNGRADE_DAILY) {
        this.#fastStats.downgradeQuota += 1
        return bad(429, 'rate', { retryAfter: 60, reason: 'fast-downgrade-quota' })
      }
      this.#sql.all('INSERT INTO fast_consumed (k, exp) VALUES (?, ?)', fastConsumed.marker, fastConsumed.exp)
      this.#sql.all('UPDATE caps SET dgToday = dgToday + 1 WHERE capId = ?', cap.capId)
      this.#fastStats.downgrades += 1
      this.#pushed.delete(id)
    }

    let seq = this.#headSeq() + 1
    const insert = (s) => this.#sql.all(
      `INSERT INTO inbox (seq, ts, src, id, kind, ct, capId) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      s, now, src, id, kind, ct, cap.capId ?? '',
    )
    let repaired = false
    try {
      insert(seq)
    } catch (e) {
      // The state row can lag the newest stored row only if the process died between the INSERT and the
      // state write (two statements outside a Durable Object): the next seq is then already taken, and
      // without this the inbox could never take a message again. Nothing else counts as that problem, so
      // anything else is rethrown. No extra read on the normal path: the newest row is looked at only
      // after a failed INSERT.
      const top = asCount(this.#sql.all('SELECT MAX(seq) AS n FROM inbox')[0]?.n)
      if (top === null || top < seq) throw e
      seq = top + 1
      insert(seq)
      repaired = true
    }
    // Head and byte total go out in one write, straight after the row. When the row above was a repair,
    // the stored byte total is also short by the row the crash left behind, so it is counted afresh.
    this.#commit({ head: seq, bytes: repaired ? this.#recount() : this.#bytes() + rowBytes })

    if (cap.uses !== null) {
      this.#sql.all('UPDATE caps SET uses = uses - 1 WHERE capId = ? AND uses > 0', cap.capId)
    }
    this.#sql.all(
      'UPDATE caps SET usedToday = usedToday + 1 WHERE capId = ?',
      cap.capId,
    )
    this.#remember(id, seq)
    // After a repair `#recount` already dropped the per-cap cache; it is rebuilt from the table on next use.
    if (!repaired) this.#addCapBytes(cap.capId, rowBytes)
    // Keep the legacy response shape: an integer `seq` is what marks a stored
    // Drop, so adding a `stored` field would break existing wire consumers.
    return {
      status: 202, ok: true, seq, deduped: false,
      row: { seq, ts: now, src, id, kind, ct, capId: cap.capId ?? '' },
    }
  }

  /** §9.2 #3: issue a single-use verification nonce (the group DO runs a verify challenge before pushing). */
  issueVerifyNonce() {
    if (!this.#exists()) return bad(404, 'no-inbox')
    // SRV-02: do not issue verify nonce for inboxes with no push capability;
    // unauthenticated callers must not be able to create DO state at will.
    const hasPush = this.#sql.all(
      "SELECT 1 FROM caps WHERE kind = 'push' AND expAt > ? LIMIT 1",
      Math.floor(this.#now() / 1000),
    )[0]
    if (!hasPush) return bad(404, 'no-push-cap')
    const nonce = b64u.enc(crypto.getRandomValues(new Uint8Array(16)))
    this.#setMeta('verifyNonce', nonce)
    this.#setMeta('verifyExp', this.#now() + 120_000)
    return { ok: true, nonce, ttlSec: 120 }
  }

  /**
   * §9.2 #3: the group DO holds `X-Drop: <pushToken>` and `{nonce}`. The Inbox returns
   * `mac = HMAC-SHA256(key = h, msg = canon('verify', [inbox, nonce]))` (h is the capability's
   * stored hash); only a match proves the group DO holds a registered push token. The nonce is single-use and valid for 120 seconds.
   */
  async verifyChallenge(body, tokenHeader) {
    if (!this.#exists()) return bad(404, 'no-inbox')
    const now = this.#now()
    const stored = this.#meta('verifyNonce')
    const exp = Number(this.#meta('verifyExp') ?? 0)
    const nonce = typeof body?.nonce === 'string' ? body.nonce : ''
    if (!nonce || nonce !== stored || now >= exp) {
      this.#setMeta('verifyNonce', '')             // single-use: clear it on error too
      return bad(401, 'verify-nonce')
    }
    this.#setMeta('verifyNonce', '')               // single-use: clear it after success
    const h = await hashDropToken(tokenHeader)
    const cap = this.#sql.all('SELECT * FROM caps WHERE hash = ?', h)[0]
    if (!cap || cap.kind !== 'push' || Number(cap.expAt) <= Math.floor(now / 1000)) {
      return bad(401, 'verify-token')
    }
    const mac = await hmacMac(b64u.dec(h), canon('verify', [['s', this.#inbox], ['b', b64u.dec(nonce)]]))
    return { ok: true, mac: b64u.enc(mac) }
  }

  /** `sync after` for the hub: rows after a seq, with the retention gap flag. */
  sync(after, limit = INBOX_SYNC_LIMIT) {
    if (!this.#exists()) return bad(404, 'no-inbox')
    if (!Number.isSafeInteger(after) || after < 0) return bad(400, 'bad-after')
    const n = Math.min(Math.max(1, Number.isSafeInteger(limit) ? limit : INBOX_SYNC_LIMIT), INBOX_SYNC_MAX)
    this.#prune()
    const seqHead = this.#headSeq()
    const floor = this.#floor()
    const gap = after < seqHead && after < floor - 1
    const start = Math.max(after + 1, floor)
    const rows = start > seqHead
      ? []
      : this.#sql.all(
        'SELECT * FROM inbox WHERE seq >= ? ORDER BY seq ASC LIMIT ?',
        start, n,
      )
    return {
      status: 200, gap, floor, seqHead, cursor: this.#cursor(),
      messages: rows.map((r) => this.#row(r)),
    }
  }

  /** Batch acknowledgement; the DO coalesces calls (§7.3). */
  ack(upto) {
    if (!Number.isSafeInteger(upto) || upto < 0) return bad(400, 'bad-upto')
    const cursor = Math.max(this.#cursor(), Math.min(upto, this.#headSeq()))
    // CH-OFF-06: acked rows are reclaimable. deleteAckedLiveRows reclaims only
    // live-only kinds (msg); reclaimAckedRows reclaims all acked rows. Reclaiming
    // control frames is aggressive because handler-failure after ack cannot resync.
    // The cursor shares its row with the byte total, so when rows are reclaimed the
    // single write inside `#deleteAcked` carries both; otherwise the cursor goes alone.
    const reclaimed = (this.#reclaimAckedRows || this.#deleteAckedLiveRows)
      ? this.#deleteAcked(cursor, cursor)
      : false
    if (!reclaimed) this.#commit({ cursor })
    return { status: 200, ok: true, cursor }
  }

  /**
   * CH-OFF-06/§7.7: acknowledged rows have been delivered to the owner hub.
   * Deleting them reclaims bounded inbox space; clients persist cursor and
   * never resync below it. Rows above cursor remain, so no false gap.
   *
   * deleteAckedLiveRows: reclaim only live-only kinds (msg) — safe default for DO.
   * reclaimAckedRows: reclaim all acked rows (aggressive; caller must be sure acked
   * control frames are not needed for recovery).
   */
  /** True when it wrote the state row (and so carried `ackCursor` with it). */
  #deleteAcked(cursor, ackCursor) {
    if (cursor <= 0) return false
    const all = this.#reclaimAckedRows === true
    const kindFilter = all ? '' : ` AND kind IN (${[...INBOX_LIVE_ONLY_KINDS].map(() => '?').join(',')})`
    const params = all ? [cursor] : [cursor, ...INBOX_LIVE_ONLY_KINDS]
    const byCap = this.#sql.all(
      `SELECT capId, COALESCE(SUM(length(src) + length(id) + length(kind) + length(ct) + length(capId) + 32), 0) AS b
       FROM inbox WHERE seq <= ?${kindFilter} GROUP BY capId`,
      ...params,
    )
    let freed = 0
    for (const r of byCap) freed += Number(r.b ?? 0)
    if (freed <= 0) return false
    this.#sql.all(`DELETE FROM inbox WHERE seq <= ?${kindFilter}`, ...params)
    this.#commit({ bytes: this.#bytes() - freed, cursor: ackCursor })
    if (this.#capBytesCache !== null) {
      for (const r of byCap) this.#addCapBytes(String(r.capId ?? ''), -Number(r.b ?? 0))
    } else {
      this.#capBytesCache = null
    }
    return true
  }

  /** Run retention cleanup explicitly (idle alarm / tests). */
  prune() {
    this.#prune()
    return { status: 200, ok: true, ...this.head() }
  }

  /** Delete the whole inbox (lifecycle end). Caps go with it. */
  destroy() {
    this.#sql.all('DELETE FROM inbox')
    this.#sql.all('DELETE FROM caps')
    this.#sql.all('DELETE FROM fast_consumed')
    this.#sql.all('DELETE FROM meta')
    this.#bytesCache = null
    this.#dedupe.clear()
    this.#minute.clear()
    return { status: 200, ok: true }
  }

  /**
   * Lifecycle end that keeps the owner binding: drops, caps, cursors and
   * receipts go, but `owner` (and `schema`) stay. `registerCap` only binds an
   * owner when none is stored, so without this tombstone anyone holding a valid
   * session could first-claim a retired inbox id (which every peer has seen).
   */
  retire() {
    const owner = this.#meta('owner')
    this.#sql.all('DELETE FROM inbox')
    this.#sql.all('DELETE FROM caps')
    this.#sql.all('DELETE FROM fast_consumed')
    this.#sql.all('DELETE FROM meta')
    this.#bytesCache = null
    this.#dedupe.clear()
    this.#minute.clear()
    if (owner === null) return { status: 200, ok: true }
    this.#setMeta('owner', owner)
    this.#setMeta('schema', '1')
    this.#commit({ head: 0, bytes: 0, cursor: 0 })
    return { status: 200, ok: true }
  }
}
