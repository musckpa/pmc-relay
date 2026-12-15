/**
 * Federation outbound queue (transport-v2 §8.1, §18.2; P5).
 *
 * A node relaying for its client is an HTTP client for other nodes, and a
 * Worker may keep at most 6 outbound fetches in flight with 50 per invocation
 * (official limits, §8.4). So `out {to,id,ct}` never triggers a fetch inline:
 * it lands in this queue and an alarm drains a bounded batch.
 *
 * Cost model, deliberately copied from §18.2:
 *   - a successful delivery touches memory only, zero storage writes;
 *   - only a failed attempt is persisted (insert on failure, delete on the
 *     next success), so the 95% happy path costs nothing;
 *   - the queue is therefore **not** the source of truth: if the DO is
 *     evicted before the alarm flushes, the client's own outbox resends and
 *     the receiver's `id` dedupe makes that idempotent (§8.1, §7.3).
 *
 * Retry schedule is fixed 5 s → 30 s → 5 min → 30 min, then every 30 min until
 * the 14-day retention window, matching §8.1. A 429 without `Retry-After`
 * uses the same schedule; a 429 with it wins, capped at 30 min. 401/403/404
 * and every permanent guard refusal (SSRF, node identity mismatch, redirect,
 * oversized response) stop immediately and surface `rejected:<why>`; there is
 * no point burning retries on them.
 *
 * `fedStatus` is the N3 gate (§8.5): `unknown` until the first delivery (then
 * `ok`), or `blocked` once Cloudflare answers 1042/10xx. Blocked refuses new
 * work and pauses the queue; only the owner can clear it after re-running the
 * two-account test.
 */
import {
  FED_MAX_BODY, FED_MAX_PEERS, federatedDrop, isNodePub, peerPath, validatePeerOrigin,
} from './fed-guard.js'
import { INBOX_TOKEN_RE } from './inbox.js'
import { LOG_ID_RE } from './log.js'

export const FED_OUT_PER_ALARM = 45
export const FED_OUT_CONCURRENCY = 6
export const FED_OUT_COALESCE_MS = 250
export const FED_OUT_BACKOFF_MS = [5_000, 30_000, 5 * 60_000, 30 * 60_000]
export const FED_OUT_MAX_BACKOFF_MS = 30 * 60_000
export const FED_OUT_DAILY = 500
export const FED_OUT_PER_MIN = 30
export const FED_OUT_RETENTION_MS = 14 * 24 * 3600 * 1000
export const FED_OUT_MAX_OWNER = 128
export const FED_OUT_STATUSES = ['unknown', 'ok', 'blocked']

/** Guard refusals that must never be retried. */
const PERMANENT = new Set([
  'bad-url', 'bad-target', 'bad-token', 'bad-body', 'bad-id',
  'ip-literal', 'host-not-allowed', 'self',
  'redirect', 'too-large', 'rejected',
  'node-identity-mismatch', 'bad-meta', 'bad-meta-sig', 'meta-status', 'bad-node-pub',
])

const bad = (why) => ({ ok: false, why })

const isRecord = (x) => typeof x === 'object' && x !== null && !Array.isArray(x)

const utcDay = (now) => new Date(now).toISOString().slice(0, 10)

const secondsToUtcMidnight = (now) => {
  const d = new Date(now)
  const next = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1)
  return Math.max(1, Math.ceil((next - now) / 1000))
}

/** Bounded-concurrency map that never rejects; failures become `{error}`. */
export async function pool(items, n, fn) {
  const out = new Array(items.length)
  let at = 0
  const workers = Array.from({ length: Math.max(1, Math.min(n, items.length)) }, async () => {
    for (;;) {
      const i = at++
      if (i >= items.length) return
      try { out[i] = await fn(items[i]) } catch (error) { out[i] = { error } }
    }
  })
  await Promise.all(workers)
  return out
}

/**
 * In-memory-first Federation queue. The caller supplies `sql` (the same
 * `{ all }` adapter used by `Inbox`/`GuestStore`) and optionally a custom
 * `send`, which is what tests and the future batched Drop use.
 */
export class FederationOutbox {
  #sql
  #send
  #now
  #selfOrigin
  #allowedHosts
  #retentionMs
  #perAlarm
  #concurrency
  #backoff
  #hot = []
  #minute = new Map()
  #status = 'unknown'

  constructor(opts) {
    const {
      sql, send, now = () => Date.now(), selfOrigin, allowedHosts = [],
      retentionMs = FED_OUT_RETENTION_MS, perAlarm = FED_OUT_PER_ALARM,
      concurrency = FED_OUT_CONCURRENCY, backoff = FED_OUT_BACKOFF_MS,
    } = opts ?? {}
    if (!sql || typeof sql.all !== 'function') throw new Error('outbox-sql-missing')
    if (!Array.isArray(backoff) || backoff.length === 0) throw new Error('outbox-backoff-missing')
    this.#sql = sql
    this.#now = now
    this.#selfOrigin = selfOrigin
    this.#allowedHosts = allowedHosts
    this.#retentionMs = retentionMs
    this.#perAlarm = perAlarm
    this.#concurrency = concurrency
    this.#backoff = [...backoff]

    sql.all(`CREATE TABLE IF NOT EXISTS outbox (
      id TEXT NOT NULL, owner TEXT NOT NULL,
      origin TEXT NOT NULL, kind TEXT NOT NULL, dest TEXT NOT NULL,
      token TEXT NOT NULL, nodePub TEXT NOT NULL, body TEXT NOT NULL,
      createdAt INTEGER NOT NULL, nextAt INTEGER NOT NULL,
      attempts INTEGER NOT NULL DEFAULT 0, lastError TEXT,
      PRIMARY KEY (owner, id)
    )`)
    // A DO created before peer-pin verification has rows without `nodePub`.
    // Keep them unreadable rather than guessing a pin: the client resends and
    // the new enqueue carries the whitelist pin.
    if (!sql.all('PRAGMA table_info(outbox)').some((c) => c.name === 'nodePub')) {
      sql.all('ALTER TABLE outbox ADD COLUMN nodePub TEXT')
      sql.all("DELETE FROM outbox WHERE nodePub IS NULL OR nodePub = ''")
    }
    sql.all(`CREATE TABLE IF NOT EXISTS out_budget (
      owner TEXT NOT NULL, day TEXT NOT NULL, n INTEGER NOT NULL,
      PRIMARY KEY (owner, day)
    )`)
    sql.all('CREATE TABLE IF NOT EXISTS out_meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)')

    const row = sql.all("SELECT v FROM out_meta WHERE k = 'fedStatus'")[0]
    this.#status = row && FED_OUT_STATUSES.includes(row.v) ? row.v : 'unknown'

    this.#send = send ?? ((job) => this.#defaultSend(job))
  }

  get fedStatus() {
    return this.#status
  }

  /** Owner action after the two-account N3 test (§8.5) / manual reset. */
  setFedStatus(value) {
    if (!FED_OUT_STATUSES.includes(value)) return bad('bad-status')
    this.#status = value
    this.#sql.all(
      "INSERT INTO out_meta (k, v) VALUES ('fedStatus', ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v",
      value,
    )
    return { ok: true, status: value }
  }

  #blockedKey(origin) {
    return 'fedBlocked:' + String(origin)
  }

  #isOriginBlocked(origin) {
    const row = this.#sql.all('SELECT v FROM out_meta WHERE k = ?', this.#blockedKey(origin))[0]
    // Stored as the time it was set (ms); older nodes stored '1'. Any other value counts as blocked.
    return typeof row?.v === 'string' && row.v !== '' && row.v !== '0'
  }

  #setOriginBlocked(origin, blocked) {
    const k = this.#blockedKey(origin)
    if (blocked) {
      this.#sql.all(
        'INSERT INTO out_meta (k, v) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v',
        k, String(this.#now()),
      )
    } else {
      this.#sql.all('DELETE FROM out_meta WHERE k = ?', k)
    }
  }

  /** CH-OFF-12: owner can reset blocked state after fixing the peer/account. */
  resetFedBlocked(origin) {
    if (origin !== undefined && origin !== null && origin !== '') {
      const checked = validatePeerOrigin(String(origin), {
        selfOrigin: this.#selfOrigin, allowedHosts: this.#allowedHosts,
      })
      if (!checked.ok) return checked
      this.#setOriginBlocked(checked.origin, false)
    } else {
      this.#sql.all("DELETE FROM out_meta WHERE k LIKE 'fedBlocked:%'")
      if (this.#status === 'blocked') this.setFedStatus('unknown')
    }
    return { ok: true, status: this.fedStatus }
  }

  /**
   * Node-wide reset (`POST /_fed/reset`): clear every per-peer block that was set at or before
   * `resetAt` (ms, from the Ledger). A block set after it is a new failure and stays. A block an
   * older node stored as `1` always clears. Returns how many peers were cleared.
   */
  clearBlockedUpTo(resetAt) {
    const at = Number(resetAt)
    if (!Number.isFinite(at) || at <= 0) return bad('bad-reset-at')
    const rows = this.#sql.all("SELECT k, v FROM out_meta WHERE k LIKE 'fedBlocked:%'")
    let cleared = 0
    for (const r of rows) {
      if (Number(r.v) <= at) {
        this.#sql.all('DELETE FROM out_meta WHERE k = ?', r.k)
        cleared += 1
      }
    }
    if (this.#status === 'blocked') this.setFedStatus('unknown')
    return { ok: true, cleared, status: this.fedStatus }
  }

  #defaultSend(job) {
    return federatedDrop({
      origin: job.origin,
      kind: job.kind,
      id: job.dest,
      token: job.token,
      bodyText: job.body,
      selfOrigin: this.#selfOrigin,
      allowedHosts: this.#allowedHosts,
    })
  }

  /** Validate without touching storage; exported so the Worker can fail fast. */
  check(job) {
    if (!isRecord(job)) return bad('bad-job')
    const { id, owner, origin, kind = 'inbox', dest, token, nodePub, body } = job
    if (typeof id !== 'string' || !LOG_ID_RE.test(id)) return bad('bad-id')
    if (typeof owner !== 'string' || owner.length === 0 || owner.length > FED_OUT_MAX_OWNER) {
      return bad('bad-owner')
    }
    if (typeof token !== 'string' || !INBOX_TOKEN_RE.test(token)) return bad('bad-token')
    if (!isNodePub(nodePub)) return bad('bad-node-pub')
    if (typeof body !== 'string' || body.length === 0) return bad('bad-body')
    if (body.length > FED_MAX_BODY) return bad('too-large')
    if (peerPath(kind, dest) === null) return bad('bad-target')
    const checked = validatePeerOrigin(origin, {
      selfOrigin: this.#selfOrigin, allowedHosts: this.#allowedHosts,
    })
    if (!checked.ok) return checked
    return { ok: true, origin: checked.origin }
  }

  #takeMinute(owner, now) {
    const recent = (this.#minute.get(owner) ?? []).filter((t) => now - t < 60_000)
    if (recent.length >= FED_OUT_PER_MIN) {
      this.#minute.set(owner, recent)
      return {
        ok: false,
        why: 'rate',
        retryAfter: Math.max(1, Math.ceil((recent[0] + 60_000 - now) / 1000)),
      }
    }
    recent.push(now)
    this.#minute.set(owner, recent)
    return { ok: true }
  }

  #takeBudget(owner, now) {
    const minute = this.#takeMinute(owner, now)
    if (!minute.ok) return minute
    const day = utcDay(now)
    const row = this.#sql.all(
      'SELECT n FROM out_budget WHERE owner = ? AND day = ?', owner, day,
    )[0]
    const used = row ? row.n : 0
    if (used >= FED_OUT_DAILY) {
      return { ok: false, why: 'quota', retryAfter: secondsToUtcMidnight(now) }
    }
    this.#sql.all(
      `INSERT INTO out_budget (owner, day, n) VALUES (?, ?, 1)
       ON CONFLICT (owner, day) DO UPDATE SET n = n + 1`,
      owner, day,
    )
    return { ok: true, used: used + 1 }
  }

  #seen(owner, id) {
    if (this.#hot.some((j) => j.owner === owner && j.id === id)) return true
    return this.#sql.all(
      'SELECT 1 AS ok FROM outbox WHERE owner = ? AND id = ?', owner, id,
    ).length > 0
  }

  /**
   * Queue one already-sealed Drop. Returns `queued`, `duplicate`, or a
   * rejection with the status a hub frame should report.
   */
  enqueue(job, now = this.#now()) {
    const valid = this.check(job)
    if (!valid.ok) {
      return { ok: false, why: valid.why, status: valid.why === 'too-large' ? 413 : 400 }
    }
    if (this.#isOriginBlocked(valid.origin)) {
      return { ok: false, why: 'fed-peer-blocked', status: 503 }
    }
    if (this.#seen(job.owner, job.id)) return { ok: true, queued: true, duplicate: true }

    const budget = this.#takeBudget(job.owner, now)
    if (!budget.ok) return { ...budget, status: 429 }

    this.#hot.push({
      id: job.id,
      owner: job.owner,
      origin: valid.origin,
      kind: job.kind ?? 'inbox',
      dest: job.dest,
      token: job.token,
      nodePub: job.nodePub,
      body: job.body,
      createdAt: now,
      nextAt: now,
      attempts: 0,
    })
    return { ok: true, queued: true }
  }

  get pending() {
    return this.#hot.length
  }

  /** Stored retry rows, oldest due first. */
  #due(now, limit) {
    return this.#sql.all(
      `SELECT * FROM outbox WHERE nextAt <= ?
       ORDER BY nextAt ASC, createdAt ASC LIMIT ?`, now, limit,
    ).map((row) => ({ ...row }))
  }

  #backoffFor(attempts) {
    const i = Math.min(Math.max(attempts - 1, 0), this.#backoff.length - 1)
    return this.#backoff[i]
  }

  #persist(job, attempts, nextAt, lastError) {
    this.#sql.all(
      `INSERT INTO outbox
        (id, owner, origin, kind, dest, token, nodePub, body, createdAt, nextAt, attempts, lastError)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT (owner, id) DO UPDATE SET
         nextAt = excluded.nextAt, attempts = excluded.attempts, lastError = excluded.lastError`,
      job.id, job.owner, job.origin, job.kind, job.dest, job.token, job.nodePub, job.body,
      job.createdAt, nextAt, attempts, lastError ?? null,
    )
  }

  #settle(job, outcome, now) {
    const permanent = outcome.ok
      ? false
      : outcome.why === 'fed-blocked' || outcome.why === 'fed-peer-blocked' || PERMANENT.has(outcome.why) || outcome.why === 'expired'

    if (outcome.ok) {
      if (this.#status === 'unknown') this.setFedStatus('ok')
      this.#setOriginBlocked(job.origin, false)
      return [{ id: job.id, st: 'delivered', duplicate: !!outcome.duplicate }]
    }

    if (outcome.why === 'fed-blocked') {
      // CH-OFF-12: block offending peer origin; do not block whole inbox queue.
      this.#setOriginBlocked(job.origin, true)
      return [{ id: job.id, st: 'rejected:fed-peer-blocked' }]
    }

    const attempts = job.attempts + 1
    const expired = now - job.createdAt >= this.#retentionMs
    if (permanent || expired) {
      this.#sql.all('DELETE FROM outbox WHERE owner = ? AND id = ?', job.owner, job.id)
      return [{ id: job.id, st: 'rejected:' + (expired ? 'expired' : outcome.why) }]
    }

    const retryAt = outcome.retryAfter
      ? Math.min(now + outcome.retryAfter * 1000, now + FED_OUT_MAX_BACKOFF_MS)
      : now + this.#backoffFor(attempts)
    this.#persist(job, attempts, retryAt, outcome.why)
    return [{
      id: job.id, st: 'queued', why: outcome.why,
      attempts, retryAfter: Math.max(1, Math.ceil((retryAt - now) / 1000)),
    }]
  }

  /**
   * Drain due work. Persisted rows are deleted before awaiting a fetch: if the
   * DO dies mid-flight the row is gone and the client resend (409) recovers
   * it, which beats two overlapping alarms sending the same Drop twice.
   */
  async run(now = this.#now()) {
    const results = []
    const expired = (job) => {
      if (now - job.createdAt < this.#retentionMs) return false
      results.push({ id: job.id, st: 'rejected:expired' })
      return true
    }

    const hot = this.#hot
    this.#hot = []
    const jobs = []
    for (const job of hot) {
      if (expired(job)) continue
      if (this.#isOriginBlocked(job.origin)) {
        results.push({ id: job.id, st: 'rejected:fed-peer-blocked' })
        continue
      }
      if (job.nextAt <= now) jobs.push(job)
      else this.#hot.push(job)
    }

    const room = Math.max(0, this.#perAlarm - jobs.length)
    const stored = room > 0 ? this.#due(now, room) : []
    for (const row of stored) {
      this.#sql.all('DELETE FROM outbox WHERE owner = ? AND id = ?', row.owner, row.id)
      if (expired(row)) continue
      if (this.#isOriginBlocked(row.origin)) {
        results.push({ id: row.id, st: 'rejected:fed-peer-blocked' })
        continue
      }
      jobs.push(row)
    }

    if (jobs.length === 0) {
      return { results, nextAt: this.nextWake(now), blocked: false }
    }

    const outcomes = await pool(jobs, this.#concurrency, (job) => this.#send(job))
    jobs.forEach((job, i) => {
      let outcome = outcomes[i]
      if (!outcome || typeof outcome !== 'object') outcome = { ok: false, why: 'network' }
      else if (outcome.error) outcome = { ok: false, why: 'network' }
      results.push(...this.#settle(job, outcome, now))
    })

    return { results, nextAt: this.nextWake(now), blocked: false }
  }

  /** Earliest moment the alarm should wake again, or null when empty. */
  nextWake(now = this.#now()) {
    let next = null
    for (const job of this.#hot) {
      if (this.#isOriginBlocked(job.origin)) continue
      if (next === null || job.nextAt < next) next = job.nextAt
    }
    const rows = this.#sql.all('SELECT origin, nextAt FROM outbox ORDER BY nextAt ASC LIMIT 50')
    for (const row of rows) {
      if (this.#isOriginBlocked(row.origin)) continue
      if (Number.isSafeInteger(row.nextAt) && (next === null || row.nextAt < next)) next = row.nextAt
      break
    }
    if (next === null) return null
    return Math.max(next, now + 1_000)
  }

  /** Drop rows past retention and old budget counters; returns rows removed. */
  prune(now = this.#now()) {
    const cutoff = now - this.#retentionMs
    const stored = this.#sql.all('SELECT COUNT(*) AS n FROM outbox WHERE createdAt < ?', cutoff)[0]
    this.#sql.all('DELETE FROM outbox WHERE createdAt < ?', cutoff)
    const hot = this.#hot.length
    this.#hot = this.#hot.filter((job) => job.createdAt >= cutoff)
    const day = utcDay(now - 2 * 24 * 3600 * 1000)
    this.#sql.all('DELETE FROM out_budget WHERE day < ?', day)
    return (stored ? stored.n : 0) + (hot - this.#hot.length)
  }

  stats(owner = '', now = this.#now()) {
    const row = this.#sql.all('SELECT COUNT(*) AS n FROM outbox')[0]
    const budget = this.#sql.all(
      'SELECT n FROM out_budget WHERE owner = ? AND day = ?', owner, utcDay(now),
    )[0]
    return {
      fedStatus: this.#status,
      hot: this.#hot.length,
      stored: row ? row.n : 0,
      dayUsed: budget ? budget.n : 0,
      dailyLimit: FED_OUT_DAILY,
      perMinute: FED_OUT_PER_MIN,
      maxPeers: FED_MAX_PEERS,
    }
  }

  /** `out-st` frames for a drained batch (§7.2). */
  static frames(results) {
    return results.map((r) => ({
      t: 'out-st', id: r.id, st: r.st,
      ...(r.duplicate ? { dup: true } : {}),
      ...(r.retryAfter ? { retryAfter: r.retryAfter } : {}),
    }))
  }
}
