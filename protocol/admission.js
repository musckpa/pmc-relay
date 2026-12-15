/**
 * Admission core (transport-v2 §10.3, §25.1).
 *
 * Tracks per-class, per-day Durable Object call counts. The front Worker
 * accumulates counts in isolate memory and flushes them here (via
 * ctx.waitUntil) every ~100 calls or 5 minutes, so the happy path pays zero
 * extra DO requests.
 *
 * opt-6.1 (§6, §8.0): this DO is also the account-level "Ledger". The daily
 * total is the `do_req` dimension of the quota governor (`quota-core.js`):
 * upper bound = total × 1.20, thresholds 70 / 90 / 95 % → ok / throttle /
 * saver / frozen. Within one UTC day the state only rises; each threshold is
 * announced at most once per day. A quota exception seen by the front door
 * (`observe`) freezes immediately. Legacy `quotaState` is derived from it:
 *   ok / throttle → ok, saver → tight, frozen → exhausted.
 *
 * Counts are an estimate (±20%, isolate recycling loses the in-memory
 * buffer) and are used only for degradation decisions, never for billing.
 *
 * Also holds node-level operator state: `fedStatus` (off/unknown/ok/blocked) and the
 * registered admin public keys (≤3, §20.12).
 *
 * Storage-agnostic: callers pass the same `{ all }` SQL adapter used by
 * `InboxStore`, `GuestStore` and `FederationOutbox`.
 */
import { normalizeConfigBaseline, normalizeConfigUpdate, normalizeStoredConfig } from './node-config.js'
import {
  QUOTA_RESERVE_DEFAULT, QUOTA_T_DEFAULT, crossed, evaluate, groupWriteCap, legacyQuotaState,
  mergeState, nextResetMs,
} from './quota-core.js'

/** K16 meter rows live in the same table under reserved class names. */
const ROWS_W = '~rows_w'
const ROWS_R = '~rows_r'
const SRC_RE = /^[gli]:[A-Za-z0-9_-]{1,96}$/
const METER_MAX = 10_000_000

export const ADMISSION_DAILY_BUDGET = 100_000
/** Legacy names: the boundaries where `quotaState` becomes tight / exhausted (upper bound). */
export const ADMISSION_OK_PCT = QUOTA_T_DEFAULT[1] / 100
export const ADMISSION_TIGHT_PCT = QUOTA_T_DEFAULT[2] / 100
const OBSERVED_DIMS = ['do-requests', 'do-duration', 'do-rows-written', 'do-rows-read', 'do-unknown']
export const ADMISSION_MAX_ADMINS = 3

const FED_STATUSES = ['off', 'unknown', 'ok', 'blocked']

const bad = (why, status) => ({ ok: false, why, ...(status ? { status } : {}) })

const utcDay = (sec) => new Date(sec * 1000).toISOString().slice(0, 10)

const pointOk = (bytes) =>
  bytes instanceof Uint8Array && bytes.length === 65 && bytes[0] === 0x04

const decodeB64u = (value) => {
  if (typeof value !== 'string' || value.length === 0) return null
  try {
    let padded = value
    while (padded.length % 4 !== 0) padded += '='
    return Uint8Array.from(atob(padded.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))
  } catch { return null }
}

/** `ceil((midnight - now) / 1000)`, minimum 1 second. */
const secondsUntilUtcMidnight = (now) => {
  const d = new Date(now * 1000)
  const next = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1)
  return Math.max(1, Math.ceil((next - now * 1000) / 1000))
}

export class Admission {
  #sql
  #now
  #t
  #reserve

  constructor(opts = {}) {
    const {
      sql, now = () => Math.floor(Date.now() / 1000),
      t = QUOTA_T_DEFAULT, reservePct = QUOTA_RESERVE_DEFAULT,
    } = opts
    if (!sql || typeof sql.all !== 'function') throw new Error('admission-sql-missing')
    this.#sql = sql
    this.#now = now
    this.#t = t
    this.#reserve = reservePct
    sql.all(`CREATE TABLE IF NOT EXISTS admission (
      class TEXT NOT NULL, day TEXT NOT NULL, n INTEGER NOT NULL,
      PRIMARY KEY (class, day)
    )`)
    sql.all(`CREATE TABLE IF NOT EXISTS admission_meta (
      k TEXT PRIMARY KEY, v TEXT NOT NULL
    )`)
    // Per-source written rows today (g: group, l: room log, i: inbox) — §6.6 fairness.
    sql.all(`CREATE TABLE IF NOT EXISTS meter_src (
      day TEXT NOT NULL, src TEXT NOT NULL, rows_w INTEGER NOT NULL,
      PRIMARY KEY (day, src)
    )`)
    sql.all(`CREATE TABLE IF NOT EXISTS admins (
      pub TEXT PRIMARY KEY, addedAt INTEGER NOT NULL
    )`)
  }

  #getMeta(k) {
    const r = this.#sql.all('SELECT v FROM admission_meta WHERE k = ?', k)[0]
    return r ? r.v : null
  }

  #setMeta(k, v) {
    this.#sql.all(
      `INSERT INTO admission_meta (k, v) VALUES (?, ?)
       ON CONFLICT (k) DO UPDATE SET v = excluded.v`, k, String(v),
    )
  }

  /** Increment the per-class counter for today. Called by the Worker flush. */
  add({ class: cls, n }) {
    if (typeof cls !== 'string' || cls.length === 0 || cls.length > 32) {
      return bad('bad-class', 400)
    }
    if (!Number.isSafeInteger(n) || n < 0) {
      return bad('bad-count', 400)
    }
    const now = this.#now()
    const day = utcDay(now)
    this.#sql.all(
      `INSERT INTO admission (class, day, n) VALUES (?, ?, ?)
       ON CONFLICT (class, day) DO UPDATE SET n = n + excluded.n`,
      cls, day, n,
    )
    return { ok: true, ...this.#advance(false) }
  }

  /** Stored governor row for today, or a fresh `ok` row on a new UTC day. */
  #govRow(day) {
    let row = null
    try { row = JSON.parse(this.#getMeta('gov') ?? 'null') } catch { row = null }
    if (!row || row.day !== day || typeof row.state !== 'string') {
      return { day, state: 'ok', notified: [], observed: null }
    }
    return { day, state: row.state, notified: Array.isArray(row.notified) ? row.notified : [], observed: row.observed ?? null }
  }

  /** Today's usage per governor dimension. DO calls exclude the `~` meter rows. */
  #used(day) {
    const rows = this.#sql.all('SELECT class, n FROM admission WHERE day = ?', day)
    let doReq = 0
    let rowsW = 0
    let rowsR = 0
    for (const r of rows) {
      const n = Number(r.n) || 0
      if (r.class === ROWS_W) rowsW += n
      else if (r.class === ROWS_R) rowsR += n
      else if (!String(r.class).startsWith('~')) doReq += n
    }
    return { do_req: doReq, rows_w: rowsW, rows_r: rowsR }
  }

  #activeGroups(day) {
    const r = this.#sql.all(
      "SELECT COUNT(*) AS n FROM meter_src WHERE day = ? AND src LIKE 'g:%'", day,
    )[0]
    return Number(r?.n ?? 0)
  }

  #evaluate(day, observed) {
    return evaluate(this.#used(day), {
      t: this.#t, observedExhausted: observed !== null, limits: { do_req: this.#budget() },
    })
  }

  #budget() {
    const b = Number(this.#getMeta('dailyBudget') ?? ADMISSION_DAILY_BUDGET)
    return Number.isFinite(b) && b > 0 ? b : ADMISSION_DAILY_BUDGET
  }

  /**
   * Re-evaluate; persist only when the state rises (≤ 4 writes per day).
   * Returns the governor view plus the thresholds newly crossed (`notices`).
   */
  #advance(persist, observedDim = null) {
    const nowSec = this.#now()
    const day = utcDay(nowSec)
    const prev = this.#govRow(day)
    const observed = observedDim ?? prev.observed
    const ev = this.#evaluate(day, observed)
    const merged = mergeState({ day, state: prev.state }, { day, ...ev })
    const fresh = crossed(prev.state, merged.state).filter((s) => !prev.notified.includes(s))
    const changed = merged.state !== prev.state || observed !== prev.observed
    if (changed || persist) {
      this.#setMeta('gov', JSON.stringify({
        day, state: merged.state, notified: [...prev.notified, ...fresh], observed,
      }))
    }
    return this.#view(merged, day, observed, fresh)
  }

  #view(merged, day, observed, notices = []) {
    const nowMs = this.#now() * 1000
    return {
      day,
      state: merged.state,
      level: merged.level,
      pct: merged.pct,
      dominant: observed !== null ? observed : merged.dominant,
      observed,
      resetAt: nextResetMs(nowMs),
      thresholds: [...this.#t],
      reservePct: this.#reserve,
      notices,
      calibrated: false,
    }
  }

  /** The front door saw a platform quota exception (§6.2 L4): freeze now. */
  observe(opts = {}) {
    const dim = opts.dim
    const d = dim && OBSERVED_DIMS.includes(dim) ? dim : 'do-unknown'
    // Only pass the dimension if we don't already have one (first fact wins)
    const prev = this.#govRow(utcDay(this.#now()))
    const observedDimToPass = prev.observed ? null : d
    return { ok: true, ...this.#advance(true, observedDimToPass) }
  }

  /** Read-only governor view (no writes; `/_probe` and Group DOs poll this). */
  governor() {
    const nowSec = this.#now()
    const day = utcDay(nowSec)
    const prev = this.#govRow(day)
    const ev = this.#evaluate(day, prev.observed)
    const merged = mergeState({ day, state: prev.state }, { day, ...ev })
    return { ok: true, ...this.#view(merged, day, prev.observed) }
  }

  /**
   * K16: a Durable Object reports the SQLite rows it read/wrote since its last
   * report. Costs this DO ≤ 3 upserts per report; callers pace reports at
   * ~300 budget units. Returns the governor view plus the reporter's own
   * written rows today and its fair-share cap (§6.6) for groups.
   */
  /** @param {{ rows_w?: number, rows_r?: number, src?: string }} [opts] */
  meter(opts = {}) {
    const { rows_w = 0, rows_r = 0, src } = opts
    const okNum = (n) => Number.isSafeInteger(n) && n >= 0 && n <= METER_MAX
    if (!okNum(rows_w) || !okNum(rows_r)) return bad('bad-count', 400)
    if (src !== undefined && (typeof src !== 'string' || !SRC_RE.test(src))) return bad('bad-src', 400)
    const day = utcDay(this.#now())
    const up = (cls, n) => {
      if (n > 0) {
        this.#sql.all(
          `INSERT INTO admission (class, day, n) VALUES (?, ?, ?)
           ON CONFLICT (class, day) DO UPDATE SET n = n + excluded.n`, cls, day, n,
        )
      }
    }
    up(ROWS_W, rows_w)
    up(ROWS_R, rows_r)
    let srcRowsW = 0
    if (src !== undefined) {
      this.#sql.all(
        `INSERT INTO meter_src (day, src, rows_w) VALUES (?, ?, ?)
         ON CONFLICT (day, src) DO UPDATE SET rows_w = rows_w + excluded.rows_w`, day, src, rows_w,
      )
      srcRowsW = Number(this.#sql.all('SELECT rows_w FROM meter_src WHERE day = ? AND src = ?', day, src)[0]?.rows_w ?? 0)
    }
    const activeGroups = this.#activeGroups(day)
    return {
      ok: true,
      ...this.#advance(false),
      srcRowsW,
      activeGroups,
      groupWriteCap: groupWriteCap(activeGroups),
    }
  }

  /** Current quota state and today's usage. */
  state() {
    const now = this.#now()
    const day = utcDay(now)
    const rows = this.#sql.all('SELECT class, n FROM admission WHERE day = ?', day)
    const byClass = {}
    let total = 0
    for (const row of rows) {
      if (String(row.class).startsWith('~')) continue // meter rows are not DO calls
      byClass[row.class] = row.n
      total += row.n
    }
    const used = this.#used(day)
    const budget = this.#budget()
    const gov = this.governor()
    const quotaState = legacyQuotaState(gov.state)

    const adminRows = this.#sql.all('SELECT pub, addedAt FROM admins ORDER BY addedAt ASC')
    const fedStatus = this.#getMeta('fedStatus') ?? 'off'

    return {
      ok: true,
      quotaState,
      today: { total, byClass },
      dailyBudget: budget,
      secondsUntilMidnight: secondsUntilUtcMidnight(now),
      governor: {
        state: gov.state, level: gov.level, pct: gov.pct, dominant: gov.dominant,
        resetAt: gov.resetAt, thresholds: gov.thresholds, reservePct: gov.reservePct,
        calibrated: false,
        // Raw counters for the owner panel; percentages above already apply the
        // uncertainty factors. GB-s is not metered (estimated only, §6.4).
        used: { do_req: used.do_req, rows_w: used.rows_w, rows_r: used.rows_r },
        activeGroups: this.#activeGroups(day),
      },
      fedStatus,
      admins: adminRows.map((r) => r.pub),
      adminCount: adminRows.length,
      estimated: true,
    }
  }

  setFedStatus(value) {
    if (!FED_STATUSES.includes(value)) return bad('bad-fed-status', 400)
    this.#setMeta('fedStatus', value)
    return { ok: true, fedStatus: value }
  }

  /**
   * Node-wide federation reset (`POST /_fed/reset`, CH-OFF-12). Every Inbox DO keeps its own
   * per-peer blocks and nothing lists the Inbox DOs, so the Ledger only records WHEN the owner
   * reset. An Inbox that meets a blocked peer asks for this time (`fedResetAt`) and clears the
   * blocks it set before it. The time is rounded up to the end of its second so a block made
   * earlier in that same second is covered too, and it never goes backwards.
   * A `blocked` node status goes back to `unknown`; `ok` is delivery evidence and is kept.
   */
  resetFed() {
    const prev = Number(this.#getMeta('fedResetAt') ?? 0)
    const resetAt = Math.max(this.#now() * 1000 + 999, (Number.isFinite(prev) ? prev : 0) + 1)
    this.#setMeta('fedResetAt', resetAt)
    if (this.#getMeta('fedStatus') === 'blocked') this.#setMeta('fedStatus', 'unknown')
    return { ok: true, resetAt, fedStatus: this.#getMeta('fedStatus') ?? 'off' }
  }

  /** 0 when the owner never reset. */
  fedResetAt() {
    const at = Number(this.#getMeta('fedResetAt') ?? 0)
    return { ok: true, resetAt: Number.isFinite(at) && at > 0 ? at : 0 }
  }

  putAdmin({ pub }) {
    if (!pub || typeof pub !== 'string') return bad('bad-pub', 400)
    const raw = decodeB64u(pub)
    if (!raw || !pointOk(raw)) return bad('bad-pub', 400)
    const count = this.#sql.all('SELECT COUNT(*) AS n FROM admins')[0].n
    const existing = this.#sql.all('SELECT 1 AS ok FROM admins WHERE pub = ?', pub)[0]
    if (!existing && count >= ADMISSION_MAX_ADMINS) {
      return bad('admin-limit', 409)
    }
    this.#sql.all(
      `INSERT INTO admins (pub, addedAt) VALUES (?, ?)
       ON CONFLICT (pub) DO UPDATE SET addedAt = excluded.addedAt`,
      pub, this.#now(),
    )
    return { ok: true }
  }

  removeAdmin({ pub }) {
    if (!pub || typeof pub !== 'string') return bad('bad-pub', 400)
    const before = this.#sql.all('SELECT COUNT(*) AS n FROM admins WHERE pub = ?', pub)[0].n
    this.#sql.all('DELETE FROM admins WHERE pub = ?', pub)
    return { ok: true, removed: before > 0 }
  }

  listAdmins() {
    const rows = this.#sql.all('SELECT pub, addedAt FROM admins ORDER BY addedAt ASC')
    return { ok: true, admins: rows.map((r) => ({ pub: r.pub, addedAt: r.addedAt })) }
  }

  /** Stored node overrides; absent/corrupt rows mean "use the env defaults". */
  getNodeConfig() {
    const raw = this.#getMeta('node.config')
    if (!raw) return null
    try { return normalizeStoredConfig(JSON.parse(raw)) } catch { return null }
  }

  setNodeConfig(value, base) {
    try {
      // A direct DO patch may be partial; merge it with what is already stored.
      // The first stored row must inherit the caller-provided env baseline, not a
      // hardcoded private default, otherwise a partial owner patch can silently
      // flip an open/allowlist deployment to private (SRV-07).
      const stored = this.getNodeConfig()
      const fallback = normalizeConfigBaseline(base)
      const current = stored ?? fallback ?? { mode: 'private', groupMaxMembers: 20, allowlist: [] }
      // Owner patches must name a 20 / 50 / 100 tier (opt-6.1 §0.4 #7).
      const config = normalizeConfigUpdate(value, current)
      if (config === null) return bad('bad-config', 400)
      const updatedAt = this.#now()
      this.#setMeta('node.config', JSON.stringify({ ...config, updatedAt }))
      return { ok: true, config, updatedAt }
    } catch (e) {
      return bad(e instanceof Error ? e.message : 'bad-config', 400)
    }
  }

  prune() {
    const cutoff = utcDay(this.#now() - 2 * 24 * 3600)
    const row = this.#sql.all('SELECT COUNT(*) AS n FROM admission WHERE day < ?', cutoff)[0]
    this.#sql.all('DELETE FROM admission WHERE day < ?', cutoff)
    this.#sql.all('DELETE FROM meter_src WHERE day < ?', cutoff)
    return { ok: true, removed: row ? row.n : 0 }
  }
}
