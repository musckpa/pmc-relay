/**
 * Quota governor core (opt-6.1 §6, appendix A).
 *
 * Pure functions only: no Durable Object, SQL, network or clock access. The
 * Worker front door, `AdmissionDO` (the account-level "Ledger", §8.0) and the
 * `Group` DO all share these rules so a state means the same thing everywhere.
 *
 * Decisions recorded 2026-11-23 (opt-6.1 §0.4):
 *   - thresholds 70 / 90 / 95 % of the *upper-bound* estimate (usage × factor);
 *   - FROZEN keeps a reserve lane (commit / admin / leave) up to 98 %;
 *   - no GraphQL calibration, so within one UTC day the state never goes down.
 *
 * These numbers are estimates for degradation decisions, never for billing.
 */

export const QUOTA_T_DEFAULT = Object.freeze([70, 90, 95])
export const QUOTA_RESERVE_DEFAULT = 98

/** Cloudflare free-plan daily limits (opt-6 §1.2). `rows_r` uses the conservative 5M. */
export const DIMS = Object.freeze({
  do_req: { limit: 100_000, exact: false },
  wk_req: { limit: 100_000, exact: false },
  rows_w: { limit: 100_000, exact: true },
  rows_r: { limit: 5_000_000, exact: true },
  gbs: { limit: 13_000, exact: false },
})

/** Uncertainty factors. There is no calibrated variant: calibration is off (§0.4 #5). */
export const FACTOR = Object.freeze({ exact: 1.05, est: 1.20, gbs: 1.30 })

export const STATES = Object.freeze(['ok', 'throttle', 'saver', 'frozen'])
const LEVEL = Object.freeze({ ok: 'ok', throttle: 'info', saver: 'warn', frozen: 'crit' })

const round1 = (x) => Math.round(x * 10) / 10

/**
 * `QUOTA_T` env value → [t1, t2, t3]. Anything malformed falls back to the
 * default instead of loosening the governor (fail-safe, not fail-open).
 */
export function parseQuotaT(raw) {
  if (raw === undefined || raw === null || raw === '') return [...QUOTA_T_DEFAULT]
  const parts = String(raw).split(',').map((x) => Number(x.trim()))
  if (parts.length !== 3 || parts.some((x) => !Number.isFinite(x) || x <= 0 || x > 100)) {
    return [...QUOTA_T_DEFAULT]
  }
  if (!(parts[0] < parts[1] && parts[1] < parts[2])) return [...QUOTA_T_DEFAULT]
  return parts
}

/** `QUOTA_RESERVE_PCT` → number in (t3, 100]; malformed values use the default. */
export function parseReservePct(raw, t = QUOTA_T_DEFAULT) {
  const n = Number(raw)
  if (raw === undefined || raw === null || raw === '' || !Number.isFinite(n)) return QUOTA_RESERVE_DEFAULT
  if (n <= t[2] || n > 100) return Math.max(QUOTA_RESERVE_DEFAULT, t[2])
  return n
}

/**
 * used: `{ do_req, wk_req, rows_w, rows_r, gbs }` (missing dimensions count as 0).
 * limits: optional per-dimension overrides (paid plan or official change).
 */
export function evaluate(used = {}, opts = {}) {
  const { t = QUOTA_T_DEFAULT, observedExhausted = false, limits = {} } = opts
  const dims = {}
  let top = { name: null, pct: 0 }
  for (const [k, d] of Object.entries(DIMS)) {
    const limit = Number.isFinite(limits[k]) && limits[k] > 0 ? limits[k] : d.limit
    const f = k === 'gbs' ? FACTOR.gbs : d.exact ? FACTOR.exact : FACTOR.est
    const u = Number.isFinite(used[k]) && used[k] > 0 ? used[k] : 0
    const pct = ((u * f) / limit) * 100
    dims[k] = { used: u, limit, pct: round1(pct) }
    if (pct > top.pct) top = { name: k, pct }
  }
  let state = top.pct >= t[2] ? 'frozen' : top.pct >= t[1] ? 'saver' : top.pct >= t[0] ? 'throttle' : 'ok'
  // The platform already refused an operation: facts beat estimates.
  if (observedExhausted) state = 'frozen'
  return { state, level: LEVEL[state], pct: round1(top.pct), rawPct: top.pct, dominant: top.name, dims }
}

export const levelOf = (state) => LEVEL[state] ?? 'ok'

/**
 * Within one UTC day a state only rises. Without calibration nothing can prove
 * an estimate was too high, so a lower reading is treated as noise.
 */
export function mergeState(prev, cur) {
  if (!prev || prev.day !== cur.day) return cur
  const rank = (s) => STATES.indexOf(s)
  if (rank(cur.state) >= rank(prev.state)) return cur
  return { ...cur, state: prev.state, level: LEVEL[prev.state] }
}

/** Thresholds crossed going from `prevState` to `nextState` (each notified once a day). */
export function crossed(prevState, nextState) {
  const a = Math.max(0, STATES.indexOf(prevState))
  const b = STATES.indexOf(nextState)
  // opt-6 §12.2 #9 default: only the current level is announced, no back-fill.
  return b > a ? [nextState] : []
}

/**
 * Legacy `quotaState` for `/_probe` and older clients (opt-5 §10.3):
 *   ok/throttle → ok, saver → tight, frozen → exhausted.
 */
export function legacyQuotaState(state) {
  if (state === 'frozen') return 'exhausted'
  if (state === 'saver') return 'tight'
  return 'ok'
}

/**
 * Write admission for the reserve lane (§6.5). App messages stop at FROZEN;
 * commit / admin / leave continue until the reserve percentage.
 */
export function admitWrite({ state = 'ok', pct = 0, kind = 'app', reservePct = QUOTA_RESERVE_DEFAULT } = {}) {
  if (state !== 'frozen') return { ok: true }
  if (kind === 'app') return { ok: false, code: 'quota-frozen' }
  if (pct >= reservePct) return { ok: false, code: 'quota-frozen' }
  return { ok: true, reserve: true }
}

export const utcDay = (nowMs) => new Date(nowMs).toISOString().slice(0, 10)
export const nextResetMs = (nowMs) => {
  const d = new Date(nowMs)
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1)
}

/** CSPRNG in [0, 1). Jitter is not secret, but the project forbids Math.random. */
export const rand01 = () => crypto.getRandomValues(new Uint32Array(1))[0] / 2 ** 32

/** Client resume time: next UTC midnight + 10 min buffer + 0–10 min jitter (§6.9). */
export const resumeAt = (nowMs, rand = rand01, bufferSec = 600, jitterSec = 600) =>
  nextResetMs(nowMs) + (bufferSec + Math.floor(rand() * jitterSec)) * 1000

/** Fan-out batch window (§7.3). Only decides when pushes leave; writes are immediate. */
export function batchWindowMs(state, roomRatePerSec = 0) {
  if (state === 'saver' || state === 'frozen') return 10_000
  if (state === 'throttle' || roomRatePerSec > 30) return 2_000
  return 50
}

/** Inbound WebSocket messages are billed 20:1 (opt-5 §3.1). */
export class ReqCounter {
  n = 0
  #ws = 0
  http(k = 1) { this.n += k }
  wsMsg(k = 1) {
    this.#ws += k
    const whole = Math.floor(this.#ws / 20)
    this.#ws -= whole * 20
    this.n += whole
  }
  take() { const v = this.n; this.n = 0; return v }
}

/** Client retry delay: 5 s → 30 s → 5 min → 30 min, ±30 % (opt-5 §10.2). */
export const retryDelayMs = (attempt, rand = rand01) => {
  const base = [5_000, 30_000, 300_000, 1_800_000][Math.min(Math.max(0, attempt), 3)]
  return Math.round(base * (0.7 + 0.6 * rand()))
}

/**
 * Budget-weighted "units" for report pacing: 1 unit ≈ 1/100,000 of a daily
 * budget, so a read row (5M/day) costs 1/50 of a written row.
 */
export function meterUnits(d = {}) {
  let u = 0
  for (const [k, dim] of Object.entries(DIMS)) {
    const v = Number.isFinite(d[k]) && d[k] > 0 ? d[k] : 0
    u += (v * 100_000) / dim.limit
  }
  return u
}

/** Report pacing from the current top percentage (§6.3). */
export function reportPacing(pct) {
  if (pct >= 90) return { reportEvery: 20, reportSec: 60 }
  if (pct >= 70) return { reportEvery: 100, reportSec: 120 }
  if (pct >= 40) return { reportEvery: 300, reportSec: 300 }
  return { reportEvery: 500, reportSec: 600 }
}

/** Revocation feed match (§4.6 b): one `since()` call, matched locally. */
export function matchRevoked(feedItems, sockets) {
  const bad = new Set(feedItems.map((x) => x.addr + '|' + x.dh))
  return sockets.filter((s) => s.addr && s.dh && bad.has(s.addr + '|' + s.dh))
}

/**
 * opt-6 §6.6 fairness: one hot group may use at most this many written rows a
 * day, so it cannot exhaust the account for every other group.
 *   clamp(0.5 × daily rows_w ÷ max(1, activeGroups), 5,000, 40,000)
 */
export function groupWriteCap(activeGroups = 1, rowsWLimit = DIMS.rows_w.limit) {
  const n = Math.max(1, Number.isSafeInteger(activeGroups) ? activeGroups : 1)
  return Math.round(Math.min(40_000, Math.max(5_000, (0.5 * rowsWLimit) / n)))
}

/** Group-local state from its own written rows against its fair cap. */
export function groupLocalState(rowsW, cap) {
  if (!(cap > 0)) return 'ok'
  if (rowsW >= cap) return 'frozen'
  if (rowsW >= 0.9 * cap) return 'saver'
  if (rowsW >= 0.7 * cap) return 'throttle'
  return 'ok'
}

/** The stricter of two states. */
export const maxState = (a, b) => (STATES.indexOf(a) >= STATES.indexOf(b) ? a : b)

/**
 * K16: counts SQLite rows read/written by one Durable Object (from the SQL
 * cursor's `rowsRead` / `rowsWritten`, which Cloudflare documents as the
 * billed values) and decides when to report them to the Ledger. Reports are
 * paced by budget-weighted units so metering costs ≈ 1 DO request per 300
 * units (~300 written rows), i.e. well under 2 % of the traffic it measures.
 */
export class RowMeter {
  rows_r = 0
  rows_w = 0
  #lastReport
  #every
  #maxAgeMs
  constructor({ every = 300, maxAgeMs = 300_000, now = Date.now() } = {}) {
    this.#every = every
    this.#maxAgeMs = maxAgeMs
    this.#lastReport = now
  }
  /** Wrap a `{ all(q, ...p) }` SQL adapter built on `ctx.storage.sql.exec`. */
  wrap(exec) {
    return {
      all: (q, ...p) => {
        const cursor = exec(q, ...p)
        const rows = [...cursor]
        const r = Number(cursor?.rowsRead)
        const w = Number(cursor?.rowsWritten)
        if (Number.isFinite(r) && r > 0) this.rows_r += r
        if (Number.isFinite(w) && w > 0) this.rows_w += w
        return rows
      },
    }
  }
  setPace(every, maxAgeMs) {
    if (Number.isFinite(every) && every > 0) this.#every = every
    if (Number.isFinite(maxAgeMs) && maxAgeMs > 0) this.#maxAgeMs = maxAgeMs
  }
  due(now = Date.now()) {
    const units = meterUnits({ rows_w: this.rows_w, rows_r: this.rows_r })
    if (units <= 0) return false
    return units >= this.#every || now - this.#lastReport >= this.#maxAgeMs
  }
  /** Take the pending delta (and reset); null when nothing is pending. */
  take(now = Date.now()) {
    if (this.rows_r === 0 && this.rows_w === 0) return null
    const d = { rows_r: this.rows_r, rows_w: this.rows_w }
    this.rows_r = 0
    this.rows_w = 0
    this.#lastReport = now
    return d
  }
  /** A failed report puts the delta back so nothing is lost. */
  restore(d) {
    if (!d) return
    this.rows_r += d.rows_r
    this.rows_w += d.rows_w
  }
}

