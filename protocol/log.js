/**
 * Room Log protocol core (optimization plan §5).
 *
 * One encrypted append-only log per room, shared by the Node relay and the
 * Cloudflare `Log` Durable Object. The store only ever sees ciphertext plus the
 * routing metadata the node needs: an anonymous member tag, the MLS epoch, the
 * kind, a timestamp and a size.
 *
 * The node assigns a strictly increasing `seq` (both hosts are single-threaded)
 * and a hash chain over `(prev, seq, tag, id, ct)`. Idempotency is keyed by the
 * client-generated `id`, so a resend never grows the log.
 *
 * `LogStore` is synchronous SQL plus one serialisation queue: an `append` may
 * await the hash, and without the queue two appends with the same id could both
 * pass the duplicate check before either insert lands.
 */
import { b64u, sha256, te } from './crypto.js'

export const LOG_MAX_FRAME = 64 * 1024
export const LOG_MAX_CT = 60 * 1024
export const LOG_MAX_BYTES = 20 * 1024 * 1024
export const LOG_RETENTION_MS = 30 * 24 * 3600 * 1000
export const LOG_MAX_PEERS = 4
export const LOG_ROOM_RE = /^[A-Za-z0-9_-]{16,64}$/
export const LOG_TAG_RE = /^[A-Za-z0-9_-]{22}$/
export const LOG_ID_RE = /^[A-Za-z0-9_-]{16}$/
export const LOG_B64U_RE = /^[A-Za-z0-9_-]+$/
export const LOG_GENESIS_H = b64u.enc(new Uint8Array(32))
export const LOG_RATE = { burst: 20, perSec: 5 }
export const LOG_ROOM_RATE = { burst: 50, perSec: 50 }
/** §7.3: one cursor write per 20 acks or 10 seconds of idle time. */
export const LOG_ACK_BATCH = 20
export const LOG_ACK_IDLE_MS = 10_000
/**
 * opt-6.1 §13 A1: pruning cost. Time-based pruning runs at most every 10
 * minutes and reads at most PRUNE_BATCH rows per pass in seq order; capacity
 * pruning still runs immediately. `bytes` is tracked incrementally and
 * persisted every LOG_BYTES_PERSIST_EVERY appends instead of re-summing the
 * whole table (which made every append read every row twice).
 */
export const LOG_PRUNE_GAP_MS = 10 * 60_000
export const LOG_PRUNE_BATCH = 200
/** opt-6 §4.4 / K12: catch-up page size; the node sends `{t:'more'}` when a page is full. */
export const LOG_SYNC_PAGE = 200
export const LOG_BYTES_PERSIST_EVERY = 32
const ROW_BYTES_SQL = 'length(tag) + length(id) + length(ct) + length(h) + 24'
const rowBytes = (tag, id, ct, h) => tag.length + id.length + ct.length + h.length + 24

/**
 * The room's chain head (last seq and last hash) cannot be read and cannot be rebuilt from the stored
 * rows, so writing would restart the numbering at 1 from the genesis hash and fork the hash chain.
 * `append` refuses with this; reads keep working.
 */
export class LogStateLostError extends Error {
  constructor() {
    super('log-state-lost')
    this.name = 'LogStateLostError'
    this.code = 'log-state-lost'
  }
}

const asSeq = (v) => {
  if (v === null || v === undefined || v === '') return null
  const n = Number(v)
  return Number.isSafeInteger(n) && n >= 0 ? n : null
}
const asHash = (v) => (typeof v === 'string' && v.length > 0 && v.length <= 128 && LOG_B64U_RE.test(v) ? v : null)

/**
 * Read a room's chain head. `seq` and `h` live in ONE meta row, `hd` = `{"s":seq,"h":lastHash}`, so a
 * stored message costs one meta write, not two. This is the only reader: the store and the Node relay's
 * HEAD (which must read without creating a store) both use it, so they cannot drift apart.
 *
 *  - `hd` readable: used as is.
 *  - no `hd`, the older pair `seq_head` + `last_h` both readable: used, and `legacy` says the next write
 *    must remove them.
 *  - anything else (damaged `hd`, a half-present older pair, or nothing at all although the room exists):
 *    the newest stored row carries both numbers, so the head is rebuilt from it (`recovered`).
 *  - ... and when the log holds no row either (retention emptied it), the head is gone: `lost`.
 * A room that does not exist is `exists: false`, never `lost`.
 *
 * @returns {{ exists: boolean, seq: number, h: string, legacy: boolean, recovered: boolean, lost: boolean }}
 */
export function readLogState(sql, room) {
  const rows = sql.all(
    "SELECT k, v FROM meta WHERE room = ? AND k IN ('auth_hash', 'hd', 'seq_head', 'last_h')", room,
  )
  const m = new Map(rows.map((r) => [r.k, r.v]))
  if (!m.has('auth_hash')) {
    return { exists: false, seq: 0, h: LOG_GENESIS_H, legacy: false, recovered: false, lost: false }
  }
  // Older rows still present at the next write are removed then, whichever form is read now.
  const stale = m.has('seq_head') || m.has('last_h')
  if (m.has('hd')) {
    try {
      const v = JSON.parse(m.get('hd'))
      const s = asSeq(v?.s)
      const h = asHash(v?.h)
      if (s !== null && h !== null) return { exists: true, seq: s, h, legacy: stale, recovered: false, lost: false }
    } catch { /* damaged: rebuilt below */ }
  } else {
    const s = asSeq(m.get('seq_head'))
    const h = asHash(m.get('last_h'))
    if (s !== null && h !== null) return { exists: true, seq: s, h, legacy: true, recovered: false, lost: false }
  }
  const top = sql.all('SELECT seq, h FROM log WHERE room = ? ORDER BY seq DESC LIMIT 1', room)[0]
  const ts = asSeq(top?.seq)
  const th = asHash(top?.h)
  if (ts !== null && th !== null) return { exists: true, seq: ts, h: th, legacy: stale, recovered: true, lost: false }
  return { exists: true, seq: 0, h: LOG_GENESIS_H, legacy: stale, recovered: false, lost: true }
}

/**
 * Coalesce member cursor acks in memory (§7.3, G9). A lost buffer on DO eviction
 * is harmless: the next sync simply scans from an earlier cursor. Correctness
 * never depends on the buffered value being durable.
 */
export class LogAckBuffer {
  #entries = new Map()

  constructor({ batch = LOG_ACK_BATCH, idleMs = LOG_ACK_IDLE_MS } = {}) {
    this.batch = batch
    this.idleMs = idleMs
  }

  /** Record one ack; returns `[tag, upto]` when that tag should be persisted. */
  push(tag, upto, now = Date.now()) {
    let e = this.#entries.get(tag)
    if (!e) {
      e = { upto: 0, count: 0, since: now }
      this.#entries.set(tag, e)
    }
    e.upto = Math.max(e.upto, upto)
    if (e.count === 0) e.since = now
    e.count += 1
    if (e.count >= this.batch || now - e.since >= this.idleMs) return this.take(tag)
    return null
  }

  /** Flush any tag whose buffer has gone idle; used on ordinary activity. */
  maybeFlush(now = Date.now()) {
    const out = []
    for (const tag of [...this.#entries.keys()]) {
      const e = this.#entries.get(tag)
      if (e && e.count > 0 && now - e.since >= this.idleMs) out.push([tag, this.take(tag)])
    }
    return out
  }

  /** Highest buffered ack for `tag`, without consuming it. */
  peek(tag) {
    return this.#entries.get(tag)?.upto ?? 0
  }

  take(tag) {
    const e = this.#entries.get(tag)
    if (!e || e.count === 0) return null
    this.#entries.delete(tag)
    return e.upto
  }

  tags() {
    return [...this.#entries.keys()]
  }
}

const u64be = (n) => {
  const b = new Uint8Array(8)
  new DataView(b.buffer).setBigUint64(0, BigInt(n))
  return b
}

const isRecord = (x) => typeof x === 'object' && x !== null && !Array.isArray(x)

const decOk = (s, bytes) => {
  if (typeof s !== 'string' || !LOG_B64U_RE.test(s)) return false
  try { return b64u.dec(s).length === bytes } catch { return false }
}

const bad = (code) => ({ ok: false, code })

const sameHash = (a, b) => {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false
  try {
    const [x, y] = [b64u.dec(a), b64u.dec(b)]
    if (x.length !== y.length) return false
    // `crypto.subtle.timingSafeEqual` exists on Cloudflare but not in Node, so
    // use a portable constant-time byte compare instead of `===`.
    let diff = 0
    for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i]
    return diff === 0
  } catch { return false }
}

/** `h = SHA-256(prev || u64be(seq) || tag || id || ct)`; tag/id are fixed length. */
export async function logHash(prev, seq, tag, id, ct) {
  if (!Number.isSafeInteger(seq) || seq < 0) throw new Error('bad-seq')
  if (typeof tag !== 'string' || !LOG_TAG_RE.test(tag)) throw new Error('bad-tag')
  if (typeof id !== 'string' || !LOG_ID_RE.test(id)) throw new Error('bad-id')
  if (typeof ct !== 'string' || ct.length === 0) throw new Error('bad-ct')
  const prevBytes = prev === null || prev === undefined ? new Uint8Array(32) : b64u.dec(prev)
  if (prevBytes.length !== 32) throw new Error('bad-prev')
  return b64u.enc(await sha256(
    prevBytes, u64be(seq), te.encode(tag), te.encode(id), te.encode(ct),
  ))
}

/**
 * Group log hash: unlike the 1:1 `logHash`, `epoch` and `kind` are part of the
 * chain. The node routes a commit by those fields, so leaving them out would
 * let a malicious node reorder or relabel a commit without breaking the chain.
 * `kind` is one byte (`app` = 0, `commit` = 1) to keep the layout unambiguous.
 */
export async function groupLogHash(prev, seq, tag, id, epoch, kind, ct) {
  if (!Number.isSafeInteger(seq) || seq < 0) throw new Error('bad-seq')
  if (!Number.isSafeInteger(epoch) || epoch < 0 || epoch > 0xffffffff) throw new Error('bad-epoch')
  if (kind !== 'app' && kind !== 'commit') throw new Error('bad-kind')
  if (typeof tag !== 'string' || !LOG_TAG_RE.test(tag)) throw new Error('bad-tag')
  if (typeof id !== 'string' || !LOG_ID_RE.test(id)) throw new Error('bad-id')
  if (typeof ct !== 'string' || ct.length === 0) throw new Error('bad-ct')
  const prevBytes = prev === null || prev === undefined ? new Uint8Array(32) : b64u.dec(prev)
  if (prevBytes.length !== 32) throw new Error('bad-prev')
  return b64u.enc(await sha256(
    prevBytes, u64be(seq), u64be(epoch), new Uint8Array([kind === 'app' ? 0 : 1]),
    te.encode(tag), te.encode(id), te.encode(ct),
  ))
}

/** The node stores only this hash of the room capability, never the proof. */
export const logAuthHash = async (proof) =>
  b64u.enc(await sha256(te.encode('pmc/v1/log-auth-store|'), te.encode(proof)))

/**
 * Strict parser for client frames. Unknown fields are ignored; anything that
 * could change meaning (bad sizes, wrong types, out-of-range numbers) is not.
 */
export function parseLogFrame(text) {
  if (typeof text !== 'string') return bad('bad-frame')
  if (text.length > LOG_MAX_FRAME) return bad('too-big')
  let o
  try { o = JSON.parse(text) } catch { return bad('bad-frame') }
  if (!isRecord(o)) return bad('bad-frame')

  if (o.t === 'auth') {
    if (!decOk(o.proof, 32)) return bad('bad-auth')
    if (typeof o.tag !== 'string' || !LOG_TAG_RE.test(o.tag)) return bad('bad-auth')
    if (o.create !== undefined && typeof o.create !== 'boolean') return bad('bad-auth')
    return { ok: true, t: 'auth', proof: o.proof, tag: o.tag, create: o.create === true }
  }
  if (o.t === 'm') {
    if (typeof o.id !== 'string' || !LOG_ID_RE.test(o.id)) return bad('bad-frame')
    if (!Number.isSafeInteger(o.epoch) || o.epoch < 0 || o.epoch > 0xffffffff) return bad('bad-frame')
    if (o.kind !== 'app' && o.kind !== 'commit') return bad('bad-frame')
    if (typeof o.ct !== 'string' || o.ct.length === 0 || !LOG_B64U_RE.test(o.ct)) return bad('bad-frame')
    if (o.ct.length > LOG_MAX_CT) return bad('too-big')
    return { ok: true, t: 'm', id: o.id, epoch: o.epoch, kind: o.kind, ct: o.ct }
  }
  if (o.t === 'sync') {
    if (!Number.isSafeInteger(o.after) || o.after < 0) return bad('bad-frame')
    return { ok: true, t: 'sync', after: o.after }
  }
  if (o.t === 'ack') {
    if (!Number.isSafeInteger(o.seq) || o.seq < 0) return bad('bad-frame')
    return { ok: true, t: 'ack', seq: o.seq }
  }
  return bad('bad-frame')
}

export class LogStore {
  #sql; #room; #now; #maxBytes; #retentionMs; #hashFn; #acks; #tail = Promise.resolve()
  #bytesCache = null; #bytesDirty = 0; #lastTimePrune = -Infinity

  /**
   * @param {{ sql: any, room: string, now?: () => number, maxBytes?: number,
   *   retentionMs?: number, ackBatch?: number, ackIdleMs?: number,
   *   hashFn?: (prev: string, seq: number, tag: string, id: string,
   *     epoch: number, kind: string, ct: string) => Promise<string> }} opts
   */
  constructor(opts) {
    const {
      sql, room, now = Date.now,
      maxBytes = LOG_MAX_BYTES, retentionMs = LOG_RETENTION_MS,
      ackBatch = LOG_ACK_BATCH, ackIdleMs = LOG_ACK_IDLE_MS,
      hashFn = (prev, seq, tag, id, _epoch, _kind, ct) => logHash(prev, seq, tag, id, ct),
    } = opts ?? {}
    if (!sql || typeof sql.all !== 'function') throw new Error('log-sql-missing')
    if (typeof room !== 'string' || room.length === 0) throw new Error('log-room-missing')
    this.#sql = sql
    this.#room = room
    this.#now = now
    this.#maxBytes = maxBytes
    this.#retentionMs = retentionMs
    this.#hashFn = hashFn
    this.#acks = new LogAckBuffer({ batch: ackBatch, idleMs: ackIdleMs })
    sql.all(`CREATE TABLE IF NOT EXISTS log (
      room TEXT NOT NULL, seq INTEGER NOT NULL, ts INTEGER NOT NULL,
      tag TEXT NOT NULL, id TEXT NOT NULL, epoch INTEGER NOT NULL,
      kind TEXT NOT NULL, ct TEXT NOT NULL, h TEXT NOT NULL,
      PRIMARY KEY (room, seq), UNIQUE (room, id)
    )`)
    sql.all(`CREATE TABLE IF NOT EXISTS cursors (
      room TEXT NOT NULL, tag TEXT NOT NULL, last_seq INTEGER NOT NULL,
      PRIMARY KEY (room, tag)
    )`)
    sql.all(`CREATE TABLE IF NOT EXISTS meta (
      room TEXT NOT NULL, k TEXT NOT NULL, v TEXT NOT NULL,
      PRIMARY KEY (room, k)
    )`)
  }

  #serial(fn) {
    const run = () => fn()
    const job = this.#tail.then(run, run)
    this.#tail = job.catch(() => {})
    return job
  }

  #meta(k) {
    const r = this.#sql.all(
      'SELECT v FROM meta WHERE room = ? AND k = ?', this.#room, k,
    )[0]
    return r ? r.v : null
  }

  #setMeta(k, v) {
    this.#sql.all(
      `INSERT INTO meta (room, k, v) VALUES (?, ?, ?)
       ON CONFLICT (room, k) DO UPDATE SET v = excluded.v`,
      this.#room, k, String(v),
    )
  }

  /** Chain head, one read (see `readLogState`). */
  #state() {
    return readLogState(this.#sql, this.#room)
  }

  /** Write the chain head once; `stale` also removes the older `seq_head`/`last_h` rows. */
  #putHd(seq, h, stale = false) {
    this.#setMeta('hd', JSON.stringify({ s: seq, h }))
    if (stale) this.#sql.all("DELETE FROM meta WHERE room = ? AND k IN ('seq_head', 'last_h')", this.#room)
  }

  /** True when the chain head is unreadable and unrecoverable: `append` refuses (see `LogStateLostError`). */
  stateLost() {
    return this.#state().lost
  }

  /** The newest stored row's seq and hash, or null (no rows, or a row that does not read back sanely). */
  #newestRow() {
    const r = this.#sql.all('SELECT seq, h FROM log WHERE room = ? ORDER BY seq DESC LIMIT 1', this.#room)[0]
    const s = asSeq(r?.seq)
    const h = asHash(r?.h)
    return s !== null && h !== null ? { seq: s, h } : null
  }

  #row(r) {
    return {
      t: 'm',
      seq: Number(r.seq), tag: r.tag, id: r.id,
      epoch: Number(r.epoch), kind: r.kind, ct: r.ct, h: r.h,
    }
  }

  /** Full recount; only used when no persisted value exists (legacy rows). */
  #bytes() {
    const r = this.#sql.all(
      `SELECT COALESCE(SUM(${ROW_BYTES_SQL}), 0) AS n FROM log WHERE room = ?`,
      this.#room,
    )[0]
    return Number(r?.n ?? 0)
  }

  #getBytes() {
    if (this.#bytesCache === null) {
      const stored = this.#meta('bytes')
      const n = stored === null ? NaN : Number(stored)
      this.#bytesCache = Number.isFinite(n) && n >= 0 ? n : this.#bytes()
    }
    return this.#bytesCache
  }

  #putBytes(n, force = false) {
    this.#bytesCache = Math.max(0, n)
    this.#bytesDirty += 1
    if (force || this.#bytesDirty >= LOG_BYTES_PERSIST_EVERY) {
      this.#setMeta('bytes', this.#bytesCache)
      this.#bytesDirty = 0
    }
  }

  /** Delete the oldest rows in seq order while `keep(row)` is false. */
  #dropOldest(stop) {
    let freed = 0
    for (;;) {
      const rows = this.#sql.all(
        `SELECT seq, ts, ${ROW_BYTES_SQL} AS b FROM log WHERE room = ? ORDER BY seq ASC LIMIT ?`,
        this.#room, LOG_PRUNE_BATCH,
      )
      let last = null
      let hitStop = false
      for (const r of rows) {
        if (stop(r, freed)) { hitStop = true; break }
        last = Number(r.seq)
        freed += Number(r.b)
      }
      if (last !== null) this.#sql.all('DELETE FROM log WHERE room = ? AND seq <= ?', this.#room, last)
      if (hitStop || rows.length < LOG_PRUNE_BATCH) return freed
    }
  }

  #prune(force = false) {
    const now = this.#now()
    let bytes = this.#getBytes()
    let changed = false
    if (this.#retentionMs > 0 && (force || now - this.#lastTimePrune >= LOG_PRUNE_GAP_MS)) {
      this.#lastTimePrune = now
      const cutoff = now - this.#retentionMs
      // ts grows with seq, so the expired rows are a prefix; stop at the first live row.
      const freed = this.#dropOldest((r) => Number(r.ts) >= cutoff)
      if (freed > 0) { bytes -= freed; changed = true }
    }
    if (bytes > this.#maxBytes) {
      const over = bytes - this.#maxBytes
      const freed = this.#dropOldest((_r, sofar) => sofar >= over)
      bytes = freed > 0 ? bytes - freed : 0
      changed = true
    }
    if (changed) this.#putBytes(bytes, true)
  }

  #head() {
    const st = this.#state()
    const r = this.#sql.all(
      'SELECT MIN(seq) AS n FROM log WHERE room = ?', this.#room,
    )[0]
    const oldestSeq = r?.n === null || r?.n === undefined ? null : Number(r.n)
    return {
      exists: st.exists, seqHead: st.seq, oldestSeq,
      lastH: st.h,
    }
  }

  /** Create the room on the first authenticated connection, then compare hashes. */
  async checkAuth(proof, create = false) {
    return this.#serial(async () => {
      const stored = this.#meta('auth_hash')
      const hash = await logAuthHash(proof)
      if (stored === null) {
        if (create !== true) return false
        this.#setMeta('auth_hash', hash)
        this.#putHd(0, LOG_GENESIS_H)
        this.#setMeta('bytes', 0)
        this.#bytesCache = 0
        this.#bytesDirty = 0
        return true
      }
      return sameHash(stored, hash)
    })
  }

  /**
   * Groups are created through the HTTP route, not a room-capability proof, so
   * there is no `checkAuth` call. `markReady` sets the existence marker without
   * exposing a secret; `head().exists` then reflects the group record.
   */
  markReady() {
    if (this.#meta('auth_hash') === null) {
      this.#setMeta('auth_hash', 'group-ready-v1')
      this.#putHd(0, LOG_GENESIS_H)
      this.#setMeta('bytes', 0)
    }
    this.#bytesCache = null
    this.#bytesDirty = 0
  }

  async append({ tag, id, epoch, kind, ct }) {
    return this.#serial(async () => {
      const dup = this.#sql.all(
        'SELECT * FROM log WHERE room = ? AND id = ?', this.#room, id,
      )[0]
      if (dup) return { deduped: true, message: this.#row(dup) }

      this.#prune()
      const st = this.#state()
      // Never restart the numbering: an unreadable head with nothing to rebuild it from stops writes.
      if (st.lost) throw new LogStateLostError()
      const seq = st.seq + 1
      const prev = st.h
      const h = await this.#hashFn(prev, seq, tag, id, epoch, kind, ct)
      const ts = this.#now()
      const insert = (s, hh) => this.#sql.all(
        `INSERT INTO log (room, seq, ts, tag, id, epoch, kind, ct, h)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        this.#room, s, ts, tag, id, epoch, kind, ct, hh,
      )
      let out = { seq, h }
      try {
        insert(seq, h)
      } catch (e) {
        // The head row can lag the newest stored row only if the process died between the INSERT and the
        // head write (two statements outside a Durable Object). The next seq is then already taken, and
        // without this the room could never be written again. Anything else is not this problem: rethrow.
        // No extra read on the normal path; the newest row is looked at only after a failed INSERT.
        const top = this.#newestRow()
        if (top === null || top.seq < seq) throw e
        const seq2 = top.seq + 1
        const h2 = await this.#hashFn(top.h, seq2, tag, id, epoch, kind, ct)
        insert(seq2, h2)
        out = { seq: seq2, h: h2 }
      }
      this.#putHd(out.seq, out.h, st.legacy)
      this.#putBytes(this.#getBytes() + rowBytes(tag, id, ct, out.h))
      return {
        deduped: false,
        message: { t: 'm', seq: out.seq, tag, id, epoch, kind, ct, h: out.h },
      }
    })
  }

  /**
   * Rows after `after`, oldest first. `limit` (default unlimited, for older
   * callers) bounds the rows read; `more` says the page was cut short.
   */
  async sync(after, limit = Infinity) {
    return this.#serial(async () => {
      if (!Number.isSafeInteger(after) || after < 0) throw new Error('bad-after')
      const page = Number.isSafeInteger(limit) && limit > 0 ? limit : -1 // SQLite: LIMIT -1 = no limit
      this.#prune()
      const head = this.#head()
      const oldest = head.oldestSeq
      const gap = after < head.seqHead && (oldest === null || after < oldest - 1)
      const start = gap && oldest !== null ? oldest : after + 1
      const rows = start > head.seqHead
        ? []
        : this.#sql.all(
          'SELECT * FROM log WHERE room = ? AND seq >= ? ORDER BY seq ASC LIMIT ?',
          this.#room, start, page,
        )
      const messages = rows.map((r) => this.#row(r))
      const last = messages.length > 0 ? messages[messages.length - 1].seq : 0
      return {
        gap, oldestSeq: oldest, seqHead: head.seqHead, lastH: head.lastH,
        messages,
        more: page > 0 && messages.length === page && last < head.seqHead,
      }
    })
  }

  #writeCursor(tag, upto) {
    const head = this.#state().seq
    this.#sql.all(
      `INSERT INTO cursors (room, tag, last_seq) VALUES (?, ?, ?)
       ON CONFLICT (room, tag) DO UPDATE SET last_seq = MAX(last_seq, excluded.last_seq)`,
      this.#room, tag, Math.min(upto, head),
    )
  }

  async ack(tag, seq) {
    return this.#serial(async () => {
      if (!Number.isSafeInteger(seq) || seq < 0) throw new Error('bad-seq')
      const head = this.#state().seq
      const now = this.#now()
      const flush = this.#acks.push(tag, Math.min(seq, head), now)
      if (flush !== null) this.#writeCursor(tag, flush)
      for (const [idleTag, upto] of this.#acks.maybeFlush(now)) this.#writeCursor(idleTag, upto)
    })
  }

  /** Write every buffered cursor now (socket close / DO shutdown). */
  async flushAcks() {
    return this.#serial(async () => {
      for (const tag of this.#acks.tags()) {
        const upto = this.#acks.take(tag)
        if (upto !== null) this.#writeCursor(tag, upto)
      }
    })
  }

  cursor(tag) {
    const r = this.#sql.all(
      'SELECT last_seq FROM cursors WHERE room = ? AND tag = ?', this.#room, tag,
    )[0]
    return Math.max(r ? Number(r.last_seq) : 0, this.#acks.peek(tag))
  }

  head() {
    return this.#head()
  }

  /**
   * Run retention now. `force` (default true, so every existing caller is unchanged) skips the minimum
   * gap between time-based sweeps; `false` honours it, as the automatic sweep on append/sync does.
   * The byte cap is enforced either way.
   */
  async prune(force = true) {
    return this.#serial(async () => { this.#prune(force === true) })
  }
}
