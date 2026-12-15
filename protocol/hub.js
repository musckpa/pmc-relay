/**
 * Hub tickets and frames (transport-v2 §7.2, §21.3).
 *
 * The WebSocket upgrade cannot carry an Authorization header, and putting a
 * session token in the URL leaks it into logs. Instead the device trades its
 * session + PoP for a single-use 30-second ticket; the Inbox DO signs and
 * verifies that ticket with a key it generates itself, so the front Worker
 * never needs another deployment secret.
 *
 * Ticket layout: `base64url(jti[16] ‖ exp[u64be] ‖ mac[32])`. The MAC is
 * HMAC-SHA256 over `canon('hub-ticket', [inbox, deviceKeyHash, jti, exp])`.
 * Everything the ticket authorizes is inside the MAC, and the DO keeps the
 * last 64 used `jti` values. A DO eviction reopens a replay window no longer
 * than the 30-second ticket lifetime — the same accepted trade-off as the
 * 512-id dedupe LRU (§7.3).
 */
import { b64u, concat, te } from './crypto.js'
import { canon } from './canon.js'

export const HUB_TICKET_TTL_SEC = 30
export const HUB_JTI_BYTES = 16
export const HUB_MAC_BYTES = 32
export const HUB_TICKET_BYTES = HUB_JTI_BYTES + 8 + HUB_MAC_BYTES
export const HUB_TICKET_RE = /^[A-Za-z0-9_-]{75}$/
export const HUB_JTI_CACHE = 64
export const HUB_MAX_FRAME = 64 * 1024
export const HUB_ACK_BATCH = 20
export const HUB_ACK_IDLE_MS = 10_000
export const HUB_OUT_ID_RE = /^[A-Za-z0-9_-]{16}$/
export const HUB_OUT_INBOX_RE = /^[A-Za-z0-9_-]{22}$/
export const HUB_OUT_TOKEN_RE = /^[A-Za-z0-9_-]{43}$/
export const HUB_OUT_CT_MAX = 60 * 1024
export const HUB_OUT_KIND_MAX = 16

const u64 = (n) => {
  const out = new Uint8Array(8)
  new DataView(out.buffer).setBigUint64(0, BigInt(n))
  return out
}

const readU64 = (b) => Number(new DataView(b.buffer, b.byteOffset, 8).getBigUint64(0))

const isRecord = (x) => typeof x === 'object' && x !== null && !Array.isArray(x)

const hmacKey = async (key) => {
  const raw = typeof key === 'string' ? b64u.dec(key) : key
  return crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify'])
}

const preimage = (inbox, deviceHash, jti, exp) => canon('hub-ticket', [
  ['s', inbox],
  ['b', deviceHash],
  ['b', jti],
  ['n', exp],
])

/** Same bytes both sides derive; exported so the client can share vectors. */
export const hubTicketBytes = ({ inbox, deviceHash, jti, exp }) => preimage(inbox, deviceHash, jti, exp)

/**
 * @param {{key: string|Uint8Array, inbox: string, deviceKeyHash: string,
 *   now?: number, ttlSec?: number, jti?: Uint8Array}} input
 */
export async function issueHubTicket({
  key, inbox, deviceKeyHash, now = Math.floor(Date.now() / 1000), ttlSec = HUB_TICKET_TTL_SEC, jti,
}) {
  const deviceHash = b64u.dec(deviceKeyHash)
  if (deviceHash.length !== 32) throw new Error('bad-device-hash')
  const id = jti ?? crypto.getRandomValues(new Uint8Array(HUB_JTI_BYTES))
  if (id.length !== HUB_JTI_BYTES) throw new Error('bad-jti')
  const exp = now + ttlSec
  const mac = new Uint8Array(await crypto.subtle.sign(
    'HMAC', await hmacKey(key), preimage(inbox, deviceHash, id, exp),
  ))
  return {
    ticket: b64u.enc(concat(id, u64(exp), mac)),
    jti: b64u.enc(id),
    exp,
  }
}

/**
 * Verify shape, lifetime and MAC. Replay rejection belongs to the DO because
 * only it owns the used-`jti` cache.
 * @param {{key: string|Uint8Array, ticket: string, inbox: string,
 *   deviceKeyHash: string, now?: number}} input
 */
export async function verifyHubTicket({
  key, ticket, inbox, deviceKeyHash, now = Math.floor(Date.now() / 1000),
}) {
  const no = (why) => ({ ok: false, why })
  if (typeof ticket !== 'string' || !HUB_TICKET_RE.test(ticket)) return no('bad-ticket')
  let raw
  try { raw = b64u.dec(ticket) } catch { return no('bad-ticket') }
  if (raw.length !== HUB_TICKET_BYTES) return no('bad-ticket')

  const jti = raw.slice(0, HUB_JTI_BYTES)
  const exp = readU64(raw.slice(HUB_JTI_BYTES, HUB_JTI_BYTES + 8))
  if (!Number.isSafeInteger(exp)) return no('bad-ticket')
  if (exp <= now) return no('ticket-expired')
  if (exp > now + HUB_TICKET_TTL_SEC + 5) return no('ticket-too-long')

  let deviceHash
  try { deviceHash = b64u.dec(deviceKeyHash) } catch { return no('bad-device-hash') }
  if (deviceHash.length !== 32) return no('bad-device-hash')

  const ok = await crypto.subtle.verify(
    'HMAC', await hmacKey(key), raw.slice(HUB_JTI_BYTES + 8), preimage(inbox, deviceHash, jti, exp),
  )
  if (!ok) return no('bad-ticket-mac')
  return { ok: true, jti: b64u.enc(jti), exp }
}

/** Fixed-size FIFO used to make a ticket single-use (§21.3). */
export class JtiCache {
  #seen = new Set()
  #order = []

  constructor(size = HUB_JTI_CACHE) {
    this.size = size
  }

  /** Claim a jti; false means it was already used and the ticket must fail. */
  claim(jti) {
    if (this.#seen.has(jti)) return false
    this.#seen.add(jti)
    this.#order.push(jti)
    while (this.#order.length > this.size) this.#seen.delete(this.#order.shift())
    return true
  }

  snapshot() {
    return this.#order.slice()
  }

  restore(order) {
    if (!Array.isArray(order)) return
    this.#seen = new Set()
    this.#order = []
    for (const jti of order) {
      if (typeof jti !== 'string' || this.#seen.has(jti)) continue
      this.#seen.add(jti)
      this.#order.push(jti)
      while (this.#order.length > this.size) this.#seen.delete(this.#order.shift())
    }
  }

  get length() {
    return this.#order.length
  }
}

/**
 * Coalesce `ack` frames into one cursor write per 20 messages or 10 seconds
 * of idle time (§7.3). Losing the buffer on eviction only makes a backup scan
 * start earlier; correctness never depends on the cursor.
 */
export class AckBuffer {
  #upto = 0
  #count = 0
  #since = 0

  constructor({ batch = HUB_ACK_BATCH, idleMs = HUB_ACK_IDLE_MS } = {}) {
    this.batch = batch
    this.idleMs = idleMs
  }

  /** Record an ack; returns the cursor to persist now, or null to keep buffering. */
  push(upto, now = Date.now()) {
    this.#upto = Math.max(this.#upto, upto)
    if (this.#count === 0) this.#since = now
    this.#count += 1
    if (this.#count >= this.batch || now - this.#since >= this.idleMs) return this.take()
    return null
  }

  /** Call on any other hub activity so a quiet link still flushes. */
  maybeFlush(now = Date.now()) {
    return this.#count > 0 && now - this.#since >= this.idleMs ? this.take() : null
  }

  take() {
    if (this.#count === 0) return null
    const upto = this.#upto
    this.#count = 0
    this.#upto = 0
    this.#since = 0
    return upto
  }

  snapshot(now = Date.now()) {
    if (this.#count === 0) return null
    return { upto: this.#upto, count: this.#count, since: this.#since || now }
  }

  restore(state) {
    if (!isRecord(state)) return
    const upto = Number(state.upto)
    const count = Number(state.count)
    const since = Number(state.since)
    if (!Number.isSafeInteger(upto) || upto < 0) return
    if (!Number.isSafeInteger(count) || count <= 0) return
    this.#upto = upto
    this.#count = count
    this.#since = Number.isSafeInteger(since) && since >= 0 ? since : 0
  }

  get pending() {
    return this.#count
  }
}

/** JSON frame decoding with a hard size limit; malformed input is not fatal. */
export function parseHubFrame(text) {
  if (typeof text !== 'string' || text.length === 0 || text.length > HUB_MAX_FRAME) return { ok: false, why: 'bad-frame' }
  let frame
  try { frame = JSON.parse(text) } catch { return { ok: false, why: 'bad-json' } }
  if (!isRecord(frame) || typeof frame.t !== 'string') return { ok: false, why: 'bad-frame' }

  if (frame.t === 'sync') {
    if (!Number.isSafeInteger(frame.after) || frame.after < 0) return { ok: false, why: 'bad-after' }
    return { ok: true, frame: { t: 'sync', after: frame.after } }
  }
  if (frame.t === 'ack') {
    if (!Number.isSafeInteger(frame.upto) || frame.upto < 0) return { ok: false, why: 'bad-upto' }
    return { ok: true, frame: { t: 'ack', upto: frame.upto } }
  }
  if (frame.t === 'out') {
    // Federated forwarding (§8.1): only a fixed shape is accepted; the path is decided by the destination allowlist and fed-guard.
    // Client-specified headers, paths or methods are not accepted here.
    const to = isRecord(frame.to) ? frame.to : null
    if (!to) return { ok: false, why: 'bad-out' }
    if (typeof frame.id !== 'string' || !HUB_OUT_ID_RE.test(frame.id)) return { ok: false, why: 'bad-id' }
    if (typeof frame.ct !== 'string' || frame.ct.length === 0 || frame.ct.length > HUB_OUT_CT_MAX) {
      return { ok: false, why: 'bad-ct' }
    }
    if (typeof to.node !== 'string') return { ok: false, why: 'bad-out' }
    let origin
    try { origin = new URL(to.node) } catch { return { ok: false, why: 'bad-out' } }
    if (origin.protocol !== 'https:') return { ok: false, why: 'bad-out' }
    if (origin.username || origin.password || origin.search || origin.hash) return { ok: false, why: 'bad-out' }
    if (origin.pathname !== '/' && origin.pathname !== '') return { ok: false, why: 'bad-out' }
    if (typeof to.inbox !== 'string' || !HUB_OUT_INBOX_RE.test(to.inbox)) return { ok: false, why: 'bad-out' }
    if (typeof to.token !== 'string' || !HUB_OUT_TOKEN_RE.test(to.token)) return { ok: false, why: 'bad-out' }
    const kind = frame.kind === undefined ? 'msg' : frame.kind
    if (typeof kind !== 'string' || kind.length === 0 || kind.length > HUB_OUT_KIND_MAX) {
      return { ok: false, why: 'bad-kind' }
    }
    return {
      ok: true,
      frame: {
        t: 'out', id: frame.id, ct: frame.ct, kind,
        to: { node: origin.origin, inbox: to.inbox, token: to.token },
      },
    }
  }
  return { ok: false, why: 'bad-frame' }
}

/** `hello` advertises the retention window the client must sync against. */
export const helloFrame = (store) => {
  const h = store.head()
  return { t: 'hello', head: h.seqHead, floor: h.floor }
}

/** Frames for `sync after`: either a gap notice or the stored messages. */
export function syncFrames(store, after, limit) {
  const r = store.sync(after, limit)
  if (r.status !== 200) return [{ t: 'err', code: r.error ?? 'sync' }]
  if (r.gap) return [{ t: 'gap', floor: r.floor }]
  const frames = r.messages.map((m) => ({
    t: 'in', seq: m.seq, src: m.src, id: m.id, ct: m.ct, ts: m.ts, kind: m.kind,
    ...(m.capId ? { capId: m.capId } : {}),
  }))
  // CH-OFF-05: signal continuation so the hub client can page through backlog.
  if (frames.length > 0) {
    const last = r.messages[r.messages.length - 1].seq
    if (Number.isSafeInteger(r.seqHead) && last < r.seqHead) {
      frames[frames.length - 1] = { ...frames[frames.length - 1], more: true }
    }
  }
  return frames
}

/** UTF-8 byte length, used to keep hub frames inside the 64 KB limit. */
export const frameBytes = (frame) => te.encode(JSON.stringify(frame)).length
