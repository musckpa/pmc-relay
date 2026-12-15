/**
 * Voice meeting rules (docs/chat/p2p-chat-voice-room-plan.md §3, §4, §6, §8).
 *
 * `VoiceCore` is the whole rule set of one meeting and touches nothing of Cloudflare: no sockets, no
 * timers, no clock of its own. The Durable Object (V2-3) is a thin wrapper that
 *   - keeps one connection object per socket (`newConn`), and hands the SAME objects to `getPeers()` and to
 *     every call: the core changes them in place and lists the ids it changed in `dirty`, which the host
 *     writes back to the socket attachment (a Durable Object can hibernate between two frames),
 *   - sends what the core returns (`out`, `close`) and nothing else,
 *   - sets an alarm at `nextAlarmAt()` and calls `alarm()` when it rings.
 *
 * What this module decides: who is admitted, who may start/end/grant/revoke/kick, how many may speak, the
 * hand queue, which audio packets are forwarded and to whom, and when a meeting ends by itself.
 * What it does not do: decrypt anything (it cannot; audio is opaque to it), or know who a "member" is (the
 * host's `lookup` answers that from the group Durable Object).
 *
 * Every call is run one after the other: a Durable Object lets two events interleave at every `await`,
 * and two admins racing for the last speaking slot must not both win.
 *
 * `src/chat/voice/controlProtocol.ts` carries the same constants and the same decoding rules (a client must
 * never import the server bundle); `tests/chatVoiceServerLock.test.ts` locks the two copies to each other.
 */
import { b64u, te } from './crypto.js'

// ---- constants (the client copy is src/chat/voice/controlProtocol.ts) -----------------------------------

export const VOICE_PROOF_DOMAIN = 'pmc/v1/group-voice'
export const MAX_CLIENT_CONTROL_BYTES = 512
export const MAX_SERVER_CONTROL_BYTES = 16 * 1024
export const MAX_SPEAKERS_LIMIT = 4
export const DEFAULT_MAX_SPEAKERS = 2
export const MAX_ROSTER = 100
export const MAX_HANDS = 20

export const TAG_RE = /^[A-Za-z0-9_-]{22}$/
export const MEETING_ID_RE = /^[A-Za-z0-9_-]{22}$/
export const NONCE_RE = /^[A-Za-z0-9_-]{16,64}$/
/** base64url of a raw ECDSA P-256 signature (64 bytes). */
export const SIG_RE = /^[A-Za-z0-9_-]{86}$/

export const DENIED_CODES = Object.freeze(['not-admin', 'full', 'no-meeting', 'busy', 'rate', 'bad-msg', 'kicked', 'no-member', 'quota'])
export const END_REASONS = Object.freeze(['admin', 'no-admin', 'timeout'])
export const REVOKE_REASONS = Object.freeze(['admin', 'mute-all', 'kicked', 'ended'])

// ---- limits (docs §4, §6, §8, appendix D) ----------------------------------------------------------------

export const MAX_AUDIO_BYTES = 4096
export const AUDIO_HEADER_BYTES = 27
/** Header + the smallest ciphertext that can carry one frame (16-byte tag + [len | 1 byte]). */
export const AUDIO_MIN_BYTES = AUDIO_HEADER_BYTES + 18
export const DEFAULT_MAX_MEMBERS = 50
export const NONCE_TTL_MS = 60_000
/** A socket that has not finished admission by then is closed. */
export const UNAUTH_MS = 10_000
export const UNAUTH_MAX = 4
export const IDLE_MS = 60_000
export const RECHECK_MS = 5 * 60_000
export const ADMIN_ABSENT_MS = 60_000
export const MAX_MEETING_MS = 4 * 3600_000
export const HAND_COOLDOWN_MS = 3_000
export const MAX_KICKED = 100
/** Sender ids are reserved this many at a time, so a grant does not cost a storage write each. */
export const SENDER_BLOCK = 64
export const CONTROL_RATE = Object.freeze({ capacity: 10, perSec: 5 })
export const AUDIO_RATE = Object.freeze({ capacity: 8, perSec: 8 })

/** WebSocket close codes (4000-4999 are the application's). */
export const CLOSE = Object.freeze({
  normal: 1000,
  policy: 1008,
  retry: 1013,
  replaced: 4001,
  idle: 4002,
  kicked: 4003,
})

// ---- the proof a socket gives to be admitted -------------------------------------------------------------

/**
 * What a member signs to enter the meeting. The domain is NOT the one of the group connection
 * (`pmc/v1/group-auth`), so a signature made for one can never be used for the other.
 */
export const voiceProofBytes = (gid, tag, nonce) => te.encode([VOICE_PROOF_DOMAIN, gid, tag, nonce].join('|'))

// ---- strict decoding of what a client sends --------------------------------------------------------------

const isRecord = (x) => typeof x === 'object' && x !== null && !Array.isArray(x)
const only = (raw, keys) => Object.keys(raw).every((key) => keys.includes(key))
const isStr = (x, re) => typeof x === 'string' && re.test(x)
const isLimit = (x) => typeof x === 'number' && Number.isInteger(x) && x >= 1 && x <= MAX_SPEAKERS_LIMIT

function parseJson(text, maxBytes) {
  if (typeof text !== 'string' || text.length === 0) return null
  // A UTF-16 unit is at least one byte in UTF-8, so more units than the limit can never fit.
  if (text.length > maxBytes) return null
  if (te.encode(text).length > maxBytes) return null
  try {
    return JSON.parse(text)
  } catch {
    return null
  }
}

/** Returns the message, or null for anything that is not exactly one of the client messages. */
export function parseClientMessage(text) {
  const raw = parseJson(text, MAX_CLIENT_CONTROL_BYTES)
  if (!isRecord(raw) || typeof raw.t !== 'string') return null
  switch (raw.t) {
    case 'hello':
      if (!only(raw, ['t', 'tag', 'sig']) || !isStr(raw.tag, TAG_RE) || !isStr(raw.sig, SIG_RE)) return null
      return { t: 'hello', tag: raw.tag, sig: raw.sig }
    case 'start':
      if (!only(raw, ['t', 'meetingId', 'maxSpeakers']) || !isStr(raw.meetingId, MEETING_ID_RE) || !isLimit(raw.maxSpeakers)) return null
      return { t: 'start', meetingId: raw.meetingId, maxSpeakers: raw.maxSpeakers }
    case 'join':
      if (!only(raw, ['t', 'meetingId']) || !isStr(raw.meetingId, MEETING_ID_RE)) return null
      return { t: 'join', meetingId: raw.meetingId }
    case 'set-limit':
      if (!only(raw, ['t', 'maxSpeakers']) || !isLimit(raw.maxSpeakers)) return null
      return { t: 'set-limit', maxSpeakers: raw.maxSpeakers }
    case 'grant':
    case 'revoke':
    case 'kick':
      if (!only(raw, ['t', 'tag']) || !isStr(raw.tag, TAG_RE)) return null
      return { t: raw.t, tag: raw.tag }
    case 'hand-up':
    case 'hand-down':
    case 'release':
    case 'mute-all':
    case 'end':
    case 'hb':
      if (!only(raw, ['t'])) return null
      return { t: raw.t }
    default:
      return null
  }
}

/** Serialise a server message and refuse to produce one the client would refuse for its size. */
export function encodeServerMessage(message) {
  const text = JSON.stringify(message)
  if (te.encode(text).length > MAX_SERVER_CONTROL_BYTES) throw new Error('bad-voice-control')
  return text
}

// ---- a connection (the host stores this in the socket attachment) -------------------------------------------

/**
 * A fresh connection record. `stage`: new → chal (waiting for `hello`) → authed (a member, not in the
 * meeting) → joined (in the meeting) → gone (closed; kept only so a late event finds nothing to do).
 */
export const newConn = (id) => ({
  id,
  stage: 'new',
  openedAt: 0,
  lastSeenAt: 0,
  nonce: null,
  nonceAt: 0,
  tag: null,
  admin: false,
  owner: false,
  checkedAt: 0,
  joinedAt: 0,
  speaker: false,
  senderId: null,
  hand: false,
  handAt: 0,
  lastHandAt: 0,
})

// ---- helpers -----------------------------------------------------------------------------------------------

/** Collects what one call asks the host to do. */
class Fx {
  constructor() {
    this.out = []
    this.close = []
    this.dirty = new Set()
  }

  send(conn, message) {
    this.out.push({ to: conn.id, text: encodeServerMessage(message) })
  }

  /** The same message to several connections, encoded once. */
  sendMany(conns, message) {
    if (conns.length === 0) return
    const text = encodeServerMessage(message)
    for (const conn of conns) this.out.push({ to: conn.id, text })
  }

  closeConn(conn, code, reason) {
    this.close.push({ id: conn.id, code, reason })
  }

  touch(conn) {
    this.dirty.add(conn.id)
  }

  done() {
    return { out: this.out, close: this.close, dirty: [...this.dirty] }
  }
}

class Bucket {
  constructor(capacity, perSec, now) {
    this.capacity = capacity
    this.perSec = perSec
    this.tokens = capacity
    this.at = now
  }

  take(now) {
    const dt = Math.max(0, now - this.at)
    this.at = now
    this.tokens = Math.min(this.capacity, this.tokens + (dt * this.perSec) / 1000)
    if (this.tokens < 1) return false
    this.tokens -= 1
    return true
  }
}

const isInt = (x, min, max) => Number.isSafeInteger(x) && x >= min && x <= max

/** What the store gave back, or null when it is not a meeting this code wrote. */
function normMeeting(raw) {
  if (!isRecord(raw) || raw.v !== 1) return null
  if (!isStr(raw.meetingId, MEETING_ID_RE) || !isStr(raw.startedBy, TAG_RE)) return null
  if (!isInt(raw.startedAt, 0, Number.MAX_SAFE_INTEGER) || !isInt(raw.expiresAt, 0, Number.MAX_SAFE_INTEGER)) return null
  if (!isLimit(raw.maxSpeakers) || !isInt(raw.maxMembers, 2, MAX_ROSTER)) return null
  if (!isInt(raw.senderCeil, 0, 0xffffffff + SENDER_BLOCK)) return null
  if (!Array.isArray(raw.kicked) || raw.kicked.length > MAX_KICKED || !raw.kicked.every((t) => isStr(t, TAG_RE))) return null
  if (raw.adminGoneAt !== null && !isInt(raw.adminGoneAt, 0, Number.MAX_SAFE_INTEGER)) return null
  return {
    v: 1,
    meetingId: raw.meetingId,
    startedBy: raw.startedBy,
    startedAt: raw.startedAt,
    expiresAt: raw.expiresAt,
    maxSpeakers: raw.maxSpeakers,
    maxMembers: raw.maxMembers,
    senderCeil: raw.senderCeil,
    kicked: raw.kicked.slice(),
    adminGoneAt: raw.adminGoneAt,
  }
}

/** Only used when the host does not inject `verify`; loaded lazily so the rules stay free of the crypto module. */
const defaultVerify = async (pub, sig, bytes) => {
  const { p256Verify } = await import('./guard.js')
  return p256Verify(pub, sig, bytes)
}

const byJoined = (a, b) => a.joinedAt - b.joinedAt
const byHandAt = (a, b) => a.handAt - b.handAt

const entryFor = (p, seesHands) => ({
  tag: p.tag,
  admin: p.admin,
  speaker: p.speaker,
  hand: seesHands && p.hand,
  ...(p.speaker ? { senderId: p.senderId } : {}),
})

// ---- the core ---------------------------------------------------------------------------------------------------

export class VoiceCore {
  #gid
  #store
  #lookup
  #verify
  #now
  #rand
  #getPeers
  #maxMembers
  #admitStart
  #queue = Promise.resolve()
  /** undefined = not read from the store yet; null = no meeting. */
  #meeting = undefined
  /** The next sender id to hand out; null until this instance has worked out where the last one stopped. */
  #next = null
  #control = new Map()
  #audio = new Map()
  #warnAt = new Map()

  /**
   * @param {object} deps
   * @param {string} deps.gid
   * @param {{ get: () => Promise<object|null>, put: (meeting: object|null) => Promise<void> }} deps.store
   *   One meeting record (null deletes it).
   * @param {(tag: string) => Promise<null | { memberPub: string, admin: boolean, owner: boolean, revoked: boolean }>} deps.lookup
   *   What the group Durable Object says about a tag. Throwing means "could not ask".
   * @param {() => any[]} deps.getPeers  every connection object the host holds, always the same objects
   * @param {() => number} [deps.now]
   * @param {(n: number) => Uint8Array} [deps.rand]
   * @param {(pub: string, sig: string, bytes: Uint8Array) => Promise<boolean>} [deps.verify]
   * @param {number} [deps.maxMembers]  min(the group's cap, 50) is the host's to work out
   * @param {() => Promise<boolean>} [deps.admitStart]  may a NEW meeting start now? The host answers from the node's quota
   *   (false = the daily allowance is used up). Asked only when an admin sends `start` and no meeting is on; a meeting that
   *   is already running is never asked about, and neither is a join: running out never cuts a meeting short. Throwing,
   *   like a missing answer, lets the meeting start (counted in `stats.admitFail`): not knowing is not a reason to refuse.
   */
  constructor({ gid, store, lookup, getPeers, now = Date.now, rand = (n) => crypto.getRandomValues(new Uint8Array(n)), verify = defaultVerify, maxMembers = DEFAULT_MAX_MEMBERS, admitStart = async () => true }) {
    this.#gid = gid
    this.#store = store
    this.#lookup = lookup
    this.#getPeers = getPeers
    this.#now = now
    this.#rand = rand
    this.#verify = verify
    this.#admitStart = admitStart
    this.#maxMembers = Number.isSafeInteger(maxMembers) ? Math.max(2, Math.min(maxMembers, MAX_ROSTER)) : DEFAULT_MAX_MEMBERS
    /** Counters for the host to expose. They are not part of any decision. */
    this.stats = { badMsg: 0, rate: 0, lookupFail: 0, audioDropped: {}, quotaDenied: 0, admitFail: 0 }
  }

  // ---- what the host calls ----

  /** A socket was accepted. */
  open(conn) {
    return this.#run(async () => {
      const fx = new Fx()
      const now = this.#now()
      const waiting = this.#getPeers().filter((p) => p !== conn && p.stage === 'chal').length
      if (waiting >= UNAUTH_MAX) {
        conn.stage = 'gone'
        fx.closeConn(conn, CLOSE.retry, 'busy')
        return fx.done()
      }
      conn.stage = 'chal'
      conn.openedAt = now
      conn.lastSeenAt = now
      conn.nonce = b64u.enc(this.#rand(18))
      conn.nonceAt = now
      fx.touch(conn)
      fx.send(conn, { t: 'chal', nonce: conn.nonce })
      return fx.done()
    })
  }

  /** A text frame arrived on `conn`. */
  message(conn, text) {
    return this.#run(() => this.#onMessage(conn, text))
  }

  /** The socket of `conn` closed (or failed). The host has nothing left to close. */
  close(conn) {
    return this.#run(async () => {
      const fx = new Fx()
      const wasJoined = conn.stage === 'joined'
      conn.stage = 'gone'
      this.#forget(conn.id)
      if (wasJoined) await this.#afterLeave(fx, conn)
      return fx.done()
    })
  }

  /** The alarm rang: close what has gone quiet and end a meeting that ran out. */
  alarm() {
    return this.#run(async () => {
      const fx = new Fx()
      const now = this.#now()
      for (const p of [...this.#getPeers()]) {
        if (p.stage === 'chal' && now - p.openedAt >= UNAUTH_MS) {
          await this.#drop(fx, p, CLOSE.policy, 'unauthenticated')
        } else if ((p.stage === 'authed' || p.stage === 'joined') && now - p.lastSeenAt >= IDLE_MS) {
          await this.#drop(fx, p, CLOSE.idle, 'idle')
        }
      }
      const m = await this.#load()
      if (m !== null) {
        if (now >= m.expiresAt) await this.#endAll(fx, 'timeout')
        else if (m.adminGoneAt !== null && now - m.adminGoneAt >= ADMIN_ABSENT_MS) await this.#endAll(fx, 'no-admin')
      }
      return fx.done()
    })
  }

  /**
   * When the next alarm is due, or null for none. The host should set an alarm only when there is none or
   * this is earlier: an alarm that rings with nothing due only works this out again.
   */
  nextAlarmAt() {
    return this.#run(async () => {
      let at = Infinity
      for (const p of this.#getPeers()) {
        if (p.stage === 'chal') at = Math.min(at, p.openedAt + UNAUTH_MS)
        else if (p.stage === 'authed' || p.stage === 'joined') at = Math.min(at, p.lastSeenAt + IDLE_MS)
      }
      const m = await this.#load()
      if (m !== null) {
        at = Math.min(at, m.expiresAt)
        if (m.adminGoneAt !== null) at = Math.min(at, m.adminGoneAt + ADMIN_ABSENT_MS)
      }
      return at === Infinity ? null : at
    })
  }

  /** The meeting record now, or null. For the host's status route and for tests. */
  meeting() {
    return this.#run(async () => {
      const m = await this.#load()
      return m === null ? null : { ...m, kicked: m.kicked.slice() }
    })
  }

  /**
   * A binary frame arrived on `conn`. Synchronous: it only reads the connection table.
   * Returns the ids to forward the SAME bytes to, and why it was dropped when it was.
   */
  audio(conn, bytes) {
    const drop = (why) => {
      this.stats.audioDropped[why] = (this.stats.audioDropped[why] ?? 0) + 1
      return { to: [], dropped: why }
    }
    if (conn.stage !== 'joined' || !conn.speaker || conn.senderId === null) return drop('not-speaker')
    if (!this.#take(this.#audio, conn.id, AUDIO_RATE, this.#now())) return drop('rate')
    const u8 = bytes instanceof ArrayBuffer ? new Uint8Array(bytes) : bytes
    if (!(u8 instanceof Uint8Array) || u8.length < AUDIO_MIN_BYTES || u8.length > MAX_AUDIO_BYTES) return drop('size')
    if (u8[0] !== 1 || u8[1] !== 0) return drop('bad-header')
    const senderId = ((u8[4] << 24) | (u8[5] << 16) | (u8[6] << 8) | u8[7]) >>> 0
    if (senderId !== conn.senderId) return drop('sender-mismatch')
    return { to: this.#joined().filter((p) => p !== conn).map((p) => p.id), dropped: null }
  }

  // ---- serialisation, storage ----

  #run(fn) {
    const next = this.#queue.then(fn)
    this.#queue = next.catch(() => undefined)
    return next
  }

  async #load() {
    if (this.#meeting === undefined) this.#meeting = normMeeting(await this.#store.get())
    return this.#meeting
  }

  async #save(meeting) {
    this.#meeting = meeting
    await this.#store.put(meeting)
  }

  /** A sender id no one has had in this meeting. */
  async #alloc() {
    const m = await this.#load()
    // After a hibernation we do not know how far the last block got: continue after the whole of it.
    if (this.#next === null) this.#next = m.senderCeil
    if (this.#next >= m.senderCeil) {
      m.senderCeil += SENDER_BLOCK
      await this.#save(m)
    }
    if (this.#next > 0xffffffff) throw new Error('voice-sender-ids-exhausted')
    const id = this.#next
    this.#next += 1
    return id
  }

  #take(map, id, rate, now) {
    let bucket = map.get(id)
    if (bucket === undefined) {
      bucket = new Bucket(rate.capacity, rate.perSec, now)
      map.set(id, bucket)
    }
    return bucket.take(now)
  }

  #forget(id) {
    this.#control.delete(id)
    this.#audio.delete(id)
    this.#warnAt.delete(id)
  }

  // ---- views of the connection table ----

  #joined() {
    return this.#getPeers().filter((p) => p.stage === 'joined')
  }

  #speakers() {
    return this.#joined().filter((p) => p.speaker)
  }

  /** Who is told about a hand: the admins, and the person whose hand it is. */
  #handAudience(subject) {
    return this.#joined().filter((p) => p.admin || p === subject)
  }

  #welcome(conn, m) {
    const seesHands = conn.admin
    const others = this.#joined().filter((p) => p !== conn)
    // A raised hand keeps its place in the queue, and only an admin is told who has one.
    const plain = others.filter((p) => !(seesHands && p.hand)).sort(byJoined)
    const hands = seesHands ? others.filter((p) => p.hand).sort(byHandAt) : []
    return {
      t: 'welcome',
      meetingId: m.meetingId,
      you: entryFor(conn, true),
      roster: [...plain, ...hands].map((p) => entryFor(p, seesHands)),
      maxSpeakers: m.maxSpeakers,
    }
  }

  // ---- replies ----

  #deny(fx, conn, code) {
    fx.send(conn, { t: 'denied', code })
  }

  /** A refusal for something a client may keep doing: at most one per second per connection. */
  #warn(fx, conn, now, code) {
    if (now - (this.#warnAt.get(conn.id) ?? -Infinity) < 1000) return
    this.#warnAt.set(conn.id, now)
    this.#deny(fx, conn, code)
  }

  /** Take `conn` out of the meeting (if it is in it) and close its socket. */
  async #drop(fx, conn, code, reason) {
    const wasJoined = conn.stage === 'joined'
    conn.stage = 'gone'
    this.#forget(conn.id)
    fx.closeConn(conn, code, reason)
    if (wasJoined) await this.#afterLeave(fx, conn)
  }

  async #afterLeave(fx, conn) {
    fx.sendMany(this.#joined(), { t: 'roster-delta', delta: { op: 'leave', tag: conn.tag } })
    const m = await this.#load()
    if (m !== null && m.adminGoneAt === null && !this.#joined().some((p) => p.admin)) {
      m.adminGoneAt = this.#now()
      await this.#save(m)
    }
  }

  async #endAll(fx, reason) {
    const everyone = this.#getPeers().filter((p) => p.stage !== 'gone' && p.stage !== 'new')
    await this.#save(null)
    this.#next = null
    for (const p of everyone) {
      p.stage = 'gone'
      this.#forget(p.id)
      fx.send(p, { t: 'ended', reason })
      fx.closeConn(p, CLOSE.normal, 'ended')
    }
  }

  // ---- messages ----

  async #onMessage(conn, text) {
    const fx = new Fx()
    const now = this.#now()
    if (conn.stage === 'gone' || conn.stage === 'new') return fx.done()
    conn.lastSeenAt = now

    if (!this.#take(this.#control, conn.id, CONTROL_RATE, now)) {
      this.stats.rate += 1
      this.#warn(fx, conn, now, 'rate')
      return fx.done()
    }
    const msg = parseClientMessage(text)
    if (msg === null) {
      this.stats.badMsg += 1
      if (conn.stage === 'chal') {
        this.#deny(fx, conn, 'bad-msg')
        await this.#drop(fx, conn, CLOSE.policy, 'bad-msg')
      } else {
        this.#warn(fx, conn, now, 'bad-msg')
      }
      return fx.done()
    }

    if (conn.stage === 'chal') {
      if (msg.t === 'hello') {
        await this.#hello(fx, conn, msg, now)
      } else {
        // Before admission the only thing a socket may say is `hello`.
        this.#deny(fx, conn, 'bad-msg')
        await this.#drop(fx, conn, CLOSE.policy, 'not-admitted')
      }
      return fx.done()
    }

    if (msg.t === 'hello') {
      this.#warn(fx, conn, now, 'bad-msg')
      return fx.done()
    }
    if (now - conn.checkedAt >= RECHECK_MS && !(await this.#recheck(fx, conn, now))) return fx.done()

    if (msg.t === 'hb') {
      fx.touch(conn)
      // The client counts silence from here: a half-open connection (nothing arrives, nothing closes) must not look alive.
      fx.send(conn, { t: 'hb-ack' })
      return fx.done()
    }

    if (conn.stage === 'authed') {
      if (msg.t === 'start') await this.#start(fx, conn, msg, now)
      else if (msg.t === 'join') await this.#join(fx, conn, msg, now)
      else this.#deny(fx, conn, 'bad-msg')
      return fx.done()
    }

    switch (msg.t) {
      case 'hand-up':
        this.#handUp(fx, conn, now)
        break
      case 'hand-down':
        this.#handDown(fx, conn)
        break
      case 'release':
        this.#release(fx, conn)
        break
      case 'grant':
        await this.#grant(fx, conn, msg, now)
        break
      case 'revoke':
        await this.#revoke(fx, conn, msg, now)
        break
      case 'mute-all':
        await this.#muteAll(fx, conn, now)
        break
      case 'set-limit':
        await this.#setLimit(fx, conn, msg, now)
        break
      case 'kick':
        await this.#kick(fx, conn, msg, now)
        break
      case 'end':
        if (await this.#admin(fx, conn, now)) await this.#endAll(fx, 'admin')
        break
      default:
        // `start` and `join` while already in a meeting.
        this.#deny(fx, conn, 'busy')
    }
    return fx.done()
  }

  async #hello(fx, conn, msg, now) {
    const nonce = conn.nonce
    // One try: the challenge is spent whatever the answer is.
    conn.nonce = null
    if (nonce === null || now - conn.nonceAt > NONCE_TTL_MS) {
      this.#deny(fx, conn, 'bad-msg')
      await this.#drop(fx, conn, CLOSE.policy, 'nonce')
      return
    }
    let member
    try {
      member = await this.#lookup(msg.tag)
    } catch {
      this.stats.lookupFail += 1
      await this.#drop(fx, conn, CLOSE.retry, 'lookup')
      return
    }
    if (!member || member.revoked || typeof member.memberPub !== 'string') {
      this.#deny(fx, conn, 'no-member')
      await this.#drop(fx, conn, CLOSE.policy, 'no-member')
      return
    }
    let ok = false
    try {
      ok = (await this.#verify(member.memberPub, msg.sig, voiceProofBytes(this.#gid, msg.tag, nonce))) === true
    } catch {
      ok = false
    }
    if (!ok) {
      this.#deny(fx, conn, 'bad-msg')
      await this.#drop(fx, conn, CLOSE.policy, 'bad-proof')
      return
    }
    // The same member on a second connection: the old one goes (a phone changing network does this all the time).
    for (const p of [...this.#getPeers()]) {
      if (p !== conn && p.tag === msg.tag && (p.stage === 'authed' || p.stage === 'joined')) {
        await this.#drop(fx, p, CLOSE.replaced, 'replaced')
      }
    }
    conn.stage = 'authed'
    conn.tag = msg.tag
    conn.admin = member.admin === true
    conn.owner = member.owner === true
    conn.checkedAt = now
    fx.touch(conn)
  }

  /** The five-minute check that a member is still one. A group that cannot be asked is not a reason to hang up. */
  async #recheck(fx, conn, now) {
    let member
    try {
      member = await this.#lookup(conn.tag)
    } catch {
      this.stats.lookupFail += 1
      return true
    }
    if (!member || member.revoked) {
      this.#deny(fx, conn, 'no-member')
      await this.#drop(fx, conn, CLOSE.policy, 'revoked')
      return false
    }
    conn.admin = member.admin === true
    conn.owner = member.owner === true
    conn.checkedAt = now
    fx.touch(conn)
    return true
  }

  /** Every admin action asks the group again. False (with the refusal already queued) when it may not go on. */
  async #admin(fx, conn, now) {
    let member
    try {
      member = await this.#lookup(conn.tag)
    } catch {
      this.stats.lookupFail += 1
      this.#deny(fx, conn, 'busy')
      return false
    }
    if (!member || member.revoked) {
      this.#deny(fx, conn, 'no-member')
      await this.#drop(fx, conn, CLOSE.policy, 'revoked')
      return false
    }
    conn.admin = member.admin === true
    conn.owner = member.owner === true
    conn.checkedAt = now
    fx.touch(conn)
    if (!conn.admin) {
      this.#deny(fx, conn, 'not-admin')
      return false
    }
    return true
  }

  async #start(fx, conn, msg, now) {
    if (!(await this.#admin(fx, conn, now))) return
    if ((await this.#load()) !== null) {
      this.#deny(fx, conn, 'busy')
      return
    }
    let allowed = true
    try {
      allowed = (await this.#admitStart()) !== false
    } catch {
      this.stats.admitFail += 1
    }
    if (!allowed) {
      this.stats.quotaDenied += 1
      this.#deny(fx, conn, 'quota')
      return
    }
    const meeting = {
      v: 1,
      meetingId: msg.meetingId,
      startedBy: conn.tag,
      startedAt: now,
      expiresAt: now + MAX_MEETING_MS,
      maxSpeakers: msg.maxSpeakers,
      maxMembers: this.#maxMembers,
      // The first block is reserved by this very write.
      senderCeil: SENDER_BLOCK,
      kicked: [],
      adminGoneAt: null,
    }
    await this.#save(meeting)
    this.#next = 0
    conn.stage = 'joined'
    conn.joinedAt = now
    conn.hand = false
    // The one who starts the meeting brings a speaking slot (§4). Nobody else does.
    await this.#giveSlot(conn)
    fx.touch(conn)
    fx.send(conn, this.#welcome(conn, meeting))
  }

  async #join(fx, conn, msg, now) {
    const m = await this.#load()
    if (m === null || m.meetingId !== msg.meetingId) {
      this.#deny(fx, conn, 'no-meeting')
      return
    }
    if (m.kicked.includes(conn.tag)) {
      this.#deny(fx, conn, 'kicked')
      await this.#drop(fx, conn, CLOSE.policy, 'kicked')
      return
    }
    if (this.#joined().length >= m.maxMembers) {
      this.#deny(fx, conn, 'full')
      return
    }
    conn.stage = 'joined'
    conn.joinedAt = now
    conn.speaker = false
    conn.senderId = null
    conn.hand = false
    if (conn.admin && m.adminGoneAt !== null) {
      m.adminGoneAt = null
      await this.#save(m)
    }
    // The person who started it gets the slot back if they come back (a phone that lost its network), if there is room.
    if (conn.tag === m.startedBy && conn.admin && this.#speakers().length < m.maxSpeakers) await this.#giveSlot(conn)
    fx.touch(conn)
    fx.send(conn, this.#welcome(conn, m))
    fx.sendMany(this.#joined().filter((p) => p !== conn), {
      t: 'roster-delta',
      delta: { op: 'join', entry: entryFor(conn, false) },
    })
  }

  async #giveSlot(conn) {
    conn.speaker = true
    conn.hand = false
    conn.senderId = await this.#alloc()
  }

  #handUp(fx, conn, now) {
    if (conn.speaker) {
      this.#deny(fx, conn, 'bad-msg')
      return
    }
    if (conn.hand) return
    if (now - conn.lastHandAt < HAND_COOLDOWN_MS) {
      this.#deny(fx, conn, 'rate')
      return
    }
    if (this.#joined().filter((p) => p.hand).length >= MAX_HANDS) {
      this.#deny(fx, conn, 'full')
      return
    }
    conn.hand = true
    conn.handAt = now
    conn.lastHandAt = now
    fx.touch(conn)
    fx.sendMany(this.#handAudience(conn), { t: 'roster-delta', delta: { op: 'hand', tag: conn.tag, hand: true } })
  }

  #handDown(fx, conn) {
    if (!conn.hand) return
    conn.hand = false
    fx.touch(conn)
    fx.sendMany(this.#handAudience(conn), { t: 'roster-delta', delta: { op: 'hand', tag: conn.tag, hand: false } })
  }

  #release(fx, conn) {
    if (!conn.speaker) {
      this.#deny(fx, conn, 'bad-msg')
      return
    }
    conn.speaker = false
    conn.senderId = null
    fx.touch(conn)
    // The speaker asked for it, so the speaker is told the same way as everyone else.
    fx.sendMany(this.#joined(), { t: 'roster-delta', delta: { op: 'speaker', tag: conn.tag, speaker: false } })
  }

  /** An admin took the slot away: the person is told, everyone else sees the roster change. */
  #unspeak(fx, target, reason) {
    target.speaker = false
    target.senderId = null
    fx.touch(target)
    fx.send(target, { t: 'revoked', reason })
    fx.sendMany(this.#joined().filter((p) => p !== target), {
      t: 'roster-delta',
      delta: { op: 'speaker', tag: target.tag, speaker: false },
    })
  }

  async #grant(fx, conn, msg, now) {
    if (!(await this.#admin(fx, conn, now))) return
    const m = await this.#load()
    if (m === null) {
      this.#deny(fx, conn, 'no-meeting')
      return
    }
    // An admin may give the slot to anyone in the meeting, themselves included: the only thing an admin does
    // not have by default is a slot without asking (§3).
    const target = this.#joined().find((p) => p.tag === msg.tag)
    if (target === undefined) {
      this.#deny(fx, conn, 'no-member')
      return
    }
    if (target.speaker) return
    if (this.#speakers().length >= m.maxSpeakers) {
      this.#deny(fx, conn, 'full')
      return
    }
    const senderId = await this.#alloc()
    target.speaker = true
    target.hand = false
    target.senderId = senderId
    fx.touch(target)
    fx.send(target, { t: 'granted', senderId })
    fx.sendMany(this.#joined().filter((p) => p !== target), {
      t: 'roster-delta',
      delta: { op: 'speaker', tag: target.tag, speaker: true, senderId },
    })
  }

  async #revoke(fx, conn, msg, now) {
    if (!(await this.#admin(fx, conn, now))) return
    const target = this.#joined().find((p) => p.tag === msg.tag)
    // Someone who is not speaking (or already left) is the result of a race, not a mistake to report.
    if (target === undefined || !target.speaker) return
    this.#unspeak(fx, target, 'admin')
  }

  async #muteAll(fx, conn, now) {
    if (!(await this.#admin(fx, conn, now))) return
    for (const target of this.#speakers()) this.#unspeak(fx, target, 'mute-all')
  }

  async #setLimit(fx, conn, msg, now) {
    if (!(await this.#admin(fx, conn, now))) return
    const m = await this.#load()
    if (m === null) {
      this.#deny(fx, conn, 'no-meeting')
      return
    }
    if (m.maxSpeakers === msg.maxSpeakers) return
    // Lowering the limit below the number of speakers silences nobody; it only stops new grants.
    m.maxSpeakers = msg.maxSpeakers
    await this.#save(m)
    fx.sendMany(this.#joined(), { t: 'roster-delta', delta: { op: 'limit', maxSpeakers: m.maxSpeakers } })
  }

  async #kick(fx, conn, msg, now) {
    if (!(await this.#admin(fx, conn, now))) return
    const m = await this.#load()
    if (m === null) {
      this.#deny(fx, conn, 'no-meeting')
      return
    }
    if (msg.tag === conn.tag) {
      this.#deny(fx, conn, 'bad-msg')
      return
    }
    const targets = this.#getPeers().filter((p) => p.tag === msg.tag && (p.stage === 'authed' || p.stage === 'joined'))
    if (targets.length === 0) {
      this.#deny(fx, conn, 'no-member')
      return
    }
    if (targets.some((p) => p.owner)) {
      this.#deny(fx, conn, 'not-admin')
      return
    }
    // Remembered in the meeting record, so it survives a hibernation.
    if (!m.kicked.includes(msg.tag)) {
      m.kicked.push(msg.tag)
      if (m.kicked.length > MAX_KICKED) m.kicked.shift()
      await this.#save(m)
    }
    for (const target of targets) {
      this.#deny(fx, target, 'kicked')
      await this.#drop(fx, target, CLOSE.kicked, 'kicked')
    }
  }
}
