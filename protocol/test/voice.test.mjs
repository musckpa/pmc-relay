import { test } from 'node:test'
import assert from 'node:assert/strict'
import { b64u } from '../crypto.js'
import {
  VoiceCore, newConn, parseClientMessage, encodeServerMessage, voiceProofBytes,
  CLOSE, UNAUTH_MS, UNAUTH_MAX, IDLE_MS, RECHECK_MS, ADMIN_ABSENT_MS, MAX_MEETING_MS, HAND_COOLDOWN_MS,
  MAX_HANDS, SENDER_BLOCK, MAX_SERVER_CONTROL_BYTES, NONCE_TTL_MS, VOICE_PROOF_DOMAIN,
} from '../voice.js'

const GID = 'G'.repeat(22)
const MID = 'M'.repeat(22)
const MID2 = 'N'.repeat(22)
const T0 = 1_000_000
const te = new TextEncoder()
const tagOf = (c) => c.repeat(22)

const genP256 = async () => {
  const k = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  return { priv: k.privateKey, pub: b64u.enc(new Uint8Array(await crypto.subtle.exportKey('raw', k.publicKey))) }
}
const sign = async (priv, bytes) =>
  b64u.enc(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, priv, bytes)))

/**
 * One meeting room with a fake group (who is a member, who is an admin), a fake store, and clients that
 * keep what the server sent them. Restarting the core (a hibernation) keeps the store and the connections.
 */
const makeWorld = async (opts = {}) => {
  let clock = T0
  const members = new Map()
  const rec = { meeting: null, writes: 0 }
  const store = {
    get: async () => (rec.meeting === null ? null : structuredClone(rec.meeting)),
    put: async (m) => {
      rec.writes += 1
      rec.meeting = m === null ? null : structuredClone(m)
    },
  }
  const conns = new Map()
  const inbox = new Map()
  const closed = new Map()
  const lookupLog = []
  const w = { delayMs: 0, lookupFails: false }
  let n = 0

  const lookup = async (tag) => {
    lookupLog.push(tag)
    if (w.delayMs > 0) await new Promise((r) => setTimeout(r, w.delayMs))
    if (w.lookupFails) throw new Error('group unreachable')
    const m = members.get(tag)
    if (!m) return null
    return { memberPub: m.pub, admin: m.admin, owner: m.owner, revoked: m.revoked }
  }
  const mkCore = () => new VoiceCore({
    gid: GID,
    store,
    lookup,
    getPeers: () => [...conns.values()],
    now: () => clock,
    maxMembers: opts.maxMembers ?? 50,
    ...(opts.verify ? { verify: opts.verify } : {}),
    ...(opts.admitStart ? { admitStart: opts.admitStart } : {}),
  })
  let core = mkCore()

  const apply = (fx) => {
    for (const o of fx.out) inbox.get(o.to).push(JSON.parse(o.text))
    for (const c of fx.close) closed.set(c.id, c)
    return fx
  }
  const world = {
    members, rec, store, conns, closed, lookupLog, w,
    get core() { return core },
    restart() { core = mkCore() },
    tick(ms) { clock += ms },
    now: () => clock,
    async addMember(c, { admin = false, owner = false } = {}) {
      const key = await genP256()
      members.set(tagOf(c), { pub: key.pub, priv: key.priv, admin, owner, revoked: false })
      return tagOf(c)
    },
    async connect() {
      n += 1
      const conn = newConn('c' + n)
      conns.set(conn.id, conn)
      inbox.set(conn.id, [])
      apply(await core.open(conn))
      return conn
    },
    take(conn) {
      const got = inbox.get(conn.id)
      inbox.set(conn.id, [])
      return got
    },
    async say(conn, msg) {
      return apply(await core.message(conn, typeof msg === 'string' ? msg : JSON.stringify(msg)))
    },
    /** Connect and pass admission as member `c` (which `addMember` knows). */
    async login(c) {
      const conn = await world.connect()
      const chal = world.take(conn).find((m) => m.t === 'chal')
      const m = members.get(tagOf(c))
      const sig = await sign(m.priv, voiceProofBytes(GID, tagOf(c), chal.nonce))
      await world.say(conn, { t: 'hello', tag: tagOf(c), sig })
      return conn
    },
    /** Admission, then `start` (admin) or `join`. */
    async start(c, maxSpeakers = 2, meetingId = MID) {
      const conn = await world.login(c)
      await world.say(conn, { t: 'start', meetingId, maxSpeakers })
      return conn
    },
    async join(c, meetingId = MID) {
      const conn = await world.login(c)
      await world.say(conn, { t: 'join', meetingId })
      return conn
    },
    async closeSocket(conn) {
      return apply(await core.close(conn))
    },
    /** The alarm rang: what it decided is delivered the same way as the answer to a message. */
    async alarm() {
      return apply(await core.alarm())
    },
  }
  return world
}

const kinds = (msgs) => msgs.map((m) => m.t)
const deltas = (msgs, op) => msgs.filter((m) => m.t === 'roster-delta' && m.delta.op === op).map((m) => m.delta)
const denied = (msgs) => msgs.filter((m) => m.t === 'denied').map((m) => m.code)
/** A packet that passes the structural checks: version 1, kind 0, `senderId` at bytes 4..7. */
const packet = (senderId, len = 80) => {
  const p = new Uint8Array(len)
  p[0] = 1
  new DataView(p.buffer).setUint32(4, senderId)
  return p
}

// ---- decoding -------------------------------------------------------------------------------------------------

test('parseClientMessage accepts exactly the client messages and nothing else', () => {
  const tag = tagOf('A')
  const sig = 'S'.repeat(86)
  const ok = [
    { t: 'hello', tag, sig }, { t: 'start', meetingId: MID, maxSpeakers: 2 }, { t: 'join', meetingId: MID },
    { t: 'hand-up' }, { t: 'hand-down' }, { t: 'release' }, { t: 'grant', tag }, { t: 'revoke', tag },
    { t: 'mute-all' }, { t: 'set-limit', maxSpeakers: 4 }, { t: 'kick', tag }, { t: 'end' }, { t: 'hb' },
  ]
  for (const m of ok) assert.deepEqual(parseClientMessage(JSON.stringify(m)), m)
  const bad = [
    { t: 'hb', extra: 1 }, { t: 'grant' }, { t: 'grant', tag: 'short' }, { t: 'start', meetingId: MID, maxSpeakers: 5 },
    { t: 'start', meetingId: MID, maxSpeakers: 0 }, { t: 'start', meetingId: MID, maxSpeakers: 1.5 },
    { t: 'set-limit', maxSpeakers: '2' }, { t: 'hello', tag, sig: 'short' }, { t: 'welcome' }, { t: 5 }, {}, [], null, 'x',
  ]
  for (const m of bad) assert.equal(parseClientMessage(JSON.stringify(m)), null, JSON.stringify(m))
  assert.equal(parseClientMessage('not json'), null)
  assert.equal(parseClientMessage(''), null)
  assert.equal(parseClientMessage(undefined), null)
})

test('a client message over 512 bytes is refused for its size alone', () => {
  // Valid JSON with exactly the keys of `hb`: only the trailing blanks differ. 10 + 502 = 512 bytes still passes.
  const base = '{"t":"hb"}'
  assert.equal(base.length, 10)
  assert.deepEqual(parseClientMessage(base + ' '.repeat(502)), { t: 'hb' })
  assert.equal(parseClientMessage(base + ' '.repeat(503)), null)
})

test('a server message over 16 KB is refused when it is produced', () => {
  assert.throws(() => encodeServerMessage({ t: 'ended', reason: 'x'.repeat(MAX_SERVER_CONTROL_BYTES) }), /bad-voice-control/)
  assert.equal(encodeServerMessage({ t: 'denied', code: 'full' }), '{"t":"denied","code":"full"}')
})

test('the admission proof is bound to its own domain, the group, the tag and the nonce', () => {
  assert.equal(VOICE_PROOF_DOMAIN, 'pmc/v1/group-voice')
  const text = new TextDecoder().decode(voiceProofBytes(GID, tagOf('A'), 'nonce-nonce-nonce'))
  assert.equal(text, ['pmc/v1/group-voice', GID, tagOf('A'), 'nonce-nonce-nonce'].join('|'))
})

// ---- admission --------------------------------------------------------------------------------------------------

test('a socket gets a challenge, and two sockets get different ones', async () => {
  const w = await makeWorld()
  const a = await w.connect()
  const b = await w.connect()
  const ca = w.take(a)
  const cb = w.take(b)
  assert.deepEqual(kinds(ca), ['chal'])
  assert.match(ca[0].nonce, /^[A-Za-z0-9_-]{16,64}$/)
  assert.notEqual(ca[0].nonce, cb[0].nonce)
})

test('a member who signs the challenge is admitted; nothing is sent until they ask for something', async () => {
  const w = await makeWorld()
  await w.addMember('A')
  const conn = await w.login('A')
  assert.equal(conn.stage, 'authed')
  assert.equal(conn.tag, tagOf('A'))
  assert.deepEqual(w.take(conn), [])
  assert.equal(w.closed.size, 0)
})

test('a proof made for the group connection (another domain) does not admit', async () => {
  const w = await makeWorld()
  await w.addMember('A')
  const conn = await w.connect()
  const chal = w.take(conn)[0]
  const m = w.members.get(tagOf('A'))
  const sig = await sign(m.priv, te.encode(['pmc/v1/group-auth', GID, tagOf('A'), chal.nonce].join('|')))
  await w.say(conn, { t: 'hello', tag: tagOf('A'), sig })
  assert.deepEqual(denied(w.take(conn)), ['bad-msg'])
  assert.equal(w.closed.get(conn.id).code, CLOSE.policy)
  assert.equal(conn.stage, 'gone')
})

test('a proof for another group, another tag or another nonce does not admit', async () => {
  const w = await makeWorld()
  await w.addMember('A')
  await w.addMember('B')
  const m = w.members.get(tagOf('A'))
  const cases = [
    (nonce) => voiceProofBytes('X'.repeat(22), tagOf('A'), nonce),
    (nonce) => voiceProofBytes(GID, tagOf('B'), nonce),
    () => voiceProofBytes(GID, tagOf('A'), 'another-nonce-value'),
  ]
  for (const make of cases) {
    const conn = await w.connect()
    const chal = w.take(conn)[0]
    const sig = await sign(m.priv, make(chal.nonce))
    await w.say(conn, { t: 'hello', tag: tagOf('A'), sig })
    assert.deepEqual(denied(w.take(conn)), ['bad-msg'])
    assert.equal(conn.stage, 'gone')
  }
})

test('someone else\'s key does not admit under a member\'s tag', async () => {
  const w = await makeWorld()
  await w.addMember('A')
  const intruder = await genP256()
  const conn = await w.connect()
  const chal = w.take(conn)[0]
  const sig = await sign(intruder.priv, voiceProofBytes(GID, tagOf('A'), chal.nonce))
  await w.say(conn, { t: 'hello', tag: tagOf('A'), sig })
  assert.deepEqual(denied(w.take(conn)), ['bad-msg'])
  assert.equal(conn.stage, 'gone')
})

test('a tag the group does not know, or has revoked, is refused as no-member', async () => {
  const w = await makeWorld()
  await w.addMember('A')
  w.members.get(tagOf('A')).revoked = true
  const a = await w.login('A')
  assert.deepEqual(denied(w.take(a)), ['no-member'])
  assert.equal(a.stage, 'gone')
  const stranger = await w.connect()
  w.take(stranger)
  await w.say(stranger, { t: 'hello', tag: tagOf('Z'), sig: 'S'.repeat(86) })
  assert.deepEqual(denied(w.take(stranger)), ['no-member'])
})

test('an expired challenge is refused, and a second hello on an admitted socket is not another try', async () => {
  const w = await makeWorld()
  await w.addMember('A')
  const conn = await w.connect()
  const chal = w.take(conn)[0]
  w.tick(NONCE_TTL_MS + 1)
  const sig = await sign(w.members.get(tagOf('A')).priv, voiceProofBytes(GID, tagOf('A'), chal.nonce))
  await w.say(conn, { t: 'hello', tag: tagOf('A'), sig })
  assert.deepEqual(denied(w.take(conn)), ['bad-msg'])
  assert.equal(conn.stage, 'gone')

  const ok = await w.login('A')
  await w.say(ok, { t: 'hello', tag: tagOf('A'), sig: 'S'.repeat(86) })
  assert.deepEqual(denied(w.take(ok)), ['bad-msg'])
  assert.equal(ok.stage, 'authed', 'the refusal does not hang up an admitted member')
})

test('a heartbeat is answered with hb-ack, to the one who sent it and to nobody else, in the meeting or just admitted', async () => {
  const w = await makeWorld()
  await w.addMember('A', { admin: true })
  await w.addMember('B')
  await w.addMember('D')
  const a = await w.start('A')
  const b = await w.join('B')
  const c = await w.login('D')
  w.take(a); w.take(b); w.take(c)
  await w.say(b, { t: 'hb' })
  assert.deepEqual(w.take(b), [{ t: 'hb-ack' }])
  assert.deepEqual(w.take(a), [])
  assert.deepEqual(w.take(c), [], 'another member\'s socket hears nothing of it')
  await w.say(c, { t: 'hb' })
  assert.deepEqual(w.take(c), [{ t: 'hb-ack' }], 'admitted but not in the meeting: still answered, so its client can tell the link is up')
  assert.equal(c.stage, 'authed')
})

test('a rate-limited heartbeat is not answered with an ack (the refusal is the sign of life)', async () => {
  const { w, B } = await room('B')
  for (let i = 0; i < 8; i += 1) await w.say(B, { t: 'hb' })
  w.take(B)
  await w.say(B, { t: 'hb' })
  assert.deepEqual(w.take(B), [{ t: 'denied', code: 'rate' }], 'the refusal is said, and no ack goes with it')
})

test('before admission a socket may only say hello', async () => {
  const w = await makeWorld()
  await w.addMember('A')
  for (const msg of [{ t: 'hb' }, { t: 'join', meetingId: MID }, { t: 'end' }, 'garbage']) {
    const conn = await w.connect()
    w.take(conn)
    await w.say(conn, msg)
    assert.deepEqual(denied(w.take(conn)), ['bad-msg'])
    assert.equal(w.closed.get(conn.id).code, CLOSE.policy)
  }
})

test('at most four sockets wait for admission at once', async () => {
  const w = await makeWorld()
  for (let i = 0; i < UNAUTH_MAX; i += 1) await w.connect()
  const fifth = await w.connect()
  assert.equal(fifth.stage, 'gone')
  assert.equal(w.closed.get(fifth.id).code, CLOSE.retry)
  assert.deepEqual(w.take(fifth), [])
})

test('a socket that does not finish admission in time is closed by the alarm', async () => {
  const w = await makeWorld()
  const conn = await w.connect()
  assert.equal(await w.core.nextAlarmAt(), T0 + UNAUTH_MS)
  w.tick(UNAUTH_MS)
  const fx = await w.alarm()
  assert.deepEqual(fx.close.map((c) => [c.id, c.code]), [[conn.id, CLOSE.policy]])
  assert.equal(conn.stage, 'gone')
  assert.equal(await w.core.nextAlarmAt(), null)
})

test('the same member on a second connection replaces the first, which leaves the roster', async () => {
  const w = await makeWorld()
  await w.addMember('A', { admin: true })
  await w.addMember('B')
  const a1 = await w.start('A')
  const b = await w.join('B')
  w.take(a1)
  w.take(b)
  const a2 = await w.login('A')
  assert.equal(w.closed.get(a1.id).code, CLOSE.replaced)
  assert.deepEqual(deltas(w.take(b), 'leave'), [{ op: 'leave', tag: tagOf('A') }])
  assert.equal(a2.stage, 'authed')
  assert.equal(a1.stage, 'gone')
})

// ---- starting and joining -----------------------------------------------------------------------------------------

test('only an admin starts a meeting, and a member with no meeting to join is told so', async () => {
  const w = await makeWorld()
  await w.addMember('B')
  const b = await w.login('B')
  await w.say(b, { t: 'start', meetingId: MID, maxSpeakers: 2 })
  assert.deepEqual(denied(w.take(b)), ['not-admin'])
  await w.say(b, { t: 'join', meetingId: MID })
  assert.deepEqual(denied(w.take(b)), ['no-meeting'])
  assert.equal(await w.core.meeting(), null)
})

test('the admin who starts is in the meeting, holds the one slot that comes with it, and the meeting is stored', async () => {
  const w = await makeWorld()
  await w.addMember('A', { admin: true, owner: true })
  const a = await w.start('A', 3)
  const [welcome] = w.take(a)
  assert.equal(welcome.t, 'welcome')
  assert.equal(welcome.meetingId, MID)
  assert.deepEqual(welcome.you, { tag: tagOf('A'), admin: true, speaker: true, hand: false, senderId: 0 })
  assert.deepEqual(welcome.roster, [])
  assert.equal(welcome.maxSpeakers, 3)
  const m = await w.core.meeting()
  assert.equal(m.meetingId, MID)
  assert.equal(m.startedBy, tagOf('A'))
  assert.equal(m.expiresAt, T0 + MAX_MEETING_MS)
  assert.equal(m.senderCeil, SENDER_BLOCK)
  assert.equal(w.rec.writes, 1, 'start is one write')
})

test('a second start while a meeting is live is busy; after it ends a new one can start', async () => {
  const w = await makeWorld()
  await w.addMember('A', { admin: true })
  await w.addMember('B', { admin: true })
  const a = await w.start('A')
  const b = await w.login('B')
  w.take(a)
  w.take(b)
  await w.say(b, { t: 'start', meetingId: MID2, maxSpeakers: 2 })
  assert.deepEqual(denied(w.take(b)), ['busy'])
  assert.equal((await w.core.meeting()).meetingId, MID)
  await w.say(a, { t: 'end' })
  assert.equal(await w.core.meeting(), null)
  const c = await w.login('B')
  await w.say(c, { t: 'start', meetingId: MID2, maxSpeakers: 2 })
  assert.equal(w.take(c)[0].meetingId, MID2)
})

test('with the quota used up an admin may not start a new meeting: "quota", nothing stored, still admitted; allowed again later', async () => {
  const q = { allow: false, asked: 0 }
  const w = await makeWorld({ admitStart: async () => { q.asked += 1; return q.allow } })
  await w.addMember('A', { admin: true })
  const a = await w.login('A')
  w.take(a)
  await w.say(a, { t: 'start', meetingId: MID, maxSpeakers: 2 })
  assert.deepEqual(denied(w.take(a)), ['quota'])
  assert.equal(await w.core.meeting(), null)
  assert.equal(w.rec.writes, 0, 'a refused start writes nothing')
  assert.equal(a.stage, 'authed', 'the admin is still admitted, only the start was refused')
  assert.equal(w.core.stats.quotaDenied, 1)
  q.allow = true
  await w.say(a, { t: 'start', meetingId: MID, maxSpeakers: 2 })
  assert.equal(w.take(a)[0].meetingId, MID)
  assert.equal(q.asked, 2)
})

test('the quota is asked only about a start that would otherwise be accepted; a meeting that is on, and joining it, never ask', async () => {
  const q = { allow: true, asked: 0 }
  const w = await makeWorld({ admitStart: async () => { q.asked += 1; return q.allow } })
  await w.addMember('A', { admin: true })
  await w.addMember('B', { admin: true })
  await w.addMember('C')
  await w.addMember('D')
  const a = await w.start('A')
  assert.equal(q.asked, 1)
  // From here the allowance is gone.
  q.allow = false
  const b = await w.login('B')
  const c = await w.join('C')
  w.take(a); w.take(b); w.take(c)
  await w.say(b, { t: 'start', meetingId: MID2, maxSpeakers: 2 })
  assert.deepEqual(denied(w.take(b)), ['busy'], 'a second start is busy, not quota')
  const d = await w.login('D')
  w.take(d)
  await w.say(d, { t: 'start', meetingId: MID2, maxSpeakers: 2 })
  assert.deepEqual(denied(w.take(d)), ['not-admin'], 'a member is not-admin, not quota')
  assert.equal(q.asked, 1, 'none of those asked the quota')
  assert.equal((await w.core.meeting()).meetingId, MID, 'the meeting that was on is untouched')
  assert.equal(c.stage, 'joined')
  // Joining and all the controls go on working with the allowance gone.
  await w.say(a, { t: 'mute-all' })
  assert.deepEqual(denied(w.take(a)), [], 'the admin\'s controls still work')
  assert.equal(w.core.stats.quotaDenied, 0)
  // It is the NEXT meeting that is refused.
  await w.say(a, { t: 'end' })
  const a2 = await w.login('A')
  w.take(a2)
  await w.say(a2, { t: 'start', meetingId: MID2, maxSpeakers: 2 })
  assert.deepEqual(denied(w.take(a2)), ['quota'])
  assert.equal(q.asked, 2)
})

test('when the quota cannot be read the meeting starts, and it is counted (not knowing is not a reason to refuse)', async () => {
  const w = await makeWorld({ admitStart: async () => { throw new Error('admission unreachable') } })
  await w.addMember('A', { admin: true })
  const a = await w.start('A')
  assert.equal(a.stage, 'joined')
  assert.equal((await w.core.meeting()).meetingId, MID)
  assert.equal(w.core.stats.admitFail, 1)
  assert.equal(w.core.stats.quotaDenied, 0)
})

test('an admin who lost the role after admission is refused: every admin action asks the group again', async () => {
  const w = await makeWorld()
  await w.addMember('A', { admin: true })
  const a = await w.login('A')
  w.members.get(tagOf('A')).admin = false
  await w.say(a, { t: 'start', meetingId: MID, maxSpeakers: 2 })
  assert.deepEqual(denied(w.take(a)), ['not-admin'])
  assert.equal(a.admin, false)
  assert.equal(await w.core.meeting(), null)
})

test('a member joins and gets the roster; the others are told; a member does not see other people\'s hands', async () => {
  const w = await makeWorld()
  await w.addMember('A', { admin: true })
  await w.addMember('B')
  await w.addMember('C')
  const a = await w.start('A')
  const b = await w.join('B')
  w.take(a)
  const [welcomeB] = w.take(b)
  assert.deepEqual(welcomeB.you, { tag: tagOf('B'), admin: false, speaker: false, hand: false })
  assert.deepEqual(welcomeB.roster, [{ tag: tagOf('A'), admin: true, speaker: true, hand: false, senderId: 0 }])
  await w.say(b, { t: 'hand-up' })
  w.take(a)
  w.take(b)
  const c = await w.join('C')
  const [welcomeC] = w.take(c)
  assert.deepEqual(welcomeC.roster.map((e) => [e.tag, e.hand]), [[tagOf('A'), false], [tagOf('B'), false]])
  assert.deepEqual(deltas(w.take(a), 'join').map((d) => d.entry.tag), [tagOf('C')])
  assert.deepEqual(deltas(w.take(b), 'join').map((d) => d.entry.tag), [tagOf('C')])
})

test('joining a meeting that is not this one, or one that is full, is refused', async () => {
  const w = await makeWorld({ maxMembers: 3 })
  await w.addMember('A', { admin: true })
  for (const c of 'BCD') await w.addMember(c)
  await w.start('A')
  const wrong = await w.join('B', MID2)
  assert.deepEqual(denied(w.take(wrong)), ['no-meeting'])
  assert.equal(wrong.stage, 'authed')
  const b = await w.join('B')
  assert.equal(b.stage, 'joined')
  await w.join('C')
  const d = await w.join('D')
  assert.deepEqual(denied(w.take(d)), ['full'])
  assert.equal(d.stage, 'authed')
})

test('only the person who started the meeting gets the slot back on returning; another admin does not', async () => {
  const w = await makeWorld()
  await w.addMember('A', { admin: true })
  await w.addMember('B', { admin: true })
  const a = await w.start('A')
  const b = await w.join('B')
  assert.equal(w.take(b)[0].you.speaker, false)
  w.take(a)
  await w.closeSocket(a)
  w.take(b)
  const a2 = await w.join('A')
  const [welcome] = w.take(a2)
  assert.equal(welcome.you.speaker, true)
  assert.ok(Number.isInteger(welcome.you.senderId))
  assert.ok(welcome.you.senderId >= 1, 'a new sender id, never the old one')
  const entry = deltas(w.take(b), 'join')[0].entry
  assert.equal(entry.speaker, true)
  assert.equal(entry.senderId, welcome.you.senderId)
})

// ---- hands ---------------------------------------------------------------------------------------------------------

const room = async (letters = 'BC', opts = {}) => {
  const w = await makeWorld(opts)
  await w.addMember('A', { admin: true })
  const a = await w.start('A')
  const people = {}
  for (const c of letters) {
    await w.addMember(c)
    people[c] = await w.join(c)
  }
  for (const conn of [a, ...Object.values(people)]) w.take(conn)
  return { w, a, ...people }
}

test('a raised hand is told to the admins and to the person, not to other members', async () => {
  const { w, a, B, C } = await room('BC')
  await w.say(B, { t: 'hand-up' })
  assert.deepEqual(deltas(w.take(a), 'hand'), [{ op: 'hand', tag: tagOf('B'), hand: true }])
  assert.deepEqual(deltas(w.take(B), 'hand'), [{ op: 'hand', tag: tagOf('B'), hand: true }])
  assert.deepEqual(w.take(C), [])
  await w.say(B, { t: 'hand-down' })
  assert.deepEqual(deltas(w.take(a), 'hand'), [{ op: 'hand', tag: tagOf('B'), hand: false }])
  assert.deepEqual(w.take(C), [])
})

test('a hand goes up once, waits out the cooldown, and a speaker has none to raise', async () => {
  const { w, a, B } = await room('B')
  await w.say(B, { t: 'hand-up' })
  await w.say(B, { t: 'hand-up' })
  assert.equal(deltas(w.take(a), 'hand').length, 1, 'a second raise is not queued twice')
  await w.say(B, { t: 'hand-down' })
  w.take(B)
  await w.say(B, { t: 'hand-up' })
  assert.deepEqual(denied(w.take(B)), ['rate'])
  w.tick(HAND_COOLDOWN_MS)
  await w.say(B, { t: 'hand-up' })
  assert.deepEqual(denied(w.take(B)), [])
  await w.say(a, { t: 'hand-up' })
  assert.deepEqual(denied(w.take(a)), ['bad-msg'], 'the starter already holds the slot')
})

test('the hand queue holds 20: the 21st is refused as full', async () => {
  const letters = 'BCDEFGHIJKLMNOPQRSTUV'
  const { w, ...people } = await room(letters)
  const order = [...letters]
  for (let i = 0; i < MAX_HANDS; i += 1) {
    w.tick(10)
    await w.say(people[order[i]], { t: 'hand-up' })
    assert.deepEqual(denied(w.take(people[order[i]])), [], `hand ${i + 1}`)
  }
  w.tick(10)
  await w.say(people[order[MAX_HANDS]], { t: 'hand-up' })
  assert.deepEqual(denied(w.take(people[order[MAX_HANDS]])), ['full'])
})

test('an admin who comes in later gets the hands in the order they were raised', async () => {
  const { w, a, B, C, D } = await room('BCD')
  await w.addMember('E', { admin: true })
  w.tick(10)
  await w.say(D, { t: 'hand-up' })
  w.tick(10)
  await w.say(B, { t: 'hand-up' })
  w.tick(10)
  await w.say(C, { t: 'hand-up' })
  const e = await w.join('E')
  const [welcome] = w.take(e)
  assert.deepEqual(
    welcome.roster.filter((x) => x.hand).map((x) => x.tag),
    [tagOf('D'), tagOf('B'), tagOf('C')],
  )
  assert.ok(welcome.roster.slice(0, welcome.roster.length - 3).every((x) => !x.hand), 'the hands come last, in queue order')
  void a
})

// ---- speakers --------------------------------------------------------------------------------------------------------

test('a grant tells the person, tells the others, lowers the hand, and never reuses a sender id', async () => {
  const { w, a, B, C } = await room('BC')
  await w.say(B, { t: 'hand-up' })
  w.take(a)
  w.take(B)
  await w.say(a, { t: 'grant', tag: tagOf('B') })
  const forB = w.take(B)
  assert.deepEqual(forB, [{ t: 'granted', senderId: 1 }])
  assert.deepEqual(deltas(w.take(C), 'speaker'), [{ op: 'speaker', tag: tagOf('B'), speaker: true, senderId: 1 }])
  assert.deepEqual(deltas(w.take(a), 'speaker'), [{ op: 'speaker', tag: tagOf('B'), speaker: true, senderId: 1 }])
  assert.equal(B.hand, false)
  await w.say(a, { t: 'revoke', tag: tagOf('B') })
  w.take(B)
  await w.say(a, { t: 'grant', tag: tagOf('B') })
  assert.deepEqual(w.take(B).filter((m) => m.t === 'granted'), [{ t: 'granted', senderId: 2 }])
})

test('the speaking limit holds: a grant over it is full, and raising the limit lets it through', async () => {
  const { w, a, B, C } = await room('BC')
  await w.say(a, { t: 'grant', tag: tagOf('B') })
  w.take(a)
  await w.say(a, { t: 'grant', tag: tagOf('C') })
  assert.deepEqual(denied(w.take(a)), ['full'])
  assert.equal(C.speaker, false)
  await w.say(a, { t: 'set-limit', maxSpeakers: 3 })
  assert.deepEqual(deltas(w.take(C), 'limit'), [{ op: 'limit', maxSpeakers: 3 }])
  await w.say(a, { t: 'grant', tag: tagOf('C') })
  assert.equal(C.speaker, true)
  void B
})

test('lowering the limit below the speakers silences nobody but stops new grants', async () => {
  const { w, a, B, C } = await room('BC')
  await w.say(a, { t: 'set-limit', maxSpeakers: 3 })
  await w.say(a, { t: 'grant', tag: tagOf('B') })
  await w.say(a, { t: 'set-limit', maxSpeakers: 1 })
  assert.equal(B.speaker, true)
  assert.equal(a.speaker, true)
  w.take(a)
  await w.say(a, { t: 'grant', tag: tagOf('C') })
  assert.deepEqual(denied(w.take(a)), ['full'])
})

test('a member cannot grant, revoke, mute, set the limit, kick or end; the answer is not-admin', async () => {
  const { w, B, C } = await room('BC')
  for (const msg of [
    { t: 'grant', tag: tagOf('C') }, { t: 'revoke', tag: tagOf('C') }, { t: 'mute-all' },
    { t: 'set-limit', maxSpeakers: 4 }, { t: 'kick', tag: tagOf('C') }, { t: 'end' },
  ]) {
    w.tick(1000)
    await w.say(B, msg)
    assert.deepEqual(denied(w.take(B)), ['not-admin'], msg.t)
  }
  assert.equal(C.stage, 'joined')
  assert.ok(await w.core.meeting())
})

test('a grant to someone who is not in the meeting is no-member; an admin may grant themselves', async () => {
  const w = await makeWorld()
  await w.addMember('A', { admin: true })
  await w.addMember('B', { admin: true })
  const a = await w.start('A')
  const b = await w.join('B')
  w.take(a)
  w.take(b)
  await w.say(a, { t: 'grant', tag: tagOf('Z') })
  assert.deepEqual(denied(w.take(a)), ['no-member'])
  await w.say(b, { t: 'grant', tag: tagOf('B') })
  assert.deepEqual(w.take(b), [{ t: 'granted', senderId: 1 }])
})

test('a revoke tells the person and the others; revoking someone who is not speaking is quiet', async () => {
  const { w, a, B, C } = await room('BC')
  await w.say(a, { t: 'set-limit', maxSpeakers: 3 })
  await w.say(a, { t: 'grant', tag: tagOf('B') })
  w.take(a)
  w.take(B)
  w.take(C)
  await w.say(a, { t: 'revoke', tag: tagOf('B') })
  assert.deepEqual(w.take(B), [{ t: 'revoked', reason: 'admin' }])
  assert.deepEqual(deltas(w.take(C), 'speaker'), [{ op: 'speaker', tag: tagOf('B'), speaker: false }])
  await w.say(a, { t: 'revoke', tag: tagOf('B') })
  await w.say(a, { t: 'revoke', tag: tagOf('C') })
  assert.deepEqual(denied(w.take(a)), [])
  assert.deepEqual(w.take(B), [])
})

test('mute-all takes every slot, the starter\'s too', async () => {
  const { w, a, B, C } = await room('BC')
  await w.say(a, { t: 'grant', tag: tagOf('B') })
  w.take(a)
  w.take(B)
  w.take(C)
  await w.say(a, { t: 'mute-all' })
  assert.deepEqual(w.take(B).filter((m) => m.t === 'revoked'), [{ t: 'revoked', reason: 'mute-all' }])
  assert.deepEqual(w.take(a).filter((m) => m.t === 'revoked'), [{ t: 'revoked', reason: 'mute-all' }])
  assert.equal(a.speaker, false)
  assert.equal(B.speaker, false)
  assert.equal(deltas(w.take(C), 'speaker').length, 2)
})

test('a speaker who releases is told like everyone else; releasing without a slot is refused', async () => {
  const { w, a, B } = await room('B')
  await w.say(a, { t: 'release' })
  assert.deepEqual(deltas(w.take(a), 'speaker'), [{ op: 'speaker', tag: tagOf('A'), speaker: false }])
  assert.deepEqual(deltas(w.take(B), 'speaker'), [{ op: 'speaker', tag: tagOf('A'), speaker: false }])
  await w.say(B, { t: 'release' })
  assert.deepEqual(denied(w.take(B)), ['bad-msg'])
})

// ---- kicking, ending ---------------------------------------------------------------------------------------------------

test('a kick tells the person, closes them, tells the others, and keeps them out of this meeting', async () => {
  const { w, a, B, C } = await room('BC')
  await w.say(a, { t: 'kick', tag: tagOf('B') })
  assert.deepEqual(denied(w.take(B)), ['kicked'])
  assert.equal(w.closed.get(B.id).code, CLOSE.kicked)
  assert.deepEqual(deltas(w.take(C), 'leave'), [{ op: 'leave', tag: tagOf('B') }])
  assert.deepEqual((await w.core.meeting()).kicked, [tagOf('B')])
  const again = await w.join('B')
  assert.deepEqual(denied(w.take(again)), ['kicked'])
  assert.equal(again.stage, 'gone')
})

test('a kick is remembered across a hibernation', async () => {
  const { w, a } = await room('B')
  await w.say(a, { t: 'kick', tag: tagOf('B') })
  w.restart()
  const again = await w.join('B')
  assert.deepEqual(denied(w.take(again)), ['kicked'])
})

test('the owner cannot be kicked, nor can you kick yourself, nor someone who is not here', async () => {
  const w = await makeWorld()
  await w.addMember('O', { admin: true, owner: true })
  await w.addMember('A', { admin: true })
  const o = await w.start('O')
  const a = await w.join('A')
  w.take(o)
  w.take(a)
  await w.say(a, { t: 'kick', tag: tagOf('O') })
  assert.deepEqual(denied(w.take(a)), ['not-admin'])
  assert.equal(o.stage, 'joined')
  await w.say(a, { t: 'kick', tag: tagOf('A') })
  assert.deepEqual(denied(w.take(a)), ['bad-msg'])
  await w.say(a, { t: 'kick', tag: tagOf('Z') })
  assert.deepEqual(denied(w.take(a)), ['no-member'])
})

test('end tells everyone, closes every socket, and clears the meeting', async () => {
  const { w, a, B, C } = await room('BC')
  await w.addMember('Q')
  const idle = await w.login('Q')
  await w.say(a, { t: 'end' })
  for (const conn of [B, C, idle]) {
    assert.deepEqual(w.take(conn), [{ t: 'ended', reason: 'admin' }])
    assert.equal(w.closed.get(conn.id).code, CLOSE.normal)
    assert.equal(conn.stage, 'gone')
  }
  assert.equal(await w.core.meeting(), null)
  assert.equal(w.rec.meeting, null)
})

// ---- audio ---------------------------------------------------------------------------------------------------------------

test('audio from someone who holds no slot is dropped, and counted', async () => {
  const { w, B } = await room('B')
  assert.deepEqual(w.core.audio(B, packet(0)), { to: [], dropped: 'not-speaker' })
  assert.equal(w.core.stats.audioDropped['not-speaker'], 1)
})

test('a speaker\'s audio goes to everyone who joined except the speaker, and not to a socket that only logged in', async () => {
  const { w, a, B, C } = await room('BC')
  await w.addMember('D')
  const waiting = await w.login('D')
  const r = w.core.audio(a, packet(0))
  assert.equal(r.dropped, null)
  assert.deepEqual([...r.to].sort(), [B.id, C.id].sort())
  assert.ok(!r.to.includes(waiting.id))
  assert.ok(!r.to.includes(a.id))
})

test('audio with the wrong sender id, a bad header or a bad size is dropped', async () => {
  const { w, a } = await room('B')
  assert.equal(w.core.audio(a, packet(7)).dropped, 'sender-mismatch')
  const badVersion = packet(0)
  badVersion[0] = 2
  assert.equal(w.core.audio(a, badVersion).dropped, 'bad-header')
  const badKind = packet(0)
  badKind[1] = 1
  assert.equal(w.core.audio(a, badKind).dropped, 'bad-header')
  w.tick(1000)
  assert.equal(w.core.audio(a, packet(0, 44)).dropped, 'size')
  assert.equal(w.core.audio(a, packet(0, 4097)).dropped, 'size')
  assert.equal(w.core.audio(a, 'text').dropped, 'size')
  assert.equal(w.core.audio(a, packet(0, 45)).dropped, null, '45 bytes (27 + 18) is the smallest packet')
  assert.equal(w.core.audio(a, packet(0, 4096)).dropped, null)
})

test('audio is limited to 8 packets a second per speaker', async () => {
  const { w, a } = await room('B')
  let passed = 0
  for (let i = 0; i < 20; i += 1) if (w.core.audio(a, packet(0)).dropped === null) passed += 1
  assert.equal(passed, 8)
  w.tick(1000)
  assert.equal(w.core.audio(a, packet(0)).dropped, null)
})

test('the moment a slot is revoked, the very next packet is dropped', async () => {
  const { w, a, B } = await room('B')
  await w.say(a, { t: 'set-limit', maxSpeakers: 3 })
  await w.say(a, { t: 'grant', tag: tagOf('B') })
  const id = B.senderId
  assert.equal(w.core.audio(B, packet(id)).dropped, null)
  await w.say(a, { t: 'revoke', tag: tagOf('B') })
  assert.equal(w.core.audio(B, packet(id)).dropped, 'not-speaker')
})

// ---- time ------------------------------------------------------------------------------------------------------------------

test('when the last admin leaves, the meeting ends after 60 seconds with reason no-admin', async () => {
  const { w, a, B } = await room('B')
  await w.closeSocket(a)
  assert.equal((await w.core.meeting()).adminGoneAt, T0)
  assert.equal(await w.core.nextAlarmAt(), T0 + ADMIN_ABSENT_MS)
  w.tick(ADMIN_ABSENT_MS - 1)
  await w.say(B, { t: 'hb' })
  assert.deepEqual((await w.alarm()).close, [])
  w.tick(1)
  const fx = await w.alarm()
  assert.deepEqual(fx.close.map((c) => [c.id, c.code]), [[B.id, CLOSE.normal]])
  assert.deepEqual(w.take(B).slice(-1), [{ t: 'ended', reason: 'no-admin' }])
  assert.equal(await w.core.meeting(), null)
})

test('an admin who comes back in time clears the countdown; the next absence starts a new one', async () => {
  const w = await makeWorld()
  await w.addMember('A', { admin: true })
  await w.addMember('B')
  const a = await w.start('A')
  const b = await w.join('B')
  w.take(a)
  w.take(b)
  await w.closeSocket(a)
  w.tick(50_000)
  await w.say(b, { t: 'hb' })
  const a2 = await w.join('A')
  assert.equal((await w.core.meeting()).adminGoneAt, null)
  w.tick(ADMIN_ABSENT_MS)
  await w.say(a2, { t: 'hb' })
  await w.say(b, { t: 'hb' })
  assert.deepEqual((await w.alarm()).close, [])
  assert.ok(await w.core.meeting())

  await w.closeSocket(a2)
  w.take(b)
  w.tick(ADMIN_ABSENT_MS)
  await w.say(b, { t: 'hb' })
  await w.alarm()
  // `b` said hb just before the alarm, and the server answered it.
  assert.deepEqual(w.take(b), [{ t: 'hb-ack' }, { t: 'ended', reason: 'no-admin' }])
})

test('a meeting ends after four hours', async () => {
  const { w, a, B } = await room('B')
  w.tick(MAX_MEETING_MS - 1)
  await w.say(a, { t: 'hb' })
  await w.say(B, { t: 'hb' })
  assert.deepEqual((await w.alarm()).close, [])
  w.tick(1)
  const fx = await w.alarm()
  assert.equal(fx.close.length, 2)
  assert.deepEqual(w.take(B).slice(-1), [{ t: 'ended', reason: 'timeout' }])
  assert.equal(await w.core.meeting(), null)
})

test('a connection that has been quiet for 60 seconds is closed; a heartbeat keeps it', async () => {
  const { w, a, B } = await room('B')
  w.tick(IDLE_MS - 1)
  await w.say(a, { t: 'hb' })
  w.tick(1)
  const fx = await w.alarm()
  assert.deepEqual(fx.close.map((c) => [c.id, c.code]), [[B.id, CLOSE.idle]])
  assert.deepEqual(deltas(w.take(a), 'leave'), [{ op: 'leave', tag: tagOf('B') }])
})

test('nextAlarmAt is the earliest deadline, and null with nothing to wait for', async () => {
  const w = await makeWorld()
  assert.equal(await w.core.nextAlarmAt(), null)
  await w.addMember('A', { admin: true })
  const a = await w.start('A')
  assert.equal(await w.core.nextAlarmAt(), T0 + IDLE_MS)
  void a
})

// ---- hibernation -------------------------------------------------------------------------------------------------------------

test('a restarted core carries on from the store and the connections; sender ids do not collide', async () => {
  const { w, a, B, C } = await room('BC')
  await w.say(a, { t: 'set-limit', maxSpeakers: 3 })
  await w.say(a, { t: 'grant', tag: tagOf('B') })
  const before = [a.senderId, B.senderId]
  w.restart()
  w.take(a)
  w.take(B)
  w.take(C)
  await w.say(a, { t: 'grant', tag: tagOf('C') })
  assert.ok(C.senderId > Math.max(...before), 'after a restart the ids continue after the reserved block')
  assert.ok(C.senderId >= SENDER_BLOCK)
  assert.ok((await w.core.meeting()).senderCeil >= SENDER_BLOCK * 2)
  assert.deepEqual(w.take(C), [{ t: 'granted', senderId: C.senderId }])
  await w.say(a, { t: 'end' })
  assert.equal(w.rec.meeting, null)
})

test('grants do not cost a write each: one block of ids is one write', async () => {
  const letters = 'BCDEFGH'
  const { w, a, ...people } = await room(letters)
  await w.say(a, { t: 'set-limit', maxSpeakers: 4 })
  const before = w.rec.writes
  for (let i = 0; i < 3; i += 1) {
    await w.say(a, { t: 'grant', tag: tagOf(letters[i]) })
    await w.say(a, { t: 'revoke', tag: tagOf(letters[i]) })
  }
  assert.equal(w.rec.writes, before, 'six slot changes, no storage write')
  void people
})

// ---- rate, recheck, faults --------------------------------------------------------------------------------------------------------

test('control messages are limited to a burst of ten; the refusal is said at most once a second', async () => {
  const { w, B } = await room('B')
  // `hello` and `join` already took two of the ten.
  for (let i = 0; i < 8; i += 1) await w.say(B, { t: 'hb' })
  assert.deepEqual(denied(w.take(B)), [])
  await w.say(B, { t: 'hb' })
  await w.say(B, { t: 'hb' })
  await w.say(B, { t: 'hb' })
  assert.deepEqual(denied(w.take(B)), ['rate'])
  assert.equal(w.core.stats.rate, 3)
  w.tick(1000)
  await w.say(B, { t: 'hb' })
  assert.deepEqual(denied(w.take(B)), [])
})

test('a message that is not a client message is bad-msg, and does not hang up an admitted member', async () => {
  const { w, B } = await room('B')
  await w.say(B, 'not json')
  assert.deepEqual(denied(w.take(B)), ['bad-msg'])
  assert.equal(B.stage, 'joined')
  assert.equal(w.core.stats.badMsg, 1)
})

test('every five minutes a member is looked up again: a revoked one is dropped on the next message', async () => {
  const { w, a, B } = await room('B')
  w.members.get(tagOf('B')).revoked = true
  await w.say(B, { t: 'hb' })
  assert.deepEqual(denied(w.take(B)), [], 'not yet: checked less than five minutes ago')
  w.tick(RECHECK_MS)
  await w.say(a, { t: 'hb' })
  await w.say(B, { t: 'hb' })
  assert.deepEqual(denied(w.take(B)), ['no-member'])
  assert.equal(B.stage, 'gone')
  assert.deepEqual(deltas(w.take(a), 'leave'), [{ op: 'leave', tag: tagOf('B') }])
})

test('when the group cannot be asked, admission closes with retry, an admin action says busy, and a member stays', async () => {
  const w = await makeWorld()
  await w.addMember('A', { admin: true })
  await w.addMember('B')
  const a = await w.start('A')
  const b = await w.join('B')
  w.take(a)
  w.take(b)
  w.w.lookupFails = true
  await w.say(a, { t: 'mute-all' })
  assert.deepEqual(denied(w.take(a)), ['busy'])
  w.tick(RECHECK_MS)
  await w.say(b, { t: 'hb' })
  assert.equal(b.stage, 'joined')
  const c = await w.connect()
  const chal = w.take(c)[0]
  const sig = await sign(w.members.get(tagOf('B')).priv, voiceProofBytes(GID, tagOf('B'), chal.nonce))
  await w.say(c, { t: 'hello', tag: tagOf('B'), sig })
  assert.equal(w.closed.get(c.id).code, CLOSE.retry)
  assert.equal(w.core.stats.lookupFail, 3)
})

test('two admins racing for the last slot: exactly one wins, whatever the timing', async () => {
  const w = await makeWorld()
  await w.addMember('A', { admin: true })
  await w.addMember('B', { admin: true })
  await w.addMember('X')
  await w.addMember('Y')
  const a = await w.start('A', 2)
  const b = await w.join('B')
  const x = await w.join('X')
  const y = await w.join('Y')
  for (const c of [a, b, x, y]) w.take(c)
  w.w.delayMs = 5
  await Promise.all([w.say(a, { t: 'grant', tag: tagOf('X') }), w.say(b, { t: 'grant', tag: tagOf('Y') })])
  assert.equal([x, y].filter((c) => c.speaker).length, 1)
  assert.equal(denied(w.take(a)).length + denied(w.take(b)).length, 1)
  const ids = [a, b, x, y].filter((c) => c.speaker).map((c) => c.senderId)
  assert.equal(new Set(ids).size, ids.length, 'sender ids are unique')
})

test('a store that returns something that is not a meeting is treated as no meeting', async () => {
  const w = await makeWorld()
  w.rec.meeting = { v: 1, meetingId: 'short', startedBy: 5 }
  await w.addMember('B')
  const b = await w.login('B')
  await w.say(b, { t: 'join', meetingId: MID })
  assert.deepEqual(denied(w.take(b)), ['no-meeting'])
})

// ---- a long random run -----------------------------------------------------------------------------------------------------------

const rng = (seed) => {
  let s = seed >>> 0
  return () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0
    return s / 2 ** 32
  }
}

test('random control traffic from six people never breaks the rules', async () => {
  for (const seed of [1, 7, 42, 2026]) {
    const w = await makeWorld({ verify: async () => true })
    const letters = 'ABCDEF'
    for (const c of letters) await w.addMember(c, { admin: c === 'A' || c === 'B', owner: c === 'A' })
    const rand = rng(seed)
    const pick = (list) => list[Math.floor(rand() * list.length)]
    const seen = new Set()
    const live = new Map()
    const loginAs = async (c) => {
      const conn = await w.connect()
      w.take(conn)
      await w.say(conn, { t: 'hello', tag: tagOf(c), sig: 'S'.repeat(86) })
      live.set(c, conn)
      return conn
    }
    for (const c of letters) await loginAs(c)
    await w.say(live.get('A'), { t: 'start', meetingId: MID, maxSpeakers: 2 })
    let ended = false

    for (let step = 0; step < 1500; step += 1) {
      w.tick(Math.floor(rand() * 900))
      const c = pick([...letters])
      let conn = live.get(c)
      const roll = rand()
      if (conn === undefined || conn.stage === 'gone') {
        if (roll < 0.6) conn = await loginAs(c)
        else continue
      }
      const other = tagOf(pick([...letters]))
      const msgs = [
        { t: 'join', meetingId: MID }, { t: 'hand-up' }, { t: 'hand-down' }, { t: 'release' }, { t: 'hb' },
        { t: 'grant', tag: other }, { t: 'revoke', tag: other }, { t: 'mute-all' },
        { t: 'set-limit', maxSpeakers: 1 + Math.floor(rand() * 4) }, { t: 'kick', tag: other },
      ]
      if (roll < 0.04) await w.closeSocket(conn)
      else if (roll < 0.06 && !ended) { await w.say(conn, { t: 'end' }); ended = conn.stage === 'gone' || (await w.core.meeting()) === null }
      else await w.say(conn, pick(msgs))
      if (step % 50 === 0) await w.alarm()

      const joined = [...w.conns.values()].filter((p) => p.stage === 'joined')
      const tags = joined.map((p) => p.tag)
      assert.equal(new Set(tags).size, tags.length, `seed ${seed} step ${step}: a tag is in the meeting twice`)
      const ids = []
      for (const p of joined) {
        if (p.speaker) {
          assert.ok(Number.isInteger(p.senderId), 'a speaker has a sender id')
          assert.equal(p.hand, false, 'a speaker has no raised hand')
          ids.push(p.senderId)
        } else {
          assert.equal(p.senderId, null, 'someone who does not speak holds no sender id')
        }
      }
      assert.equal(new Set(ids).size, ids.length, `seed ${seed} step ${step}: two speakers share a sender id`)
      for (const p of joined) {
        if (p.speaker && !seen.has(`${p.tag}:${p.senderId}`)) {
          for (const key of seen) {
            const [, id] = key.split(':')
            assert.notEqual(Number(id), p.senderId, `seed ${seed} step ${step}: sender id ${p.senderId} was handed out twice`)
          }
          seen.add(`${p.tag}:${p.senderId}`)
        }
      }
      assert.ok(joined.filter((p) => p.hand).length <= MAX_HANDS)
      if (ended) {
        for (const p of w.conns.values()) assert.equal(p.stage, 'gone', 'nobody stays after the meeting ended')
        break
      }
    }
  }
})
