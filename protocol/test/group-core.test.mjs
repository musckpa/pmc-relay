import { test } from 'node:test'
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { b64u } from '../crypto.js'
import * as guard from '../guard.js'
import { GroupCore, GroupStore, effectiveGroupMaxMembers, ownerTagFor } from '../group.js'

const GID = 'G'.repeat(22)
const TAG_O = 'O'.repeat(22)
const TAG_M = 'M'.repeat(22)
const TAG_B = 'B'.repeat(22)
const NOW_MS = 1_000_000
const te = new TextEncoder()

const makeDb = () => {
  const db = new DatabaseSync(':memory:')
  const sql = { all: (q, ...p) => db.prepare(q).all(...p).map((r) => ({ ...r })) }
  return { db, sql }
}

const genP256 = async () => {
  const k = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'],
  )
  return {
    priv: k.privateKey,
    pub: b64u.enc(new Uint8Array(await crypto.subtle.exportKey('raw', k.publicKey))),
  }
}

const sign = async (priv, bytes) => b64u.enc(new Uint8Array(
  await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, priv, bytes),
))

const nonce = () => b64u.enc(crypto.getRandomValues(new Uint8Array(18)))

const mkTicket = async (admin, over = {}) => {
  const t = {
    v: 1, gid: GID, tag: TAG_M, role: 'member',
    exp: Math.floor(NOW_MS / 1000) + 600, nonce: nonce(),
    adminPub: admin.pub, ...over,
  }
  t.sig = await sign(admin.priv, guard.ticketBytes(t))
  return t
}

const harness = async (env = { GROUP_MAX_MEMBERS: 10 }, existingSql = null) => {
  const { sql } = existingSql === null ? makeDb() : { sql: existingSql }
  let clock = NOW_MS
  const store = new GroupStore({ sql, gid: GID, now: () => clock })
  const owner = await genP256()
  const ownerTag = await ownerTagFor(owner.pub)
  store.create({ ownerPub: owner.pub, ownerTag })

  const conns = new Map()
  const out = []
  const core = new GroupCore({
    store,
    now: () => clock,
    env,
    send: (conn, frame) => out.push({ cid: conn.cid, frame }),
    broadcast: (frame) => {
      for (const c of conns.values()) if (c.authed) out.push({ cid: c.cid, frame })
    },
    sendAdmins: (frame) => {
      for (const c of conns.values()) {
        if (c.authed && store.isAdmin(c.memberPub)) out.push({ cid: c.cid, frame })
      }
    },
    sendTag: (tag, frame) => {
      for (const c of conns.values()) if (c.tag === tag) out.push({ cid: c.cid, frame })
    },
    replaceTag: (tag, keep) => {
      for (const c of conns.values()) if (c !== keep && c.tag === tag) c.closed = 'replaced'
    },
    closeTag: (tag, code, reason) => {
      for (const c of conns.values()) if (c.tag === tag) c.closed = reason
    },
    closeAll: (code, reason) => {
      for (const c of conns.values()) c.closed = reason
    },
  })

  const connect = (cid) => {
    const c = { cid, authed: false, tag: null, memberPub: null }
    conns.set(cid, c)
    core.start(c)
    return c
  }

  const chalOf = (cid) => out.filter((o) => o.cid === cid && o.frame.t === 'chal').at(-1).frame.nonce

  const auth = async (c, ticket, key, tag = ticket.tag) => {
    const chal = chalOf(c.cid)
    const msg = te.encode(['pmc/v1/group-auth', GID, tag, chal].join('|'))
    const sig = await sign(key.priv, msg)
    await core.message(c, JSON.stringify({ t: 'auth', ticket, memberPub: key.pub, sig }))
    return out.filter((o) => o.cid === c.cid).at(-1)?.frame
  }

  /**
   * Member-mode reconnect: no ticket, just the bound tag and a fresh challenge
   * proof. This is the long-lived path a member uses after the invite expires.
   */
  const reconnect = async (c, tag, key) => {
    const chal = chalOf(c.cid)
    const msg = te.encode(['pmc/v1/group-auth', GID, tag, chal].join('|'))
    const sig = await sign(key.priv, msg)
    await core.message(c, JSON.stringify({ t: 'auth', tag, memberPub: key.pub, sig }))
    const mine = out.filter((o) => o.cid === c.cid)
    return mine.filter((o) => o.frame.t === 'hello').at(-1)?.frame ?? mine.at(-1)?.frame
  }

  const send = async (c, frame) => {
    await core.message(c, JSON.stringify(frame))
    return out.filter((o) => o.cid === c.cid).at(-1)?.frame
  }

  const adminAction = async (key, seq, action, args) => {
    const a = { gid: GID, seq, action, args, adminPub: key.pub }
    a.sig = await sign(key.priv, guard.adminActionBytes(a))
    return core.admin(a)
  }

  const clear = () => { out.length = 0 }
  return {
    core, store, sql, owner, ownerTag, conns, out, clockAt: () => clock,
    setClock: (n) => { clock = n }, connect, auth, reconnect, send, adminAction, clear, mkTicket,
  }
}

test('auth sends a hello without leaking members or the admin set', async () => {
  const h = await harness()
  const c = h.connect('o')
  const ticket = await mkTicket(h.owner, { tag: h.ownerTag, memberPub: h.owner.pub })
  const hello = await h.auth(c, ticket, h.owner)
  assert.equal(hello.t, 'hello')
  assert.equal(hello.epoch_hint, 0)
  assert.equal(hello.seq_head, 0)
  assert.equal(hello.admin_seq, 0)
  assert.equal(hello.welcome_pending, false)
  assert.equal('members' in hello, false)
  assert.equal('admins' in hello, false)
})

test('the owner can reconnect without a ticket immediately after create', async () => {
  const h = await harness()
  const c = h.connect('o')
  // `create` must leave a tag binding behind: the customer client opens the
  // group with no invite ticket, exactly like a returning member.
  const hello = await h.reconnect(c, h.ownerTag, h.owner)
  assert.equal(hello.t, 'hello')
  assert.equal(h.store.tagBinding(h.ownerTag).role, 'admin')
  assert.equal(h.store.tagBinding(h.ownerTag).revoked, false)
})

test('a member appends and everyone sees the echo; duplicate ids do not grow the log', async () => {
  const h = await harness()
  const ownerC = h.connect('o')
  await h.auth(ownerC, await mkTicket(h.owner, { tag: h.ownerTag, memberPub: h.owner.pub }), h.owner)
  const member = await genP256()
  const memC = h.connect('m')
  await h.auth(memC, await mkTicket(h.owner, { tag: TAG_M, memberPub: member.pub }), member)
  h.clear()

  const frame = { t: 'm', id: '1'.repeat(16), epoch: 0, kind: 'app', ct: 'AQIDBA' }
  await h.send(memC, frame)
  const echoes = h.out.filter((o) => o.frame.t === 'm')
  assert.equal(echoes.length, 2)               // sender + owner
  assert.equal(echoes[0].frame.seq, 1)
  assert.equal(h.store.head().seqHead, 1)

  await h.send(memC, frame)
  assert.equal(h.store.head().seqHead, 1)      // deduped by id
})

test('a non-admin commit is rejected without advancing the epoch', async () => {
  const h = await harness()
  const ownerC = h.connect('o')
  await h.auth(ownerC, await mkTicket(h.owner, { tag: h.ownerTag, memberPub: h.owner.pub }), h.owner)
  const member = await genP256()
  const memC = h.connect('m')
  await h.auth(memC, await mkTicket(h.owner, { tag: TAG_M, memberPub: member.pub }), member)
  h.clear()

  const err = await h.send(memC, {
    t: 'm', id: '2'.repeat(16), epoch: 0, kind: 'commit', ct: 'AQIDBA',
  })
  assert.equal(err.t, 'err')
  assert.equal(err.code, 'not-admin')
  assert.equal(h.store.head().seqHead, 0)
  assert.equal(h.store.meta().currentEpoch, 0)
})

test('an admin commit at the current epoch appends and advances exactly once', async () => {
  const h = await harness()
  const ownerC = h.connect('o')
  await h.auth(ownerC, await mkTicket(h.owner, { tag: h.ownerTag, memberPub: h.owner.pub }), h.owner)
  h.clear()

  const frame = { t: 'm', id: '3'.repeat(16), epoch: 0, kind: 'commit', ct: 'AQIDBA' }
  await h.send(ownerC, frame)
  assert.equal(h.store.meta().currentEpoch, 1)
  assert.equal(h.store.head().seqHead, 1)

  const stale = await h.send(ownerC, { ...frame, id: '4'.repeat(16) })
  assert.equal(stale.code, 'epoch-conflict')
  assert.equal(h.store.meta().currentEpoch, 1)

  const gap = await h.send(ownerC, { ...frame, id: '5'.repeat(16), epoch: 5 })
  assert.equal(gap.code, 'epoch-gap')
})

test('sync replays the chain and ack advances the cursor', async () => {
  const h = await harness()
  const ownerC = h.connect('o')
  await h.auth(ownerC, await mkTicket(h.owner, { tag: h.ownerTag, memberPub: h.owner.pub }), h.owner)
  for (let i = 1; i <= 3; i += 1) {
    await h.send(ownerC, {
      t: 'm', id: String(i).repeat(16).slice(0, 16), epoch: 0, kind: 'app', ct: 'AQIDBA',
    })
  }
  h.clear()
  await h.send(ownerC, { t: 'sync', after: 0 })
  const msgs = h.out.filter((o) => o.frame.t === 'm')
  assert.deepEqual(msgs.map((m) => m.frame.seq), [1, 2, 3])
  await h.send(ownerC, { t: 'ack', seq: 3 })
  assert.equal(h.store.cursor(h.ownerTag), 3)
})

test('key packages are one per tag, idempotent for admins, and consumed by welcome', async () => {
  const h = await harness()
  const ownerC = h.connect('o')
  await h.auth(ownerC, await mkTicket(h.owner, { tag: h.ownerTag, memberPub: h.owner.pub }), h.owner)
  const member = await genP256()
  const memC = h.connect('m')
  await h.auth(memC, await mkTicket(h.owner, { tag: TAG_M, memberPub: member.pub }), member)
  h.clear()

  const ok = await h.send(memC, { t: 'kp', ct: 'KP1' })
  assert.equal(ok.t, 'kp-ok')
  assert.ok(h.out.some((o) => o.cid === 'o' && o.frame.t === 'kp-ready'))
  assert.equal(typeof (await h.send(memC, { t: 'kp-list' })).code, 'string') // not admin

  await h.send(ownerC, { t: 'kp-list' })
  const list = h.out.filter((o) => o.cid === 'o' && o.frame.t === 'kp-list').at(-1).frame
  assert.equal(list.items.length, 1)
  assert.equal(list.items[0].envelope, 'KP1')

  h.clear()
  // The welcome anchors the joiner to a real commit already in the log.
  await h.send(ownerC, { t: 'm', id: '2'.repeat(16), epoch: 0, kind: 'commit', ct: 'AQIDBA' })
  await h.send(ownerC, { t: 'welcome', tag: TAG_M, ct: 'WELCOME', kpId: list.items[0].kpId, commitSeq: 1 })
  assert.ok(h.out.some((o) => o.cid === 'm' && o.frame.t === 'welcome'))
  assert.equal(h.store.getKp(TAG_M), null)
  assert.ok(h.store.getWelcome(TAG_M))
  await h.send(memC, { t: 'welcome-ack' })
  assert.equal(h.store.getWelcome(TAG_M), null)
})

test('slow mode is enforced per tag and can be lifted by an admin action', async () => {
  const h = await harness()
  const ownerC = h.connect('o')
  await h.auth(ownerC, await mkTicket(h.owner, { tag: h.ownerTag, memberPub: h.owner.pub }), h.owner)
  const member = await genP256()
  const memC = h.connect('m')
  await h.auth(memC, await mkTicket(h.owner, { tag: TAG_M, memberPub: member.pub }), member)
  h.clear()

  assert.equal((await h.adminAction(h.owner, 1, 'setSlowMode', { ms: 5_000 })).status, 200)
  await h.send(memC, { t: 'm', id: '6'.repeat(16), epoch: 0, kind: 'app', ct: 'AQIDBA' })
  assert.equal((await h.send(memC, { t: 'm', id: '7'.repeat(16), epoch: 0, kind: 'app', ct: 'AQIDBA' })).code, 'slow')
  h.setClock(NOW_MS + 5_001)
  await h.send(memC, { t: 'm', id: '8'.repeat(16), epoch: 0, kind: 'app', ct: 'AQIDBA' })
  assert.equal(h.store.head().seqHead, 2)
})

test('a bound member reconnects without a ticket after the invite expires', async () => {
  const h = await harness()
  const ownerC = h.connect('o')
  await h.auth(ownerC, await mkTicket(h.owner, { tag: h.ownerTag, memberPub: h.owner.pub }), h.owner)
  const member = await genP256()
  const ticket = await mkTicket(h.owner, { tag: TAG_M, memberPub: member.pub })
  const memC = h.connect('m')
  await h.auth(memC, ticket, member)

  // Move past the ticket expiry. The tag binding remains; the proof is fresh.
  h.setClock(NOW_MS + 24 * 3600 * 1000)
  h.clear()
  const again = h.connect('m2')
  const hello = await h.reconnect(again, TAG_M, member)
  assert.equal(hello.t, 'hello')
  assert.equal(again.authed, true)
  assert.equal(again.tag, TAG_M)

  // A different key cannot borrow a bound tag.
  const thief = await genP256()
  const bad = h.connect('m3')
  const err = await h.reconnect(bad, TAG_M, thief)
  assert.equal(err.code, 'tag-bound')
  assert.equal(bad.authed, false)

  // An unbound tag cannot use the ticketless path at all.
  const stranger = await genP256()
  const unknown = h.connect('m4')
  const err2 = await h.reconnect(unknown, TAG_B, stranger)
  assert.equal(err2.code, 'unregistered')
})

test('a revoked tag cannot reconnect even with a valid proof', async () => {
  const h = await harness()
  const ownerC = h.connect('o')
  await h.auth(ownerC, await mkTicket(h.owner, { tag: h.ownerTag, memberPub: h.owner.pub }), h.owner)
  const member = await genP256()
  await h.auth(h.connect('m'), await mkTicket(h.owner, { tag: TAG_M, memberPub: member.pub }), member)
  assert.equal((await h.adminAction(h.owner, 1, 'revoke', { tag: TAG_M })).status, 200)

  const err = await h.reconnect(h.connect('m2'), TAG_M, member)
  assert.equal(err.code, 'revoked')
})

test('the welcome anchors the joiner to the commit hash', async () => {
  const h = await harness()
  const ownerC = h.connect('o')
  await h.auth(ownerC, await mkTicket(h.owner, { tag: h.ownerTag, memberPub: h.owner.pub }), h.owner)
  const member = await genP256()
  const memC = h.connect('m')
  await h.auth(memC, await mkTicket(h.owner, { tag: TAG_M, memberPub: member.pub }), member)

  // A commit must exist before it can be referenced.
  assert.equal((await h.send(ownerC, {
    t: 'welcome', tag: TAG_M, ct: 'V0VM', kpId: 1, commitSeq: 1,
  })).code, 'welcome-missing')

  await h.send(ownerC, { t: 'm', id: '3'.repeat(16), epoch: 0, kind: 'commit', ct: 'AQIDBA' })
  const commit = h.store.logEntryAt(1)
  h.clear()
  const stored = await h.send(ownerC, { t: 'welcome', tag: TAG_M, ct: 'V0VM', kpId: 1, commitSeq: 1 })
  assert.equal(stored.t, 'welcome-stored')
  const pushed = h.out.find((o) => o.cid === 'm' && o.frame.t === 'welcome')?.frame
  assert.equal(pushed.commitH, commit.h)

  // A later auth with a pending welcome pushes the same anchor.
  const re = h.connect('m2')
  const hello = await h.reconnect(re, TAG_M, member)
  assert.equal(hello.welcome_pending, true)
  const again = h.out.filter((o) => o.cid === 'm2' && o.frame.t === 'welcome').at(-1)?.frame
  assert.equal(again.commitH, commit.h)
})

test('revoke closes the tag and blocks the old ticket', async () => {
  const h = await harness()
  const ownerC = h.connect('o')
  await h.auth(ownerC, await mkTicket(h.owner, { tag: h.ownerTag, memberPub: h.owner.pub }), h.owner)
  const member = await genP256()
  const ticket = await mkTicket(h.owner, { tag: TAG_M, memberPub: member.pub })
  const memC = h.connect('m')
  await h.auth(memC, ticket, member)
  h.clear()

  assert.equal((await h.adminAction(h.owner, 1, 'revoke', { tag: TAG_M })).status, 200)
  assert.equal(memC.closed, 'revoked')
  const again = h.connect('m2')
  const err = await h.auth(again, ticket, member)
  assert.equal(err.code, 'revoked')
})

test('admin actions are idempotent by (seq, hash) and reject a different hash', async () => {
  const h = await harness()
  const ownerC = h.connect('o')
  await h.auth(ownerC, await mkTicket(h.owner, { tag: h.ownerTag, memberPub: h.owner.pub }), h.owner)

  assert.equal((await h.adminAction(h.owner, 1, 'setSlowMode', { ms: 100 })).status, 200)
  const retry = await h.adminAction(h.owner, 1, 'setSlowMode', { ms: 100 })
  assert.deepEqual(retry.body, { ok: true, seq: 1, deduped: true })
  const conflict = await h.adminAction(h.owner, 1, 'setSlowMode', { ms: 200 })
  assert.equal(conflict.status, 409)
  assert.equal(conflict.body.error, 'replay')
})

test('only the owner can setAdmins, transfer or delete', async () => {
  const h = await harness()
  const ownerC = h.connect('o')
  await h.auth(ownerC, await mkTicket(h.owner, { tag: h.ownerTag, memberPub: h.owner.pub }), h.owner)
  const admin = await genP256()
  const adminC = h.connect('a')
  await h.auth(adminC, await mkTicket(h.owner, { tag: TAG_B, memberPub: admin.pub, role: 'admin' }), admin)

  assert.equal(h.store.isAdmin(admin.pub), true)
  for (const action of ['setAdmins', 'transfer', 'delete']) {
    const args = action === 'setAdmins' ? { admins: [] }
      : action === 'transfer' ? { nextOwnerTag: TAG_B, nextOwnerPub: admin.pub } : {}
    // CH-GN-03: admin seq must advance by exactly 1 (first action => seq 1).
    const r = await h.adminAction(admin, 1, action, args)
    assert.equal(r.status, 403)
    assert.equal(r.body.error, 'owner-only')
  }
})

test('transfer moves the owner and keeps the old owner as an admin', async () => {
  const h = await harness()
  const ownerC = h.connect('o')
  await h.auth(ownerC, await mkTicket(h.owner, { tag: h.ownerTag, memberPub: h.owner.pub }), h.owner)
  const next = await genP256()
  const nextC = h.connect('n')
  await h.auth(nextC, await mkTicket(h.owner, { tag: TAG_B, memberPub: next.pub }), next)

  const r = await h.adminAction(h.owner, 1, 'transfer', {
    nextOwnerTag: TAG_B, nextOwnerPub: next.pub,
  })
  assert.equal(r.status, 200)
  assert.equal(h.store.meta().ownerPub, next.pub)
  assert.equal(h.store.meta().ownerTag, TAG_B)
  assert.equal(h.store.isAdmin(h.owner.pub), true)
  assert.equal(h.store.isAdmin(next.pub), true)
})

test('delete wipes the log and closes every connection', async () => {
  const h = await harness()
  const ownerC = h.connect('o')
  await h.auth(ownerC, await mkTicket(h.owner, { tag: h.ownerTag, memberPub: h.owner.pub }), h.owner)
  await h.send(ownerC, { t: 'm', id: '9'.repeat(16), epoch: 0, kind: 'app', ct: 'AQIDBA' })
  assert.equal(h.store.head().seqHead, 1)

  h.store.setSlow(60_000)
  h.store.markSent(h.ownerTag)
  assert.equal(h.store.slowOk(h.ownerTag), false)
  const member = await genP256()
  const memC = h.connect('m')
  await h.auth(memC, await mkTicket(h.owner, { tag: TAG_B, memberPub: member.pub }), member)
  await h.send(memC, { t: 'kp', ct: 'KP1' })
  assert.equal(h.store.listKp().length, 1)

  assert.equal((await h.adminAction(h.owner, 1, 'delete', {})).status, 200)
  assert.equal(ownerC.closed, 'deleted')
  assert.equal(h.store.meta().deleted, true)
  assert.equal(h.store.head().seqHead, 0)
  // Delete wipes every per-group table, including admin/tag/KP/slow rows.
  assert.equal(h.store.adminSet().size, 0)
  assert.equal(h.store.tagBinding(h.ownerTag), null)
  assert.equal(h.store.listKp().length, 0)
  assert.equal(h.store.slowOk(h.ownerTag), true)
  assert.equal(await h.core.admin({ gid: GID, seq: 2, action: 'delete', args: {}, adminPub: h.owner.pub, sig: 'A'.repeat(86) })
    .then((r) => r.status), 410)
})

test('a ticket longer than seven days is rejected', async () => {
  const h = await harness()
  const ownerC = h.connect('o')
  await h.auth(ownerC, await mkTicket(h.owner, { tag: h.ownerTag, memberPub: h.owner.pub }), h.owner)
  const member = await genP256()
  const ticket = await mkTicket(h.owner, {
    tag: TAG_B, memberPub: member.pub,
    exp: Math.floor(NOW_MS / 1000) + 8 * 24 * 3600,
  })
  const c = h.connect('m')
  assert.equal((await h.auth(c, ticket, member)).code, 'exp-too-long')
})

test('a link ticket binds its tag on first use and cannot be reused by another key', async () => {
  const h = await harness()
  const ownerC = h.connect('o')
  await h.auth(ownerC, await mkTicket(h.owner, { tag: h.ownerTag, memberPub: h.owner.pub }), h.owner)
  const first = await genP256()
  const ticket = await mkTicket(h.owner, { tag: TAG_B, memberPub: undefined })
  const c1 = h.connect('l1')
  await h.auth(c1, ticket, first)
  assert.equal(h.store.tagBinding(TAG_B).memberPub, first.pub)

  // The same member key may reconnect with the same ticket: the tag binding
  // is the single-use record, and the challenge proof shows it still holds it.
  const c1b = h.connect('l1b')
  const hello = await h.auth(c1b, ticket, first)
  assert.equal(hello.t, 'hello')
  assert.equal(c1.closed, 'replaced')

  const second = await genP256()
  const c2 = h.connect('l2')
  const err = await h.auth(c2, ticket, second)
  assert.equal(err.code, 'ticket-used')
})

test('effective group membership cap is bounded to 20–100', () => {
  assert.equal(effectiveGroupMaxMembers({}), 20)
  assert.equal(effectiveGroupMaxMembers({ GROUP_MAX_MEMBERS: '3' }), 20)
  assert.equal(effectiveGroupMaxMembers({ GROUP_MAX_MEMBERS: '60' }), 50) // tier floor (opt-6.1)
  assert.equal(effectiveGroupMaxMembers({ GROUP_MAX_MEMBERS: '50' }), 50)
  assert.equal(effectiveGroupMaxMembers({ GROUP_MAX_MEMBERS: '100' }), 100)
  assert.equal(effectiveGroupMaxMembers({ GROUP_MAX_MEMBERS: '500' }), 100)
  assert.equal(effectiveGroupMaxMembers({ GROUP_MAX_MEMBERS: 'nope' }), 20)
})

test('floors membership at 20 when GROUP_MAX_MEMBERS is smaller', async () => {
  const h = await harness({ GROUP_MAX_MEMBERS: 10 })
  // store.create() already binds the owner tag, so 19 new members reach 20.
  for (let i = 0; i < 19; i += 1) {
    const key = await genP256()
    const tag = b64u.enc(crypto.getRandomValues(new Uint8Array(16)))
    const c = h.connect(`m${i}`)
    const hello = await h.auth(c, await mkTicket(h.owner, { tag, memberPub: key.pub }), key)
    assert.equal(hello.t, 'hello')
  }
  assert.equal(h.store.memberCount(), 20)

  const extra = await genP256()
  const extraTag = b64u.enc(crypto.getRandomValues(new Uint8Array(16)))
  const extraC = h.connect('overflow')
  const err = await h.auth(
    extraC,
    await mkTicket(h.owner, { tag: extraTag, memberPub: extra.pub }),
    extra,
  )
  assert.equal(err.t, 'err')
  assert.equal(err.code, 'full')
  assert.equal(h.store.memberCount(), 20)
})

// ---- GRP-01: admin rights are bound to a live (unrevoked) tag ----

const TAG_C = 'C'.repeat(22)

const withAdmin = async () => {
  const h = await harness()
  const ownerC = h.connect('o')
  await h.auth(ownerC, await mkTicket(h.owner, { tag: h.ownerTag, memberPub: h.owner.pub }), h.owner)
  const admin = await genP256()
  const adminC = h.connect('a')
  const hello = await h.auth(
    adminC, await mkTicket(h.owner, { tag: TAG_B, memberPub: admin.pub, role: 'admin' }), admin,
  )
  assert.equal(hello.t, 'hello')
  assert.equal(h.store.isAdmin(admin.pub), true)
  return { h, admin, adminC }
}

test('GRP-01: a kicked admin can no longer sign admin actions or tickets', async () => {
  const { h, admin, adminC } = await withAdmin()
  assert.equal((await h.adminAction(h.owner, 1, 'revoke', { tag: TAG_B })).status, 200)
  assert.equal(adminC.closed, 'revoked')
  assert.equal(h.store.isAdmin(admin.pub), false)
  assert.equal(h.store.adminSet().has(admin.pub), false)
  // The owner keeps its rights.
  assert.equal(h.store.isAdmin(h.owner.pub), true)

  // Admin action signed with the kicked admin's device key.
  for (const [action, args] of [
    ['revoke', { tag: h.ownerTag }],
    ['setSlowMode', { ms: 60_000 }],
  ]) {
    const r = await h.adminAction(admin, 2, action, args)
    assert.equal(r.status, 403)
    assert.equal(r.body.error, 'not-admin')
  }
  assert.equal(h.store.isRevoked(h.ownerTag), false)
  assert.equal(h.store.meta().slowMs, 0)

  // A fresh ticket the kicked admin signs for itself is refused.
  const selfTicket = await mkTicket(admin, { tag: TAG_C, memberPub: admin.pub, role: 'admin' })
  const c = h.connect('a2')
  const err = await h.auth(c, selfTicket, admin)
  assert.equal(err.t, 'err')
  assert.equal(err.code, 'not-admin')
  assert.equal(h.store.tagBinding(TAG_C), null)
})

test('GRP-01: a kicked admin who rejoins as a member cannot append a commit', async () => {
  const { h, admin } = await withAdmin()
  assert.equal((await h.adminAction(h.owner, 1, 'revoke', { tag: TAG_B })).status, 200)

  // Same device key, re-invited later as a plain member on a new tag.
  const c = h.connect('a2')
  const hello = await h.auth(c, await mkTicket(h.owner, { tag: TAG_C, memberPub: admin.pub }), admin)
  assert.equal(hello.t, 'hello')
  assert.equal(h.store.isAdmin(admin.pub), false)

  const r = await h.send(c, { t: 'm', id: 'c'.repeat(16), epoch: 0, kind: 'commit', ct: 'AQIDBA' })
  assert.equal(r.t, 'err')
  assert.equal(r.code, 'not-admin')
  assert.equal(h.store.meta().currentEpoch, 0)
  assert.equal(h.store.head().seqHead, 0)
  // KeyPackage listing is admin-only too.
  const list = await h.send(c, { t: 'kp-list' })
  assert.equal(list.t, 'err')
  assert.equal(list.code, 'not-admin')
})

test('GRP-01: an admin row left on a revoked tag does not count', async () => {
  const { h, admin } = await withAdmin()
  h.store.revoke(TAG_B)
  // Simulate a row written before revoke() cleaned it up.
  h.store.addAdmin({ tag: TAG_B, memberPub: admin.pub })
  assert.equal(h.store.isAdmin(admin.pub), false)
  assert.equal(h.store.adminSet().has(admin.pub), false)
  const r = await h.adminAction(admin, 1, 'setSlowMode', { ms: 1_000 })
  assert.equal(r.status, 403)
  assert.equal(r.body.error, 'not-admin')
})

test('GRP-01: a setAdmins demotion survives reconnect and a re-presented admin ticket', async () => {
  const h = await harness()
  const ownerC = h.connect('o')
  await h.auth(ownerC, await mkTicket(h.owner, { tag: h.ownerTag, memberPub: h.owner.pub }), h.owner)
  const admin = await genP256()
  const ticket = await mkTicket(h.owner, { tag: TAG_B, memberPub: admin.pub, role: 'admin' })
  await h.auth(h.connect('a'), ticket, admin)
  assert.equal(h.store.isAdmin(admin.pub), true)

  assert.equal((await h.adminAction(h.owner, 1, 'setAdmins', { admins: [] })).status, 200)
  assert.equal(h.store.isAdmin(admin.pub), false)
  assert.equal(h.store.tagBinding(TAG_B).role, 'member')

  const hello = await h.reconnect(h.connect('a2'), TAG_B, admin)
  assert.equal(hello.t, 'hello')
  assert.equal(h.store.isAdmin(admin.pub), false)

  const again = await h.auth(h.connect('a3'), ticket, admin)
  assert.equal(again.t, 'hello')
  assert.equal(h.store.isAdmin(admin.pub), false)

  // Promoting again through setAdmins restores the role and survives reconnect.
  assert.equal((await h.adminAction(h.owner, 2, 'setAdmins', {
    admins: [{ tag: TAG_B, memberPub: admin.pub }],
  })).status, 200)
  assert.equal(h.store.tagBinding(TAG_B).role, 'admin')
  await h.reconnect(h.connect('a4'), TAG_B, admin)
  assert.equal(h.store.isAdmin(admin.pub), true)
  assert.equal(h.store.isAdmin(h.owner.pub), true)
})

// ---- GRP-02: stale admin roles cannot survive a restart ----

test('GRP-02: a restart demotes orphan admin tags before reconnect can restore them', async () => {
  const { h, admin } = await withAdmin()
  assert.equal(h.store.tagBinding(TAG_B).role, 'admin')

  // Model a legacy demotion: the admin row is gone but the tag role was left
  // behind. GRP-01 makes that row non-authoritative; the migration must also
  // clear the role so a re-presented ticket cannot write it back.
  h.sql.all('DELETE FROM group_admins WHERE gid = ? AND member_pub = ?', GID, admin.pub)

  const restarted = await harness(undefined, h.sql)
  assert.equal(restarted.store.tagBinding(TAG_B).role, 'member')
  assert.equal(restarted.store.isAdmin(admin.pub), false)
  assert.equal(restarted.store.tagBinding(h.ownerTag).role, 'admin')
  assert.equal(restarted.store.isAdmin(h.owner.pub), true)

  const ticket = await mkTicket(h.owner, { tag: TAG_B, memberPub: admin.pub, role: 'admin' })
  const hello = await restarted.auth(restarted.connect('a2'), ticket, admin)
  assert.equal(hello.t, 'hello')
  assert.equal(restarted.store.isAdmin(admin.pub), false)
  const r = await restarted.adminAction(admin, 1, 'setSlowMode', { ms: 1_000 })
  assert.equal(r.status, 403)
  assert.equal(r.body.error, 'not-admin')
})

test('GRP-02: an admin ticket signed by a non-owner is refused', async () => {
  const { h, admin } = await withAdmin()
  const invitee = await genP256()
  const ticket = await mkTicket(admin, { tag: TAG_C, memberPub: invitee.pub, role: 'admin' })
  const err = await h.auth(h.connect('a3'), ticket, invitee)
  assert.equal(err.t, 'err')
  assert.equal(err.code, 'owner-only')
  assert.equal(h.store.tagBinding(TAG_C), null)
})

test('GRP-02: the owner can still sign an admin ticket', async () => {
  const { h } = await withAdmin()
  const invitee = await genP256()
  const hello = await h.auth(
    h.connect('a4'),
    await mkTicket(h.owner, { tag: TAG_C, memberPub: invitee.pub, role: 'admin' }),
    invitee,
  )
  assert.equal(hello.t, 'hello')
  assert.equal(h.store.isAdmin(invitee.pub), true)
})

test('GRP-02: a non-owner admin can still sign a member ticket', async () => {
  const { h, admin } = await withAdmin()
  const invitee = await genP256()
  const hello = await h.auth(
    h.connect('a5'),
    await mkTicket(admin, { tag: 'D'.repeat(22), memberPub: invitee.pub }),
    invitee,
  )
  assert.equal(hello.t, 'hello')
  assert.equal(h.store.isAdmin(invitee.pub), false)
})

test('GRP-02: an admin can revoke its own tag when leaving', async () => {
  const { h, admin } = await withAdmin()
  const r = await h.adminAction(admin, 1, 'revoke', { tag: TAG_B })
  assert.equal(r.status, 200)
  assert.equal(h.store.isRevoked(TAG_B), true)
  assert.equal(h.store.isAdmin(admin.pub), false)
})

test('GRP-02: a non-owner admin cannot revoke another admin tag', async () => {
  const { h, admin } = await withAdmin()
  const other = await genP256()
  await h.auth(
    h.connect('a2'),
    await mkTicket(h.owner, { tag: TAG_C, memberPub: other.pub, role: 'admin' }),
    other,
  )
  const r = await h.adminAction(admin, 1, 'revoke', { tag: TAG_C })
  assert.equal(r.status, 403)
  assert.equal(r.body.error, 'owner-only')
  assert.equal(h.store.isRevoked(TAG_C), false)
  assert.equal(h.store.isAdmin(other.pub), true)
})

test('GRP-02: a non-owner admin cannot revoke the owner tag', async () => {
  const { h, admin } = await withAdmin()
  const r = await h.adminAction(admin, 1, 'revoke', { tag: h.ownerTag })
  assert.equal(r.status, 403)
  assert.equal(r.body.error, 'owner-only')
  assert.equal(h.store.isRevoked(h.ownerTag), false)
})

test('GRP-02: the owner cannot revoke its own tag either', async () => {
  const { h } = await withAdmin()
  const r = await h.adminAction(h.owner, 1, 'revoke', { tag: h.ownerTag })
  assert.equal(r.status, 403)
  assert.equal(r.body.error, 'owner-only')
  assert.equal(h.store.isRevoked(h.ownerTag), false)
})

test('GRP-02: a normal admin can still revoke a member tag', async () => {
  const { h, admin } = await withAdmin()
  const member = await genP256()
  const tag = 'D'.repeat(22)
  await h.auth(h.connect('m'), await mkTicket(h.owner, { tag, memberPub: member.pub }), member)
  const r = await h.adminAction(admin, 1, 'revoke', { tag })
  assert.equal(r.status, 200)
  assert.equal(h.store.isRevoked(tag), true)
})
