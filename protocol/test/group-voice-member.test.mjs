import { test } from 'node:test'
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { b64u } from '../crypto.js'
import { GroupStore, ownerTagFor } from '../group.js'

// GroupStore.voiceMember: what a voice meeting asks the group about a tag
// (docs/chat/p2p-chat-voice-room-plan.md §6). The rule is the one the group's own stateless endpoints use.

const GID = 'G'.repeat(22)
const NOW_MS = 1_000_000
const NOW_SEC = NOW_MS / 1000
const tagOf = (c) => c.repeat(22)

const makeDb = () => {
  const db = new DatabaseSync(':memory:')
  return { db, sql: { all: (q, ...p) => db.prepare(q).all(...p).map((r) => ({ ...r })) } }
}

const pubOf = async () => {
  const k = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  return b64u.enc(new Uint8Array(await crypto.subtle.exportKey('raw', k.publicKey)))
}

const harness = async ({ create = true } = {}) => {
  const { db, sql } = makeDb()
  let clock = NOW_MS
  const store = new GroupStore({ sql, gid: GID, now: () => clock })
  const ownerPub = await pubOf()
  const ownerTag = await ownerTagFor(ownerPub)
  if (create) store.create({ ownerPub, ownerTag })
  const member = async (c, { role = 'member', expSec = NOW_SEC + 600, admin = false } = {}) => {
    const memberPub = await pubOf()
    const tag = tagOf(c)
    assert.equal(store.bindTag({ tag, memberPub, role, exp: expSec }).ok, true)
    if (admin) store.addAdmin({ tag, memberPub })
    return { tag, memberPub }
  }
  const dump = () => {
    const out = {}
    for (const { name } of db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name").all()) {
      out[name] = db.prepare(`SELECT * FROM "${name}"`).all().map((r) => ({ ...r }))
    }
    return out
  }
  return { store, db, ownerPub, ownerTag, member, dump, now: () => clock, tick: (ms) => { clock += ms } }
}

test('a group that was never created has no members', async () => {
  const h = await harness({ create: false })
  assert.equal(h.store.voiceMember(tagOf('A')), null)
})

test('anything that is not a tag is not a member', async () => {
  const h = await harness()
  for (const bad of [undefined, null, 5, {}, [], '', 'short', 'A'.repeat(21), 'A'.repeat(23), 'A'.repeat(21) + '+', 'A'.repeat(21) + '|']) {
    assert.equal(h.store.voiceMember(bad), null, String(bad))
  }
})

test('the owner is a member, an admin and the owner', async () => {
  const h = await harness()
  assert.deepEqual(h.store.voiceMember(h.ownerTag), { memberPub: h.ownerPub, admin: true, owner: true, revoked: false })
})

test('a plain member is a member and nothing more', async () => {
  const h = await harness()
  const m = await h.member('M')
  assert.deepEqual(h.store.voiceMember(m.tag), { memberPub: m.memberPub, admin: false, owner: false, revoked: false })
})

test('an admin is an admin but not the owner', async () => {
  const h = await harness()
  const a = await h.member('A', { role: 'admin', admin: true })
  assert.deepEqual(h.store.voiceMember(a.tag), { memberPub: a.memberPub, admin: true, owner: false, revoked: false })
})

test('being bound with role "admin" does not make an admin: the group\'s admin set does', async () => {
  const h = await harness()
  const a = await h.member('A', { role: 'admin', admin: false })
  assert.equal(h.store.isAdmin(a.memberPub), false)
  assert.equal(h.store.voiceMember(a.tag).admin, false)
  // And the other way: admin in the set, bound as a plain member.
  const b = await h.member('B', { role: 'member', admin: true })
  assert.equal(h.store.voiceMember(b.tag).admin, true)
})

test('a tag that was never bound is not a member', async () => {
  const h = await harness()
  assert.equal(h.store.voiceMember(tagOf('Z')), null)
})

test('a revoked member, and a revoked admin, are gone', async () => {
  const h = await harness()
  const m = await h.member('M')
  const a = await h.member('A', { role: 'admin', admin: true })
  assert.ok(h.store.voiceMember(m.tag))
  assert.equal(h.store.voiceMember(a.tag).admin, true)
  h.store.revoke(m.tag)
  h.store.revoke(a.tag)
  assert.equal(h.store.voiceMember(m.tag), null)
  assert.equal(h.store.voiceMember(a.tag), null)
  // A tag that was revoked before it was ever bound is just as gone.
  h.store.revoke(tagOf('X'))
  assert.equal(h.store.voiceMember(tagOf('X')), null)
})

test('a binding expires at its `exp` (seconds), and not a moment before', async () => {
  const h = await harness()
  const live = await h.member('L', { expSec: NOW_SEC + 1 })
  const edge = await h.member('E', { expSec: NOW_SEC })
  const past = await h.member('P', { expSec: NOW_SEC - 1 })
  assert.ok(h.store.voiceMember(live.tag))
  assert.equal(h.store.voiceMember(edge.tag), null, 'exp == now is expired, like the post and log endpoints')
  assert.equal(h.store.voiceMember(past.tag), null)
  // The clock moves: a member who was in is out once their binding runs out.
  h.tick(999)
  assert.ok(h.store.voiceMember(live.tag), '999 ms later the clock still reads the same second: not expired yet')
  h.tick(1)
  assert.equal(h.store.voiceMember(live.tag), null)
})

test('the owner binding does not expire', async () => {
  const h = await harness()
  h.tick(10 * 365 * 24 * 3600 * 1000)
  assert.equal(h.store.voiceMember(h.ownerTag).owner, true)
})

test('a deleted group has no members, even the owner', async () => {
  const h = await harness()
  const m = await h.member('M')
  assert.ok(h.store.voiceMember(m.tag))
  h.store.deleteAll()
  assert.equal(h.store.voiceMember(m.tag), null)
  assert.equal(h.store.voiceMember(h.ownerTag), null)
})

test('after the group changes hands, the new owner is the owner and the old one is not', async () => {
  const h = await harness()
  const next = await h.member('N')
  h.store.setOwner({ ownerTag: next.tag, ownerPub: next.memberPub })
  const now = h.store.voiceMember(next.tag)
  assert.equal(now.owner, true)
  assert.equal(now.admin, true)
  assert.equal(h.store.voiceMember(h.ownerTag).owner, false)
})

test('asking changes nothing and leaves nothing behind', async () => {
  const h = await harness()
  const m = await h.member('M')
  const a = await h.member('A', { role: 'admin', admin: true })
  h.store.revoke(tagOf('R'))
  const before = h.dump()
  for (const tag of [m.tag, a.tag, h.ownerTag, tagOf('R'), tagOf('Z'), 'nope', undefined]) h.store.voiceMember(tag)
  h.tick(5_000_000)
  for (const tag of [m.tag, a.tag, h.ownerTag, tagOf('R'), tagOf('Z')]) h.store.voiceMember(tag)
  assert.deepEqual(h.dump(), before)
})

test('it answers the same as the rule the group applies to a signed post (bound, not revoked, exp > now)', async () => {
  // A seeded random run of the things that change membership. After every step EVERY tag is checked against an
  // independent statement of the rule, in both directions, and `admin` against the group's own `isAdmin`.
  let seed = 20261207
  const rand = () => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0
    return seed / 2 ** 32
  }
  const h = await harness()
  const letters = 'ABCDEFGH'.split('')
  const pubs = new Map()
  const model = new Map()
  const counts = { member: 0, none: 0, admin: 0 }
  for (let step = 0; step < 400; step += 1) {
    const c = letters[Math.floor(rand() * letters.length)]
    const tag = tagOf(c)
    const roll = rand()
    if (roll < 0.35 && !model.has(c)) {
      // Some of these are already expired when they are bound, some run out later as the clock moves.
      const exp = NOW_SEC - 5 + Math.floor(rand() * 40) + Math.floor(step / 10)
      const memberPub = await pubOf()
      assert.equal(h.store.bindTag({ tag, memberPub, role: 'member', exp }).ok, true)
      pubs.set(c, memberPub)
      model.set(c, { exp, revoked: false })
    } else if (roll < 0.5 && pubs.has(c)) {
      h.store.addAdmin({ tag, memberPub: pubs.get(c) })
    } else if (roll < 0.6 && pubs.has(c)) {
      h.store.removeAdmin(pubs.get(c))
    } else if (roll < 0.7) {
      h.store.revoke(tag)
      model.set(c, { exp: 0, revoked: true })
    } else {
      h.tick(Math.floor(rand() * 3000))
    }

    const nowSec = Math.floor(h.now() / 1000)
    for (const l of letters) {
      const got = h.store.voiceMember(tagOf(l))
      const mod = model.get(l)
      const shouldBeMember = mod !== undefined && !mod.revoked && mod.exp > nowSec
      assert.equal(got !== null, shouldBeMember, `step ${step} ${l}: member=${got !== null}, the rule says ${shouldBeMember}`)
      if (got === null) {
        counts.none += 1
        continue
      }
      counts.member += 1
      assert.equal(got.memberPub, pubs.get(l), `step ${step} ${l}: another key`)
      assert.equal(got.admin, h.store.isAdmin(got.memberPub), `step ${step} ${l}: admin differs from isAdmin`)
      assert.equal(got.owner, false)
      if (got.admin) counts.admin += 1
    }
  }
  // Not a quiet run: members were reported, tags were refused, and some members were admins. The bound is low on
  // purpose: it only has to tell a run that exercised each case from one that never reached it.
  assert.ok(counts.member > 20 && counts.none > 20 && counts.admin > 20, JSON.stringify(counts))
})
