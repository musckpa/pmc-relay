// §7.9: intro guest ticket signature verification, device PoP redemption, single use, and persistent records.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { b64u } from '../crypto.js'
import { canon } from '../canon.js'
import {
  GUEST_MAX_TTL_SEC, GuestStore, decodeIntroGuestTicket, encodeIntroGuestTicket,
  guestRedeemBytes, guestTicketFields, verifyGuestRedeem, verifyIntroGuestTicket,
} from '../guest.js'

const NODE = 'https://relay.example.com'
const NOW = 1_800_000_000

const owner = async () => {
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'],
  )
  return {
    priv: pair.privateKey,
    pub: b64u.enc(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))),
    raw: new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)),
  }
}

const device = async () => {
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'],
  )
  return {
    priv: pair.privateKey,
    pub: new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)),
  }
}

const ticketFor = (o, over = {}) => ({
  node: NODE,
  inviteId: new Uint8Array(16).fill(1),
  quota: 200,
  exp: NOW + 3600,
  nonce: new Uint8Array(16).fill(2),
  ownerPub: o.raw,
  ...over,
})

const issue = async (o, over = {}) => {
  const ticket = ticketFor(o, over)
  const signed = canon('intro-guest-ticket', guestTicketFields(ticket))
  const sig = new Uint8Array(await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' }, o.priv, signed,
  ))
  return { ticket, text: encodeIntroGuestTicket(ticket, sig) }
}

const redeemTest = async (opts = {}) => {
  const o = opts.owner ?? await owner()
  const d = opts.device ?? await device()
  const { ticket, text } = await issue(o, opts.ticket)
  const ts = opts.ts ?? NOW
  const sig = opts.sig ?? new Uint8Array(await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' }, d.priv,
    await guestRedeemBytes({ ticket: text, devicePub: d.pub, ts }),
  ))
  return { o, d, ticket, text, ts, sig }
}

const makeStore = (opts = {}) => {
  const db = new DatabaseSync(':memory:')
  const sql = { all: (q, ...p) => db.prepare(q).all(...p).map((r) => ({ ...r })) }
  let clock = opts.clock ?? NOW
  const store = new GuestStore({
    sql, node: NODE, ownerPubs: opts.ownerPubs ?? [], now: () => clock,
  })
  return { db, store, setClock: (n) => { clock = n } }
}

test('guest ticket round-trips, verifies and pins node + owner', async () => {
  const o = await owner()
  const { ticket, text } = await issue(o)
  assert.ok(text.length < 700)

  const decoded = decodeIntroGuestTicket(text)
  assert.deepEqual(decoded.ticket, ticket)
  assert.equal(decoded.sig.length, 64)

  const ok = await verifyIntroGuestTicket({ ticket: text, node: NODE, ownerPubs: [o.pub], now: NOW })
  assert.equal(ok.ok, true)
  assert.deepEqual(ok.ticket, ticket)

  assert.equal((await verifyIntroGuestTicket({
    ticket: text, node: 'https://other.example.com', ownerPubs: [o.pub], now: NOW,
  })).why, 'wrong-node')

  const other = await owner()
  assert.equal((await verifyIntroGuestTicket({
    ticket: text, node: NODE, ownerPubs: [other.pub], now: NOW,
  })).why, 'unknown-owner')

  assert.equal((await verifyIntroGuestTicket({
    ticket: text, node: NODE, ownerPubs: [o.pub], now: ticket.exp,
  })).why, 'expired')

  assert.equal((await verifyIntroGuestTicket({
    ticket: text, node: NODE, ownerPubs: [o.pub], now: NOW,
    maxTtlSec: 60,
  })).why, 'too-long')
})

test('guest ticket rejects tampering and non-canonical envelopes', async () => {
  const o = await owner()
  const { text } = await issue(o)
  const raw = b64u.dec(text)
  const quotaAt = raw.findIndex((b, i) => b === 0xc8 && i < raw.length - 64)
  assert.ok(quotaAt > 0)
  raw[quotaAt] = 0xc9
  assert.equal((await verifyIntroGuestTicket({
    ticket: b64u.enc(raw), node: NODE, ownerPubs: [o.pub], now: NOW,
  })).why, 'bad-sig')

  const original = b64u.dec(text)
  const extra = new Uint8Array([...original.slice(0, original.length - 64), 0, ...original.slice(-64)])
  assert.throws(() => decodeIntroGuestTicket(b64u.enc(extra)), /bad-ticket/)
  assert.throws(() => decodeIntroGuestTicket('!!!!'), /bad-ticket/)
  assert.throws(() => decodeIntroGuestTicket(b64u.enc(new Uint8Array(64))), /bad-ticket/)
})

test('redeem PoP signs ticket hash, device and timestamp', async () => {
  const r = await redeemTest()
  assert.equal((await verifyGuestRedeem({
    ticket: r.text, devicePub: r.d.pub, ts: r.ts, sig: r.sig, now: NOW,
  })).ok, true)

  assert.equal((await verifyGuestRedeem({
    ticket: r.text, devicePub: r.d.pub, ts: r.ts + 121, sig: r.sig, now: NOW,
  })).why, 'bad-ts')

  const other = await device()
  assert.equal((await verifyGuestRedeem({
    ticket: r.text, devicePub: other.pub, ts: r.ts, sig: r.sig, now: NOW,
  })).ok, false)

  assert.equal((await verifyGuestRedeem({
    ticket: r.text, devicePub: new Uint8Array(65), ts: r.ts, sig: r.sig, now: NOW,
  })).why, 'bad-device')
})

test('GuestStore claims once, retries idempotently and rejects invite reuse', async () => {
  const o = await owner()
  const { store, db } = makeStore({ ownerPubs: [o.pub] })
  const r = await redeemTest({ owner: o })

  const first = await store.redeem({ ticket: r.text, devicePub: r.d.pub, ts: r.ts, sig: r.sig })
  assert.equal(first.status, 201)
  assert.equal(first.guest.node, NODE)
  assert.equal(first.guest.quota, 200)
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM guests').get().n, 1)

  const again = await store.redeem({ ticket: r.text, devicePub: r.d.pub, ts: r.ts, sig: r.sig })
  assert.equal(again.status, 409)
  assert.equal(again.error, 'duplicate')
  assert.deepEqual(again.guest, first.guest)

  // Same nonce, different signed payload (and therefore ticket text) → not a retry.
  const d2 = await device()
  const second = await redeemTest({ owner: o, device: d2, ticket: { nonce: new Uint8Array(16).fill(2) } })
  assert.equal((await store.redeem({
    ticket: second.text, devicePub: second.d.pub, ts: NOW, sig: second.sig,
  })).status, 401)

  assert.deepEqual(store.guestOf(r.d.pub), first.guest)
  assert.equal(store.guestOf(d2.pub), null)
  assert.equal(store.count(), 1)
})

test('GuestStore rejects a second ticket for the same invite id', async () => {
  const o = await owner()
  const { store } = makeStore({ ownerPubs: [o.pub] })
  const first = await redeemTest({ owner: o })
  assert.equal((await store.redeem({
    ticket: first.text, devicePub: first.d.pub, ts: first.ts, sig: first.sig,
  })).status, 201)

  const d2 = await device()
  const other = await redeemTest({
    owner: o, device: d2, ticket: { nonce: new Uint8Array(16).fill(3) },
  })
  const r = await store.redeem({
    ticket: other.text, devicePub: other.d.pub, ts: other.ts, sig: other.sig,
  })
  assert.equal(r.status, 401)
  assert.equal(store.count(), 1)
})

test('GuestStore maps malformed, expired and wrong-PoP requests', async () => {
  const o = await owner()
  const { store } = makeStore({ ownerPubs: [o.pub] })
  const r = await redeemTest({ owner: o })

  assert.equal((await store.redeem({
    ticket: r.text, devicePub: r.d.pub, ts: NOW, sig: new Uint8Array(64),
  })).status, 401)

  assert.equal((await store.redeem({
    ticket: r.text, devicePub: r.d.pub, ts: NOW + 500, sig: r.sig,
  })).status, 400)

  assert.equal((await store.redeem({
    ticket: 'not-a-ticket', devicePub: r.d.pub, ts: NOW, sig: r.sig,
  })).status, 400)

  const expired = await redeemTest({ owner: o, ticket: { exp: NOW - 1, nonce: new Uint8Array(16).fill(4) } })
  assert.equal((await store.redeem({
    ticket: expired.text, devicePub: expired.d.pub, ts: expired.ts, sig: expired.sig,
  })).status, 401)
})

test('GuestStore prunes expired rows oldest-first and caps the batch', async () => {
  const o = await owner()
  const { store, setClock } = makeStore({ ownerPubs: [o.pub] })
  const rows = []
  for (let i = 0; i < 3; i += 1) {
    const r = await redeemTest({
      owner: o,
      ticket: {
        nonce: new Uint8Array(16).fill(10 + i),
        inviteId: new Uint8Array(16).fill(20 + i),
        exp: NOW + 60 + i,
      },
    })
    assert.equal((await store.redeem({
      ticket: r.text, devicePub: r.d.pub, ts: r.ts, sig: r.sig,
    })).status, 201)
    rows.push(r)
  }
  assert.equal(store.count(), 3)
  setClock(NOW + 3600)
  assert.equal(store.prune(2), 2)
  assert.equal(store.count(), 1)
  assert.equal(store.prune(), 1)
  assert.equal(store.count(), 0)
  assert.equal(store.guestOf(rows[0].d.pub), null)
})

test('ticket constants stay in the §7.9 envelope', async () => {
  const o = await owner()
  const huge = await redeemTest({ owner: o, ticket: { quota: 1001 } })
  assert.equal((await verifyIntroGuestTicket({
    ticket: huge.text, node: NODE, ownerPubs: [o.pub], now: NOW,
  })).why, 'bad-quota')

  const longTtl = await redeemTest({
    owner: o,
    ticket: { exp: NOW + GUEST_MAX_TTL_SEC + 1, nonce: new Uint8Array(16).fill(5) },
  })
  assert.equal((await verifyIntroGuestTicket({
    ticket: longTtl.text, node: NODE, ownerPubs: [o.pub], now: NOW,
  })).why, 'too-long')
})

test('GuestStore lists redeemed guests and revokes by invite id', async () => {
  const o = await owner()
  const { store } = makeStore({ ownerPubs: [o.pub] })
  const r = await redeemTest({ owner: o })
  assert.equal((await store.redeem({
    ticket: r.text, devicePub: r.d.pub, ts: r.ts, sig: r.sig,
  })).status, 201)

  const listed = store.listGuests()
  assert.equal(listed.length, 1)
  assert.equal(listed[0].inviteId, b64u.enc(r.ticket.inviteId))
  assert.equal(listed[0].devicePub, b64u.enc(r.d.pub))

  assert.equal(store.removeInvite(b64u.enc(r.ticket.inviteId)), 1)
  assert.deepEqual(store.listGuests(), [])
  assert.equal(store.guestOf(r.d.pub), null)

  // A copied ticket cannot be redeemed again by another device after revoke.
  const d2 = await device()
  const sig2 = new Uint8Array(await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' }, d2.priv,
    await guestRedeemBytes({ ticket: r.text, devicePub: d2.pub, ts: NOW }),
  ))
  assert.equal((await store.redeem({
    ticket: r.text, devicePub: d2.pub, ts: NOW, sig: sig2,
  })).status, 401)

  // Revocation is idempotent and cannot collide with another invite.
  assert.equal(store.removeInvite(b64u.enc(r.ticket.inviteId)), 0)
  assert.equal(store.removeInvite('not-an-invite'), 0)
})
