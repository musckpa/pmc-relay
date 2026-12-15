import { test } from 'node:test'
import assert from 'node:assert/strict'
import { b64u } from '../crypto.js'
import { DatabaseSync } from 'node:sqlite'
import {
  GuestStore, encodeIntroGuestTicket, guestNodeOrigin, guestRedeemBytes, guestTicketFields,
} from '../guest.js'
import { canon } from '../canon.js'

const NODE = 'https://relay.example.com'
const NOW = 1_800_000_000

const owner = async () => {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  return { priv: pair.privateKey, raw: new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)), pub: b64u.enc(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))) }
}
const device = async () => {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  return { priv: pair.privateKey, pub: new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)) }
}

test('SRV-06: redeem accepts base64url devicePub/sig (worker->DO JSON boundary)', async () => {
  const o = await owner()
  const d = await device()
  const ticket = { node: NODE, inviteId: new Uint8Array(16).fill(1), quota: 200, exp: NOW + 3600, nonce: new Uint8Array(16).fill(2), ownerPub: o.raw }
  const signed = canon('intro-guest-ticket', guestTicketFields(ticket))
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, o.priv, signed))
  const text = encodeIntroGuestTicket(ticket, sig)
  const popSig = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, d.priv, await guestRedeemBytes({ ticket: text, devicePub: d.pub, ts: NOW })))

  const db = new DatabaseSync(':memory:')
  const sql = { all: (q, ...p) => db.prepare(q).all(...p).map((r) => ({ ...r })) }
  const store = new GuestStore({ sql, node: NODE, ownerPubs: [o.pub], now: () => NOW })
  const r = await store.redeem({ ticket: text, devicePub: b64u.enc(d.pub), ts: NOW, sig: b64u.enc(popSig) })
  assert.equal(r.status, 201)
})

test('SRV-06: DO node origin stays https so a real ticket is not rejected as wrong-node', async () => {
  // The front door may derive a wss:// origin (PUBLIC_URL unset) while the
  // ticket is always pinned to an https origin.
  assert.equal(guestNodeOrigin('https://relay.example.com'), NODE)
  assert.equal(guestNodeOrigin('https://relay.example.com/'), NODE)
  assert.equal(guestNodeOrigin('wss://relay.example.com'), NODE)
  assert.equal(guestNodeOrigin('ws://relay.example.com'), null)
  assert.equal(guestNodeOrigin('http://relay.example.com'), null)
  assert.equal(guestNodeOrigin('https://relay.example.com/path'), null)
  assert.equal(guestNodeOrigin(''), null)

  const o = await owner()
  const d = await device()
  const ticket = { node: NODE, inviteId: new Uint8Array(16).fill(3), quota: 200, exp: NOW + 3600, nonce: new Uint8Array(16).fill(4), ownerPub: o.raw }
  const signed = canon('intro-guest-ticket', guestTicketFields(ticket))
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, o.priv, signed))
  const text = encodeIntroGuestTicket(ticket, sig)
  const popSig = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, d.priv, await guestRedeemBytes({ ticket: text, devicePub: d.pub, ts: NOW })))

  const db = new DatabaseSync(':memory:')
  const sql = { all: (q, ...p) => db.prepare(q).all(...p).map((r) => ({ ...r })) }
  const store = new GuestStore({ sql, node: guestNodeOrigin('wss://relay.example.com'), ownerPubs: [o.pub], now: () => NOW })
  const r = await store.redeem({ ticket: text, devicePub: b64u.enc(d.pub), ts: NOW, sig: b64u.enc(popSig) })
  assert.equal(r.status, 201)
})
