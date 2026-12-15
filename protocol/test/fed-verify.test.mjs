// §9.2 #3: before pushing with a member's push token, a group DO must first prove
// to the member's Inbox that it holds that token. Verification uses only fixed paths and applies the same SSRF allowlist as federation.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { b64u } from '../crypto.js'
import { canon } from '../canon.js'
import { hmacMac, sha256, te } from '../crypto.js'
import { FED_MAX_RESPONSE, verifyPushSubscription } from '../fed-guard.js'

const ORIGIN = 'https://peer.workers.dev'
const SELF = 'https://home.workers.dev'
const INBOX = 'A'.repeat(22)
const TOKEN = 'T'.repeat(43)
const NONCE = 'N'.repeat(22)

const expectedMac = async (nonce = NONCE, token = TOKEN) => {
  const h = await sha256(te.encode(token))
  return b64u.enc(await hmacMac(h, canon('verify', [['s', INBOX], ['b', b64u.dec(nonce)]])))
}

const challengeFetch = ({ nonce = NONCE, mac, putStatus = 200, postStatus = 200 } = {}) => {
  const calls = []
  const fetchFn = async (url, init) => {
    calls.push({ url, init })
    if (init.method === 'PUT') {
      return new Response(JSON.stringify(putStatus === 200 ? { ok: true, nonce, ttlSec: 120 } : { error: 'no-inbox' }), {
        status: putStatus, headers: { 'content-type': 'application/json' },
      })
    }
    return new Response(JSON.stringify(postStatus === 200 ? { ok: true, mac } : { error: 'verify-token' }), {
      status: postStatus, headers: { 'content-type': 'application/json' },
    })
  }
  return { calls, fetchFn }
}

const run = (fetchFn, over = {}) => verifyPushSubscription({
  url: ORIGIN, inbox: INBOX, token: TOKEN, fetchFn,
  selfOrigin: SELF, allowedHosts: [], ...over,
})

test('verifyPushSubscription issues a nonce and checks the home MAC', async () => {
  const { calls, fetchFn } = challengeFetch({ mac: await expectedMac() })
  assert.deepEqual(await run(fetchFn), { ok: true })
  assert.equal(calls.length, 2)
  assert.equal(calls[0].url, ORIGIN + '/in/' + INBOX + '/verify')
  assert.equal(calls[0].init.method, 'PUT')
  assert.equal(calls[0].init.redirect, 'manual')
  assert.equal(calls[0].init.headers['x-drop'], undefined)
  assert.equal(calls[1].init.method, 'POST')
  assert.equal(calls[1].init.headers['x-drop'], TOKEN)
  assert.deepEqual(JSON.parse(calls[1].init.body), { nonce: NONCE })
})

test('a wrong or missing MAC never activates the subscription', async () => {
  const wrong = challengeFetch({ mac: 'A'.repeat(43) })
  assert.deepEqual(await run(wrong.fetchFn), { ok: false, why: 'verify-mac' })

  const missing = challengeFetch({ mac: '' })
  assert.deepEqual(await run(missing.fetchFn), { ok: false, why: 'verify-mac' })

  const rejected = challengeFetch({ postStatus: 401 })
  assert.deepEqual(await run(rejected.fetchFn), { ok: false, why: 'verify-rejected' })
})

test('the challenge uses the federation host policy and fixed inputs', async () => {
  const custom = challengeFetch({ mac: await expectedMac() })
  assert.equal((await run(custom.fetchFn, { url: 'https://relay.example.com' })).why, 'host-not-allowed')
  assert.equal(custom.calls.length, 0)

  const self = challengeFetch({ mac: await expectedMac() })
  assert.equal((await run(self.fetchFn, { url: SELF })).why, 'self')
  assert.equal(self.calls.length, 0)

  const bad = challengeFetch({ mac: await expectedMac() })
  assert.equal((await run(bad.fetchFn, { url: 'http://peer.workers.dev' })).why, 'bad-url')
  assert.equal((await run(bad.fetchFn, { inbox: 'short' })).why, 'bad-inbox')
  assert.equal((await run(bad.fetchFn, { token: 'short' })).why, 'bad-token')
  assert.equal(bad.calls.length, 0)
})

test('challenge refuses redirects, oversized replies and malformed nonces', async () => {
  const redirect = async () => new Response('', { status: 302, headers: { location: 'https://evil.example.com' } })
  assert.deepEqual(await run(redirect), { ok: false, why: 'redirect' })

  const big = async () => new Response('x', { status: 200, headers: { 'content-length': String(FED_MAX_RESPONSE + 1) } })
  assert.deepEqual(await run(big), { ok: false, why: 'too-large' })

  const noNonce = challengeFetch({ mac: await expectedMac() })
  const fn = async (url, init) => (
    init.method === 'PUT'
      ? new Response(JSON.stringify({ ok: true, nonce: 'short' }), { status: 200 })
      : noNonce.fetchFn(url, init)
  )
  assert.deepEqual(await run(fn), { ok: false, why: 'verify-nonce' })
  assert.equal(noNonce.calls.filter((c) => c.init.method === 'POST').length, 0)
})
