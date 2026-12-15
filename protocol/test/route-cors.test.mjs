// §21.2: every documented Worker route has one CORS policy, including errors.
// The pure helper is the single source the Worker middleware applies.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { routeCors } from '../cors.js'

const INBOX = 'https://inbox.example'
const APP = 'https://app.example'

test('Drop routes are open, allow X-Drop/X-Sig/Content-Type and expose Retry-After', () => {
  const h = routeCors({
    pathname: '/in/ABCDEFGHIJKLMNOPQRSTUV',
    method: 'POST',
    origin: APP,
  })
  assert.equal(h['access-control-allow-origin'], '*')
  assert.equal(h['access-control-allow-methods'], 'POST,OPTIONS')
  assert.equal(h['access-control-allow-headers'], 'content-type,x-drop,x-sig')
  assert.equal(h['access-control-expose-headers'], 'retry-after')
  assert.equal(h['access-control-max-age'], '7200')
})

test('inbox DELETE is an allow route and echoes only an allowed origin', () => {
  const h = routeCors({
    pathname: '/in/ABCDEFGHIJKLMNOPQRSTUV',
    method: 'DELETE',
    origin: APP,
    allowedOrigins: new Set([APP]),
  })
  assert.equal(h['access-control-allow-origin'], APP)
  assert.equal(h.vary, 'Origin')
  assert.equal(h['access-control-allow-methods'], 'DELETE,OPTIONS')
  assert.match(h['access-control-allow-headers'], /authorization/)
  assert.match(h['access-control-allow-headers'], /x-pop/)
})

test('inbox cap DELETE with capId is an allow route (CH-SRV-11)', () => {
  const h = routeCors({
    pathname: '/in/ABCDEFGHIJKLMNOPQRSTUV/caps/cap_12345678',
    method: 'DELETE',
    origin: APP,
    allowedOrigins: new Set([APP]),
  })
  assert.equal(h['access-control-allow-origin'], APP)
  assert.equal(h['access-control-allow-methods'], 'PUT,DELETE,OPTIONS')
  assert.match(h['access-control-allow-headers'], /authorization/)
  assert.match(h['access-control-allow-headers'], /x-pop/)
  assert.match(h['access-control-allow-headers'], /x-device/)
})

test('/node/settings is an owner-management allow route, not an open wildcard', () => {
  const h = routeCors({
    pathname: '/node/settings',
    method: 'PUT',
    origin: APP,
    allowedOrigins: new Set([APP]),
  })
  assert.equal(h['access-control-allow-origin'], APP)
  assert.equal(h.vary, 'Origin')
  assert.match(h['access-control-allow-headers'], /authorization/)
})

test('group log is open with X-Sig while group admin is allow', () => {
  const gid = 'ABCDEFGHIJKLMNOPQRSTUV'
  const log = routeCors({ pathname: `/g/${gid}/log`, method: 'GET' })
  assert.equal(log['access-control-allow-origin'], '*')
  assert.equal(log['access-control-allow-methods'], 'GET,OPTIONS')
  assert.match(log['access-control-allow-headers'], /x-sig/)

  const admin = routeCors({
    pathname: `/g/${gid}/admin`,
    method: 'POST',
    origin: APP,
    allowedOrigins: new Set([APP]),
  })
  assert.equal(admin['access-control-allow-origin'], APP)
})

test('DROP_ORIGINS narrows Drop calls without narrowing other open routes', () => {
  const drop = routeCors({
    pathname: '/in/ABCDEFGHIJKLMNOPQRSTUV',
    method: 'POST',
    origin: APP,
    dropOrigins: new Set([INBOX]),
  })
  assert.equal(drop['access-control-allow-origin'], undefined)
  assert.equal(drop.vary, 'Origin')

  const heads = routeCors({
    pathname: '/heads',
    method: 'POST',
    origin: APP,
    dropOrigins: new Set([INBOX]),
  })
  assert.equal(heads['access-control-allow-origin'], '*')
})

test('claim and status are allow routes', () => {
  for (const pathname of ['/_status', '/claim', '/claim/nonce', '/h/ticket', '/guests', '/peers']) {
    const h = routeCors({
      pathname,
      method: 'GET',
      origin: APP,
      allowedOrigins: new Set([APP]),
    })
    assert.equal(h['access-control-allow-origin'], APP, pathname)
    assert.equal(h.vary, 'Origin', pathname)
  }
})

test('an unrecognised path keeps the legacy open default', () => {
  const h = routeCors({ pathname: '/not-a-route', method: 'GET' })
  assert.equal(h['access-control-allow-origin'], '*')
})
