// The browser-E2E management-auth bypass must be impossible to arm on a
// deployed node: explicit dev flag AND a loopback http origin, never https.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { localDevBypass } from '../devSeam.js'

const env = (value) => ({ E2E_BYPASS_MGMT_AUTH: value })

test('local dev bypass requires the flag and a loopback http origin', () => {
  assert.equal(localDevBypass(env('1'), new URL('http://127.0.0.1/in/A/caps')), true)
  assert.equal(localDevBypass(env('1'), new URL('http://localhost:8787/')), true)
  assert.equal(localDevBypass(env('1'), new URL('https://pmc-relay.workers.dev/')), false)
  assert.equal(localDevBypass(env('1'), new URL('http://192.168.1.20/')), false)
  assert.equal(localDevBypass(env('1'), new URL('https://127.0.0.1/')), false)
  assert.equal(localDevBypass({}, new URL('http://127.0.0.1/')), false)
  assert.equal(localDevBypass(env('1'), null), false)
  assert.equal(localDevBypass(env('1'), 'http://127.0.0.1/'), false)
})
