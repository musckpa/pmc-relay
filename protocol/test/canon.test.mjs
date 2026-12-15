// Canonical encoding (§22): the server twin of src/chat/v2/canon.ts.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { canon, decodeCanon, CanonError } from '../canon.js'
import { sha256 } from '../crypto.js'
import { mgmtBytes } from '../guard.js'

const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('')

test('mgmt preimage matches the §22.5 vector', async () => {
  const bodyHash = await sha256(new TextEncoder().encode('{"kind":"push","capId":"c1"}'))
  const nonce = Uint8Array.from({ length: 16 }, (_, i) => i)
  const bytes = mgmtBytes({
    method: 'PUT',
    path: '/in/AAAAAAAAAAAAAAAAAAAAAA/caps',
    host: 'demo.workers.dev',
    bodyHash,
    nonce,
    ts: 1_795_000_000,
  })
  assert.equal(
    hex(await sha256(bytes)),
    '995fe723a086ae6cc24e66086e625461f34cd48e55deeaee2de4fbff05f92db0',
  )
})

test('canon round-trips tagged fields', () => {
  const bodyHash = new Uint8Array([1, 2, 3])
  const bytes = canon('mgmt', [
    ['s', 'PUT'], ['s', '/in/x'], ['s', 'demo.workers.dev'],
    ['b', bodyHash], ['b', new Uint8Array(16)], ['n', 42], ['t', true],
    ['l', [['s', 'a'], ['r', [['n', 1]]]]],
  ])
  const decoded = decodeCanon(bytes)
  assert.equal(decoded.type, 'mgmt')
  assert.deepEqual(decoded.fields[0], ['s', 'PUT'])
  assert.deepEqual(decoded.fields[3], ['b', bodyHash])
  assert.deepEqual(decoded.fields[7], ['l', [['s', 'a'], ['r', [['n', 1]]]]])
})

test('canon refuses ambiguous or malformed fields', () => {
  assert.throws(() => canon('Bad', []), CanonError)
  assert.throws(() => canon('mgmt', [['s', '\ud800']]), CanonError)
  assert.throws(() => canon('mgmt', [['n', -1]]), CanonError)
  assert.throws(() => canon('mgmt', [['n', 1.5]]), CanonError)
  assert.throws(() => canon('mgmt', [['b', 'not-bytes']]), CanonError)
  assert.throws(() => canon('mgmt', [['l', 'not-a-list']]), CanonError)
})

test('decode rejects malformed preimages', () => {
  assert.throws(() => decodeCanon(new Uint8Array(0)), CanonError)
  assert.throws(() => decodeCanon(new TextEncoder().encode('pmc/v1/mgmt\u0000')), CanonError)
  const valid = canon('mgmt', [['s', 'PUT']])
  const badLength = valid.slice()
  badLength[badLength.length - 1] = 0xff
  assert.throws(() => decodeCanon(badLength), CanonError)
})
