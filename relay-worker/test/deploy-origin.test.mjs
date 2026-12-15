import { test } from 'node:test'
import assert from 'node:assert/strict'
import { normalizeDeployOrigin, parseArgs } from '../scripts/deploy.mjs'

test('CH-SRV-15: normalizeDeployOrigin matches Worker origin semantics', () => {
  assert.equal(normalizeDeployOrigin('https://app.example.com'), 'https://app.example.com')
  assert.equal(normalizeDeployOrigin('https://app.example.com/'), 'https://app.example.com')
  assert.equal(normalizeDeployOrigin('http://localhost:5173'), 'http://localhost:5173')
  assert.equal(normalizeDeployOrigin('http://127.0.0.1:5173'), 'http://127.0.0.1:5173')
  for (const bad of [
    'http://192.168.1.5:5173',
    'https://app.example.com/path',
    'https://user:pass@app.example.com',
    'https://app.example.com?q=1',
    'https://app.example.com#hash',
    'ftp://app.example.com',
    'not-a-url',
  ]) {
    assert.equal(normalizeDeployOrigin(bad), null, bad)
  }
})

test('CH-SRV-15: parseArgs rejects origins Worker would reject', () => {
  assert.throws(
    () => parseArgs(['--origin', 'http://192.168.1.5:5173']),
    /--origin/,
  )
  assert.throws(
    () => parseArgs(['--origin', 'https://app.example.com/path']),
    /--origin/,
  )
  const ok = parseArgs(['--origin', 'https://app.example.com,https://app2.example.com'])
  assert.deepEqual(ok.origins, ['https://app.example.com', 'https://app2.example.com'])
})

test('CH-SRV-15: parseArgs accepts exact localhost http origin', () => {
  const ok = parseArgs(['--origin', 'http://localhost:5173'])
  assert.deepEqual(ok.origins, ['http://localhost:5173'])
})
