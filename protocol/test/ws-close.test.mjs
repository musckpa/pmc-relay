// Close codes: before echoing, keep only the codes the spec allows to be sent.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { safeCloseCode } from '../ws-close.js'

test('codes that may be sent pass through unchanged', () => {
  for (const code of [1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014, 3000, 3999, 4000, 4999]) {
    assert.equal(safeCloseCode(code), code, String(code))
  }
})

test('the reserved codes 1004, 1005, 1006 and 1015 become a normal close', () => {
  for (const code of [1004, 1005, 1006, 1015]) assert.equal(safeCloseCode(code), 1000, String(code))
})

test('codes the standard leaves undefined become a normal close', () => {
  for (const code of [0, 1, 999, 1016, 1999, 2000, 2999, 5000, 65535, -1, -1000]) {
    assert.equal(safeCloseCode(code), 1000, String(code))
  }
})

test('anything that is not an integer becomes a normal close', () => {
  for (const code of [1.5, NaN, Infinity, -Infinity, '1000', '1001', null, undefined, {}, [], true]) {
    assert.equal(safeCloseCode(code), 1000, String(code))
  }
})

test('the codes this worker itself closes with are all sendable', () => {
  for (const code of [1000, 1003, 1008, 1009, 1011]) assert.equal(safeCloseCode(code), code, String(code))
})
