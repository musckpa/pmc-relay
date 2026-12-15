import { test } from 'node:test'
import assert from 'node:assert/strict'
import { Limits } from '../limits.js'

test('checkLogCreate caps room creation attempts per hour', () => {
  const l = new Limits({ logCreatesPerHour: 2 })
  assert.equal(l.checkLogCreate(1000).ok, true)
  assert.equal(l.checkLogCreate(1000).ok, true)
  const blocked = l.checkLogCreate(1000)
  assert.equal(blocked.ok, false)
  assert.equal(blocked.why, 'log-create-rate')
  assert.equal(l.checkLogCreate(1000 + 3_600_001).ok, true)
})
