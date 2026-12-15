import { test } from 'node:test'
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { Admission } from '../admission.js'

const makeAdmission = () => {
  const db = new DatabaseSync(':memory:')
  const sql = { all: (q, ...p) => db.prepare(q).all(...p).map((r) => ({ ...r })) }
  let clock = Math.floor(Date.now() / 1000)
  return { admission: new Admission({ sql, now: () => clock }) }
}

const A = '0x1111111111111111111111111111111111111111'

test('SRV-07: first partial patch merges over provided env fallback, not hardcoded private', () => {
  const { admission } = makeAdmission()
  const base = { mode: 'open', groupMaxMembers: 20, allowlist: [] }
  const r = admission.setNodeConfig({ groupMaxMembers: 50 }, base)
  assert.equal(r.ok, true)
  assert.deepEqual(admission.getNodeConfig(), { mode: 'open', groupMaxMembers: 50, allowlist: [] })
})

test('SRV-07: the front-door baseline carries read-only fields and still applies', () => {
  const { admission } = makeAdmission()
  // Shape returned by readRuntimeConfig(): effective config plus read-only fields.
  const base = {
    mode: 'allowlist', groupMaxMembers: 20, allowlist: [A],
    source: 'env', updatedAt: null, gov: { state: 'ok' },
  }
  const r = admission.setNodeConfig({ groupMaxMembers: 50 }, base)
  assert.equal(r.ok, true)
  assert.deepEqual(admission.getNodeConfig(), {
    mode: 'allowlist', groupMaxMembers: 50, allowlist: [A],
  })
})
