// §10.3 / §25.1: Admission DO per-class daily counts, quotaState, and federation/admin state.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { b64u } from '../crypto.js'
import { Admission, ADMISSION_DAILY_BUDGET } from '../admission.js'

const makeAdmission = (opts = {}) => {
  const db = new DatabaseSync(':memory:')
  const sql = { all: (q, ...p) => db.prepare(q).all(...p).map((r) => ({ ...r })) }
  let clock = opts.clock ?? Math.floor(Date.now() / 1000)
  const admission = new Admission({ sql, now: () => clock })
  return { admission, db, setClock: (n) => { clock = n } }
}

test('add accumulates per class per day and state rolls up quotaState', () => {
  const { admission } = makeAdmission()
  assert.equal(admission.add({ class: 'inbox', n: 10 }).ok, true)
  assert.equal(admission.add({ class: 'inbox', n: 5 }).ok, true)
  assert.equal(admission.add({ class: 'group', n: 3 }).ok, true)
  const st = admission.state()
  assert.equal(st.ok, true)
  assert.equal(st.today.total, 18)
  assert.deepEqual(st.today.byClass, { inbox: 15, group: 3 })
  assert.equal(st.quotaState, 'ok')
  assert.equal(st.dailyBudget, ADMISSION_DAILY_BUDGET)
  assert.equal(st.estimated, true)
})

// opt-6.1 §0.4 #1: thresholds 70 / 90 / 95 % of the upper bound (count × 1.20).
test('governor: 70/90/95 on the upper bound, legacy quotaState derived from it', () => {
  const { admission, setClock } = makeAdmission()
  const now = Math.floor(Date.now() / 1000)
  setClock(now)
  // 58,000 × 1.2 = 69.6 % → ok
  let r = admission.add({ class: 'inbox', n: 58_000 })
  assert.equal(r.ok, true)
  assert.equal(r.state, 'ok')
  assert.deepEqual(r.notices, [])
  // +1,000 → 70.8 % → throttle (legacy: still ok); announced once
  r = admission.add({ class: 'inbox', n: 1_000 })
  assert.equal(r.state, 'throttle')
  assert.equal(r.level, 'info')
  assert.deepEqual(r.notices, ['throttle'])
  assert.equal(admission.state().quotaState, 'ok')
  assert.deepEqual(admission.add({ class: 'inbox', n: 1 }).notices, [], 'same threshold is not re-announced')
  // 76,000 → 91.2 % → saver (legacy tight)
  r = admission.add({ class: 'inbox', n: 17_000 })
  assert.equal(r.state, 'saver')
  assert.deepEqual(r.notices, ['saver'])
  assert.equal(admission.state().quotaState, 'tight')
  // 79,200 → 95.04 % → frozen (legacy exhausted)
  r = admission.add({ class: 'inbox', n: 3_199 })
  assert.equal(r.state, 'frozen')
  assert.equal(r.level, 'crit')
  assert.equal(r.reservePct, 98)
  assert.equal(admission.state().quotaState, 'exhausted')
  assert.equal(admission.state().governor.calibrated, false)
})

test('governor only rises within a UTC day and resets at midnight', () => {
  const { admission, setClock, db } = makeAdmission()
  const now = Math.floor(Date.now() / 1000)
  setClock(now)
  admission.add({ class: 'inbox', n: 80_000 })
  assert.equal(admission.governor().state, 'frozen')
  // Counts can only grow, but even a manual correction cannot lower today's state.
  db.prepare('UPDATE admission SET n = 1').run()
  assert.equal(admission.governor().state, 'frozen')
  const d = new Date(now * 1000)
  setClock(Math.floor(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1) / 1000) + 5)
  assert.equal(admission.governor().state, 'ok')
})

test('an observed platform quota error freezes immediately', () => {
  const { admission } = makeAdmission()
  admission.add({ class: 'group', n: 10 })
  const r = admission.observe({ dim: 'do-rows-written' })
  assert.equal(r.state, 'frozen')
  assert.equal(r.dominant, 'do-rows-written')
  assert.equal(admission.state().quotaState, 'exhausted')
  assert.equal(admission.observe({ dim: 'anything-else' }).dominant, 'do-rows-written', 'first fact wins')
})

test('days roll over at UTC midnight', () => {
  const { admission, setClock } = makeAdmission()
  const now = Math.floor(Date.now() / 1000)
  setClock(now)
  assert.equal(admission.add({ class: 'inbox', n: 100 }).ok, true)
  // Advance past UTC midnight.
  const d = new Date(now * 1000)
  const nextMidnight = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1)
  setClock(Math.floor(nextMidnight / 1000) + 10)
  const st = admission.state()
  assert.equal(st.today.total, 0)
  assert.deepEqual(st.today.byClass, {})
})

test('set-fed-status and admins', () => {
  const { admission } = makeAdmission()
  assert.equal(admission.setFedStatus('unknown').ok, true)
  assert.equal(admission.state().fedStatus, 'unknown')
  assert.equal(admission.setFedStatus('blocked').ok, true)
  assert.equal(admission.state().fedStatus, 'blocked')

  const pub = 'ABCD'.repeat(22) // not a valid point; rejected
  assert.equal(admission.putAdmin({ pub }).why, 'bad-pub')

  const bytes = new Uint8Array(65)
  bytes[0] = 0x04
  const valid = b64u.enc(bytes)
  assert.equal(admission.putAdmin({ pub: valid }).ok, true)
  assert.equal(admission.state().adminCount, 1)
  assert.deepEqual(admission.state().admins, [valid])

  assert.equal(admission.removeAdmin({ pub: valid }).removed, true)
  assert.equal(admission.state().adminCount, 0)
})

test('admin limit is 3', () => {
  const { admission } = makeAdmission()
  for (let i = 0; i < 3; i += 1) {
    const bytes = new Uint8Array(65)
    bytes[0] = 0x04
    bytes[1] = i + 1
    const pub = b64u.enc(bytes)
    assert.equal(admission.putAdmin({ pub }).ok, true)
  }
  const bytes = new Uint8Array(65)
  bytes[0] = 0x04
  bytes[1] = 255
  const over = b64u.enc(bytes)
  const r = admission.putAdmin({ pub: over })
  assert.equal(r.ok, false)
  assert.equal(r.why, 'admin-limit')
  assert.equal(r.status, 409)
})

test('prune removes old days', () => {
  const { admission, setClock } = makeAdmission()
  const now = Math.floor(Date.now() / 1000)
  setClock(now)
  assert.equal(admission.add({ class: 'inbox', n: 5 }).ok, true)
  const d = new Date(now * 1000)
  const threeDaysAgo = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() - 3)
  setClock(Math.floor(threeDaysAgo / 1000))
  assert.equal(admission.add({ class: 'inbox', n: 50 }).ok, true)
  // Back to today; cutoff is 2 days ago, so the 3-day-old row is pruned.
  setClock(now)
  const pruned = admission.prune()
  assert.equal(pruned.removed, 1)
  const st = admission.state()
  assert.equal(st.today.total, 5)
})

test('node config round-trips in Admission meta without touching fed evidence', () => {
  const { admission } = makeAdmission()
  assert.equal(admission.getNodeConfig(), null)
  const saved = admission.setNodeConfig({
    mode: 'allowlist', groupMaxMembers: 50, allowlist: ['0x1111111111111111111111111111111111111111'],
  })
  assert.equal(saved.ok, true)
  assert.equal(typeof saved.updatedAt, 'number')
  assert.deepEqual(admission.getNodeConfig(), {
    mode: 'allowlist', groupMaxMembers: 50, allowlist: ['0x1111111111111111111111111111111111111111'],
  })
  // Counting and fed evidence are independent of operator settings.
  assert.equal(admission.state().fedStatus, 'off')
  const bad = admission.setNodeConfig({ mode: 'bogus' })
  assert.equal(bad.ok, false)
  assert.equal(bad.why, 'bad-mode')
  assert.equal(admission.getNodeConfig().mode, 'allowlist')

  // Direct DO patches are partial: other fields keep their stored values.
  const partial = admission.setNodeConfig({ groupMaxMembers: 100 })
  assert.equal(partial.ok, true)
  assert.equal(admission.getNodeConfig().mode, 'allowlist')
  assert.equal(admission.getNodeConfig().groupMaxMembers, 100)
  // opt-6.1 §0.4 #7: only the 20 / 50 / 100 tiers are accepted.
  assert.equal(admission.setNodeConfig({ groupMaxMembers: 70 }).ok, false)
  assert.equal(admission.getNodeConfig().groupMaxMembers, 100)
  assert.deepEqual(admission.getNodeConfig().allowlist, ['0x1111111111111111111111111111111111111111'])
})

// K16: each DO reports rows written / rows read; DO calls exclude the `~` meter rows; §6.6 per-group fair cap.
test('meter adds rows_w / rows_r dimensions without inflating DO calls', () => {
  const { admission } = makeAdmission()
  admission.add({ class: 'group', n: 10 })
  const r = admission.meter({ rows_w: 500, rows_r: 2_000, src: 'g:' + 'a'.repeat(64) })
  assert.equal(r.ok, true)
  assert.equal(r.srcRowsW, 500)
  assert.equal(r.activeGroups, 1)
  assert.equal(r.groupWriteCap, 40_000)
  const st = admission.state()
  assert.equal(st.today.total, 10, 'meter rows are not DO calls')
  assert.equal(st.today.byClass['~rows_w'], undefined)
  assert.deepEqual(st.governor.used, { do_req: 10, rows_w: 500, rows_r: 2_000 })
  // rows_w drives the state: 67,000 × 1.05 = 70.35 % → throttle.
  assert.equal(admission.meter({ rows_w: 66_500 }).state, 'throttle')
  assert.equal(admission.governor().dominant, 'rows_w')
})

test('fair cap shrinks with active groups and per-source totals accumulate', () => {
  const { admission } = makeAdmission()
  for (let i = 0; i < 20; i += 1) admission.meter({ rows_w: 1, src: `g:${'g'.repeat(10)}${i}` })
  const r = admission.meter({ rows_w: 99, src: `g:${'g'.repeat(10)}0` })
  assert.equal(r.srcRowsW, 100)
  assert.equal(r.activeGroups, 20)
  assert.equal(r.groupWriteCap, 5_000, 'clamped to the 5,000 floor')
  admission.meter({ rows_w: 1, src: 'l:' + 'r'.repeat(20) })
  assert.equal(admission.meter({ rows_w: 0, src: 'i:' + 'x'.repeat(20) }).activeGroups, 20, 'only g: sources are groups')
})

test('meter rejects malformed input', () => {
  const { admission } = makeAdmission()
  assert.equal(admission.meter({ rows_w: -1 }).ok, false)
  assert.equal(admission.meter({ rows_w: 1.5 }).ok, false)
  assert.equal(admission.meter({ rows_w: 1, src: 'x:bad' }).ok, false)
  assert.equal(admission.meter({ rows_w: 1, src: 'g:' + 'a'.repeat(200) }).ok, false)
})

test('fed reset: records a monotonic reset time and only clears a blocked fedStatus', () => {
  const { admission, setClock } = makeAdmission({ clock: 1_800_000_000 })
  assert.deepEqual(admission.fedResetAt(), { ok: true, resetAt: 0 })
  admission.setFedStatus('ok')
  const first = admission.resetFed()
  assert.equal(first.ok, true)
  assert.equal(first.resetAt, 1_800_000_000 * 1000 + 999, 'end of that second, so an earlier block in it is covered')
  assert.equal(first.fedStatus, 'ok', 'delivery evidence is kept')
  const again = admission.resetFed()
  assert.ok(again.resetAt > first.resetAt, 'never goes backwards, even in the same second')
  admission.setFedStatus('blocked')
  setClock(1_800_000_100)
  const third = admission.resetFed()
  assert.equal(third.fedStatus, 'unknown')
  assert.equal(admission.fedResetAt().resetAt, third.resetAt)
  assert.equal(admission.state().fedStatus, 'unknown')
})
