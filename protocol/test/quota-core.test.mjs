// opt-6.1 §10.1: governor spec table. Expected values are hand-written (not generated from the implementation); thresholds 70/90/95 (§0.4 #1).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  QUOTA_RESERVE_DEFAULT, QUOTA_T_DEFAULT, ReqCounter, admitWrite, batchWindowMs, crossed, evaluate,
  legacyQuotaState, matchRevoked, mergeState, meterUnits, nextResetMs, parseQuotaT, parseReservePct,
  reportPacing, resumeAt, retryDelayMs, utcDay, RowMeter, groupLocalState, groupWriteCap, maxState,
} from '../quota-core.js'

test('defaults are the 2026-11-23 decisions', () => {
  assert.deepEqual([...QUOTA_T_DEFAULT], [70, 90, 95])
  assert.equal(QUOTA_RESERVE_DEFAULT, 98)
})

test('spec table: usage → state', () => {
  const rows = [
    [{}, 'ok'],
    [{ rows_w: 66_000 }, 'ok'], //       69.3 %
    [{ rows_w: 70_000 }, 'throttle'], // 73.5 %
    [{ rows_w: 86_000 }, 'saver'], //    90.3 %
    [{ rows_w: 88_000 }, 'saver'], //    92.4 %
    [{ rows_w: 90_500 }, 'frozen'], //   95.03 %
    [{ do_req: 58_400 }, 'throttle'], // ×1.20 = 70.08 %
    [{ gbs: 7_000 }, 'throttle'], //     ×1.30 = 70 %
  ]
  for (const [used, want] of rows) assert.equal(evaluate(used).state, want, JSON.stringify(used))
  assert.equal(evaluate({ gbs: 7_000 }).dominant, 'gbs')
  assert.equal(evaluate({ rows_w: 10, do_req: 90_000 }).dominant, 'do_req')
  assert.equal(evaluate({}, { observedExhausted: true }).state, 'frozen')
  assert.equal(evaluate({ rows_w: 70_000 }).level, 'info')
  assert.equal(evaluate({ do_req: 50_000 }, { limits: { do_req: 1_000_000 } }).state, 'ok')
})

test('malformed env never loosens the governor', () => {
  assert.deepEqual(parseQuotaT('70,90,95'), [70, 90, 95])
  assert.deepEqual(parseQuotaT('60, 80, 90'), [60, 80, 90])
  assert.deepEqual(parseQuotaT('90,70,95'), [70, 90, 95])
  assert.deepEqual(parseQuotaT('70,90'), [70, 90, 95])
  assert.deepEqual(parseQuotaT('70,90,101'), [70, 90, 95])
  assert.equal(parseReservePct(undefined), 98)
  assert.equal(parseReservePct('99'), 99)
  assert.equal(parseReservePct('94'), 98, 'reserve must be above the frozen threshold')
  assert.equal(parseReservePct('abc'), 98)
})

test('a UTC day only rises; a new day starts over', () => {
  const day = '2026-11-23'
  assert.equal(mergeState({ day, state: 'saver' }, { day, state: 'ok', level: 'ok' }).state, 'saver')
  assert.equal(mergeState({ day, state: 'saver' }, { day, state: 'frozen' }).state, 'frozen')
  assert.equal(mergeState({ day, state: 'frozen' }, { day: '2026-11-24', state: 'ok' }).state, 'ok')
  assert.deepEqual(crossed('ok', 'saver'), ['saver'], 'no back-fill of skipped levels (§12.2 #9)')
  assert.deepEqual(crossed('saver', 'saver'), [])
  assert.deepEqual(crossed('frozen', 'ok'), [])
})

test('reserve lane: app stops at frozen, commit continues to the reserve', () => {
  assert.deepEqual(admitWrite({ state: 'saver', kind: 'app' }), { ok: true })
  assert.equal(admitWrite({ state: 'frozen', kind: 'app', pct: 95 }).ok, false)
  assert.equal(admitWrite({ state: 'frozen', kind: 'commit', pct: 97.9 }).ok, true)
  assert.equal(admitWrite({ state: 'frozen', kind: 'commit', pct: 98 }).ok, false)
  assert.equal(admitWrite({ state: 'frozen', kind: 'commit', pct: 50, reservePct: 99 }).ok, true)
})

test('legacy quotaState mapping for /_probe', () => {
  assert.equal(legacyQuotaState('ok'), 'ok')
  assert.equal(legacyQuotaState('throttle'), 'ok')
  assert.equal(legacyQuotaState('saver'), 'tight')
  assert.equal(legacyQuotaState('frozen'), 'exhausted')
})

test('reset, resume, batch window and retry delay', () => {
  const now = Date.UTC(2026, 11, 31, 23, 59)
  assert.equal(utcDay(now), '2026-12-31')
  assert.equal(nextResetMs(now), Date.UTC(2027, 0, 1))
  assert.equal(resumeAt(now, () => 0), Date.UTC(2027, 0, 1) + 600_000)
  assert.ok(resumeAt(now, () => 0.999) < Date.UTC(2027, 0, 1) + 1_200_000)
  assert.equal(batchWindowMs('ok', 10), 50)
  assert.equal(batchWindowMs('ok', 31), 2_000)
  assert.equal(batchWindowMs('throttle'), 2_000)
  assert.equal(batchWindowMs('saver'), 10_000)
  assert.equal(batchWindowMs('frozen'), 10_000)
  assert.equal(retryDelayMs(0, () => 0.5), 5_000)
  assert.equal(retryDelayMs(9, () => 0.5), 1_800_000)
  assert.equal(retryDelayMs(1, () => 0), 21_000)
})

test('20:1 inbound WebSocket accounting, units and report pacing', () => {
  const c = new ReqCounter()
  c.wsMsg(19)
  assert.equal(c.take(), 0)
  c.wsMsg(1)
  c.http(2)
  assert.equal(c.take(), 3)
  assert.equal(meterUnits({ rows_w: 1 }), 1)
  assert.equal(meterUnits({ rows_r: 50 }), 1)
  assert.deepEqual(reportPacing(10), { reportEvery: 500, reportSec: 600 })
  assert.deepEqual(reportPacing(95), { reportEvery: 20, reportSec: 60 })
})

test('revocation feed matches only (addr, device-hash) pairs', () => {
  const hit = matchRevoked([{ addr: 'a', dh: '1' }], [
    { addr: 'a', dh: '1' }, { addr: 'a', dh: '2' }, { addr: 'b', dh: '1' }, { addr: null, dh: '1' },
  ])
  assert.equal(hit.length, 1)
})

test('group fair cap and local state (§6.6)', () => {
  assert.equal(groupWriteCap(1), 40_000)
  assert.equal(groupWriteCap(2), 25_000)
  assert.equal(groupWriteCap(100), 5_000)
  assert.equal(groupLocalState(0, 10_000), 'ok')
  assert.equal(groupLocalState(7_000, 10_000), 'throttle')
  assert.equal(groupLocalState(9_000, 10_000), 'saver')
  assert.equal(groupLocalState(10_000, 10_000), 'frozen')
  assert.equal(maxState('ok', 'saver'), 'saver')
  assert.equal(maxState('frozen', 'throttle'), 'frozen')
})

test('RowMeter reads cursor counters and paces reports', () => {
  let t = 0
  const m = new RowMeter({ every: 300, maxAgeMs: 300_000, now: 0 })
  const fakeCursor = (rows, r, w) => Object.assign([...rows][Symbol.iterator] ? rows : [], { rowsRead: r, rowsWritten: w })
  const sql = m.wrap(() => fakeCursor([{ a: 1 }], 4, 2))
  assert.deepEqual(sql.all('SELECT 1'), [{ a: 1 }])
  assert.equal(m.rows_r, 4)
  assert.equal(m.rows_w, 2)
  assert.equal(m.due(t), false)
  t = 300_000
  assert.equal(m.due(t), true, 'time-based report for a quiet DO')
  const d = m.take(t)
  assert.deepEqual(d, { rows_r: 4, rows_w: 2 })
  assert.equal(m.take(t), null)
  m.restore(d)
  assert.equal(m.rows_w, 2)
  for (let i = 0; i < 149; i += 1) sql.all('INSERT')
  assert.equal(m.due(t), true, '300 written rows → report')
})

