// P7 node deploy endpoints: the Admission DO binding + migration, and the /_probe and /_status routes must exist.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

const cfg = JSON.parse(readFileSync(fileURLToPath(new URL('../wrangler.jsonc', import.meta.url)), 'utf8'))
const src = readFileSync(fileURLToPath(new URL('../src/index.js', import.meta.url)), 'utf8')
const core = readFileSync(fileURLToPath(new URL('../../protocol/admission.js', import.meta.url)), 'utf8')

test('admission durable object is bound and migrated', () => {
  assert.ok(
    cfg.durable_objects.bindings.some((b) => b.name === 'ADMISSION' && b.class_name === 'AdmissionDO'),
    'ADMISSION binding',
  )
  assert.ok(
    cfg.migrations.some((m) => m.tag === 'v9' && (m.new_sqlite_classes ?? []).includes('AdmissionDO')),
    'AdmissionDO sqlite class migration v9',
  )
  assert.ok(/export class AdmissionDO extends DurableObject/.test(src), 'AdmissionDO class is exported')
  assert.ok(/new Admission\(\{/.test(src), 'AdmissionDO uses the shared Admission core')
})

test('/_probe is public and in NODE_OPEN', () => {
  assert.match(src, /url\.pathname === '\/_probe'/)
  assert.match(src, /const NODE_OPEN = new Set\(\[\'\/', '\/_meta', '\/claim', '\/claim\/nonce', '\/_probe'\]\)/)
  assert.match(src, /node-exhausted/)
  assert.match(src, /node-tight/)
  assert.match(src, /quota429/)
})

test('fed status is evidence-based, never assumed ok from a feature flag', () => {
  assert.match(src, /if \(env\.FED_OUT === '1'\) fedStatus = 'unknown'/)
  assert.ok(!/if \(env\.FED_OUT === '1'\) fedStatus = 'ok'/.test(src))
  assert.match(src, /op: 'set-fed-status'/)
  assert.match(src, /box\.fedStatus !== 'unknown'/)
})

test('/_status is owner PoP and returns quota/fed/claimed/build', () => {
  assert.match(src, /url\.pathname === '\/_status' && req\.method === 'GET'/)
  assert.match(src, /mgmtAuth\(env, req, url, (?:''|text), secret(?:, runtime)?\)/)
  assert.match(src, /quotaState/)
  assert.match(src, /fedStatus/)
  assert.match(src, /claimed/)
  assert.match(src, /build: await nodeBuild\(env\)/)
  assert.match(src, /admissionStub\(env\)/)
})

test('admission core exposes quota thresholds and admin limit', () => {
  assert.ok(/ADMISSION_DAILY_BUDGET = 100_000/.test(core))
  // opt-6.1 §0.4 #1: thresholds come from quota-core (70 / 90 / 95), not local literals.
  assert.ok(/from '\.\/quota-core\.js'/.test(core))
  assert.ok(/ADMISSION_OK_PCT = QUOTA_T_DEFAULT\[1\] \/ 100/.test(core))
  assert.ok(/ADMISSION_TIGHT_PCT = QUOTA_T_DEFAULT\[2\] \/ 100/.test(core))
  assert.ok(/ADMISSION_MAX_ADMINS = 3/.test(core))
})

test('DO calls are sampled in isolate memory and flushed via ctx.waitUntil (§10.3)', () => {
  // Wrapper must expose ctx and flush on every route, including early returns.
  assert.match(src, /async fetch\(req, env, ctx\)/)
  assert.match(src, /_admissionFlushDueNow\(env, ctx\)/)
  assert.match(src, /ctx\.waitUntil\(_admissionFlush\(env, d\)\)/)
  // Representative DO call sites must record into the sampling counters.
  assert.match(src, /_admissionRecord\(env, 'INBOX'\)/)
  assert.match(src, /_admissionRecord\(env, 'GROUP'\)/)
  assert.match(src, /_admissionRecord\(env, 'ROOM'\)/)
  assert.match(src, /_admissionRecord\(env, 'NODE'\)/)
  assert.match(src, /_admissionRecord\(env, 'GUESTS'\)/)
  // Flush threshold: 100 calls or 5 minutes.
  assert.match(src, /c\.n >= 100 \|\| now - c\.lastFlush >= 5 \* 60_000/)
})

test('/admins is owner PoP with GET/PUT/DELETE wired to admission DO', () => {
  assert.match(src, /url\.pathname === '\/admins'/)
  assert.match(src, /op: 'admins-list'/)
  assert.match(src, /op: 'admins-put'/)
  assert.match(src, /op: 'admins-remove'/)
  // The core returns { ok:false, why, status }; the route must propagate status, not look for `error`.
  assert.match(src, /r\?\.ok === false \? \(r\.status \?\? 400\) : 200/)
})
