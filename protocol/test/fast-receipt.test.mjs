// §7.10: a pushed fast path may only be downgraded once, with a server-authored receipt.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  consumeFastReceipt,
  ensureFastReceiptKey,
  issueFastReceipt,
  FAST_RECEIPT_KEY,
} from '../fast-receipt.js'

const memory = () => {
  const rows = new Map()
  return {
    get: async (k) => rows.get(k),
    put: async (k, v) => { rows.set(k, v) },
    rows,
  }
}

const base = () => ({
  hash: 'H'.repeat(43),
  id: 'A'.repeat(16),
  ts: 1_800_000_000,
  ct: 'AQID',
  kind: 'msg',
  nowSec: 1_800_000_000,
})

test('fast receipt key is generated once and survives a DO restart', async () => {
  const storage = memory()
  const first = await ensureFastReceiptKey(storage)
  const second = await ensureFastReceiptKey(storage)
  assert.equal(first.length, 32)
  assert.deepEqual(second, first)
  assert.equal(typeof storage.rows.get(FAST_RECEIPT_KEY), 'string')
})

test('concurrent DO calls share one receipt key', async () => {
  const storage = memory()
  const [a, b] = await Promise.all([ensureFastReceiptKey(storage), ensureFastReceiptKey(storage)])
  assert.deepEqual(a, b)
  assert.equal(storage.rows.size, 1)
})

test('a receipt authorizes exactly one durable downgrade', async () => {
  const storage = memory()
  const key = await ensureFastReceiptKey(storage)
  const b = base()
  const receipt = await issueFastReceipt({ key, ...b })
  assert.equal(typeof receipt, 'string')

  assert.deepEqual(await consumeFastReceipt({ key, storage, ...b, receipt }), { ok: true })
  const replay = await consumeFastReceipt({ key, storage, ...b, receipt })
  assert.deepEqual(replay, { ok: false, code: 'receipt-used' })
})

test('a receipt is bound to hash, id, ts, ciphertext and kind', async () => {
  const storage = memory()
  const key = await ensureFastReceiptKey(storage)
  const b = base()
  const receipt = await issueFastReceipt({ key, ...b })

  for (const change of [
    { hash: 'J'.repeat(43) },
    { id: 'B'.repeat(16) },
    { ts: b.ts + 1 },
    { ct: 'AQIE' },
    { kind: 'ctl' },
  ]) {
    assert.deepEqual(
      await consumeFastReceipt({ key, storage, ...b, ...change, receipt }),
      { ok: false, code: 'bad-receipt' },
    )
  }
})

test('a tampered or expired receipt is rejected without consuming the marker', async () => {
  const storage = memory()
  const key = await ensureFastReceiptKey(storage)
  const b = base()
  const receipt = await issueFastReceipt({ key, ...b })
  const tampered = receipt.slice(0, -2) + (receipt.endsWith('A') ? 'BQ' : 'AQ')

  assert.deepEqual(
    await consumeFastReceipt({ key, storage, ...b, receipt: tampered }),
    { ok: false, code: 'bad-receipt' },
  )
  assert.equal(storage.rows.size, 1) // only the receipt key

  assert.deepEqual(
    await consumeFastReceipt({ key, storage, ...b, receipt, nowSec: b.nowSec + 61 }),
    { ok: false, code: 'receipt-expired' },
  )
  assert.equal(storage.rows.size, 1)
})
