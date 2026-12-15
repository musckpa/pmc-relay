// §9.3 batched `POST /heads`: the front door must reject oversized or
// malformed gid batches before spending any Durable Object requests.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { HEAD_BATCH_MAX, parseHeadBatch } from '../head-batch.js'

const gid = (n) => String(n).padStart(22, 'G').slice(-22)

test('parseHeadBatch accepts a non-empty unique gid batch', () => {
  const gids = [gid(1), gid(2)]
  assert.deepEqual(parseHeadBatch(JSON.stringify({ gids })), { ok: true, gids })
})

test('parseHeadBatch rejects an empty, oversized or duplicated batch', () => {
  assert.deepEqual(parseHeadBatch(JSON.stringify({ gids: [] })), { ok: false, error: 'bad-gids' })
  const tooMany = Array.from({ length: HEAD_BATCH_MAX + 1 }, (_, i) => gid(i + 1))
  assert.deepEqual(parseHeadBatch(JSON.stringify({ gids: tooMany })), { ok: false, error: 'too-many' })
  assert.deepEqual(
    parseHeadBatch(JSON.stringify({ gids: [gid(1), gid(1)] })),
    { ok: false, error: 'bad-gids' },
  )
})

test('parseHeadBatch rejects malformed bodies and gid spellings', () => {
  for (const text of ['', 'not-json', '[]', '{}', JSON.stringify({ gids: [1] }),
    JSON.stringify({ gids: ['x'.repeat(21)] }), JSON.stringify({ gids: [gid(1)], extra: 1 })]) {
    assert.equal(parseHeadBatch(text).ok, false, text)
  }
})
