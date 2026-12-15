// §9.3 batched head polling. The gid is a 128-bit random group id, so knowing
// it is the capability; the front door still caps the batch before spending
// Durable Object requests.
const GID_RE = /^[A-Za-z0-9_-]{22}$/

export const HEAD_BATCH_MAX = 100
export const HEAD_BATCH_BODY_MAX = 8 * 1024

const isRecord = (v) => typeof v === 'object' && v !== null && !Array.isArray(v)

/**
 * Parse one `POST /heads` body. Unknown fields, duplicates and gid spellings
 * are rejected rather than silently dropped, so a caller cannot smuggle more
 * than `HEAD_BATCH_MAX` lookups into one request.
 */
export function parseHeadBatch(text, max = HEAD_BATCH_MAX) {
  if (typeof text !== 'string' || text.length > HEAD_BATCH_BODY_MAX) {
    return { ok: false, error: 'bad-request' }
  }
  let body
  try { body = JSON.parse(text) } catch { return { ok: false, error: 'bad-json' } }
  if (!isRecord(body) || Object.keys(body).length !== 1 || !Array.isArray(body.gids)) {
    return { ok: false, error: 'bad-request' }
  }
  const gids = body.gids
  if (gids.length < 1 || gids.length > max) {
    return { ok: false, error: gids.length > max ? 'too-many' : 'bad-gids' }
  }
  const seen = new Set()
  for (const gid of gids) {
    if (typeof gid !== 'string' || !GID_RE.test(gid) || seen.has(gid)) {
      return { ok: false, error: 'bad-gids' }
    }
    seen.add(gid)
  }
  return { ok: true, gids }
}
