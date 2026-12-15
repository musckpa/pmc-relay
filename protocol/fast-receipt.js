/**
 * §7.10 single-downgrade authority (stateless receipt + durable consumed mark).
 *
 * A `202 pushed` is ephemeral and must not write an inbox row. It returns a
 * short-lived HMAC receipt bound to the exact Drop identity. A later
 * `retry:true` may only write durably if the receipt verifies and its
 * `(token hash, id)` consumed marker has not been used. The marker lives in
 * Durable Object storage, so eviction/hibernation cannot refill the one-shot
 * allowance. Only counts are observable here; ids, hashes and ciphertext are
 * never logged.
 */
import { b64u, hmacMac, randomSecret, sha256, te } from './crypto.js'
import { canon } from './canon.js'

// Must exceed the §7.10 RTT bound T (clamped to at most 30s).
export const FAST_RECEIPT_TTL_SEC = 60
export const FAST_RECEIPT_KEY = 'inboxFastReceiptKey'
const consumedKey = (hash, id) => `inboxFastConsumed:${hash}:${id}`
const bad = (code) => ({ ok: false, code })

/** Constant-time equality over base64url strings of equal length. */
const same = (a, b) => {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i += 1) diff |= a.charCodeAt(i) ^ b.charCodeAt(i)
  return diff === 0
}

// Two concurrent pushed requests in one DO must not each generate (and
// overwrite) the key. This cache only dedupes in-flight calls; after eviction
// the persisted key is read again.
const keyPromises = new WeakMap()

/** Generate once and persist; a hibernated/restarted DO must reuse the key. */
export function ensureFastReceiptKey(storage) {
  const pending = keyPromises.get(storage)
  if (pending !== undefined) return pending
  const task = (async () => {
    const saved = await storage.get(FAST_RECEIPT_KEY)
    if (typeof saved === 'string' && saved.length >= 43) return b64u.dec(saved)
    const key = randomSecret()
    await storage.put(FAST_RECEIPT_KEY, key)
    return b64u.dec(key)
  })()
  keyPromises.set(storage, task)
  task.catch(() => { keyPromises.delete(storage) })
  return task
}

const macFor = (key, hash, id, ts, ctHash, kind, exp) =>
  hmacMac(key, canon('inbox-fast-receipt', [
    ['s', hash], ['s', id], ['n', ts], ['b', ctHash], ['s', kind], ['n', exp],
  ]))

/** Opaque receipt for a successful ephemeral push. No message content is embedded. */
export async function issueFastReceipt({
  key, hash, id, ts, ct, kind = 'msg', nowSec,
}) {
  if (!Number.isSafeInteger(ts) || typeof ct !== 'string') return null
  const exp = Math.floor(nowSec) + FAST_RECEIPT_TTL_SEC
  const mac = await macFor(key, hash, id, ts, await sha256(te.encode(ct)), kind, exp)
  return b64u.enc(te.encode(JSON.stringify({ v: 1, exp, mac: b64u.enc(mac) })))
}

/**
 * Verify receipt integrity and binding without consuming it. The returned
 * marker is written by InboxStore in the same synchronous step as the durable
 * row, so offline/quota/full outcomes never burn the one-shot allowance.
 */
export async function verifyFastReceipt({
  key, hash, id, ts, ct, kind = 'msg', receipt, nowSec,
}) {
  if (typeof receipt !== 'string' || receipt.length === 0 || receipt.length > 512) return bad('bad-receipt')
  let parsed
  try {
    parsed = JSON.parse(new TextDecoder().decode(b64u.dec(receipt)))
  } catch {
    return bad('bad-receipt')
  }
  if (!parsed || parsed.v !== 1 || !Number.isSafeInteger(parsed.exp)) return bad('bad-receipt')
  if (parsed.exp <= Math.floor(nowSec)) return bad('receipt-expired')

  const expected = await macFor(key, hash, id, ts, await sha256(te.encode(ct)), kind, parsed.exp)
  if (!same(parsed.mac, b64u.enc(expected))) return bad('bad-receipt')
  return { ok: true, marker: consumedKey(hash, id), exp: parsed.exp }
}

/**
 * Standalone/KV form of the one-shot claim. Production uses verifyFastReceipt
 * plus InboxStore's SQL marker instead, so the marker and the row commit together.
 */
export async function consumeFastReceipt(args) {
  const verified = await verifyFastReceipt(args)
  if (!verified.ok) return verified
  const used = await args.storage.get(verified.marker)
  if (used !== undefined && used !== null) return bad('receipt-used')
  await args.storage.put(verified.marker, verified.exp)
  return { ok: true }
}
