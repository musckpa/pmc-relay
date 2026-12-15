/**
 * Guest admission tickets (transport-v2 §7.9).
 *
 * An invitee without a home can redeem an `IntroGuestTicket` that the
 * inviter's node owner signed. The ticket is deliberately **not** bound to a
 * device: the first device that presents it with a valid PoP claims it, and
 * the node records that device as an allowlisted guest. `inviteId` is unique,
 * so one invite yields at most one guest, and the nonce row makes a retry of
 * the *same* redemption a 409 (idempotent) instead of a second claim.
 *
 * Wire: `base64url(canon('intro-guest-ticket', fields) ‖ sig[64])`.
 * Redeem PoP: the device signs
 * `canon('guest-redeem', [sha256(ticketText), devicePub, ts])`
 * with its P-256 device key; the node checks ±120 s. The ticket's own expiry
 * and one-use rule, not the timestamp, are what stop replay.
 */
import { b64u, sha256, te } from './crypto.js'
import { canon, decodeCanon } from './canon.js'

export const GUEST_TICKET_MAX_CHARS = 4096
export const GUEST_SIG_BYTES = 64
export const GUEST_MAX_TTL_SEC = 7 * 24 * 3600
export const GUEST_MAX_QUOTA = 1000
export const GUEST_POP_SKEW_SEC = 120
export const GUEST_DEVICE_BYTES = 65
export const GUEST_PRUNE_MAX = 200

const P256_POINT_PREFIX = 0x04
const TICKET_TYPE = 'intro-guest-ticket'

export class GuestError extends Error {
  constructor(code) {
    super('guest-' + code)
    this.name = 'GuestError'
    this.code = code
  }
}

/**
 * Canonical `https://host` origin for guest tickets. The node may pass a
 * `wss://` origin (PUBLIC_URL unset, derived from the request host); tickets
 * are always pinned to the https origin, and verifyIntroGuestTicket compares
 * the strings exactly, so the DO must normalise to https (SRV-06).
 */
export const guestNodeOrigin = (value) => {
  if (typeof value !== 'string' || value.length === 0 || value.length > 200) return null
  let url
  try { url = new URL(value) } catch { return null }
  if (url.username || url.password || url.search || url.hash) return null
  if (url.pathname !== '/' && url.pathname !== '') return null
  if (url.protocol !== 'https:' && url.protocol !== 'wss:') return null
  return `https://${url.host.toLowerCase()}`
}

const canonicalNode = (value) => {
  if (typeof value !== 'string' || value.length > 200) return null
  let url
  try { url = new URL(value) } catch { return null }
  if (url.protocol !== 'https:') return null
  if (url.username || url.password || url.search || url.hash) return null
  if (url.pathname !== '/' && url.pathname !== '') return null
  return url.origin === value ? value : null
}

const fieldString = (field) => {
  if (!field || field[0] !== 's') throw new GuestError('bad-ticket')
  return field[1]
}

const fieldBytes = (field) => {
  if (!field || field[0] !== 'b') throw new GuestError('bad-ticket')
  return field[1]
}

const fieldInt = (field) => {
  if (!field || field[0] !== 'n') throw new GuestError('bad-ticket')
  return field[1]
}

const sameBytes = (a, b) => a.length === b.length && a.every((v, i) => v === b[i])

export const guestTicketFields = (ticket) => [
  ['s', ticket.node],
  ['b', ticket.inviteId],
  ['n', ticket.quota],
  ['n', ticket.exp],
  ['b', ticket.nonce],
  ['b', ticket.ownerPub],
]

const checkShape = (ticket, now, maxTtlSec) => {
  if (canonicalNode(ticket.node) === null) throw new GuestError('bad-node')
  if (ticket.inviteId.length !== 16) throw new GuestError('bad-ticket')
  if (!Number.isSafeInteger(ticket.quota) || ticket.quota < 1 || ticket.quota > GUEST_MAX_QUOTA) {
    throw new GuestError('bad-quota')
  }
  if (!Number.isSafeInteger(ticket.exp) || ticket.exp <= now) throw new GuestError('expired')
  if (ticket.exp > now + maxTtlSec) throw new GuestError('too-long')
  if (ticket.nonce.length < 8 || ticket.nonce.length > 32) throw new GuestError('bad-ticket')
  if (ticket.ownerPub.length !== GUEST_DEVICE_BYTES || ticket.ownerPub[0] !== P256_POINT_PREFIX) {
    throw new GuestError('bad-owner')
  }
}

/** Structural decode; the caller must still verify the signature. */
export function decodeIntroGuestTicket(text) {
  if (typeof text !== 'string' || text.length === 0 || text.length > GUEST_TICKET_MAX_CHARS) {
    throw new GuestError('bad-ticket')
  }
  let raw
  try { raw = b64u.dec(text) } catch { throw new GuestError('bad-ticket') }
  if (raw.length <= GUEST_SIG_BYTES) throw new GuestError('bad-ticket')

  const signed = raw.slice(0, raw.length - GUEST_SIG_BYTES)
  const sig = raw.slice(raw.length - GUEST_SIG_BYTES)
  let decoded
  try { decoded = decodeCanon(signed) } catch { throw new GuestError('bad-ticket') }
  if (decoded.type !== TICKET_TYPE || decoded.fields.length !== 6) {
    throw new GuestError('bad-ticket')
  }
  const ticket = {
    node: fieldString(decoded.fields[0]),
    inviteId: fieldBytes(decoded.fields[1]),
    quota: fieldInt(decoded.fields[2]),
    exp: fieldInt(decoded.fields[3]),
    nonce: fieldBytes(decoded.fields[4]),
    ownerPub: fieldBytes(decoded.fields[5]),
  }
  if (!sameBytes(canon(TICKET_TYPE, guestTicketFields(ticket)), signed)) {
    throw new GuestError('bad-ticket')
  }
  return { ticket, sig, signed }
}

export const encodeIntroGuestTicket = (ticket, sig) => {
  if (!(sig instanceof Uint8Array) || sig.length !== GUEST_SIG_BYTES) {
    throw new GuestError('bad-sig')
  }
  return b64u.enc(new Uint8Array([...canon(TICKET_TYPE, guestTicketFields(ticket)), ...sig]))
}

/**
 * Verify signature, node scope, expiry, quota and owner key.
 * `ownerPubs` are base64url raw P-256 points trusted for this node.
 */
export async function verifyIntroGuestTicket({
  ticket: text, node, ownerPubs, now, maxTtlSec = GUEST_MAX_TTL_SEC,
}) {
  let decoded
  try { decoded = decodeIntroGuestTicket(text) } catch (e) {
    return { ok: false, why: e instanceof GuestError ? e.code : 'bad-ticket' }
  }
  const t = decoded.ticket
  try { checkShape(t, now, maxTtlSec) } catch (e) {
    return { ok: false, why: e instanceof GuestError ? e.code : 'bad-ticket' }
  }
  if (t.node !== node) return { ok: false, why: 'wrong-node' }
  if (!ownerPubs.includes(b64u.enc(t.ownerPub))) return { ok: false, why: 'unknown-owner' }

  let key
  try {
    key = await crypto.subtle.importKey(
      'raw', t.ownerPub, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'],
    )
  } catch {
    return { ok: false, why: 'bad-owner' }
  }
  let ok = false
  try {
    ok = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' }, key, decoded.sig, decoded.signed,
    )
  } catch { ok = false }
  return ok ? { ok: true, ticket: t } : { ok: false, why: 'bad-sig' }
}

/** The exact bytes the device signs to redeem; also the §22 `guest-redeem` preimage. */
export async function guestRedeemBytes({ ticket, devicePub, ts }) {
  const hash = await sha256(te.encode(ticket))
  return canon('guest-redeem', [['b', hash], ['b', devicePub], ['n', ts]])
}

/** Verify only the device PoP (ticket verification is separate). */
export async function verifyGuestRedeem({ ticket, devicePub, ts, sig, now }) {
  if (!(devicePub instanceof Uint8Array) || devicePub.length !== GUEST_DEVICE_BYTES
    || devicePub[0] !== P256_POINT_PREFIX) {
    return { ok: false, why: 'bad-device' }
  }
  if (!(sig instanceof Uint8Array) || sig.length !== GUEST_SIG_BYTES) {
    return { ok: false, why: 'bad-sig' }
  }
  if (!Number.isSafeInteger(ts) || Math.abs(now - ts) > GUEST_POP_SKEW_SEC) {
    return { ok: false, why: 'bad-ts' }
  }
  let key
  try {
    key = await crypto.subtle.importKey(
      'raw', /** @type {BufferSource} */ (devicePub),
      { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'],
    )
  } catch {
    return { ok: false, why: 'bad-device' }
  }
  let ok = false
  try {
    ok = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' }, key, /** @type {BufferSource} */ (sig),
      await guestRedeemBytes({ ticket, devicePub, ts }),
    )
  } catch { ok = false }
  return ok ? { ok: true } : { ok: false, why: 'bad-sig' }
}

const unauthorized = () => ({ status: 401, error: 'unauthorized' })

/**
 * Durable guest redemption records. As with InboxStore, the SQL adapter is
 * synchronous inside a Durable Object, so the check-then-insert below cannot
 * interleave with another request; the UNIQUE constraints are the backstop.
 */
export class GuestStore {
  #sql
  #node
  #ownerPubs
  #now

  /**
   * @param {{ sql: { all: (q: string, ...p: any[]) => any[] }, node: string,
   *   ownerPubs: readonly string[], now?: () => number }} opts
   */
  constructor(opts) {
    const { sql, node, ownerPubs, now = () => Math.floor(Date.now() / 1000) } = opts ?? {}
    if (!sql || typeof sql.all !== 'function') throw new Error('guest-sql-missing')
    if (canonicalNode(node) !== node) throw new Error('guest-node-missing')
    if (!Array.isArray(ownerPubs)) throw new Error('guest-owner-missing')
    this.#sql = sql
    this.#node = node
    this.#ownerPubs = ownerPubs
    this.#now = now
    sql.all(`CREATE TABLE IF NOT EXISTS guests (
      nonce TEXT PRIMARY KEY, ticketHash TEXT NOT NULL,
      inviteId TEXT NOT NULL UNIQUE, node TEXT NOT NULL, devicePub TEXT NOT NULL,
      quota INTEGER NOT NULL, exp INTEGER NOT NULL, redeemedAt INTEGER NOT NULL
    )`)
    sql.all('CREATE INDEX IF NOT EXISTS guests_device ON guests (devicePub)')
    // A revoke must outlive the deleted registration: the ticket itself is a
    // bearer string and can be copied, so deleting the row alone would let the
    // same ticket be redeemed again by a different device until `exp`.
    sql.all(`CREATE TABLE IF NOT EXISTS guest_revocations (
      nonce TEXT PRIMARY KEY, inviteId TEXT NOT NULL UNIQUE,
      exp INTEGER NOT NULL, revokedAt INTEGER NOT NULL
    )`)
    sql.all('CREATE INDEX IF NOT EXISTS guest_revocations_exp ON guest_revocations (exp)')
  }

  get node() { return this.#node }

  /**
   * Verify and claim a ticket. Returns the §7.9 status map:
   * 201 claimed, 409 the same redemption retried, 400 malformed,
   * 401 unknown/used/expired/wrong PoP (deliberately indistinguishable).
   */
  async redeem({ ticket, devicePub, ts, sig }) {
    const decodeB64u = (v) => {
      if (v instanceof Uint8Array) return v
      if (typeof v !== 'string' || v.length === 0 || v.length > 256) return null
      try { return b64u.dec(v) } catch { return null }
    }
    const devicePubBytes = decodeB64u(devicePub)
    const sigBytes = decodeB64u(sig)
    if (!devicePubBytes || !sigBytes || typeof ticket !== 'string') {
      return { status: 400, error: 'bad-request' }
    }
    const now = this.#now()
    const verified = await verifyIntroGuestTicket({
      ticket, node: this.#node, ownerPubs: this.#ownerPubs, now,
    })
    if (!verified.ok) {
      const structural = ['bad-ticket', 'bad-node', 'bad-quota', 'bad-owner', 'too-long']
      return structural.includes(verified.why)
        ? { status: 400, error: 'bad-ticket' }
        : unauthorized()
    }
    const pop = await verifyGuestRedeem({ ticket, devicePub: devicePubBytes, ts, sig: sigBytes, now })
    if (!pop.ok) return pop.why === 'bad-ts' ? { status: 400, error: 'bad-ts' } : unauthorized()

    const t = verified.ticket
    const nonce = b64u.enc(t.nonce)
    const inviteId = b64u.enc(t.inviteId)
    const ticketHash = b64u.enc(await sha256(te.encode(ticket)))
    const device = b64u.enc(devicePubBytes)

    // Revocation is durable even after the registration row is gone. Keep the
    // response indistinguishable from any other used/denied ticket.
    const revoked = this.#sql.all(
      'SELECT 1 FROM guest_revocations WHERE nonce = ? OR inviteId = ? LIMIT 1', nonce, inviteId,
    )[0]
    if (revoked) return unauthorized()

    const byNonce = this.#sql.all('SELECT * FROM guests WHERE nonce = ?', nonce)[0]
    if (byNonce) {
      return byNonce.ticketHash === ticketHash && byNonce.devicePub === device
        ? { status: 409, error: 'duplicate', guest: this.#guestRow(byNonce) }
        : unauthorized()
    }
    const byInvite = this.#sql.all('SELECT * FROM guests WHERE inviteId = ?', inviteId)[0]
    if (byInvite) return unauthorized()

    this.#sql.all(
      `INSERT INTO guests (nonce, ticketHash, inviteId, node, devicePub, quota, exp, redeemedAt)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      nonce, ticketHash, inviteId, t.node, device, t.quota, t.exp, now,
    )
    return {
      status: 201,
      guest: {
        node: t.node, inviteId, devicePub: device, quota: t.quota, exp: t.exp, redeemedAt: now,
      },
    }
  }

  #guestRow(row) {
    return {
      node: row.node,
      inviteId: row.inviteId,
      devicePub: row.devicePub,
      quota: row.quota,
      exp: row.exp,
      redeemedAt: row.redeemedAt,
    }
  }

  /** Active guest record for a device (first redemption wins). */
  guestOf(devicePub) {
    const device = b64u.enc(devicePub)
    const row = this.#sql.all(
      'SELECT * FROM guests WHERE devicePub = ? AND exp > ? ORDER BY redeemedAt ASC LIMIT 1',
      device, this.#now(),
    )[0]
    return row ? this.#guestRow(row) : null
  }

  /** Owner-facing list of redeemed guests; bounded so the UI cannot exhaust the DO. */
  listGuests(max = GUEST_PRUNE_MAX) {
    this.prune()
    const limit = Number.isSafeInteger(max) && max > 0 ? Math.min(max, GUEST_PRUNE_MAX) : GUEST_PRUNE_MAX
    const rows = this.#sql.all(
      'SELECT * FROM guests WHERE exp > ? ORDER BY redeemedAt DESC LIMIT ?', this.#now(), limit,
    )
    return rows.map((r) => this.#guestRow(r))
  }

  /** Revoke a redeemed guest by invite id; a copied ticket can never be reused. */
  removeInvite(inviteId) {
    if (typeof inviteId !== 'string' || inviteId.length === 0 || inviteId.length > 128) return 0
    const row = this.#sql.all(
      'SELECT nonce, inviteId, exp FROM guests WHERE inviteId = ? LIMIT 1', inviteId,
    )[0]
    if (!row) return 0
    this.#sql.all(
      `INSERT OR REPLACE INTO guest_revocations (nonce, inviteId, exp, revokedAt)
       VALUES (?, ?, ?, ?)`,
      row.nonce, row.inviteId, row.exp, this.#now(),
    )
    this.#sql.all('DELETE FROM guests WHERE inviteId = ?', inviteId)
    return 1
  }

  /** Drop expired rows oldest-first; callers bound the batch (§7.3 pattern). */
  prune(max = GUEST_PRUNE_MAX) {
    const now = this.#now()
    const rows = this.#sql.all(
      'SELECT nonce FROM guests WHERE exp <= ? ORDER BY exp ASC LIMIT ?',
      now, max,
    )
    for (const row of rows) this.#sql.all('DELETE FROM guests WHERE nonce = ?', row.nonce)
    this.#sql.all('DELETE FROM guest_revocations WHERE exp <= ?', now)
    return rows.length
  }

  count() {
    const row = this.#sql.all('SELECT COUNT(*) AS n FROM guests')[0]
    return row ? row.n : 0
  }
}
