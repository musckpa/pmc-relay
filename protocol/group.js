/**
 * Group protocol core (P3 design §2).
 *
 * `GroupStore` owns the SQL that a group needs beyond the log itself: the
 * owner/admin set, tag bindings, one pending KeyPackage per tag, Welcome slots,
 * the admin-action replay table and slow mode. `GroupCore` (added in Phase 3)
 * is the frame state machine on top of it.
 *
 * Everything authoritative lives in SQL. A Durable Object can be evicted
 * between two frames, so an in-memory admin set or epoch would silently reset.
 */
import { b64u, sha256, te } from './crypto.js'
import * as guard from './guard.js'
import { canon } from './canon.js'
import {
  LogStore, LogStateLostError, groupLogHash, LOG_MAX_CT, LOG_MAX_FRAME,
  LOG_TAG_RE, LOG_ID_RE, LOG_B64U_RE, LOG_SYNC_PAGE,
} from './log.js'
import { INBOX_ID_RE } from './inbox.js'

export const GROUP_GID_RE = /^[A-Za-z0-9_-]{22}$/
/** base64url of one uncompressed P-256 point (65 bytes). */
export const GROUP_PUB_RE = /^[A-Za-z0-9_-]{87}$/
/** base64url of a raw ECDSA P-256 signature (64 bytes). */
export const GROUP_SIG_RE = /^[A-Za-z0-9_-]{86}$/
export const GROUP_TAG_RE = LOG_TAG_RE
export const GROUP_ID_RE = LOG_ID_RE
export const GROUP_KP_MAX = 16 * 1024
export const GROUP_WELCOME_MAX = LOG_MAX_CT
/** Operator-configurable between 20 and 100 (opt-5 §9.4 / node admin UX). */
export const GROUP_MAX_MIN = 20
export const GROUP_MAX_LIMIT = 100
/** Backwards-compatible alias for callers that import the old constant. */
export const GROUP_MAX_MEMBERS = GROUP_MAX_MIN

/** opt-6.1 §0.4 #7: the node offers exactly these tiers. */
export const GROUP_SIZE_TIERS = Object.freeze([20, 50, 100])

/**
 * Node-level effective cap; invalid env values fall back to the safe minimum
 * and a legacy non-tier value is snapped DOWN to a tier (never widened).
 */
export function effectiveGroupMaxMembers(env = {}) {
  const n = Number(env.GROUP_MAX_MEMBERS)
  if (!Number.isSafeInteger(n) || n < GROUP_MAX_MIN) return GROUP_MAX_MIN
  const capped = Math.min(n, GROUP_MAX_LIMIT)
  let out = GROUP_SIZE_TIERS[0]
  for (const t of GROUP_SIZE_TIERS) if (t <= capped) out = t
  return out
}
export const GROUP_ADMIN_BODY_MAX = 4 * 1024
export const GROUP_CREATE_BODY_MAX = 2 * 1024
export const GROUP_WELCOME_TTL_MS = 7 * 24 * 3600 * 1000

const isRecord = (x) => typeof x === 'object' && x !== null && !Array.isArray(x)
const bad = (code) => ({ ok: false, code })
const b64uLen = (s, n) => typeof s === 'string' && s.length === n && LOG_B64U_RE.test(s)
const isSeq = (n) => Number.isSafeInteger(n) && n >= 0
const isEpoch = (n) => Number.isSafeInteger(n) && n >= 0 && n <= 0xffffffff

/** Reject any extra key: a frame may not smuggle a second meaning. */
const hasOnly = (o, keys) =>
  Object.keys(o).length === keys.length && keys.every((k) => Object.prototype.hasOwnProperty.call(o, k))

/** Opaque push `ct` budget; safely under the Inbox's 60 KB `ct` cap (§7.3). */
export const PUSH_CT_MAX = 56 * 1024
/** Upper bound on frames folded into one `kind:'push'` Drop (§9.2 coalescing). */
export const PUSH_FRAME_CAP = 256
/** §22.4 skew window reused by the stateless group `post` PoP (§9.4). */
export const POST_SKEW_SEC = 120

/**
 * The exact bytes a member signs for `POST /g/<gid>/post` (§9.4, §22.3).
 * `tag` and `ct` are decoded from their base64url/UTF-8 wire forms before
 * hashing: a field's wire spelling must not change the signed meaning.
 */
export const postBytes = async ({ gid, tag, epoch, kind, id, ct, ts }) =>
  canon('post', [
    ['s', gid],
    ['b', b64u.dec(tag)],
    ['n', epoch],
    ['s', kind],
    ['s', id],
    ['b', await sha256(te.encode(ct))],
    ['n', ts],
  ])

/**
 * The bytes a member signs in `X-Sig` for `GET /g/<gid>/log?after=` (§9.2).
 * Binding `after` prevents a signature for one cursor from being replayed at
 * another; binding the tag prevents using a captured signature with a different
 * member identity. Verification happens in the Group DO, where tag→key lives.
 */
export const logBytes = async ({ gid, tag, after, ts }) =>
  canon('log', [
    ['s', gid],
    ['b', b64u.dec(tag)],
    ['n', after],
    ['n', ts],
  ])

/**
 * The bytes a member signs for `PUT /g/<gid>/sub` (§9.2, §22.3).
 *
 * `tag` is a base64url wire spelling of the raw member tag, so it is decoded
 * before canonical encoding — the same rule `postBytes` and `logBytes` use.
 */
export const subBytes = ({ gid, tag, mode, url, inbox, capId, rev, ts }) =>
  canon('sub', [
    ['s', gid],
    ['b', b64u.dec(tag)],
    ['s', mode],
    ['s', url],
    ['s', inbox],
    ['s', capId],
    ['n', rev],
    ['n', ts],
  ])

/**
 * The bytes a member signs for `DELETE /g/<gid>/sub` (§9.2, §22.3).
 *
 * The unsubscribe reuses the `sub` type with an explicit `off` mode and empty
 * destination fields. `PUT` only accepts `home-push`, so a captured subscribe
 * signature cannot be replayed here (and vice versa).
 */
export const subDeleteBytes = ({ gid, tag, ts }) =>
  subBytes({ gid, tag, mode: 'off', url: '', inbox: '', capId: '', rev: 0, ts })

/**
 * Build the opaque `ct` of a `kind:'push'` Drop from group-log frames (§9.2).
 * The group DO is the source of truth; this is only an optimization, so the
 * envelope carries the log seq/hash chain head for gap detection and the
 * client's `log?after=` recovery. Frames stay in ascending seq order. If the
 * batch would exceed the Inbox `ct` cap, the newest tail is dropped from THIS
 * batch only; callers advance the push cursor to the last included frame so
 * the remainder is sent in a later alarm (no loss, no reordering).
 */
export function buildPushEnvelope({ messages, head, maxBytes = PUSH_CT_MAX, frameCap = PUSH_FRAME_CAP }) {
  const frames = (Array.isArray(messages) ? messages : [])
    .filter((m) => m && Number.isSafeInteger(m.seq) && m.seq > 0
      && typeof m.id === 'string' && typeof m.ct === 'string'
      && (m.kind === 'app' || m.kind === 'commit'))
    .slice(0, frameCap)
  if (!frames.length) return null
  const encode = (list) => b64u.enc(te.encode(JSON.stringify({ v: 1, head, frames: list })))
  let chosen = frames
  while (chosen.length && encode(chosen).length > maxBytes) chosen = chosen.slice(0, -1)
  if (!chosen.length) return null
  return { ct: encode(chosen), upto: chosen[chosen.length - 1].seq, head, count: chosen.length }
}

/**
 * GRP-01: an admin row only counts while the tag it was granted on is still
 * bound to that key and not revoked. A kicked or departed admin (and any row
 * left behind before `revoke()` cleaned it up) can therefore no longer sign
 * tickets or admin actions, read KeyPackages or append commits. The owner is
 * anchored in `group_meta`, not in a tag, so its row always counts — the same
 * rule `replaceAdmins` applies. Bind: `gid` of the `group_admins a` alias.
 */
const LIVE_ADMIN_WHERE = `a.gid = ? AND (
    a.member_pub = (SELECT m.owner_pub FROM group_meta m WHERE m.gid = a.gid)
    OR EXISTS (SELECT 1 FROM group_tags t
      WHERE t.gid = a.gid AND t.tag = a.tag AND t.member_pub = a.member_pub
        AND t.revoked = 0))`

export class GroupStore {
  #sql; #gid; #now; #log

  constructor({ sql, gid, now = Date.now, hashFn = groupLogHash, maxBytes, retentionMs }) {
    if (!sql || typeof sql.all !== 'function') throw new Error('group-sql-missing')
    if (typeof gid !== 'string' || !GROUP_GID_RE.test(gid)) throw new Error('bad-gid')
    this.#sql = sql
    this.#gid = gid
    this.#now = now
    this.#log = new LogStore({ sql, room: gid, now, hashFn, maxBytes, retentionMs })
    this.#schema()
  }

  #schema() {
    this.#sql.all(`CREATE TABLE IF NOT EXISTS group_meta (
      gid TEXT PRIMARY KEY, owner_pub TEXT NOT NULL, owner_tag TEXT NOT NULL,
      admin_seq INTEGER NOT NULL, current_epoch INTEGER NOT NULL,
      deleted INTEGER NOT NULL, slow_ms INTEGER NOT NULL, created_at INTEGER NOT NULL
    )`)
    this.#sql.all(`CREATE TABLE IF NOT EXISTS group_tags (
      gid TEXT NOT NULL, tag TEXT NOT NULL, member_pub TEXT NOT NULL,
      role TEXT NOT NULL, exp INTEGER NOT NULL, revoked INTEGER NOT NULL,
      bound_at INTEGER NOT NULL, PRIMARY KEY (gid, tag)
    )`)
    this.#sql.all(`CREATE TABLE IF NOT EXISTS group_admins (
      gid TEXT NOT NULL, member_pub TEXT NOT NULL, tag TEXT NOT NULL,
      PRIMARY KEY (gid, member_pub)
    )`)
    this.#sql.all(`CREATE TABLE IF NOT EXISTS group_kp (
      gid TEXT NOT NULL, tag TEXT NOT NULL, member_pub TEXT NOT NULL,
      kp_id INTEGER NOT NULL, exp INTEGER NOT NULL, envelope TEXT NOT NULL,
      consumed INTEGER NOT NULL, PRIMARY KEY (gid, tag)
    )`)
    this.#sql.all(`CREATE TABLE IF NOT EXISTS group_welcome (
      gid TEXT NOT NULL, tag TEXT NOT NULL, ct TEXT NOT NULL,
      kp_id INTEGER NOT NULL, commit_seq INTEGER NOT NULL, exp INTEGER NOT NULL,
      PRIMARY KEY (gid, tag)
    )`)
    this.#sql.all(`CREATE TABLE IF NOT EXISTS group_admin_log (
      gid TEXT NOT NULL, seq INTEGER NOT NULL, hash TEXT NOT NULL,
      PRIMARY KEY (gid, seq)
    )`)
    this.#sql.all(`CREATE TABLE IF NOT EXISTS group_slow (
      gid TEXT NOT NULL, tag TEXT NOT NULL, last_ms INTEGER NOT NULL,
      PRIMARY KEY (gid, tag)
    )`)
    this.#sql.all(`CREATE TABLE IF NOT EXISTS group_chal (
      gid TEXT NOT NULL, cid TEXT NOT NULL, nonce TEXT NOT NULL,
      exp INTEGER NOT NULL, PRIMARY KEY (gid, cid)
    )`)
    // §9.2 home-push: member-subscribed push destinations (the group DO holds the token) and automatic downgrade records.
    this.#sql.all(`CREATE TABLE IF NOT EXISTS group_push (
      gid TEXT NOT NULL, tag TEXT NOT NULL, mode TEXT NOT NULL,
      url TEXT NOT NULL, inbox TEXT NOT NULL, capId TEXT NOT NULL,
      pushToken TEXT NOT NULL, srcTag TEXT NOT NULL, rev INTEGER NOT NULL,
      degraded INTEGER NOT NULL DEFAULT 0, fails INTEGER NOT NULL DEFAULT 0,
      push_seq INTEGER NOT NULL DEFAULT 0, verified INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (gid, tag)
    )`)
    // §9.2 #3: subscriptions created before verification existed must not be
    // treated as active. Add the column in place instead of dropping the table.
    try {
      this.#sql.all('SELECT verified FROM group_push LIMIT 1')
    } catch {
      this.#sql.all('ALTER TABLE group_push ADD COLUMN verified INTEGER NOT NULL DEFAULT 0')
    }
    // §9.2 #3: at most five subscription attempts per member per hour, even for
    // a member whose signature is valid. The counter is persisted so eviction
    // does not reset the budget.
    this.#sql.all(`CREATE TABLE IF NOT EXISTS group_sub_try (
      gid TEXT NOT NULL, tag TEXT NOT NULL, ts INTEGER NOT NULL
    )`)
    this.#sql.all(
      'CREATE INDEX IF NOT EXISTS group_sub_try_gid_tag_ts ON group_sub_try (gid, tag, ts)',
    )
    // GRP-02: older servers deleted a demoted admin's `group_admins` row but
    // left `group_tags.role = 'admin'`. GRP-01 already ignores such a row, but
    // `#auth` restores an admin row from the stored role, so the stale role can
    // resurrect the rights on reconnect. Clear it at startup. The owner is
    // anchored in `group_meta` and is never demoted here.
    this.#sql.all(`UPDATE group_tags
       SET role = 'member'
     WHERE gid = ?
       AND role = 'admin'
       AND member_pub != COALESCE((SELECT owner_pub FROM group_meta WHERE gid = ?), '')
       AND NOT EXISTS (
         SELECT 1 FROM group_admins a
          WHERE a.gid = group_tags.gid AND a.member_pub = group_tags.member_pub
       )`, this.#gid, this.#gid)
  }

  get gid() { return this.#gid }
  get log() { return this.#log }

  // ---- §9.2 home-push subscription: the group DO pushes messages to a member's Inbox. The token is kept by the group DO. ----
  /**
   * Record a member-signed destination, but leave it pending. `PUT /sub` only
   * becomes active after `verifyPushSubscription` proves the destination Inbox
   * registered the token (§9.2 #3); the route calls `markSubVerified` then.
   */
  async putSub({ tag, mode, url, inbox, capId, pushToken, srcTag, rev, ts, sig }) {
    if (!GROUP_TAG_RE.test(tag) || mode !== 'home-push' || typeof url !== 'string'
        || !INBOX_ID_RE.test(inbox) || typeof capId !== 'string'
        || !Number.isSafeInteger(rev) || !Number.isSafeInteger(ts)
        || typeof pushToken !== 'string' || typeof sig !== 'string') {
      return { status: 400, error: 'bad-sub' }
    }
    const nowSec = Math.floor(this.#now() / 1000)
    if (Math.abs(nowSec - ts) > POST_SKEW_SEC) return { status: 400, error: 'bad-ts' }
    let target
    try { target = new URL(url) } catch { return { status: 400, error: 'bad-url' } }
    if (target.protocol !== 'https:' || target.username || target.password
        || target.search !== '' || target.hash !== '') {
      return { status: 400, error: 'bad-url' }
    }
    const row = this.#sql.all('SELECT member_pub FROM group_tags WHERE gid = ? AND tag = ? AND revoked = 0', this.#gid, tag)[0]
    if (!row) return { status: 409, error: 'not-registered' }
    const preimage = subBytes({
      gid: this.#gid, tag, mode, url, inbox, capId, rev, ts,
    })
    if (!(await guard.p256Verify(row.member_pub, sig, preimage))) return { status: 403, error: 'bad-sig' }
    this.#sql.all(
      `INSERT INTO group_push (gid, tag, mode, url, inbox, capId, pushToken, srcTag, rev, degraded, fails, verified)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0)
       ON CONFLICT (gid, tag) DO UPDATE SET mode = excluded.mode, url = excluded.url,
         inbox = excluded.inbox, capId = excluded.capId, pushToken = excluded.pushToken,
         srcTag = excluded.srcTag, rev = excluded.rev, degraded = 0, fails = 0,
         verified = 0`,
      this.#gid, tag, mode, url, inbox, capId, pushToken, srcTag, rev,
    )
    return { ok: true, pending: true }
  }

  /** Activate a pending subscription after the Inbox challenge succeeded. */
  markSubVerified(tag) {
    if (typeof tag !== 'string' || !GROUP_TAG_RE.test(tag)) throw new Error('bad-tag')
    this.#sql.all(
      'UPDATE group_push SET verified = 1, degraded = 0, fails = 0 WHERE gid = ? AND tag = ?',
      this.#gid, tag,
    )
  }

  /** Drop a pending or rejected subscription without touching the tag binding. */
  dropSub(tag) {
    if (typeof tag !== 'string' || !GROUP_TAG_RE.test(tag)) throw new Error('bad-tag')
    this.#sql.all('DELETE FROM group_push WHERE gid = ? AND tag = ?', this.#gid, tag)
  }

  subPending(tag) {
    const r = this.#sql.all(
      'SELECT verified FROM group_push WHERE gid = ? AND tag = ?', this.#gid, tag,
    )[0]
    return !!r && Number(r.verified) === 0
  }

  /** §9.2 #3: at most five challenges per member per rolling hour. */
  subAttemptAllowed(tag) {
    if (typeof tag !== 'string' || !GROUP_TAG_RE.test(tag)) return false
    const since = Math.floor(this.#now() / 1000) - 3600
    this.#sql.all('DELETE FROM group_sub_try WHERE gid = ? AND ts <= ?', this.#gid, since)
    const r = this.#sql.all(
      'SELECT COUNT(*) AS n FROM group_sub_try WHERE gid = ? AND tag = ? AND ts > ?',
      this.#gid, tag, since,
    )[0]
    return Number(r?.n ?? 0) < 5
  }

  recordSubAttempt(tag) {
    if (typeof tag !== 'string' || !GROUP_TAG_RE.test(tag)) throw new Error('bad-tag')
    const nowSec = Math.floor(this.#now() / 1000)
    this.#sql.all(
      'DELETE FROM group_sub_try WHERE gid = ? AND ts <= ?', this.#gid, nowSec - 3600,
    )
    this.#sql.all(
      'INSERT INTO group_sub_try (gid, tag, ts) VALUES (?, ?, ?)', this.#gid, tag, nowSec,
    )
  }

  /** §9.2: unsubscribe. The member signs subDeleteBytes; the group DO deletes only this member's sub. */
  async delSub({ tag, ts, sig }) {
    if (!GROUP_TAG_RE.test(tag) || !Number.isSafeInteger(ts) || typeof sig !== 'string') {
      return { status: 400, error: 'bad-sub' }
    }
    const nowSec = Math.floor(this.#now() / 1000)
    if (Math.abs(nowSec - ts) > POST_SKEW_SEC) return { status: 400, error: 'bad-ts' }
    const row = this.#sql.all(
      'SELECT member_pub FROM group_tags WHERE gid = ? AND tag = ? AND revoked = 0',
      this.#gid, tag,
    )[0]
    if (!row) return { status: 409, error: 'not-registered' }
    const preimage = subDeleteBytes({ gid: this.#gid, tag, ts })
    if (!(await guard.p256Verify(row.member_pub, sig, preimage))) return { status: 403, error: 'bad-sig' }
    const exists = this.#sql.all(
      'SELECT 1 AS ok FROM group_push WHERE gid = ? AND tag = ?', this.#gid, tag,
    )[0]?.ok === 1
    if (exists) this.#sql.all('DELETE FROM group_push WHERE gid = ? AND tag = ?', this.#gid, tag)
    return { ok: true, deleted: exists }
  }

  subs() {
    // A revoked tag must stop receiving immediately, even if a stale row was
    // written before `revoke()` learned to delete it. Expired bindings are
    // treated the same way: `group_tags.exp` is the member's authorisation.
    return this.#sql.all(
      `SELECT p.tag, p.mode, p.url, p.inbox, p.capId, p.pushToken, p.srcTag, p.degraded
       FROM group_push p
       JOIN group_tags t ON t.gid = p.gid AND t.tag = p.tag
       WHERE p.gid = ? AND p.degraded = 0 AND p.verified = 1
         AND t.revoked = 0 AND t.exp > ?`,
      this.#gid, Math.floor(this.#now() / 1000),
    )
  }

  degraded(tag) {
    return this.#sql.all('SELECT 1 AS ok FROM group_push WHERE gid = ? AND tag = ? AND degraded = 1', this.#gid, tag)[0]?.ok === 1
  }
  markDegraded(tag) {
    this.#sql.all('UPDATE group_push SET degraded = 1 WHERE gid = ? AND tag = ?', this.#gid, tag)
  }
  recordFail(tag) {
    this.#sql.all('UPDATE group_push SET fails = fails + 1 WHERE gid = ? AND tag = ?', this.#gid, tag)
    if (this.failCount(tag) >= 3) this.markDegraded(tag)   // auto-disable after 3 consecutive failures (§9.2)
  }
  recordOk(tag) {
    this.#sql.all('UPDATE group_push SET fails = 0, degraded = 0 WHERE gid = ? AND tag = ?', this.#gid, tag)
  }
  failCount(tag) {
    const r = this.#sql.all('SELECT fails FROM group_push WHERE gid = ? AND tag = ?', this.#gid, tag)[0]
    return Number(r?.fails ?? 0)
  }

  /** Last group-log seq already pushed to this member's home (§9.2). */
  pushCursor(tag) {
    const r = this.#sql.all('SELECT push_seq FROM group_push WHERE gid = ? AND tag = ?', this.#gid, tag)[0]
    return Number(r?.push_seq ?? 0)
  }

  /** Advance only after a successful Drop, so a failed push is retried. */
  setPushCursor(tag, seq) {
    if (!Number.isSafeInteger(seq) || seq < 0) return
    this.#sql.all(
      'UPDATE group_push SET push_seq = MAX(push_seq, ?) WHERE gid = ? AND tag = ?',
      seq, this.#gid, tag,
    )
  }

  #metaRow() {
    return this.#sql.all('SELECT * FROM group_meta WHERE gid = ?', this.#gid)[0] ?? null
  }

  create({ ownerPub, ownerTag }) {
    if (typeof ownerPub !== 'string' || !GROUP_PUB_RE.test(ownerPub)) throw new Error('bad-owner-pub')
    if (typeof ownerTag !== 'string' || !GROUP_TAG_RE.test(ownerTag)) throw new Error('bad-owner-tag')
    const row = this.#metaRow()
    if (row) {
      if (row.owner_pub !== ownerPub) return { created: false, conflict: true }
      // Heal groups created before the owner binding existed. The owner is an
      // admin, so it is the one tag that must survive without an invite ticket.
      // Use the stored tag: an idempotent create must never mint a second
      // binding for the owner from caller-supplied input.
      this.#bindOwner(row.owner_tag, ownerPub)
      return { created: false }
    }
    this.#sql.all(
      `INSERT INTO group_meta (gid, owner_pub, owner_tag, admin_seq, current_epoch, deleted, slow_ms, created_at)
       VALUES (?, ?, ?, 0, 0, 0, 0, ?)`,
      this.#gid, ownerPub, ownerTag, this.#now(),
    )
    this.#sql.all(
      'INSERT INTO group_admins (gid, member_pub, tag) VALUES (?, ?, ?)',
      this.#gid, ownerPub, ownerTag,
    )
    // `#auth` in member mode (no ticket) requires a tag binding. Without this
    // row the owner could create a group but never reconnect to it: the create
    // route only wrote `group_admins`. Bind the owner once, here, so every
    // later `open()` uses the same ticketless path as any other member.
    this.#bindOwner(ownerTag, ownerPub)
    this.#log.markReady()
    return { created: true }
  }

  #bindOwner(ownerTag, ownerPub) {
    const bound = this.bindTag({
      tag: ownerTag,
      memberPub: ownerPub,
      role: 'admin',
      // 2100-01-01; an owner binding is not an invite and must not expire.
      exp: 4_102_444_800,
    })
    if (!bound.ok) throw new Error(bound.code)
  }

  /** `null` before `create`; otherwise the routing metadata the DO may expose. */
  meta() {
    const r = this.#metaRow()
    if (!r) return null
    return {
      ownerPub: r.owner_pub,
      ownerTag: r.owner_tag,
      adminSeq: Number(r.admin_seq),
      currentEpoch: Number(r.current_epoch),
      deleted: Number(r.deleted) === 1,
      slowMs: Number(r.slow_ms),
      seqHead: this.#log.head().seqHead,
    }
  }

  /** Apply a commit at `from`; only the exact current epoch may advance it. */
  bumpEpoch(from) {
    if (!isEpoch(from)) throw new Error('bad-epoch')
    const r = this.#metaRow()
    if (!r) return { ok: false, code: 'deleted' }
    const current = Number(r.current_epoch)
    if (from === current) {
      this.#sql.all('UPDATE group_meta SET current_epoch = ? WHERE gid = ?', current + 1, this.#gid)
      return { ok: true, epoch: current + 1 }
    }
    if (from < current) return { ok: false, code: 'epoch-conflict' }
    return { ok: false, code: 'epoch-gap' }
  }

  isAdmin(memberPub) {
    return this.#sql.all(
      `SELECT 1 AS ok FROM group_admins a
       WHERE ${LIVE_ADMIN_WHERE} AND a.member_pub = ?`,
      this.#gid, memberPub,
    ).length > 0
  }

  addAdmin({ tag, memberPub }) {
    if (typeof memberPub !== 'string' || !GROUP_PUB_RE.test(memberPub)) throw new Error('bad-member-pub')
    if (typeof tag !== 'string' || !GROUP_TAG_RE.test(tag)) throw new Error('bad-tag')
    this.#sql.all(
      `INSERT INTO group_admins (gid, member_pub, tag) VALUES (?, ?, ?)
       ON CONFLICT (gid, member_pub) DO UPDATE SET tag = excluded.tag`,
      this.#gid, memberPub, tag,
    )
  }

  removeAdmin(memberPub) {
    this.#sql.all('DELETE FROM group_admins WHERE gid = ? AND member_pub = ?', this.#gid, memberPub)
  }

  adminSet() {
    return new Set(this.#sql.all(
      `SELECT a.member_pub FROM group_admins a WHERE ${LIVE_ADMIN_WHERE}`,
      this.#gid,
    ).map((r) => r.member_pub))
  }

  adminRecord(seq) {
    const r = this.#sql.all(
      'SELECT hash FROM group_admin_log WHERE gid = ? AND seq = ?', this.#gid, seq,
    )[0]
    return r ? r.hash : null
  }

  /** Replace the admin set, always keeping the owner. */
  replaceAdmins(entries, ownerPub) {
    this.#sql.all(
      'DELETE FROM group_admins WHERE gid = ? AND member_pub != ?', this.#gid, ownerPub,
    )
    // GRP-01: keep each tag's role in step with the admin set. `#auth` restores
    // an admin row from the bound role on reconnect, so a demoted admin's tag
    // must read 'member' or the demotion would undo itself.
    this.#sql.all(
      `UPDATE group_tags SET role = 'member'
       WHERE gid = ? AND role = 'admin' AND member_pub != ?`,
      this.#gid, ownerPub,
    )
    for (const e of entries) {
      this.addAdmin(e)
      this.#sql.all(
        `UPDATE group_tags SET role = 'admin' WHERE gid = ? AND tag = ? AND member_pub = ?`,
        this.#gid, e.tag, e.memberPub,
      )
    }
    const owner = this.#sql.all(
      'SELECT tag FROM group_tags WHERE gid = ? AND member_pub = ?', this.#gid, ownerPub,
    )[0]
    if (owner) this.addAdmin({ tag: owner.tag, memberPub: ownerPub })
  }

  setOwner({ ownerTag, ownerPub }) {
    if (typeof ownerTag !== 'string' || !GROUP_TAG_RE.test(ownerTag)) throw new Error('bad-owner-tag')
    if (typeof ownerPub !== 'string' || !GROUP_PUB_RE.test(ownerPub)) throw new Error('bad-owner-pub')
    this.#sql.all(
      'UPDATE group_meta SET owner_pub = ?, owner_tag = ? WHERE gid = ?',
      ownerPub, ownerTag, this.#gid,
    )
    this.addAdmin({ tag: ownerTag, memberPub: ownerPub })
  }

  revokedTags() {
    return new Set(this.#sql.all(
      'SELECT tag FROM group_tags WHERE gid = ? AND revoked = 1', this.#gid,
    ).map((r) => r.tag))
  }

  bindTag({ tag, memberPub, role = 'member', exp }) {
    if (typeof tag !== 'string' || !GROUP_TAG_RE.test(tag)) throw new Error('bad-tag')
    if (typeof memberPub !== 'string' || !GROUP_PUB_RE.test(memberPub)) throw new Error('bad-member-pub')
    if (role !== 'member' && role !== 'admin') throw new Error('bad-role')
    if (!Number.isSafeInteger(exp)) throw new Error('bad-exp')
    const row = this.#sql.all(
      'SELECT * FROM group_tags WHERE gid = ? AND tag = ?', this.#gid, tag,
    )[0]
    if (row?.revoked) return { ok: false, code: 'revoked' }
    if (row) {
      if (row.member_pub === memberPub) return { ok: true, bound: false }
      return { ok: false, code: 'tag-bound' }
    }
    this.#sql.all(
      `INSERT INTO group_tags (gid, tag, member_pub, role, exp, revoked, bound_at)
       VALUES (?, ?, ?, ?, ?, 0, ?)`,
      this.#gid, tag, memberPub, role, exp, this.#now(),
    )
    return { ok: true, bound: true }
  }

  tagBinding(tag) {
    const r = this.#sql.all(
      'SELECT * FROM group_tags WHERE gid = ? AND tag = ?', this.#gid, tag,
    )[0]
    if (!r) return null
    return {
      tag: r.tag, memberPub: r.member_pub, role: r.role,
      exp: Number(r.exp), revoked: Number(r.revoked) === 1,
    }
  }

  revoke(tag) {
    if (typeof tag !== 'string' || !GROUP_TAG_RE.test(tag)) throw new Error('bad-tag')
    this.#sql.all(
      `INSERT INTO group_tags (gid, tag, member_pub, role, exp, revoked, bound_at)
       VALUES (?, ?, '', 'member', 0, 1, ?)
       ON CONFLICT (gid, tag) DO UPDATE SET revoked = 1`,
      this.#gid, tag, this.#now(),
    )
    // GRP-01: a revoked tag also loses the admin row granted on it, so a kicked
    // or departed admin cannot keep issuing tickets, admin actions or commits
    // with the same device key. The owner row is anchored in `group_meta` and is
    // left alone here; whether the owner tag may be revoked at all is GRP-02.
    this.#sql.all(
      `DELETE FROM group_admins WHERE gid = ? AND tag = ?
         AND member_pub != COALESCE((SELECT owner_pub FROM group_meta WHERE gid = ?), '')`,
      this.#gid, tag, this.#gid,
    )
    // §9.2/§9.7: a kicked member must not keep a push capability in the group
    // DO. Deleting the row also drops its cursor, so a later re-bind starts
    // from a clean subscription rather than replaying old log frames.
    this.#sql.all('DELETE FROM group_push WHERE gid = ? AND tag = ?', this.#gid, tag)
  }

  isRevoked(tag) {
    return this.#sql.all(
      'SELECT revoked FROM group_tags WHERE gid = ? AND tag = ?', this.#gid, tag,
    )[0]?.revoked === 1
  }

  /**
   * What a voice meeting (docs/chat/p2p-chat-voice-room-plan.md §6) needs to know about `tag`, or `null` when
   * the tag is not a member right now. READ-ONLY: it changes nothing and creates nothing.
   *
   * "A member right now" is exactly the rule the group's own stateless endpoints apply (`postFrame`,
   * `logFetch`, `subs`): the group exists and is not deleted, the tag is bound, not revoked, and its binding
   * has not expired (`exp > now`, seconds). `admin` is the same answer the group connection gives
   * (`isAdmin(memberPub)`, which already ignores an admin row whose tag was revoked), and `owner` is the
   * same test `GroupCore.admin` uses for the revoke target.
   */
  voiceMember(tag) {
    if (typeof tag !== 'string' || !GROUP_TAG_RE.test(tag)) return null
    const meta = this.#metaRow()
    if (!meta || Number(meta.deleted) === 1) return null
    const bound = this.tagBinding(tag)
    if (!bound || bound.revoked) return null
    if (bound.exp <= Math.floor(this.#now() / 1000)) return null
    return {
      memberPub: bound.memberPub,
      admin: this.isAdmin(bound.memberPub),
      owner: tag === meta.owner_tag || bound.memberPub === meta.owner_pub,
      revoked: false,
    }
  }

  /** Same-tag uploads replace the pending package atomically and bump `kpId`. */
  putKp({ tag, memberPub, exp, envelope }) {
    if (typeof tag !== 'string' || !GROUP_TAG_RE.test(tag)) throw new Error('bad-tag')
    if (typeof memberPub !== 'string' || !GROUP_PUB_RE.test(memberPub)) throw new Error('bad-member-pub')
    if (!Number.isSafeInteger(exp)) throw new Error('bad-exp')
    if (typeof envelope !== 'string' || envelope.length === 0) throw new Error('bad-kp')
    const prev = this.#sql.all(
      'SELECT kp_id FROM group_kp WHERE gid = ? AND tag = ?', this.#gid, tag,
    )[0]
    const kpId = Number(prev?.kp_id ?? 0) + 1
    this.#sql.all(
      `INSERT INTO group_kp (gid, tag, member_pub, kp_id, exp, envelope, consumed)
       VALUES (?, ?, ?, ?, ?, ?, 0)
       ON CONFLICT (gid, tag) DO UPDATE SET
         member_pub = excluded.member_pub, kp_id = excluded.kp_id,
         exp = excluded.exp, envelope = excluded.envelope, consumed = 0`,
      this.#gid, tag, memberPub, kpId, exp, envelope,
    )
    return kpId
  }

  getKp(tag) {
    const r = this.#sql.all(
      'SELECT * FROM group_kp WHERE gid = ? AND tag = ? AND consumed = 0', this.#gid, tag,
    )[0]
    if (!r) return null
    return {
      tag: r.tag, memberPub: r.member_pub, kpId: Number(r.kp_id),
      exp: Number(r.exp), envelope: r.envelope,
    }
  }

  listKp() {
    return this.#sql.all(
      'SELECT * FROM group_kp WHERE gid = ? AND consumed = 0 ORDER BY tag ASC', this.#gid,
    ).map((r) => ({
      tag: r.tag, memberPub: r.member_pub, kpId: Number(r.kp_id),
      exp: Number(r.exp), envelope: r.envelope,
    }))
  }

  consumeKp(tag) {
    this.#sql.all(
      'UPDATE group_kp SET consumed = 1 WHERE gid = ? AND tag = ?', this.#gid, tag,
    )
  }

  putWelcome({ tag, ct, kpId, commitSeq }) {
    if (typeof ct !== 'string' || ct.length === 0 || !LOG_B64U_RE.test(ct)) throw new Error('bad-ct')
    this.#sql.all(
      `INSERT INTO group_welcome (gid, tag, ct, kp_id, commit_seq, exp)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT (gid, tag) DO UPDATE SET
         ct = excluded.ct, kp_id = excluded.kp_id,
         commit_seq = excluded.commit_seq, exp = excluded.exp`,
      this.#gid, tag, ct, kpId, commitSeq, this.#now() + GROUP_WELCOME_TTL_MS,
    )
  }

  takeWelcome(tag) {
    const r = this.#sql.all(
      'SELECT * FROM group_welcome WHERE gid = ? AND tag = ? AND exp > ?',
      this.#gid, tag, this.#now(),
    )[0]
    if (!r) return null
    this.#sql.all('DELETE FROM group_welcome WHERE gid = ? AND tag = ?', this.#gid, tag)
    return {
      tag: r.tag, ct: r.ct, kpId: Number(r.kp_id), commitSeq: Number(r.commit_seq),
    }
  }

  /** Non-destructive lookup: `hello.welcome_pending` and the immediate push. */
  getWelcome(tag) {
    const r = this.#sql.all(
      'SELECT * FROM group_welcome WHERE gid = ? AND tag = ? AND exp > ?',
      this.#gid, tag, this.#now(),
    )[0]
    if (!r) return null
    return {
      tag: r.tag, ct: r.ct, kpId: Number(r.kp_id), commitSeq: Number(r.commit_seq),
    }
  }

  memberCount() {
    return Number(this.#sql.all(
      'SELECT COUNT(*) AS n FROM group_tags WHERE gid = ? AND revoked = 0', this.#gid,
    )[0]?.n ?? 0)
  }

  putChal(cid, nonce, ttlMs = 30_000) {
    this.#sql.all(
      `INSERT INTO group_chal (gid, cid, nonce, exp) VALUES (?, ?, ?, ?)
       ON CONFLICT (gid, cid) DO UPDATE SET nonce = excluded.nonce, exp = excluded.exp`,
      this.#gid, cid, nonce, this.#now() + ttlMs,
    )
  }

  takeChal(cid) {
    const r = this.#sql.all(
      'SELECT * FROM group_chal WHERE gid = ? AND cid = ? AND exp > ?',
      this.#gid, cid, this.#now(),
    )[0]
    this.#sql.all('DELETE FROM group_chal WHERE gid = ? AND cid = ?', this.#gid, cid)
    return r ? { nonce: r.nonce, exp: Number(r.exp) } : null
  }

  /** `new` / `deduped` / `replay`; callers check dedupe before strict seq rules. */
  recordAdmin(seq, hash) {
    if (!isSeq(seq)) throw new Error('bad-seq')
    if (typeof hash !== 'string' || hash.length === 0) throw new Error('bad-hash')
    const row = this.#sql.all(
      'SELECT hash FROM group_admin_log WHERE gid = ? AND seq = ?', this.#gid, seq,
    )[0]
    if (row) return row.hash === hash ? 'deduped' : 'replay'
    this.#sql.all(
      'INSERT INTO group_admin_log (gid, seq, hash) VALUES (?, ?, ?)', this.#gid, seq, hash,
    )
    const meta = this.#metaRow()
    if (meta && Number(meta.admin_seq) < seq) {
      this.#sql.all('UPDATE group_meta SET admin_seq = ? WHERE gid = ?', seq, this.#gid)
    }
    return 'new'
  }

  setSlow(ms) {
    if (!Number.isSafeInteger(ms) || ms < 0) throw new Error('bad-slow')
    this.#sql.all('UPDATE group_meta SET slow_ms = ? WHERE gid = ?', ms, this.#gid)
  }

  slowOk(tag) {
    const meta = this.#metaRow()
    const slow = Number(meta?.slow_ms ?? 0)
    if (slow === 0) return true
    const r = this.#sql.all(
      'SELECT last_ms FROM group_slow WHERE gid = ? AND tag = ?', this.#gid, tag,
    )[0]
    return r === undefined || this.#now() - Number(r.last_ms) >= slow
  }

  markSent(tag) {
    this.#sql.all(
      `INSERT INTO group_slow (gid, tag, last_ms) VALUES (?, ?, ?)
       ON CONFLICT (gid, tag) DO UPDATE SET last_ms = excluded.last_ms`,
      this.#gid, tag, this.#now(),
    )
  }

  deleteAll() {
    for (const t of [
      'group_admins', 'group_tags', 'group_kp', 'group_welcome', 'group_admin_log',
      'group_slow', 'group_chal', 'group_push', 'group_sub_try',
    ]) {
      this.#sql.all(`DELETE FROM ${t} WHERE gid = ?`, this.#gid)
    }
    this.#sql.all('DELETE FROM group_meta WHERE gid = ?', this.#gid)
    this.#sql.all('DELETE FROM log WHERE room = ?', this.#gid)
    this.#sql.all('DELETE FROM cursors WHERE room = ?', this.#gid)
    this.#sql.all('DELETE FROM meta WHERE room = ?', this.#gid)
    // Re-create the tombstone so later requests can still learn `deleted`.
    this.#sql.all(
      `INSERT INTO group_meta (gid, owner_pub, owner_tag, admin_seq, current_epoch, deleted, slow_ms, created_at)
       VALUES (?, '', '', 0, 0, 1, 0, ?)`,
      this.#gid, this.#now(),
    )
    this.#log.markReady()
  }

  append(entry) { return this.#log.append(entry) }
  sync(after, limit) { return this.#log.sync(after, limit) }
  ack(tag, seq) { return this.#log.ack(tag, seq) }
  prune(force = false) { return this.#log.prune(force) }
  head() { return this.#log.head() }
  cursor(tag) { return this.#log.cursor(tag) }

  /** Hash of one stored log entry, for anchoring a Welcome. O(1) by `seq`. */
  logHashAt(seq) {
    const entry = this.logEntryAt(seq)
    return entry === null ? null : entry.h
  }

  /** Kind/epoch/hash of one stored entry, so a Welcome can pin a commit. */
  logEntryAt(seq) {
    if (!isSeq(seq) || seq < 1) return null
    const r = this.#sql.all(
      'SELECT h, kind, epoch FROM log WHERE room = ? AND seq = ?', this.#gid, seq,
    )[0]
    return r ? { h: r.h, kind: r.kind, epoch: Number(r.epoch) } : null
  }
}

/**
 * Derive the owner's anonymous tag from its public key. The create body does
 * not carry an owner tag, and deriving it keeps the signed bytes minimal. The
 * client uses the same function.
 */
export const ownerTagFor = async (ownerPub) => {
  const h = await sha256(te.encode(`pmc/v1/group-owner-tag|${ownerPub}`))
  return b64u.enc(h.slice(0, 16))
}

/**
 * Frame state machine on top of `GroupStore`.
 *
 * It never imports `cloudflare:workers`: the Node conformance harness and the
 * Durable Object adapter supply the same four callbacks. All authoritative
 * state is read back from SQL, so eviction between frames is harmless.
 */
export class GroupCore {
  #store; #send; #broadcast; #sendAdmins; #sendTag; #replaceTag; #closeTag; #closeAll
  #now; #env; #chal

  constructor(opts) {
    this.#store = opts.store
    this.#send = opts.send
    this.#broadcast = opts.broadcast
    this.#sendAdmins = opts.sendAdmins
    this.#sendTag = opts.sendTag
    this.#replaceTag = opts.replaceTag ?? (() => {})
    this.#closeTag = opts.closeTag ?? (() => {})
    this.#closeAll = opts.closeAll ?? (() => {})
    this.#now = opts.now ?? Date.now
    this.#env = opts.env ?? {}
    // opt-6 §4.6: where the single-use challenge lives. Default is the SQL table
    // (Node relay, tests); the Worker keeps it on the socket attachment so a
    // connection costs no written rows. Either way it is consumed exactly once.
    this.#chal = opts.chal ?? {
      put: (conn, nonce) => this.#store.putChal(conn.cid, nonce),
      take: (conn) => this.#store.takeChal(conn.cid),
    }
  }

  get store() { return this.#store }

  #sec() { return Math.floor(this.#now() / 1000) }
  #err(conn, code, extra = {}) { this.#send(conn, { t: 'err', code, ...extra }) }
  #maxMembers() {
    return effectiveGroupMaxMembers(this.#env)
  }

  /** Issue the single-use challenge for a fresh socket. */
  start(conn) {
    const nonce = b64u.enc(crypto.getRandomValues(new Uint8Array(18)))
    this.#chal.put(conn, nonce)
    this.#send(conn, { t: 'chal', nonce })
  }

  async message(conn, text) {
    const f = parseGroupFrame(text)
    if (!f.ok) { this.#err(conn, f.code ?? 'bad-frame'); return }
    if (f.t === 'ping') { this.#send(conn, { t: 'pong' }); return }
    if (!conn.authed) {
      if (f.t !== 'auth') { this.#err(conn, 'bad-auth'); return }
      await this.#auth(conn, f)
      return
    }
    const meta = this.#store.meta()
    if (!meta || meta.deleted) { this.#err(conn, 'deleted'); this.#closeAll(1008, 'deleted'); return }

    if (f.t === 'auth') { this.#err(conn, 'bad-frame'); return }
    if (f.t === 'm') { await this.#append(conn, f); return }
    if (f.t === 'sync') {
      // K12: one page per request; a full page ends with `{t:'more'}` and the
      // client asks again from the last seq, so a long absence costs ≤ 200
      // read rows per round trip instead of the whole log at once.
      const r = await this.#store.sync(f.after, LOG_SYNC_PAGE)
      if (r.gap) {
        this.#send(conn, {
          t: 'err', code: 'gap', oldest_seq: r.oldestSeq ?? 0, seq_head: r.seqHead,
        })
      }
      for (const m of r.messages) this.#send(conn, m)
      if (r.more) this.#send(conn, { t: 'more', after: r.messages[r.messages.length - 1].seq, seq_head: r.seqHead })
      return
    }
    if (f.t === 'ack') { await this.#store.ack(conn.tag, f.seq); return }
    if (f.t === 'kp') { this.#kp(conn, f); return }
    if (f.t === 'kp-list') { this.#kpList(conn); return }
    if (f.t === 'kp-get') { this.#kpGet(conn, f); return }
    if (f.t === 'welcome') { this.#welcome(conn, f); return }
    if (f.t === 'welcome-ack') {
      this.#store.takeWelcome(conn.tag)
      this.#send(conn, { t: 'welcome-ok' })
      return
    }
    this.#err(conn, 'bad-frame')
  }

  async #auth(conn, f) {
    const meta = this.#store.meta()
    if (!meta || meta.deleted) {
      this.#err(conn, 'deleted')
      this.#closeAll(1008, 'deleted')
      return
    }
    const chal = this.#chal.take(conn)
    if (!chal) { this.#err(conn, 'expired'); return }

    let tag
    let role
    let exp
    if (f.ticket !== undefined) {
      const t = f.ticket
      if (t.role === 'admin' && typeof t.memberPub !== 'string') {
        this.#err(conn, 'admin-ticket-needs-member')
        return
      }
      const vt = await guard.verifyTicket({
        ticket: t,
        gid: this.#store.gid,
        adminSet: this.#store.adminSet(),
        revokedTags: this.#store.revokedTags(),
        now: this.#sec(),
      })
      if (!vt.ok) { this.#err(conn, vt.why); return }
      // GRP-02: any live admin can invite a member, but only the owner may
      // mint an admin ticket. This closes the controller-level path where a
      // non-owner admin passed `role: 'admin'` to createInvite().
      if (t.role === 'admin' && t.adminPub !== meta.ownerPub) {
        this.#err(conn, 'owner-only')
        return
      }
      if (typeof t.memberPub === 'string' && t.memberPub !== f.memberPub) {
        this.#err(conn, 'bad-ticket')
        return
      }
      tag = t.tag
      role = t.role
      exp = t.exp
    } else {
      // Reconnect mode. The tag must already be bound; the P-256 proof below
      // shows possession of the same device key. Revocation is checked first
      // so a kicked member cannot use the long-lived path.
      tag = f.tag
      const bound = this.#store.tagBinding(tag)
      if (!bound) { this.#err(conn, 'unregistered'); return }
      if (bound.revoked) { this.#err(conn, 'revoked'); return }
      if (bound.memberPub !== f.memberPub) { this.#err(conn, 'tag-bound'); return }
      role = bound.role
      exp = bound.exp
    }

    if (!(await guard.verifyMemberProof({
      gid: this.#store.gid, tag, nonce: chal.nonce,
      memberPub: f.memberPub, sig: f.sig,
    }))) {
      this.#err(conn, 'bad-proof')
      return
    }

    const bound = this.#store.tagBinding(tag)
    if (bound) {
      if (bound.memberPub !== f.memberPub) {
        // A link ticket was already redeemed by another key; a friend ticket
        // simply names the wrong key for this tag.
        this.#err(conn, f.ticket !== undefined && typeof f.ticket.memberPub === 'string' ? 'tag-bound' : 'ticket-used')
        return
      }
      if (bound.revoked) { this.#err(conn, 'revoked'); return }
    } else {
      if (f.ticket === undefined) { this.#err(conn, 'unregistered'); return }
      if (this.#store.memberCount() >= this.#maxMembers()) { this.#err(conn, 'full'); return }
      const b = this.#store.bindTag({
        tag, memberPub: f.memberPub, role, exp,
      })
      if (!b.ok) { this.#err(conn, b.code); return }
    }
    // GRP-01: restore the admin row only from the tag's current role. A fresh
    // admin ticket binds role 'admin'; `setAdmins` rewrites the role, so a
    // re-presented admin ticket or a reconnect after a demotion does not
    // re-grant admin. (Revoked tags were already rejected above.)
    if (this.#store.tagBinding(tag)?.role === 'admin') this.#store.addAdmin({ tag, memberPub: f.memberPub })

    conn.authed = true
    conn.tag = tag
    conn.memberPub = f.memberPub
    conn.deadline = 0
    this.#replaceTag(tag, conn)

    const m = this.#store.meta()
    const welcome = this.#store.getWelcome(tag)
    this.#send(conn, {
      t: 'hello',
      seq_head: m.seqHead,
      epoch_hint: m.currentEpoch,
      slow: m.slowMs,
      admin_seq: m.adminSeq,
      welcome_pending: welcome !== null,
    })
    if (welcome) this.#send(conn, this.#welcomeFrame(welcome))
  }

  #welcomeFrame(welcome) {
    const commitH = this.#store.logHashAt(welcome.commitSeq)
    if (commitH === null) {
      // The commit was pruned. A joiner cannot anchor its chain to it, so the
      // welcome is unusable and must be re-issued by an admin.
      return { t: 'err', code: 'welcome-missing' }
    }
    return {
      t: 'welcome', ct: welcome.ct, kpId: welcome.kpId,
      commitSeq: welcome.commitSeq, commitH,
    }
  }

  async #append(conn, f) {
    const r = await this.#appendFrame({ tag: conn.tag, memberPub: conn.memberPub, f })
    if (!r.ok) this.#err(conn, r.code)
  }

  /**
   * Shared authorization + append for WS `m` frames and stateless HTTP posts.
   * Both paths therefore apply the exact same epoch/slow/admin rules; a post is
   * never a side door around the commit policy (§9.4).
   */
  async #appendFrame(args) {
    try {
      return await this.#appendFrameInner(args)
    } catch (e) {
      // The log's chain head is gone and cannot be rebuilt: refuse, and say so (never restart the numbering).
      if (e instanceof LogStateLostError) return { ok: false, code: 'log-state-lost' }
      throw e
    }
  }

  async #appendFrameInner({ tag, memberPub, f }) {
    const meta = this.#store.meta()
    if (!meta || meta.deleted) return { ok: false, code: 'deleted' }
    if (f.kind === 'app') {
      if (f.epoch > meta.currentEpoch) return { ok: false, code: 'epoch-gap' }
      if (!this.#store.slowOk(tag)) return { ok: false, code: 'slow' }
      const r = await this.#store.append({
        tag, id: f.id, epoch: f.epoch, kind: 'app', ct: f.ct,
      })
      if (!r.deduped) this.#store.markSent(tag)
      this.#broadcast(r.message)
      return { ok: true, seq: r.message.seq, duplicate: r.deduped }
    }
    // Commit: admins only, exact current epoch. A rejected commit never
    // appends and never advances the epoch.
    if (!this.#store.isAdmin(memberPub)) return { ok: false, code: 'not-admin' }
    if (f.epoch < meta.currentEpoch) return { ok: false, code: 'epoch-conflict' }
    if (f.epoch > meta.currentEpoch) return { ok: false, code: 'epoch-gap' }
    const r = await this.#store.append({
      tag, id: f.id, epoch: f.epoch, kind: 'commit', ct: f.ct,
    })
    if (!r.deduped) this.#store.bumpEpoch(f.epoch)
    this.#broadcast(r.message)
    return { ok: true, seq: r.message.seq, duplicate: r.deduped }
  }

  /**
   * §9.4 stateless send: `POST /g/<gid>/post`. The member proves possession of
   * the tag's device key over `canon('post', …)`; the DO verifies locally (never
   * the free Worker) and applies the same append rules as a WS frame.
   */
  async postFrame(body) {
    if (!isRecord(body) || !hasOnly(body, ['tag', 'id', 'epoch', 'kind', 'ct', 'ts', 'sig'])) {
      return { status: 400, error: 'bad-post' }
    }
    const { tag, id, epoch, kind, ct, ts, sig } = body
    if (!GROUP_TAG_RE.test(tag) || !GROUP_ID_RE.test(id) || !isEpoch(epoch)
      || (kind !== 'app' && kind !== 'commit')
      || typeof ct !== 'string' || ct.length === 0 || ct.length > LOG_MAX_CT
      || !LOG_B64U_RE.test(ct)
      || !Number.isSafeInteger(ts) || ts < 0
      || typeof sig !== 'string' || !GROUP_SIG_RE.test(sig)) {
      return { status: 400, error: 'bad-post' }
    }
    const now = this.#sec()
    if (Math.abs(now - ts) > POST_SKEW_SEC) return { status: 400, error: 'bad-ts' }

    const bound = this.#store.tagBinding(tag)
    if (!bound || bound.revoked || bound.exp <= now) return { status: 401, error: 'unregistered' }

    const ok = await guard.p256Verify(bound.memberPub, sig, await postBytes({
      gid: this.#store.gid, tag, epoch, kind, id, ct, ts,
    }))
    if (!ok) return { status: 401, error: 'bad-sig' }

    const r = await this.#appendFrame({ tag, memberPub: bound.memberPub, f: { id, epoch, kind, ct } })
    if (!r.ok) return { status: r.code === 'log-state-lost' ? 503 : 409, error: r.code }
    return { status: 202, id, seq: r.seq, duplicate: r.duplicate }
  }

  /**
   * §9.2 stateless recovery. `xSig` is `<tag>.<ts>.<sig>`, signed over
   * `canon('log', [gid, tag, after, ts])` with the tag's member key. The DO is
   * the source of truth and keeps the tag binding, so it verifies locally;
   * the free Worker only checks the query shape and forwards the header.
   */
  async logFetch({ after, xSig }) {
    if (!Number.isSafeInteger(after) || after < 0) return { status: 400, error: 'bad-after' }
    if (typeof xSig !== 'string') return { status: 400, error: 'bad-sig-header' }
    const parts = xSig.split('.')
    if (parts.length !== 3) return { status: 400, error: 'bad-sig-header' }
    const [tag, tsText, sig] = parts
    if (!GROUP_TAG_RE.test(tag) || !GROUP_SIG_RE.test(sig) || !/^\d+$/.test(tsText)) {
      return { status: 400, error: 'bad-sig-header' }
    }
    const ts = Number(tsText)
    if (!Number.isSafeInteger(ts)) return { status: 400, error: 'bad-ts' }
    const now = this.#sec()
    if (Math.abs(now - ts) > POST_SKEW_SEC) return { status: 400, error: 'bad-ts' }
    const bound = this.#store.tagBinding(tag)
    if (!bound || bound.revoked || bound.exp <= now) return { status: 401, error: 'unregistered' }
    const ok = await guard.p256Verify(
      bound.memberPub, sig, await logBytes({ gid: this.#store.gid, tag, after, ts }),
    )
    if (!ok) return { status: 401, error: 'bad-sig' }
    const r = await this.#store.sync(after, LOG_SYNC_PAGE)
    return { status: 200, ...r }
  }

  #kp(conn, f) {
    const kpId = this.#store.putKp({
      tag: conn.tag,
      memberPub: conn.memberPub,
      exp: this.#sec() + Math.floor(GROUP_WELCOME_TTL_MS / 1000),
      envelope: f.ct,
    })
    this.#send(conn, { t: 'kp-ok', kpId })
    this.#sendAdmins({ t: 'kp-ready', tag: conn.tag })
  }

  #isAdmin(conn) { return this.#store.isAdmin(conn.memberPub) }

  #kpList(conn) {
    if (!this.#isAdmin(conn)) { this.#err(conn, 'not-admin'); return }
    this.#send(conn, { t: 'kp-list', items: this.#store.listKp() })
  }

  #kpGet(conn, f) {
    if (!this.#isAdmin(conn)) { this.#err(conn, 'not-admin'); return }
    const kp = this.#store.getKp(f.tag)
    if (!kp) { this.#err(conn, 'welcome-missing'); return }
    this.#send(conn, {
      t: 'kp', tag: kp.tag, memberPub: kp.memberPub,
      kpId: kp.kpId, exp: kp.exp, envelope: kp.envelope,
    })
  }

  #welcome(conn, f) {
    if (!this.#isAdmin(conn)) { this.#err(conn, 'not-admin'); return }
    if (!this.#store.tagBinding(f.tag)) { this.#err(conn, 'welcome-missing'); return }
    // The Welcome must point at a real commit that is already in the log; a
    // joiner anchors its chain to that hash, so an app or a future seq would
    // either fail verification or let a bad anchor slip through.
    const commit = this.#store.logEntryAt(f.commitSeq)
    if (commit === null || commit.kind !== 'commit') {
      this.#err(conn, 'welcome-missing')
      return
    }
    this.#store.putWelcome({
      tag: f.tag, ct: f.ct, kpId: f.kpId, commitSeq: f.commitSeq,
    })
    this.#store.consumeKp(f.tag)
    this.#sendTag(f.tag, {
      t: 'welcome', ct: f.ct, kpId: f.kpId, commitSeq: f.commitSeq, commitH: commit.h,
    })
    this.#send(conn, { t: 'welcome-stored', tag: f.tag })
  }

  /**
   * HTTP admin action. Dedupe is checked BEFORE the strict `seq > lastSeq`
   * rule, so a legitimate retry after a crash is not mistaken for a replay.
   */
  async admin(action) {
    const meta = this.#store.meta()
    if (!meta) return { status: 404, body: { error: 'not-found' } }
    if (meta.deleted) return { status: 410, body: { error: 'deleted' } }
    if (!action || typeof action !== 'object' || action.gid !== this.#store.gid) {
      return { status: 400, body: { error: 'bad-action' } }
    }
    if (!Number.isSafeInteger(action.seq) || action.seq < 1) {
      return { status: 400, body: { error: 'bad-action' } }
    }
    const bytes = guard.adminActionBytes(action)
    const hash = await actionHash(bytes)
    const existing = this.#store.adminRecord(action.seq)
    if (existing !== null) {
      if (existing === hash) return { status: 200, body: { ok: true, seq: action.seq, deduped: true } }
      return { status: 409, body: { error: 'replay' } }
    }
    // GRP-02: resolve the revoke target from stored state, never from the
    // client's claim. An unknown/invalid tag is left for #applyAdmin to reject
    // as a bad action, like before.
    let revokeTarget = null
    if (action.action === 'revoke') {
      const tag = action.args?.tag
      if (typeof tag === 'string' && GROUP_TAG_RE.test(tag)) {
        const bound = this.#store.tagBinding(tag)
        revokeTarget = {
          memberPub: bound?.memberPub ?? null,
          role: bound?.role ?? 'member',
          owner: tag === meta.ownerTag || bound?.memberPub === meta.ownerPub,
        }
      }
    }
    const v = await guard.verifyAdminAction({
      action,
      gid: this.#store.gid,
      adminSet: this.#store.adminSet(),
      lastSeq: meta.adminSeq,
      ownerPub: meta.ownerPub,
      revokeTarget,
    })
    if (!v.ok) {
      return { status: v.why === 'replay' ? 409 : 403, body: { error: v.why } }
    }
    const applied = this.#applyAdmin(action)
    if (!applied.ok) return { status: 400, body: { error: applied.code } }
    this.#store.recordAdmin(action.seq, hash)
    return { status: 200, body: { ok: true, seq: action.seq } }
  }

  #applyAdmin(action) {
    const args = action.args ?? {}
    if (action.action === 'revoke') {
      if (typeof args.tag !== 'string' || !GROUP_TAG_RE.test(args.tag)) return { ok: false, code: 'bad-action' }
      this.#store.revoke(args.tag)
      this.#closeTag(args.tag, 1008, 'revoked')
      return { ok: true }
    }
    if (action.action === 'setAdmins') {
      if (!Array.isArray(args.admins)) return { ok: false, code: 'bad-action' }
      const entries = []
      for (const e of args.admins) {
        if (!isRecord(e) || typeof e.tag !== 'string' || typeof e.memberPub !== 'string') {
          return { ok: false, code: 'bad-action' }
        }
        const bound = this.#store.tagBinding(e.tag)
        if (!bound || bound.memberPub !== e.memberPub) return { ok: false, code: 'bad-member' }
        entries.push({ tag: e.tag, memberPub: e.memberPub })
      }
      this.#store.replaceAdmins(entries, this.#store.meta().ownerPub)
      return { ok: true }
    }
    if (action.action === 'transfer') {
      if (typeof args.nextOwnerTag !== 'string' || typeof args.nextOwnerPub !== 'string') {
        return { ok: false, code: 'bad-action' }
      }
      const bound = this.#store.tagBinding(args.nextOwnerTag)
      if (!bound || bound.memberPub !== args.nextOwnerPub) return { ok: false, code: 'bad-member' }
      this.#store.setOwner({ ownerTag: args.nextOwnerTag, ownerPub: args.nextOwnerPub })
      return { ok: true }
    }
    if (action.action === 'setSlowMode') {
      if (!Number.isSafeInteger(args.ms) || args.ms < 0 || args.ms > 60_000) {
        return { ok: false, code: 'bad-action' }
      }
      this.#store.setSlow(args.ms)
      return { ok: true }
    }
    if (action.action === 'delete') {
      this.#store.deleteAll()
      this.#closeAll(1008, 'deleted')
      return { ok: true }
    }
    return { ok: false, code: 'bad-action' }
  }
}

/**
 * Strict frame parser. It validates shape and size only; identity and
 * signatures belong to `GroupCore`, which has the admin set and clock.
 */
export function parseGroupFrame(text) {
  if (typeof text !== 'string') return bad('bad-frame')
  if (text.length > LOG_MAX_FRAME) return bad('too-big')
  let o
  try { o = JSON.parse(text) } catch { return bad('bad-frame') }
  if (!isRecord(o)) return bad('bad-frame')

  if (o.t === 'auth') {
    // Two auth modes: a ticket (first contact) or a bare tag (reconnect). A
    // ticket may expire while the member is still in the group; a bound tag
    // plus a fresh challenge proof is the long-lived credential. Sending both
    // is rejected so one frame cannot mean two things.
    const hasTicket = o.ticket !== undefined
    const hasTag = o.tag !== undefined
    if (hasTicket === hasTag) return bad('bad-frame')
    if (!b64uLen(o.memberPub, 87) || !b64uLen(o.sig, 86)) return bad('bad-auth')
    if (hasTicket) {
      if (!hasOnly(o, ['t', 'ticket', 'memberPub', 'sig'])) return bad('bad-frame')
      if (!isRecord(o.ticket)) return bad('bad-frame')
      return { ok: true, t: 'auth', ticket: o.ticket, memberPub: o.memberPub, sig: o.sig }
    }
    if (!hasOnly(o, ['t', 'tag', 'memberPub', 'sig'])) return bad('bad-frame')
    if (typeof o.tag !== 'string' || !GROUP_TAG_RE.test(o.tag)) return bad('bad-auth')
    return { ok: true, t: 'auth', tag: o.tag, memberPub: o.memberPub, sig: o.sig }
  }
  if (o.t === 'm') {
    if (!hasOnly(o, ['t', 'id', 'epoch', 'kind', 'ct'])) return bad('bad-frame')
    if (typeof o.id !== 'string' || !GROUP_ID_RE.test(o.id)) return bad('bad-frame')
    if (!isEpoch(o.epoch)) return bad('bad-frame')
    if (o.kind !== 'app' && o.kind !== 'commit') return bad('bad-frame')
    if (typeof o.ct !== 'string' || o.ct.length === 0 || !LOG_B64U_RE.test(o.ct)) return bad('bad-frame')
    if (o.ct.length > LOG_MAX_CT) return bad('too-big')
    return { ok: true, t: 'm', id: o.id, epoch: o.epoch, kind: o.kind, ct: o.ct }
  }
  if (o.t === 'sync') {
    if (!hasOnly(o, ['t', 'after']) || !isSeq(o.after)) return bad('bad-frame')
    return { ok: true, t: 'sync', after: o.after }
  }
  if (o.t === 'ack') {
    if (!hasOnly(o, ['t', 'seq']) || !isSeq(o.seq)) return bad('bad-frame')
    return { ok: true, t: 'ack', seq: o.seq }
  }
  if (o.t === 'kp') {
    if (!hasOnly(o, ['t', 'ct'])) return bad('bad-frame')
    if (typeof o.ct !== 'string' || o.ct.length === 0 || !LOG_B64U_RE.test(o.ct)) return bad('bad-frame')
    if (o.ct.length > GROUP_KP_MAX) return bad('too-big')
    return { ok: true, t: 'kp', ct: o.ct }
  }
  if (o.t === 'kp-list') {
    if (!hasOnly(o, ['t'])) return bad('bad-frame')
    return { ok: true, t: 'kp-list' }
  }
  if (o.t === 'kp-get') {
    if (!hasOnly(o, ['t', 'tag'])) return bad('bad-frame')
    if (typeof o.tag !== 'string' || !GROUP_TAG_RE.test(o.tag)) return bad('bad-frame')
    return { ok: true, t: 'kp-get', tag: o.tag }
  }
  if (o.t === 'welcome') {
    if (!hasOnly(o, ['t', 'tag', 'ct', 'kpId', 'commitSeq'])) return bad('bad-frame')
    if (typeof o.tag !== 'string' || !GROUP_TAG_RE.test(o.tag)) return bad('bad-frame')
    if (typeof o.ct !== 'string' || o.ct.length === 0 || !LOG_B64U_RE.test(o.ct)) return bad('bad-frame')
    if (o.ct.length > GROUP_WELCOME_MAX) return bad('too-big')
    if (!isSeq(o.kpId) || !isSeq(o.commitSeq)) return bad('bad-frame')
    return {
      ok: true, t: 'welcome', tag: o.tag, ct: o.ct,
      kpId: o.kpId, commitSeq: o.commitSeq,
    }
  }
  if (o.t === 'welcome-ack') {
    if (!hasOnly(o, ['t'])) return bad('bad-frame')
    return { ok: true, t: 'welcome-ack' }
  }
  if (o.t === 'ping') {
    if (!hasOnly(o, ['t'])) return bad('bad-frame')
    return { ok: true, t: 'ping' }
  }
  return bad('bad-frame')
}

/** Admin-action replay hash; client and DO derive the same value. */
export const actionHash = async (bytes) => {
  const b = typeof bytes === 'string' ? te.encode(bytes) : bytes
  return b64u.enc(await sha256(b))
}
