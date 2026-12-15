/**
 * Node identity, `/_meta` signing and owner claim (transport-v2 §8.2,
 * §20.3, §20.5; P7 core).
 *
 * Every node owns one P-256 key `nodeKey`, generated on first boot and kept in
 * its own Durable Object storage. `GET /_meta` signs
 * `canon('meta', [host, ver, build, ts])` with that key, so a peer that pinned
 * `nodePub` from verified caps can detect a `workers.dev` subdomain that was
 * deleted and re-registered by someone else. Signing is the *only* use of the
 * key; it never authenticates clients.
 *
 * Claiming is the other half: `/claim` proves possession of `OWNER_PUBKEY`
 * with a signature over `canon('claim', [host, nonce, ts, ownerPub])`, where
 * the nonce is single-use and short-lived (the Worker's `Nonce` DO owns that
 * check, §21.2). Until claimed, every other endpoint must answer 503
 * `unclaimed` (§20.3) so the window between deploy and claim cannot be used.
 * The claim itself is stored here and cannot be repeated.
 *
 * The module is storage-agnostic: callers pass the same `{ all }` SQL adapter
 * used by `Inbox`, `GuestStore` and `FederationOutbox`.
 */
import { b64u, sha256, te } from './crypto.js'
import { canon } from './canon.js'
import { metaBytes } from './fed-guard.js'

export const NODE_PROTO = 'pmc'
export const NODE_BUILD_BYTES = 32
export const NODE_CLAIM_SKEW_SEC = 120
export const NODE_NONCE_MIN = 16
export const NODE_NONCE_MAX = 32
export const NODE_SIG_BYTES = 64
export const NODE_POINT_BYTES = 65
export const NODE_MAX_FEATURES = 32
export const NODE_MAX_FEATURE_LEN = 64
export const NODE_CORE_FEATURES = ['hub', 'hubTicket', 'drop']

const P256_POINT_PREFIX = 0x04
const bad = (why, status) => ({ ok: false, why, ...(status ? { status } : {}) })

const pointOk = (bytes) =>
  bytes instanceof Uint8Array && bytes.length === NODE_POINT_BYTES && bytes[0] === P256_POINT_PREFIX

const decode = (value) => {
  if (typeof value !== 'string' || value.length === 0) return null
  try { return b64u.dec(value) } catch { return null }
}

const importPrivate = (pkcs8) =>
  crypto.subtle.importKey('pkcs8', pkcs8, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign'])

const importPublic = (raw) =>
  crypto.subtle.importKey('raw', raw, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])

/** Fresh extractable key pair; `pkcs8`/`raw` are Base64URL for storage. */
export async function generateNodeKey() {
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'],
  )
  return {
    priv: b64u.enc(await crypto.subtle.exportKey('pkcs8', pair.privateKey)),
    pub: b64u.enc(await crypto.subtle.exportKey('raw', pair.publicKey)),
  }
}

/** `build` is the SHA-256 of the deployed worker file, not a version string. */
export async function buildHash(source) {
  const bytes = typeof source === 'string' ? te.encode(source) : source
  if (!(bytes instanceof Uint8Array)) throw new Error('bad-build-source')
  return b64u.enc(await sha256(bytes))
}

export const claimBytes = ({ host, nonce, ts, ownerPub }) => canon('claim', [
  ['s', host],
  ['b', nonce],
  ['n', ts],
  ['b', ownerPub],
])

const normaliseFeatures = (features, fallback) => {
  const list = features === undefined ? fallback : features
  if (!Array.isArray(list) || list.length > NODE_MAX_FEATURES) return null
  const out = []
  for (const f of list) {
    if (typeof f !== 'string' || f.length === 0 || f.length > NODE_MAX_FEATURE_LEN) return null
    if (!out.includes(f)) out.push(f)
  }
  return out
}

/**
 * Node key + claim state. `init()` must finish before `meta()`/`claim()` are
 * used (the DO calls it from `blockConcurrencyWhile`).
 */
export class NodeState {
  #sql
  #now
  #priv = null
  #pub = null
  #ownerPub = null
  #createdAt = null
  #ready = null

  constructor(opts) {
    const { sql, now = () => Date.now() } = opts ?? {}
    if (!sql || typeof sql.all !== 'function') throw new Error('node-sql-missing')
    this.#sql = sql
    this.#now = now
    sql.all('CREATE TABLE IF NOT EXISTS node_state (k TEXT PRIMARY KEY, v TEXT NOT NULL)')
  }

  #get(key) {
    const row = this.#sql.all('SELECT v FROM node_state WHERE k = ?', key)[0]
    return row ? row.v : null
  }

  #set(key, value) {
    this.#sql.all(
      `INSERT INTO node_state (k, v) VALUES (?, ?)
       ON CONFLICT (k) DO UPDATE SET v = excluded.v`, key, value,
    )
  }

  #del(key) {
    this.#sql.all('DELETE FROM node_state WHERE k = ?', key)
  }

  /**
   * Load or create the node key. A stored key that no longer imports is a hard
   * error: silently rotating it would invalidate every peer's pin.
   */
  init() {
    if (this.#ready) return this.#ready
    this.#ready = (async () => {
      const storedPriv = this.#get('priv')
      const storedPub = this.#get('pub')
      if (storedPriv === null || storedPub === null) {
        if (storedPriv !== null || storedPub !== null) throw new Error('node-key-incomplete')
        const keys = await generateNodeKey()
        this.#set('priv', keys.priv)
        this.#set('pub', keys.pub)
        this.#set('createdAt', String(Math.floor(this.#now() / 1000)))
      }

      const privRaw = decode(this.#get('priv'))
      const pubRaw = decode(this.#get('pub'))
      if (!privRaw || !pointOk(pubRaw)) throw new Error('node-key-corrupt')
      try {
        this.#priv = await importPrivate(privRaw)
      } catch {
        throw new Error('node-key-corrupt')
      }
      this.#pub = b64u.enc(pubRaw)
      this.#ownerPub = this.#get('ownerPub')
      const createdAt = Number(this.#get('createdAt'))
      this.#createdAt = Number.isSafeInteger(createdAt) ? createdAt : null
      if (this.#ownerPub !== null && !pointOk(decode(this.#ownerPub))) {
        throw new Error('node-claim-corrupt')
      }
      return this
    })()
    return this.#ready
  }

  get claimed() {
    return this.#ownerPub !== null
  }

  get nodePub() {
    return this.#pub
  }

  get ownerPub() {
    return this.#ownerPub
  }

  get createdAt() {
    return this.#createdAt
  }

  /** Endpoint gate (§20.3): everything except `/_meta`, `/claim*` is 503. */
  async gate() {
    await this.init()
    return this.claimed ? { ok: true } : { ok: false, status: 503, error: 'unclaimed' }
  }

  /** Sign `/_meta`; `build` is the 32-byte hash (Base64URL or raw bytes). */
  async meta(opts) {
    const { host, ver, build, features, name, now = this.#now() } = opts ?? {}
    await this.init()
    if (typeof host !== 'string' || host.length === 0 || host.length > 253) {
      throw new Error('bad-host')
    }
    if (typeof ver !== 'string' || ver.length === 0 || ver.length > 64) {
      throw new Error('bad-ver')
    }
    const buildRaw = typeof build === 'string' ? decode(build) : build
    if (!(buildRaw instanceof Uint8Array) || buildRaw.length !== NODE_BUILD_BYTES) {
      throw new Error('bad-build')
    }
    const list = normaliseFeatures(features, NODE_CORE_FEATURES)
    if (list === null) throw new Error('bad-features')
    if (name !== undefined && (typeof name !== 'string' || name.length === 0 || name.length > 64)) {
      throw new Error('bad-name')
    }

    const ts = Math.floor(now / 1000)
    const sig = new Uint8Array(await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' }, this.#priv, metaBytes(host, ver, buildRaw, ts),
    ))
    return {
      proto: NODE_PROTO,
      ...(name === undefined ? {} : { name }),
      ver,
      build: b64u.enc(buildRaw),
      ts,
      claimed: this.claimed,
      features: list,
      nodePub: this.#pub,
      sig: b64u.enc(sig),
    }
  }

  /**
   * Verify `canon('claim', …)` and record the owner. CH-SRV-04: a retry from the
   * same owner with a fresh valid signature is idempotent success (probe may have
   * failed after first claim). Different owner, or invalid signature, is 409/401.
   */
  async claim(opts) {
    const { ownerPub, host, nonce, ts, sig, now = this.#now() } = opts ?? {}
    await this.init()
    if (typeof host !== 'string' || host.length === 0 || host.length > 253) return bad('bad-host')
    const ownerRaw = decode(ownerPub)
    if (!pointOk(ownerRaw)) return bad('bad-owner-pub')
    const nonceRaw = decode(nonce)
    if (!nonceRaw || nonceRaw.length < NODE_NONCE_MIN || nonceRaw.length > NODE_NONCE_MAX) {
      return bad('bad-nonce')
    }
    if (!Number.isSafeInteger(ts) || ts < 0) return bad('bad-ts')
    const nowSec = Math.floor(now / 1000)
    if (Math.abs(nowSec - ts) > NODE_CLAIM_SKEW_SEC) return bad('bad-ts')
    const sigRaw = decode(sig)
    if (!sigRaw || sigRaw.length !== NODE_SIG_BYTES) return bad('bad-sig')

    let key
    try { key = await importPublic(ownerRaw) } catch { return bad('bad-owner-pub') }
    let ok = false
    try {
      ok = await crypto.subtle.verify(
        { name: 'ECDSA', hash: 'SHA-256' }, key, sigRaw,
        claimBytes({ host, nonce: nonceRaw, ts, ownerPub: ownerRaw }),
      )
    } catch { ok = false }
    if (!ok) return bad('bad-claim-sig', 401)

    const ownerEnc = b64u.enc(ownerRaw)
    if (this.claimed) {
      if (ownerEnc === this.#ownerPub) return { ok: true, ownerPub: this.#ownerPub, already: true }
      return bad('already-claimed', 409)
    }

    this.#ownerPub = ownerEnc
    this.#set('ownerPub', this.#ownerPub)
    this.#set('claimedAt', String(nowSec))
    return { ok: true, ownerPub: this.#ownerPub }
  }

  /**
   * Owner-key loss recovery is intentionally not implicit. §20.12 requires an
   * explicit owner action; until then a corrupted claim is a hard failure.
   */
  async assertClaimed(ownerPub) {
    await this.init()
    if (!this.claimed) return bad('unclaimed', 503)
    if (ownerPub !== undefined && ownerPub !== this.#ownerPub) return bad('owner-mismatch', 401)
    return { ok: true }
  }

  /** Test/owner-only destructive reset; never mounted on an unclaimed gate. */
  async resetClaim() {
    await this.init()
    this.#ownerPub = null
    this.#del('ownerPub')
    this.#del('claimedAt')
    return { ok: true }
  }
}
