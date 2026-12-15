/**
 * Runtime node settings (§7.1 access mode, §9.4 group size; opt-6.1 tiers 20/50/100).
 *
 * These are operator preferences, not evidence. A stored override can widen
 * access, so every value is validated before it reaches auth checks, and the
 * Worker keeps `RELAY_MODE` / `RELAY_ALLOWLIST` / `GROUP_MAX_MEMBERS` only as
 * the startup fallback. `fedStatus` and delivery claims are unrelated.
 */
import { getAddress } from 'ethers'

/**
 * Decision 2026-12-06: node access is allowlist-only. `allowlist` is the only
 * mode an owner can SET.
 */
export const NODE_MODES = ['allowlist']
/**
 * Values older nodes were deployed or saved with. They are still READ and still
 * enforced exactly as before, so an upgrade never locks anyone out of a working
 * node, but they can no longer be chosen. The only way off them is to write
 * `allowlist` together with a non-empty list. Reading can never widen access.
 */
export const LEGACY_NODE_MODES = ['private', 'open']
export const READABLE_NODE_MODES = [...LEGACY_NODE_MODES, ...NODE_MODES]
export const isLegacyMode = (mode) => LEGACY_NODE_MODES.includes(mode)
export const GROUP_MAX_MIN = 20
export const GROUP_MAX_LIMIT = 100
/**
 * opt-6.1 §0.4 #7: the group size is one of three tiers the owner can switch at
 * any time. 50 is the recommended tier until the 100-socket fan-out CPU test
 * (E4) has an evidence record.
 */
export const GROUP_SIZE_TIERS = Object.freeze([20, 50, 100])
export const GROUP_SIZE_RECOMMENDED = 50
export const ALLOWLIST_MAX = 200

/**
 * Snap a legacy (pre-tier) value DOWN to the nearest tier, so an old stored
 * 60 becomes 50 and never 100: reading an old row can only tighten the node.
 * Values below the smallest tier or not integers return null.
 */
export function groupTierFloor(n) {
  if (!Number.isSafeInteger(n) || n < GROUP_MAX_MIN) return null
  let out = GROUP_SIZE_TIERS[0]
  for (const t of GROUP_SIZE_TIERS) if (t <= n) out = t
  return out
}
export const isGroupTier = (n) => GROUP_SIZE_TIERS.includes(n)

const CONFIG_KEYS = ['mode', 'groupMaxMembers', 'allowlist', 'updatedAt']
const bad = (why) => { throw new Error(why) }

/** Checksummed, deduped addresses; malformed entries are rejected wholesale. */
export function normalizeAllowlist(value) {
  if (!Array.isArray(value) || value.length > ALLOWLIST_MAX) bad('bad-allowlist')
  const out = []
  for (const entry of value) {
    if (typeof entry !== 'string') bad('bad-allowlist')
    const text = entry.trim()
    if (text.length === 0 || text.length > 42) bad('bad-allowlist')
    let address
    try { address = getAddress(text) } catch { bad('bad-allowlist') }
    if (!out.includes(address)) out.push(address)
  }
  return out
}

const parseEnvAllowlist = (value) => {
  const entries = String(value ?? '').split(/[\s,]+/).filter(Boolean)
  const valid = []
  for (const entry of entries) {
    try { valid.push(getAddress(entry)) } catch { /* an invalid env entry never widens access */ }
  }
  try { return normalizeAllowlist(valid) } catch { return [] }
}

/** Fail-closed defaults from the deploy-time environment. */
export function defaultNodeConfig(env = {}) {
  const mode = READABLE_NODE_MODES.includes(env.RELAY_MODE) ? env.RELAY_MODE : 'private'
  const raw = Number(env.GROUP_MAX_MEMBERS)
  const groupMaxMembers = Number.isSafeInteger(raw) && raw >= GROUP_MAX_MIN && raw <= GROUP_MAX_LIMIT
    ? groupTierFloor(raw) : GROUP_MAX_MIN
  return { mode, groupMaxMembers, allowlist: parseEnvAllowlist(env.RELAY_ALLOWLIST) }
}

/**
 * Accept an effective config as a baseline for a first write. The front door
 * returns read-only fields (`source`, `gov`, ...) alongside the config; those
 * must not make the baseline invalid, or a partial owner patch would fall back
 * to the hardcoded private default (SRV-07).
 */
export function normalizeConfigBaseline(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return null
  const picked = {}
  for (const key of CONFIG_KEYS) {
    if (value[key] !== undefined) picked[key] = value[key]
  }
  return normalizeStoredConfig(picked)
}

/** Accept a stored row only when every field it carries is valid. */
export function normalizeStoredConfig(raw) {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null
  if (Object.keys(raw).some((key) => !CONFIG_KEYS.includes(key))) return null
  const out = {}
  if (raw.mode !== undefined) {
    if (!READABLE_NODE_MODES.includes(raw.mode)) return null
    out.mode = raw.mode
  }
  if (raw.groupMaxMembers !== undefined) {
    if (!Number.isSafeInteger(raw.groupMaxMembers)
      || raw.groupMaxMembers < GROUP_MAX_MIN || raw.groupMaxMembers > GROUP_MAX_LIMIT) return null
    // Rows written before the tier decision may hold e.g. 60; read them as 50.
    out.groupMaxMembers = groupTierFloor(raw.groupMaxMembers)
  }
  if (raw.allowlist !== undefined) {
    try { out.allowlist = normalizeAllowlist(raw.allowlist) } catch { return null }
  }
  return out
}

/** Merge a valid stored override over env defaults; never inherit a bad row. */
export function mergeStoredConfig(base, stored) {
  const valid = normalizeStoredConfig(stored)
  if (!valid) return { ...base, source: 'env' }
  return { ...base, ...valid, source: 'runtime' }
}

/** Validate an owner-supplied patch against the current effective config. */
export function normalizeConfigUpdate(patch, current) {
  if (patch === null || typeof patch !== 'object' || Array.isArray(patch)) bad('bad-config')
  if (Object.keys(patch).some((key) => !CONFIG_KEYS.includes(key))) bad('bad-config')
  // A patch must name a tier exactly; only the inherited current value may be
  // a legacy number, and that is snapped down like a stored row.
  if (Object.prototype.hasOwnProperty.call(patch, 'groupMaxMembers') && !isGroupTier(patch.groupMaxMembers)) {
    bad('bad-group-max')
  }
  const merged = { ...current, ...patch }
  // An owner can only move TO allowlist. Repeating the node's current legacy
  // value is a no-op (older clients always send `mode`), so it stays accepted;
  // any other value would widen or change access and is refused.
  if (Object.prototype.hasOwnProperty.call(patch, 'mode')
    && !NODE_MODES.includes(patch.mode) && patch.mode !== current.mode) bad('bad-mode')
  if (!READABLE_NODE_MODES.includes(merged.mode)) bad('bad-mode')
  if (!Number.isSafeInteger(merged.groupMaxMembers)
    || merged.groupMaxMembers < GROUP_MAX_MIN || merged.groupMaxMembers > GROUP_MAX_LIMIT) {
    bad('bad-group-max')
  }
  merged.groupMaxMembers = groupTierFloor(merged.groupMaxMembers)
  const allowlist = normalizeAllowlist(merged.allowlist)
  // CH-SRV-05: allowlist mode with empty list would silently allow everyone.
  if (merged.mode === 'allowlist' && allowlist.length === 0) bad('empty-allowlist')
  return {
    mode: merged.mode,
    groupMaxMembers: merged.groupMaxMembers,
    allowlist,
  }
}
