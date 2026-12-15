/**
 * Runtime node settings front-door (§7.1, §9.4).
 *
 * The environment supplies the first-start values; the Admission DO holds any
 * owner override. Reads use a short isolate-local TTL cache (SRV-11): config
 * changes are rare, but every request previously paid an Admission DO hop.
 * Cache is per-isolate and short-lived; writes clear it. An unreachable DO
 * fails closed to private instead of reopening the node with a permissive env
 * value. A failed write never changes the live policy.
 */
import { defaultNodeConfig, mergeStoredConfig, normalizeConfigUpdate } from '../../protocol/node-config.js'

export const runtimeConfigKey = (env) => env?.PUBLIC_URL ?? 'local'

const RUNTIME_CACHE_TTL_MS = 5_000
const runtimeCache = new Map()

export function clearRuntimeConfigCache(env) {
  runtimeCache.delete(runtimeConfigKey(env))
}

const admissionStub = (env) => env?.ADMISSION?.get(env.ADMISSION.idFromName('admission'))

const originsConfigured = (env) =>
  String(env?.ALLOWED_ORIGINS ?? '').split(/[\s,]+/).filter(Boolean).length > 0

// opt-5 §0.4 D-2: the fallback for an invalid configuration is an EMPTY
// allowlist (deny everyone), never `private` - that would reopen the shared
// key exactly when the owner's configuration is broken.
const failClosed = (base) => ({
  ...base,
  mode: 'allowlist',
  allowlist: [],
  source: 'env-fail-closed',
  updatedAt: null,
})

export async function readRuntimeConfig(env, opts = {}) {
  const base = defaultNodeConfig(env)
  const stub = admissionStub(env)
  if (!stub) {
    // CH-SRV-05/06: env-only config must still be safe.
    if (base.mode !== 'private' && !originsConfigured(env)) return failClosed(base)
    if (base.mode === 'allowlist' && (!Array.isArray(base.allowlist) || base.allowlist.length === 0)) return failClosed(base)
    return { ...base, source: 'env', updatedAt: null }
  }
  const key = runtimeConfigKey(env)
  const now = Date.now()
  const cached = runtimeCache.get(key)
  if (!opts.force && cached && cached.exp > now) return cached.value
  try {
    opts.onAdmissionRead?.()
    const r = await stub.fetch('https://admission/', {
      method: 'POST', body: JSON.stringify({ op: 'config-get' }),
    })
    if (r.ok === false) {
      const value = failClosed(base)
      runtimeCache.set(key, { exp: now + RUNTIME_CACHE_TTL_MS, value })
      return value
    }
    const body = await r.json()
    const merged = mergeStoredConfig(base, body?.config ?? null)
    // CH-SRV-06: unsafe runtime combo (open/allowlist without ALLOWED_ORIGINS)
    // must fail closed. This covers stale/bad stored config and bypass attempts.
    if (merged.mode !== 'private' && !originsConfigured(env)) {
      const value = failClosed(base)
      runtimeCache.set(key, { exp: now + RUNTIME_CACHE_TTL_MS, value })
      return value
    }
    // CH-SRV-05: allowlist mode with empty allowlist must reject everyone.
    if (merged.mode === 'allowlist' && (!Array.isArray(merged.allowlist) || merged.allowlist.length === 0)) {
      const value = failClosed(base)
      runtimeCache.set(key, { exp: now + RUNTIME_CACHE_TTL_MS, value })
      return value
    }
    // opt-6.1 §8.0: the same call carries the Ledger view, so callers that already
    // pay for the config read learn the quota state for free.
    const value = body?.gov && typeof body.gov.state === 'string' ? { ...merged, gov: body.gov } : merged
    runtimeCache.set(key, { exp: now + RUNTIME_CACHE_TTL_MS, value })
    return value
  } catch {
    const value = failClosed(base)
    runtimeCache.set(key, { exp: now + RUNTIME_CACHE_TTL_MS, value })
    return value
  }
}

export async function writeRuntimeConfig(env, patch, current) {
  const validated = normalizeConfigUpdate(patch, current)
  // CH-SRV-06: do not allow switching to open/allowlist when ALLOWED_ORIGINS
  // is not configured at env level; runtime read would fail closed anyway.
  if (validated.mode !== 'private' && !originsConfigured(env)) {
    const error = new Error('origins-required')
    error.code = 'origins-required'
    throw error
  }
  if (validated.mode === 'allowlist' && (!Array.isArray(validated.allowlist) || validated.allowlist.length === 0)) {
    const error = new Error('empty-allowlist')
    error.code = 'empty-allowlist'
    throw error
  }
  const stub = admissionStub(env)
  if (!stub) throw new Error('admission-unavailable')

  // Send only what the owner actually changed. The DO merges the patch against
  // its own stored row atomically, so an unrelated concurrent write cannot
  // restore a stale allowlist or mode.
  const savedPatch = {}
  for (const key of ['mode', 'groupMaxMembers', 'allowlist']) {
    if (patch !== null && typeof patch === 'object'
      && Object.prototype.hasOwnProperty.call(patch, key)) {
      savedPatch[key] = validated[key]
    }
  }
  // Only the config triple is a valid baseline; source/gov/updatedAt are
  // read-only projections and would otherwise be rejected by the DO (SRV-07).
  const baseline = {
    mode: current.mode, groupMaxMembers: current.groupMaxMembers, allowlist: current.allowlist,
  }
  const r = await stub.fetch('https://admission/', {
    method: 'POST', body: JSON.stringify({ op: 'config-set', config: savedPatch, base: baseline }),
  })
  const body = await r.json().catch(() => null)
  if (r.ok === false || !body?.ok) {
    const error = new Error(typeof body?.error === 'string' ? body.error : 'config-rejected')
    error.code = typeof body?.error === 'string' ? body.error : 'config-rejected'
    throw error
  }
  clearRuntimeConfigCache(env)
  return {
    ...(body.config ?? validated),
    source: 'runtime',
    updatedAt: body.updatedAt ?? null,
  }
}
