/**
 * Local-only browser-E2E seam.
 *
 * The PWA has no UI to mint the device-bound session token a real node owner
 * pastes from their dashboard, so the two-tab E2E uses a deliberately narrow
 * substitution. It is safe only when BOTH conditions hold:
 *
 *   1. the operator explicitly set `E2E_BYPASS_MGMT_AUTH=1`; and
 *   2. the request arrived over plain HTTP at the loopback interface.
 *
 * A deployed workers.dev or custom-domain node is always `https:`, so setting
 * the variable there by mistake still falls through to the real session + PoP
 * verification. There is no wildcard host / `*` escape hatch.
 */
export function localDevBypass(env, url) {
  if (!env || env.E2E_BYPASS_MGMT_AUTH !== '1') return false
  if (!(url instanceof URL)) return false
  if (url.protocol !== 'http:') return false
  return url.hostname === '127.0.0.1' || url.hostname === 'localhost'
}
