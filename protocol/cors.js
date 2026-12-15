// §21.2: one route-aware CORS policy for the Worker front door.
//
// The worker used to sprinkle three different CORS helpers across its routes,
// which left `X-Sig`, `Access-Control-Max-Age` and error responses inconsistent.
// This module is pure so the truth table can be tested in Node; the Worker
// applies the result to every response on the way out.
import { corsFor } from './guard.js'

const OPEN_HEADERS = 'content-type,x-drop,x-sig'
const ALLOW_HEADERS = 'content-type,authorization,x-pop,x-device,x-sig'
const FALLBACK_METHODS = 'GET,PUT,POST,DELETE,OPTIONS'
const INBOX_RE = /^\/in\/[A-Za-z0-9_-]{22}$/
const INBOX_VERIFY_RE = /^\/in\/[A-Za-z0-9_-]{22}\/verify$/
const INBOX_CAPS_RE = /^\/in\/[A-Za-z0-9_-]{22}\/caps(?:\/[A-Za-z0-9_-]{8,64})?$/
const INBOX_HEAD_RE = /^\/in\/[A-Za-z0-9_-]{22}\/head$/
const GROUP_RE = /^\/g\/[A-Za-z0-9_-]{22}(\/create|\/admin|\/sub|\/post|\/log|\/ws)?$/

const allow = (methods) => ({ kind: 'allow', methods })
const open = (methods, drop = false) => ({ kind: 'open', methods, drop })

/** Route + effective method → CORS class. Preflights pass the requested method. */
export function corsPolicy(pathname, method = 'GET') {
  const m = typeof method === 'string' ? method.toUpperCase() : 'GET'
  if (pathname === '/' || pathname === '/_meta' || pathname === '/_probe') {
    return open('GET,OPTIONS')
  }
  if (INBOX_RE.test(pathname)) {
    return m === 'DELETE'
      ? allow('DELETE,OPTIONS')
      : open('POST,OPTIONS', true)
  }
  if (INBOX_VERIFY_RE.test(pathname)) return open('POST,OPTIONS', true)
  if (INBOX_CAPS_RE.test(pathname)) return allow('PUT,DELETE,OPTIONS')
  if (INBOX_HEAD_RE.test(pathname)) return allow('GET,OPTIONS')
  if (pathname === '/guests/redeem') return open('POST,OPTIONS')
  if (pathname === '/heads') return open('POST,OPTIONS')
  if (pathname === '/g') return open('POST,OPTIONS')
  if (
    pathname === '/_status' || pathname === '/admins' || pathname === '/recover' ||
    pathname.startsWith('/claim') || pathname === '/h/ticket' || pathname === '/guests' ||
    pathname === '/node/settings' || pathname === '/peers' || pathname.startsWith('/auth/v2/')
  ) {
    return allow(FALLBACK_METHODS)
  }
  const group = GROUP_RE.exec(pathname)
  if (group !== null) {
    const suffix = group[1] ?? ''
    if (suffix === '/admin') return allow('POST,OPTIONS')
    if (suffix === '/log') return open('GET,OPTIONS')
    if (suffix === '/sub') return open('PUT,DELETE,OPTIONS')
    if (suffix === '/post' || suffix === '/create') return open('POST,OPTIONS')
  }
  return open(FALLBACK_METHODS)
}

/**
 * Build the headers for one request. `allowedOrigins` is the `allow`-class
 * whitelist; `dropOrigins` optionally narrows only Drop endpoints. An empty
 * configured set means "no restriction" (`corsFor` returns `*`), matching the
 * existing node configuration convention.
 */
export function routeCors(options) {
  const pathname = typeof options?.pathname === 'string' ? options.pathname : '/'
  const policy = corsPolicy(pathname, options?.method)
  const origin = typeof options?.origin === 'string' ? options.origin : null
  const origins = policy.kind === 'allow'
    ? options?.allowedOrigins
    : policy.drop
      ? options?.dropOrigins
      : null
  const headers = corsFor(origin, origins ?? null)
  return {
    ...headers,
    'access-control-allow-methods': policy.methods,
    'access-control-allow-headers': policy.kind === 'allow' ? ALLOW_HEADERS : OPEN_HEADERS,
    'access-control-expose-headers': 'retry-after',
    'access-control-max-age': '7200',
  }
}
