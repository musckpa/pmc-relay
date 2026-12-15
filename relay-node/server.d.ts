/**
 * Typed surface for the Node relay, used by the loopback integration test.
 *
 * `server/` is plain JS checked by `server/jsconfig.json`; this declaration only
 * describes the small set of members the frontend test suite drives. Keep it in
 * sync with `createRelay()` in `server.js` — the relay-node suites fail if the
 * runtime shape changes.
 */
export interface RelayNode {
  /** Resolves once the optional allowlist/session setup is done. */
  ready: Promise<unknown>
  /** room -> live websockets; used by the test to prove traffic hit this node. */
  readonly rooms: Map<string, Set<unknown>>
  /** Listen on a port (0 borrows a free one) and resolve the actual port. */
  listen(port: number, host?: string): Promise<number>
  close(): Promise<void>
}

export function createRelay(opts?: {
  token?: string
  mode?: 'private' | 'open' | 'allowlist' | string
  allowlist?: string
  nodeId?: string | null
  allowInsecure?: boolean
  trustProxy?: boolean
  sessionTtlSec?: number
  challengeTtlSec?: number
  dir?: boolean | null
  dirMax?: number
  limits?: Record<string, number>
  heartbeatMs?: number
  turnUrls?: string
  turnSecret?: string
  turnTtlSec?: number
  allowedOrigins?: string
  allowNoOrigin?: boolean
  disableLoginV1?: boolean
  requirePop?: boolean
  revokeTtlSec?: number
  authFailThreshold?: number
  authFailBlockSec?: number
}): RelayNode
