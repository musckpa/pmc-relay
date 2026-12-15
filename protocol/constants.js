/**
 * Shared protocol constants (imported by both the Node server and the Cloudflare Worker).
 *
 * The version describes the relay protocol itself; the health check reports `app` and `v`,
 * which the client uses to confirm it reached the same protocol, not an arbitrary WebSocket.
 */
export const RELAY_APP = 'pmc-relay'
export const RELAY_PROTOCOL_VERSION = 1
