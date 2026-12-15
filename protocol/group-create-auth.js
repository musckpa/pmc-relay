// Group creation "node owner authorization" (decision 2026-12-06: only the node owner may create groups on the node).
//
// The owner signs a byte string with the owner key created by the deployment wizard (P-256, non-extractable); the node verifies with its own OWNER_PUBKEY.
// This replaces the shared group-creation key: the key never has to be handed to anyone, and there is no string that can leak.
//
// The signature binds:
//   - host: this node. One owner key may own several nodes, so an authorization signed for node A cannot be used on node B;
//   - gid, ownerPub: this group and this creator. The authorization cannot be redirected to another group, or swap the group's ownership to someone else;
//   - ts: a ±120 second window. A captured authorization stops working once it is stale.
// Replaying the same request inside the window only idempotently "creates" the same gid again; nothing extra appears.
import { te } from './crypto.js';
import { p256Verify } from './guard.js';

export const GROUP_OWNER_AUTH_DOMAIN = 'pmc/v1/group-create-owner';
export const GROUP_OWNER_AUTH_SKEW_SEC = 120;

const PUB_RE = /^[A-Za-z0-9_-]{87}$/;
const SIG_RE = /^[A-Za-z0-9_-]{86}$/;
const GID_RE = /^[A-Za-z0-9_-]{22}$/;
// lowercase host[:port]: no "|", so field concatenation is unambiguous. IPv6 literals are not supported (a node is always a domain or 127.0.0.1).
const HOST_RE = /^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:\d{1,5})?$/;

export const groupOwnerAuthBytes = ({ host, gid, ownerPub, ts }) =>
  te.encode([GROUP_OWNER_AUTH_DOMAIN, host, gid, ownerPub, ts].join('|'));

/** Returns true only when "the holder of this node's owner key approved this group creation". Any malformed input returns false; it never throws. */
export async function verifyGroupOwnerAuth({ nodeOwnerPub, host, gid, ownerPub, auth, nowSec }) {
  if (typeof nodeOwnerPub !== 'string' || !PUB_RE.test(nodeOwnerPub)) return false;
  if (typeof host !== 'string' || !HOST_RE.test(host)) return false;
  if (typeof gid !== 'string' || !GID_RE.test(gid)) return false;
  if (typeof ownerPub !== 'string' || !PUB_RE.test(ownerPub)) return false;
  if (auth === null || typeof auth !== 'object' || Array.isArray(auth)) return false;
  const keys = Object.keys(auth).sort();
  if (keys.length !== 2 || keys[0] !== 'sig' || keys[1] !== 'ts') return false;
  const { ts, sig } = auth;
  if (!Number.isSafeInteger(ts) || !Number.isSafeInteger(nowSec)) return false;
  if (Math.abs(nowSec - ts) > GROUP_OWNER_AUTH_SKEW_SEC) return false;
  if (typeof sig !== 'string' || !SIG_RE.test(sig)) return false;
  return p256Verify(nodeOwnerPub, sig, groupOwnerAuthBytes({ host, gid, ownerPub, ts }));
}
