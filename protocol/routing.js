// src/routing.js — node candidate ranking (client-driven; nodes never talk to each other)
// Both sides compute independently, so identical input gives identical order; rendezvous hashing (HRW) means adding or removing a node only moves a few keys.
import { sha256, te } from './crypto.js';

// A public record may only hold a base URL with no key, path, query or credentials; https→wss. allowInsecure is for local tests only.
export function normalizeNode(u, { allowInsecure = false } = {}) {
  let x;
  try { x = new URL(u); } catch { return null; }
  const map = { 'https:': 'wss:', 'wss:': 'wss:', ...(allowInsecure ? { 'http:': 'ws:', 'ws:': 'ws:' } : {}) };
  const proto = map[x.protocol];
  if (!proto) return null;
  if (x.username || x.password || x.search || x.hash || (x.pathname !== '/' && x.pathname !== '')) return null;
  return `${proto}//${x.host.toLowerCase()}`;
}

// CH-TX-03: tokens must not be placed in WS URL query. Keep signature for compatibility.
export const wsEndpoint = (base, _token) =>
  base.replace(/\/$/, '') + '/ws';

async function score(key, url) {
  const h = await sha256(te.encode(`pmc/v1/hrw|${key}|${url}`));
  return new DataView(h.buffer, h.byteOffset, 8).getBigUint64(0);
}

export async function rank(key, urls) {
  const s = await Promise.all(urls.map(async (u) => [u, await score(key, u)]));
  s.sort((a, b) => (a[1] === b[1] ? (a[0] < b[0] ? -1 : 1) : a[1] > b[1] ? -1 : 1));
  return s.map(([u]) => u);
}

// myOpen / theirOpen: open nodes from both sides' public records (string URLs)
// grants: private nodes each side granted the other inside the encrypted channel [{url, token}]
// myPrivate: private nodes only I know [{url, token}] (tier 0, last, so they never crowd out shared nodes)
// tokens: Map(url → token), access keys I hold; cooling: nodes cooling down locally (local effect only)
export async function candidates({
  key, myOpen = [], theirOpen = [], grants = [], myPrivate = [],
  tokens = new Map(), cooling = new Set(), allowInsecure = false, limit = 8,
}) {
  const norm = (n) => normalizeNode(typeof n === 'string' ? n : n?.url, { allowInsecure });
  const info = new Map();
  const touch = (u) => info.get(u) ?? info.set(u, { url: u, mine: false, theirs: false, grant: false, priv: false, token: tokens.get(u) ?? null }).get(u);

  for (const n of myOpen) { const u = norm(n); if (u) touch(u).mine = true; }
  for (const n of theirOpen) { const u = norm(n); if (u) touch(u).theirs = true; }
  for (const n of grants) { const u = norm(n); if (u) { const e = touch(u); e.grant = true; e.token ??= n.token ?? null; } }
  for (const n of myPrivate) { const u = norm(n); if (u) { const e = touch(u); e.priv = true; e.token ??= n.token ?? null; } }

  const tier = (e) => (e.grant || (e.mine && e.theirs) ? 2 : e.mine || e.theirs ? 1 : 0);
  const order = await rank(key, [...info.keys()]);
  const idx = new Map(order.map((u, i) => [u, i]));
  return [...info.values()]
    .map((e) => ({ ...e, tier: tier(e) }))
    .sort((a, b) => b.tier - a.tier || idx.get(a.url) - idx.get(b.url))
    .filter((e) => !cooling.has(e.url))
    .slice(0, limit)
    .map(({ url, token, tier }) => ({ url, token, tier }));
}
