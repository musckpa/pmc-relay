#!/usr/bin/env node
// Owner-key management auth check against a real local Worker: runs the actual Worker code under `wrangler dev`, no Cloudflare account needed.
//
//   1. node relay-worker/scripts/check-owner-auth.mjs init
//        Generates a test owner key (stored in relay-worker/.owner-test-key.json, local and gitignored),
//        and prints the OWNER_PUBKEY line to put into relay-worker/.dev.vars.
//   2. Set RELAY_TOKEN (a random string of ≥16 characters) and the OWNER_PUBKEY from the previous step in relay-worker/.dev.vars,
//      then run `npm run worker:dev` from server/.
//   3. node relay-worker/scripts/check-owner-auth.mjs check [http://127.0.0.1:8787]
//
// It claims the node, then verifies: the owner can manage, a stranger cannot, replays are blocked, the signature is bound to the path, and an admin can manage but cannot change the admin list.
// The test key is only for local test nodes; never use it to deploy a real node.
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { b64u } from '../../protocol/crypto.js';
import { mgmtBodyHash, mgmtBytes } from '../../protocol/guard.js';
import { claimBytes } from '../../protocol/node.js';

const KEY_FILE = join(dirname(fileURLToPath(import.meta.url)), '..', '.owner-test-key.json');
const ALG = { name: 'ECDSA', namedCurve: 'P-256' };

async function makeKey(extractable = false) {
  const pair = await crypto.subtle.generateKey(ALG, true, ['sign', 'verify']);
  const raw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
  const jwk = extractable ? await crypto.subtle.exportKey('jwk', pair.privateKey) : null;
  return { priv: pair.privateKey, raw, pub: b64u.enc(raw), jwk };
}

async function loadKey() {
  if (!existsSync(KEY_FILE)) throw new Error('test key not found: run init first');
  const { jwk, pub } = JSON.parse(readFileSync(KEY_FILE, 'utf8'));
  return { priv: await crypto.subtle.importKey('jwk', jwk, ALG, false, ['sign']), raw: b64u.dec(pub), pub };
}

const sign = async (key, bytes) =>
  b64u.enc(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key.priv, bytes)));

/** A management call signed directly by the owner key. `over` is only used by the "deliberately wrong" checks. */
async function call(base, key, method, path, body = '', over = {}) {
  const nonce = over.nonce ?? crypto.getRandomValues(new Uint8Array(16));
  const ts = over.ts ?? Math.floor(Date.now() / 1000);
  const bytes = mgmtBytes({
    method, path: over.signedPath ?? path, host: new URL(base).host,
    bodyHash: await mgmtBodyHash(body), nonce, ts,
  });
  const headers = over.headers ?? {
    authorization: 'Bearer owner',
    'x-device': key.pub,
    'x-pop': `${b64u.enc(nonce)}.${ts}.${await sign(key, bytes)}`,
  };
  const res = await fetch(base + path, {
    method,
    headers: { ...headers, ...(body === '' ? {} : { 'content-type': 'application/json' }) },
    ...(body === '' ? {} : { body }),
  });
  let json = null;
  try { json = await res.json(); } catch { /* no JSON body */ }
  return { status: res.status, body: json, headers, nonce, ts };
}

let failed = 0;
const check = (name, got, want) => {
  const ok = got.status === want.status && (want.why === undefined || got.body?.error === want.why || got.body?.why === want.why);
  if (!ok) failed += 1;
  console.log(`${ok ? '✓' : '✗'} ${name}  → ${got.status} ${got.body?.error ?? got.body?.why ?? ''}${ok ? '' : `   (expected ${want.status}${want.why ? ' ' + want.why : ''})`}`);
  return ok;
};

async function claim(base, key) {
  const n = await fetch(`${base}/claim/nonce`);
  if (!n.ok) return { ok: false, why: `failed to get nonce: ${n.status}` };
  const { nonce } = await n.json();
  const ts = Math.floor(Date.now() / 1000);
  const sig = await sign(key, claimBytes({ host: new URL(base).host, nonce: b64u.dec(nonce), ts, ownerPub: key.raw }));
  const res = await fetch(`${base}/claim`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ ownerPub: key.pub, nonce, ts, sig }),
  });
  const body = await res.json().catch(() => ({}));
  return { ok: res.ok, status: res.status, why: body.error ?? body.why ?? '' };
}

async function main() {
  const [cmd = '', base = 'http://127.0.0.1:8787'] = process.argv.slice(2);
  if (cmd === 'init') {
    const key = await makeKey(true);
    writeFileSync(KEY_FILE, JSON.stringify({ pub: key.pub, jwk: key.jwk }), { mode: 0o600 });
    console.log('Generated a test owner key. Put this line into relay-worker/.dev.vars, then (re)start `npm run worker:dev`:\n');
    console.log(`OWNER_PUBKEY=${key.pub}\n`);
    return;
  }
  if (cmd !== 'check') {
    console.log('Usage: check-owner-auth.mjs init | check [node URL, default http://127.0.0.1:8787]');
    process.exitCode = 2;
    return;
  }

  const owner = await loadKey();
  const stranger = await makeKey();
  console.log(`Checking ${base} (owner public key ${owner.pub.slice(0, 12)}…)\n`);

  const c = await claim(base, owner);
  if (!c.ok) {
    console.log(`✗ claim failed: ${c.status ?? ''} ${c.why}`);
    console.log('  Common causes: OWNER_PUBKEY in .dev.vars differs from the test key (re-run init and restart), or the node was already claimed by another key (delete .wrangler/state and start over).');
    process.exitCode = 1;
    return;
  }
  console.log('✓ claim succeeded\n');

  const first = await call(base, owner, 'GET', '/_status');
  check('owner reads /_status', first, { status: 200 });
  if (first.body?.ownerPub !== undefined) { failed += 1; console.log('✗ /_status must not return ownerPub'); }

  check('the same signature sent again (replay)', await call(base, owner, 'GET', '/_status', '', { headers: first.headers, nonce: first.nonce, ts: first.ts }), { status: 401, why: 'pop-replay' });
  check('stranger (valid signature but not the owner)', await call(base, stranger, 'GET', '/_status'), { status: 403, why: 'not-owner' });
  check('no credentials at all', await call(base, owner, 'GET', '/_status', '', { headers: {} }), { status: 401 });
  check('signed for /_status but sent to /node/settings', await call(base, owner, 'GET', '/node/settings', '', { signedPath: '/_status' }), { status: 401, why: 'bad-pop-signature' });
  check('signature timestamp too old', await call(base, owner, 'GET', '/_status', '', { ts: Math.floor(Date.now() / 1000) - 3600 }), { status: 401, why: 'bad-pop-time' });
  check('owner key cannot be used on inbox routes', await call(base, owner, 'GET', `/in/${'A'.repeat(22)}/head`), { status: 401 });

  check('owner reads /node/settings', await call(base, owner, 'GET', '/node/settings'), { status: 200 });
  check('owner reads /admins', await call(base, owner, 'GET', '/admins'), { status: 200 });

  const add = JSON.stringify({ pub: stranger.pub });
  check('owner adds an admin', await call(base, owner, 'PUT', '/admins', add), { status: 200 });
  check('admin reads /_status', await call(base, stranger, 'GET', '/_status'), { status: 200 });
  check('admin cannot change the admin list (add)', await call(base, stranger, 'PUT', '/admins', add), { status: 403, why: 'owner-only' });
  check('admin cannot change the admin list (remove)', await call(base, stranger, 'DELETE', `/admins?pub=${stranger.pub}`), { status: 403, why: 'owner-only' });
  check('owner removes the admin', await call(base, owner, 'DELETE', `/admins?pub=${stranger.pub}`), { status: 200 });
  check('the removed admin can no longer manage', await call(base, stranger, 'GET', '/_status'), { status: 403, why: 'not-owner' });

  console.log(failed === 0 ? '\nAll checks passed.' : `\n${failed} check(s) failed.`);
  process.exitCode = failed === 0 ? 0 : 1;
}

main().catch((e) => { console.error('\n✗ ' + (e?.message ?? e)); process.exit(1); });
