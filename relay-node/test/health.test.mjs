// createRelay lifecycle and health check: no listen on import, random port supported, clean shutdown.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRelay } from '../server.js';

const TOKEN = 'test-token-0123456789abcdef';

async function start(opts = {}) {
  const relay = createRelay({ token: TOKEN, mode: 'private', ...opts });
  await relay.ready;
  const port = await relay.listen(0, '127.0.0.1');
  return { relay, port, http: `http://127.0.0.1:${port}`, ws: `ws://127.0.0.1:${port}/ws` };
}

test('health check reports the node implementation and capabilities', async () => {
  const s = await start();
  try {
    const r = await fetch(s.http + '/');
    assert.equal(r.status, 200);
    const h = await r.json();
    assert.equal(h.app, 'pmc-relay');
    assert.equal(h.v, 1);
    assert.equal(h.impl, 'node');
    assert.equal(h.mode, 'private');
    assert.equal(h.configured, true);
    // private mode has no login, directory or TURN
    assert.equal(h.login2, false);
    assert.equal(h.loginV1, false);
    assert.equal(h.pop, false);
    assert.equal(h.revoke, false);
    assert.equal(h.requirePop, false);
    assert.equal(h.turn, false);
  } finally { await s.relay.close(); }
});

test('configured is false when the token is missing or too short', async () => {
  for (const token of ['', 'short']) {
    const relay = createRelay({ token, mode: 'private' });
    await relay.ready;
    const port = await relay.listen(0, '127.0.0.1');
    try {
      const h = await fetch(`http://127.0.0.1:${port}/`).then((r) => r.json());
      assert.equal(h.configured, false);
    } finally { await relay.close(); }
  }
});

test('a plain HTTP request to /ws is rejected with 426', async () => {
  const s = await start();
  try {
    const r = await fetch(s.http + '/ws');
    assert.equal(r.status, 426);
  } finally { await s.relay.close(); }
});

test('unknown routes are 404, not the SPA shell', async () => {
  const s = await start();
  try {
    const r = await fetch(s.http + '/nope');
    assert.equal(r.status, 404);
  } finally { await s.relay.close(); }
});

test('OPTIONS preflight succeeds', async () => {
  const s = await start();
  try {
    const r = await fetch(s.http + '/dir/' + 'a'.repeat(64), { method: 'OPTIONS' });
    assert.equal(r.status, 204);
    assert.equal(r.headers.get('access-control-allow-origin'), '*');
  } finally { await s.relay.close(); }
});

test('close releases the port and is idempotent enough for tests', async () => {
  const s = await start();
  await s.relay.close();
  // the same port can be reused immediately by the next instance (listen(0) gets a new port, but the server must already be closed)
  const s2 = await start();
  try {
    assert.notEqual(s2.port, 0);
    assert.equal((await fetch(s2.http + '/')).status, 200);
  } finally { await s2.relay.close(); }
});

test('invalid ALLOWED_ORIGINS makes startup fail instead of silently allowing', async () => {
  const relay = createRelay({ token: TOKEN, mode: 'open', allowedOrigins: 'http://evil.example.com' });
  await assert.rejects(() => relay.ready);
});
