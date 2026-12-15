// TURN short-lived credentials: coturn's REST / use-auth-secret format.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { turnCredentials, parseTurnUrls } from '../turn.js';

const NOW = 1_800_000_000;
const SECRET = 'turn-secret-for-tests-0123456789';
const URLS = 'turn:turn.example.com:3478?transport=udp';

test('issues one iceServers entry with the expected shape', async () => {
  const r = await turnCredentials({ secret: SECRET, urls: URLS, user: '0xabc', now: NOW });
  assert.equal(r.ttl, 3600);
  assert.equal(r.exp, NOW + 3600);
  assert.equal(r.iceServers.length, 1);
  assert.equal(r.iceServers[0].urls, URLS);
  assert.equal(r.iceServers[0].username, `${NOW + 3600}:0xabc`);
});

test('credential matches coturn HMAC-SHA1(secret, username)', async () => {
  const r = await turnCredentials({ secret: SECRET, urls: URLS, user: 'anon', now: NOW });
  const { username, credential } = r.iceServers[0];
  assert.equal(credential, createHmac('sha1', SECRET).update(username).digest('base64'));
  assert.match(credential, /^[A-Za-z0-9+/]+=*$/);
});

test('ttl is configurable and moves the username expiry', async () => {
  const r = await turnCredentials({ secret: SECRET, urls: URLS, user: 'u', ttlSec: 60, now: NOW });
  assert.equal(r.ttl, 60);
  assert.equal(r.exp, NOW + 60);
  assert.equal(r.iceServers[0].username, `${NOW + 60}:u`);
});

test('a different secret produces a different credential', async () => {
  const a = await turnCredentials({ secret: SECRET, urls: URLS, user: 'u', now: NOW });
  const b = await turnCredentials({ secret: 'x'.repeat(32), urls: URLS, user: 'u', now: NOW });
  assert.notEqual(a.iceServers[0].credential, b.iceServers[0].credential);
});

test('user identifiers containing colons survive', async () => {
  const r = await turnCredentials({ secret: SECRET, urls: URLS, user: '0xAA:bb', now: NOW });
  assert.equal(r.iceServers[0].username, `${NOW + 3600}:0xAA:bb`);
});

test('parseTurnUrls splits on commas and whitespace and drops empties', () => {
  assert.deepEqual(parseTurnUrls('turn:a:3478?transport=udp, turns:b:5349'), ['turn:a:3478?transport=udp', 'turns:b:5349']);
  assert.deepEqual(parseTurnUrls('  turn:a  \n turn:b  '), ['turn:a', 'turn:b']);
  assert.deepEqual(parseTurnUrls(''), []);
  assert.deepEqual(parseTurnUrls(null), []);
});
