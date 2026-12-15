// Write validation for directory payloads: hash, size, signed record, allowlist, rollback protection.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Wallet } from 'ethers';
import { dirHash, validatePut, HASH_RE, DIR_MAX_BODY } from '../dir.js';
import { signInbox } from '../record.js';

const NOW = 1_800_000_000;
const W = new Wallet('0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d');
const NODES = ['wss://relay.example.com'];

const record = async ({ version = 1, owner = W, now = NOW, ttlSec = 86400, nodes = NODES } = {}) =>
  signInbox(owner, { nodes, version, ttlSec, now });

const put = async ({ rec, hash, existing, now = NOW, allowInsecure = false, allowlist = null, bodyText } = {}) => {
  const r = rec ?? await record();
  const h = hash ?? await dirHash(r.value.owner);
  return validatePut({ hash: h, bodyText: bodyText ?? JSON.stringify(r), existing, now, allowInsecure, allowlist });
};

test('dirHash is deterministic and lower-cased, and 64 hex chars', async () => {
  const a = await dirHash(W.address);
  assert.equal(a, await dirHash(W.address.toLowerCase()));
  assert.match(a, HASH_RE);
  assert.notEqual(a, await dirHash('0x0000000000000000000000000000000000000001'));
});

test('accepts a valid signed record', async () => {
  const r = await put();
  assert.equal(r.ok, true);
  assert.equal(r.version, 1);
  assert.equal(r.expiry, NOW + 86400);
  assert.equal(r.record.value.owner, W.address);
});

test('rejects malformed hashes', async () => {
  assert.equal((await put({ hash: 'short' })).why, 'bad-hash');
  assert.equal((await put({ hash: 'A'.repeat(64) })).why, 'bad-hash');
  assert.equal((await put({ hash: 'g'.repeat(64) })).why, 'bad-hash');
});

test('rejects an oversized body', async () => {
  const r = await put({ bodyText: 'x'.repeat(DIR_MAX_BODY + 1) });
  assert.equal(r.status, 413);
  assert.equal(r.why, 'too-large');
});

test('rejects bad JSON', async () => {
  const r = await put({ bodyText: '{' });
  assert.equal(r.status, 400);
  assert.equal(r.why, 'bad-json');
});

test('rejects a tampered or expired record', async () => {
  const rec = await record();
  rec.value.version = 2;
  assert.equal((await put({ rec })).why, 'bad-signature');

  const old = await record({ now: NOW - 100_000, ttlSec: 10 });
  assert.equal((await put({ rec: old })).why, 'expired');
});

test('rejects a hash that does not match the owner', async () => {
  const r = await put({ hash: await dirHash('0x0000000000000000000000000000000000000001') });
  assert.equal(r.why, 'hash-mismatch');
});

test('enforces the allowlist', async () => {
  const allow = new Set([W.address.toLowerCase()]);
  assert.equal((await put({ allowlist: allow })).ok, true);
  const denied = await put({ allowlist: new Set(['0x0000000000000000000000000000000000000001']) });
  assert.equal(denied.status, 403);
  assert.equal(denied.why, 'not-allowed');
});

test('rejects a record that does not advance the version', async () => {
  const existing = await record({ version: 2 });
  assert.equal((await put({ existing })).why, 'stale-version');

  const newer = await record({ version: 3 });
  const ok = await put({ rec: newer, existing });
  assert.equal(ok.ok, true);
  assert.equal(ok.version, 3);
});

test('accepts http/ws node URLs only when explicitly allowed for local tests', async () => {
  const rec = await signInbox(W, { nodes: ['ws://127.0.0.1:8787'], version: 1, now: NOW });
  assert.equal((await put({ rec })).why, 'bad-node-url');
  assert.equal((await put({ rec, allowInsecure: true })).ok, true);
});
