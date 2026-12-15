// Shared crypto primitives: base64url, SHA-256, HKDF room derivation, per-message encrypted channel.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { b64u, concat, sha256, randomSecret, importSecret, hkdfBits, deriveRoom, makeChannelCrypto, te } from '../crypto.js';

const hex = (u8) => [...u8].map((b) => b.toString(16).padStart(2, '0')).join('');

test('b64u round-trips arbitrary byte values', () => {
  for (const bytes of [
    new Uint8Array(0),
    Uint8Array.from([0]),
    Uint8Array.from([255]),
    Uint8Array.from([0, 1, 127, 128, 254, 255]),
    crypto.getRandomValues(new Uint8Array(1024)),
  ]) {
    assert.deepEqual(b64u.dec(b64u.enc(bytes)), bytes);
  }
});

test('b64u output is URL-safe and unpadded', () => {
  const s = b64u.enc(Uint8Array.from([251, 255, 191]));
  assert.match(s, /^[A-Za-z0-9_-]+$/);
  assert.ok(!s.includes('='));
});

test('randomSecret is 32 bytes and unique', () => {
  const a = b64u.dec(randomSecret()), b = b64u.dec(randomSecret());
  assert.equal(a.length, 32);
  assert.notDeepEqual(a, b);
});

test('concat preserves order', () => {
  assert.deepEqual(concat(Uint8Array.from([1, 2]), Uint8Array.from([3])), Uint8Array.from([1, 2, 3]));
  assert.deepEqual(concat(new Uint8Array(0), Uint8Array.from([9])), Uint8Array.from([9]));
});

test('sha256 matches known vectors', async () => {
  assert.equal(hex(await sha256(te.encode(''))), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(hex(await sha256(te.encode('abc'))), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  // Chunked input equals hashing the concatenation once
  assert.deepEqual(await sha256(te.encode('ab'), te.encode('c')), await sha256(te.encode('abc')));
});

test('deriveRoom separates every derived field', async () => {
  const secret = await importSecret(b64u.dec(randomSecret()));
  const r = await deriveRoom(secret);
  assert.equal(b64u.dec(r.roomId).length, 16);
  assert.equal(b64u.dec(r.signalPw).length, 16);
  assert.equal(b64u.dec(r.relayRoom).length, 16);
  assert.notEqual(r.roomId, r.relayRoom);
  assert.notEqual(r.roomId, r.signalPw);
  assert.notEqual(r.signalPw, r.relayRoom);
  assert.equal(r.authKey.type, 'secret');
  assert.equal(r.authKey.algorithm.name, 'HMAC');
});

test('deriveRoom is deterministic per secret and different across secrets', async () => {
  const s1 = await importSecret(b64u.dec(randomSecret()));
  const s2 = await importSecret(b64u.dec(randomSecret()));
  const a = await deriveRoom(s1), b = await deriveRoom(s1), c = await deriveRoom(s2);
  assert.equal(a.roomId, b.roomId);
  assert.equal(a.relayRoom, b.relayRoom);
  assert.notEqual(a.roomId, c.roomId);
});

test('hkdfBits honours the requested length', async () => {
  const secret = await importSecret(b64u.dec(randomSecret()));
  assert.equal((await hkdfBits(secret, new Uint8Array(32), 'x', 16)).length, 16);
  assert.equal((await hkdfBits(secret, new Uint8Array(32), 'x', 32)).length, 32);
});

const ZERO = new Uint8Array(32);
const aesKey = (secret, info) => crypto.subtle.deriveKey(
  { name: 'HKDF', hash: 'SHA-256', salt: ZERO, info: te.encode(info) },
  secret, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);

async function channelPair() {
  const secret = await importSecret(b64u.dec(randomSecret()));
  const kA = await aesKey(secret, 'test/a'), kB = await aesKey(secret, 'test/b');
  const frames = [];
  const send = makeChannelCrypto(kA, kB);
  const recv = makeChannelCrypto(kB, kA);
  return { frames, send, recv, wire: (o) => send.send(o, async (f) => { frames.push(f); }) };
}

test('channel round-trips with increasing sequence numbers', async () => {
  const { frames, recv, wire } = await channelPair();
  await wire({ a: 1 }); await wire({ a: 2 }); await wire({ a: 3 });
  assert.deepEqual(frames.map((f) => f.n), ['0', '1', '2']);
  assert.deepEqual(await recv.open(frames[0]), { a: 1 });
  assert.deepEqual(await recv.open(frames[1]), { a: 2 });
  assert.deepEqual(await recv.open(frames[2]), { a: 3 });
});

test('channel keeps order under concurrent sends', async () => {
  const { frames, recv, wire } = await channelPair();
  await Promise.all(Array.from({ length: 50 }, (_, i) => wire({ i })));
  assert.deepEqual(frames.map((f) => Number(f.n)), Array.from({ length: 50 }, (_, i) => i));
  for (const f of frames) await recv.open(f);
});

test('channel rejects replayed and malformed frames', async () => {
  const { frames, recv, wire } = await channelPair();
  await wire({ a: 1 });
  const f = frames[0];
  assert.deepEqual(await recv.open(f), { a: 1 });
  await assert.rejects(() => recv.open(f), /replay/);
  await assert.rejects(() => recv.open({ n: 'x', c: f.c }), /bad-frame/);
  await assert.rejects(() => recv.open({ n: '1' }), /bad-frame/);
  await assert.rejects(() => recv.open({ n: '1', c: 'x'.repeat(40001) }), /bad-frame/);
});

test('channel rejects tampered ciphertext', async () => {
  const { frames, recv, wire } = await channelPair();
  await wire({ a: 1 });
  const ct = b64u.dec(frames[0].c);
  ct[0] ^= 1;
  await assert.rejects(() => recv.open({ n: frames[0].n, c: b64u.enc(ct) }));
});

test('channel rejects frames encrypted with another key', async () => {
  const a = await channelPair();
  const b = await channelPair();
  await a.wire({ secret: true });
  await assert.rejects(() => b.recv.open(a.frames[0]));
});

test('sha256 agrees with node:crypto for a random buffer', async () => {
  const buf = crypto.getRandomValues(new Uint8Array(777));
  assert.equal(hex(await sha256(buf)), createHash('sha256').update(buf).digest('hex'));
});
