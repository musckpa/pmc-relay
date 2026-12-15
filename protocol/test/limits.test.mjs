// Sliding-window rate limiting and connection frame rate (all time is injected, no sleep).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Limits, FrameBucket } from '../limits.js';

const T0 = 1_800_000_000_000;

test('checkConnect enforces the per-minute connection budget', () => {
  const l = new Limits({ connectsPerMin: 2 });
  assert.equal(l.checkConnect('r1', T0).ok, true);
  assert.equal(l.checkConnect('r2', T0).ok, true);
  const blocked = l.checkConnect('r3', T0);
  assert.equal(blocked.ok, false);
  assert.equal(blocked.why, 'rate');
  assert.ok(blocked.retryAfter >= 1 && blocked.retryAfter <= 60);
  assert.equal(l.checkConnect('r3', T0 + 60_001).ok, true);
});

test('checkConnect counts distinct rooms in the window', () => {
  const l = new Limits({ roomsMax: 2, roomsWindowSec: 10 });
  assert.equal(l.checkConnect('r1', T0).ok, true);
  assert.equal(l.checkConnect('r1', T0 + 1).ok, true);            // Reconnecting to the same room does not consume a new room slot
  assert.equal(l.checkConnect('r2', T0 + 2).ok, true);
  const blocked = l.checkConnect('r3', T0 + 3);
  assert.equal(blocked.ok, false);
  assert.equal(blocked.why, 'rooms');
  assert.equal(l.checkConnect('r3', T0 + 10_001).ok, true);       // Released after the window
});

test('checkLogin enforces the per-minute login budget', () => {
  const l = new Limits({ loginsPerMin: 2 });
  assert.equal(l.checkLogin(T0).ok, true);
  assert.equal(l.checkLogin(T0).ok, true);
  const blocked = l.checkLogin(T0);
  assert.equal(blocked.why, 'login-rate');
  assert.equal(l.checkLogin(T0 + 60_001).ok, true);
});

test('checkPop has its own, looser budget', () => {
  const l = new Limits({ popsPerMin: 3, loginsPerMin: 1 });
  for (let i = 0; i < 3; i++) assert.equal(l.checkPop(T0).ok, true);
  const blocked = l.checkPop(T0);
  assert.equal(blocked.why, 'pop-rate');
  assert.ok(blocked.retryAfter >= 1);
  assert.equal(l.checkPop(T0 + 60_001).ok, true);
});

test('checkPut enforces the hourly directory write budget', () => {
  const l = new Limits({ putsPerHour: 2 });
  assert.equal(l.checkPut(T0).ok, true);
  assert.equal(l.checkPut(T0).ok, true);
  const blocked = l.checkPut(T0);
  assert.equal(blocked.why, 'put-rate');
  assert.ok(blocked.retryAfter >= 1 && blocked.retryAfter <= 3600);
  assert.equal(l.checkPut(T0 + 3_600_001).ok, true);
});

test('FrameBucket allows a burst then refills at the configured rate', () => {
  const b = new FrameBucket({ burst: 3, perSec: 2 }, T0);
  assert.equal(b.take(T0), true);
  assert.equal(b.take(T0), true);
  assert.equal(b.take(T0), true);
  assert.equal(b.take(T0), false);
  assert.equal(b.take(T0 + 500), true);                            // One token refilled per half second
  assert.equal(b.take(T0 + 500), false);
});

test('FrameBucket never exceeds the burst ceiling', () => {
  const b = new FrameBucket({ burst: 2, perSec: 100 }, T0);
  assert.equal(b.take(T0 + 60_000), true);
  assert.equal(b.take(T0 + 60_000), true);
  assert.equal(b.take(T0 + 60_000), false);
});
