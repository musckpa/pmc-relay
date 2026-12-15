// lib/limits.js — sliding-window rate limiting (one instance per address; the Worker version lives in Durable Object memory)
export class Limits {
  #conns = []; #rooms = new Map(); #puts = []; #logins = []; #pops = []; #drops = []; #logCreates = []; #o;
  constructor({ roomsMax = 20, roomsWindowSec = 600, connectsPerMin = 30, putsPerHour = 30, loginsPerMin = 20, popsPerMin = 120, dropsPerMin = 120, logCreatesPerHour = 30 } = {}) {
    this.#o = { roomsMax, roomsWindowMs: roomsWindowSec * 1000, connectsPerMin, putsPerHour, loginsPerMin, popsPerMin, dropsPerMin, logCreatesPerHour };
  }
  // Connection budget per address: new connections per minute and distinct rooms per window (a room already in the window can reconnect without using new budget)
  checkConnect(room, now = Date.now()) {
    this.#conns = this.#conns.filter((t) => now - t < 60_000);
    for (const [r, t] of this.#rooms) if (now - t >= this.#o.roomsWindowMs) this.#rooms.delete(r);
    if (this.#conns.length >= this.#o.connectsPerMin) return { ok: false, why: 'rate', retryAfter: Math.max(1, Math.ceil((this.#conns[0] + 60_000 - now) / 1000)) };
    if (!this.#rooms.has(room) && this.#rooms.size >= this.#o.roomsMax) {
      const oldest = Math.min(...this.#rooms.values());
      return { ok: false, why: 'rooms', retryAfter: Math.max(1, Math.ceil((oldest + this.#o.roomsWindowMs - now) / 1000)) };
    }
    this.#conns.push(now); this.#rooms.set(room, now);
    return { ok: true };
  }
  // Login attempt budget (keyed by source IP): signature verification is expensive, so this blocks brute force
  checkLogin(now = Date.now()) {
    this.#logins = this.#logins.filter((t) => now - t < 60_000);
    if (this.#logins.length >= this.#o.loginsPerMin) return { ok: false, why: 'login-rate', retryAfter: Math.max(1, Math.ceil((this.#logins[0] + 60_000 - now) / 1000)) };
    this.#logins.push(now); return { ok: true };
  }
  // Proof-of-possession challenge budget (keyed by source IP): every (re)connect takes one, so it is looser than login
  checkPop(now = Date.now()) {
    this.#pops = this.#pops.filter((t) => now - t < 60_000);
    if (this.#pops.length >= this.#o.popsPerMin) return { ok: false, why: 'pop-rate', retryAfter: Math.max(1, Math.ceil((this.#pops[0] + 60_000 - now) / 1000)) };
    this.#pops.push(now); return { ok: true };
  }
  // Directory write budget (keyed by source IP)
  checkPut(now = Date.now()) {
    this.#puts = this.#puts.filter((t) => now - t < 3600_000);
    if (this.#puts.length >= this.#o.putsPerHour) return { ok: false, why: 'put-rate', retryAfter: Math.max(1, Math.ceil((this.#puts[0] + 3600_000 - now) / 1000)) };
    this.#puts.push(now); return { ok: true };
  }
  // Drop budget (keyed by source IP; §7.4 default is 120 per minute); the per-token 30 is counted separately inside the Inbox
  checkDrop(now = Date.now()) {
    this.#drops = this.#drops.filter((t) => now - t < 60_000);
    if (this.#drops.length >= this.#o.dropsPerMin) return { ok: false, why: 'drop-rate', retryAfter: Math.max(1, Math.ceil((this.#drops[0] + 60_000 - now) / 1000)) };
    this.#drops.push(now); return { ok: true };
  }
  // 1:1 log room creation (SRV-09): IP-keyed to prevent unauthenticated/open room spam.
  checkLogCreate(now = Date.now()) {
    this.#logCreates ??= [];
    this.#logCreates = this.#logCreates.filter((t) => now - t < 3600_000);
    const max = this.#o.logCreatesPerHour ?? 30;
    if (this.#logCreates.length >= max) return { ok: false, why: 'log-create-rate', retryAfter: Math.max(1, Math.ceil((this.#logCreates[0] + 3600_000 - now) / 1000)) };
    this.#logCreates.push(now); return { ok: true };
  }
}

// Per-connection frame rate (token bucket): exceeding it closes the connection
export class FrameBucket {
  #tokens; #last; #o;
  constructor({ burst = 100, perSec = 50 } = {}, now = Date.now()) { this.#o = { burst, perSec }; this.#tokens = burst; this.#last = now; }
  take(now = Date.now()) {
    this.#tokens = Math.min(this.#o.burst, this.#tokens + ((now - this.#last) / 1000) * this.#o.perSec); this.#last = now;
    if (this.#tokens < 1) return false;
    this.#tokens -= 1; return true;
  }
}
