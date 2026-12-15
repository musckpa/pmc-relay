export const te = new TextEncoder();

export const b64u = {
  enc(buf) {
    let s = '';
    for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);   // no spread: a large buffer would blow the stack
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  },
  dec: (s) => Uint8Array.from(
    atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0)),
};

export const randomSecret = () =>
  b64u.enc(crypto.getRandomValues(new Uint8Array(32)));

export const concat = (...arrs) => {
  const out = new Uint8Array(arrs.reduce((n, a) => n + a.length, 0));
  let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
};

export const sha256 = async (...parts) =>
  new Uint8Array(await crypto.subtle.digest('SHA-256', concat(...parts)));

const hmacKey = async (raw) =>
  crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);

/** HMAC-SHA256 over already-encoded bytes. Returns the raw MAC as a `Uint8Array`. */
export const hmacMac = async (key, msgBytes) =>
  new Uint8Array(await crypto.subtle.sign('HMAC', await hmacKey(key), msgBytes));

// Secrets (invite secret / rootKey) exist and are stored only as non-extractable HKDF CryptoKeys
export const importSecret = (bytes) =>
  crypto.subtle.importKey('raw', bytes, 'HKDF', false, ['deriveBits', 'deriveKey']);

export const hkdfBits = async (secretKey, salt, info, bytes = 32) =>
  new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt, info: te.encode(info) }, secretKey, bytes * 8));

const ZERO = new Uint8Array(32);

export async function deriveRoom(secretKey) {
  return {
    roomId: b64u.enc(await hkdfBits(secretKey, ZERO, 'pmc/v1/room', 16)),
    signalPw: b64u.enc(await hkdfBits(secretKey, ZERO, 'pmc/v1/signal-pw', 16)),
    relayRoom: b64u.enc(await hkdfBits(secretKey, ZERO, 'pmc/v1/relay-room', 16)),   // relay room name: derived separately from roomId, so the relay operator cannot link it to the Nostr room
    authKey: await crypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: ZERO, info: te.encode('pmc/v1/auth') },
      secretKey, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']),
  };
}

// Per-message encrypted channel. Encryption and sending finish in order in the same queue, so concurrent
// frames cannot be reordered; otherwise the receiver's counter check would mistake a lower seq for a replay and drop it.
export function makeChannelCrypto(sendKey, recvKey) {
  let out = 0n;
  let lastIn = -1n;
  let txQ = Promise.resolve();
  let rxQ = Promise.resolve();
  const nonce = (n) => {
    const b = new Uint8Array(12);
    new DataView(b.buffer).setBigUint64(4, n);
    return b;
  };

  return {
    send(obj, rawSend) {
      const job = txQ.then(async () => {
        const n = out++;
        const ct = await crypto.subtle.encrypt(
          { name: 'AES-GCM', iv: nonce(n) }, sendKey, te.encode(JSON.stringify(obj)));
        await rawSend({ n: n.toString(), c: b64u.enc(ct) });
      });
      txQ = job.catch(() => {});
      return job;
    },
    open(frame) {
      const job = rxQ.then(async () => {
        if (typeof frame?.n !== 'string' || !/^\d{1,18}$/.test(frame.n) ||
            typeof frame?.c !== 'string' || frame.c.length > 40000) throw new Error('bad-frame');
        const k = BigInt(frame.n);
        if (k <= lastIn) throw new Error('replay');
        const pt = await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: nonce(k) }, recvKey, b64u.dec(frame.c));
        lastIn = k;
        return JSON.parse(new TextDecoder().decode(pt));   // schema validation is still required afterwards
      });
      rxQ = job.catch(() => {});
      return job;
    },
  };
}
