import { Wallet, Signature, toBeHex, TypedDataEncoder, Interface, getAddress } from 'ethers';
import { b64u, te, sha256, concat } from '../crypto.js';
import * as G from '../guard.js';

let pass = 0, fail = 0;
const ok = (c, m) => { c ? pass++ : fail++; console.log((c ? 'PASS ' : 'FAIL ') + m); };
const NODE = 'wss://relay.example.com', ORIGIN = 'https://chat.example.com';
const NOW = 1_800_000_000;
const W = Wallet.createRandom();

// ---------- Login v2 ----------
const mkLogin = async (store, over = {}, signer = W) => {
  const nonce = over.nonce ?? await store.issue(NOW);
  const v = { node: NODE, origin: ORIGIN, nonce, issuedAt: NOW, expiry: NOW + 120, device: '', ...over.value };
  const sig = over.sig ?? await signer.signTypedData(G.LOGIN2_DOMAIN, G.LOGIN2_TYPES, v);
  return { address: over.address ?? signer.address, nonce, issuedAt: v.issuedAt, expiry: v.expiry, origin: v.origin, device: v.device, sig, ...over.body };
};
const run = (store, body, o = {}) => G.verifyLoginStrict({ body, node: NODE, originHeader: ORIGIN, nonceStore: store, now: NOW, ...o });
{
  const s = new G.NonceStore();
  const r = await run(s, await mkLogin(s));
  ok(r.ok && r.address === W.address && r.origin === ORIGIN, 'valid login: returns the checksummed address and the verified origin');
  const s2 = new G.NonceStore(); const b = await mkLogin(s2);
  ok((await run(s2, b)).ok && (await run(s2, b)).why === 'nonce-invalid', 'nonce is single-use: resubmitting the same signature → nonce-invalid (replay blocked)');
  const s3 = new G.NonceStore(); const b3 = await mkLogin(s3);
  const rs = await Promise.all(Array.from({ length: 8 }, () => run(s3, b3)));
  ok(rs.filter((x) => x.ok).length === 1, '8 concurrent identical requests: exactly 1 succeeds (nonce consumption is atomic)');
  const s4 = new G.NonceStore(); const b4 = await mkLogin(s4);
  const bad = await run(s4, { ...b4, sig: await Wallet.createRandom().signTypedData(G.LOGIN2_DOMAIN, G.LOGIN2_TYPES, { node: NODE, origin: ORIGIN, nonce: b4.nonce, issuedAt: NOW, expiry: NOW + 120, device: '' }) });
  ok(bad.why === 'bad-signature' && (await run(s4, b4)).ok, 'a request with a bad signature does not burn the nonce (an attacker cannot make a legitimate user fail by spamming requests)');
}
{
  const s = new G.NonceStore(), n = async (o) => run(s, await mkLogin(s, o));
  ok((await n({ value: { node: 'wss://other.example.com' } })).why === 'bad-signature', 'signed for another node → bad-signature');
  const s1 = new G.NonceStore();
  const evil = await mkLogin(s1, { value: { origin: 'https://evil.example.net' } });
  ok((await run(s1, evil)).why === 'origin-mismatch', 'the origin in the signature differs from the browser Origin header (another site asking the user to sign) → origin-mismatch');
  const s2 = new G.NonceStore(); const b2 = await mkLogin(s2);
  ok((await run(s2, b2, { originHeader: null })).why === 'origin-required' && (await run(s2, b2, { originHeader: null, allowNoOrigin: true })).ok, 'no Origin header: rejected by default; non-browser clients must be explicitly allowed');
  const s3 = new G.NonceStore();
  ok((await run(s3, await mkLogin(s3), { allowedOrigins: G.parseOrigins('https://app.example.org') })).why === 'origin-not-allowed', 'origin not in the allowlist → origin-not-allowed');
  const s4 = new G.NonceStore();
  ok((await run(s4, await mkLogin(s4), { allowedOrigins: G.parseOrigins(`https://app.example.org, ${ORIGIN}`) })).ok, 'origin in the allowlist → accepted');
  const s5 = new G.NonceStore(), nonce5 = await s5.issue(NOW);
  const v1sig = await W.signTypedData({ name: 'pmc', version: '1' }, { Login: [{ name: 'node', type: 'string' }, { name: 'nonce', type: 'string' }, { name: 'expiry', type: 'uint64' }] }, { node: NODE, nonce: nonce5, expiry: NOW + 120 });
  ok((await run(s5, { address: W.address, nonce: nonce5, issuedAt: NOW, expiry: NOW + 120, origin: ORIGIN, device: '', sig: v1sig })).why === 'bad-signature', 'a v1 signature cannot be used as v2 (domain version separation)');
  ok((await n({ value: { issuedAt: NOW - 400, expiry: NOW + 120 } })).why === 'too-old', 'signed too long ago → too-old');
  ok((await n({ value: { issuedAt: NOW + 3600, expiry: NOW + 3700 } })).why === 'issued-in-future', 'signing time in the future (beyond clock skew) → issued-in-future');
  ok((await n({ value: { issuedAt: NOW - 10, expiry: NOW - 1 } })).why === 'expired', 'already expired → expired');
  ok((await n({ value: { issuedAt: NOW, expiry: NOW + 5000 } })).why === 'window-too-long', 'validity window too long → window-too-long');
  ok((await n({ value: { issuedAt: NOW + 30, expiry: NOW + 120 } })).ok, 'clock skew within 30 seconds is tolerated');
}
{
  const s = new G.NonceStore();
  ok((await run(s, await mkLogin(s, { nonce: 'unknown-nonce-0123456789' }))).why === 'nonce-invalid', 'never-issued nonce → nonce-invalid');
  const exp = new G.NonceStore({ ttlSec: 10 }); const nn = await exp.issue(NOW);
  ok(!(await exp.consume(nn, NOW + 11)), 'an expired nonce cannot be consumed');
  const tiny = new G.NonceStore({ max: 3 }); await tiny.issue(NOW); await tiny.issue(NOW); await tiny.issue(NOW);
  let full = false; try { await tiny.issue(NOW); } catch (e) { full = e.message === 'nonce-store-full'; }
  ok(full, 'the nonce store is bounded; when full it refuses to issue new ones (prevents memory exhaustion)');
}
{
  const s = new G.NonceStore(); const b = await mkLogin(s);
  const cases = [['not an object', null, 'malformed'], ['array', [], 'malformed'], ['signature not hex', { ...b, sig: 'zz' }, 'bad-sig-format'], ['signature too long', { ...b, sig: '0x' + 'a'.repeat(300) }, 'bad-sig-format'],
    ['nonce format', { ...b, nonce: 'a b' }, 'bad-nonce-format'], ['address too short', { ...b, address: '0x1234' }, 'bad-address'], ['zero address', { ...b, address: '0x' + '0'.repeat(40) }, 'zero-address'],
    ['time is not an integer', { ...b, issuedAt: '1800000000' }, 'bad-time'], ['invalid origin', { ...b, origin: 'ftp://x' }, 'bad-origin']];
  for (const [label, body, why] of cases) ok((await run(s, body)).why === why, `input check: ${label} → ${why}`);
  const i = [...W.address.slice(2)].findIndex((c) => /[a-fA-F]/.test(c)) + 2;
  const flipped = W.address.slice(0, i) + (W.address[i] === W.address[i].toUpperCase() ? W.address[i].toLowerCase() : W.address[i].toUpperCase()) + W.address.slice(i + 1);
  const r = await run(s, { ...b, address: flipped });
  ok(flipped !== W.address && r.why === 'bad-address', 'mixed-case address with a bad checksum → bad-address (guards against typos and look-alike phishing addresses)');
  const lower = await run(s, { ...b, address: W.address.toLowerCase() });
  ok(lower.ok && lower.address === W.address, 'all-lowercase address is accepted and normalized to checksum format');
}
// Signature malleability
{
  const s = new G.NonceStore(); const b = await mkLogin(s);
  const N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
  const sig = Signature.from(b.sig);
  ok(G.isLowS(b.sig), 'a normal signature is low-s');
  let malSer = null; try { malSer = Signature.from({ r: sig.r, s: toBeHex(N - BigInt(sig.s), 32), v: sig.v === 27 ? 28 : 27 }).serialized; } catch { malSer = null; }
  ok(malSer === null || (await run(s, { ...b, sig: malSer })).ok === false, 'replacing s with n − s (signature malleability): rejected');
  const gap = Signature.from({ r: sig.r, s: toBeHex(N / 2n + 1n, 32), v: 27 }).serialized;
  ok(!G.isLowS(gap), 'the narrow gap n/2 < s < 2^255 (which ethers itself does not block): isLowS reports high-s');
  ok(!G.isLowS('0x1234'), 'isLowS returns false for malformed input without throwing');
}
// ERC-1271 (contract wallet)
{
  const I = new Interface(['function isValidSignature(bytes32,bytes) view returns (bytes4)']);
  const contract = '0x' + '11'.repeat(20), csig = '0x' + 'ab'.repeat(80);
  const s = new G.NonceStore(); const nonce = await s.issue(NOW);
  const v = { node: NODE, origin: ORIGIN, nonce, issuedAt: NOW, expiry: NOW + 120, device: '' };
  const hash = TypedDataEncoder.hash(G.LOGIN2_DOMAIN, G.LOGIN2_TYPES, v);
  const body = { address: getAddress(contract), nonce, issuedAt: NOW, expiry: NOW + 120, origin: ORIGIN, device: '', sig: csig };
  ok((await run(s, body)).why === 'contract-wallet-unsupported', 'contract-wallet signature without ERC-1271 configured → contract-wallet-unsupported');
  const seen = [];
  const good = async ({ to, data }) => { const [h, sg] = I.decodeFunctionData('isValidSignature', data); seen.push([to, h, sg]); return h === hash && sg === csig ? I.encodeFunctionResult('isValidSignature', ['0x1626ba7e']) : I.encodeFunctionResult('isValidSignature', ['0xffffffff']); };
  const r = await run(s, body, { erc1271: good });
  ok(r.ok && seen[0][0] === getAddress(contract) && seen[0][1] === hash, 'ERC-1271: calls the contract isValidSignature with the same EIP-712 hash; magic value returned → accepted');
  const s2 = new G.NonceStore(); const n2 = await s2.issue(NOW);
  ok((await run(s2, { ...body, nonce: n2 }, { erc1271: good })).why === 'bad-signature', 'ERC-1271: hash differs from the one the contract approves (different nonce) → bad-signature');
  const s3 = new G.NonceStore(); const n3 = await s3.issue(NOW);
  ok((await run(s3, { ...body, nonce: n3 }, { erc1271: async () => { throw new Error('rpc down'); } })).why === 'bad-signature', 'ERC-1271: RPC failure → always rejected (fail closed)');
}
// Origin and CORS
{
  ok(G.normalizeOrigin('https://Chat.Example.com') === 'https://chat.example.com' && G.normalizeOrigin('http://localhost:5173') === 'http://localhost:5173', 'origin normalization: lower-cased, port preserved, local development allowed');
  ok(['http://evil.example.com', 'https://x.com/path', 'https://u:p@x.com', 'https://x.com?a=1', 'javascript:alert(1)', 'null', ''].every((o) => G.normalizeOrigin(o) === null), 'origin normalization: rejects remote http, paths, credentials, queries, non-URLs');
  const allowed = G.parseOrigins('https://a.example.com,https://b.example.com');
  ok(G.corsFor('https://a.example.com', allowed)['access-control-allow-origin'] === 'https://a.example.com' && !('access-control-allow-origin' in G.corsFor('https://evil.example.net', allowed)) && G.corsFor('x', allowed).vary === 'Origin', 'CORS: with an allowlist only allowlisted origins are returned (plus Vary: Origin); other origins get no allow header');
  ok(G.corsFor('https://anything.example.org', null)['access-control-allow-origin'] === '*', 'CORS: only without an allowlist (public open node) is any origin allowed');
  let threw = false; try { G.parseOrigins('https://ok.example.com, http://bad.example.com'); } catch { threw = true; }
  ok(threw, 'invalid origin in config → fail at startup (never silently allow)');
}
// ---------- device-bound session (proof of possession) ----------
const genP256 = async () => { const k = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']); return { priv: k.privateKey, pub: b64u.enc(new Uint8Array(await crypto.subtle.exportKey('raw', k.publicKey))) }; };
const signP256 = async (priv, msg) => b64u.enc(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, priv, msg)));
{
  const D = await genP256(), E = await genP256(), SECRET = 'server-secret-0123456789abcdef';
  const tok = await G.issuePopToken(SECRET, { address: W.address, devicePub: D.pub, now: NOW });
  const proof = async (key, challenge, token = tok) => signP256(key.priv, concat(te.encode('pmc/v1/pop|'), await sha256(te.encode(token)), te.encode('|' + challenge)));
  const okr = await G.verifyPopToken(SECRET, tok, { devicePub: D.pub, challenge: 'c1', sig: await proof(D, 'c1'), now: NOW + 10 });
  ok(okr.ok && okr.address === W.address.toLowerCase(), 'PoP: holds the device private key and signed the challenge → accepted');
  ok((await G.verifyPopToken(SECRET, tok, { devicePub: E.pub, challenge: 'c1', sig: await proof(E, 'c1'), now: NOW + 10 })).why === 'wrong-device', 'PoP: token stolen, attacker uses their own device key → wrong-device');
  ok((await G.verifyPopToken(SECRET, tok, { devicePub: D.pub, challenge: 'c1', sig: await proof(E, 'c1'), now: NOW + 10 })).why === 'no-possession-proof', 'PoP: token only, no device private key (signature made with another key) → no-possession-proof');
  ok((await G.verifyPopToken(SECRET, tok, { devicePub: D.pub, challenge: 'c2', sig: await proof(D, 'c1'), now: NOW + 10 })).why === 'no-possession-proof', 'PoP: replays a signature over an old challenge (challenge differs) → no-possession-proof');
  ok((await G.verifyPopToken(SECRET, tok.slice(0, -2) + 'AA', { devicePub: D.pub, challenge: 'c1', sig: await proof(D, 'c1'), now: NOW + 10 })).why === 'bad-token', 'PoP: tampered token → bad-token');
  ok((await G.verifyPopToken(SECRET, tok, { devicePub: D.pub, challenge: 'c1', sig: await proof(D, 'c1'), now: NOW + 5000 })).why === 'token-expired', 'PoP: expired → token-expired');
  ok((await G.verifyPopToken('other-secret-0123456789abcdef', tok, { devicePub: D.pub, challenge: 'c1', sig: await proof(D, 'c1'), now: NOW })).why === 'bad-token', 'PoP: another node secret cannot produce the same token');
}
// Binding the device at login (device is inside the wallet signature)
{
  const D = await genP256(), E = await genP256();
  const s = new G.NonceStore();
  const bound = await mkLogin(s, { value: { device: D.pub } });
  const r = await run(s, bound);
  ok(r.ok && r.device === D.pub, 'login with device: the wallet signature covers the device public key; verification passes and returns that device');
  const s2 = new G.NonceStore(); const b2 = await mkLogin(s2, { value: { device: D.pub } });
  ok((await run(s2, { ...b2, device: E.pub })).why === 'bad-signature', 'someone intercepting the login request swaps device for their own → bad-signature (device is inside the signature, so it cannot be swapped)');
  const s3 = new G.NonceStore();
  ok((await run(s3, await mkLogin(s3), { requireDevice: true })).why === 'device-required', 'when the node requires proof of possession, a login without device → 400 device-required');
  const s4 = new G.NonceStore();
  ok((await run(s4, await mkLogin(s4, { value: { device: 'abc' } }))).why === 'bad-device' && (await run(s4, await mkLogin(s4, { value: { device: 'A'.repeat(87) } }))).why === 'bad-device', 'device is not a valid P-256 public key (malformed / not on the curve) → bad-device');
  const SECRET = 'server-secret-0123456789abcdef', tok = await G.issuePopToken(SECRET, { address: W.address, devicePub: D.pub, now: NOW });
  const pp = await G.parsePopToken(SECRET, tok, { now: NOW + 1 });
  ok(tok.startsWith('p1.') && G.isPopToken(tok) && !G.isPopToken('abc.def') && pp.ok && pp.address === W.address.toLowerCase(), 'PoP token carries the p1. prefix, so the token alone can be checked (MAC and expiry)');
  ok((await G.parsePopToken(SECRET, tok.slice(2))).why === 'bad-token' && (await G.parsePopToken(SECRET, tok, { now: NOW + 5000 })).why === 'token-expired', 'parsePopToken: no prefix → bad-token; expired → token-expired');
}
// Revoking a device (RevokeDevice): same fields as Login, different type name
{
  const D = await genP256();
  const mkRev = async (store, { signer = W, types = G.REVOKE2_TYPES, device = D.pub } = {}) => {
    const nonce = await store.issue(NOW), v = { node: NODE, origin: ORIGIN, nonce, issuedAt: NOW, expiry: NOW + 120, device };
    return { address: signer.address, nonce, issuedAt: NOW, expiry: NOW + 120, origin: ORIGIN, device, sig: await signer.signTypedData(G.LOGIN2_DOMAIN, types, v) };
  };
  const s = new G.NonceStore();
  const r = await run(s, await mkRev(s), { kind: 'revoke' });
  ok(r.ok && r.address === W.address && r.device === D.pub, 'revoke: wallet signs RevokeDevice → verification passes and returns the address and the device to revoke');
  const s2 = new G.NonceStore();
  ok((await run(s2, await mkRev(s2, { types: G.LOGIN2_TYPES }), { kind: 'revoke' })).why === 'bad-signature', 'passing off a Login signature as a revoke → bad-signature');
  const s3 = new G.NonceStore();
  ok((await run(s3, await mkRev(s3), { kind: 'login' })).why === 'bad-signature', 'passing off a revoke signature as a login → bad-signature (the two signatures cannot be replayed as each other)');
  const s4 = new G.NonceStore();
  ok((await run(s4, await mkRev(s4, { device: '' }), { kind: 'revoke' })).why === 'device-required', 'revoking must name a device: empty device → device-required');
  ok(await G.deviceHash(D.pub) === (await G.parsePopToken('server-secret-0123456789abcdef', await G.issuePopToken('server-secret-0123456789abcdef', { address: W.address, devicePub: D.pub, now: NOW }), { now: NOW + 1 })).dh, 'the device hash uses the same algorithm as dh inside the token (the server uses it to match the revocation list)');
}
// ---------- group invite tickets and admin actions ----------
{
  const A = await genP256(), O = await genP256(), M = await genP256(), X = await genP256();
  const gid = 'g'.repeat(22), adminSet = new Set([A.pub, O.pub]);
  const mk = async (over = {}, signer = A) => { const t = { v: 1, gid, tag: 'tag-' + b64u.enc(crypto.getRandomValues(new Uint8Array(8))), memberPub: M.pub, role: 'member', exp: NOW + 600, nonce: 'n-' + b64u.enc(crypto.getRandomValues(new Uint8Array(8))), adminPub: signer.pub, ...over }; t.sig = await signP256(signer.priv, G.ticketBytes(t)); return t; };
  const vt = (t, o = {}) => G.verifyTicket({ ticket: t, gid, adminSet, now: NOW, ...o });
  ok((await vt(await mk())).ok, 'invite ticket: issued by an admin, valid → accepted; the node only sees an anonymous tag');
  ok((await vt(await mk({ gid: 'h'.repeat(22) }))).why === 'wrong-group', 'invite ticket: ticket for another group → wrong-group');
  ok((await vt(await mk({ exp: NOW - 1 }))).why === 'expired', 'invite ticket: expired → expired');
  ok((await vt(await mk({}, X))).why === 'not-admin', 'invite ticket: valid signature but issuer is not an admin → not-admin');
  const t1 = await mk(); t1.role = 'admin';
  ok((await vt(t1)).why === 'bad-signature', 'invite ticket: tampering member into admin → bad-signature');
  const t2 = await mk(); t2.tag = 'tag-other';
  ok((await vt(t2)).why === 'bad-signature', 'invite ticket: tampered tag → bad-signature');
  const t3 = await mk();
  ok((await vt(t3, { revokedTags: new Set([t3.tag]) })).why === 'revoked', 'invite ticket: tag already revoked → revoked');
  const open = await mk({ memberPub: undefined });
  ok((await vt(open)).ok && (await vt(open, { usedNonces: new Set([open.nonce]) })).why === 'ticket-used', 'link invite (no memberPub): usable the first time, reused after redemption → ticket-used');
  ok((await vt(await mk({ tag: 'a|b' }))).why === 'bad-ticket' && (await vt({ v: 2 })).why === 'bad-ticket' && (await vt(null)).why === 'bad-ticket', 'invite ticket: field contains the "|" separator, wrong version, not an object → bad-ticket (avoids concatenation ambiguity)');
  const chal = 'chal-' + b64u.enc(crypto.getRandomValues(new Uint8Array(8))), tag = 't1';
  const pr = await signP256(M.priv, te.encode(['pmc/v1/group-auth', gid, tag, chal].join('|')));
  ok(await G.verifyMemberProof({ gid, tag, nonce: chal, memberPub: M.pub, sig: pr }), 'proof of possession: the invitee signs the challenge with the memberPub private key → accepted');
  const prX = await signP256(X.priv, te.encode(['pmc/v1/group-auth', gid, tag, chal].join('|')));
  ok(!(await G.verifyMemberProof({ gid, tag, nonce: chal, memberPub: M.pub, sig: prX })) && !(await G.verifyMemberProof({ gid: 'other', tag, nonce: chal, memberPub: M.pub, sig: pr })) && !(await G.verifyMemberProof({ gid, tag, nonce: 'other', memberPub: M.pub, sig: pr })), 'proof of possession: ticket intercepted without the private key, or different challenge / group / tag → fails');
  // Admin actions
  const act = async (over = {}, signer = A) => { const a = { gid, seq: 6, action: 'revoke', args: { tag: 't9', reason: 'spam' }, adminPub: signer.pub, ...over }; a.sig = await signP256(signer.priv, G.adminActionBytes(a)); return a; };
  const va = (a, o = {}) => G.verifyAdminAction({ action: a, gid, adminSet, lastSeq: 5, ownerPub: O.pub, ...o });
  ok((await va(await act())).ok, 'admin action: increasing sequence number and valid signature → accepted');
  ok((await va(await act({ seq: 5 }))).why === 'replay' && (await va(await act({ seq: 2 }))).why === 'replay', 'admin action: sequence number not greater than the highest seen → replay (old signatures cannot be replayed)');
  ok((await va(await act({}, X))).why === 'not-admin', 'admin action: not an admin → not-admin');
  ok((await va(await act({ action: 'delete', args: {} }))).why === 'owner-only' && (await va(await act({ action: 'delete', args: {} }, O))).ok, 'admin action: deleting the group / transferring / appointing admins is owner-only');
  // GRP-02: revoke is special. A normal admin may kick members and revoke its
  // own tag (leave), but only the owner may revoke another admin's tag and no
  // signer may revoke the owner's tag.
  const revokeTarget = (over = {}) => ({ memberPub: A.pub, role: 'admin', owner: false, ...over });
  ok((await va(await act(), { revokeTarget: revokeTarget() })).ok, 'admin action: an admin revokes its own tag → accepted');
  ok((await va(await act({}, O), { revokeTarget: revokeTarget() })).ok, 'admin action: owner revokes an admin tag → accepted');
  ok((await va(await act(), { revokeTarget: revokeTarget({ memberPub: M.pub }) })).why === 'owner-only', 'admin action: a regular admin revokes another admin tag → owner-only');
  ok((await va(await act({}, O), { revokeTarget: revokeTarget({ owner: true }) })).why === 'owner-only', 'admin action: anyone revokes the owner tag → owner-only');
  ok((await va(await act(), { revokeTarget: revokeTarget({ role: 'member' }) })).ok, 'admin action: a regular admin can still revoke a member tag → accepted');
  const tam = await act(); tam.args = { tag: 't9', reason: 'x' };
  ok((await va(tam)).why === 'bad-signature', 'admin action: tampered arguments → bad-signature');
  const a1 = { gid, seq: 6, action: 'revoke', args: { b: 1, a: 2 }, adminPub: A.pub }; a1.sig = await signP256(A.priv, G.adminActionBytes(a1));
  ok((await va({ ...a1, args: { a: 2, b: 1 } })).ok, 'admin action: argument key order does not affect verification (canonicalization)');
  ok((await va(await act({ gid: 'zzz' }))).why === 'bad-action', 'admin action: group mismatch → bad-action');
}
// ---------- failure backoff ----------
{
  const f = new G.FailureTracker();
  for (let i = 0; i < 4; i++) f.fail('ip1', NOW);
  ok(!f.blocked('ip1', NOW).blocked, 'failure backoff: the first 4 failures do not block');
  f.fail('ip1', NOW);
  const b1 = f.blocked('ip1', NOW);
  ok(b1.blocked && b1.retryAfter === 60, '5th failure → blocked for 60 seconds');
  ok(!f.blocked('ip1', NOW + 61).blocked, 'unblocked after the block period');
  for (let i = 0; i < 5; i++) f.fail('ip1', NOW + 100);
  ok(f.blocked('ip1', NOW + 100).retryAfter === 120, '5 more failures → block time doubles (120 seconds)');
  f.ok('ip1'); for (let i = 0; i < 4; i++) f.fail('ip1', NOW + 500);
  ok(!f.blocked('ip1', NOW + 500).blocked, 'one success clears the counter');
  const g = new G.FailureTracker({ maxBlockSec: 100 }); for (let r = 0; r < 6; r++) for (let i = 0; i < 5; i++) g.fail('k', NOW);
  ok(g.blocked('k', NOW).retryAfter <= 100, 'the block time is capped');
  const h = new G.FailureTracker(); for (let i = 0; i < 4; i++) h.fail('k', NOW); h.fail('k', NOW + 700);
  ok(!h.blocked('k', NOW + 700).blocked, 'old failures outside the observation window do not count');
  ok(!f.blocked('other', NOW).blocked, 'different keys do not affect each other');
}
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) throw new Error(`${fail} conformance case(s) failed`);
