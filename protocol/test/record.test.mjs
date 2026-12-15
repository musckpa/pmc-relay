import { Wallet } from 'ethers';
import { signInbox, checkInbox, pickLatest, signBinding, checkBinding, DOMAIN, TYPES } from '../record.js';

let pass = 0, fail = 0;
const ok = (c, m) => { c ? pass++ : fail++; console.log((c ? 'PASS ' : 'FAIL ') + m); };
const A = Wallet.createRandom(), B = Wallet.createRandom();
const NODES = ['https://relay-a.example.com', 'wss://relay-b.example.org:8443'];
const now = Math.floor(Date.now() / 1000);

const good = await signInbox(A, { nodes: NODES, version: 3 });
let r = checkInbox(good, { expectedOwner: A.address });
ok(r.ok && r.owner === A.address && r.version === 3, 'valid record: signature, owner and version pass');
ok(r.ok && r.nodes[0] === 'wss://relay-a.example.com' && r.nodes[1] === 'wss://relay-b.example.org:8443', 'node URLs are normalized (https→wss, lower-cased, non-default port preserved)');

const tampered = structuredClone(good); tampered.value.nodes = ['https://evil.example.net', ...NODES.slice(1)];
ok(checkInbox(tampered).why === 'bad-signature', 'tampered nodes after signing → bad-signature');

const forged = await signInbox(B, { nodes: NODES, version: 3 }); forged.value.owner = A.address;
ok(checkInbox(forged).why === 'bad-signature', 'signed by someone else, claiming A address → bad-signature');
ok(checkInbox(good, { expectedOwner: B.address }).why === 'owner-mismatch', 'expected address does not match → owner-mismatch');

const old = await signInbox(A, { nodes: NODES, version: 1, ttlSec: 100, now: now - 1000 });
ok(checkInbox(old).why === 'expired', 'already expired → expired');
const forever = await signInbox(A, { nodes: NODES, version: 1, ttlSec: 90 * 86400 });
ok(checkInbox(forever).why === 'ttl-too-long', 'TTL over 30 days → ttl-too-long (prevents records that never expire)');
const many = await signInbox(A, { nodes: [...NODES, 'https://c.example.com', 'https://d.example.com'], version: 1 });
ok(checkInbox(many).why === 'bad-nodes', 'more than 3 nodes → bad-nodes');
for (const [label, url] of [['query contains a key', 'https://x.example.com/ws?k=SECRET'], ['contains credentials', 'https://u:p@x.example.com'], ['contains a path', 'https://x.example.com/ws'], ['not https/wss', 'ftp://x.example.com']]) {
  const rec = await signInbox(A, { nodes: [url], version: 1 });
  ok(checkInbox(rec).why === 'bad-node-url', `public record rejects URL (${label})`);
}
const insecure = await signInbox(A, { nodes: ['http://127.0.0.1:8799'], version: 1 });
ok(checkInbox(insecure).why === 'bad-node-url' && checkInbox(insecure, { allowInsecure: true }).ok, 'http is rejected by default; only explicitly allowed (local tests) passes');
ok(checkInbox(await signInbox(A, { nodes: NODES, version: 4 }), { minVersion: 5 }).why === 'stale-version', 'version not above the highest seen locally → stale-version (rollback protection)');
ok(checkInbox(await signInbox(A, { nodes: NODES, version: 0 })).why === 'bad-version', 'version 0 → bad-version');

const other = structuredClone(good);
other.sig = await A.signTypedData({ name: 'other-app', version: '1' }, { InboxRecord: TYPES.InboxRecord }, good.value);
ok(checkInbox(other).why === 'bad-signature', 'signatures from a different domain are not accepted (cross-app replay protection)');

const v1 = await signInbox(A, { nodes: NODES, version: 1 });
const v3 = await signInbox(A, { nodes: ['https://new.example.com'], version: 3 });
const v9bad = await signInbox(A, { nodes: NODES, version: 9 }); v9bad.value.nodes = ['https://evil.example.net'];
const v2other = await signInbox(B, { nodes: NODES, version: 2 });
const pick = pickLatest([v1, v9bad, v2other, v3, null, { junk: true }], { expectedOwner: A.address });
ok(pick?.version === 3 && pick.nodes[0] === 'wss://new.example.com', 'pickLatest: ignores tampered high versions, other people\'s records and junk; takes the highest version that verifies');
ok(pickLatest([], { expectedOwner: A.address }) === null && pickLatest([v2other], { expectedOwner: A.address }) === null, 'pickLatest: no valid record → null');

const key = '0x04' + 'ab'.repeat(64);
const bind = await signBinding(A, { deviceKey: key, nonce: 5 });
let b = checkBinding(bind, { expectedOwner: A.address, minNonce: 5 });
ok(b.ok && b.deviceKey === key && b.nonce === 5, 'device binding: valid');
ok(checkBinding(bind, { minNonce: 6 }).why === 'revoked', 'a higher nonce was already seen → revoked');
const bt = structuredClone(bind); bt.value.deviceKey = '0x04' + 'cd'.repeat(64);
ok(checkBinding(bt).why === 'bad-signature', 'tampered device key → bad-signature');
ok(checkBinding(await signBinding(A, { deviceKey: key, nonce: 1, ttlSec: 200 * 86400 })).why === 'ttl-too-long', 'binding TTL over 90 days → ttl-too-long');
ok(checkBinding(await signBinding(A, { deviceKey: key, nonce: 1, ttlSec: 10, now: now - 100 })).why === 'expired', 'binding expired → expired');
const crossType = { value: { owner: A.address, nodes: NODES, version: 1, expiry: now + 1000 }, sig: good.sig };
ok(checkInbox(crossType).why === 'bad-signature', 'applying a signature over different content to a new record → bad-signature');

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) throw new Error(`${fail} conformance case(s) failed`);
