import { normalizeNode, rank, candidates, wsEndpoint } from '../routing.js';

let pass = 0, fail = 0;
const ok = (c, m) => { c ? pass++ : fail++; console.log((c ? 'PASS ' : 'FAIL ') + m); };
const rnd = () => Buffer.from(crypto.getRandomValues(new Uint8Array(12))).toString('base64url');

ok(normalizeNode('https://Relay.Example.com:443/') === 'wss://relay.example.com', 'https→wss, lower-cased, default port removed');
ok(normalizeNode('wss://a.example.com:8443') === 'wss://a.example.com:8443', 'non-default port preserved');
ok(['https://x.com/ws', 'https://x.com?k=1', 'https://u:p@x.com', 'https://x.com#a', 'ftp://x.com', 'nonsense'].every((u) => normalizeNode(u) === null), 'rejects path / query / credentials / fragment / non-https|wss / non-URL');
ok(normalizeNode('http://x.com') === null && normalizeNode('http://x.com', { allowInsecure: true }) === 'ws://x.com', 'http rejected by default');
ok(wsEndpoint('wss://x.example.com', 'T/+k') === 'wss://x.example.com/ws', 'CH-TX-03: wsEndpoint no longer puts the token in the URL');

const urls = ['wss://n1.example.com', 'wss://n2.example.com', 'wss://n3.example.com', 'wss://n4.example.com', 'wss://n5.example.com'];
const o1 = await rank('room-key', urls), o2 = await rank('room-key', [...urls].reverse());
ok(JSON.stringify(o1) === JSON.stringify(o2), 'rank is independent of input order');

const keys = Array.from({ length: 2000 }, rnd);
const top1 = new Map(urls.map((u) => [u, 0]));
for (const k of keys) { const f = (await rank(k, urls))[0]; top1.set(f, top1.get(f) + 1); }
const shares = [...top1.values()].map((n) => n / keys.length);
ok(shares.every((s) => s > 0.14 && s < 0.26), `HRW load spread (first-place share per node ${shares.map((s) => (s * 100).toFixed(1) + '%').join(' / ')})`);

let moved = 0, kept = 0, tot = 0;
const urls6 = [...urls, 'wss://n6.example.com'];
for (const k of keys) {
  const a = await rank(k, urls), b = await rank(k, urls6);
  if (a[0] !== b[0]) moved++;
  const victim = a[a.length - 1];
  const c = await rank(k, urls.filter((u) => u !== victim));
  tot++; if (a[0] === c[0] && a[1] === c[1]) kept++;
}
ok(moved / keys.length > 0.08 && moved / keys.length < 0.25, `adding a node disturbs only a minority of keys (first place changes ${(moved / keys.length * 100).toFixed(1)}%, theoretical ~16.7%)`);
ok(kept === tot, 'removing the lowest-ranked node: the top two for every key stay the same');

const key = 'relay-room-xyz';
const myOpen = ['https://a.example.com', 'https://shared.example.com'];
const theirOpen = ['https://shared.example.com', 'https://b.example.com'];
const grants = [{ url: 'https://granted.example.com', token: 'GRANT-TOKEN-1234567' }];
const myPrivate = [{ url: 'https://mine-only.example.com', token: 'PRIV-TOKEN-1234567' }];
const tokens = new Map([['wss://a.example.com', 'A-TOKEN-0123456789']]);

const c1 = await candidates({ key, myOpen, theirOpen, grants, myPrivate, tokens });
ok(c1.slice(0, 2).every((c) => c.tier === 2) && c1.map((c) => c.url).slice(0, 2).sort().join() === ['wss://granted.example.com', 'wss://shared.example.com'].join(), 'tier 2 (both have it / granted) ranks first');
ok(c1.at(-1).url === 'wss://mine-only.example.com' && c1.at(-1).tier === 0, 'a private node only I know ranks last (does not crowd out shared nodes)');
ok(c1.find((c) => c.url === 'wss://a.example.com').token === 'A-TOKEN-0123456789' && c1.find((c) => c.url === 'wss://granted.example.com').token === 'GRANT-TOKEN-1234567', 'keys come from local holdings or peer grants');

const c2 = await candidates({ key, myOpen: theirOpen, theirOpen: myOpen, grants, myPrivate: [] });
const pub = (c) => c.filter((x) => x.tier >= 1).map((x) => x.url);
ok(JSON.stringify(pub(c1)) === JSON.stringify(pub(c2)), 'both sides independently compute the same candidate order (tier ≥ 1)');
ok(pub(c1).length === 4, 'candidates are the union of both sides\' records and grants (deduped)');

const cool = await candidates({ key, myOpen, theirOpen, grants, cooling: new Set([c1[0].url]) });
ok(!cool.some((c) => c.url === c1[0].url) && cool[0].url === c1[1].url, 'cooling-down nodes are excluded; the rest keep their order');
ok((await candidates({ key, myOpen, theirOpen, grants, limit: 2 })).length === 2, 'limit takes effect');
ok((await candidates({ key, myOpen: ['https://x.example.com/ws?k=SECRET', 'junk'], theirOpen: [] })).length === 0, 'public entries with keys / invalid URLs are dropped');

const onlyA = await candidates({ key, myPrivate: [{ url: 'https://pa.example.com', token: 'x'.repeat(16) }] });
const onlyB = await candidates({ key, myPrivate: [{ url: 'https://pb.example.com', token: 'y'.repeat(16) }] });
ok(onlyA.length === 1 && onlyB.length === 1 && onlyA[0].url !== onlyB[0].url, 'each side only has private nodes the other does not know: candidates do not overlap (no meeting point; expected behavior)');

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) throw new Error(`${fail} conformance case(s) failed`);
