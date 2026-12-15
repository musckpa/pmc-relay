// The "root directory contract" for one-command deploy (Deploy to Cloudflare): the button treats `server/` as the root of a new repo,
// so server/ must be self-contained and may only ask for three App-generated values.
// Cloudflare docs: when deploying from a subdirectory, the app must be fully isolated within it; the button prompts
// for every uncommented entry in the root .dev.vars.example / .env.example as a required secret.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join, resolve } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))
const SERVER = resolve(here, '..', '..')
const read = (p) => readFileSync(join(SERVER, p), 'utf8')
const json = (p) => JSON.parse(read(p).replace(/^\s*\/\/.*$/gm, ''))

test('root wrangler.jsonc mirrors relay-worker/wrangler.jsonc (no drift)', () => {
  const root = json('wrangler.jsonc')
  const worker = json('relay-worker/wrangler.jsonc')
  assert.equal(root.main, 'relay-worker/src/index.js')
  assert.ok(existsSync(join(SERVER, root.main)))
  assert.equal(root.name, worker.name)
  assert.equal(root.compatibility_date, worker.compatibility_date)
  assert.deepEqual(root.durable_objects, worker.durable_objects)
  assert.deepEqual(root.migrations, worker.migrations, 'migrations are append-only and must match')
  assert.equal(root.workers_dev, true)
})

test('root defaults are the secure ones', () => {
  const root = json('wrangler.jsonc')
  // One-tap default is `open`: a private node cannot be reached by other people.
  assert.equal(root.vars.RELAY_MODE, 'open')
  assert.equal(root.vars.DISABLE_LOGIN_V1, '1')
  assert.equal(root.vars.REQUIRE_POP, '1')
  // Secrets never live in the config file.
  for (const k of ['RELAY_TOKEN', 'OWNER_PUBKEY', 'TURN_SECRET']) assert.equal(k in root.vars, false)
})

test('the deploy button asks for exactly three empty values', () => {
  assert.equal(existsSync(join(SERVER, '.env.example')), false, 'a root .env.example would be prompted entry by entry')
  const active = read('.dev.vars.example').split('\n')
    .map((l) => l.trim()).filter((l) => l !== '' && !l.startsWith('#'))
  assert.deepEqual(active, ['RELAY_TOKEN=', 'OWNER_PUBKEY=', 'ALLOWED_ORIGINS='])
})

test('package.json exposes a deploy script and explains every prompt', () => {
  const pkg = json('package.json')
  assert.equal(pkg.scripts.deploy, 'wrangler deploy')
  for (const k of ['RELAY_TOKEN', 'OWNER_PUBKEY', 'ALLOWED_ORIGINS']) {
    assert.match(pkg.cloudflare.bindings[k].description, /App|app/)
  }
  assert.ok(pkg.devDependencies.wrangler)
})

test('nothing in server/ imports from outside server/', () => {
  const src = read('relay-worker/src/index.js')
  for (const m of src.matchAll(/from '(\.\.?\/[^']+)'/g)) {
    const target = resolve(SERVER, 'relay-worker', 'src', m[1])
    assert.ok(target.startsWith(SERVER), m[1])
  }
})

test('the worker treats example or weak relay keys as unconfigured', () => {
  const src = read('relay-worker/src/index.js')
  assert.match(src, /const WEAK_TOKEN_RE = /)
  assert.match(src, /const secret = relayTokenUsable\(env\.RELAY_TOKEN\) \? env\.RELAY_TOKEN : undefined/)
  assert.doesNotMatch(read('relay-worker/.dev.vars.example'), /RELAY_TOKEN=change-me/)
})

// opt-6.1 §13.6: three things a one-tap private node can do out of the box.
test('owner-key PoP is accepted only on node-level admin routes', () => {
  const src = read('relay-worker/src/index.js')
  assert.match(src, /const OWNER_ROUTES = new Set\(\['\/_status', '\/node\/settings', '\/guests', '\/admins', '\/peers', '\/_fed\/reset'\]\)/)
  assert.match(src, /if \(sessionOf\(req\) === 'owner'\) \{\s*return OWNER_ROUTES\.has\(url\.pathname\) \? ownerPopAuth/)
  // CH-SRV-04: owner PoP accepts env OWNER_PUBKEY or NODE DO claimed owner.
  assert.match(src, /env\.OWNER_PUBKEY/)
  assert.match(src, /claimedOwner/)
  assert.match(src, /!ownerOk\) return no\('not-owner'\)/)
  // The nonce is claimed under its canonical spelling, so base64url padding-bit
  // aliases of one nonce cannot be replayed as distinct single-use keys.
  assert.match(src, /nonceCall\(env, b64u\.enc\(nonce\), \{ op: 'claim'/)
})

test('a private one-tap node can create groups with the owner relay key', () => {
  const src = read('relay-worker/src/index.js')
  assert.match(src, /: \(mode === 'private' \? secret : undefined\);/)
  assert.match(src, /tokenOk\(body\.key \?\? '', createKey\)/)
})

test('Group, Log and Inbox DOs meter SQLite rows and report to the Ledger', () => {
  const src = read('relay-worker/src/index.js')
  assert.equal((src.match(/const sql = this\.#meter\.wrap\(/g) ?? []).length, 3)
  assert.match(src, /op: 'meter'/)
  for (const p of ["'i:'", "'l:'", "'g:'"]) assert.ok(src.includes(`reportRows(this.env, this.ctx, this.#meter, ${p}`), p)
  assert.match(src, /chal: \{\s*put: \(conn, nonce\)/, 'group challenge lives on the socket attachment')
})

