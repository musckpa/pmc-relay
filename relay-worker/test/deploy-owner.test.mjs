// Command-line deploy can take an owner public key; when omitted, it must loudly say nobody can manage this node from the App.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { isOwnerPub, parseArgs } from '../scripts/deploy.mjs'

const point = (first = 4, len = 65) => Buffer.from([first, ...Array(len - 1).fill(7)]).toString('base64url')
const GOOD = point()
const src = readFileSync(fileURLToPath(new URL('../scripts/deploy.mjs', import.meta.url)), 'utf8').replace(/\r\n/g, '\n')

test('an owner key is an uncompressed P-256 point in its one spelling', () => {
  assert.equal(GOOD.length, 87)
  assert.equal(GOOD[GOOD.length - 1], 'c', 'the spare bits of the last character are zero')
  assert.equal(isOwnerPub(GOOD), true)
  for (const bad of [
    '', 'short', 7, null, undefined, {},
    point(2),                       // 65 bytes, but not an uncompressed point
    point(4, 33),                   // a compressed-length key
    point(4, 64),                   // one byte short
    GOOD + 'A',                     // one character too long
    GOOD.slice(0, -1) + '!',        // not base64url
    GOOD.slice(0, -1) + 'd',        // the last character with its two spare bits set: another spelling of the same bytes
    Buffer.alloc(32, 9).toString('base64url'),            // a 32-byte value: looks like a private key, never accepted
  ]) assert.equal(isOwnerPub(bad), false, String(bad))
})

test('--owner-pubkey is optional, and parsed as given', () => {
  assert.equal(parseArgs([]).ownerPub, null)
  assert.equal(parseArgs(['--name', 'my-relay', '--owner-pubkey', GOOD]).ownerPub, GOOD)
})

test('--owner-pubkey works with every mode', () => {
  const A = '0x' + 'ab'.repeat(20)
  assert.equal(parseArgs(['--owner-pubkey', GOOD]).mode, 'private')
  assert.equal(parseArgs(['--mode', 'open', '--origin', 'https://app.example', '--owner-pubkey', GOOD]).ownerPub, GOOD)
  assert.equal(parseArgs(['--mode', 'allowlist', '--allowlist', A, '--origin', 'https://app.example', '--owner-pubkey', GOOD]).ownerPub, GOOD)
})

test('a wrong or missing value is refused at once, before anything is deployed', () => {
  assert.throws(() => parseArgs(['--owner-pubkey']), /owner-pubkey/)
  assert.throws(() => parseArgs(['--owner-pubkey', '']), /owner-pubkey/)
  assert.throws(() => parseArgs(['--owner-pubkey', 'not-a-key']), /owner-pubkey/)
  assert.throws(() => parseArgs(['--owner-pubkey', point(4, 33)]), /owner-pubkey/)
})

test('the key goes in as a secret through stdin, after the relay key, and a missing key is announced', () => {
  const relay = src.indexOf("'secret', 'put', 'RELAY_TOKEN'")
  const owner = src.indexOf("'secret', 'put', 'OWNER_PUBKEY'")
  assert.ok(relay > 0 && owner > relay, 'OWNER_PUBKEY is set after RELAY_TOKEN')
  assert.match(src, /'OWNER_PUBKEY', '--name', opt\.name\], \{ stdin: opt\.ownerPub, capture: true \}/)
  assert.doesNotMatch(src, /--var OWNER_PUBKEY/, 'never as a plain variable')
  assert.match(src, /if \(opt\.ownerPub === null\) \{[\s\S]*?--owner-pubkey was not provided/)
  assert.match(src, /no --rotate needed/)
})
