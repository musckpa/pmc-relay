// The Node relay answers HEAD /r/<room> by reading the log database directly (it must not create a store
// for an unauthenticated request). It uses the same reader as the store (`readLogState`), so a room written
// by the older layout, or one whose head row is damaged, is answered the way the store would.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { b64u } from '../../protocol/crypto.js'
import { LogStore, LOG_GENESIS_H } from '../../protocol/log.js'
import { startRelay } from '../../test/helpers/relay.mjs'

const rand = (bytes) => b64u.enc(crypto.getRandomValues(new Uint8Array(bytes)))

const headOf = async (http, room) => {
  const r = await fetch(`${http}/r/${room}`, { method: 'HEAD' })
  return {
    status: r.status,
    seq: r.headers.get('x-log-seq-head'),
    oldest: r.headers.get('x-log-oldest-seq'),
    lastH: r.headers.get('x-log-last-h'),
  }
}

/** Store two messages the way the relay would, let the caller change how the head is kept, return the last hash. */
const seed = async (dbPath, room, mutate) => {
  const db = new DatabaseSync(dbPath)
  const sql = { all: (q, ...p) => db.prepare(q).all(...p).map((r) => ({ ...r })) }
  const store = new LogStore({ sql, room, now: () => Date.now() })
  assert.equal(await store.checkAuth(rand(32), true), true)
  let h
  for (let i = 0; i < 2; i += 1) {
    h = (await store.append({ tag: rand(16), id: rand(12), epoch: 0, kind: 'app', ct: 'AQIDBA' })).message.h
  }
  mutate?.(db, room, h)
  db.close()
  return h
}

const withRoom = async (mutate, check) => {
  const dir = mkdtempSync(join(tmpdir(), 'pmc-log-state-'))
  const room = rand(16)
  try {
    const h = await seed(join(dir, 'log.db'), room, mutate)
    const s = await startRelay({ mode: 'private', logDbPath: join(dir, 'log.db'), allowNoOrigin: true })
    try {
      await check({ http: s.http, relay: s.relay, room, h })
    } finally {
      await s.close()
    }
  } finally {
    try { rmSync(dir, { recursive: true, force: true }) } catch { /* a still-open handle on Windows is not a test failure */ }
  }
}

test('HEAD reads a room whose head is stored the older way (seq_head + last_h)', async () => {
  await withRoom(
    (db, room, h) => {
      db.prepare("DELETE FROM meta WHERE room = ? AND k = 'hd'").run(room)
      db.prepare('INSERT INTO meta (room, k, v) VALUES (?, ?, ?)').run(room, 'seq_head', '2')
      db.prepare('INSERT INTO meta (room, k, v) VALUES (?, ?, ?)').run(room, 'last_h', h)
    },
    async ({ http, relay, room, h }) => {
      assert.deepEqual(await headOf(http, room), { status: 200, seq: '2', oldest: '1', lastH: h })
      assert.equal(relay.logs.size, 0, 'HEAD reads the database without creating a store')
    },
  )
})

test('HEAD rebuilds a damaged head row from the stored rows', async () => {
  await withRoom(
    (db, room) => { db.prepare("UPDATE meta SET v = 'garbage' WHERE room = ? AND k = 'hd'").run(room) },
    async ({ http, room, h }) => {
      assert.deepEqual(await headOf(http, room), { status: 200, seq: '2', oldest: '1', lastH: h })
    },
  )
})

test('HEAD still answers (seq 0, genesis hash) when the head is gone and nothing can rebuild it', async () => {
  await withRoom(
    (db, room) => {
      db.prepare("UPDATE meta SET v = 'garbage' WHERE room = ? AND k = 'hd'").run(room)
      db.prepare('DELETE FROM log WHERE room = ?').run(room)
    },
    async ({ http, relay, room }) => {
      assert.deepEqual(await headOf(http, room), { status: 200, seq: '0', oldest: '0', lastH: LOG_GENESIS_H })
      assert.equal(relay.logs.size, 0)
    },
  )
})
