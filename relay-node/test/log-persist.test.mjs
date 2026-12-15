// Room Log persistence and HEAD: a file-based DB is still readable after restart; HEAD does not create a store.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import WebSocket from 'ws'
import { b64u } from '../../protocol/crypto.js'
import { startRelay } from '../../test/helpers/relay.mjs'

const rand = (bytes) => b64u.enc(crypto.getRandomValues(new Uint8Array(bytes)))

const connect = (http, room) => new Promise((resolve, reject) => {
  const ws = new WebSocket(`${http.replace(/^http/, 'ws')}/r/${room}/ws`)
  const queue = []
  const waiters = []
  ws.on('message', (data) => {
    const text = data.toString()
    const w = waiters.shift()
    if (w) w(text)
    else queue.push(text)
  })
  ws.on('error', () => {})
  ws.on('open', () => resolve({
    ws,
    send(o) { ws.send(JSON.stringify(o)) },
    next(ms = 3_000) {
      if (queue.length) return Promise.resolve(JSON.parse(queue.shift()))
      return new Promise((res, rej) => {
        const timer = setTimeout(() => rej(new Error('message timeout')), ms)
        waiters.push((text) => { clearTimeout(timer); res(JSON.parse(text)) })
      })
    },
    close() { ws.close() },
  }))
  setTimeout(() => reject(new Error('open timeout')), 5_000).unref?.()
})

const headOf = async (http, room) => {
  const r = await fetch(`${http}/r/${room}`, { method: 'HEAD' })
  return {
    status: r.status,
    seq: r.headers.get('x-log-seq-head'),
    oldest: r.headers.get('x-log-oldest-seq'),
    lastH: r.headers.get('x-log-last-h'),
  }
}

test('the room log survives a restart and HEAD never creates a store', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pmc-log-'))
  const dbPath = join(dir, 'log.db')
  const room = rand(16)
  const p = rand(32)
  let lastH
  try {
    const s1 = await startRelay({ mode: 'private', logDbPath: dbPath, allowNoOrigin: true })
    try {
      // unauthenticated HEAD returns 404 for an unknown room and creates no store
      assert.equal((await headOf(s1.http, rand(16))).status, 404)
      assert.equal(s1.relay.logs.size, 0)

      const c = await connect(s1.http, room)
      c.send({ t: 'auth', proof: p, tag: rand(16), create: true })
      assert.equal((await c.next()).t, 'hello')
      c.send({ t: 'm', id: rand(12), epoch: 0, kind: 'app', ct: 'AQIDBA' })
      const m = await c.next()
      assert.equal(m.seq, 1)
      lastH = m.h
      c.close()
    } finally {
      await s1.close()
    }

    const s2 = await startRelay({ mode: 'private', logDbPath: dbPath, allowNoOrigin: true })
    try {
      const h = await headOf(s2.http, room)
      assert.equal(h.status, 200)
      assert.equal(h.seq, '1')
      assert.equal(h.oldest, '1')
      assert.equal(h.lastH, lastH)
      assert.equal(s2.relay.logs.size, 0, 'HEAD reads the DB without creating a store')

      const c = await connect(s2.http, room)
      c.send({ t: 'auth', proof: p, tag: rand(16) })
      assert.equal((await c.next()).t, 'hello')
      c.send({ t: 'sync', after: 0 })
      assert.equal((await c.next()).seq, 1)
      c.close()
    } finally {
      await s2.close()
    }
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
