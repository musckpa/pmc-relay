#!/usr/bin/env node
// CLI entry: reads environment variables, starts the server, handles signals. `server.js` itself never listens on import,
// so tests can call createRelay() directly and use listen(0) to get a random port.
import { createRelay } from './server.js'

const token = process.env.RELAY_TOKEN ?? ''
if (token.length < 16) {
  console.error('Set the RELAY_TOKEN environment variable (at least 16 characters); without it all connections are rejected.')
}

const relay = createRelay({
  token,
  trustProxy: process.env.TRUST_PROXY === '1',
  allowInsecure: process.env.DIR_ALLOW_INSECURE === '1',
})
const port = Number(process.env.PORT ?? 8787)
const host = process.env.HOST ?? '0.0.0.0'

relay.ready.catch((e) => {
  console.error('Startup failed: ' + e.message)
  process.exit(1)
})

relay.listen(port, host).then((p) => {
  console.log(`pmc-relay (node, ${process.env.RELAY_MODE ?? 'private'}) listening on ${host}:${p}`)
})

const stop = () => relay.close().then(() => process.exit(0))
process.on('SIGTERM', stop)
process.on('SIGINT', stop)
