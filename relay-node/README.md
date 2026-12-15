# relay-node — Node + `ws` relay

Portable implementation of the **same protocol** as `relay-worker/`, ported from `docs/chat/relay-node`.
It does one thing: forwards text frames between the two ends of a room (the payload is end-to-end encrypted ciphertext).
It does not parse or store messages.

```
relay-node/
├── server.js    createRelay(): HTTP + WebSocket; does not listen on import
├── main.js      CLI entry: reads environment variables, starts the server, handles signals
└── Dockerfile   build context is server/ at the repo root
```

`createRelay()` returns `{ server, rooms, dirStore, ready, listen, close }`;
tests use `listen(0)` to get a random port without spawning a separate process. `ready` rejects on configuration errors
(for example, `allowlist` mode without a list, or a malformed `ALLOWED_ORIGINS`), so a bad configuration never silently allows traffic.

## Three modes (`RELAY_MODE`)

| Mode | Who can use it | Authentication | Required dependencies |
|---|---|---|---|
| `private` (default) | Holders of the shared key | `k=<RELAY_TOKEN>` | only `ws` |
| `allowlist` | Ethereum addresses in `RELAY_ALLOWLIST` | wallet signature login → session token | `ethers` |
| `open` | Any address | wallet signature login + rate limits and quotas | `ethers` |

- Users of `open` / `allowlist` do not need a key; they sign an EIP-712 `Login` with their wallet and exchange it at
  `/auth/login` (or `/auth/v2/login`) for a 15-minute session token.
  In these two modes `RELAY_TOKEN` is **the server's token-signing secret; never expose it**.
- These two modes also provide the directory carrier `GET|PUT /dir/<sha256(lowercase address)>`
  (stores inbox records signed by the address) and CORS, so the browser app can call it.
- Behind a reverse proxy, the name the node uses to verify "the signature is for me" comes from the `Host` header
  (normalized to `wss://host`). Let the proxy preserve the original Host, or set
  `PUBLIC_URL=wss://your-domain` explicitly; otherwise signatures are rejected as `bad-signature`.

Quotas (environment variables, defaults in parentheses): `LIMIT_ROOMS` (distinct rooms per address within 10 minutes, 20),
`LIMIT_ROOM_WINDOW_SEC` (600), `LIMIT_CONNECTS_PER_MIN` (30),
`LIMIT_LOGINS_PER_MIN` (per IP, 20), `LIMIT_DIR_PUT_PER_HOUR` (per IP, 30),
`LIMIT_FRAME_BURST` / `LIMIT_FRAMES_PER_SEC` (100 / 50),
`LIMIT_FIRST_FRAME_SEC` (how many seconds someone joining a room where someone is already waiting has to speak, 10),
`LIMIT_POP_PER_MIN` (120). Exceeding a limit returns 429 with `Retry-After`.

With `TRUST_PROXY=1`, `X-Forwarded-For` is used as the source IP (for rate limits and failure backoff);
enable it only behind a trusted reverse proxy, otherwise clients can spoof their source.

## Strict login v2, proof of possession, device revocation

Implemented in `../protocol/guard.js`; protocol details are in `docs/chat/p2p-chat-pwa-optimization-plan.md` §14.

- The `/auth/v2/login` signature (EIP-712, domain `pmc` version `2`) binds
  **the node, the frontend origin, a single-use nonce, the signing time and (optionally) the device public key**.
  The `origin` in the signature must match the `Origin` header sent by the browser and be
  in `ALLOWED_ORIGINS`.
- **Always set `ALLOWED_ORIGINS` in production** (comma-separated; only https origins and
  `http://localhost[:port]` are accepted). When empty the node still runs, but the origin allowlist is effectively off;
  a malformed value or a remote http origin makes startup fail.
- **Single-use nonce**: only a request with a valid signature consumes the nonce; a bad signature does not burn it.
- **Failure backoff**: after `AUTH_FAIL_THRESHOLD` (5) consecutive failures from the same source IP, requests get 429;
  the block time doubles up to 1 hour; only a success clears the counter.
- **Device binding (PoP)**: login carries `device` (a P-256 public key inside the wallet signature) and the node issues
  a token starting with `p1.`; upgrading the WebSocket requires `pub`, `pn` (a single-use challenge obtained from
  `GET /auth/v2/pop-challenge`) and `ps`.
  With `REQUIRE_POP=1` bearer tokens are always rejected, and a login without `device` returns 400
  `device-required`.
- **Device revocation**: `POST /auth/v2/revoke` (the wallet signs `RevokeDevice`, with the same single-use nonce,
  origin binding and time window). After revocation the device's current connections close immediately (close 4001),
  an unexpired token with a valid proof of possession can no longer connect, and the device can no longer be bound at login.
- Contract wallets (ERC-1271): supported by `protocol/guard.js`, but the node has no RPC connection,
  so it currently returns `contract-wallet-unsupported`.
- `DISABLE_LOGIN_V1=1` disables the weaker v1 login (the health check reports `loginV1: false`).

## Health check

```
GET /
{"app":"pmc-relay","v":1,"configured":true,"impl":"node","mode":"private",
 "dir":false,"turn":false,"login2":false,"loginV1":false,"pop":false,
 "revoke":false,"requirePop":false}
```

- `configured`: `RELAY_TOKEN` exists and is at least 16 characters. When `false`, all connections are rejected.
- `login2` / `loginV1` / `pop` / `revoke`: whether the mode provides the corresponding endpoints (all `false` in `private`).
- `dir` / `turn`: whether the directory and TURN are enabled.
- `requirePop`: whether only device-bound tokens are accepted.

Clients use it to confirm they reached the same protocol rather than an arbitrary WebSocket. Any other unknown path returns 404;
the frontend shell is never served.

## Running

```powershell
cd server
$env:RELAY_TOKEN='0123456789abcdef0123456789abcdef'
npm run relay:node
```

Or specify the mode directly:

```powershell
$env:RELAY_MODE='open'; $env:RELAY_TOKEN='<server secret>'; $env:PUBLIC_URL='wss://relay.example.com'
$env:ALLOWED_ORIGINS='https://chat.example.com'; $env:DISABLE_LOGIN_V1='1'
npm run relay:node
```

- `HOST` defaults to `0.0.0.0`; `PORT` defaults to `8787`.
- Client address: `wss://<your-domain>/ws`. CH-TX-03: keys/session tokens are not put in the URL; private mode uses the WS subprotocol, open/allowlist use the post-login session token subprotocol/Bearer.
- With `RELAY_TOKEN` unset or shorter than 16 characters the server still starts, but all connections are rejected (secure by default).

### TLS (browsers must use wss)

This program does not handle TLS; put it behind a reverse proxy. Caddy:

```
relay.example.com {
    reverse_proxy 127.0.0.1:8787
}
```

Caddy obtains certificates automatically and supports WebSocket. nginx needs:

```
proxy_set_header Upgrade $http_upgrade;
proxy_set_header Connection "upgrade";
proxy_read_timeout 90s;   # the client sends a ping every 25 seconds
```

**CH-TX-03**: keys are no longer placed in the query string; clients use `Sec-WebSocket-Protocol`/Bearer. The server still accepts the legacy `?k=` as a compatibility fallback, but new clients should not generate it.
Configure log redaction (for example an nginx `map` that replaces `k` with `REDACTED`, or Caddy's
`log` filtering). `main.js` itself only prints `host:port`, never the URL.

### Docker

The build context is `server/`, not `relay-node/`, because the image needs the shared `protocol/`:

```powershell
cd server
docker build -f relay-node/Dockerfile -t tp-chat-relay .
docker run --rm -p 127.0.0.1:8787:8787 -e RELAY_TOKEN=<at least 16 characters> tp-chat-relay
```

The image runs as `USER node` and installs only production dependencies.

## Tests

```powershell
npm run test:relay        # health tests in this directory + conformance in test/
npm test                  # protocol + relay-node + conformance
```

`test/conformance/` is a verbatim port of `docs/chat/relay-node/conformance`,
except the trailing `process.exit()` is changed to throwing an error so `node:test` can judge pass/fail.
`test/helpers/relay.mjs` starts a clean node **in the same process**; each test suite gets its own instance
to avoid room counts, login counts and failure backoff polluting each other.

| Suite | Assertions | What it verifies |
|---|---|---|
| `handshake` | 10 | handshake, SAS, concurrency ordering, replay and tampering |
| `relay-e2e` | 25 | access control, rooms, forwarding, replacement, frame size, control message prefix |
| `router` | 17 | P2P preferred, relay only on failure, closed after recovery, deduplication, probing |
| `open` | 41 | login, quotas, first-frame deadline, directory rollback protection, CORS |
| `open-allowlist` | 29 | login and directory writes for addresses inside and outside the allowlist |
| `turn` | 8 + 2 | coturn credential format and "404 when not configured" |
| `strict-login` | 44 | v2 origin binding, nonce, revocation, backoff |
| `pop` | 5 | bearer tokens are always rejected when `REQUIRE_POP=1` |
| `relay-node/test/health` | 7 | health check fields, 426/404/OPTIONS, shutdown, configuration errors |

`--test-concurrency=1` is required: the suites share fixed rate limit thresholds and backoff times, and running them in parallel interferes.

## Behavior and limitations

- Each room holds at most 2 devices, 64 KB per message, text frames only (binary closes 1003, too large closes 1009).
- Reconnecting with the same `c` replaces the old connection (close 4000): the peer is notified `leave` first, then `join`.
- No messages are stored; **rooms, nonces, the revocation list, rate limit counters and the directory all live in memory
  and are cleared on restart**. Device-bound tokens expire after 15 minutes by default, so clearing the revocation list has limited impact;
  directory records are re-published periodically by their owner.
- Server-side heartbeat: ping every `heartbeatMs` (30 seconds); a connection that misses two rounds is considered dead and closed.
- **Private mode** has a single shared key and cannot revoke individual users; for multiple users use open or allowlist mode.
- In open / allowlist mode the operator can see addresses at login (who used it when), but not message contents.
- The operator can see connection IPs, room names, online times, message sizes and rates; contents are not visible.
- Operations are your responsibility: process management, updates, bandwidth and abuse protection. This code has been tested locally,
  **not security-audited**; this project's `verified` list stays at 0.
