# relay-worker — Cloudflare Worker + Durable Objects

Hosted implementation of the **same protocol** as `relay-node/`, ported from `docs/chat/relay-worker`.
It only relays end-to-end encrypted text frames; it never parses or stores message content.

```
relay-worker/
├── src/index.js         Worker entry + the five Durable Objects Room / Limiter / Dir / Nonce / Revoke
├── wrangler.jsonc       bindings and migrations (v1–v4)
├── scripts/deploy.mjs   one-command deploy: login → deploy → secret put → verify
├── test/deploy.test.mjs validates the deploy flow with a fake wrangler (no Cloudflare account needed)
└── .dev.vars.example    example local variables for `wrangler dev`
```

The protocol modules are **not here**: `src/index.js` imports `../../protocol/*` directly,
sharing the same code with `relay-node/`. Do not create a second `lib/` here.

## Durable Objects

| Binding | Class | Purpose | State |
|---|---|---|---|
| `ROOM` | `Room` | One object per room; holds WebSocket connections and relays text frames between them | In-memory (Hibernation API) |
| `LOG` | `Log` | One ciphertext log per room; assigns `seq` and the hash chain | DO SQLite |
| `GROUP` | `Group` | One group log and management state per `gid` | DO SQLite |
| `INBOX` | `Inbox` | One mailbox per device (Drop ciphertext, caps hashes, cursor, hub tickets) | DO SQLite |
| `LIMITER` | `Limiter` | One object per address / IP; sliding-window rate limiting and login-failure backoff | In-memory |
| `DIR` | `Dir` | One object per address hash; stores one signed receipt record | DO storage |
| `NONCE` | `Nonce` | Single-use nonces, sharded into 16 pieces by the nonce's first character | DO storage |
| `REVOKE` | `Revoke` | One object per address; stores revoked device hashes | DO storage |

The migrations in `wrangler.jsonc` must match the table above; a deployed Worker cannot reorder
or delete `v1`–`v6`, only append (`Inbox` is `v7`).

`Room` uses the Hibernation API; `ping`/`pong` are answered automatically by the runtime
(without waking the object). A reconnect with the same `c` replaces the old connection
(the old one gets close 4000), notifying the peer `leave` before `join`.

## Modes and environment variables

| Variable | Description |
|---|---|
| `RELAY_TOKEN` | **Required secret**. In `private` mode it is the shared key; in `open` / `allowlist` it is the server secret that signs session tokens and is never given to users |
| `RELAY_MODE` | `private` (default) / `open` / `allowlist` |
| `RELAY_ALLOWLIST` | Address list for `allowlist` mode (comma-separated) |
| `PUBLIC_URL` | Public node address (`wss://…`); derived from the request `Host` when unset |
| `ALLOWED_ORIGINS` | Frontend origin allowlist for strict login v2 (comma-separated). **Always set in production** |
| `RELAY_DIR` | Force the directory on/off with `1` / `0`; enabled by default in non-`private` modes |
| `TURN_URLS` / `TURN_SECRET` / `TURN_TTL_SEC` | Optional coturn short-lived credentials |
| `DISABLE_LOGIN_V1=1` | Disables the weaker v1 login |
| `REQUIRE_POP=1` | Only accept tokens from bound devices (proof of possession) |
| `INBOX_MAX_BYTES` / `INBOX_RETENTION_MS` | Per-device inbox size and retention; defaults 5 MB / 14 days (old messages are not dropped; a full inbox returns 507) |
| `LIMIT_DROP_PER_MIN` | Drop quota per source IP; default 120 (each token also gets 30/minute, 500/UTC day) |
| `LIMIT_*`, `AUTH_FAIL_*`, `SESSION_TTL_SEC`, `REVOKE_TTL_SEC`, `REVOKE_CHECK_SEC` | Same names and meanings as the Node version; see `../relay-node/.env.example` |

Always set secrets with `wrangler secret put` (the deploy script does this); never put them in
`wrangler.jsonc`. `--var` is plaintext configuration, suitable only for non-secrets such as
`RELAY_MODE` and `ALLOWED_ORIGINS`.

## Quota governance and group size tiers (opt-6.1, 2026-11-23)

- **Tiers**: the group member cap can only be **20 / 50 / 100** (the owner can switch anytime in "Node management"; 50 is recommended; 100 shows a risk warning until E4 measurements). Legacy non-tier values (e.g. 60) **snap down** to the nearest tier on read. Lowering the tier does not kick anyone; it only blocks new joins.
- **Governance (Ledger)**: `AdmissionDO` estimates `do_req` from the number of DO calls sampled at the front door; the upper bound = count × 1.20, compared against `QUOTA_T` (default `70,90,95`) → `ok / throttle / saver / frozen`; within one UTC day it only rises, never falls. `/_probe`'s `quotaState` is derived from it (saver = `tight`, frozen = `exhausted`). When the front door hits the DO free-tier exception it returns `429 {code:'quota-exhausted', reason, resetAt}` and reports `observe`, going FROZEN for the rest of the day immediately. **No GraphQL calibration.**
- **Groups (`Group` DO)**: when FROZEN, app messages get `{t:'err', code:'quota-frozen', resetAt}` (not written), while commits can still be written up to `QUOTA_RESERVE_PCT` (default 98); state changes are pushed to online members as `{t:'err', code:'quota', state, level, resetAt}` (not consuming seq). Rate violations become soft rejections `{t:'err', code:'rate', retryMs}`; only after more than `GROUP_RATE_STRIKES` (default 20) repeats within 60 seconds does it `close(1008)`.
- **New / changed variables**: `QUOTA_T`, `QUOTA_RESERVE_PCT`, `GROUP_RATE_STRIKES`; `GROUP_RETENTION_DAYS` default 30 → **14**, `GROUP_LOG_MB` default 20 → **50** (max 200).
- **Limitations**: metering only covers DO calls through the front door (not inbound WebSocket messages, alarms or DO-to-DO calls), so it is an estimate; actual billing and CPU behaviour have not been measured on Cloudflare (see `docs/chat/p2p-chat-group-offline-quota-optimization-v3.md` §10.3, §13).

## Strict login, proof of possession, device revocation

The protocol implementation lives in `../protocol/guard.js`; the Worker only wires it to Durable Objects:

- **Single-use nonces** live in `NONCE`: issued by `/auth/v2/challenge`, consumed on login or revocation.
  Requests with a bad signature do not consume the nonce.
- **Failure backoff and rate limiting** live in `LIMITER`: keyed by `cf-connecting-ip`.
- **Device revocation** lives in `REVOKE` (durable). `Room` cannot synchronously close connections
  scattered across room objects, so **when a room has message activity** it checks the list every
  `REVOKE_CHECK_SEC` (default 30 seconds) and closes revoked devices with 4001. This is the only
  intentional behavioural difference from the Node version.
- **Origin checking**: the `origin` in the signature must equal the browser's `Origin` and be within
  `ALLOWED_ORIGINS`; CORS only returns origins from the allowlist.

## Inbox (P4.1)

`server/protocol/inbox.js` is the core shared by Node and the Worker; the `Inbox` DO only provides the SQL adapter and alarms.

| Route | Auth | Description |
|---|---|---|
| `POST /in/<inboxId>` | `X-Drop: <token>` | Body `{id, ts, ct, kind?}`; 202 stored, 401 invalid/blocked token, 404 no such inbox, 409 duplicate id (treated as success), 413 too large, 429 over quota, 507 inbox full |
| `PUT /in/<inboxId>/caps` | `Authorization: Bearer p1.…` + `X-Device` + `X-PoP` | Registers `sha256(token)` (the node stores only the hash); the first call binds the owner |
| `DELETE /in/<inboxId>/caps/<capId>` | Same as above | Deletes a capability hash (unfriend / block) |
| `GET /in/<inboxId>/head` | Same as above | Returns `seqHead` / `floor` / `cursor` / `bytes` for backup scanning |

`X-PoP` has the form `<nonce>.<ts>.<sig>`, and the signed content is §22.4's
`canon('mgmt', [method, path + query, host, sha256(body), nonce, ts])`. The Worker writes the
nonce into the `m:` namespace of `NONCE` only after verifying the signature; this P4.1 does not
yet implement the `/h/ws` hub, guests or federation.

## Hub (P4.2)

`POST /h/ticket` exchanges the same session + PoP for a **single-use, 30-second** ticket; `GET /h/ws?i=<inboxId>&ticket=…`
then upgrades it to a WebSocket. The ticket MAC key is generated by the Inbox DO itself and stored in DO storage,
so no extra secret is needed at deploy time; the session token never appears in a URL. On upgrade the Worker checks
`Origin ∈ ALLOWED_ORIGINS`.

| Direction | Frame |
|---|---|
| S → C | `{t:"hello", head, floor}` |
| C → S | `{t:"sync", after}`; a retention gap first returns `{t:"gap", floor}` |
| S → C | `{t:"in", seq, src, id, ct, ts, kind}` |
| C → S | `{t:"ack", upto}` (the cursor is written after 20 messages or 10 seconds idle) |
| C → S | `{t:"out", …}` → currently returns `{t:"out-st", st:"rejected:out-unavailable"}` (federation / group delivery is P5) |

Each jti is accepted only once (the DO keeps the most recent 64 in memory); after the DO is evicted,
at most a 30-second replay window reopens, the same known trade-off as §21.3. Not reconnecting in the
background and fetching a new ticket only on return to the foreground is the responsibility of the
client `home-client`.

## Deployment

### One-command deploy (recommended)

```powershell
cd server
node relay-worker/scripts/deploy.mjs --mode open --app https://your-app.example.com
```

Flow: `wrangler whoami` (opens the browser for `login` if needed) → `deploy` → generate key and
`secret put RELAY_TOKEN` → health check and connection verification → print the node address.

- The key is stored in `relay-worker/.relay-token` (gitignored); an existing one is reused, `--rotate` replaces it.
- CH-TX-03: addresses never contain the key, so the `/ws` address can be shared publicly; in `private` mode the shared key is passed via the WS subprotocol/Bearer, while `open/allowlist` use a session token from login.
- `--no-verify` skips post-deploy verification (for offline or CI use).
- Without a Cloudflare account, `npm run test:worker` runs the whole flow with a fake wrangler.

### Manual deploy

```powershell
cd server
npm run worker:dry-run     # bundle only; verifies bundling and bindings without uploading
npm run worker:deploy
npx wrangler secret put RELAY_TOKEN --config relay-worker/wrangler.jsonc
```

`main` in `wrangler.jsonc` is `src/index.js`, and `$schema` points to
`../node_modules/wrangler/config-schema.json` (wrangler is installed in `server/`).

The bundled size is about 280 KiB (66 KiB gzip), mostly from `ethers`' EIP-712 signature verification.

### Local development

```powershell
cd server
Copy-Item relay-worker/.dev.vars.example relay-worker/.dev.vars   # fill in RELAY_TOKEN
npm run worker:dev
```

`wrangler dev` starts a local `workerd` (no Cloudflare account needed).
If npm blocks `workerd`'s install script, `wrangler dev` cannot find the executable;
run `npm install-scripts approve workerd` first, or allow install scripts and reinstall.

## Self-hosted nodes and frontend CSP (build time)

The frontend only connects to origins in the static CSP `connect-src` allowlist, and it
**does not accept arbitrary runtime origins**. After deploying a self-hosted node, add it
when building the frontend:

```powershell
$env:CHAT_RELAY_ORIGINS='wss://relay.example.com'
npm run csp          # regenerate deploy/, public/_headers, netlify.toml
npm run build:mainnet
```

- Comma-separated to add several; only `wss://host[:port]` without path/query/credentials
  is accepted, `ws://127.0.0.1[:port]` is allowed for local testing, and anything else fails the build.
- This value is read only at build time; it has no effect without a rebuild. After changing
  `relays.ts` or the environment variable, rerun `npm run csp`; `tests/chatRelays.test.ts`
  checks that the five artifacts agree.
- Users can add a node temporarily under "Chat → Connection settings" (the token stays only
  in sessionStorage), but that URL must still be in the CSP allowlist first, or the browser
  blocks it outright.

## Verification

```powershell
npm run test:worker     # deploy script (fake wrangler) + verifyRelay against a real Node relay
npm test                # protocol + relay-node + relay-worker + conformance
```

The Worker's **protocol behaviour** is verified by the same scripts in `../test/conformance/`:
point `RELAY_HTTP` at a node started with low-quota settings. To run against the Worker:

```powershell
# terminal 1: start with low-quota settings (see ../relay-node/.env.example), or wrangler dev with .dev.vars
# terminal 2:
$env:RELAY_HTTP='http://127.0.0.1:8787'; $env:EXPECT_MODE='open'
node --test test/conformance/open.test.mjs
```

CI only runs the Node version and the deploy script, because there are no Cloudflare
credentials here; actual deployment and `wrangler dev` behaviour need manual acceptance.

## Limitations

- All Durable Objects live in Cloudflare's network; a room object's location is decided by
  the first request and is not guaranteed to be in the user's region.
- `Limiter` counts are in memory and reset when the object is evicted (acceptable for rate limiting).
- `Nonce` is sharded into 16; issuing and consuming the same nonce always land on the same
  shard, so consumption is atomic.
- Directory records live in DO storage and are cleared on the next read/write after expiry.
- Room Log, offline catch-up and groups / MLS are not implemented; they are still in the design stage.
- This code has been tested locally (Node version + dry-run), is **not a security audit**,
  and has not been verified on a real Cloudflare account; this project's `verified` list remains 0.
