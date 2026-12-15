# tp-chat-server

This project's implementation of the **same protocol** as `docs/chat/relay-node` and `docs/chat/relay-worker`; the code was ported from those two reference implementations.
`protocol/` is the single shared source for Node and Cloudflare Worker; do not create a second copy.

```
server/
├── protocol/      shared protocol (crypto, routing, record, auth, guard, dir, limits, turn)
├── relay-node/    Node + ws relay (runs on a VPS / Raspberry Pi / Docker)
├── relay-worker/  Cloudflare Worker + Durable Objects (shares protocol/ with relay-node)
└── test/          conformance and test helpers (Node and Worker share the same scripts)
```

## Install and test

```powershell
npm install
npm run typecheck
npm test
```

`npm test` uses Node's built-in `node:test`, needs no external processes and no network
(the deploy script uses a fake wrangler). Individual suites:

```powershell
npm run test:protocol   # unit tests for the shared protocol
npm run test:relay      # Node relay health tests + conformance
npm run test:worker     # deploy script (fake wrangler) + verifyRelay
```

`--test-concurrency=1` is required: conformance suites deliberately trigger rate limits and backoff;
running them in parallel would interfere with each other.

## Run locally (private mode)

```powershell
$env:RELAY_TOKEN='0123456789abcdef0123456789abcdef'
npm run relay:node
```

Health check:

```powershell
curl.exe http://127.0.0.1:8787/
# {"app":"pmc-relay","v":1,"configured":true,"impl":"node","mode":"private",...}
```

## Deploy the Worker

- **Most users**: follow `docs/chat/node-deploy-guide.md` and press "one-click deploy" in the app; no command line needed.
- **The root for one-click deploy is `server/`**: `wrangler.jsonc` (pointing at `relay-worker/src/index.js`), `.dev.vars.example` (so the button only asks for `RELAY_TOKEN` / `OWNER_PUBKEY` / `ALLOWED_ORIGINS`), the `deploy` script in `package.json` and the `cloudflare.bindings` descriptions. The Node variable examples live in `relay-node/.env.example` (in the root, the button would ask for each one). `relay-worker/test/deploy-contract.test.mjs` guards against drift between the two wrangler configs.
- **Command line**: see `relay-worker/README.md` (including the deploy script). Bundle verification:

```powershell
npm run worker:dry-run
npm run test:worker
```

Production must set at least `RELAY_TOKEN` and `ALLOWED_ORIGINS`; setting `DISABLE_LOGIN_V1=1` and `REQUIRE_POP=1` is also recommended.

## Verification scope

- `protocol/`: 52 unit tests (including routing 18, record 24 and guard 86 assertions ported verbatim from the reference implementation).
- `relay-node/` + `test/conformance/`: private mode 10 + 25 + 17, open 41, allowlist 29,
  TURN 8 + 2, strict login 44, require proof of possession 5.
- `relay-worker/`: flow tests for the deploy script; protocol behavior was run with the same conformance scripts against
  local `wrangler dev` (real `workerd`): private 25, open 41, strict login 44,
  require proof of possession 5. Allowlist mode is covered by the Node version (the same code).
- Not verified against a real Cloudflare account, real coturn, a real wallet or the real network.

## Security boundaries

- The node only forwards end-to-end encrypted text frames; it does not parse or store message content.
- The directory (`/dir/`) only stores **address-signed** inbox records; the node verifies signatures and hashes but does not interpret the content.
- Strict login v2, proof of possession (PoP) and device revocation are implemented in `protocol/guard.js`.
- This code is **locally tested**, **not security audited**. This project's `verified` list stays at 0.

## Isolation from the frontend

- The root project's `tsconfig.json` only includes `src` and `tests`; `server/` is not part of the frontend type check.
- `test.exclude` in `vite.config.ts` contains `server/**`, so Vitest does not collect the `node:test` files here.
- `server/` has its own `node_modules` and lockfile; the root project only delegates via `npm --prefix server`.
