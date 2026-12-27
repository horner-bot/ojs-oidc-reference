# OJS OIDC Ownership Reference Implementation

Reference implementation of the **Open Job Spec (OJS)** with **mandatory OIDC human ownership**, **RFC 8693 on-behalf-of token exchange**, **cryptographic non-repudiation proofs**, **immutable audit trails**, and **SCIM 2.0 offboarding lifecycle hooks**.

- **Live deployment:** [https://ojs.os.mieweb.org](https://ojs.os.mieweb.org)
- **OJS SDK:** Wraps the official `@openjobspec/sdk` v0.5.0 (`openjobspec/ojs-js-sdk`)
- **Cluster:** MIE OpenSource Proxmox LXC cluster (`manager.os.mieweb.org`, site `1`)
- **Companion RFCs:**
  - [RFC-0015: Mandatory Human Ownership & Offboarding Lifecycle](docs/rfcs/RFC-0015-mandatory-human-owner.md)
  - [RFC-0015 Companion: OIDC Identity Binding for Job Ownership](docs/rfcs/RFC-0015-oidc-identity-binding.md)

---

## Architecture

```
┌────────────────────┐      1. OIDC JWT (or RFC 8693 exchanged JWT)      ┌──────────────────────────────┐
│ Human / AI Agent   │ ────────────────────────────────────────────────▶ │  OIDC Hard-Gate Middleware   │
│ (Ozwell / Client)  │                                                   │  (jose RS256 JWKS verifier)  │
└────────────────────┘                                                   └──────────────┬───────────────┘
         ▲                                                                              │ 2. Verified OjsOwner
         │ 0. Synthetic Human / Agent JWT                                               │    (iss, sub, act, sha256)
         │    or RFC 8693 Token Exchange                                                ▼
┌────────┴───────────┐                                                   ┌──────────────────────────────┐
│ Local Mock OIDC    │  /.well-known/openid-configuration                │  @openjobspec/sdk OJSClient  │
│ IdP (/idp/*)       │  /.well-known/jwks.json                           │  + EnqueueMiddleware         │
└────────────────────┘  /oauth/token                                     └──────────────┬───────────────┘
                                                                                        │ 3. POST /ojs/v1/jobs
                                                                                        ▼
┌────────────────────┐      SCIM 2.0 PATCH /scim/v2/Users/:id            ┌──────────────────────────────┐
│ HRIS / IdP         │ ────────────────────────────────────────────────▶ │  OJS Queue, Audit Trail &    │
│ Deprovisioning     │      POST /v1/offboarding/events                  │  Offboarding State Machine   │
└────────────────────┘                                                   └──────────────────────────────┘
```

### Key Design Properties

1. **Mandatory Human `owner` on Every Job Envelope**
   - Every enqueue request (`POST /ojs/v1/jobs` and `POST /api/v1/enqueue`) is hard-gated by `jose` OIDC JWT verification (`RS256` algorithm pinning, `iss`, `aud`, `exp`/`nbf`, non-empty `sub`).
   - Canonical owner identity is `${iss}#${sub}` (`sub` is preferred over `email` or `preferred_username` for stability across IdP renames).
   - Unauthenticated requests fail with `401 OJS_AUTH_MISSING`. Invalid/expired tokens fail with `401 OJS_AUTH_INVALID`.
   - Raw un-exchanged agent/service-account tokens fail with `403 OJS_HUMAN_OWNER_REQUIRED`.
   - Server-side middleware always overwrites `owner` from the validated JWT so clients cannot spoof ownership.

2. **RFC 8693 Token Exchange (`act` Attribution Chain)**
   - When an AI agent or automation schedules a job on behalf of a human, it exchanges the human's `subject_token` + its own `actor_token` at `POST /idp/oauth/token` with `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`.
   - The resulting JWT preserves the human's `sub` as the top-level `owner` and records the agent (and any nested delegates) in `owner.act`.

3. **Cryptographic Non-Repudiation & Immutable Audit Trail**
   - At enqueue time, the gateway records `owner.proof` containing `alg`, `kid`, `jti`, `iat`, `exp`, and `token_sha256` (SHA-256 of the validated JWT).
   - Every job preserves `scheduled_by` immutably (even after reassignment) plus an append-only audit log (`GET /ojs/v1/jobs/:id/audit`) answering *"who scheduled this job and when"* in every state, including `completed`, `cancelled`, and `discarded`.

4. **SCIM 2.0 Offboarding Lifecycle Protocol**
   - When an owner is deactivated via `PATCH /scim/v2/Users/:id` (`active: false`), `POST /scim/v2/Users/offboard`, or `POST /v1/offboarding/events`:
     1. The owner identity `${iss}#${sub}` is marked deactivated; all future enqueues under that `sub` are rejected with `403 OJS_OWNER_DEACTIVATED`.
     2. All non-terminal jobs (`scheduled`, `available`, `pending`, `active`, `retryable`) owned by that person are transitioned to `suspended_owner_offboarded`, flagged `owner_review_required: true`, and excluded from worker fetch.
     3. Jobs remain halted until an active human reviewer either reassigns them (`POST /ojs/v1/jobs/:id/reassign`) or explicitly cancels them (`POST /ojs/v1/jobs/:id/cancel`).

---

## Configuration Files

| File | Purpose |
| --- | --- |
| `mieweb.jsonc` | Points `mieweb` CLI to `https://manager.os.mieweb.org` (site `1`). |
| `wrangler.jsonc` | Declares app name `ojs` (provisions `ojs.os.mieweb.org`), entrypoint `dist/server.js`, and runtime environment variables. |
| `vendor/openjobspec-sdk-0.5.0.tgz` | Prebuilt tarball of official `@openjobspec/sdk@0.5.0` from `openjobspec/ojs-js-sdk` (Apache-2.0) for deterministic offline/LXC installs. |

### Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `8787` | HTTP listen port (`mieweb` reverse proxy routes to `$PORT`). |
| `HOST` | `0.0.0.0` | Bind address. |
| `PUBLIC_BASE_URL` | `http://127.0.0.1:${PORT}` | External base URL (e.g. `https://ojs.os.mieweb.org`). |
| `OIDC_ISSUER` | `${PUBLIC_BASE_URL}/idp` | Expected JWT `iss` claim (and mock IdP issuer). |
| `OIDC_AUDIENCE` | `${PUBLIC_BASE_URL}` | Expected JWT `aud` claim. |
| `OIDC_JWKS_URI` | `${OIDC_ISSUER}/.well-known/jwks.json` | Remote JWKS URL when using an external OIDC IdP. |
| `ENABLE_MOCK_IDP` | `true` | Enables the local mock OIDC IdP at `/idp/*`. Set `false` with an external IdP. |
| `DATA_PATH` | `./data/ojs-state.json` | Persistent JSON state file (`/mnt/data/ojs-state.json` on LXC). |

---

## API Endpoints

### Health & Discovery
- `GET /` — Service metadata and endpoint directory
- `GET /health`, `GET /ojs/v1/health` — Health check
- `GET /ojs/manifest` — OJS conformance manifest
- `GET /idp/.well-known/openid-configuration` — Mock OIDC Discovery
- `GET /idp/.well-known/jwks.json` — Mock IdP public JWKS
- `POST /idp/oauth/token` — Synthetic human/agent JWT minting & RFC 8693 token exchange

### OJS Job Protocol & Gateway
- `POST /ojs/v1/jobs` — Enqueue job (**OIDC Bearer JWT required**; native `@openjobspec/sdk` wire protocol)
- `POST /api/v1/enqueue` — Gateway wrapper using `@openjobspec/sdk` `OJSClient` + `createOidcOwnerEnqueueMiddleware` (**OIDC Bearer JWT required**)
- `GET /ojs/v1/jobs` — List jobs (filters: `?owner_sub=`, `?owner_id=`, `?state=`, `?review_required=true`)
- `GET /ojs/v1/jobs/:id` — Get job envelope
- `GET /ojs/v1/jobs/:id/audit` — Immutable audit trail
- `POST /ojs/v1/jobs/:id/reassign` — Reassign suspended job to an active human owner (**OIDC Bearer JWT required**)
- `POST /ojs/v1/jobs/:id/cancel`, `DELETE /ojs/v1/jobs/:id` — Cancel job (**OIDC Bearer JWT required**)
- `POST /ojs/v1/workers/fetch`, `/ack`, `/nack`, `/heartbeat` — OJS worker protocol

### SCIM 2.0 & Offboarding Hooks
- `PATCH /scim/v2/Users/:id` — SCIM 2.0 `PatchOp` (`active: false`)
- `POST /scim/v2/Users/offboard` — Direct SCIM offboarding trigger
- `POST /v1/offboarding/events` — Generic offboarding webhook (`identity.deactivated`)
- `GET /v1/offboarding/review-queue` — List all jobs flagged `owner_review_required: true`

---

## Local Bring-Up & E2E Verification

Requires Node.js >= 22.

```bash
npm install
npm run build
npm test
```

`npm test` starts the service locally on an ephemeral port and verifies:
1. Unauthenticated enqueue rejected (`401 OJS_AUTH_MISSING`)
2. Raw un-exchanged agent token rejected (`403 OJS_HUMAN_OWNER_REQUIRED`)
3. Synthetic human OIDC JWT -> `@openjobspec/sdk` `OJSClient.enqueue('hello.world', ...)` -> processed by built-in worker -> completed with full audit trail
4. RFC 8693 token exchange -> gateway enqueue preserves human `sub` as `owner` and agent in `owner.act`
5. SCIM 2.0 `PATCH /scim/v2/Users/:id` (`active: false`) -> flags scheduled job as `suspended_owner_offboarded` (`owner_review_required: true`), blocks new enqueues for the deactivated owner (`403 OJS_OWNER_DEACTIVATED`), and reassigns cleanly to a new active human owner while preserving original `scheduled_by`

---

## Deploying to `ojs.os.mieweb.org`

Using the MIE OpenSource Cloud CLI (`mieweb`):

```bash
npx mieweb whoami        # Verify session against https://manager.os.mieweb.org
npm run build            # Compile TypeScript -> dist/
npx mieweb deploy        # Provision/update LXC container, DNS, reverse proxy vhost, and TLS cert
npx mieweb tail -n 50 --no-follow
```

Verify the live deployment end-to-end:

```bash
npm run test:live
```

---

## Quick `curl` Walkthrough (against `https://ojs.os.mieweb.org`)

```bash
BASE=https://ojs.os.mieweb.org

# 1. Mint a synthetic human OIDC JWT
ALICE_JWT=$(curl -s -X POST "$BASE/idp/oauth/token" \
  -H "Content-Type: application/json" \
  -d '{"grant_type":"urn:ojs:params:oauth:grant-type:synthetic-human","sub":"human-alice-demo","name":"Alice Rivera"}' \
  | node -e "console.log(JSON.parse(require('fs').readFileSync(0,'utf8')).access_token)")

# 2. Enqueue a hello.world job through the OIDC-gated gateway
curl -s -X POST "$BASE/api/v1/enqueue" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $ALICE_JWT" \
  -d '{"type":"hello.world","args":[{"name":"Doug Horner"}]}' | jq .

# 3. Offboard Alice via SCIM 2.0
curl -s -X PATCH "$BASE/scim/v2/Users/human-alice-demo" \
  -H "Content-Type: application/scim+json" \
  -d '{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}' | jq .
```
