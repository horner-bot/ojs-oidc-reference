# OIDC Identity Binding for Job Ownership

- **Parent RFC**: [RFC-0015: Mandatory Human Ownership, Audit Trail, and Offboarding Lifecycle](./RFC-0015-mandatory-human-owner.md)
- **Reference Implementation Target**: Ozwell OJS Gateway & Scheduler (Node.js / TypeScript)
- **Profile Identifier**: `oidc-jwt-binding-v1`
- **Created**: 2026-12-26
- **Last Updated**: 2026-12-26

## Overview

This companion specification defines how **OpenID Connect (OIDC)** and **OAuth 2.0** serve as the cryptographic identity backbone for [RFC-0015](./RFC-0015-mandatory-human-owner.md) in the Ozwell OJS reference implementation. It specifies:

1. **Gateway OIDC token validation** (JWKS caching, rotation, claim enforcement, and algorithm pinning).
2. **Deterministic claim mapping** from validated JWTs to the RFC-0015 `owner` object, including service-account vs. human-initiated jobs.
3. **Multi-hop AI agent delegation** via OAuth 2.0 Token Exchange (**RFC 8693**) and nested `act` claims.
4. **Automated offboarding integration** via SCIM 2.0, OpenID Shared Signals / CAEP, OIDC Back-Channel Logout, and HRIS webhooks.
5. **Tamper-evident non-repudiation** (`owner_proof` profile `oidc-jwt-binding-v1`) resilient to IdP key rotation and post-hoc compromise.
6. **A concrete Node.js / TypeScript stack and middleware implementation** for `@openjobspec/sdk`.

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in [RFC 2119](https://www.ietf.org/rfc/rfc2119.txt) and [RFC 8174](https://www.ietf.org/rfc/rfc8174.txt).

---

## 1. OIDC as the Identity Provider

### 1.1 Canonical Scoped Subject (`iss` + `sub`)

Per OpenID Connect Core 1.0 §5.7, a `sub` claim is guaranteed unique **only within its issuing authorization server (`iss`)**. In multi-tenant or federated deployments (such as Ozwell serving enterprise clinics with separate Okta, Entra ID, or PingFederate tenants), two different humans in different IdPs MAY share the same `sub` value.

Therefore, the Ozwell OJS gateway MUST construct the RFC-0015 canonical owner identity from the **pair `(iss, sub)`**:

- `owner.issuer` <- JWT `iss` claim (exact string match against configured allowlist, normalized without trailing slash ambiguity).
- `owner.subject` <- JWT `sub` claim.
- Canonical index key: `ojs:owner:{percent_encoded(iss)}:{percent_encoded(sub)}`.

### 1.2 Gateway Token Validation Rules (Pre-Enqueue)

Before any `PUSH` or `CronJob` registration reaches the OJS backend, the Ozwell Gateway MUST validate the caller's Bearer JWT access token (RFC 9068) as follows:

1. **Issuer Allowlist & Discovery**: Extract `iss` from the unverified payload only to look up a **pre-configured trusted issuer entry** (NEVER dynamically fetch JWKS from an untrusted `iss` URL — SSRF / key-injection hazard). Load `jwks_uri` from the issuer's OIDC Discovery document (`{iss}/.well-known/openid-configuration`) or pinned configuration.
2. **JWKS Fetching, Caching, and Zero-Downtime Rotation**:
   - Cache remote JWKS in memory with a default TTL (RECOMMENDED: 10 minutes, honoring HTTP `Cache-Control`).
   - On signature verification with an unknown `kid`, trigger an immediate JWKS refresh subject to a per-issuer cooldown (RECOMMENDED: 30 seconds) to handle planned/emergency IdP key rotation without DoS amplification.
   - Every time a new public JWK is observed, archive `(iss, kid, jkt, jwk_public_json, first_seen_at)` in an append-only **Key Archive Store** (see Section 5.3) for long-term non-repudiation.
3. **Algorithm Pinning**: Explicitly allowlist asymmetric algorithms only: `["RS256", "PS256", "ES256", "ES384", "EdDSA"]`. Implementations MUST reject `alg: "none"` and symmetric HMAC algorithms (`HS256`/`HS384`/`HS512`).
4. **Header & Type Checks**: If the IdP emits RFC 9068 JWT access tokens, verify `typ` is `at+jwt` or `application/at+jwt` (rejecting ID tokens or logout tokens presented as access tokens).
5. **Audience (`aud`)**: MUST contain the exact Ozwell OJS resource URI (e.g., `https://ojs.ozwell.example.com`). Reject tokens minted for other APIs.
6. **Temporal Claims & Clock Skew**: Verify `exp` (not expired), `nbf` (if present, not before), and `iat` (not in the future), allowing bounded clock skew of at most **±30 seconds**.
7. **Offboarded Owner Denylist Check**: Immediately after cryptographic verification, check `(iss, sub)` against the Ozwell active-owner / offboarding denylist. If deactivated, reject immediately with RFC-0015 error `OWNER_DEACTIVATED` (HTTP 403) before touching the queue.

---

## 2. Claim Mapping to `owner`

### 2.1 Claim-to-Attribute Mapping Table

| Validated JWT Claim | RFC-0015 Envelope Field | Required? | Notes |
|---------------------|-------------------------|-----------|-------|
| `iss` | `owner.issuer` | Yes | Canonical issuer URI from allowlist |
| `sub` | `owner.subject` | Yes | Immutable subject ID of the human principal |
| *(derived)* | `owner.kind` | Yes | MUST be `"human"` |
| *(gateway clock)* | `owner.assigned_at` | System | RFC 3339 UTC timestamp |
| `act` (nested, RFC 8693) | `owner.delegation.actor_chain` | When delegated | Flattened actor hops (see Section 3) |
| `azp` / `client_id` | `owner.delegation.actor_chain[n].client_id` | When non-human client | Records OAuth client / agent app ID |
| `email`, `name`, `preferred_username` | `owner.display` | Optional (advisory) | Point-in-time snapshot ONLY; never an identity key |
| `jti`, `iat`, `kid`, `jkt` | `owner_proof.idp_assertion` | L5 / Ozwell | Cryptographic binding inputs (see Section 5) |

### 2.2 Why `(iss, sub)` Is Preferred Over `email` or `preferred_username`

Implementations MUST NOT use `email` or `preferred_username` as `owner.subject`:

- **Mutability**: Employees change legal names, departments, and email domains (e.g., corporate M&A or rebranding). Keying jobs on `email` breaks ownership queries and causes offboarding misses when the HRIS emits the updated address.
- **Recycling**: Many organizations recycle email addresses (e.g., `j.smith@clinic.org`) after an employee departs. Keying on `email` risks attributing a former employee's historical jobs to a new hire.
- **IdP Migrations**: Scoping `sub` with `iss` cleanly separates identities across an IdP migration (e.g., `https://old-idp.example.com` vs. `https://new-idp.example.com`) while allowing an explicit identity-linking table to trigger offboarding across both tuples.
- **Advisory Snapshots**: Mutable claims (`email`, `name`, `preferred_username`) MAY be copied into `owner.display` at enqueue time so dashboards and audit logs remain human-readable without relying on them for authorization or offboarding lookups.

### 2.3 Human-Initiated vs. Service-Account (`azp` / `client_id`) Jobs

OAuth 2.0 access tokens fall into three patterns at the Ozwell gateway:

1. **Direct Human Interactive Session** (Authorization Code + PKCE): `sub` is the human user; `azp` (or `client_id`) is the first-party web/CLI app. `owner` is `(iss, sub)` with no `delegation` required.
2. **Agent / Service Acting on Behalf of a Human** (RFC 8693 Token Exchange): `sub` is the human user; `act` identifies the agent/service chain; `azp`/`client_id` identifies the calling OAuth client. `owner` is `(iss, sub)` with `delegation.mechanism = "rfc8693-token-exchange"`.
3. **Pure Service Account (`client_credentials` grant)**: `sub == client_id` (or `sub` is a machine principal with no human user). Per RFC-0015 §1.3, **a service account MUST NOT be the top-level `owner`**. The Ozwell gateway MUST reject raw `client_credentials` enqueue requests with `INVALID_OWNER` UNLESS:
   - The service is registered in Ozwell's **Service Sponsor Registry** with an active designated human sponsor `(sponsor_iss, sponsor_sub)` (e.g., the engineering manager or clinical ops owner responsible for a platform-wide cache-warming or health-check job), in which case the gateway binds `owner` to the human sponsor and records the service principal in `owner.delegation` with `mechanism: "service-sponsor"`.
   - When that human sponsor is offboarded, all jobs and cron schedules sponsored by them enter `suspended` just like directly owned jobs, forcing leadership to assign a new accountable sponsor.

---

## 3. Token Exchange & Multi-Hop AI Agent Delegation (RFC 8693)

In Ozwell, AI agents and subagents routinely schedule background jobs (e.g., exporting a clinic report, sending a scheduled follow-up, running a batch ETL) on behalf of a human user. **Agents MUST NOT enqueue jobs under their own service identity.** Instead, every hop MUST perform **OAuth 2.0 Token Exchange ([RFC 8693](https://www.rfc-editor.org/rfc/rfc8693))** so that the resulting access token preserves the human's `sub` while recording each agent hop in the nested `act` (actor) claim.

### 3.1 Multi-Hop Exchange Flow

```text
Human (sub: 00u7k3x9...)
  │  User Access Token (sub=00u7k3x9...)
  ▼
Ozwell Orchestrator (client_id: ozwell-orch-prod)
  │  POST /oauth2/token (RFC 8693 Token Exchange)
  │    grant_type=urn:ietf:params:oauth:grant-type:token-exchange
  │    subject_token=<user_token>
  │    actor_token=<orchestrator_jwt>
  │    audience=https://subagent.ozwell.example.com
  ▼
Ozwell Billing Subagent (client_id: ozwell-sub-billing)
  │  POST /oauth2/token (RFC 8693 Token Exchange)
  │    subject_token=<orchestrator_exchanged_token>
  │    actor_token=<subagent_jwt>
  │    audience=https://ojs.ozwell.example.com
  │    scope=ojs:jobs:enqueue
  ▼
Ozwell OJS Gateway -> OJS Backend (PUSH)
```

### 3.2 Nested `act` Claim Example (RFC 8693 §4.1)

The final JWT presented to the Ozwell OJS Gateway carries the human in top-level `sub`, and the chain of acting agents in nested `act` objects (innermost `act` = earliest/outermost intermediary, top-level `act` = direct caller of the gateway):

```json
{
  "iss": "https://idp.ozwell.example.com",
  "sub": "00u7k3x9a2b1c4d5e6f7",
  "aud": "https://ojs.ozwell.example.com",
  "azp": "ozwell-sub-billing",
  "scope": "ojs:jobs:enqueue",
  "jti": "tok_019b5a1e-8c1d-7a2b-9f3e-4d5c6b7a8e9f",
  "iat": 1798316994,
  "exp": 1798317294,
  "act": {
    "iss": "https://idp.ozwell.example.com",
    "sub": "svc:ozwell-billing-subagent",
    "client_id": "ozwell-sub-billing",
    "act": {
      "iss": "https://idp.ozwell.example.com",
      "sub": "svc:ozwell-orchestrator",
      "client_id": "ozwell-orch-prod"
    }
  }
}
```

### 3.3 Deterministic Flattening into `owner.delegation.actor_chain`

RFC-0015 orders `owner.delegation.actor_chain` from **closest-to-human (index 0)** to **direct-caller-of-PUSH (last index)**. Because RFC 8693 nests the direct caller at the top of `act` and prior intermediaries deeper inside `act.act`, the gateway MUST walk `act` recursively and **reverse** the resulting list:

- `actor_chain[0]`: `svc:ozwell-orchestrator` (first delegate after human)
- `actor_chain[1]`: `svc:ozwell-billing-subagent` (direct caller of OJS `PUSH`)

### 3.4 Delegation Security Rules

1. **Scope Attenuation**: Each RFC 8693 exchange MUST only request scopes equal to or narrower than the `subject_token`'s scopes (never privilege escalation).
2. **Short TTL**: Exchanged agent tokens MUST be short-lived (RECOMMENDED: `exp - iat <= 300` seconds).
3. **Max Depth**: Reject tokens whose `act` chain exceeds **16 hops** (or contains cycles) with `INVALID_OWNER`.
4. **Human Subject Verification**: The IdP MUST embed a claim (e.g., `sub_type: "human"` or verified directory user claim) or distinct subject prefix so the gateway can enforce `owner.kind == "human"` and reject machine-only `sub` values.

---

## 4. Offboarding Integration

To satisfy RFC-0015 §3 automatically when an employee leaves or is deactivated, the Ozwell Offboarding Controller ingests identity lifecycle events from four standard mechanisms and translates them into idempotent RFC-0015 `OFFBOARD_OWNER` calls.

### 4.1 Supported Inbound Triggers

| Mechanism | Signal | Authoritative for Offboarding? | Handling |
|-----------|--------|--------------------------------|----------|
| **SCIM 2.0 (RFC 7644)** | `PATCH /scim/v2/Users/{id}` (`active: false`) or `DELETE /scim/v2/Users/{id}` | **Yes (Primary)** | Map SCIM `id` / `externalId` -> `(iss, sub)` via Ozwell Identity Directory table; immediately call `OFFBOARD_OWNER`. |
| **OpenID SSF / CAEP & RISC** | Signed Security Event Token (SET, RFC 8417): RISC `account-disabled`, `account-purged`; CAEP `credential-change`, `session-revoked` | **Yes (Real-time)** | Verify SET JWT signature against transmitter JWKS; for `account-disabled`/`account-purged` immediately call `OFFBOARD_OWNER`. For `session-revoked`, check policy (immediate suspend for high-security queues). |
| **OIDC Back-Channel Logout 1.0** | `POST /oidc/backchannel-logout` with signed `logout_token` | **Supplementary** | Validate `logout_token` (`events["http://schemas.openid.net/event/backchannel-logout"]`, no `nonce`). **Important**: Distinguish routine user sign-out from administrative account termination! Query IdP user status (or check `reason: "account_terminated"` / admin-revocation claim) before triggering `OFFBOARD_OWNER` so normal browser logouts do not falsely suspend cron jobs. |
| **HRIS / IdP Webhook** | Custom signed webhook (e.g., Workday, Okta System Log, Entra ID, Enterprise Health HRIS termination event) | **Yes (Primary)** | Verify HMAC/mTLS signature; map employee ID / `externalId` -> `(iss, sub)`; immediately call `OFFBOARD_OWNER`. |

### 4.2 Normalized Offboarding Trigger Event Schema (`ozwell.ojs.offboarding.v1`)

All inbound adapters normalize their payloads into a single canonical event before invoking `OFFBOARD_OWNER` (`POST /ojs/v1/owners/offboard`):

```json
{
  "schema": "urn:ozwell:ojs:offboarding:v1",
  "event_id": "evt_019b8c2a-4412-7e90-811a-99cc00112233",
  "source": "scim-2.0",
  "occurred_at": "2027-01-15T14:02:10Z",
  "received_at": "2027-01-15T14:02:11Z",
  "action": "offboard",
  "reason": "scim.user.deactivated",
  "identity": {
    "issuer": "https://idp.ozwell.example.com",
    "subject": "00u7k3x9a2b1c4d5e6f7",
    "scim_id": "2819c223-7f76-453a-919d-413861904646",
    "external_id": "emp_10492"
  },
  "raw_event_digest": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
}
```

### 4.3 Mapping `externalId` / SCIM `id` -> Owned Jobs & Cron Schedules

1. Maintain an indexed **Identity Link Table** (`(issuer, subject)` <-> `scim_id` <-> `external_id`) populated on first OIDC login and via SCIM provisioning.
2. When an offboarding event arrives with only `scim_id` or `external_id`, resolve all linked `(issuer, subject)` pairs (handling historical IdP migrations).
3. For each `(issuer, subject)`, invoke `OFFBOARD_OWNER`, which:
   - Writes `(issuer, subject)` to the **fail-closed deactivated-owner denylist** (blocking new `PUSH` and `FETCH` in O(1)).
   - Transitions all non-terminal jobs (`scheduled`, `available`, `pending`, `retryable`, `active`) to `suspended` with `hold.reason = "owner_offboarded"`.
   - Sets `enabled = false`, `next_run_at = null`, and `suspension.reason = "owner_offboarded"` on all owned `CronJob` registrations.
   - Enqueues structured review tickets onto `ojs:review:offboarding` for manager/compliance reassignment or cancellation.

---

## 5. Cryptographic Non-Repudiation (`oidc-jwt-binding-v1`)

A signed OIDC JWT proves that the IdP authenticated `(iss, sub)` at `iat`. However, storing raw JWTs in job envelopes is **both insecure and insufficient**:

- **Credential leakage**: Raw access tokens in job storage or logs can be replayed against other APIs until `exp`.
- **Key rotation & IdP compromise**: Months or years later during a HIPAA or SOX audit, the IdP's live JWKS will have rotated away the signing key — or a compromised IdP could attempt to backdate forged tokens.

### 5.1 Binding Protocol

At enqueue time, immediately after validating the caller's JWT, the Ozwell Gateway constructs RFC-0015's `owner_proof` (`profile: "oidc-jwt-binding-v1"`):

1. **Hash the raw JWT (never store it)**:
   ```text
   token_digest = "sha256:" + hex(SHA-256(utf8(raw_jwt)))
   ```
2. **Compute RFC 7638 JWK Thumbprint (`jkt`)** of the exact IdP public JWK that verified the JWT signature, and ensure that public JWK is persisted in the append-only **Key Archive Store**.
3. **Compute RFC 8785 Canonical `payload_digest`** binding the job and its human owner:
   ```text
   payload_digest = "sha256:" + hex(SHA-256(canonical_json({
     "id": job.id,
     "type": job.type,
     "queue": job.queue,
     "args": job.args,
     "owner": job.owner
   })))
   ```
4. **Sign `owner_proof` with the Gateway's HSM/KMS-backed Ed25519 (or hybrid `Ed25519+ML-DSA-65`) key**:
   ```text
   proof_input = canonical_json({
     "v": 1,
     "profile": "oidc-jwt-binding-v1",
     "bound_at": bound_at,
     "payload_digest": payload_digest,
     "idp_assertion": { issuer, jti, iat, token_digest, kid, jkt }
   })
   signature.value = base64(Sign(gateway_private_key, proof_input))
   ```
5. **Optional External Anchoring (High-Assurance / Regulated)**: Periodically anchor Merkle roots of `owner_proof` signatures and archived IdP JWKs to an append-only transparency log (e.g., Sigstore Rekor / Trillian) or an RFC 3161 Time-Stamping Authority (TSA). Even if both the IdP and gateway keys are later rotated or compromised, the transparency log inclusion proof establishes that the binding existed at `bound_at` under a key (`jkt`) that was valid at that time.

### 5.2 Offline Verification

To audit any historical job (including `completed`, `cancelled`, or `discarded` jobs):

1. Recompute `payload_digest` from the stored envelope and verify equality with `owner_proof.payload_digest`.
2. Verify `owner_proof.signature` against the gateway's archived public key (`signature.key_id`).
3. Verify `owner_proof.idp_assertion.jkt` exists in the immutable Key Archive Store as valid for `owner.issuer` at `idp_assertion.iat`.
4. If `ext_attest` is present (L5 Verifiable), run `VERIFY` (`ojs-attest.md` §5) to confirm `ext_attest.input_digest` commits to `owner` and `owner_proof`.

---

## 6. Concrete Stack Recommendation for Ozwell (Node.js / TypeScript)

### 6.1 SDK & Package Ecosystem Status

OJS specifies the official TypeScript SDK package name `@openjobspec/sdk` (`spec/ojs-sdk-guidelines.md` §15.2, exporting `OjsClient`, `OjsWorker`, `Job`, and enqueue middleware per `spec/ojs-middleware.md` §3.3), developed in `openjobspec/ojs-js-sdk` (not yet published to the public npm registry as of December 2026; Ozwell can target the local/workspace build or conformant wrapper of `@openjobspec/sdk`).

### 6.2 Recommended OIDC Libraries

| Library | Role in Ozwell | Why Chosen |
|---------|----------------|------------|
| **`jose` (v5/v6)** | JWT verification, `createRemoteJWKSet` (caching + `kid`-miss cooldown), RFC 7638 `calculateJwkThumbprint`, Ed25519 signing | Zero dependencies, WebCrypto / Node native, strict `alg` allowlisting, first-class TypeScript types, actively maintained by OIDC/OAuth spec author Filip Skokan. |
| **`openid-client` (v6)** | OIDC Discovery & RFC 8693 Token Exchange calls in Ozwell orchestrator/subagents | Same maintainer as `jose`, standards-compliant OAuth 2.0 / OIDC client with built-in discovery and token exchange support. |
| **`canonicalize`** | RFC 8785 JSON Canonicalization Scheme (JCS) | Lightweight, deterministic JCS matching `ojs-attest.md` §4.5.2. |
| *(Not recommended)* `passport` / `passport-openidconnect` | — | Session/cookie-oriented, Express-coupled, poor ergonomics for stateless RFC 9068 `at+jwt` validation, multi-issuer JWKS caching, and RFC 8693 `act` chains. |

### 6.3 Defense-in-Depth Validation Architecture

```text
Client / AI Agent (Bearer JWT with optional RFC 8693 act chain)
  │
  ▼
[1. Ozwell API Gateway / Edge]
  • Verifies JWT via jose (iss allowlist, aud, exp/nbf, alg pinning, JWKS cache)
  • Checks offboarded-owner denylist (fail-closed -> 403 OWNER_DEACTIVATED)
  • Flattens RFC 8693 act -> owner.delegation.actor_chain
  • Signs owner_proof (Ed25519 + RFC 8785 JCS + archived IdP jkt)
  │
  ▼
[2. @openjobspec/sdk EnqueueMiddleware (per-service defense-in-depth)]
  • Injects validated owner + owner_proof onto every Job envelope
  • Rejects any internal call attempting to enqueue without a verified human owner
  │
  ▼
[3. OJS Backend / Scheduler]
  • Enforces RFC-0015 schema + strict owner check + deactivated-owner guard
  • Atomically persists owner, owner_proof, and ownership_history[0]
  • Handles OFFBOARD_OWNER / REASSIGN_OWNER and CronJob suspension
```

Validating at the **API Gateway** centralizes JWKS caching, IdP key archiving, and HSM/KMS signing of `owner_proof`; enforcing `owner` + `owner_proof` again in **`@openjobspec/sdk` EnqueueMiddleware** and the **OJS Backend** ensures no internal service can accidentally enqueue unattributed jobs.

### 6.4 Reference TypeScript Implementation

#### A. `OidcOwnerValidator` (`jose` + RFC 8693 + `owner_proof`)

```typescript
import { createHash, sign as cryptoSign, KeyObject } from "node:crypto";
import {
  createRemoteJWKSet,
  jwtVerify,
  calculateJwkThumbprint,
  type JWTPayload,
  type JWK,
} from "jose";
import canonicalize from "canonicalize";

export interface OjsActor {
  kind: "service" | "agent" | "cron" | "workflow";
  issuer: string;
  subject: string;
  client_id?: string;
}

export interface OjsOwner {
  kind: "human";
  issuer: string;
  subject: string;
  assigned_at?: string;
  delegation?: {
    mechanism: "rfc8693-token-exchange" | "cron-inheritance" | "service-sponsor" | "workflow-inheritance";
    actor_chain: OjsActor[];
  };
  display?: { name?: string; email?: string; preferred_username?: string };
}

export interface OjsOwnerProof {
  v: 1;
  profile: "oidc-jwt-binding-v1";
  bound_at: string;
  payload_digest: string;
  idp_assertion: {
    issuer: string;
    jti: string;
    iat: string;
    token_digest: string;
    kid: string;
    jkt: string;
  };
  signature: { alg: "ed25519"; key_id: string; value: string };
}

export interface TrustedIssuerConfig {
  issuer: string;
  jwksUri: string;
}

const ALLOWED_ALGS = ["RS256", "PS256", "ES256", "ES384", "EdDSA"] as const;
const MAX_ACTOR_HOPS = 16;

function sha256Prefixed(input: string): string {
  return `sha256:${createHash("sha256").update(input, "utf8").digest("hex")}`;
}

function jcs(value: unknown): string {
  const out = canonicalize(value);
  if (out === undefined) throw new Error("Failed to canonicalize JSON per RFC 8785");
  return out;
}

interface Rfc8693Act {
  iss?: string;
  sub: string;
  client_id?: string;
  azp?: string;
  act?: Rfc8693Act;
}

function flattenActChain(act: Rfc8693Act | undefined, defaultIss: string): OjsActor[] {
  const hops: OjsActor[] = [];
  const seen = new Set<string>();
  let cur: Rfc8693Act | undefined = act;
  while (cur) {
    if (hops.length >= MAX_ACTOR_HOPS) {
      throw Object.assign(new Error("Delegation actor_chain exceeds max depth"), { code: "INVALID_OWNER" });
    }
    const iss = cur.iss ?? defaultIss;
    const key = `${iss}|${cur.sub}`;
    if (seen.has(key)) {
      throw Object.assign(new Error("Cycle detected in RFC 8693 act claim"), { code: "INVALID_OWNER" });
    }
    seen.add(key);
    hops.push({
      kind: "agent",
      issuer: iss,
      subject: cur.sub,
      client_id: cur.client_id ?? cur.azp,
    });
    cur = cur.act;
  }
  return hops.reverse(); // closest-to-human first, direct-caller last
}

export class OidcOwnerValidator {
  private readonly jwksByIssuer = new Map<string, ReturnType<typeof createRemoteJWKSet>>();

  constructor(
    private readonly issuers: Map<string, TrustedIssuerConfig>,
    private readonly audience: string,
    private readonly gatewayKeyId: string,
    private readonly gatewayPrivateKey: KeyObject,
    private readonly isOwnerDeactivated: (iss: string, sub: string) => Promise<boolean>,
    private readonly archiveIdpKey: (iss: string, kid: string, jkt: string, jwk: JWK) => Promise<void>,
  ) {
    for (const [iss, cfg] of issuers) {
      this.jwksByIssuer.set(
        iss,
        createRemoteJWKSet(new URL(cfg.jwksUri), {
          cacheMaxAge: 10 * 60_000,
          cooldownDuration: 30_000,
        }),
      );
    }
  }

  async verifyAndExtractOwner(rawJwt: string): Promise<{
    owner: OjsOwner;
    idpAssertion: OjsOwnerProof["idp_assertion"];
  }> {
    const parts = rawJwt.split(".");
    if (parts.length !== 3) {
      throw Object.assign(new Error("Malformed JWT"), { code: "UNAUTHENTICATED" });
    }
    const unverifiedPayload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8")) as JWTPayload;
    const iss = unverifiedPayload.iss;
    if (!iss || !this.issuers.has(iss)) {
      throw Object.assign(new Error(`Untrusted OIDC issuer: ${iss ?? "missing"}`), { code: "UNAUTHENTICATED" });
    }

    const jwks = this.jwksByIssuer.get(iss)!;
    let matchedJwk: JWK | undefined;
    const { payload, protectedHeader } = await jwtVerify(
      rawJwt,
      async (header, token) => {
        const key = await jwks(header, token);
        // Export public JWK for RFC 7638 thumbprint + key archive
        if (key && typeof key === "object" && "export" in key) {
          matchedJwk = (key as KeyObject).export({ format: "jwk" }) as JWK;
        }
        return key;
      },
      {
        issuer: iss,
        audience: this.audience,
        algorithms: [...ALLOWED_ALGS],
        clockTolerance: 30,
      },
    );

    if (!payload.sub || payload.sub === payload.client_id) {
      throw Object.assign(new Error("Token subject must be a human principal, not a service account"), {
        code: "INVALID_OWNER",
      });
    }

    if (await this.isOwnerDeactivated(iss, payload.sub)) {
      throw Object.assign(new Error("Owner identity is deactivated/offboarded"), {
        code: "OWNER_DEACTIVATED",
      });
    }

    const actorChain = flattenActChain(payload.act as Rfc8693Act | undefined, iss);
    const owner: OjsOwner = {
      kind: "human",
      issuer: iss,
      subject: payload.sub,
      ...(actorChain.length > 0
        ? { delegation: { mechanism: "rfc8693-token-exchange", actor_chain: actorChain } }
        : {}),
      display: {
        ...(typeof payload.name === "string" ? { name: payload.name } : {}),
        ...(typeof payload.email === "string" ? { email: payload.email } : {}),
        ...(typeof payload.preferred_username === "string" ? { preferred_username: payload.preferred_username } : {}),
      },
    };

    const kid = protectedHeader.kid ?? "unknown";
    const jkt = matchedJwk ? await calculateJwkThumbprint(matchedJwk, "sha256") : "unavailable";
    if (matchedJwk) {
      await this.archiveIdpKey(iss, kid, jkt, matchedJwk);
    }

    return {
      owner,
      idpAssertion: {
        issuer: iss,
        jti: String(payload.jti ?? sha256Prefixed(rawJwt).slice(7, 31)),
        iat: new Date((payload.iat ?? Math.floor(Date.now() / 1000)) * 1000).toISOString(),
        token_digest: sha256Prefixed(rawJwt),
        kid,
        jkt,
      },
    };
  }

  signOwnerProof(
    job: { id: string; type: string; queue: string; args: unknown[]; owner: OjsOwner },
    idpAssertion: OjsOwnerProof["idp_assertion"],
  ): OjsOwnerProof {
    const bound_at = new Date().toISOString();
    const payload_digest = sha256Prefixed(
      jcs({ id: job.id, type: job.type, queue: job.queue, args: job.args, owner: job.owner }),
    );
    const signBody = jcs({
      v: 1,
      profile: "oidc-jwt-binding-v1",
      bound_at,
      payload_digest,
      idp_assertion: idpAssertion,
    });
    const sig = cryptoSign(null, Buffer.from(signBody, "utf8"), this.gatewayPrivateKey).toString("base64");
    return {
      v: 1,
      profile: "oidc-jwt-binding-v1",
      bound_at,
      payload_digest,
      idp_assertion: idpAssertion,
      signature: { alg: "ed25519", key_id: this.gatewayKeyId, value: sig },
    };
  }
}
```

#### B. `@openjobspec/sdk` EnqueueMiddleware Integration

Following the `EnqueueMiddleware` contract in `spec/ojs-middleware.md` §3.3 and `spec/ojs-sdk-guidelines.md` §15.2:

```typescript
import { AsyncLocalStorage } from "node:async_hooks";
import { OjsClient, type Job } from "@openjobspec/sdk";
import { OidcOwnerValidator, type OjsOwner, type OjsOwnerProof } from "./oidc-owner-validator.js";

export interface VerifiedCallerContext {
  owner: OjsOwner;
  idpAssertion: OjsOwnerProof["idp_assertion"];
}

export const callerContext = new AsyncLocalStorage<VerifiedCallerContext>();

export function createOidcOwnerEnqueueMiddleware(validator: OidcOwnerValidator) {
  return {
    async call(job: Job & { owner?: OjsOwner; owner_proof?: OjsOwnerProof }, next: (j: Job) => Promise<Job | null>) {
      const ctx = callerContext.getStore();
      if (!ctx) {
        throw Object.assign(
          new Error("Cannot enqueue OJS job without a verified OIDC human owner context"),
          { code: "OWNER_REQUIRED" },
        );
      }

      // Prevent callers from spoofing a different owner than the authenticated JWT
      if (
        job.owner &&
        (job.owner.issuer !== ctx.owner.issuer || job.owner.subject !== ctx.owner.subject)
      ) {
        throw Object.assign(
          new Error("Job owner does not match authenticated OIDC principal"),
          { code: "PERMISSION_DENIED" },
        );
      }

      job.owner = ctx.owner;
      job.owner_proof = validator.signOwnerProof(
        { id: job.id, type: job.type, queue: job.queue, args: job.args, owner: ctx.owner },
        ctx.idpAssertion,
      );

      return next(job);
    },
  };
}

// Example wiring with OjsClient:
// const client = new OjsClient({ backendUrl: process.env.OJS_BACKEND_URL! });
// client.enqueueMiddleware.use(createOidcOwnerEnqueueMiddleware(validator));
```

#### C. SCIM 2.0 Offboarding Webhook Handler -> `OFFBOARD_OWNER`

```typescript
export async function handleScimUserDeactivation(
  scimUserId: string,
  externalId: string | undefined,
  rawBody: string,
  resolveLinkedOwners: (scimId: string, extId?: string) => Promise<Array<{ issuer: string; subject: string }>>,
  ojsAdminUrl: string,
  adminBearerToken: string,
): Promise<void> {
  const owners = await resolveLinkedOwners(scimUserId, externalId);
  const eventId = `evt_${crypto.randomUUID()}`;
  const effectiveAt = new Date().toISOString();

  for (const { issuer, subject } of owners) {
    const res = await fetch(`${ojsAdminUrl}/ojs/v1/owners/offboard`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminBearerToken}`,
      },
      body: JSON.stringify({
        issuer,
        subject,
        event_id: eventId,
        reason: "scim.user.deactivated",
        effective_at: effectiveAt,
      }),
    });
    if (!res.ok) {
      throw new Error(`OFFBOARD_OWNER failed for ${issuer}|${subject}: HTTP ${res.status}`);
    }
  }
}
```
