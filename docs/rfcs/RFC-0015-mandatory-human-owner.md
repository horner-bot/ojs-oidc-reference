# RFC-0015: Mandatory Human Ownership, Audit Trail, and Offboarding Lifecycle

- **Stage**: 1 (Proposal)
- **Champion**: Doug Horner (@horner)
- **Created**: 2026-12-26
- **Last Updated**: 2026-12-26
- **Target Spec Version**: 1.1.0 (phased strict enforcement in 2.0.0)
- **Affected Specifications**: `ojs-core.md`, `ojs-cron.md`, `ojs-security.md`, `ojs-attest.md`, `ojs-errors.md`, `ojs-events.md`, `ojs-conformance.md`
- **Companion Profile**: [OIDC Identity Binding for Job Ownership](./RFC-0015-oidc-identity-binding.md)

## Summary

This RFC proposes elevating human ownership from an optional, unenforced `meta.user_id` convention to a **mandatory top-level `owner` attribute** on every OJS job envelope and every `CronJob` registration. Every job MUST be bound to an accountable individual human principal — explicitly distinct from both runtime worker/prover identities in `ext_attest` and non-human service accounts or AI agents (which are recorded as delegates in an attribution chain). To make ownership operationally enforceable, this RFC also defines: (1) an immutable, queryable ownership audit trail preserved across all job states including terminal states; (2) a fail-closed **offboarding protocol** with explicit state-machine transitions (introducing a 9th non-terminal `suspended` state) that automatically flags, halts, and queues for review all jobs and cron schedules owned by a terminated or deactivated human; (3) a layered **non-repudiation** model combining structural ownership in `ojs-core` with cryptographic `owner_proof` verification and `ext_attest` chaining; and (4) a non-breaking three-phase migration path from `meta.user_id`.

## Motivation

Today, OJS Core (`spec/ojs-core.md` §5.2) treats human attribution as an optional, free-form hint inside `meta`:

- `meta.user_id` is listed only as a "well-known meta key (RECOMMENDED but not required)".
- `spec/ojs-core.md` §5.2 explicitly mandates that *"Implementations MUST NOT require specific keys"* in `meta`.
- `spec/ojs-cron.md` §2.2 defines no owner field at all on `CronJob` registrations.
- `spec/ojs-security.md` §11.1 requires audit logging for cancellation, purge, and bulk delete, but does not require recording who created or scheduled a job, nor does it link job custody to workforce identity lifecycle events.
- `spec/ojs-attest.md` (`RFC-0010`) proves *where and how* a job executed (runtime enclave, worker `prover` identity, input/output digests), but does not prove *which human authorized* the job to run.

This creates four critical gaps in production and regulated deployments:

1. **Unattributed automated execution**: Background jobs and AI-agent-scheduled tasks routinely execute with no verifiable link to an accountable human. When a job exports sensitive records, triggers a financial payout, or mutates clinical data, operators cannot reliably answer *"who authorized this job and when?"*
2. **Orphaned jobs after employee offboarding**: When an employee is terminated, changes roles, or has their identity deactivated in an HRIS or Identity Provider (IdP), their interactive sessions are revoked — yet their queued, scheduled, retryable, and recurring `CronJob` workloads continue executing indefinitely under ambient service credentials.
3. **Conflation of runtime identity with human accountability**: Attesting that `worker-enclave-07` ran `report.export` (`ext_attest.jurisdiction.prover`) does not establish human accountability. Similarly, attributing a job to `svc-billing-bot` or an AI orchestrator obscures the human sponsor responsible for that automation.
4. **No standard review-and-reassignment lifecycle**: Without a spec-defined state for suspended ownership, operators resort to ad-hoc queue pausing or destructive bulk cancellation, risking either silent compliance violations (jobs keep running) or data loss (legitimate recurring jobs are permanently destroyed instead of reassigned).

### Why This Matters for Regulated Domains

In regulated industries, unattributed automated actions and orphaned post-termination jobs are not merely operational debt — they are direct compliance failures:

- **Healthcare (HIPAA Security Rule, 45 CFR Part 164)**:
  - **Unique User Identification (§164.312(a)(2)(i))**: Covered entities and business associates must assign a unique name and/or number for identifying and tracking user identity. Optional `meta.user_id` or shared service-account attribution fails unique user accountability for jobs that read, transform, or transmit ePHI.
  - **Audit Controls (§164.312(b))**: Systems containing ePHI must implement hardware, software, and procedural mechanisms that record and examine activity. Answering *"which human scheduled this ePHI export, under what delegation chain, and when?"* must remain possible for completed, cancelled, and discarded jobs throughout the 6-year retention window (§164.316(b)(2)(i)).
  - **Workforce Security — Termination Procedures (§164.308(a)(3)(ii)(C))**: Organizations must implement procedures for terminating access to ePHI when employment ends. A departed analyst's nightly HL7/FHIR sync or ePHI report `CronJob` continuing to run after HR termination is an active unauthorized-access violation.
- **Life Sciences & Clinical Automation (FDA 21 CFR Part 11)**:
  - **Audit Trails (§11.10(e))** and **Signature/Record Linking (§11.50, §11.70)**: Automated electronic records and lab/clinical workflow triggers require time-stamped, immutable attribution linking actions to specific, non-repudiable individuals.
- **Finance (SOX Section 404, PCI-DSS v4.0, GLBA)**:
  - **SOX IT General Controls (ITGCs)**: User access revocation and segregation of duties (SoD) controls are routinely audited. Orphaned recurring reconciliation, ledger-posting, or disbursement jobs continuing to execute under a terminated employee's authority constitute a material audit deficiency.
  - **PCI-DSS v4.0**: Requirement 8.2.1 mandates unique IDs for all users; Requirement 8.2.6 mandates immediately revoking access for terminated users; Requirement 10.2 mandates audit logs linking all system actions to an individual user.

## Prior Art

No mainstream background-job specification enforces mandatory human ownership or offboarding-aware job suspension at the envelope level:

- **Sidekiq / Faktory**: Offer unstructured `custom` / job hash fields; no concept of human owner, delegation chain, or offboarding lifecycle.
- **BullMQ / Celery / Asynq**: Provide arbitrary metadata or headers (`headers`, `opts`); attribution is entirely application-defined and lost across retries or dead-letter queues unless manually preserved.
- **Oban / River**: Store jobs in PostgreSQL with rich state machines (from which OJS derived its 8-state model), and allow custom `meta` JSONB columns, but neither mandates an owner attribute nor defines identity-revocation transitions.
- **Temporal**: Records workflow history and supports interceptor-injected headers and authz plugins, but treats caller identity as an application concern rather than a mandatory protocol-level human owner with an offboarding state machine.
- **GitHub Actions / AWS Step Functions / Kubernetes CronJobs**: Bind execution to IAM roles or service accounts; when a human leaves an organization, scheduled workflows tied to repository tokens or service roles routinely continue running until manually audited.
- **Sigstore / in-toto / OJS `ext_attest`**: Provide strong cryptographic provenance for artifacts and compute runtimes, demonstrating the value of RFC 8785 canonical JSON digests and verifiable receipts — a pattern this RFC extends to human enqueue attribution.

## Notational Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in [RFC 2119](https://www.ietf.org/rfc/rfc2119.txt) and [RFC 8174](https://www.ietf.org/rfc/rfc8174.txt).

## Detailed Design

### 1. Required Top-Level `owner` Attribute

This RFC promotes ownership to a **Required Attribute** in `ojs-core.md` §5.1 (alongside `specversion`, `id`, `type`, `queue`, and `args`).

#### 1.1 Envelope Schema

Every conforming job envelope MUST contain a top-level `owner` JSON object:

```json
{
  "owner": {
    "kind": "human",
    "issuer": "https://idp.example.com",
    "subject": "00u7k3x9a2b1c4d5e6f7",
    "assigned_at": "2026-12-26T20:30:00Z",
    "delegation": {
      "mechanism": "rfc8693-token-exchange",
      "actor_chain": [
        {
          "kind": "agent",
          "issuer": "https://idp.example.com",
          "subject": "svc:ozwell-orchestrator",
          "client_id": "ozwell-orch-prod"
        },
        {
          "kind": "agent",
          "issuer": "https://idp.example.com",
          "subject": "svc:ozwell-billing-subagent",
          "client_id": "ozwell-sub-billing"
        }
      ]
    },
    "display": {
      "name": "Doug Horner",
      "email": "d.horner@example.com"
    }
  }
}
```

#### 1.2 Field Definitions

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `kind` | string | Yes | MUST be `"human"`. Identifies that the accountable owner is an individual natural person. |
| `issuer` | string | Yes | Canonical URI identifying the Identity Provider or authority namespace that issued `subject` (e.g., OIDC `iss` claim). MUST be a non-empty valid URI without fragment. |
| `subject` | string | Yes | Immutable, unique identifier for the human individual within `issuer` (e.g., OIDC `sub` claim, SCIM user ID). MUST be a non-empty string, max 255 characters. |
| `assigned_at` | string | System-managed | ISO 8601 / RFC 3339 timestamp with timezone indicating when this owner was bound to the job. Set by the backend on `PUSH` and updated on `REASSIGN_OWNER`. |
| `delegation` | object | No (REQUIRED when enqueued via non-human actor) | Attribution chain when an automated system, service account, AI agent, or cron scheduler enqueues on behalf of the human owner. |
| `delegation.mechanism` | string | Yes (if `delegation` present) | How authority was delegated. Well-known values: `"rfc8693-token-exchange"`, `"cron-inheritance"`, `"service-sponsor"`, `"workflow-inheritance"`. |
| `delegation.actor_chain` | array | Yes (if `delegation` present) | Ordered array of non-human intermediaries from outermost (closest to the human) to innermost (direct caller of `PUSH`). MUST contain at least 1 entry. Max 16 hops. |
| `delegation.actor_chain[].kind` | string | Yes | One of `"service"`, `"agent"`, `"cron"`, `"workflow"`. |
| `delegation.actor_chain[].issuer` | string | Yes | Authority URI for the intermediary's identity. |
| `delegation.actor_chain[].subject` | string | Yes | Unique identifier for the intermediary (e.g., service principal, agent ID, or `cron:{cron_name}`). |
| `delegation.actor_chain[].client_id` | string | No | OAuth 2.0 `client_id` / `azp` of the intermediary, if applicable. |
| `display` | object | No | Non-canonical, enqueue-time snapshot of human-readable labels (`name`, `email`, `preferred_username`). MUST NOT be used as an identity key. |

#### 1.3 Canonical Owner Key & Normative Rules

1. **Scoped Identity Tuple**: The canonical identity of an owner MUST be the ordered pair `(owner.issuer, owner.subject)`. Implementations MUST NOT match owners on `subject` alone across different issuers, and MUST NOT match owners on mutable `display` fields (`email`, `name`). When a single-string representation is needed (e.g., index keys, metrics, or event filters), implementations SHOULD use the canonical form `ojs:owner:{percent_encoded(issuer)}:{percent_encoded(subject)}`.
2. **Human Accountability Mandate**: `owner.kind` MUST be `"human"`. Backends MUST reject (`INVALID_OWNER`) any `PUSH` whose `owner` names a service account, machine principal, or AI agent as the top-level owner.
3. **Automated, Agent, and Cron Jobs**:
   - When an AI agent, microservice, or workflow engine enqueues a job on behalf of a human, `owner.issuer` and `owner.subject` MUST identify the accountable human principal (or, for background platform automation, the designated human sponsor), and the intermediary chain MUST be recorded in `owner.delegation.actor_chain`.
   - For `ojs-cron.md` registrations, `CronJob` (§2.2) MUST include a required `owner` object with the same schema. Every job triggered by a `CronJob` MUST inherit the `CronJob`'s `owner` and append `{ "kind": "cron", "issuer": "<scheduler-uri>", "subject": "cron:<cron_name>" }` to `owner.delegation.actor_chain` with `delegation.mechanism = "cron-inheritance"`.
4. **Separation from `ext_attest` Prover Identity**: `owner` and `ext_attest.jurisdiction.prover` (`ojs-attest.md` §4.3) are strictly orthogonal:
   - `owner` identifies the **human who authorized/scheduled the job** (set at enqueue time, mutated only via audited `REASSIGN_OWNER`).
   - `ext_attest.jurisdiction.prover` identifies the **worker/enclave runtime that executed the job** (set at execution time).
   - Implementations MUST NOT populate `owner` from worker credentials or `ext_attest.jurisdiction.prover`.
5. **Backend Authority**: If the transport layer authenticates a human caller (e.g., via OIDC JWT per the [companion OIDC profile](./RFC-0015-oidc-identity-binding.md)), the backend or trusted gateway MUST verify that `owner.(issuer, subject)` matches the authenticated principal (or an authorized delegation thereof) and MUST reject mismatched client-asserted `owner` values with `PERMISSION_DENIED`.

---

### 2. Ownership Audit Trail

Any conforming implementation MUST be able to answer **"who scheduled this job, under what delegation chain, when, and who has owned it over its lifetime"** for any job in **any state**, including `completed`, `cancelled`, and `discarded`.

#### 2.1 System-Managed `ownership_history` Attribute

This RFC adds a system-managed attribute `ownership_history` to `ojs-core.md` §5.3. Clients MUST NOT set this attribute; implementations MUST ignore client-supplied values on `PUSH`.

`ownership_history` is an append-only array of custody records:

```json
{
  "ownership_history": [
    {
      "event": "created",
      "timestamp": "2026-12-26T20:30:00Z",
      "owner": {
        "kind": "human",
        "issuer": "https://idp.example.com",
        "subject": "00u7k3x9a2b1c4d5e6f7"
      },
      "delegation": {
        "mechanism": "rfc8693-token-exchange",
        "actor_chain": [
          { "kind": "agent", "issuer": "https://idp.example.com", "subject": "svc:ozwell-orchestrator" }
        ]
      },
      "actor": {
        "issuer": "https://idp.example.com",
        "subject": "00u7k3x9a2b1c4d5e6f7"
      },
      "proof_digest": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    },
    {
      "event": "suspended",
      "timestamp": "2027-01-15T14:02:11Z",
      "reason": "owner_offboarded",
      "trigger_event_id": "evt_019b8c2a-4412-7e90-811a-99cc00112233",
      "prior_state": "scheduled",
      "actor": {
        "issuer": "https://ojs.example.com",
        "subject": "system:offboarding-controller"
      }
    },
    {
      "event": "reassigned",
      "timestamp": "2027-01-15T16:45:00Z",
      "previous_owner": {
        "kind": "human",
        "issuer": "https://idp.example.com",
        "subject": "00u7k3x9a2b1c4d5e6f7"
      },
      "owner": {
        "kind": "human",
        "issuer": "https://idp.example.com",
        "subject": "00u9m1z4k8j7h6g5f4e3"
      },
      "actor": {
        "issuer": "https://idp.example.com",
        "subject": "00u1admin000000000001"
      },
      "reason": "Offboarding review ticket SEC-4821: transferred to Clinical Ops Lead"
    }
  ]
}
```

#### 2.2 Audit Trail Normative Requirements

1. **Initial Record Immutability**: `ownership_history[0]` (with `event: "created"`) MUST be written atomically with job creation (`PUSH`) and MUST NEVER be modified or deleted while the job record exists.
2. **Append-Only Custody**: Every ownership-relevant transition (`created`, `suspended`, `reassigned`, `cancelled_on_offboarding`, `completed_under_offboarding_flag`) MUST append a new entry to `ownership_history` atomically with the state change.
3. **Queryability Across All States**:
   - `INFO` (`ojs-core.md` §7.7) MUST return `owner` and `ownership_history` for jobs in every state, including `completed`, `cancelled`, and `discarded`.
   - Implementations MUST support querying jobs and `CronJob` registrations by `(owner.issuer, owner.subject)` (e.g., `GET /ojs/v1/jobs?owner_issuer=...&owner_subject=...&state=...`).
4. **Retention & Payload Separation**: Even when an implementation purges or redacts sensitive job `args` or `result` after completion (e.g., for data minimization), it MUST retain the minimal audit stub (`id`, `type`, `queue`, `state`, `created_at`, `completed_at`, `owner`, `ownership_history`, and `owner_proof` if present) for the configured audit retention period. For regulated deployments, retention SHOULD be at least 6 years (HIPAA) or 7 years (SOX).
5. **Security Audit Log Alignment**: Extending `ojs-security.md` §11.1, implementations MUST emit structured audit log entries (matching §11.2 format) for:
   - `job.enqueued` (including `owner.(issuer, subject)` and `delegation.actor_chain`)
   - `owner.offboarded` (with counts of jobs and cron schedules suspended)
   - `job.owner_suspended`
   - `job.owner_reassigned` (recording `previous_owner`, new `owner`, reviewing `actor`, and `reason`)
   - `cron.owner_suspended` and `cron.owner_reassigned`

---

### 3. Offboarding Protocol & State-Machine Transitions

When a human owner's identity is deactivated or terminated (via HRIS termination event, IdP account deprovisioning, SCIM `active: false`/`DELETE`, or security revocation), all non-terminal jobs and recurring `CronJob` registrations owned by `(issuer, subject)` MUST be automatically flagged, halted from further execution, and queued for human review.

#### 3.1 Why a Dedicated 9th State (`suspended`)

OJS Core (`ojs-core.md` §6.1, `adrs/002-eight-state-lifecycle.md`) currently defines 8 states. Reusing `pending` for offboarded jobs was evaluated and **rejected** because:

1. `pending` is already used for normal staged activation (and described in `ADR-002` as fetch-to-execute staging), meaning ordinary application code calling `ACTIVATE` could accidentally resume a terminated employee's job.
2. Dashboards, alerts, and compliance auditors MUST be able to distinguish normal staged jobs from compliance-halted orphaned jobs without inspecting opaque metadata.

Therefore, this RFC introduces a **9th non-terminal state: `suspended`** — representing a job whose execution is halted pending administrative review and resolution (with `hold.reason = "owner_offboarded"` as the primary normative reason).

#### 3.2 System-Managed `hold` Attribute

When a job enters `suspended`, the implementation MUST set a system-managed `hold` object on the envelope:

```json
{
  "hold": {
    "reason": "owner_offboarded",
    "flagged_at": "2027-01-15T14:02:11Z",
    "trigger_event_id": "evt_019b8c2a-4412-7e90-811a-99cc00112233",
    "prior_state": "scheduled",
    "review_queue": "ojs:review:offboarding",
    "offboarded_owner": {
      "issuer": "https://idp.example.com",
      "subject": "00u7k3x9a2b1c4d5e6f7"
    }
  }
}
```

When the job exits `suspended` via `REASSIGN_OWNER`, `hold` MUST be cleared (while the suspension and reassignment remain permanently recorded in `ownership_history`).

#### 3.3 Updated State Diagram

```text
  scheduled ──┐
  available ──┼──(OFFBOARD_OWNER)──► ┌─────────────┐ ──(REASSIGN_OWNER + resume)──► prior_state*
  pending   ──┤                      │  suspended  │ ──(CANCEL)───────────────────► cancelled
  retryable ──┤                      │  (review    │ ──(expires_at passed)────────► discarded
  active    ──┘ (abort/fail-closed)  │   queue)    │
                                     └─────────────┘
  * prior_state in {scheduled, available, pending, retryable};
    if prior_state == active, resumes to available (or scheduled if scheduled_at > now).
```

#### 3.4 Normative State Transition Table (Additions to `ojs-core.md` §6.3)

| From State | Event / Operation | To State | Side Effects | Condition |
|------------|-------------------|----------|--------------|-----------|
| `scheduled` | `OFFBOARD_OWNER` | `suspended` | Set `hold`, append `ownership_history`, enqueue review item, halt schedule timer | `job.owner == target` |
| `available` | `OFFBOARD_OWNER` | `suspended` | Atomically remove from worker queue, set `hold`, append `ownership_history`, enqueue review item | `job.owner == target` |
| `pending` | `OFFBOARD_OWNER` | `suspended` | Set `hold`, append `ownership_history`, block `ACTIVATE`, enqueue review item | `job.owner == target` |
| `retryable` | `OFFBOARD_OWNER` | `suspended` | Cancel retry backoff timer, set `hold`, append `ownership_history`, enqueue review item | `job.owner == target` |
| `active` | `OFFBOARD_OWNER` | `suspended` | Set `hold`, signal worker abort via `BEAT` / out-of-band, append `ownership_history`, enqueue review item | `job.owner == target` and queue policy is `abort_immediately` (default) |
| `suspended` | `REASSIGN_OWNER` | `prior_state` (or `available` if `prior_state == "active"`) | Update `owner` & `assigned_at`, clear `hold`, append `ownership_history` | New owner is active human; `resume == true`; `expires_at` not elapsed |
| `suspended` | `REASSIGN_OWNER` (no resume) | `suspended` | Update `owner` & `assigned_at`, keep `hold` with `reason: "manual_hold"`, append `ownership_history` | New owner is active human; `resume == false` |
| `suspended` | `REASSIGN_OWNER` (expired) | `discarded` | Update `owner`, set `completed_at`, append `ownership_history` | `expires_at` has passed while suspended |
| `suspended` | `CANCEL` | `cancelled` | Set `cancelled_at`, clear `hold`, append `ownership_history` | Reviewer or admin cancels orphaned job |

**Explicitly Invalid Transitions (MUST be rejected with `INVALID_STATE_TRANSITION` or `OWNER_SUSPENDED`):**

- `suspended` -> `active` (workers MUST NOT fetch suspended jobs)
- `suspended` -> `available` via `ACTIVATE` or timer (MUST go through `REASSIGN_OWNER`)
- `completed` / `cancelled` / `discarded` -> `suspended` (terminal states MUST remain terminal)

#### 3.5 Edge Cases & Fail-Closed Invariants

1. **In-Flight (`active`) Jobs**:
   - Default policy MUST be **`abort_immediately`** (fail-closed): the backend transitions the job to `suspended` and returns `"cancel_reason": "owner_offboarded"` on the worker's next `BEAT` (and via any out-of-band cancellation channel). Workers MUST stop execution promptly.
   - If the worker had already completed irreversible side effects and sends `ACK` before observing the abort signal, the backend MUST NOT silently drop the compliance signal: it MUST transition the job to `completed`, record `event: "completed_under_offboarding_flag"` in `ownership_history`, and emit a high-severity `job.completed_after_offboard` event to the review queue.
   - If an aborted `active` job sends `FAIL` or hits visibility timeout, the backend MUST keep it in `suspended` and MUST NOT transition it to `retryable` or `available`.
   - Backends MAY support an explicit per-queue `drain_and_flag` policy for non-idempotent atomic transactions where aborting mid-commit would corrupt data; such jobs complete their current attempt only, MUST NOT retry on failure, and MUST be flagged for post-execution compliance review.
2. **Fail-Closed Enqueue Guard**: The backend MUST record deactivated `(issuer, subject)` pairs in an offboarded-owner denylist (or query the authoritative identity store). Any subsequent `PUSH` or `CronJob` registration naming a deactivated owner MUST be rejected with `OWNER_DEACTIVATED`.
3. **Idempotency**: `OFFBOARD_OWNER` MUST be idempotent. Repeated offboarding events for the same `(issuer, subject)` MUST succeed without duplicating `ownership_history` entries for already-suspended jobs.
4. **Atomicity & Scale**: For owners with large backlogs (e.g., thousands of jobs), `OFFBOARD_OWNER` MUST first record the owner as deactivated (immediately blocking `FETCH`, `PUSH`, timer promotion, and cron triggers in O(1)) and then sweep/transition all owned non-terminal jobs to `suspended` atomically per job. A worker attempting `FETCH` on a job whose owner is marked deactivated MUST NOT receive that job, even before the background sweep completes.

#### 3.6 `CronJob` Offboarding (`ojs-cron.md` Integration)

When `OFFBOARD_OWNER(issuer, subject)` executes, every `CronJob` owned by `(issuer, subject)` MUST be updated atomically:

1. `enabled` MUST be set to `false`.
2. `next_run_at` MUST be set to `null`.
3. System-managed `suspension` field MUST be set to `{ "reason": "owner_offboarded", "flagged_at": "...", "trigger_event_id": "..." }`.
4. The `CronJob` MUST be queued for offboarding review and emit a `cron.owner_suspended` event.
5. Any attempt to re-enable the `CronJob` via `PATCH /ojs/v1/cron/:name { "enabled": true }` (`ojs-cron.md` §8.5) while `suspension` is active MUST be rejected with `OWNER_SUSPENDED` until `REASSIGN_OWNER` assigns a new active human owner.
6. `cron.skipped` (`ojs-cron.md` §9.2) MUST add `"owner_suspended"` to its normative `reason` enum for any evaluation tick racing with offboarding.

#### 3.7 New Logical Operations

This RFC defines two new logical operations (and HTTP bindings):

- **`OFFBOARD_OWNER`** — `POST /ojs/v1/owners/offboard`
  - Input: `{ issuer, subject, event_id, reason, effective_at }`
  - Behavior: Marks `(issuer, subject)` deactivated, suspends all owned non-terminal jobs and `CronJob` registrations, queues review items, emits `owner.offboarded`, returns summary counts.
- **`REASSIGN_OWNER`** — `POST /ojs/v1/jobs/{id}/owner` and `POST /ojs/v1/cron/{name}/owner` (plus bulk `POST /ojs/v1/owners/reassign`)
  - Input: `{ new_owner: { kind: "human", issuer, subject, display? }, resume: boolean, reason: string }`
  - Preconditions: Caller MUST hold an authorized reviewer/admin role (`REASSIGNMENT_DENIED` otherwise); `new_owner` MUST be an active human (`OWNER_DEACTIVATED` / `INVALID_OWNER` otherwise).
  - Behavior: Updates `owner`, appends `ownership_history`, clears `hold`/`suspension`, and optionally resumes execution.

---

### 4. Non-Repudiation: Core Structure vs. `ext_attest` Cryptographic Binding

A central architectural question is **where cryptographic non-repudiation of the human owner belongs**:

| Architectural Option | Pros | Cons |
|----------------------|------|------|
| **A. Mandatory crypto in `ojs-core` (L0)** | Every job has a cryptographic signature out of the box | Forces PKI, JWKS/KMS, and RFC 8785 canonicalization onto every L0 Redis/SQLite backend and minimal SDK; breaks Layer 1 simplicity |
| **B. Entire ownership model in `ext_attest` (L5)** | Zero changes to `ojs-core` | `ext_attest` is optional (L5 Labs); L0–L4 backends would remain without mandatory human ownership or offboarding controls |
| **C. Layered Model (Recommended)** | Structural `owner`, `ownership_history`, and `suspended` offboarding lifecycle in `ojs-core` (all levels); cryptographic `owner_proof` as an optional core sub-field REQUIRED at L5 Verifiable and chained into `ext_attest.input_digest` | Requires coordination between `ojs-core` and `ojs-attest`, but preserves L0 simplicity while giving regulated/L5 workloads end-to-end cryptographic non-repudiation |

#### 4.1 Position: Layered Architecture (Option C)

This RFC recommends **Option C**:

1. **In `ojs-core` (Layer 1)**: `owner`, `ownership_history`, `suspended`, `OFFBOARD_OWNER`, and `REASSIGN_OWNER` are core structural requirements. Backends MUST preserve an optional top-level `owner_proof` object byte-for-byte (just as L0–L4 backends preserve `ext_attest`).
2. **In `ojs-attest` (Companion Profile / L5 Verifiable)**: `owner_proof` is **REQUIRED** for L5 Verifiable conformance and regulated deployments. It provides cryptographic non-repudiation proving that the human `owner` authenticated and authorized the exact job at enqueue time.

#### 4.2 `owner_proof` Schema

```json
{
  "owner_proof": {
    "v": 1,
    "profile": "oidc-jwt-binding-v1",
    "bound_at": "2026-12-26T20:30:00Z",
    "payload_digest": "sha256:4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce",
    "idp_assertion": {
      "issuer": "https://idp.example.com",
      "jti": "tok_019b5a1e-8c1d-7a2b-9f3e-4d5c6b7a8e9f",
      "iat": "2026-12-26T20:29:54Z",
      "token_digest": "sha256:7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730",
      "kid": "idp-key-2026-q4",
      "jkt": "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
    },
    "signature": {
      "alg": "ed25519",
      "key_id": "did:web:ojs.example.com:keys:gateway-2026-q4",
      "value": "base64-encoded-signature..."
    }
  }
}
```

- **`payload_digest`**: `"sha256:" + hex(SHA-256(canonical_json({ "id": id, "type": type, "queue": queue, "args": args, "owner": owner })))` using RFC 8785 (JCS).
- **`signature`**: Uses the same algorithm registry as `ojs-attest.md` §4.5.1 (`ed25519`, `ml-dsa-65`, `hybrid:Ed25519+ML-DSA-65`), computed over `canonical_json({ v, profile, bound_at, payload_digest, idp_assertion })`.
- **Direct human signing profile (`"direct-sig-v1"`)**: For air-gapped or hardware-token environments (e.g., FIDO2/WebAuthn or PIV/CAC smart cards), `idp_assertion` MAY be omitted and `signature` computed directly by the human's signing key.
- **OIDC JWT binding profile (`"oidc-jwt-binding-v1"`)**: Specified in full in [RFC-0015-oidc-identity-binding.md](./RFC-0015-oidc-identity-binding.md).

#### 4.3 Chaining `owner` into `ext_attest`

To achieve unbroken provenance from **human authorization -> runtime execution -> output**, this RFC proposes updating `ojs-attest.md` §4.6 (`input_digest`) in `ext_attest` v2 (or v1.1 opt-in):

```text
input_digest = "sha256:" + hex(SHA-256(canonical_json({
  "args": args,
  "meta": meta,
  "owner": owner,
  "owner_proof": owner_proof
})))
```

When `VERIFY` (`ojs-attest.md` §5) runs on a receipt, an L5 verifier validates **both**:

1. **Who authorized it**: `owner_proof` signature, `payload_digest` match, and archived IdP key thumbprint (`jkt`).
2. **Where and how it ran**: `ext_attest.quote`, `ext_attest.signature`, and `input_digest` (which cryptographically commits to `owner` and `owner_proof`).

Neither a compromised worker nor a compromised queue backend can swap the human owner after enqueue without breaking both `owner_proof` and `ext_attest.input_digest`.

---

### 5. Error Codes (Additions to `ojs-errors.md`)

| Code | Category | HTTP Status | Retryable | Description |
|------|----------|-------------|-----------|-------------|
| `OWNER_REQUIRED` | Validation | 400 | No | Job envelope or `CronJob` is missing the required `owner` attribute (in strict mode / v2.0). |
| `INVALID_OWNER` | Validation | 400 | No | `owner` is malformed, missing `issuer`/`subject`, has `kind != "human"`, or exceeds delegation depth. |
| `OWNER_PROOF_INVALID` | Auth / Validation | 401 | No | Cryptographic `owner_proof` failed signature, digest, or key-trust verification. |
| `OWNER_DEACTIVATED` | Authorization | 403 | No | Target `owner.(issuer, subject)` has been offboarded/deactivated; enqueue or reassignment denied. |
| `REASSIGNMENT_DENIED` | Authorization | 403 | No | Caller lacks the reviewer/admin permission required to execute `REASSIGN_OWNER`. |
| `OWNER_SUSPENDED` | Conflict | 409 | No | Operation (e.g., `ACTIVATE`, `FETCH`, cron enable) rejected because the job or `CronJob` is suspended pending offboarding review. |

## Examples

### Example 1: Complete Job Envelope with Human Owner, Agent Delegation, and `owner_proof`

```json
{
  "specversion": "1.1",
  "id": "019b5a1e-8c1d-7a2b-9f3e-4d5c6b7a8e9f",
  "type": "clinical.ephi.export",
  "queue": "compliance",
  "args": ["clinic-42", "2026-Q4"],
  "owner": {
    "kind": "human",
    "issuer": "https://idp.ozwell.example.com",
    "subject": "00u7k3x9a2b1c4d5e6f7",
    "assigned_at": "2026-12-26T20:30:00Z",
    "delegation": {
      "mechanism": "rfc8693-token-exchange",
      "actor_chain": [
        {
          "kind": "agent",
          "issuer": "https://idp.ozwell.example.com",
          "subject": "svc:ozwell-orchestrator",
          "client_id": "ozwell-orch-prod"
        }
      ]
    },
    "display": {
      "name": "Doug Horner",
      "email": "d.horner@example.com"
    }
  },
  "owner_proof": {
    "v": 1,
    "profile": "oidc-jwt-binding-v1",
    "bound_at": "2026-12-26T20:30:00Z",
    "payload_digest": "sha256:4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce",
    "idp_assertion": {
      "issuer": "https://idp.ozwell.example.com",
      "jti": "tok_019b5a1e-8c1d-7a2b-9f3e-4d5c6b7a8e9f",
      "iat": "2026-12-26T20:29:54Z",
      "token_digest": "sha256:7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730",
      "kid": "idp-key-2026-q4",
      "jkt": "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
    },
    "signature": {
      "alg": "ed25519",
      "key_id": "did:web:ojs.ozwell.example.com:keys:gateway-2026-q4",
      "value": "base64-encoded-signature..."
    }
  },
  "meta": {
    "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
    "tenant_id": "org_enterprise_health"
  },
  "state": "available",
  "attempt": 0,
  "created_at": "2026-12-26T20:30:00Z",
  "enqueued_at": "2026-12-26T20:30:00Z",
  "ownership_history": [
    {
      "event": "created",
      "timestamp": "2026-12-26T20:30:00Z",
      "owner": {
        "kind": "human",
        "issuer": "https://idp.ozwell.example.com",
        "subject": "00u7k3x9a2b1c4d5e6f7"
      },
      "actor": {
        "issuer": "https://idp.ozwell.example.com",
        "subject": "00u7k3x9a2b1c4d5e6f7"
      }
    }
  ]
}
```

### Example 2: `OFFBOARD_OWNER` Request and Response

```http
POST /ojs/v1/owners/offboard HTTP/1.1
Content-Type: application/json
Authorization: Bearer <admin-or-provisioning-token>

{
  "issuer": "https://idp.ozwell.example.com",
  "subject": "00u7k3x9a2b1c4d5e6f7",
  "event_id": "evt_019b8c2a-4412-7e90-811a-99cc00112233",
  "reason": "hris.employment.terminated",
  "effective_at": "2027-01-15T14:02:11Z"
}
```

```json
{
  "status": "offboarded",
  "owner": {
    "issuer": "https://idp.ozwell.example.com",
    "subject": "00u7k3x9a2b1c4d5e6f7"
  },
  "jobs_suspended": {
    "scheduled": 12,
    "available": 3,
    "pending": 1,
    "retryable": 2,
    "active_abort_signaled": 1
  },
  "cron_jobs_suspended": 4,
  "review_queue": "ojs:review:offboarding"
}
```

## Conformance Impact

- **L0 (Core Minimal)**:
  - MUST validate and persist `owner` and `ownership_history` on every job envelope (subject to Phase 1 compatibility mode in v1.1; unconditionally required in v2.0).
  - MUST implement the 9th state `suspended` and enforce all transitions in Section 3.4.
  - MUST support `OFFBOARD_OWNER` and `REASSIGN_OWNER` operations.
  - MUST preserve `owner_proof` byte-for-byte.
- **L1–L4**:
  - Implementations supporting `ojs-cron.md` MUST enforce required `owner` on `CronJob` registrations and suspend them on `OFFBOARD_OWNER`.
  - Implementations supporting `ojs-security.md` MUST log ownership creation, offboarding, and reassignment events.
- **L5 (Verifiable)**:
  - MUST require and verify `owner_proof` on `PUSH` (rejecting invalid proofs with `OWNER_PROOF_INVALID`).
  - MUST include `owner` and `owner_proof` in `ext_attest.input_digest` and verify both in `VERIFY`.

## Backward Compatibility

Existing OJS 1.0 implementations rely on optional `meta.user_id` and the 8-state lifecycle. To prevent breaking existing deployments, adoption follows a **three-phase migration path**:

### Phase 1 — OJS 1.1 (Compatibility Mode, Default)

- Backends advertise `ownership_mode: "compat"` in server capabilities.
- If a client submits a v1.0 envelope without `owner` but with `meta.user_id`, the backend MUST synthesize:
  ```json
  "owner": {
    "kind": "human",
    "issuer": "<backend-configured-default-issuer>",
    "subject": "<meta.user_id>",
    "migrated_from": "meta.user_id"
  }
  ```
  and emit a deprecation warning (`Warning: 299 - "meta.user_id is deprecated; use top-level owner"`).
- If neither `owner` nor `meta.user_id` is present in `compat` mode, the backend MAY bind a configured fallback human sponsor (never an anonymous null owner) and MUST flag the job in audit logs as `ownership_synthesized: true`.
- `meta.user_id` is marked **Deprecated** in `ojs-core.md` §5.2.
- Existing 8-state clients continue operating; `suspended` jobs are never returned by `FETCH`.

### Phase 2 — OJS 1.2 (Strict Opt-In & Regulated Profile)

- Backends MUST support `ownership_mode: "strict"` (configurable per deployment or per queue; REQUIRED for L5 Verifiable).
- In `strict` mode, `meta.user_id` synthesis is disabled; `PUSH` without a valid `owner` MUST be rejected with `OWNER_REQUIRED`.
- SDKs emit compile-time/type-level requirements for `owner` (or require an OIDC/identity enqueue middleware to populate it automatically).

### Phase 3 — OJS 2.0 (Unconditional Core Requirement)

- `owner` becomes unconditionally REQUIRED at all conformance levels (L0–L5).
- `compat` synthesis mode and `meta.user_id` mapping are removed.

## Implementation Requirements

Per the OJS RFC process, promotion to Stage 2+ requires working prototypes in at least two languages:

- [ ] TypeScript / Node.js: Ozwell OJS Reference Implementation (OIDC + `@openjobspec/sdk` middleware — see [RFC-0015-oidc-identity-binding.md](./RFC-0015-oidc-identity-binding.md))
- [ ] Language 2 (Go or Rust): TBD

## Alternatives Considered

1. **Keep `meta.user_id` and make it required via policy**: Rejected because `ojs-core.md` §5.2 forbids backends from requiring `meta` keys, `user_id` lacks an `issuer` namespace (causing cross-IdP collisions), cannot distinguish human vs. service accounts, and provides no schema for delegation chains or offboarding custody.
2. **Reuse `pending` state for offboarded jobs**: Rejected because `pending` is already used for normal staged activation; reusing it creates a fail-open hazard where routine `ACTIVATE` calls could resume a terminated employee's jobs.
3. **Cancel all jobs immediately on offboarding (instead of `suspended`)**: Rejected because `cancelled` is terminal in OJS (`ojs-core.md` §6.5). Permanently destroying recurring compliance reports, billing runs, or clinical data syncs when one employee departs causes severe operational outages; `suspended` halts execution immediately (fail-closed) while allowing an authorized reviewer to either reassign or cancel.
4. **Place all ownership requirements inside `ext_attest`**: Rejected because `ext_attest` is an optional L5 Labs extension, leaving L0–L4 implementations without mandatory human accountability or offboarding safety.

## Open Questions

1. **Bulk offboarding latency SLA**: Should the spec recommend a maximum convergence time (e.g., `<= 5s` for the denylist check to block `FETCH` and `PUSH`) for large queues?
2. **Shared team / role sponsors**: For infrastructure-level jobs (e.g., cache warming) with no single interactive user, should the spec permit a designated *rotating on-call human sponsor* bound at registration time, or require an individual manager's `(issuer, subject)`? (Current proposal requires an individual human sponsor so offboarding triggers review when that sponsor departs.)
3. **Recovery from `cancelled`**: If a future OJS version allows `cancelled` -> `available` recovery, should jobs cancelled due to `owner_offboarded` be explicitly barred from recovery without `REASSIGN_OWNER`?
4. **`ext_attest` version bump**: Should adding `owner` and `owner_proof` to `ext_attest.input_digest` increment `ext_attest.v` from `1` to `2`, or be gated by a `specversion >= "1.1"` rule?
