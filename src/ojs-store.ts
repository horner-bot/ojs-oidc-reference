import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { JsonValue } from '@openjobspec/sdk';
import type {
  AuditEntry,
  AuditEventType,
  DeactivatedOwnerRecord,
  ExtendedJobState,
  OjsActorClaim,
  OjsOwner,
  OwnedJob,
} from './types.js';

interface PersistedState {
  version: 1;
  jobs: Record<string, OwnedJob>;
  audit: Record<string, AuditEntry[]>;
  deactivatedOwners: Record<string, DeactivatedOwnerRecord>;
}

const NON_TERMINAL_STATES = new Set<ExtendedJobState>([
  'scheduled',
  'available',
  'pending',
  'active',
  'retryable',
]);

export class OjsOwnershipStore {
  private state: PersistedState = {
    version: 1,
    jobs: {},
    audit: {},
    deactivatedOwners: {},
  };
  private readonly dataPath?: string;

  constructor(dataPath?: string) {
    this.dataPath = dataPath;
    if (this.dataPath) {
      this.load();
    }
  }

  private load(): void {
    if (!this.dataPath) return;
    try {
      if (fs.existsSync(this.dataPath)) {
        const raw = fs.readFileSync(this.dataPath, 'utf8');
        const parsed = JSON.parse(raw) as Partial<PersistedState>;
        this.state = {
          version: 1,
          jobs: parsed.jobs ?? {},
          audit: parsed.audit ?? {},
          deactivatedOwners: parsed.deactivatedOwners ?? {},
        };
      }
    } catch (err) {
      console.error('[ojs-store] Failed to load state file, starting fresh:', err);
    }
  }

  private save(): void {
    if (!this.dataPath) return;
    try {
      const dir = path.dirname(this.dataPath);
      fs.mkdirSync(dir, { recursive: true });
      const tmp = `${this.dataPath}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2));
      fs.renameSync(tmp, this.dataPath);
    } catch (err) {
      console.error('[ojs-store] Failed to persist state:', err);
    }
  }

  private appendAudit(entry: Omit<AuditEntry, 'event_id' | 'timestamp'>): AuditEntry {
    const full: AuditEntry = {
      event_id: crypto.randomUUID(),
      timestamp: new Date().toISOString(),
      ...entry,
    };
    if (!this.state.audit[entry.job_id]) {
      this.state.audit[entry.job_id] = [];
    }
    this.state.audit[entry.job_id].push(full);
    return full;
  }

  isOwnerDeactivated(ownerId: string): DeactivatedOwnerRecord | undefined {
    return this.state.deactivatedOwners[ownerId];
  }

  listDeactivatedOwners(): DeactivatedOwnerRecord[] {
    return Object.values(this.state.deactivatedOwners);
  }

  enqueueJob(input: {
    id?: string;
    type: string;
    queue?: string;
    args?: JsonValue[];
    meta?: Record<string, JsonValue>;
    priority?: number;
    timeout?: number;
    scheduled_at?: string;
    expires_at?: string;
    tags?: string[];
    owner: OjsOwner;
  }): OwnedJob {
    const now = new Date();
    const nowIso = now.toISOString();
    const id = input.id && input.id.trim() ? input.id.trim() : crypto.randomUUID();
    const isFuture =
      input.scheduled_at !== undefined &&
      !Number.isNaN(Date.parse(input.scheduled_at)) &&
      Date.parse(input.scheduled_at) > now.getTime();
    const initialState: ExtendedJobState = isFuture ? 'scheduled' : 'available';

    const job: OwnedJob = {
      specversion: '1.0',
      id,
      type: input.type,
      queue: input.queue ?? 'default',
      args: Array.isArray(input.args) ? input.args : [],
      ...(input.meta ? { meta: input.meta } : {}),
      ...(input.priority !== undefined ? { priority: input.priority } : {}),
      ...(input.timeout !== undefined ? { timeout: input.timeout } : {}),
      ...(input.scheduled_at ? { scheduled_at: input.scheduled_at } : {}),
      ...(input.expires_at ? { expires_at: input.expires_at } : {}),
      ...(input.tags ? { tags: input.tags } : {}),
      state: initialState,
      attempt: 0,
      max_attempts: 3,
      created_at: nowIso,
      enqueued_at: nowIso,
      owner: input.owner,
      scheduled_by: structuredClone(input.owner),
      owner_review_required: false,
    };

    this.state.jobs[id] = job;
    this.appendAudit({
      job_id: id,
      event_type: 'job.enqueued',
      actor_sub: input.owner.sub,
      actor_iss: input.owner.iss,
      actor_chain: input.owner.act,
      owner_id: input.owner.id,
      new_state: initialState,
      details: {
        type: job.type,
        queue: job.queue,
        token_sha256: input.owner.proof.token_sha256,
        kid: input.owner.proof.kid,
        azp: input.owner.azp,
      },
    });
    this.save();
    return job;
  }

  getJob(id: string): OwnedJob | undefined {
    return this.state.jobs[id];
  }

  listJobs(filter?: {
    ownerSub?: string;
    ownerId?: string;
    state?: string;
    reviewRequired?: boolean;
    queue?: string;
  }): OwnedJob[] {
    let jobs = Object.values(this.state.jobs);
    if (filter?.ownerSub) {
      jobs = jobs.filter((j) => j.owner.sub === filter.ownerSub);
    }
    if (filter?.ownerId) {
      jobs = jobs.filter((j) => j.owner.id === filter.ownerId);
    }
    if (filter?.state) {
      jobs = jobs.filter((j) => j.state === filter.state);
    }
    if (filter?.reviewRequired !== undefined) {
      jobs = jobs.filter((j) => j.owner_review_required === filter.reviewRequired);
    }
    if (filter?.queue) {
      jobs = jobs.filter((j) => j.queue === filter.queue);
    }
    return jobs.sort((a, b) => (b.created_at ?? '').localeCompare(a.created_at ?? ''));
  }

  getAuditTrail(jobId: string): {
    job_id: string;
    current_state: ExtendedJobState;
    scheduled_by: OjsOwner;
    current_owner: OjsOwner;
    enqueued_at?: string;
    owner_review_required: boolean;
    events: AuditEntry[];
  } | undefined {
    const job = this.state.jobs[jobId];
    if (!job) return undefined;
    return {
      job_id: job.id,
      current_state: job.state,
      scheduled_by: job.scheduled_by,
      current_owner: job.owner,
      enqueued_at: job.enqueued_at,
      owner_review_required: job.owner_review_required,
      events: this.state.audit[jobId] ?? [],
    };
  }

  /**
   * Worker fetch: promotes due scheduled jobs to available, then claims up to
   * `count` available jobs — NEVER fetching jobs flagged `owner_review_required`
   * or in `suspended_owner_offboarded`, or belonging to a deactivated owner.
   */
  fetchJobs(params: { queues: string[]; workerId: string; count?: number }): OwnedJob[] {
    const now = Date.now();
    const nowIso = new Date(now).toISOString();
    const maxCount = params.count ?? 1;
    const queueSet = new Set(params.queues.length > 0 ? params.queues : ['default']);
    const claimed: OwnedJob[] = [];

    for (const job of Object.values(this.state.jobs)) {
      if (claimed.length >= maxCount) break;
      if (!queueSet.has(job.queue)) continue;
      if (job.owner_review_required || job.state === 'suspended_owner_offboarded') continue;
      if (this.isOwnerDeactivated(job.owner.id)) continue;

      if (job.state === 'scheduled' && job.scheduled_at && Date.parse(job.scheduled_at) <= now) {
        job.state = 'available';
      }

      if (job.state === 'available') {
        const prev = job.state;
        job.state = 'active';
        job.attempt = (job.attempt ?? 0) + 1;
        job.started_at = nowIso;
        this.appendAudit({
          job_id: job.id,
          event_type: 'job.fetched',
          actor_sub: params.workerId,
          actor_iss: 'ojs:worker',
          owner_id: job.owner.id,
          previous_state: prev,
          new_state: 'active',
          details: { worker_id: params.workerId, attempt: job.attempt },
        });
        claimed.push(job);
      }
    }

    if (claimed.length > 0) {
      this.save();
    }
    return claimed;
  }

  ackJob(jobId: string, result?: JsonValue, workerId = 'ojs-worker'): OwnedJob | undefined {
    const job = this.state.jobs[jobId];
    if (!job) return undefined;
    const prev = job.state;
    job.state = 'completed';
    job.completed_at = new Date().toISOString();
    if (result !== undefined) {
      job.result = result;
    }
    this.appendAudit({
      job_id: job.id,
      event_type: 'job.completed',
      actor_sub: workerId,
      actor_iss: 'ojs:worker',
      owner_id: job.owner.id,
      previous_state: prev,
      new_state: 'completed',
      details: { result: result ?? null },
    });
    this.save();
    return job;
  }

  nackJob(
    jobId: string,
    error: { code?: string; message: string },
    workerId = 'ojs-worker',
  ): OwnedJob | undefined {
    const job = this.state.jobs[jobId];
    if (!job) return undefined;
    const prev = job.state;
    const exhausted = (job.attempt ?? 1) >= (job.max_attempts ?? 3);
    job.state = exhausted ? 'discarded' : 'retryable';
    job.error = {
      code: error.code ?? 'OJS_WORKER_ERROR',
      message: error.message,
      attempt: job.attempt,
      occurred_at: new Date().toISOString(),
    };
    this.appendAudit({
      job_id: job.id,
      event_type: 'job.failed',
      actor_sub: workerId,
      actor_iss: 'ojs:worker',
      owner_id: job.owner.id,
      previous_state: prev,
      new_state: job.state,
      details: { error: job.error },
    });
    this.save();
    return job;
  }

  /**
   * Offboarding protocol:
   * 1. Marks (iss, sub) as deactivated so no new jobs can be enqueued under that owner.
   * 2. Flags every non-terminal job owned by (iss, sub) with `owner_review_required: true`
   *    and transitions it to `suspended_owner_offboarded`, halting all further execution.
   * 3. Appends an immutable audit event to every affected job.
   */
  deactivateOwner(params: {
    iss: string;
    sub: string;
    externalId?: string;
    reason?: string;
    triggeredBy?: string;
    source: DeactivatedOwnerRecord['source'];
  }): { record: DeactivatedOwnerRecord; flagged_jobs: OwnedJob[] } {
    const ownerId = `${params.iss}#${params.sub}`;
    const nowIso = new Date().toISOString();
    const reason = params.reason ?? 'Owner identity deactivated via SCIM/HR offboarding';
    const triggeredBy = params.triggeredBy ?? 'scim-deprovisioning-hook';

    const flaggedJobs: OwnedJob[] = [];
    for (const job of Object.values(this.state.jobs)) {
      if (job.owner.id !== ownerId) continue;
      if (!NON_TERMINAL_STATES.has(job.state)) continue;

      const prev = job.state;
      job.state = 'suspended_owner_offboarded';
      job.owner_review_required = true;
      job.offboarded_at = nowIso;
      job.offboarding_reason = reason;
      flaggedJobs.push(job);

      this.appendAudit({
        job_id: job.id,
        event_type: 'job.flagged_owner_offboarded',
        actor_sub: triggeredBy,
        actor_iss: 'scim:offboarding',
        owner_id: ownerId,
        previous_state: prev,
        new_state: 'suspended_owner_offboarded',
        details: {
          source: params.source,
          reason,
          external_id: params.externalId,
        },
      });
    }

    const record: DeactivatedOwnerRecord = {
      owner_id: ownerId,
      iss: params.iss,
      sub: params.sub,
      external_id: params.externalId,
      deactivated_at: nowIso,
      reason,
      triggered_by: triggeredBy,
      source: params.source,
      flagged_job_ids: flaggedJobs.map((j) => j.id),
    };
    this.state.deactivatedOwners[ownerId] = record;
    this.save();

    return { record, flagged_jobs: flaggedJobs };
  }

  reassignJob(params: {
    jobId: string;
    newOwner: OjsOwner;
    reviewedBy: OjsOwner;
    note?: string;
  }): OwnedJob {
    const job = this.state.jobs[params.jobId];
    if (!job) {
      throw new Error('JOB_NOT_FOUND');
    }
    if (this.isOwnerDeactivated(params.newOwner.id)) {
      throw new Error('NEW_OWNER_DEACTIVATED');
    }
    const prev = job.state;
    const prevOwnerId = job.owner.id;
    const now = Date.now();
    const isFuture =
      job.scheduled_at !== undefined &&
      !Number.isNaN(Date.parse(job.scheduled_at)) &&
      Date.parse(job.scheduled_at) > now;

    job.owner = params.newOwner;
    job.owner_review_required = false;
    job.reassigned_at = new Date(now).toISOString();
    if (job.state === 'suspended_owner_offboarded') {
      job.state = isFuture ? 'scheduled' : 'available';
    }

    this.appendAudit({
      job_id: job.id,
      event_type: 'job.reassigned',
      actor_sub: params.reviewedBy.sub,
      actor_iss: params.reviewedBy.iss,
      actor_chain: params.reviewedBy.act,
      owner_id: params.newOwner.id,
      previous_state: prev,
      new_state: job.state,
      details: {
        previous_owner_id: prevOwnerId,
        new_owner_id: params.newOwner.id,
        note: params.note,
      },
    });
    this.save();
    return job;
  }

  cancelJob(params: {
    jobId: string;
    actorSub: string;
    actorIss: string;
    actorChain?: OjsActorClaim;
    reason?: string;
  }): OwnedJob | undefined {
    const job = this.state.jobs[params.jobId];
    if (!job) return undefined;
    const prev = job.state;
    job.state = 'cancelled';
    job.owner_review_required = false;
    job.cancelled_at = new Date().toISOString();
    job.cancellation_reason = params.reason ?? 'Cancelled via API';

    this.appendAudit({
      job_id: job.id,
      event_type: 'job.cancelled',
      actor_sub: params.actorSub,
      actor_iss: params.actorIss,
      actor_chain: params.actorChain,
      owner_id: job.owner.id,
      previous_state: prev,
      new_state: 'cancelled',
      details: { reason: job.cancellation_reason },
    });
    this.save();
    return job;
  }
}
