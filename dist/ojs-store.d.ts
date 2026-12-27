import type { JsonValue } from '@openjobspec/sdk';
import type { AuditEntry, DeactivatedOwnerRecord, ExtendedJobState, OjsActorClaim, OjsOwner, OwnedJob } from './types.js';
export declare class OjsOwnershipStore {
    private state;
    private readonly dataPath?;
    constructor(dataPath?: string);
    private load;
    private save;
    private appendAudit;
    isOwnerDeactivated(ownerId: string): DeactivatedOwnerRecord | undefined;
    listDeactivatedOwners(): DeactivatedOwnerRecord[];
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
    }): OwnedJob;
    getJob(id: string): OwnedJob | undefined;
    listJobs(filter?: {
        ownerSub?: string;
        ownerId?: string;
        state?: string;
        reviewRequired?: boolean;
        queue?: string;
    }): OwnedJob[];
    getAuditTrail(jobId: string): {
        job_id: string;
        current_state: ExtendedJobState;
        scheduled_by: OjsOwner;
        current_owner: OjsOwner;
        enqueued_at?: string;
        owner_review_required: boolean;
        events: AuditEntry[];
    } | undefined;
    /**
     * Worker fetch: promotes due scheduled jobs to available, then claims up to
     * `count` available jobs — NEVER fetching jobs flagged `owner_review_required`
     * or in `suspended_owner_offboarded`, or belonging to a deactivated owner.
     */
    fetchJobs(params: {
        queues: string[];
        workerId: string;
        count?: number;
    }): OwnedJob[];
    ackJob(jobId: string, result?: JsonValue, workerId?: string): OwnedJob | undefined;
    nackJob(jobId: string, error: {
        code?: string;
        message: string;
    }, workerId?: string): OwnedJob | undefined;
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
    }): {
        record: DeactivatedOwnerRecord;
        flagged_jobs: OwnedJob[];
    };
    reassignJob(params: {
        jobId: string;
        newOwner: OjsOwner;
        reviewedBy: OjsOwner;
        note?: string;
    }): OwnedJob;
    cancelJob(params: {
        jobId: string;
        actorSub: string;
        actorIss: string;
        actorChain?: OjsActorClaim;
        reason?: string;
    }): OwnedJob | undefined;
}
