import type { JobError, JobState, JsonValue } from '@openjobspec/sdk';
export interface OjsActorClaim {
    sub: string;
    iss?: string;
    azp?: string;
    client_id?: string;
    act?: OjsActorClaim;
}
export interface OjsOwnerProof {
    alg: string;
    kid: string;
    jti?: string;
    iat?: number;
    exp?: number;
    token_sha256: string;
}
export interface OjsOwner {
    sub: string;
    iss: string;
    id: string;
    type: 'human';
    azp?: string;
    display_name?: string;
    act?: OjsActorClaim;
    attested_at: string;
    proof: OjsOwnerProof;
}
export type ExtendedJobState = JobState | 'suspended_owner_offboarded';
export interface OwnedJob {
    specversion: string;
    id: string;
    type: string;
    queue: string;
    args: JsonValue[];
    meta?: Record<string, JsonValue>;
    priority?: number;
    timeout?: number;
    scheduled_at?: string;
    expires_at?: string;
    tags?: string[];
    state: ExtendedJobState;
    attempt?: number;
    max_attempts?: number;
    created_at?: string;
    enqueued_at?: string;
    started_at?: string;
    completed_at?: string;
    error?: JobError;
    errors?: JobError[];
    result?: JsonValue;
    owner: OjsOwner;
    scheduled_by: OjsOwner;
    owner_review_required: boolean;
    offboarded_at?: string;
    offboarding_reason?: string;
    reassigned_at?: string;
    cancelled_at?: string;
    cancellation_reason?: string;
    [key: string]: unknown;
}
export type AuditEventType = 'job.enqueued' | 'job.fetched' | 'job.completed' | 'job.failed' | 'job.flagged_owner_offboarded' | 'job.reassigned' | 'job.cancelled';
export interface AuditEntry {
    event_id: string;
    job_id: string;
    event_type: AuditEventType;
    timestamp: string;
    actor_sub: string;
    actor_iss: string;
    actor_chain?: OjsActorClaim;
    owner_id: string;
    previous_state?: ExtendedJobState;
    new_state: ExtendedJobState;
    details?: Record<string, unknown>;
}
export interface DeactivatedOwnerRecord {
    owner_id: string;
    iss: string;
    sub: string;
    external_id?: string;
    deactivated_at: string;
    reason: string;
    triggered_by: string;
    source: 'scim_patch' | 'scim_offboard' | 'offboarding_webhook';
    flagged_job_ids: string[];
}
