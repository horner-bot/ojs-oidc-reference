import { type EnqueueOptions, type Job, type JsonValue } from '@openjobspec/sdk';
import type { OjsOwner } from './types.js';
/**
 * Ozwell-style Gateway wrapper around the official @openjobspec/sdk OJSClient.
 *
 * For every incoming request that passes the OIDC hard-gate middleware:
 * 1. Constructs an OJSClient carrying the validated Bearer JWT.
 * 2. Registers `createOidcOwnerEnqueueMiddleware(owner)` via `client.useEnqueue(...)`
 *    so the mandatory `owner` field is injected into the Job envelope before
 *    leaving the SDK.
 * 3. Calls `client.enqueue(...)` against the OJS backend.
 */
export declare function enqueueWithOidcOwner(params: {
    ojsBaseUrl: string;
    bearerToken: string;
    owner: OjsOwner;
    type: string;
    args: JsonValue[];
    options?: EnqueueOptions;
}): Promise<Job>;
