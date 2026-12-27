import { OJSClient, type EnqueueOptions, type Job, type JsonValue } from '@openjobspec/sdk';
import { createOidcOwnerEnqueueMiddleware } from './oidc-middleware.js';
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
export async function enqueueWithOidcOwner(params: {
  ojsBaseUrl: string;
  bearerToken: string;
  owner: OjsOwner;
  type: string;
  args: JsonValue[];
  options?: EnqueueOptions;
}): Promise<Job> {
  const client = new OJSClient({
    url: params.ojsBaseUrl,
    auth: `Bearer ${params.bearerToken}`,
  });

  client.useEnqueue('oidc-owner', createOidcOwnerEnqueueMiddleware(params.owner));

  const job = await client.enqueue(params.type, params.args, params.options);
  if (!job) {
    throw new Error('Job was dropped by enqueue middleware');
  }
  return job;
}
