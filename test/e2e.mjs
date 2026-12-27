import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { OJSClient } from '@openjobspec/sdk';

const EXTERNAL_TARGET = process.env.TARGET_URL?.replace(/\/+$/, '');
const RUN_ID = Date.now().toString(36);

async function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitForHealth(baseUrl, timeoutMs = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(`${baseUrl}/health`);
      if (res.ok) return await res.json();
    } catch {}
    await sleep(200);
  }
  throw new Error(`Timed out waiting for ${baseUrl}/health`);
}

async function run() {
  let child;
  let tmpDir;
  let baseUrl = EXTERNAL_TARGET;

  if (!baseUrl) {
    const port = 18787;
    baseUrl = `http://127.0.0.1:${port}`;
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ojs-oidc-e2e-'));
    child = spawn('node', ['dist/server.js'], {
      cwd: process.cwd(),
      env: {
        ...process.env,
        PORT: String(port),
        PUBLIC_BASE_URL: baseUrl,
        OIDC_ISSUER: `${baseUrl}/idp`,
        OIDC_AUDIENCE: baseUrl,
        DATA_PATH: path.join(tmpDir, 'state.json'),
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    child.stderr.on('data', (d) => process.stderr.write(d));
  }

  try {
    console.log(`[E2E] Target: ${baseUrl}`);
    const health = await waitForHealth(baseUrl);
    assert.equal(health.status, 'ok');
    console.log('✓ 0. Health check OK:', JSON.stringify(health));

    // Check OIDC Discovery & JWKS
    const discRes = await fetch(`${baseUrl}/idp/.well-known/openid-configuration`);
    assert.equal(discRes.status, 200);
    const disc = await discRes.json();
    assert.ok(disc.jwks_uri.endsWith('/.well-known/jwks.json'));
    const jwksRes = await fetch(`${baseUrl}/idp/.well-known/jwks.json`);
    assert.equal(jwksRes.status, 200);
    const jwks = await jwksRes.json();
    assert.ok(Array.isArray(jwks.keys) && jwks.keys.length >= 1);
    console.log(`✓ 0b. Mock OIDC Discovery & JWKS OK (issuer=${disc.issuer}, kid=${jwks.keys[0].kid})`);

    // (a) Unauthenticated enqueue MUST be rejected with 401
    const unauthRes = await fetch(`${baseUrl}/ojs/v1/jobs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/openjobspec+json' },
      body: JSON.stringify({ type: 'hello.world', args: [{ name: 'Anonymous' }] }),
    });
    assert.equal(unauthRes.status, 401);
    const unauthBody = await unauthRes.json();
    assert.equal(unauthBody.error.code, 'OJS_AUTH_MISSING');
    console.log('✓ (a) Unauthenticated enqueue rejected with 401 OJS_AUTH_MISSING');

    // Also verify raw un-exchanged agent token is rejected with 403
    const agentTokRes = await fetch(`${baseUrl}/idp/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        grant_type: 'urn:ojs:params:oauth:grant-type:synthetic-agent',
        sub: `agent:ozwell-scheduler-${RUN_ID}`,
      }),
    });
    assert.equal(agentTokRes.status, 200);
    const { access_token: agentToken } = await agentTokRes.json();

    const rawAgentEnqueue = await fetch(`${baseUrl}/ojs/v1/jobs`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/openjobspec+json',
        Authorization: `Bearer ${agentToken}`,
      },
      body: JSON.stringify({ type: 'hello.world', args: [{ name: 'RawAgent' }] }),
    });
    assert.equal(rawAgentEnqueue.status, 403);
    const rawAgentBody = await rawAgentEnqueue.json();
    assert.equal(rawAgentBody.error.code, 'OJS_HUMAN_OWNER_REQUIRED');
    console.log('✓ (a2) Raw un-exchanged agent token rejected with 403 OJS_HUMAN_OWNER_REQUIRED');

    // (b) Mint synthetic human OIDC JWT and enqueue hello.world via real @openjobspec/sdk OJSClient
    const aliceSub = `human-alice-${RUN_ID}`;
    const bobSub = `human-bob-${RUN_ID}`;

    const aliceTokRes = await fetch(`${baseUrl}/idp/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        grant_type: 'urn:ojs:params:oauth:grant-type:synthetic-human',
        sub: aliceSub,
        name: 'Alice Rivera',
        email: 'alice@mieweb.org',
      }),
    });
    assert.equal(aliceTokRes.status, 200);
    const { access_token: aliceToken } = await aliceTokRes.json();

    const bobTokRes = await fetch(`${baseUrl}/idp/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        grant_type: 'urn:ojs:params:oauth:grant-type:synthetic-human',
        sub: bobSub,
        name: 'Bob Chen',
        email: 'bob@mieweb.org',
      }),
    });
    assert.equal(bobTokRes.status, 200);
    const { access_token: bobToken } = await bobTokRes.json();

    const sdkClient = new OJSClient({
      url: baseUrl,
      auth: `Bearer ${aliceToken}`,
    });
    const helloJob = await sdkClient.enqueue('hello.world', { name: 'Doug Horner' });
    assert.ok(helloJob && helloJob.id);
    assert.equal(helloJob.owner.sub, aliceSub);
    assert.equal(helloJob.owner.type, 'human');
    assert.ok(helloJob.owner.proof.token_sha256.length === 64);

    // Wait for built-in worker to process hello.world
    let completedJob = helloJob;
    for (let i = 0; i < 20; i++) {
      await sleep(200);
      completedJob = await sdkClient.getJob(helloJob.id);
      if (completedJob.state === 'completed') break;
    }
    assert.equal(completedJob.state, 'completed');
    assert.equal(completedJob.result.greeting, 'Hello, Doug Horner!');

    // Verify audit trail answers "who scheduled this job and when" even after completion
    const auditRes = await fetch(`${baseUrl}/ojs/v1/jobs/${helloJob.id}/audit`);
    assert.equal(auditRes.status, 200);
    const audit = await auditRes.json();
    assert.equal(audit.scheduled_by.sub, aliceSub);
    assert.ok(audit.enqueued_at);
    assert.ok(audit.events.some((e) => e.event_type === 'job.enqueued'));
    assert.ok(audit.events.some((e) => e.event_type === 'job.completed'));
    console.log(`✓ (b) Human OIDC JWT -> @openjobspec/sdk hello.world completed (id=${helloJob.id}, owner=${aliceSub}, audit_events=${audit.events.length})`);

    // (c) RFC 8693 Token Exchange: agent acts on behalf of Alice
    const exchRes = await fetch(`${baseUrl}/idp/oauth/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token: aliceToken,
        actor_token: agentToken,
      }),
    });
    assert.equal(exchRes.status, 200);
    const { access_token: delegatedToken } = await exchRes.json();

    // Enqueue via Ozwell Gateway endpoint (/api/v1/enqueue) with a 1-hour future delay
    // so it remains in `scheduled` state for offboarding test
    const gwRes = await fetch(`${baseUrl}/api/v1/enqueue`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${delegatedToken}`,
      },
      body: JSON.stringify({
        type: 'hello.world',
        args: [{ name: 'Delegated via Ozwell' }],
        delay: '1h',
      }),
    });
    assert.equal(gwRes.status, 201);
    const { job: delegatedJob } = await gwRes.json();
    assert.equal(delegatedJob.owner.sub, aliceSub);
    assert.equal(delegatedJob.owner.act.sub, `agent:ozwell-scheduler-${RUN_ID}`);
    assert.equal(delegatedJob.state, 'scheduled');
    console.log(`✓ (c) RFC 8693 token exchange -> gateway enqueue preserved human owner=${delegatedJob.owner.sub} with act=${delegatedJob.owner.act.sub}`);

    // (d) SCIM 2.0 Deprovisioning Hook: deactivate Alice
    const scimRes = await fetch(`${baseUrl}/scim/v2/Users/${encodeURIComponent(aliceSub)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/scim+json' },
      body: JSON.stringify({
        schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
        Operations: [{ op: 'replace', path: 'active', value: false }],
        reason: 'HR termination event (E2E test)',
      }),
    });
    assert.equal(scimRes.status, 200);
    const scimBody = await scimRes.json();
    assert.equal(scimBody.active, false);
    const offExt = scimBody['urn:ietf:params:scim:schemas:extension:ojs:1.0:Offboarding'];
    assert.ok(offExt.flagged_job_ids.includes(delegatedJob.id));

    // Verify delegatedJob is now suspended_owner_offboarded & owner_review_required=true
    const flaggedRes = await fetch(`${baseUrl}/ojs/v1/jobs/${delegatedJob.id}`);
    const { job: flaggedJob } = await flaggedRes.json();
    assert.equal(flaggedJob.state, 'suspended_owner_offboarded');
    assert.equal(flaggedJob.owner_review_required, true);

    // Verify new enqueues under deactivated Alice are rejected with 403 OJS_OWNER_DEACTIVATED
    const blockedRes = await fetch(`${baseUrl}/ojs/v1/jobs`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/openjobspec+json',
        Authorization: `Bearer ${aliceToken}`,
      },
      body: JSON.stringify({ type: 'hello.world', args: [{ name: 'ShouldFail' }] }),
    });
    assert.equal(blockedRes.status, 403);
    const blockedBody = await blockedRes.json();
    assert.equal(blockedBody.error.code, 'OJS_OWNER_DEACTIVATED');

    // Reassign suspended job to Bob -> clears review flag & restores scheduled state
    const reassignRes = await fetch(`${baseUrl}/ojs/v1/jobs/${delegatedJob.id}/reassign`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${bobToken}`,
      },
      body: JSON.stringify({ note: 'Taking over Alice scheduled job after offboarding' }),
    });
    assert.equal(reassignRes.status, 200);
    const { job: reassignedJob } = await reassignRes.json();
    assert.equal(reassignedJob.owner.sub, bobSub);
    assert.equal(reassignedJob.scheduled_by.sub, aliceSub); // immutable original scheduler
    assert.equal(reassignedJob.owner_review_required, false);
    assert.equal(reassignedJob.state, 'scheduled');
    console.log(`✓ (d) SCIM offboarding flagged job -> blocked new Alice enqueues (403) -> reassigned to ${bobSub} (scheduled_by preserved as ${aliceSub})`);

    console.log('\nALL E2E CHECKS PASSED!');
  } finally {
    if (child) {
      child.kill('SIGTERM');
    }
    if (tmpDir) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }
}

run().catch((err) => {
  console.error('[E2E FAILED]', err);
  process.exit(1);
});
