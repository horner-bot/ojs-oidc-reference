import express from 'express';
import { createMockIdp } from './mock-idp.js';
import { createOidcHardGateMiddleware, createOidcTokenVerifier, } from './oidc-middleware.js';
import { OjsOwnershipStore } from './ojs-store.js';
import { enqueueWithOidcOwner } from './ojs-gateway-client.js';
const PORT = Number(process.env.PORT ?? 8787);
const HOST = process.env.HOST ?? '0.0.0.0';
const PUBLIC_BASE_URL = (process.env.PUBLIC_BASE_URL ?? process.env.OIDC_AUDIENCE ?? `http://127.0.0.1:${PORT}`).replace(/\/+$/, '');
const OIDC_ISSUER = (process.env.OIDC_ISSUER ?? `${PUBLIC_BASE_URL}/idp`).replace(/\/+$/, '');
const OIDC_AUDIENCE = (process.env.OIDC_AUDIENCE ?? PUBLIC_BASE_URL).replace(/\/+$/, '');
const ENABLE_MOCK_IDP = (process.env.ENABLE_MOCK_IDP ?? 'true').toLowerCase() !== 'false';
const DATA_PATH = process.env.DATA_PATH ?? './data/ojs-state.json';
const INTERNAL_OJS_URL = `http://127.0.0.1:${PORT}`;
async function start() {
    const app = express();
    // Accept JSON, OJS wire media type, SCIM media type, and OAuth form posts
    app.use(express.json({
        type: ['application/json', 'application/openjobspec+json', 'application/scim+json'],
        limit: '1mb',
    }));
    app.use(express.urlencoded({ extended: false }));
    const store = new OjsOwnershipStore(DATA_PATH);
    // Embedded local mock OIDC IdP (for PoC / self-contained testing)
    const mockIdp = ENABLE_MOCK_IDP
        ? await createMockIdp({ issuer: OIDC_ISSUER, audience: OIDC_AUDIENCE })
        : undefined;
    if (mockIdp) {
        app.use('/idp', mockIdp.router);
    }
    const verifyBearerToken = createOidcTokenVerifier({
        issuer: OIDC_ISSUER,
        audience: OIDC_AUDIENCE,
        localPublicKey: mockIdp?.publicKey,
        jwksUri: process.env.OIDC_JWKS_URI,
        store,
    });
    const requireOidcOwner = createOidcHardGateMiddleware(verifyBearerToken);
    // ---- Landing & Health ----
    app.get('/', (_req, res) => {
        res.json({
            service: 'ojs-oidc-reference',
            description: 'Open Job Spec (OJS) reference implementation with mandatory OIDC human ownership, RFC 8693 token exchange, and SCIM 2.0 offboarding',
            spec_version: '1.0',
            sdk: '@openjobspec/sdk@0.5.0',
            oidc: {
                issuer: OIDC_ISSUER,
                audience: OIDC_AUDIENCE,
                mock_idp_enabled: Boolean(mockIdp),
                discovery: mockIdp ? `${OIDC_ISSUER}/.well-known/openid-configuration` : undefined,
                jwks: mockIdp ? `${OIDC_ISSUER}/.well-known/jwks.json` : process.env.OIDC_JWKS_URI,
                token_endpoint: mockIdp ? `${OIDC_ISSUER}/oauth/token` : undefined,
            },
            endpoints: {
                health: '/health',
                ojs_health: '/ojs/v1/health',
                ojs_manifest: '/ojs/manifest',
                ojs_enqueue: 'POST /ojs/v1/jobs (OIDC Bearer JWT required)',
                gateway_enqueue: 'POST /api/v1/enqueue (wraps @openjobspec/sdk OJSClient + OIDC middleware)',
                ojs_jobs: 'GET /ojs/v1/jobs',
                ojs_job: 'GET /ojs/v1/jobs/:id',
                ojs_audit: 'GET /ojs/v1/jobs/:id/audit',
                ojs_reassign: 'POST /ojs/v1/jobs/:id/reassign (OIDC Bearer JWT required)',
                ojs_cancel: 'POST /ojs/v1/jobs/:id/cancel (OIDC Bearer JWT required)',
                scim_patch_user: 'PATCH /scim/v2/Users/:id',
                scim_offboard: 'POST /scim/v2/Users/offboard',
                offboarding_events: 'POST /v1/offboarding/events',
                review_queue: 'GET /v1/offboarding/review-queue',
            },
        });
    });
    const healthPayload = () => ({
        status: 'ok',
        version: '0.1.0',
        ojs_spec_version: '1.0',
        sdk_version: '0.5.0',
        oidc_issuer: OIDC_ISSUER,
        mock_idp_enabled: Boolean(mockIdp),
        backend: { type: 'ojs-ownership-store', status: 'ok' },
    });
    app.get('/health', (_req, res) => res.json(healthPayload()));
    app.get('/ojs/v1/health', (_req, res) => res.json(healthPayload()));
    app.get('/ojs/manifest', (_req, res) => {
        res.json({
            specversion: '1.0',
            implementation: 'ojs-oidc-reference',
            version: '0.1.0',
            conformance_level: 'core+ownership-rfc',
            extensions: ['ext_owner_oidc', 'ext_offboarding_scim'],
            oidc: {
                issuer: OIDC_ISSUER,
                audience: OIDC_AUDIENCE,
                token_exchange_rfc8693: true,
            },
        });
    });
    // ---- Ozwell Gateway Wrapper (uses @openjobspec/sdk OJSClient + EnqueueMiddleware) ----
    app.post('/api/v1/enqueue', requireOidcOwner, async (req, res) => {
        try {
            const body = (req.body ?? {});
            if (!body.type || typeof body.type !== 'string') {
                res.status(400).json({
                    error: { code: 'OJS_INVALID_JOB', message: 'type is required', retryable: false },
                });
                return;
            }
            const args = Array.isArray(body.args) ? body.args : body.args !== undefined ? [body.args] : [];
            const job = await enqueueWithOidcOwner({
                ojsBaseUrl: INTERNAL_OJS_URL,
                bearerToken: req.rawBearerToken,
                owner: req.ojsOwner,
                type: body.type,
                args,
                options: {
                    ...(body.queue ? { queue: body.queue } : {}),
                    ...(body.delay ? { delay: body.delay } : {}),
                    ...(body.priority !== undefined ? { priority: body.priority } : {}),
                    ...(body.timeout !== undefined ? { timeout: body.timeout } : {}),
                    ...(body.tags ? { tags: body.tags } : {}),
                    ...(body.meta ? { meta: body.meta } : {}),
                },
            });
            res.status(201).json({ job });
        }
        catch (err) {
            res.status(500).json({
                error: {
                    code: 'OJS_ENQUEUE_FAILED',
                    message: err instanceof Error ? err.message : String(err),
                    retryable: false,
                },
            });
        }
    });
    // ---- OJS Core Protocol Endpoints (OIDC Hard-Gated on Enqueue) ----
    app.post('/ojs/v1/jobs', requireOidcOwner, (req, res) => {
        const body = (req.body ?? {});
        const type = typeof body.type === 'string' ? body.type.trim() : '';
        if (!type) {
            res.status(400).json({
                error: { code: 'OJS_INVALID_JOB', message: 'Job type is required', retryable: false },
            });
            return;
        }
        // Server-side hard gate ALWAYS derives owner from the validated JWT,
        // ignoring any spoofed owner field in the request body.
        const owner = req.ojsOwner;
        const opts = (body.options && typeof body.options === 'object' ? body.options : {});
        let scheduledAt = typeof opts.delay_until === 'string'
            ? opts.delay_until
            : typeof body.scheduled_at === 'string'
                ? body.scheduled_at
                : undefined;
        if (!scheduledAt && typeof body.delay === 'string') {
            const m = /^PT(\d+)S$/i.exec(body.delay) ?? /^(\d+)s$/i.exec(body.delay);
            if (m) {
                scheduledAt = new Date(Date.now() + Number(m[1]) * 1000).toISOString();
            }
        }
        const job = store.enqueueJob({
            id: typeof body.id === 'string' ? body.id : undefined,
            type,
            queue: typeof opts.queue === 'string' ? opts.queue : typeof body.queue === 'string' ? body.queue : 'default',
            args: Array.isArray(body.args) ? body.args : [],
            meta: body.meta && typeof body.meta === 'object' ? body.meta : undefined,
            priority: typeof opts.priority === 'number' ? opts.priority : typeof body.priority === 'number' ? body.priority : undefined,
            timeout: typeof opts.timeout_ms === 'number' ? opts.timeout_ms : typeof body.timeout === 'number' ? body.timeout : undefined,
            scheduled_at: scheduledAt,
            expires_at: typeof opts.expires_at === 'string' ? opts.expires_at : typeof body.expires_at === 'string' ? body.expires_at : undefined,
            tags: Array.isArray(opts.tags) ? opts.tags : Array.isArray(body.tags) ? body.tags : undefined,
            owner,
        });
        res.status(201).type('application/openjobspec+json').json({ job });
    });
    app.get('/ojs/v1/jobs', (req, res) => {
        const ownerSub = typeof req.query.owner_sub === 'string' ? req.query.owner_sub : undefined;
        const ownerId = typeof req.query.owner_id === 'string' ? req.query.owner_id : undefined;
        const state = typeof req.query.state === 'string' ? req.query.state : undefined;
        const queue = typeof req.query.queue === 'string' ? req.query.queue : undefined;
        const reviewRequired = req.query.review_required === 'true'
            ? true
            : req.query.review_required === 'false'
                ? false
                : undefined;
        const jobs = store.listJobs({ ownerSub, ownerId, state, reviewRequired, queue });
        res.json({ jobs, count: jobs.length });
    });
    app.get('/ojs/v1/jobs/:id', (req, res) => {
        const job = store.getJob(String(req.params.id));
        if (!job) {
            res.status(404).json({ error: { code: 'OJS_JOB_NOT_FOUND', message: 'Job not found' } });
            return;
        }
        res.type('application/openjobspec+json').json({ job });
    });
    app.get('/ojs/v1/jobs/:id/audit', (req, res) => {
        const audit = store.getAuditTrail(String(req.params.id));
        if (!audit) {
            res.status(404).json({ error: { code: 'OJS_JOB_NOT_FOUND', message: 'Job not found' } });
            return;
        }
        res.json(audit);
    });
    app.post('/ojs/v1/jobs/:id/reassign', requireOidcOwner, (req, res) => {
        try {
            const body = (req.body ?? {});
            // If new_owner_sub is omitted, the authenticated reviewer assumes ownership.
            const reviewer = req.ojsOwner;
            const newOwner = body.new_owner_sub && body.new_owner_sub !== reviewer.sub
                ? {
                    ...reviewer,
                    sub: body.new_owner_sub,
                    iss: body.new_owner_iss ?? reviewer.iss,
                    id: `${body.new_owner_iss ?? reviewer.iss}#${body.new_owner_sub}`,
                    display_name: body.new_owner_name ?? body.new_owner_sub,
                    attested_at: new Date().toISOString(),
                }
                : reviewer;
            const job = store.reassignJob({
                jobId: String(req.params.id),
                newOwner,
                reviewedBy: reviewer,
                note: body.note,
            });
            res.json({ job });
        }
        catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            if (msg === 'JOB_NOT_FOUND') {
                res.status(404).json({ error: { code: 'OJS_JOB_NOT_FOUND', message: 'Job not found' } });
                return;
            }
            if (msg === 'NEW_OWNER_DEACTIVATED') {
                res.status(403).json({
                    error: {
                        code: 'OJS_OWNER_DEACTIVATED',
                        message: 'Cannot reassign job to a deactivated owner',
                    },
                });
                return;
            }
            res.status(400).json({ error: { code: 'OJS_REASSIGN_FAILED', message: msg } });
        }
    });
    const handleCancel = (req, res) => {
        const body = (req.body ?? {});
        const job = store.cancelJob({
            jobId: String(req.params.id),
            actorSub: req.ojsOwner?.sub ?? 'anonymous',
            actorIss: req.ojsOwner?.iss ?? OIDC_ISSUER,
            actorChain: req.ojsOwner?.act,
            reason: body.reason,
        });
        if (!job) {
            res.status(404).json({ error: { code: 'OJS_JOB_NOT_FOUND', message: 'Job not found' } });
            return;
        }
        res.type('application/openjobspec+json').json({ job });
    };
    app.post('/ojs/v1/jobs/:id/cancel', requireOidcOwner, handleCancel);
    app.delete('/ojs/v1/jobs/:id', requireOidcOwner, handleCancel);
    // ---- OJS Worker Protocol ----
    app.post('/ojs/v1/workers/fetch', (req, res) => {
        const body = (req.body ?? {});
        const jobs = store.fetchJobs({
            queues: Array.isArray(body.queues) ? body.queues : ['default'],
            workerId: typeof body.worker_id === 'string' ? body.worker_id : 'ojs-worker',
            count: typeof body.count === 'number' ? body.count : 1,
        });
        res.type('application/openjobspec+json').json({ jobs });
    });
    app.post('/ojs/v1/workers/ack', (req, res) => {
        const body = (req.body ?? {});
        if (!body.job_id) {
            res.status(400).json({ error: { code: 'OJS_INVALID_REQUEST', message: 'job_id required' } });
            return;
        }
        const job = store.ackJob(body.job_id, body.result, body.worker_id);
        if (!job) {
            res.status(404).json({ error: { code: 'OJS_JOB_NOT_FOUND', message: 'Job not found' } });
            return;
        }
        res.type('application/openjobspec+json').json({ job });
    });
    app.post('/ojs/v1/workers/nack', (req, res) => {
        const body = (req.body ?? {});
        if (!body.job_id) {
            res.status(400).json({ error: { code: 'OJS_INVALID_REQUEST', message: 'job_id required' } });
            return;
        }
        const job = store.nackJob(body.job_id, body.error ?? { message: 'Worker reported failure' }, body.worker_id);
        if (!job) {
            res.status(404).json({ error: { code: 'OJS_JOB_NOT_FOUND', message: 'Job not found' } });
            return;
        }
        res.type('application/openjobspec+json').json({ job });
    });
    app.post('/ojs/v1/workers/heartbeat', (_req, res) => {
        res.json({ ok: true, timestamp: new Date().toISOString() });
    });
    // ---- SCIM 2.0 & Offboarding Deprovisioning Hooks ----
    /**
     * Standard SCIM 2.0 PatchOp: PATCH /scim/v2/Users/:id
     * Supports Operations: [{ op: "replace", path: "active", value: false }]
     * or direct { active: false }.
     */
    app.patch('/scim/v2/Users/:id', (req, res) => {
        const sub = String(req.params.id);
        const body = (req.body ?? {});
        let deactivated = body.active === false;
        if (Array.isArray(body.Operations)) {
            for (const op of body.Operations) {
                if (op.path === 'active' && op.value === false) {
                    deactivated = true;
                }
                if (!op.path &&
                    op.value &&
                    typeof op.value === 'object' &&
                    op.value.active === false) {
                    deactivated = true;
                }
            }
        }
        if (!deactivated) {
            res.json({
                schemas: ['urn:ietf:params:scim:schemas:core:2.0:User'],
                id: sub,
                active: true,
                flagged_jobs_count: 0,
            });
            return;
        }
        const result = store.deactivateOwner({
            iss: body.issuer ?? OIDC_ISSUER,
            sub,
            externalId: body.externalId ?? sub,
            reason: body.reason ?? 'SCIM 2.0 User active=false',
            triggeredBy: 'scim-patch-user',
            source: 'scim_patch',
        });
        res.type('application/scim+json').json({
            schemas: ['urn:ietf:params:scim:schemas:core:2.0:User'],
            id: sub,
            externalId: result.record.external_id,
            active: false,
            'urn:ietf:params:scim:schemas:extension:ojs:1.0:Offboarding': {
                owner_id: result.record.owner_id,
                deactivated_at: result.record.deactivated_at,
                flagged_jobs_count: result.flagged_jobs.length,
                flagged_job_ids: result.record.flagged_job_ids,
            },
        });
    });
    app.post('/scim/v2/Users/offboard', (req, res) => {
        const body = (req.body ?? {});
        const sub = (body.sub ?? body.id ?? body.externalId ?? '').trim();
        if (!sub) {
            res.status(400).json({
                schemas: ['urn:ietf:params:scim:api:messages:2.0:Error'],
                status: '400',
                detail: 'sub (or id / externalId) is required',
            });
            return;
        }
        const result = store.deactivateOwner({
            iss: body.iss ?? OIDC_ISSUER,
            sub,
            externalId: body.externalId ?? sub,
            reason: body.reason,
            triggeredBy: body.triggered_by,
            source: 'scim_offboard',
        });
        res.status(200).json({
            status: 'offboarded',
            owner: result.record,
            flagged_jobs_count: result.flagged_jobs.length,
            flagged_jobs: result.flagged_jobs.map((j) => ({
                id: j.id,
                type: j.type,
                state: j.state,
                owner_review_required: j.owner_review_required,
            })),
        });
    });
    app.post('/v1/offboarding/events', (req, res) => {
        const body = (req.body ?? {});
        const sub = body.subject?.sub?.trim();
        if (!sub) {
            res.status(400).json({
                error: { code: 'OJS_INVALID_EVENT', message: 'subject.sub is required' },
            });
            return;
        }
        const result = store.deactivateOwner({
            iss: body.subject?.iss ?? OIDC_ISSUER,
            sub,
            externalId: body.subject?.external_id,
            reason: body.reason ?? `Offboarding event: ${body.event_type ?? 'identity.deactivated'}`,
            triggeredBy: body.triggered_by ?? 'offboarding-webhook',
            source: 'offboarding_webhook',
        });
        res.status(200).json({
            event_type: body.event_type ?? 'identity.deactivated',
            processed: true,
            owner: result.record,
            flagged_jobs_count: result.flagged_jobs.length,
            flagged_job_ids: result.record.flagged_job_ids,
        });
    });
    app.get('/v1/offboarding/review-queue', (_req, res) => {
        const flagged = store.listJobs({ reviewRequired: true });
        res.json({
            count: flagged.length,
            deactivated_owners: store.listDeactivatedOwners(),
            jobs: flagged,
        });
    });
    // ---- Built-in Demo Worker Loop ----
    // Processes available `hello.world` and `demo.echo` jobs on the default queue.
    // Respects offboarding: store.fetchJobs() NEVER returns suspended_owner_offboarded jobs.
    const workerTimer = setInterval(() => {
        const claimed = store.fetchJobs({
            queues: ['default'],
            workerId: 'ojs-builtin-worker-1',
            count: 5,
        });
        for (const job of claimed) {
            try {
                if (job.type === 'hello.world') {
                    const payload = (job.args[0] ?? {});
                    const greeting = typeof payload.name === 'string' ? `Hello, ${payload.name}!` : 'Hello, Open Job Spec!';
                    store.ackJob(job.id, {
                        greeting,
                        owner_sub: job.owner.sub,
                        actor_sub: job.owner.act?.sub ?? null,
                        processed_at: new Date().toISOString(),
                    }, 'ojs-builtin-worker-1');
                }
                else if (job.type === 'demo.echo') {
                    store.ackJob(job.id, { echo: job.args, owner_sub: job.owner.sub, processed_at: new Date().toISOString() }, 'ojs-builtin-worker-1');
                }
                else {
                    store.ackJob(job.id, { status: 'processed', type: job.type, owner_sub: job.owner.sub }, 'ojs-builtin-worker-1');
                }
            }
            catch (err) {
                store.nackJob(job.id, { message: err instanceof Error ? err.message : String(err) }, 'ojs-builtin-worker-1');
            }
        }
    }, 250);
    const server = app.listen(PORT, HOST, () => {
        console.log(`[ojs-oidc-reference] Listening on http://${HOST}:${PORT}`);
        console.log(`[ojs-oidc-reference] OIDC Issuer: ${OIDC_ISSUER} | Audience: ${OIDC_AUDIENCE}`);
        console.log(`[ojs-oidc-reference] Data path: ${DATA_PATH}`);
    });
    const shutdown = () => {
        clearInterval(workerTimer);
        server.close(() => process.exit(0));
    };
    process.on('SIGTERM', shutdown);
    process.on('SIGINT', shutdown);
}
start().catch((err) => {
    console.error('[ojs-oidc-reference] Fatal startup error:', err);
    process.exit(1);
});
//# sourceMappingURL=server.js.map