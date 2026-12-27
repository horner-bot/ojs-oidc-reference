import crypto from 'node:crypto';
import express from 'express';
import { exportJWK, generateKeyPair, jwtVerify, SignJWT, } from 'jose';
export async function createMockIdp(config) {
    const { publicKey, privateKey } = await generateKeyPair('RS256', {
        modulusLength: 2048,
    });
    const kid = 'ojs-mock-idp-rs256-1';
    const jwk = await exportJWK(publicKey);
    jwk.kid = kid;
    jwk.alg = 'RS256';
    jwk.use = 'sig';
    async function mintHumanToken(params) {
        const jti = crypto.randomUUID();
        return new SignJWT({
            token_use: 'human_access',
            azp: params.azp ?? 'ozwell-gateway',
            scope: params.scope ?? 'ojs:jobs:write ojs:jobs:read',
            ...(params.name ? { name: params.name } : {}),
            ...(params.email ? { email: params.email } : {}),
        })
            .setProtectedHeader({ alg: 'RS256', kid, typ: 'JWT' })
            .setIssuer(config.issuer)
            .setSubject(params.sub)
            .setAudience(config.audience)
            .setJti(jti)
            .setIssuedAt()
            .setExpirationTime(params.expiresIn ?? '1h')
            .sign(privateKey);
    }
    async function mintAgentToken(params) {
        const jti = crypto.randomUUID();
        return new SignJWT({
            token_use: 'agent_actor',
            azp: params.azp ?? params.sub,
            scope: 'ojs:token:exchange',
        })
            .setProtectedHeader({ alg: 'RS256', kid, typ: 'JWT' })
            .setIssuer(config.issuer)
            .setSubject(params.sub)
            .setAudience(config.audience)
            .setJti(jti)
            .setIssuedAt()
            .setExpirationTime(params.expiresIn ?? '1h')
            .sign(privateKey);
    }
    /**
     * RFC 8693 OAuth 2.0 Token Exchange:
     * Exchanges a human subject_token + agent actor_token into a delegated JWT
     * whose `sub` remains the human and whose `act` claim carries the agent
     * (preserving nested `act` chains if subject_token was already delegated).
     */
    async function exchangeToken(params) {
        const { payload: subjectPayload } = await jwtVerify(params.subjectToken, publicKey, {
            issuer: config.issuer,
            audience: config.audience,
            algorithms: ['RS256'],
        });
        if (!subjectPayload.sub) {
            throw new Error('subject_token missing sub claim');
        }
        if (subjectPayload.token_use === 'agent_actor') {
            throw new Error('subject_token must represent a human principal, not an agent_actor');
        }
        const { payload: actorPayload } = await jwtVerify(params.actorToken, publicKey, {
            issuer: config.issuer,
            audience: config.audience,
            algorithms: ['RS256'],
        });
        if (!actorPayload.sub) {
            throw new Error('actor_token missing sub claim');
        }
        const actClaim = {
            sub: actorPayload.sub,
            iss: actorPayload.iss,
            ...(typeof actorPayload.azp === 'string' ? { azp: actorPayload.azp } : {}),
            ...(subjectPayload.act && typeof subjectPayload.act === 'object'
                ? { act: subjectPayload.act }
                : {}),
        };
        const jti = crypto.randomUUID();
        const accessToken = await new SignJWT({
            token_use: 'delegated_human_access',
            azp: typeof actorPayload.azp === 'string' ? actorPayload.azp : actorPayload.sub,
            scope: params.scope ?? (typeof subjectPayload.scope === 'string' ? subjectPayload.scope : 'ojs:jobs:write ojs:jobs:read'),
            ...(typeof subjectPayload.name === 'string' ? { name: subjectPayload.name } : {}),
            ...(typeof subjectPayload.email === 'string' ? { email: subjectPayload.email } : {}),
            act: actClaim,
        })
            .setProtectedHeader({ alg: 'RS256', kid, typ: 'JWT' })
            .setIssuer(config.issuer)
            .setSubject(subjectPayload.sub)
            .setAudience(config.audience)
            .setJti(jti)
            .setIssuedAt()
            .setExpirationTime(params.expiresIn ?? '30m')
            .sign(privateKey);
        return {
            access_token: accessToken,
            issued_token_type: 'urn:ietf:params:oauth:token-type:access_token',
            token_type: 'Bearer',
            expires_in: 1800,
        };
    }
    const router = express.Router();
    router.get('/.well-known/openid-configuration', (_req, res) => {
        res.json({
            issuer: config.issuer,
            jwks_uri: `${config.issuer}/.well-known/jwks.json`,
            token_endpoint: `${config.issuer}/oauth/token`,
            response_types_supported: ['token'],
            subject_types_supported: ['public'],
            id_token_signing_alg_values_supported: ['RS256'],
            grant_types_supported: [
                'urn:ojs:params:oauth:grant-type:synthetic-human',
                'urn:ojs:params:oauth:grant-type:synthetic-agent',
                'urn:ietf:params:oauth:grant-type:token-exchange',
            ],
            claims_supported: ['iss', 'sub', 'aud', 'exp', 'iat', 'jti', 'azp', 'act', 'name', 'email', 'scope'],
        });
    });
    router.get('/.well-known/jwks.json', (_req, res) => {
        res.json({ keys: [jwk] });
    });
    router.post('/oauth/token', async (req, res) => {
        try {
            const body = (req.body ?? {});
            const grantType = body.grant_type;
            if (grantType === 'urn:ojs:params:oauth:grant-type:synthetic-human') {
                const sub = body.sub;
                if (!sub || typeof sub !== 'string' || !sub.trim()) {
                    res.status(400).json({ error: 'invalid_request', error_description: 'sub is required' });
                    return;
                }
                const token = await mintHumanToken({
                    sub: sub.trim(),
                    name: body.name,
                    email: body.email,
                    azp: body.azp ?? body.client_id,
                    expiresIn: body.expires_in,
                    scope: body.scope,
                });
                res.json({
                    access_token: token,
                    token_type: 'Bearer',
                    expires_in: 3600,
                    sub: sub.trim(),
                    iss: config.issuer,
                });
                return;
            }
            if (grantType === 'urn:ojs:params:oauth:grant-type:synthetic-agent') {
                const sub = body.sub;
                if (!sub || typeof sub !== 'string' || !sub.trim()) {
                    res.status(400).json({ error: 'invalid_request', error_description: 'sub is required' });
                    return;
                }
                const token = await mintAgentToken({
                    sub: sub.trim(),
                    azp: body.azp ?? body.client_id ?? sub.trim(),
                    expiresIn: body.expires_in,
                });
                res.json({
                    access_token: token,
                    token_type: 'Bearer',
                    expires_in: 3600,
                    sub: sub.trim(),
                    iss: config.issuer,
                });
                return;
            }
            if (grantType === 'urn:ietf:params:oauth:grant-type:token-exchange') {
                const subjectToken = body.subject_token;
                const actorToken = body.actor_token;
                if (!subjectToken || !actorToken) {
                    res.status(400).json({
                        error: 'invalid_request',
                        error_description: 'subject_token and actor_token are required for RFC 8693 token exchange',
                    });
                    return;
                }
                const exchanged = await exchangeToken({
                    subjectToken,
                    actorToken,
                    scope: body.scope,
                    expiresIn: body.expires_in,
                });
                res.json(exchanged);
                return;
            }
            res.status(400).json({
                error: 'unsupported_grant_type',
                error_description: `Unsupported grant_type: ${String(grantType)}`,
            });
        }
        catch (err) {
            res.status(400).json({
                error: 'invalid_grant',
                error_description: err instanceof Error ? err.message : String(err),
            });
        }
    });
    return {
        issuer: config.issuer,
        audience: config.audience,
        kid,
        publicJwk: jwk,
        publicKey,
        router,
        mintHumanToken,
        mintAgentToken,
        exchangeToken,
    };
}
//# sourceMappingURL=mock-idp.js.map