import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import {
  createRemoteJWKSet,
  jwtVerify,
  type JWTVerifyGetKey,
  type KeyLike,
} from 'jose';
import type { EnqueueMiddleware, Job } from '@openjobspec/sdk';
import type { OjsActorClaim, OjsOwner } from './types.js';
import type { OjsOwnershipStore } from './ojs-store.js';

export interface OidcVerifierConfig {
  issuer: string;
  audience: string;
  /** Local key (for embedded mock IdP) OR remote JWKS URL. */
  localPublicKey?: KeyLike;
  jwksUri?: string;
  store?: OjsOwnershipStore;
}

export interface AuthenticatedRequest extends Request {
  ojsOwner?: OjsOwner;
  rawBearerToken?: string;
}

function parseActorClaim(raw: unknown): OjsActorClaim | undefined {
  if (!raw || typeof raw !== 'object') return undefined;
  const obj = raw as Record<string, unknown>;
  if (typeof obj.sub !== 'string' || !obj.sub.trim()) return undefined;
  return {
    sub: obj.sub.trim(),
    ...(typeof obj.iss === 'string' ? { iss: obj.iss } : {}),
    ...(typeof obj.azp === 'string' ? { azp: obj.azp } : {}),
    ...(typeof obj.client_id === 'string' ? { client_id: obj.client_id } : {}),
    ...(obj.act ? { act: parseActorClaim(obj.act) } : {}),
  };
}

export class OidcOwnerError extends Error {
  constructor(
    public readonly statusCode: number,
    public readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = 'OidcOwnerError';
  }
}

export function createOidcTokenVerifier(config: OidcVerifierConfig) {
  const keyResolver: KeyLike | JWTVerifyGetKey =
    config.localPublicKey ??
    createRemoteJWKSet(
      new URL(config.jwksUri ?? `${config.issuer.replace(/\/+$/, '')}/.well-known/jwks.json`),
    );

  return async function verifyBearerToken(token: string): Promise<OjsOwner> {
    if (!token || !token.trim()) {
      throw new OidcOwnerError(401, 'OJS_AUTH_MISSING', 'Authorization Bearer JWT is required');
    }

    let payload: Record<string, unknown>;
    let protectedHeader: { alg?: string; kid?: string };
    try {
      const verified = await jwtVerify(token, keyResolver as KeyLike, {
        issuer: config.issuer,
        audience: config.audience,
        algorithms: ['RS256'],
        clockTolerance: '5s',
      });
      payload = verified.payload as Record<string, unknown>;
      protectedHeader = verified.protectedHeader;
    } catch (err) {
      throw new OidcOwnerError(
        401,
        'OJS_AUTH_INVALID',
        `OIDC JWT validation failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    }

    const sub = typeof payload.sub === 'string' ? payload.sub.trim() : '';
    const iss = typeof payload.iss === 'string' ? payload.iss.trim() : '';
    if (!sub || !iss) {
      throw new OidcOwnerError(
        401,
        'OJS_OWNER_MISSING',
        'Validated OIDC token MUST contain non-empty iss and sub claims',
      );
    }

    // Reject raw un-exchanged agent actor tokens — agents MUST use RFC 8693
    // token exchange so the top-level sub identifies the human owner.
    if (payload.token_use === 'agent_actor' || sub.startsWith('agent:')) {
      throw new OidcOwnerError(
        403,
        'OJS_HUMAN_OWNER_REQUIRED',
        'Agent/service-account tokens cannot own jobs directly; use RFC 8693 token exchange to bind a human subject (sub) with an actor (act) claim',
      );
    }

    const ownerId = `${iss}#${sub}`;
    if (config.store?.isOwnerDeactivated(ownerId)) {
      throw new OidcOwnerError(
        403,
        'OJS_OWNER_DEACTIVATED',
        `Owner ${ownerId} has been deactivated/offboarded and cannot enqueue new jobs`,
      );
    }

    const tokenSha256 = crypto.createHash('sha256').update(token).digest('hex');
    const act = parseActorClaim(payload.act);

    return {
      sub,
      iss,
      id: ownerId,
      type: 'human',
      ...(typeof payload.azp === 'string'
        ? { azp: payload.azp }
        : typeof payload.client_id === 'string'
          ? { azp: payload.client_id }
          : {}),
      ...(typeof payload.name === 'string' ? { display_name: payload.name } : {}),
      ...(act ? { act } : {}),
      attested_at: new Date().toISOString(),
      proof: {
        alg: protectedHeader.alg ?? 'RS256',
        kid: protectedHeader.kid ?? 'unknown',
        ...(typeof payload.jti === 'string' ? { jti: payload.jti } : {}),
        ...(typeof payload.iat === 'number' ? { iat: payload.iat } : {}),
        ...(typeof payload.exp === 'number' ? { exp: payload.exp } : {}),
        token_sha256: tokenSha256,
      },
    };
  };
}

/**
 * Express hard-gate middleware: rejects any request without a valid OIDC JWT
 * whose human `sub` is active, and attaches `req.ojsOwner`.
 */
export function createOidcHardGateMiddleware(
  verifyBearerToken: (token: string) => Promise<OjsOwner>,
) {
  return async (req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> => {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      res.status(401).json({
        error: {
          code: 'OJS_AUTH_MISSING',
          message: 'Missing Authorization: Bearer <OIDC JWT> header',
          retryable: false,
        },
      });
      return;
    }

    const token = authHeader.slice('Bearer '.length).trim();
    try {
      const owner = await verifyBearerToken(token);
      req.ojsOwner = owner;
      req.rawBearerToken = token;
      next();
    } catch (err) {
      if (err instanceof OidcOwnerError) {
        res.status(err.statusCode).json({
          error: {
            code: err.code,
            message: err.message,
            retryable: false,
          },
        });
        return;
      }
      res.status(401).json({
        error: {
          code: 'OJS_AUTH_INVALID',
          message: err instanceof Error ? err.message : 'Token validation failed',
          retryable: false,
        },
      });
    }
  };
}

/**
 * @openjobspec/sdk EnqueueMiddleware that injects the validated OIDC human owner
 * onto every outgoing Job envelope before OJSClient transmits it to the queue.
 */
export function createOidcOwnerEnqueueMiddleware(owner: OjsOwner): EnqueueMiddleware {
  return async (job: Job, next: (j: Job) => Promise<Job | null>): Promise<Job | null> => {
    const enriched: Job = {
      ...job,
      owner,
      meta: {
        ...(job.meta ?? {}),
        owner_id: owner.id,
        owner_sub: owner.sub,
        ...(owner.act ? { actor_sub: owner.act.sub } : {}),
      },
    };
    return next(enriched);
  };
}
