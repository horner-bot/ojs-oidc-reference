import type { NextFunction, Request, Response } from 'express';
import { type KeyLike } from 'jose';
import type { EnqueueMiddleware } from '@openjobspec/sdk';
import type { OjsOwner } from './types.js';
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
export declare class OidcOwnerError extends Error {
    readonly statusCode: number;
    readonly code: string;
    constructor(statusCode: number, code: string, message: string);
}
export declare function createOidcTokenVerifier(config: OidcVerifierConfig): (token: string) => Promise<OjsOwner>;
/**
 * Express hard-gate middleware: rejects any request without a valid OIDC JWT
 * whose human `sub` is active, and attaches `req.ojsOwner`.
 */
export declare function createOidcHardGateMiddleware(verifyBearerToken: (token: string) => Promise<OjsOwner>): (req: AuthenticatedRequest, res: Response, next: NextFunction) => Promise<void>;
/**
 * @openjobspec/sdk EnqueueMiddleware that injects the validated OIDC human owner
 * onto every outgoing Job envelope before OJSClient transmits it to the queue.
 */
export declare function createOidcOwnerEnqueueMiddleware(owner: OjsOwner): EnqueueMiddleware;
