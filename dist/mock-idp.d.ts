import { type Router } from 'express';
import { type JWK, type KeyLike } from 'jose';
export interface MockIdpConfig {
    issuer: string;
    audience: string;
}
export interface MockIdpInstance {
    issuer: string;
    audience: string;
    kid: string;
    publicJwk: JWK;
    publicKey: KeyLike;
    router: Router;
    mintHumanToken(params: {
        sub: string;
        name?: string;
        email?: string;
        azp?: string;
        expiresIn?: string;
        scope?: string;
    }): Promise<string>;
    mintAgentToken(params: {
        sub: string;
        azp?: string;
        expiresIn?: string;
    }): Promise<string>;
    exchangeToken(params: {
        subjectToken: string;
        actorToken: string;
        scope?: string;
        expiresIn?: string;
    }): Promise<{
        access_token: string;
        issued_token_type: string;
        token_type: string;
        expires_in: number;
    }>;
}
export declare function createMockIdp(config: MockIdpConfig): Promise<MockIdpInstance>;
