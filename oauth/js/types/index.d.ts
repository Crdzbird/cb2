import type { Cb2, Claims, LocalKey, PublicKey, Rules, SecretKey } from "cb2";
import type { CryptoKey, JSONWebKeySet, JWK, JWTPayload, KeyObject } from "jose";

/** The OAuth error to answer with. */
export type OAuthErrorCode =
    | "invalid_token"
    | "invalid_scope"
    | "invalid_target"
    | "invalid_request"
    | "insufficient_scope"
    | "temporarily_unavailable";

/** A refusal: code is for the answer, reason for your log. */
export declare class OAuthError extends Error {
    constructor(code: OAuthErrorCode, reason: string, options?: ErrorOptions);
    readonly code: OAuthErrorCode;
    readonly reason: string;
}

/** Finds a key by the id a token names. */
export interface KeyFinder {
    find(id: string): PublicKey | LocalKey | undefined | Promise<PublicKey | LocalKey | undefined>;
}

export interface AccessTokenOptions {
    /** Your issuer. */
    issuer: string;
    /** The keys accepted; the first issues. PublicKeys or remoteKeys() for a service that only checks. */
    keys: readonly (LocalKey | SecretKey | PublicKey)[] | KeyFinder;
    /** Seconds a new token lives, default 900. */
    lifetime?: number;
    /** Unix seconds, for tests. */
    clock?: () => number;
}

export interface IssueOptions {
    subject: string;
    clientId: string;
    /** The one service the token is for. */
    audience: string;
    /** Names separated by one space. */
    scope?: string;
    lifetime?: number;
    /** Unix seconds the token may not outlive. */
    notAfter?: number;
    /** The key the token is tied to, see docs/SENDER_CONSTRAINT.md. */
    cnf?: string;
    /** Claims of your own. */
    claims?: Claims;
}

export interface Issued {
    token: string;
    expiresIn: number;
    scope: string;
}

export interface VerifyOptions {
    /** The service that checks, or a list of which the token has to name one. */
    audience: string | readonly string[];
    /** Scopes the token has to have. */
    scope?: string;
    /** proof, request and proofReplay of a token tied to a client, and other rules of cb2. */
    rules?: Omit<Rules, "issuer" | "audience" | "now" | "allow_any_issuer" | "allow_any_audience">;
}

/** Issues and checks OAuth access tokens in the cb2 format. */
export declare class AccessTokens {
    constructor(cb2: Cb2, options: AccessTokenOptions);
    readonly issuer: string;
    issue(options: IssueOptions): Issued;
    verify(token: string, options: VerifyOptions): Promise<Claims>;
}

export interface JwtIssuer {
    /** The exact iss of the provider. */
    issuer: string;
    /** What the provider writes into aud: the name of your service, or for ID tokens the id of your client. */
    audience: string;
    /** The signature algorithms accepted, such as ["RS256"]. */
    algorithms: readonly string[];
    /** The address of the provider's keys. */
    jwksUri?: string;
    /** The keys themselves, in place of an address. */
    jwks?: JSONWebKeySet;
    /** Which of its tokens are taken, default "access_token". "id_token" is for signing in. */
    accepts?: "access_token" | "id_token";
    /** The typ its tokens have, default "at+jwt", and "JWT" for ID tokens. */
    type?: string;
    /** For ID tokens: other clients of yours that may stand in azp, such as a phone app. */
    clients?: readonly string[];
    /** For ID tokens: the scopes a user who signed in gets. */
    scopes?: readonly string[] | ((claims: JWTPayload) => string[]);
    /** Makes the subject of your token; required with more than one issuer. */
    subject?: (claims: JWTPayload) => string;
}

export interface VerifiedJwt {
    claims: JWTPayload;
    issuer: string;
    subject: string;
    clientId: string;
    scope: string[];
}

export interface JwtChecks {
    /** You checked the proof of a token tied to a client. */
    proofChecked?: boolean;
    /** The nonce sent with the login an ID token is from. */
    nonce?: string;
    /** The kind of token this has to be, when you know it. */
    kind?: "access_token" | "id_token";
}

/** Checks the tokens of login providers. */
export declare class JwtVerifier {
    constructor(options: { issuers: readonly JwtIssuer[]; clockSkew?: number; clock?: () => number });
    verify(token: string, options?: JwtChecks): Promise<VerifiedJwt>;
}

export interface Service {
    /** The scopes tokens for it may have; all when absent. */
    scopes?: readonly string[];
    /** Seconds a token for it lives. */
    lifetime?: number;
}

export type Services = readonly string[] | Readonly<Record<string, Service>>;

export interface ExchangeOptions {
    audience?: string | null;
    scope?: string;
}

/** Way 1: the JWT of a login provider becomes a cb2 token. */
export declare class Exchange {
    constructor(options: { jwts: JwtVerifier; tokens: AccessTokens; audiences: Services; copy?: readonly string[] });
    exchange(jwt: string, options: ExchangeOptions & JwtChecks): Promise<Issued>;
}

export interface Signing {
    issuer: string;
    key: CryptoKey | KeyObject | JWK | Uint8Array;
    keyId: string;
    algorithm: string;
}

/** Way 3: a cb2 token becomes a JWT for an outside service. */
export declare class HandOut {
    constructor(options: {
        tokens: AccessTokens;
        accepts: readonly string[];
        signing: Signing;
        audiences: Services;
        copy?: readonly string[];
        lifetime?: number;
        clock?: () => number;
    });
    exchange(token: string, options: ExchangeOptions & { rules?: VerifyOptions["rules"] }): Promise<Issued>;
}

export type Introspection =
    | { active: false }
    | {
        active: true;
        token_type: "Bearer";
        iss: string;
        sub: string;
        aud: string;
        exp: number;
        iat: number;
        jti: string;
        client_id: string;
        scope?: string;
    };

/** Way 2: the answer to a service that asks about a token. audience is the service that asks. */
export declare function introspect(tokens: AccessTokens, token: string, options: { audience: string }): Promise<Introspection>;

export interface KeyList {
    keys: { kid: string | null; key: string }[];
}

/** The document with your public keys. */
export declare function keyList(cb2: Cb2, keys: readonly (SecretKey | PublicKey)[]): KeyList;

/** The keys behind the address of such a document. */
export declare function remoteKeys(
    cb2: Cb2,
    address: string,
    options?: { fetch?: typeof fetch; clock?: () => number },
): KeyFinder;

export interface EndpointAnswer {
    status: number;
    body: Record<string, string | number>;
    /** The refusal, for your log. */
    refusal?: OAuthError;
}

/** Ways 1 and 3 at a token endpoint (RFC 8693). */
export declare function tokenEndpoint(
    form: string | URLSearchParams | Record<string, string>,
    ways: { exchange?: Exchange; handOut?: HandOut; nonce?: string },
): Promise<EndpointAnswer>;
