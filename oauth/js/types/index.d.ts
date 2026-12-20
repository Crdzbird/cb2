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
    /** 401, 403 or 503 for a service that refuses a request, and 400 for the rest. */
    readonly status: number;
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
    /** Goes before the user, as in google|123, so that no user of one provider is taken for one of another. */
    name?: string;
    /** Makes the subject of your token itself. With more than one issuer each needs this or a name. */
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
    /** Changes this one token. */
    change?: Change;
}

/** A token before it is made. Change it in place. */
export interface Draft {
    /** What it becomes. */
    readonly kind: "cb2" | "jwt";
    /** The service or partner it is for. */
    readonly audience: string;
    subject: string;
    clientId: string;
    scope: string[];
    /** Seconds; undefined for the usual. It never ends later than the old token. */
    lifetime?: number;
    /** Claims of your own. */
    claims: Record<string, unknown>;
}

/** Changes a token before it is made. claims are those of the old token, and empty for a new one. Throw to refuse. */
export type Change = (draft: Draft, claims: Record<string, any>) => void | Promise<void>;

/** Way 1: the JWT of a login provider becomes a cb2 token. */
export declare class Exchange {
    constructor(options: { jwts: JwtVerifier; tokens: AccessTokens; audiences: Services; copy?: readonly string[]; change?: Change });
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
        change?: Change;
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

/** What a provider's settings leave open: anything of JwtIssuer. */
export type ProviderOptions = Partial<JwtIssuer>;

/** Google: its ID tokens, for your client. scopes is what a user who signed in gets. */
export declare function google(clientId: string, options?: ProviderOptions): JwtIssuer;
/** Auth0: the domain of your tenant and the identifier of your API. */
export declare function auth0(domain: string, audience: string, options?: ProviderOptions): JwtIssuer;
/** Microsoft Entra: one tenant you let in and the client id of your API. */
export declare function entra(tenantId: string, audience: string, options?: ProviderOptions): JwtIssuer;
/** Keycloak: the address of the realm and the audience its mapper adds. */
export declare function keycloak(realm: string, audience: string, options?: ProviderOptions): JwtIssuer;

interface BridgeCommon {
    /** Your own name in the tokens. */
    issuer: string;
    /** The login providers whose JWTs you take. */
    trust?: readonly JwtIssuer[];
    /** What tokens may be for. */
    services: Services;
    /** Sees every token before it is made. */
    change?: Change;
    /** Seconds a new cb2 token lives, default 900. */
    lifetime?: number;
    /** Unix seconds, for tests. */
    clock?: () => number;
}

export type BridgeOptions = BridgeCommon
    & (
        | {
            /** The kcb2.local or kcb2.secret text of your key, or a list of which the first makes tokens. */
            key: string | readonly string[];
            keysAt?: undefined;
        }
        | {
            /** For a service that only checks: the address of the issuer's publicKeys(). */
            keysAt: string;
            key?: undefined;
        }
    )
    & (
        | { partners?: undefined; signing?: undefined }
        | {
            /** The outside services that get a JWT. */
            partners: Services;
            /** A key pair made for this alone: a PKCS#8 text, a JWK or a key jose takes. */
            signing: { key: string | Signing["key"]; keyId: string; algorithm: string };
        }
    );

type BridgeRules = { rules?: VerifyOptions["rules"] };

/** Everything behind one object: JWTs become cb2 tokens, cb2 tokens become JWTs, and either can be changed on the way. */
export declare class Bridge {
    constructor(cb2: Cb2, options: BridgeOptions);
    /** A provider's JWT becomes a cb2 token for a service. */
    fromJwt(jwt: string, service: string, options?: { scope?: string; change?: Change } & JwtChecks): Promise<string>;
    /** A cb2 token becomes a JWT for a partner. */
    toJwt(token: string, partner: string, options?: { scope?: string; change?: Change } & BridgeRules): Promise<string>;
    /** A cb2 token becomes another one. It ends when the old one does. */
    change(token: string, service: string, change?: Change, options?: { scope?: string } & BridgeRules): Promise<string>;
    /** A new cb2 token for a user you signed in yourself. */
    issue(
        user: string,
        service: string,
        options?: { clientId?: string; scope?: string; lifetime?: number; cnf?: string; claims?: Record<string, unknown> },
    ): Promise<string>;
    /** The claims of a cb2 token or of an Authorization header with one. */
    open(token: string | null | undefined, service: string, options?: { scope?: string } & BridgeRules): Promise<Claims>;
    /** What to tell a service that asks whether a token is good. */
    introspect(token: string, service: string): Promise<Introspection>;
    /** Answers a request to a token endpoint in both directions. */
    answer(form: string | URLSearchParams | Record<string, string>, options?: { nonce?: string }): Promise<EndpointAnswer>;
    /** The public half of your signing key, for your partners. */
    jwks(): Promise<JSONWebKeySet>;
    /** Your public cb2 keys, for services that use keysAt. */
    publicKeys(): KeyList;
}
