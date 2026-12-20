/**
 * Writes cases.json: JWTs of five made-up providers with the answer every
 * implementation of docs/OAUTH.md has to give, and access tokens to open.
 * "needs" marks what a language may leave out when its JWT library cannot do it.
 * The signing keys are made here and thrown away, so running it again
 * changes every token.
 *
 * usage: node generate.mjs, in oauth/js after npm install (see package.json there)
 */
import { createHmac } from "node:crypto";
import { createRequire } from "node:module";
import { writeFileSync } from "node:fs";

const require = createRequire(new URL("../js/package.json", import.meta.url));
const { CompactSign, exportJWK, exportSPKI, generateKeyPair } = await import(require.resolve("jose"));
const { load } = await import(require.resolve("cb2/package.json").replace("package.json", "src/cb2.js"));
const { AccessTokens } = await import("../js/src/index.js");

const NOW = 1_800_000_000;
const A = "https://login.example";
const B = "https://other.example/realms/main";
const C = "https://accounts.example";
const TENANT = "11111111-2222-3333-4444-555555555555";
const D = `https://login.example/${TENANT}/v2.0`;
const E = "https://edwards.example";
const text = new TextEncoder();
const part = (value) => Buffer.from(typeof value === "string" ? value : JSON.stringify(value)).toString("base64url");

const pair = async (alg, kid) => {
    const { publicKey, privateKey } = await generateKeyPair(alg, { extractable: true });
    return { alg, kid, publicKey, privateKey, jwk: { ...await exportJWK(publicKey), kid, alg, use: "sig" } };
};
const rsa = await pair("RS256", "a-rsa");
const pss = { ...await pair("PS256", "a-pss") };
const ec = await pair("ES256", "a-ec");
const other = await pair("PS256", "b-pss");
const ed = await pair("EdDSA", "e-ed");
const attacker = await pair("RS256", "a-rsa");
const google = await pair("RS256", "c-rsa");
const tenant = await pair("RS256", "d-any");
const stranger = await pair("RS256", "d-other");

const sign = (key, payload, header = {}) =>
    new CompactSign(text.encode(typeof payload === "string" ? payload : JSON.stringify(payload)))
        .setProtectedHeader({ alg: key.alg, typ: "at+jwt", kid: key.kid, ...header }).sign(key.privateKey);

const claims = {
    iss: A, sub: "user-1", aud: "https://api.example", client_id: "web", exp: NOW + 600, iat: NOW - 10,
    jti: "jwt-1", scope: "read write", email: "user@example.com",
};
const others = { iss: B, sub: "user-1", aud: ["account", "https://api.example"], azp: "app", exp: NOW + 600, iat: NOW - 10, jti: "jwt-2", scp: ["read", "admin"], typ: "Bearer" };
const without = (from, name) => Object.fromEntries(Object.entries(from).filter(([key]) => key !== name));
const ok = (subject, client_id, scope) => ({ subject, client_id, scope });
const plain = { typ: "JWT" };
const signIn = { iss: C, sub: "google-1", aud: "web-client", azp: "web-client", exp: NOW + 600, iat: NOW - 10, email: "user@example.com" };
const work = { iss: D, sub: "pairwise-1", oid: "person-1", tid: TENANT, aud: "api-client-id", azp: "spa", scp: "read", exp: NOW + 600, iat: NOW - 10, ver: "2.0" };
const valid = await sign(rsa, claims);
const [head, body, tag] = valid.split(".");

const jwts = [
    ["RS256", valid, ok("a|user-1", "web", ["read", "write"])],
    ["ES256, audience in a list", await sign(ec, { ...claims, aud: ["x", "https://api.example"] }), ok("a|user-1", "web", ["read", "write"])],
    ["the long form of the type", await sign(rsa, claims, { typ: "application/at+jwt" }), ok("a|user-1", "web", ["read", "write"])],
    ["no scope", await sign(rsa, without(claims, "scope")), ok("a|user-1", "web", [])],
    ["PS256 of the other issuer, azp and a list of scopes", await sign(other, others, plain), ok("b|user-1", "app", ["read", "admin"])],
    ["cid and scp as text", await sign(other, { ...without(others, "azp"), cid: "okta-app", scp: "read admin" }, plain), ok("b|user-1", "okta-app", ["read", "admin"])],
    ["nothing", "", "malformed"],
    ["two parts", `${head}.${body}`, "malformed"],
    ["claims that are a list", await sign(rsa, "[]"), "malformed"],
    ["claims that are a list of pairs", await sign(rsa, JSON.stringify(Object.entries(claims))), "malformed"],
    ["claims that are not JSON", await sign(rsa, "{"), "malformed"],
    ["claims with NaN", await sign(rsa, JSON.stringify(claims).replace(String(claims.exp), "NaN")), "malformed"],
    ["a critical header", `${part({ alg: "RS256", typ: "at+jwt", kid: "a-rsa", crit: ["x"], x: 1 })}.${body}.${tag}`, "malformed"],
    ["too long", await sign(rsa, { ...claims, padding: "x".repeat(16_000) }), "too_large"],
    ["an issuer nobody named", await sign(rsa, { ...claims, iss: "https://evil.example" }), "unknown_issuer"],
    ["no issuer", await sign(rsa, without(claims, "iss")), "unknown_issuer"],
    ["an issuer that differs by a slash", await sign(rsa, { ...claims, iss: `${A}/` }), "unknown_issuer"],
    ["alg none", `${part({ alg: "none", typ: "at+jwt" })}.${body}.`, "algorithm"],
    ["the public key used as a secret", await (async () => {
        const start = `${part({ alg: "HS256", typ: "at+jwt", kid: "a-rsa" })}.${body}`;
        return `${start}.${createHmac("sha256", await exportSPKI(rsa.publicKey)).update(start).digest("base64url")}`;
    })(), "algorithm"],
    ["an algorithm not allowed, with a key of the issuer", await sign(pss, claims), "algorithm"],
    ["type JWT where at+jwt is expected", await sign(rsa, claims, plain), "type"],
    ["no type", await sign(rsa, claims, { typ: undefined }), "type"],
    ["a changed claim", `${head}.${part({ ...claims, sub: "admin" })}.${tag}`, "signature"],
    ["another key under the same name", await sign(attacker, claims), "signature"],
    ["a key that came with the token", await sign(attacker, claims, { jwk: without(attacker.jwk, "kid"), kid: "evil" }), "signature"],
    ["the key of the other issuer", await sign(other, claims), "algorithm"],
    ["expired", await sign(rsa, { ...claims, exp: NOW }), "expired"],
    ["no exp", await sign(rsa, without(claims, "exp")), "expired"],
    ["exp as text", await sign(rsa, { ...claims, exp: String(NOW + 600) }), "expired"],
    ["not yet valid", await sign(rsa, { ...claims, nbf: NOW + 1 }), "not_yet_valid"],
    ["another audience", await sign(rsa, { ...claims, aud: "https://billing.example" }), "audience"],
    ["no audience", await sign(rsa, without(claims, "aud")), "audience"],
    ["an ID token with a nonce", await sign(other, { ...others, nonce: "n" }, plain), "id_token"],
    ["an ID token of Keycloak", await sign(other, { ...others, typ: "ID" }, plain), "id_token"],
    ["no subject", await sign(rsa, without(claims, "sub")), "missing_claim"],
    ["a subject that is a number", await sign(rsa, { ...claims, sub: 7 }), "missing_claim"],
    ["no client", await sign(rsa, without(claims, "client_id")), "missing_claim"],
    ["tied to a client", await sign(rsa, { ...claims, cnf: { jkt: "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I" } }), "sender_constrained"],
    ["an ID token, to sign in", await sign(google, signIn, plain), ok("c|google-1", "web-client", ["read"])],
    ["an ID token without azp", await sign(google, without(signIn, "azp"), plain), ok("c|google-1", "web-client", ["read"])],
    ["an ID token got by your phone app", await sign(google, { ...signIn, azp: "android-client" }, plain), ok("c|google-1", "android-client", ["read"])],
    ["an ID token with the nonce of the login", await sign(google, { ...signIn, nonce: "n-1" }, plain), ok("c|google-1", "web-client", ["read"]), { nonce: "n-1" }],
    ["an ID token with another nonce", await sign(google, { ...signIn, nonce: "n-2" }, plain), "nonce", { nonce: "n-1" }],
    ["an ID token whose nonce nobody checked", await sign(google, { ...signIn, nonce: "n-1" }, plain), "nonce"],
    ["an ID token that lacks the nonce of the login", await sign(google, signIn, plain), "nonce", { nonce: "n-1" }],
    ["an ID token for the client of someone else", await sign(google, { ...signIn, aud: "their-client" }, plain), "audience"],
    ["an ID token got by the client of someone else", await sign(google, { ...signIn, azp: "their-client" }, plain), "client"],
    ["an ID token for several clients without azp", await sign(google, { ...without(signIn, "azp"), aud: ["web-client", "their-client"] }, plain), "client"],
    ["an access token where an ID token is expected", await sign(google, { ...signIn, scope: "read" }, plain), "access_token"],
    ["an access token of type Bearer where an ID token is expected", await sign(google, { ...signIn, typ: "Bearer" }, plain), "access_token"],
    ["an ID token given as an access token", await sign(google, signIn, plain), "type", { kind: "access_token" }],
    ["an ID token without a subject", await sign(google, without(signIn, "sub"), plain), "missing_claim"],
    ["a key for any tenant, without alg", await sign(tenant, work, plain), ok("d|pairwise-1", "spa", ["read"])],
    ["the client in appid", await sign(tenant, { ...without(work, "azp"), appid: "old-app" }, plain), ok("d|pairwise-1", "old-app", ["read"])],
    ["a key that is only for another tenant", await sign(stranger, work, plain), "signature"],
    ["an access token given as an ID token", await sign(tenant, work, plain), "type", { kind: "id_token" }],
    ["EdDSA", await sign(ed, { ...claims, iss: E }), ok("e|user-1", "web", ["read", "write"]), undefined, "EdDSA"],
    ["no key name", await sign(rsa, claims, { kid: undefined }), "signature"],
].map(([name, token, answer, checks, needs]) => ({ name, token, ...(needs && { needs }), ...(checks && { checks }), ...(typeof answer === "string" ? { refused: answer } : { accepted: answer }) }));

const cb2 = await load();
const key = cb2.LocalKey.generate();
const signer = cb2.SecretKey.generate();
const options = { issuer: "https://me.example", clock: () => NOW };
const request = { subject: "a|user-1", clientId: "web", audience: "orders", scope: "read" };
const local = new AccessTokens(cb2, { ...options, keys: [key] }).issue(request).token;
const open = { issuer: "https://me.example", audience: "orders", sub: "a|user-1", client_id: "web", scope: "read", exp: "2027-01-15T08:15:00+00:00" };

const cases = {
    now: NOW,
    issuers: [
        { issuer: A, audience: "https://api.example", algorithms: ["RS256", "ES256"], type: "at+jwt", subject_prefix: "a|", jwks: { keys: [rsa.jwk, ec.jwk, pss.jwk] } },
        { issuer: B, audience: "https://api.example", algorithms: ["PS256"], type: "JWT", subject_prefix: "b|", jwks: { keys: [other.jwk] } },
        { issuer: E, audience: "https://api.example", algorithms: ["EdDSA"], subject_prefix: "e|", jwks: { keys: [ed.jwk] }, needs: "EdDSA" },
        { issuer: C, audience: "web-client", algorithms: ["RS256"], accepts: "id_token", clients: ["android-client"], scopes: ["read"], subject_prefix: "c|", jwks: { keys: [google.jwk] } },
        {
            issuer: D, audience: "api-client-id", algorithms: ["RS256"], type: "JWT", subject_prefix: "d|",
            jwks: {
                keys: [
                    { ...without(tenant.jwk, "alg"), issuer: "https://login.example/{tenantid}/v2.0" },
                    { ...without(stranger.jwk, "alg"), issuer: "https://login.example/99999999-2222-3333-4444-555555555555/v2.0" },
                ],
            },
        },
    ],
    jwts,
    exchange: [
        { name: "everything the JWT has", jwt: "RS256", audience: "orders", scope: "read write", expires_in: 600 },
        { name: "fewer scopes", jwt: "RS256", audience: "orders", asked: "read", scope: "read", expires_in: 600 },
        { name: "a service that allows one scope", jwt: "RS256", audience: "reports", scope: "read", expires_in: 60 },
        { name: "a scope the JWT does not have", jwt: "RS256", audience: "orders", asked: "read admin", error: "invalid_scope" },
        { name: "a scope the service does not allow", jwt: "RS256", audience: "reports", asked: "write", error: "invalid_scope" },
        { name: "a service nobody named", jwt: "RS256", audience: "billing", error: "invalid_target" },
        { name: "signing in", jwt: "an ID token, to sign in", audience: "orders", scope: "read", expires_in: 600 },
        { name: "a scope a user who signed in does not get", jwt: "an ID token, to sign in", audience: "orders", asked: "write", error: "invalid_scope" },
        { name: "a refused JWT", jwt: "expired", audience: "orders", error: "invalid_token" },
    ],
    services: { orders: {}, reports: { scopes: ["read"], lifetime: 60 } },
    access_tokens: {
        local_key: key.toPaserk(),
        public_key: signer.publicKey().toPaserk(),
        tokens: [
            { name: "cb2.local", token: local, claims: open },
            { name: "cb2.public", token: new AccessTokens(cb2, { ...options, keys: [signer] }).issue(request).token, claims: open },
            { name: "a cb2 token that is no access token", token: cb2.Token.seal(key, { iss: options.issuer, sub: "a|user-1", aud: "orders", exp: open.exp, client_id: "web" }), refused: "invalid" },
            { name: "one for another service", token: new AccessTokens(cb2, { ...options, keys: [key] }).issue({ ...request, audience: "billing" }).token, refused: "audience_mismatch" },
            { name: "one that ended", token: new AccessTokens(cb2, { ...options, keys: [key], clock: () => NOW - 901 }).issue(request).token, refused: "expired" },
            { name: "one of another issuer", token: new AccessTokens(cb2, { ...options, issuer: "https://you.example", keys: [key] }).issue(request).token, refused: "issuer_mismatch" },
        ],
    },
};
writeFileSync(new URL("cases.json", import.meta.url), `${JSON.stringify(cases, null, 2)}\n`);
console.log(`${jwts.length} JWTs, ${cases.exchange.length} exchanges, ${cases.access_tokens.tokens.length} access tokens`);
