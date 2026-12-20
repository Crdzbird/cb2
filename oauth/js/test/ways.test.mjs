import assert from "node:assert/strict";
import { createServer } from "node:http";
import { after, before, test } from "node:test";
import { load } from "cb2";
import { createLocalJWKSet, exportJWK, generateKeyPair, jwtVerify, SignJWT } from "jose";
import { AccessTokens, Exchange, HandOut, JwtVerifier, keyList, remoteKeys, tokenEndpoint } from "../src/index.js";

const cb2 = await load();
const { publicKey, privateKey } = await generateKeyPair("RS256");
const jwk = { ...await exportJWK(publicKey), kid: "1", alg: "RS256" };
const issuer = "https://login.example";
const me = "https://me.example";
const seconds = () => Math.floor(Date.now() / 1000);
const jwt = (claims = {}, kid = "1") => new SignJWT({ client_id: "web", scope: "read write", ...claims })
    .setProtectedHeader({ alg: "RS256", typ: "at+jwt", kid }).setIssuer(issuer).setAudience("me").setSubject("user-1")
    .setExpirationTime("10m").sign(privateKey);

const served = { jwks: { keys: [jwk] }, keys: undefined, hits: 0, down: false };
const server = createServer((request, response) => {
    served.hits += 1;
    response.statusCode = served.down ? 500 : 200;
    response.end(JSON.stringify(request.url === "/jwks" ? served.jwks : served.keys));
});
let base;
before(() => new Promise((done) => server.listen(0, "127.0.0.1", () => {
    base = `http://127.0.0.1:${server.address().port}`;
    done();
})));
after(() => server.close());

const signing = { issuer: me, key: privateKey, keyId: "1", algorithm: "RS256" };
const verifierFor = (options) => new JwtVerifier({ issuers: [{ issuer, audience: "me", algorithms: ["RS256"], ...options }] });
const own = () => new AccessTokens(cb2, { issuer: me, keys: [cb2.LocalKey.generate()] });
const refused = (code, reason) => ({ name: "OAuthError", code, ...(reason && { reason }) });

test("the provider's keys are fetched, and made-up key names do not fetch them again", async () => {
    const jwts = verifierFor({ jwksUri: `${base}/jwks` });
    served.hits = 0;
    assert.equal((await jwts.verify(await jwt())).subject, "user-1");
    for (let i = 0; i < 5; i += 1) await assert.rejects(jwts.verify(await jwt({}, `made-up-${i}`)), refused("invalid_token", "signature"));
    assert.equal(served.hits, 1);
});

test("a provider that is down is no fault of the token", async () => {
    served.down = true;
    await assert.rejects(verifierFor({ jwksUri: `${base}/jwks` }).verify(await jwt()), refused("temporarily_unavailable", "keys"));
    served.down = false;
});

test("what is unsafe is refused at the start", () => {
    const jwks = { keys: [jwk] };
    assert.throws(() => verifierFor({ jwks, algorithms: ["HS256"] }), TypeError);
    assert.throws(() => verifierFor({ jwks, algorithms: ["none"] }), TypeError);
    assert.throws(() => verifierFor({ jwks, algorithms: [] }), TypeError);
    assert.throws(() => verifierFor({ jwks, audience: "" }), TypeError);
    assert.throws(() => verifierFor({}), TypeError);
    assert.throws(() => verifierFor({ jwks, accepts: "jwt" }), TypeError);
    assert.throws(() => verifierFor({ jwks, scopes: ["admin"] }), TypeError);
    assert.throws(() => verifierFor({ jwksUri: "http://login.example/jwks" }), TypeError);
    const two = [issuer, "https://other.example"].map((name) => ({ issuer: name, audience: "me", algorithms: ["RS256"], jwks }));
    assert.throws(() => new JwtVerifier({ issuers: two }), TypeError);
    assert.throws(() => new HandOut({ tokens: own(), accepts: ["orders"], signing: { ...signing, algorithm: "HS256" }, audiences: ["out"] }), TypeError);
});

test("a token tied to a client needs the word of the caller", async () => {
    const jwts = verifierFor({ jwks: { keys: [jwk] } });
    const tied = await jwt({ cnf: { jkt: "x" } });
    const exchange = new Exchange({ jwts, tokens: own(), audiences: ["orders"] });
    await assert.rejects(exchange.exchange(tied, { audience: "orders" }), refused("invalid_token", "sender_constrained"));
    assert.ok((await exchange.exchange(tied, { audience: "orders", proofChecked: true })).token);
});

test("services check cb2.public with the published keys, through a change of keys", async () => {
    const first = cb2.SecretKey.generate();
    const second = cb2.SecretKey.generate();
    served.keys = keyList(cb2, [first]);
    let now = 0;
    const keys = remoteKeys(cb2, `${base}/keys`, { clock: () => now });
    const service = new AccessTokens(cb2, { issuer: me, keys });
    const request = { subject: "user-1", clientId: "web", audience: "orders" };
    const by = (...list) => new AccessTokens(cb2, { issuer: me, keys: list }).issue(request).token;
    served.hits = 0;
    assert.equal((await service.verify(by(first), { audience: "orders" })).sub, "user-1");
    await assert.rejects(service.verify(by(second, first), { audience: "orders" }), refused("invalid_token", "invalid"));
    assert.equal(served.hits, 1);
    served.keys = keyList(cb2, [second, first]);
    now = 30_001;
    assert.equal((await service.verify(by(second, first), { audience: "orders" })).sub, "user-1");
    assert.equal((await service.verify(by(first), { audience: "orders" })).sub, "user-1");
    assert.throws(() => service.issue(request), TypeError);
    assert.throws(() => keyList(cb2, [cb2.LocalKey.generate()]), TypeError);
});

test("a cb2 token becomes a JWT that another library accepts", async () => {
    const tokens = own();
    const handOut = new HandOut({ tokens, accepts: ["orders"], signing, audiences: { "https://partner.example": { scopes: ["read"] } } });
    const { token } = tokens.issue({ subject: "user-1", clientId: "web", audience: "orders", scope: "read write", lifetime: 100 });
    const made = await handOut.exchange(token, { audience: "https://partner.example" });
    const { payload, protectedHeader } = await jwtVerify(made.token, createLocalJWKSet({ keys: [jwk] }), { issuer: me, audience: "https://partner.example", typ: "at+jwt" });
    assert.equal(protectedHeader.alg, "RS256");
    assert.deepEqual([payload.sub, payload.client_id, payload.scope], ["user-1", "web", "read"]);
    assert.ok(payload.exp <= seconds() + 100);
    const elsewhere = tokens.issue({ subject: "user-1", clientId: "web", audience: "billing" }).token;
    await assert.rejects(handOut.exchange(elsewhere, { audience: "https://partner.example" }), refused("invalid_token", "audience_mismatch"));
});

test("the token endpoint", async () => {
    const tokens = own();
    const type = "urn:ietf:params:oauth:token-type:";
    const exchange = new Exchange({ jwts: verifierFor({ jwks: { keys: [jwk] } }), tokens, audiences: ["orders"] });
    const handOut = new HandOut({ tokens, accepts: ["orders"], signing, audiences: ["https://partner.example"] });
    const form = { grant_type: "urn:ietf:params:oauth:grant-type:token-exchange", subject_token: await jwt(), subject_token_type: `${type}jwt`, audience: "orders", scope: "read" };
    const { status, body } = await tokenEndpoint(new URLSearchParams(form).toString(), { exchange, handOut });
    assert.equal(status, 200);
    assert.deepEqual([body.issued_token_type, body.token_type, body.scope], [`${type}access_token`, "Bearer", "read"]);
    const back = { ...form, subject_token: body.access_token, subject_token_type: `${type}access_token`, requested_token_type: `${type}jwt`, audience: "https://partner.example" };
    const out = await tokenEndpoint(back, { exchange, handOut });
    assert.match(out.body.access_token, /^eyJ/);
    const error = async (change, ways = { exchange, handOut }) => (await tokenEndpoint({ ...form, ...change }, ways)).body.error;
    assert.equal(await error({ subject_token: "nonsense" }), "invalid_grant");
    assert.equal(await error({ audience: "billing" }), "invalid_target");
    assert.equal(await error({ scope: "admin" }), "invalid_scope");
    assert.equal(await error({ grant_type: "password" }), "invalid_request");
    assert.equal(await error({ actor_token: "x" }), "invalid_request");
    assert.equal(await error({ resource: "orders" }), "invalid_request");
    assert.equal(await error({ requested_token_type: `${type}refresh_token` }), "invalid_request");
    assert.equal(await error({}, { handOut }), "invalid_request");
    assert.equal(await error({ subject_token_type: `${type}id_token` }), "invalid_grant");
    assert.equal((await tokenEndpoint(`${new URLSearchParams(form)}&scope=admin`, { exchange })).body.error, "invalid_request");
});

test("claims of your own cannot replace those of the token", () => {
    const request = { subject: "user-1", clientId: "web", audience: "orders" };
    assert.throws(() => own().issue({ ...request, claims: { sub: "admin" } }), TypeError);
    assert.throws(() => own().issue({ ...request, claims: { scope: "all" } }), TypeError);
});

test("a token that lacks a scope", async () => {
    const tokens = own();
    const { token } = tokens.issue({ subject: "user-1", clientId: "web", audience: "orders", scope: "read" });
    await assert.rejects(tokens.verify(token, { audience: "orders", scope: "write" }), refused("insufficient_scope", "scope"));
});

test("rules cannot turn off the issuer and the audience", async () => {
    const tokens = own();
    const { token } = tokens.issue({ subject: "user-1", clientId: "web", audience: "billing" });
    const rules = { allow_any_audience: true, allow_any_issuer: true };
    await assert.rejects(tokens.verify(token, { audience: "orders", rules }), refused("invalid_token", "audience_mismatch"));
});
