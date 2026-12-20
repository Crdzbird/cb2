import assert from "node:assert/strict";
import { test } from "node:test";
import { load } from "cb2";
import { createLocalJWKSet, exportPKCS8, generateKeyPair, jwtVerify } from "jose";
import { loginProvider } from "../examples/login-provider.mjs";
import { auth0, Bridge, entra, google, JwtVerifier, keycloak } from "../src/index.js";

const cb2 = await load();
const provider = await loginProvider();
const trust = [{ name: "login", issuer: "https://login.example", audience: "my-api", algorithms: ["ES256"], jwks: provider.keys }];
const { privateKey } = await generateKeyPair("ES256", { extractable: true });
const signing = { key: await exportPKCS8(privateKey), keyId: "me-1", algorithm: "ES256" };
const partner = "https://partner.example";
const bridge = (options) => new Bridge(cb2, {
    issuer: "https://me.example",
    key: cb2.LocalKey.generate().toPaserk(),
    trust,
    services: ["orders", "billing"],
    partners: [partner],
    signing,
    ...options,
});
const refused = (reason, status) => (error) => error.name === "OAuthError" && error.reason === reason && error.status === status;

test("there and back, with everything filled in", async () => {
    const own = bridge();
    const token = await own.fromJwt(`Bearer ${await provider.signIn("ana")}`, "orders", { scope: "read" });
    const claims = await own.open(`bearer ${token}`, "orders", { scope: "read" });
    assert.deepEqual([claims.sub, claims.scope, claims.client_id], ["login|ana", "read", "web"]);
    const jwt = await own.toJwt(token, partner);
    const { payload } = await jwtVerify(jwt, createLocalJWKSet(await own.jwks()), { issuer: "https://me.example", audience: partner });
    assert.deepEqual([payload.sub, payload.scope], ["login|ana", "read"]);
    assert.deepEqual(Object.keys((await own.jwks()).keys[0]).sort(), ["alg", "crv", "kid", "kty", "use", "x", "y"]);
});

test("a function changes a token in either direction", async () => {
    const seen = [];
    const own = bridge({
        change: async (draft, from) => {
            seen.push(draft.kind, from.sub);
            draft.claims.tenant = "acme";
        },
    });
    const token = await own.fromJwt(await provider.signIn("ana"), "orders", {
        change(draft) {
            draft.subject = "user-1";
            draft.scope = draft.scope.filter((name) => name === "read").concat("print");
            draft.lifetime = 60;
            draft.claims.role = "admin";
        },
    });
    const claims = await own.open(token, "orders", { scope: "read print" });
    assert.deepEqual([claims.sub, claims.tenant, claims.role], ["user-1", "acme", "admin"]);
    assert.ok(Date.parse(claims.exp) - Date.now() <= 60_000);
    const jwt = await own.toJwt(token, partner, { change: (draft, from) => Object.assign(draft.claims, { role: from.role }) });
    const { payload } = await jwtVerify(jwt, createLocalJWKSet(await own.jwks()));
    assert.deepEqual([payload.tenant, payload.role], ["acme", "admin"]);
    assert.deepEqual(seen, ["cb2", "ana", "jwt", "user-1"]);
});

test("a cb2 token becomes another, and never lives longer", async () => {
    const own = bridge();
    const token = await own.issue("ben", "orders", { scope: "read write", lifetime: 100, claims: { role: "ops" } });
    const other = await own.change(token, "billing", (draft) => {
        draft.lifetime = 9_999;
        draft.claims.reason = "refund";
    }, { scope: "read" });
    const claims = await own.open(other, "billing");
    assert.deepEqual([claims.sub, claims.scope, claims.role, claims.reason], ["ben", "read", "ops", "refund"]);
    assert.ok(Date.parse(claims.exp) - Date.now() <= 100_000);
    const tied = await own.issue("ben", "orders", { cnf: cb2.LocalKey.generate().toPaserk() });
    await assert.rejects(own.change(tied, "orders"), refused("missing_proof", 401));
});

test("what a change cannot do", async () => {
    const own = bridge();
    const jwt = await provider.signIn("ana");
    const before = Math.floor(Date.now() / 1000);
    for (const name of ["iss", "aud", "exp", "sub", "cnf"])
        await assert.rejects(own.fromJwt(jwt, "orders", { change: ({ claims }) => Object.assign(claims, { [name]: "x" }) }), TypeError);
    const token = await own.fromJwt(jwt, "orders", {
        change(draft, old) {
            Object.assign(draft, { audience: "billing", kind: "jwt", lifetime: 999_999 });
            old.exp += 999_999;
        },
    });
    const claims = await own.open(token, "orders");
    assert.ok(Date.parse(claims.exp) / 1000 <= before + 601);
    const longer = (draft, old) => {
        draft.lifetime = 999_999;
        old.exp = "2099-01-01T00:00:00Z";
    };
    const { exp } = JSON.parse(atob((await own.toJwt(token, partner, { change: longer })).split(".")[1].replace(/-/g, "+").replace(/_/g, "/")));
    assert.ok(exp <= before + 601);
    assert.equal((await own.open(await own.change(token, "billing", longer), "billing")).exp, claims.exp);
    await assert.rejects(own.toJwt(token, partner, { change: ({ claims: mine }) => Object.assign(mine, { aud: "x" }) }), TypeError);
    await assert.rejects(own.fromJwt(jwt, "orders", { change: (draft) => Object.assign(draft, { subject: "" }) }), TypeError);
    await assert.rejects(own.fromJwt(jwt, "orders", { change: () => Promise.reject(new RangeError("blocked")) }), RangeError);
});

test("refusals have a status to answer with", async () => {
    const own = bridge();
    const token = await own.issue("ben", "orders", { scope: "read" });
    await assert.rejects(own.open(token, "billing"), refused("audience_mismatch", 401));
    await assert.rejects(own.open(token, "orders", { scope: "write" }), refused("scope", 403));
    await assert.rejects(own.open(undefined, "orders"), refused("invalid", 401));
    await assert.rejects(own.toJwt(token, "https://stranger.example"), refused("audience", 400));
    await assert.rejects(own.issue("ben", "payroll"), refused("audience", 400));
    await assert.rejects(own.fromJwt(await (await loginProvider()).signIn("ana"), "orders"), refused("signature", 401));
});

test("the token endpoint goes both ways", async () => {
    const own = bridge({ change: (draft) => Object.assign(draft.claims, { via: "endpoint" }) });
    const type = "urn:ietf:params:oauth:token-type:";
    const form = { grant_type: "urn:ietf:params:oauth:grant-type:token-exchange", subject_token_type: `${type}access_token` };
    const { body } = await own.answer({ ...form, subject_token: await provider.signIn("ana"), audience: "orders" });
    assert.equal((await own.open(body.access_token, "orders")).via, "endpoint");
    const out = await own.answer({ ...form, subject_token: body.access_token, audience: partner, requested_token_type: `${type}jwt` });
    assert.equal(out.status, 200);
    assert.equal((await own.introspect(body.access_token, "billing")).active, false);
    assert.equal((await own.introspect(body.access_token, "orders")).sub, "login|ana");
});

test("keys change, and key pairs publish their halves", async () => {
    const [old, recent] = [cb2.SecretKey.generate().toPaserk(), cb2.SecretKey.generate().toPaserk()];
    const token = await bridge({ key: old }).issue("ben", "orders");
    const own = bridge({ key: [recent, old] });
    assert.equal((await own.open(token, "orders")).sub, "ben");
    assert.equal(own.publicKeys().keys.length, 2);
    assert.throws(() => bridge({ key: "secret" }), TypeError);
    assert.throws(() => bridge({ key: undefined }), TypeError);
    assert.throws(() => bridge({ partners: undefined }), TypeError);
    assert.throws(() => bridge({ services: undefined }), TypeError);
    await assert.rejects(bridge({ trust: undefined }).fromJwt("x", "orders"), TypeError);
});

test("the providers have the settings docs/OAUTH.md names", () => {
    const all = [google("1234.apps.googleusercontent.com", { scopes: ["read"] }), auth0("me.eu.auth0.com", "api"),
        entra("3b2c1d4e-0000-4000-8000-000000000000", "api"), keycloak("https://login.example/realms/main/", "api")];
    assert.deepEqual(all.map(({ name, issuer }) => [name, issuer]), [
        ["google", "https://accounts.google.com"],
        ["auth0", "https://me.eu.auth0.com/"],
        ["entra", "https://login.microsoftonline.com/3b2c1d4e-0000-4000-8000-000000000000/v2.0"],
        ["keycloak", "https://login.example/realms/main"],
    ]);
    assert.ok(new JwtVerifier({ issuers: all }));
    assert.equal(auth0("https://me.eu.auth0.com/", "api", { type: "at+jwt" }).type, "at+jwt");
    const twice = [keycloak("https://a.example/realms/x", "api"), keycloak("https://b.example/realms/x", "api")];
    assert.throws(() => new JwtVerifier({ issuers: twice }), TypeError);
    assert.ok(new JwtVerifier({ issuers: [twice[0], { ...twice[1], name: "staff" }] }));
});
