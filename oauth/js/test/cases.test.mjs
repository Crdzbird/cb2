import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { load } from "cb2";
import { AccessTokens, Exchange, introspect, JwtVerifier, OAuthError } from "../src/index.js";

const cases = JSON.parse(readFileSync(new URL("../../vectors/cases.json", import.meta.url), "utf8"));
const clock = () => cases.now;
const cb2 = await load();
const jwts = new JwtVerifier({
    clock,
    issuers: cases.issuers.map(({ subject_prefix: prefix, needs: _, ...issuer }) => ({ ...issuer, subject: ({ sub }) => prefix + sub })),
});
const refusal = (code, reason) => (error) => error instanceof OAuthError && error.code === code && (reason === undefined || error.reason === reason)
    || assert.fail(`${error.code ?? error}: ${error.reason}, expected ${code}: ${reason}`);

for (const { name, token, checks, accepted, refused } of cases.jwts) {
    test(`JWT: ${name}`, async () => {
        if (refused) return assert.rejects(jwts.verify(token, checks), refusal("invalid_token", refused));
        const { subject, clientId, scope } = await jwts.verify(token, checks);
        return assert.deepEqual({ subject, client_id: clientId, scope }, accepted);
    });
}

const key = cb2.LocalKey.fromPaserk(cases.access_tokens.local_key);
const verifier = cb2.PublicKey.fromPaserk(cases.access_tokens.public_key);
const tokens = new AccessTokens(cb2, { issuer: "https://me.example", keys: [key, verifier], clock });
const exchange = new Exchange({ jwts, tokens, audiences: cases.services, copy: ["email"] });
const tokenOf = (name) => cases.jwts.find((jwt) => jwt.name === name).token;

for (const { name, jwt, audience, asked, scope, expires_in: expiresIn, error } of cases.exchange) {
    test(`exchange: ${name}`, async () => {
        const made = exchange.exchange(tokenOf(jwt), { audience, scope: asked });
        if (error) return assert.rejects(made, refusal(error));
        const { token, ...rest } = await made;
        assert.deepEqual(rest, { expiresIn, scope });
        const claims = await tokens.verify(token, { audience });
        const { iss, jti } = JSON.parse(Buffer.from(tokenOf(jwt).split(".")[1], "base64url"));
        assert.deepEqual(claims.origin, { iss, ...(jti && { jti }) });
        assert.equal(claims.email, "user@example.com");
        return assert.equal(Date.parse(claims.exp) / 1000, cases.now + expiresIn);
    });
}

for (const { name, token, claims, refused } of cases.access_tokens.tokens) {
    test(`access token: ${name}`, async () => {
        if (refused) {
            assert.deepEqual(await introspect(tokens, token, { audience: "orders" }), { active: false });
            return assert.rejects(tokens.verify(token, { audience: "orders" }), refusal("invalid_token", refused));
        }
        const opened = await tokens.verify(token, { audience: claims.audience, scope: "read" });
        for (const member of ["sub", "client_id", "scope", "exp"]) assert.equal(opened[member], claims[member]);
        const answer = await introspect(tokens, token, { audience: claims.audience });
        return assert.equal(answer.exp, cases.now + 900);
    });
}

test("nothing of Node is needed, so Workers and Deno can run it", async () => {
    const { Buffer } = globalThis;
    delete globalThis.Buffer;
    try {
        const { token, accepted } = cases.jwts.find((entry) => entry.accepted);
        assert.equal((await jwts.verify(token)).subject, accepted.subject);
    } finally {
        globalThis.Buffer = Buffer;
    }
});
