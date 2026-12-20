/** Real tokens of a Keycloak server through the exchange. usage: ../../keycloak/run.sh node test/keycloak.mjs */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { load } from "cb2";
import { AccessTokens, Exchange, JwtVerifier } from "../src/index.js";

const issuer = process.env.ISSUER;
const from = JSON.parse(readFileSync(process.env.TOKENS, "utf8"));
const cb2 = await load();
const tokens = new AccessTokens(cb2, { issuer: "https://me.example", keys: [cb2.LocalKey.generate()] });
const exchangeFor = (type) => new Exchange({
    tokens,
    audiences: ["orders"],
    copy: ["preferred_username"],
    jwts: new JwtVerifier({ issuers: [{ issuer, audience: "my-api", algorithms: ["RS256"], jwksUri: `${issuer}/protocol/openid-connect/certs`, type }] }),
});
const swap = (exchange, jwt) => exchange.exchange(jwt, { audience: "orders" });

for (const [type, client] of [["JWT", "web"], ["at+jwt", "rfc9068"]]) {
    const exchange = exchangeFor(type);
    const { token, expiresIn, scope } = await swap(exchange, from[client].access_token);
    const claims = await tokens.verify(token, { audience: "orders", scope: "openid" });
    assert.equal(claims.preferred_username, "ana");
    assert.equal(claims.origin.iss, issuer);
    assert.ok(expiresIn > 0 && expiresIn <= 300 && scope.includes("email"));
    await assert.rejects(swap(exchange, from[client].id_token), { code: "invalid_token" });
    console.log(`${type}: ${from[client].access_token.length} characters became ${token.length}, for ${claims.client_id}; its ID token is refused`);
}
await assert.rejects(swap(exchangeFor("JWT"), from.no_audience.access_token), { reason: "audience" });
await assert.rejects(swap(exchangeFor("at+jwt"), from.web.access_token), { reason: "type" });
console.log("a token without your audience, and one of the wrong type, are refused");
