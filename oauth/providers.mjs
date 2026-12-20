/**
 * Tries cb2-oauth with a real login provider.
 *
 * usage: node providers.mjs keys
 *        <a token on standard input> | node providers.mjs try
 *
 * "keys" needs no account. It reads the public keys Google, Auth0 and
 * Microsoft Entra publish, and checks that a token someone else signed under
 * the name of one of these keys is refused, and one from a made-up key too.
 *
 * "try" takes a token of yours, exchanges it and says what became of it. It
 * never prints the token or who it is about. The issuer and the audience are
 * read from the token itself, which is right for this trial and nowhere else.
 */
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { text } from "node:stream/consumers";
import { AccessTokens, Exchange, JwtVerifier } from "./js/src/index.js";

const require = createRequire(new URL("./js/package.json", import.meta.url));
const { load } = await import(require.resolve("cb2/package.json").replace("package.json", "src/cb2.js"));
const { generateKeyPair, SignJWT } = await import(require.resolve("jose"));

const cb2 = await load();
const tokens = new AccessTokens(cb2, { issuer: "https://me.example", keys: [cb2.LocalKey.generate()] });

/** Where the keys of an issuer are, as its discovery document says. */
async function discover(issuer) {
    const answer = await fetch(`${issuer.replace(/\/$/, "")}/.well-known/openid-configuration`);
    assert.ok(answer.ok, `${issuer} has no discovery document`);
    return (await answer.json()).jwks_uri;
}

const exchangeFor = (issuer) => new Exchange({ jwts: new JwtVerifier({ issuers: [issuer] }), tokens, audiences: ["orders"] });

const TENANT = "72f988bf-86f1-41af-91ab-2d7cd011db47";
const PROVIDERS = {
    Google: { issuer: "https://accounts.google.com", accepts: "id_token" },
    Auth0: { issuer: "https://samples.auth0.com/", type: "JWT" },
    "Microsoft Entra": { issuer: `https://login.microsoftonline.com/${TENANT}/v2.0`, type: "JWT" },
};

async function tryKeys() {
    const { privateKey } = await generateKeyPair("RS256");
    for (const [name, provider] of Object.entries(PROVIDERS)) {
        const jwksUri = await discover(provider.issuer);
        const { keys } = await (await fetch(jwksUri)).json();
        const exchange = exchangeFor({ ...provider, jwksUri, audience: "me", algorithms: ["RS256"] });
        for (const kid of [...keys.map((key) => key.kid), "made-up"]) {
            const forged = await new SignJWT({ azp: "me" }).setProtectedHeader({ alg: "RS256", typ: "JWT", kid })
                .setIssuer(provider.issuer).setAudience("me").setSubject("x").setExpirationTime("5m").sign(privateKey);
            await assert.rejects(exchange.exchange(forged, { audience: "orders" }), { code: "invalid_token", reason: "signature" });
        }
        console.log(`${name}: ${keys.length} keys at ${jwksUri}; a forged token is refused under each`);
    }
}

async function tryToken(token) {
    const [header, claims] = token.split(".").slice(0, 2).map((part) => JSON.parse(Buffer.from(part, "base64url")));
    const isAccess = claims.scope !== undefined || claims.scp !== undefined || claims.typ === "Bearer" || /at\+jwt$/i.test(header.typ);
    const audience = [claims.aud].flat()[0];
    const exchange = exchangeFor({
        issuer: claims.iss,
        audience,
        algorithms: [header.alg],
        jwksUri: await discover(claims.iss),
        type: header.typ,
        accepts: isAccess ? "access_token" : "id_token",
        ...(!isAccess && claims.azp && { clients: [claims.azp] }),
    });
    const swap = (jwt) => exchange.exchange(jwt, { audience: "orders", nonce: claims.nonce });
    const made = await swap(token);
    const opened = await tokens.verify(made.token, { audience: "orders" });
    assert.equal(opened.sub, claims.sub);
    const dot = token.lastIndexOf(".") + 1;
    const changed = `${token.slice(0, dot)}${token[dot] === "A" ? "B" : "A"}${token.slice(dot + 1)}`;
    await assert.rejects(swap(changed), { code: "invalid_token", reason: "signature" });
    console.log(`issuer       ${claims.iss}\nkind         ${isAccess ? "access token" : "ID token"}, ${header.alg}, typ ${header.typ}`);
    console.log(`exchanged    ${token.length} characters became ${made.token.length}, for ${made.expiresIn} seconds, scope "${made.scope}"`);
    console.log("changed      one character of the signature: refused");
}

const ways = { keys: tryKeys, try: async () => tryToken((await text(process.stdin)).trim()) };
const way = ways[process.argv[2]];
if (way) await way();
else console.error("usage: node providers.mjs keys | try");
