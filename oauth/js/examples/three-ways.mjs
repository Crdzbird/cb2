/** The three ways of cb2-oauth, one after the other. Run it with: node examples/three-ways.mjs */
import { load } from "cb2";
import { AccessTokens, Exchange, HandOut, introspect, JwtVerifier, tokenEndpoint } from "cb2-oauth";
import { generateKeyPair } from "jose";
import { loginProvider, readJwt } from "./login-provider.mjs";

const cb2 = await load();
const provider = await loginProvider();
const say = (kind, { iss, sub, aud, scope }) => `${kind} from ${iss}: ${sub}, for ${aud}, may ${scope}`;
const refusal = (error) => `refused, ${error.reason}`;

/** Your own tokens: who issues them, and the key they are made and opened with. */
const tokens = new AccessTokens(cb2, { issuer: "https://me.example", keys: [cb2.LocalKey.generate()] });

console.log("Way 1: the JWT of a login provider becomes a cb2 token of yours");
const exchange = new Exchange({
    jwts: new JwtVerifier({
        issuers: [{ issuer: "https://login.example", audience: "my-api", algorithms: ["ES256"], jwks: provider.keys }],
    }),
    tokens,
    audiences: ["orders", "billing"],
});
const jwt = await provider.signIn("ana");
const ana = await exchange.exchange(jwt, { audience: "orders", scope: "read" });
const opened = await tokens.verify(ana.token, { audience: "orders", scope: "read" });
console.log("  in: ", say("JWT", readJwt(jwt)));
console.log("  out:", say("cb2", opened));
console.log("  orders opens it:  welcome", opened.sub);
console.log("  billing opens it:", await tokens.verify(ana.token, { audience: "billing" }).catch(refusal));
const forged = await (await loginProvider()).signIn("ana");
console.log("  a forged JWT:    ", await exchange.exchange(forged, { audience: "orders" }).catch(refusal));

console.log("\nWay 2: your own login server issues cb2");
const ben = tokens.issue({ subject: "ben", clientId: "web", audience: "orders", scope: "read" });
console.log("  out:", say("cb2", await tokens.verify(ben.token, { audience: "orders" })));
const toOrders = await introspect(tokens, ben.token, { audience: "orders" });
const toBilling = await introspect(tokens, ben.token, { audience: "billing" });
console.log("  orders asks about it: ", toOrders.active ? `active, ${toOrders.sub} may ${toOrders.scope}` : "not active");
console.log("  billing asks about it:", toBilling.active ? "active" : "not active");

console.log("\nWay 3: a cb2 token becomes a JWT for an outside service");
const { privateKey } = await generateKeyPair("ES256");
const handOut = new HandOut({
    tokens,
    accepts: ["orders"],
    signing: { issuer: "https://me.example", key: privateKey, keyId: "me-1", algorithm: "ES256" },
    audiences: ["https://partner.example"],
});
const out = await handOut.exchange(ana.token, { audience: "https://partner.example" });
console.log("  in: ", say("cb2", opened));
console.log("  out:", say("JWT", readJwt(out.token)));

console.log("\nWay 1 as a request to a token endpoint");
const form = (audience) => new URLSearchParams({
    grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
    subject_token: jwt,
    subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
    audience,
});
const good = await tokenEndpoint(form("orders"), { exchange });
const bad = await tokenEndpoint(form("payroll"), { exchange });
console.log(`  for orders:  ${good.status}, ${good.body.token_type} ${good.body.access_token.slice(0, 9)}`);
console.log(`  for payroll: ${bad.status}, ${bad.body.error}`);
