import { load } from "cb2";
import { AccessTokens, Bridge, Exchange, google, introspect, JwtVerifier, keyList, OAuthError, remoteKeys, tokenEndpoint } from "cb2-oauth";

const cb2 = await load();
const signer = cb2.SecretKey.generate();
const tokens = new AccessTokens(cb2, { issuer: "https://me.example", keys: [signer] });
const service = new AccessTokens(cb2, { issuer: "https://me.example", keys: remoteKeys(cb2, "https://me.example/cb2-keys") });
const jwts = new JwtVerifier({
    issuers: [{ issuer: "https://login.example", audience: "me", algorithms: ["RS256"], jwksUri: "https://login.example/jwks" }],
});
const exchange = new Exchange({ jwts, tokens, audiences: { orders: { scopes: ["read"] } } });
const { token, expiresIn }: { token: string; expiresIn: number } = await exchange.exchange("jwt", { audience: "orders" });
const claims = await service.verify(token, { audience: "orders", scope: "read" });
const answer = await introspect(tokens, token, { audience: "orders" });
const ends: number = answer.active ? answer.exp : expiresIn;
const { status } = await tokenEndpoint("grant_type=x", { exchange });
export const said = [claims.sub, ends, status, keyList(cb2, [signer]).keys.length, new OAuthError("invalid_token", "expired").reason];

// @ts-expect-error an audience is required
await service.verify(token, {});

const bridge = new Bridge(cb2, {
    issuer: "https://me.example",
    key: "kcb2.local.x",
    trust: [google("client")],
    services: ["orders"],
    change(draft, from) {
        draft.claims.role = from.role;
        draft.scope.push("read");
    },
});
const made: string = await bridge.fromJwt("jwt", "orders", { nonce: "n" });
export const user = (await bridge.open(made, "orders")).sub;

// @ts-expect-error partners need signing
new Bridge(cb2, { issuer: "me", key: "kcb2.local.x", services: ["orders"], partners: ["partner"] });
