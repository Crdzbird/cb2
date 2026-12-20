/** Tokens in both directions, and changed on the way. Run it with: node examples/bridge.mjs */
import { load } from "cb2";
import { Bridge } from "cb2-oauth";
import { exportPKCS8, generateKeyPair } from "jose";
import { loginProvider, readJwt } from "./login-provider.mjs";

const cb2 = await load();
const provider = await loginProvider();
const { privateKey } = await generateKeyPair("ES256", { extractable: true });
const partner = "https://partner.example";

/** Once, when your server starts. A real provider is one line: keycloak("https://login.example/realms/main", "my-api"). */
const bridge = new Bridge(cb2, {
    issuer: "https://me.example",
    key: cb2.LocalKey.generate().toPaserk(),
    trust: [{ name: "login", issuer: "https://login.example", audience: "my-api", algorithms: ["ES256"], jwks: provider.keys }],
    services: ["orders", "billing"],
    partners: [partner],
    signing: { key: await exportPKCS8(privateKey), keyId: "me-1", algorithm: "ES256" },
});

const say = (kind, { iss, sub, aud, scope, role }) =>
    console.log(`  ${kind} from ${iss}: ${sub}, for ${aud}, may ${scope}${role ? `, role ${role}` : ""}`);
const refusal = (error) => `refused, ${error.reason}`;

console.log("The JWT of a login provider becomes a cb2 token of yours");
const jwt = await provider.signIn("ana");
const token = await bridge.fromJwt(jwt, "orders", { scope: "read" });
say("in:  JWT", readJwt(jwt));
say("out: cb2", await bridge.open(token, "orders"));
console.log("  billing opens it:", await bridge.open(token, "billing").catch(refusal));
const forged = await (await loginProvider()).signIn("ana");
console.log("  a forged JWT:    ", await bridge.fromJwt(forged, "orders").catch(refusal));

console.log("\nThe same, changed on the way");
const changed = await bridge.fromJwt(jwt, "orders", {
    change(draft) {
        draft.subject = "user-1";
        draft.scope = ["read", "print"];
        draft.claims.role = "admin";
    },
});
say("out: cb2", await bridge.open(changed, "orders"));

console.log("\nA cb2 token becomes a JWT for a partner, changed on the way");
const out = await bridge.toJwt(changed, partner, {
    scope: "read",
    change(draft, old) {
        draft.claims.role = old.role === "admin" ? "buyer" : "guest";
    },
});
say("out: JWT", readJwt(out));

console.log("\nA cb2 token becomes one for another service");
const audit = (draft) => {
    draft.claims.role = "auditor";
};
say("out: cb2", await bridge.open(await bridge.change(changed, "billing", audit, { scope: "read" }), "billing"));

console.log("\nYour own login makes a cb2 token");
const ben = await bridge.issue("ben", "orders", { scope: "read" });
say("out: cb2", await bridge.open(`Bearer ${ben}`, "orders"));
console.log("  orders asks about it: ", (await bridge.introspect(ben, "orders")).active ? "active" : "not active");
console.log("  billing asks about it:", (await bridge.introspect(ben, "billing")).active ? "active" : "not active");

console.log("\nA request to your token endpoint");
const form = (audience) => new URLSearchParams({
    grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
    subject_token: jwt,
    subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
    audience,
});
const good = await bridge.answer(form("orders"));
const bad = await bridge.answer(form("payroll"));
console.log(`  for orders:  ${good.status}, ${good.body.token_type} ${good.body.access_token.slice(0, 9)}`);
console.log(`  for payroll: ${bad.status}, ${bad.body.error}`);
