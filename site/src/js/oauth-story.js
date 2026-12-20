/**
 * What a Bridge of cb2-oauth does, as stories that run: each step says who
 * sends what to whom, with the real tokens. A twist changes a token on the
 * way, or makes something go wrong; then the story ends at the step that
 * refuses it.
 */
const LOGIN = "https://login.example";
const ME = "https://me.example";
const PARTNER = "https://partner.example";
const TYPE = "urn:ietf:params:oauth:token-type:";

export const WAYS = {
    exchange: {
        actors: ["The app", "Login provider", "Your server", "Orders"],
        twists: {
            none: "Everything is right",
            change: "Change it on the way",
            forged: "Forge the JWT",
            id_token: "Send the ID token",
            ended: "Use an old JWT",
            scope: "Ask for more",
            billing: "Use the token elsewhere",
        },
    },
    issue: {
        actors: ["The app", "Your login server", "Orders"],
        twists: { none: "Everything is right", change: "Add a claim of mine", tampered: "Change a character", ended: "Use an old token", billing: "Use the token elsewhere" },
    },
    handOut: {
        actors: ["Orders", "Your server", "The partner"],
        twists: { none: "Everything is right", change: "Change it on the way", ended: "Use an old cb2 token", billing: "Come from another service", target: "Ask for a stranger" },
    },
};

/** Who takes part; with a token for someone else it is billing that asks. */
export const actorsOf = (way, twist) => WAYS[way].actors.map((name) => twist === "billing" && name === "Orders" ? "Billing" : name);

/** What each refusal means here, in a sentence. */
export const REASONS = {
    signature: "The JWT was not signed with a key of the login provider.",
    type: "This is an ID token. It tells the app who signed in, and it is not a permission to call services.",
    expired: "Its time is over.",
    scope: "The JWT lets the app read and write. An exchange never adds to that.",
    audience_mismatch: "This token is for the orders service and for nobody else.",
    invalid: "It is not a token made with your key, or someone changed it.",
    audience: "Your server hands out JWTs only for the services you named.",
    inactive: "The login server tells this service nothing about the token: not whose it is, nor why it is no good.",
};

/** What the twist of the same name does to a token. */
const promote = (draft) => {
    draft.subject = "user-1";
    draft.claims.role = "admin";
};
const shown = (lines) => `  change(draft) {\n    ${lines}\n  },`;

/** A login provider of its own, since the page must not ask a real one. */
async function provider({ exportJWK, generateKeyPair, SignJWT }, now) {
    const { publicKey, privateKey } = await generateKeyPair("ES256");
    const jwt = (claims, typ, age = 0) => new SignJWT(claims)
        .setProtectedHeader({ alg: "ES256", typ, kid: "login-1" })
        .setIssuer(LOGIN).setSubject("ana").setExpirationTime(now() - age + 600).sign(privateKey);
    return {
        keys: { keys: [{ ...await exportJWK(publicKey), kid: "login-1", alg: "ES256" }] },
        access: (age) => jwt({ aud: "my-api", client_id: "web", scope: "read write" }, "at+jwt", age),
        id: () => jwt({ aud: "web", nonce: "n-1", name: "Ana" }, "JWT"),
    };
}

/** The stories over the libraries given: cb2, cb2-oauth and jose. */
export async function stories({ cb2, oauth, jose }) {
    const now = () => Math.floor(Date.now() / 1000);
    const [login, forger] = [await provider(jose, now), await provider(jose, now)];
    const own = await jose.generateKeyPair("ES256");
    const settings = {
        issuer: ME,
        key: cb2.LocalKey.generate().toPaserk(),
        trust: [{ issuer: LOGIN, audience: "my-api", algorithms: ["ES256"], jwks: login.keys }],
        services: ["orders", "billing"],
        partners: [PARTNER],
        signing: { key: own.privateKey, keyId: "me-1", algorithm: "ES256" },
    };
    const bridge = new oauth.Bridge(cb2, settings);
    const before = new oauth.Bridge(cb2, { ...settings, clock: () => now() - 3600 });
    const ordersOnly = new oauth.Bridge(cb2, { ...settings, services: ["orders"] });

    async function refused(call) {
        try {
            return { made: await call() };
        } catch (error) {
            if (!error.reason) throw error;
            return { refused: error.reason };
        }
    }

    async function exchanged(twist) {
        const jwt = await { forged: () => forger.access(), id_token: () => login.id(), ended: () => login.access(7200) }[twist]?.() ?? await login.access();
        const scope = twist === "scope" ? "read admin" : "read";
        const steps = [
            { from: 0, to: 1, name: "ana signs in", why: "The app sends ana to the login provider, as it does today. cb2 has no part in this." },
            {
                from: 1, to: 0, name: twist === "forged" ? "a forged JWT" : twist === "id_token" ? "ID token" : "JWT", kind: "jwt", token: jwt, claims: jose.decodeJwt(jwt),
                why: twist === "forged" ? "It says what a real one says, and a forger signed it." : "The provider says who signed in and what the app may do. Anyone can read this.",
            },
            {
                from: 0, to: 2, name: "swap it for orders", kind: "jwt",
                why: "The app asks your server for a token for the orders service. This is the body of the request.",
                text: `grant_type=urn:ietf:params:oauth:grant-type:token-exchange\n&subject_token=${jwt.slice(0, 24)}...\n&subject_token_type=${TYPE}access_token\n&audience=orders\n&scope=${scope}`,
            },
        ];
        const change = twist === "change" ? promote : undefined;
        const { made, refused: reason } = await refused(() => bridge.fromJwt(jwt, "orders", { scope, change }));
        const code = change
            ? `await bridge.fromJwt(jwt, "orders", {\n  scope: "read",\n${shown(`draft.subject = "user-1";\n    draft.claims.role = "admin";`)}\n});`
            : `await bridge.fromJwt(jwt, "orders", { scope: "${scope}" });`;
        if (reason) return [...steps, { from: 2, to: 0, name: "refused", refused: reason, code }];
        const claims = await bridge.open(made, "orders");
        const service = twist === "billing" ? "billing" : "orders";
        const opening = `await bridge.open(request.headers.authorization, "${service}", { scope: "read" });`;
        const opened = await refused(() => bridge.open(made, service, { scope: "read" }));
        return [
            ...steps,
            { from: 2, to: 0, name: "cb2 token", kind: "cb2", token: made, claims, code, why: change ? "Your server checked the JWT, and your function changed the token before it was made: the user of your own database, and a role." : "Your server checked the JWT and made a cb2 token: for one service, with less scope, ending with the JWT. Only holders of your key can read it." },
            { from: 0, to: 3, name: twist === "billing" ? "show my bills" : "show my orders", kind: "cb2", token: made, why: `The app calls the ${service} service with the new token, in the header Authorization.` },
            opened.refused
                ? { from: 3, to: 0, name: "refused", refused: opened.refused, code: opening }
                : { from: 3, to: 0, name: `the orders of ${claims.sub}`, claims: opened.made, code: opening, why: "The service opened the token with the key and got these claims. It knows nothing about the login provider." },
        ];
    }

    async function issued(twist) {
        const claims = twist === "change" ? { role: "driver" } : undefined;
        const token = await (twist === "ended" ? before : bridge).issue("ben", "orders", { scope: "read", claims });
        const asks = twist === "billing" ? "billing" : "orders";
        const sent = twist === "tampered" ? token.slice(0, 40) + (token[40] === "A" ? "B" : "A") + token.slice(41) : token;
        const answer = await bridge.introspect(sent, asks);
        return [
            { from: 0, to: 1, name: "ben signs in", why: "The login server is yours. It checks the password itself." },
            { from: 1, to: 0, name: "cb2 token", kind: "cb2", token, claims: claims && await bridge.open(token, "orders"), code: `await bridge.issue("ben", "orders", { scope: "read"${claims ? ", claims: { role: \"driver\" }" : ""} });`, why: "It makes a cb2 token from the start. There is no JWT anywhere." },
            { from: 0, to: 2, name: asks === "orders" ? "show my orders" : "show my bills", kind: "cb2", token: sent, why: `The app calls the ${asks} service with it.` },
            { from: 2, to: 1, name: "is this good?", kind: "cb2", text: `token=${sent.slice(0, 28)}...`, why: "This service has no key, so it asks. With the key it would open the token itself and skip this question." },
            answer.active
                ? { from: 1, to: 2, name: "yes, ben may read", claims: answer, code: "await bridge.introspect(token, \"orders\");", why: "The answer is plain JSON, so a gateway that has never heard of cb2 understands it." }
                : { from: 1, to: 2, name: "not active", refused: "inactive", claims: answer, code: `await bridge.introspect(token, "${asks}");` },
        ];
    }

    async function handed(twist) {
        const audience = twist === "billing" ? "billing" : "orders";
        const token = await (twist === "ended" ? before : bridge).issue("ana", audience, { scope: "read" });
        const target = twist === "target" ? "https://stranger.example" : PARTNER;
        const change = twist === "change" ? promote : undefined;
        const { made, refused: reason } = await refused(() => ordersOnly.toJwt(token, target, { change }));
        const code = change
            ? `await bridge.toJwt(token, "${target}", {\n${shown(`draft.subject = "user-1";\n    draft.claims.role = "admin";`)}\n});`
            : `await bridge.toJwt(token, "${target}");`;
        const asked = { from: 0, to: 1, name: "swap it", kind: "cb2", token, why: `The service has a cb2 token for ${audience} and needs something ${target} understands.` };
        if (reason) return [asked, { from: 1, to: 0, name: "refused", refused: reason, code }];
        return [
            asked,
            { from: 1, to: 0, name: "JWT", kind: "jwt", token: made, claims: jose.decodeJwt(made), code, why: change ? "Your function changed the JWT before it was signed, so the partner sees your own name for the user, and a role." : "Your server signs a JWT for this partner alone, good for five minutes." },
            { from: 0, to: 2, name: "ship this", kind: "jwt", token: made, why: "The partner checks it with the JWT library it has and the public key you publish." },
            { from: 2, to: 0, name: "done", why: "The partner never saw a cb2 token." },
        ];
    }

    const tell = { exchange: exchanged, issue: issued, handOut: handed };
    return (way, twist) => tell[way](twist);
}
