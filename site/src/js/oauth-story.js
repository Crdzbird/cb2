/**
 * The three ways of cb2-oauth as stories that run: each step says who sends
 * what to whom, with the real tokens. A twist is something going wrong; the
 * story ends at the step that refuses it.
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
            forged: "Forge the JWT",
            id_token: "Send the ID token",
            ended: "Use an old JWT",
            scope: "Ask for more",
            billing: "Use the token elsewhere",
        },
    },
    issue: {
        actors: ["The app", "Your login server", "Orders"],
        twists: { none: "Everything is right", tampered: "Change a character", ended: "Use an old token", billing: "Use the token elsewhere" },
    },
    handOut: {
        actors: ["Orders", "Your server", "The partner"],
        twists: { none: "Everything is right", ended: "Use an old cb2 token", billing: "Come from another service", target: "Ask for a stranger" },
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
    const keys = [cb2.LocalKey.generate()];
    const tokens = new oauth.AccessTokens(cb2, { issuer: ME, keys });
    const before = new oauth.AccessTokens(cb2, { issuer: ME, keys, clock: () => now() - 3600 });
    const jwts = new oauth.JwtVerifier({ issuers: [{ issuer: LOGIN, audience: "my-api", algorithms: ["ES256"], jwks: login.keys }] });
    const exchange = new oauth.Exchange({ jwts, tokens, audiences: ["orders", "billing"] });
    const own = await jose.generateKeyPair("ES256");
    const handOut = new oauth.HandOut({
        tokens,
        accepts: ["orders"],
        signing: { issuer: ME, key: own.privateKey, keyId: "me-1", algorithm: "ES256" },
        audiences: [PARTNER],
    });
    const grant = { subject: "ana", clientId: "web", audience: "orders", scope: "read" };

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
        const { made, refused: reason } = await refused(() => exchange.exchange(jwt, { audience: "orders", scope }));
        const code = `await exchange.exchange(jwt, { audience: "orders", scope: "${scope}" });`;
        if (reason) return [...steps, { from: 2, to: 0, name: "refused", refused: reason, code }];
        const claims = await tokens.verify(made.token, { audience: "orders" });
        const service = twist === "billing" ? "billing" : "orders";
        const opening = `await tokens.verify(token, { audience: "${service}", scope: "read" });`;
        const opened = await refused(() => tokens.verify(made.token, { audience: service, scope: "read" }));
        return [
            ...steps,
            { from: 2, to: 0, name: "cb2 token", kind: "cb2", token: made.token, claims, code, why: "Your server checked the JWT and made a cb2 token: for one service, with less scope, ending with the JWT. Only holders of your key can read it." },
            { from: 0, to: 3, name: twist === "billing" ? "show my bills" : "show my orders", kind: "cb2", token: made.token, why: `The app calls the ${service} service with the new token, in the header Authorization.` },
            opened.refused
                ? { from: 3, to: 0, name: "refused", refused: opened.refused, code: opening }
                : { from: 3, to: 0, name: "the orders of ana", claims: opened.made, code: opening, why: "The service opened the token with the key and got these claims. It knows nothing about the login provider." },
        ];
    }

    async function issued(twist) {
        const ben = { ...grant, subject: "ben" };
        const { token } = (twist === "ended" ? before : tokens).issue(ben);
        const asks = twist === "billing" ? "billing" : "orders";
        const sent = twist === "tampered" ? token.slice(0, 40) + (token[40] === "A" ? "B" : "A") + token.slice(41) : token;
        const answer = await oauth.introspect(tokens, sent, { audience: asks });
        return [
            { from: 0, to: 1, name: "ben signs in", why: "The login server is yours. It checks the password itself." },
            { from: 1, to: 0, name: "cb2 token", kind: "cb2", token, code: "tokens.issue({ subject: \"ben\", clientId: \"web\", audience: \"orders\", scope: \"read\" });", why: "It makes a cb2 token from the start. There is no JWT anywhere." },
            { from: 0, to: 2, name: asks === "orders" ? "show my orders" : "show my bills", kind: "cb2", token: sent, why: `The app calls the ${asks} service with it.` },
            { from: 2, to: 1, name: "is this good?", kind: "cb2", text: `token=${sent.slice(0, 28)}...`, why: "This service has no key, so it asks. With the key it would open the token itself and skip this question." },
            answer.active
                ? { from: 1, to: 2, name: "yes, ben may read", claims: answer, code: "await introspect(tokens, token, { audience: \"orders\" });", why: "The answer is plain JSON, so a gateway that has never heard of cb2 understands it." }
                : { from: 1, to: 2, name: "not active", refused: "inactive", claims: answer, code: `await introspect(tokens, token, { audience: "${asks}" });` },
        ];
    }

    async function handed(twist) {
        const audience = twist === "billing" ? "billing" : "orders";
        const { token } = (twist === "ended" ? before : tokens).issue({ ...grant, audience });
        const target = twist === "target" ? "https://stranger.example" : PARTNER;
        const { made, refused: reason } = await refused(() => handOut.exchange(token, { audience: target }));
        const code = `await handOut.exchange(token, { audience: "${target}" });`;
        const asked = { from: 0, to: 1, name: "swap it", kind: "cb2", token, why: `The service has a cb2 token for ${audience} and needs something ${target} understands.` };
        if (reason) return [asked, { from: 1, to: 0, name: "refused", refused: reason, code }];
        return [
            asked,
            { from: 1, to: 0, name: "JWT", kind: "jwt", token: made.token, claims: jose.decodeJwt(made.token), code, why: "Your server signs a JWT for this partner alone, good for five minutes." },
            { from: 0, to: 2, name: "ship this", kind: "jwt", token: made.token, why: "The partner checks it with the JWT library it has and the public key you publish." },
            { from: 2, to: 0, name: "done", why: "The partner never saw a cb2 token." },
        ];
    }

    const tell = { exchange: exchanged, issue: issued, handOut: handed };
    return (way, twist) => tell[way](twist);
}
