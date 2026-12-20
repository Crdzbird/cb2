/** The programs the code sandbox offers, by title. */
export const EXAMPLES = {
    "Seal and open": `const key = cb2.LocalKey.generate();

const token = cb2.Token.seal(key, {
    iss: "https://issuer.example",
    aud: "api",
    sub: "user-1",
    exp: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
    role: "admin",
});
print(token);

const rules = { issuer: "https://issuer.example", audience: "api" };
print(cb2.Token.open(token, key, rules));

try {
    cb2.Token.open(token, key, { ...rules, audience: "billing" });
} catch (error) {
    print("refused:", error.name);
}
`,
    "Sign and verify": `const signer = cb2.SecretKey.generate();
const verifier = cb2.PublicKey.fromPaserk(signer.publicKey().toPaserk());

const token = cb2.Token.sign(signer, {
    iss: "https://issuer.example",
    aud: "api",
    sub: "user-1",
    exp: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
});
print(token.length, "characters, with two signatures");

const rules = { issuer: "https://issuer.example", audience: "api" };
print(cb2.Token.verify(token, verifier, rules));
`,
    "Use a token once": `const key = cb2.LocalKey.generate();
const seen = new Set();

const rules = {
    issuer: "https://issuer.example",
    audience: "api",
    replay: (jti) => {
        if (seen.has(jti)) return false;
        seen.add(jti);
        return true;
    },
};

const token = cb2.Token.seal(key, {
    iss: "https://issuer.example",
    aud: "api",
    jti: crypto.randomUUID(),
    exp: new Date(Date.now() + 60 * 1000).toISOString(),
});

print("first time:", cb2.Token.open(token, key, rules));
try {
    cb2.Token.open(token, key, rules);
} catch (error) {
    print("second time:", error.name);
}
`,
    "Change keys": `const keys = new Map();
const add = (key) => keys.set(key.keyId, key);

const old = cb2.LocalKey.generate().setKeyId("2026-11");
const current = cb2.LocalKey.generate().setKeyId("2026-12");
add(old);
add(current);

const claims = {
    iss: "https://issuer.example",
    aud: "api",
    exp: new Date(Date.now() + 60 * 1000).toISOString(),
};

for (const key of [old, current]) {
    const token = cb2.Token.seal(key, claims);
    const id = cb2.Token.peekKeyId(token);
    const found = keys.get(id);
    cb2.Token.open(token, found, { issuer: claims.iss, audience: claims.aud });
    print("opened with the key", id);
}
`,
    "Stop stolen tokens": `const key = cb2.LocalKey.generate();
const proofKey = cb2.LocalKey.generate();

const token = cb2.Token.seal(key, {
    iss: "https://issuer.example",
    aud: "api",
    sub: "user-1",
    cnf: proofKey.toPaserk(),
    exp: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
});

const request = { htm: "GET", htu: "https://api.example/v1/me" };
const proof = cb2.Holder.proveLocal(proofKey, request, token, crypto.randomUUID());

const rules = { issuer: "https://issuer.example", audience: "api", request, proofReplay: () => true };
print("with the proof:", cb2.Token.open(token, key, { ...rules, proof }).sub);

try {
    cb2.Token.open(token, key, rules);
} catch (error) {
    print("the token alone:", error.name);
}
`,
    "Compare the sizes": `const claims = {
    iss: "https://issuer.example",
    aud: "api",
    sub: "user-1",
    jti: crypto.randomUUID(),
    exp: new Date(Date.now() + 15 * 60 * 1000).toISOString(),
};
const key = cb2.LocalKey.generate();
const signer = cb2.SecretKey.generate();

print("cb2.local: ", cb2.Token.seal(key, claims).length);
print("cb3.local: ", cb2.Compact.seal(key, claims).length);
print("cb2.public:", cb2.Token.sign(signer, claims).length);
print("cb3.public:", cb2.Compact.sign(signer, claims).length);
`,
};
