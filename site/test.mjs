/** Runs the programs of the code sandbox under Node and the attacks of the front page's sandbox on every kind of token. */
import assert from "node:assert/strict";
import { test } from "node:test";
import * as jose from "./out/lib/jose/index.js";
import { load } from "../bindings/js/src/cb2.js";
import * as oauth from "./out/lib/oauth/index.js";
import { tamper } from "./src/js/bench.js";
import { EXAMPLES } from "./src/js/examples.js";
import { REASONS, stories, WAYS } from "./src/js/oauth-story.js";
import { VERDICTS } from "./src/js/verdicts.js";

const AsyncFunction = (async () => {}).constructor;
const cb2 = await load();
const printed = {
    "Seal and open": /refused: audience_mismatch$/,
    "Sign and verify": /with two signatures/,
    "Use a token once": /second time: replayed$/,
    "Change keys": /2026-11\nopened with the key 2026-12$/,
    "Stop stolen tokens": /with the proof: user-1\nthe token alone: missing_proof$/,
    "Compare the sizes": /cb3\.public: \d+$/,
};

for (const [title, program] of Object.entries(EXAMPLES)) {
    test(`the example "${title}"`, async () => {
        const lines = [];
        await new AsyncFunction("cb2", "print", program)(cb2, (...values) => lines.push(values.map(String).join(" ")));
        assert.match(lines.join("\n"), printed[title]);
    });
}

test("one changed character is refused", () => {
    const claims = { iss: "me", aud: "api", exp: "2099-01-01T00:00:00Z" };
    const rules = { issuer: "me", audience: "api" };
    const key = cb2.LocalKey.generate();
    const signer = cb2.SecretKey.generate();
    const cases = [
        [cb2.Token.seal(key, claims), (token) => cb2.Token.open(token, key, rules)],
        [cb2.Compact.seal(key, claims), (token) => cb2.Compact.open(token, key, rules)],
        [cb2.Token.sign(signer, claims), (token) => cb2.Token.verify(token, signer.publicKey(), rules)],
    ];
    for (const [token, open] of cases) {
        assert.equal(open(token).iss, "me");
        assert.throws(() => open(tamper(token).text), { name: "invalid" });
        assert.ok(VERDICTS.invalid);
    }
});

test("each story about OAuth ends as it says, without anything of Node", async () => {
    delete globalThis.Buffer;
    const tell = await stories({ cb2, oauth, jose });
    const ends = {
        exchange: { none: undefined, change: undefined, forged: "signature", id_token: "type", ended: "expired", scope: "scope", billing: "audience_mismatch" },
        issue: { none: undefined, change: undefined, tampered: "inactive", ended: "inactive", billing: "inactive" },
        handOut: { none: undefined, change: undefined, ended: "expired", billing: "audience_mismatch", target: "audience" },
    };
    for (const [way, { actors, twists }] of Object.entries(WAYS)) {
        assert.deepEqual(Object.keys(twists), Object.keys(ends[way]));
        for (const twist of Object.keys(twists)) {
            const steps = await tell(way, twist);
            const last = steps.at(-1);
            assert.equal(last.refused, ends[way][twist], `${way}, ${twist}`);
            assert.ok(!last.refused || REASONS[last.refused]);
            assert.ok(steps.every((step) => actors[step.from] && actors[step.to] && step.name && (step.why || step.refused)));
        }
    }
});
