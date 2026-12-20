import { explain } from "./verdicts.js";

const ISSUER = "https://issuer.example";
const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

const KINDS = {
    local: {
        key: (cb2) => cb2.LocalKey.generate(),
        check: (key) => key,
        issue: (cb2, key, claims) => cb2.Token.seal(key, claims),
        open: (cb2, token, key, rules) => cb2.Token.open(token, key, rules),
        readable: "Nobody without the key can read what is inside.",
    },
    public: {
        key: (cb2) => cb2.SecretKey.generate(),
        check: (key) => key.publicKey(),
        issue: (cb2, key, claims) => cb2.Token.sign(key, claims),
        open: (cb2, token, key, rules) => cb2.Token.verify(token, key, rules),
        readable: "Anyone can read these claims, so keep secrets out of them. Nobody can change them.",
    },
    compact: {
        key: (cb2) => cb2.LocalKey.generate(),
        check: (key) => key,
        issue: (cb2, key, claims) => cb2.Compact.seal(key, claims),
        open: (cb2, token, key, rules) => cb2.Compact.open(token, key, rules),
        readable: "Nobody without the key can read what is inside.",
    },
};

/** Flips one character in the middle of a token's body; the new text and where. */
export function tamper(token) {
    const start = token.indexOf(".", token.indexOf(".") + 1) + 1;
    const end = token.indexOf(".", start);
    const at = Math.floor((start + (end < 0 ? token.length : end)) / 2);
    const next = ALPHABET[(ALPHABET.indexOf(token[at]) + 1) % ALPHABET.length];
    return { text: token.slice(0, at) + next + token.slice(at + 1), at };
}

/**
 * The sandbox of the front page: an issuer, the token it makes and a
 * verifier, all with the real library. Every change of the form makes a new
 * token; every attack presents one to the verifier.
 */
export class Bench {
    #cb2;
    #root;
    #keys = {};
    #kind = "local";
    #attack = "none";

    constructor(cb2, root) {
        this.#cb2 = cb2;
        this.#root = root;
        root.querySelector("#issue").addEventListener("input", () => this.#present("none"));
        root.querySelector("#issue").addEventListener("submit", (event) => event.preventDefault());
        root.querySelectorAll("[name=kind]").forEach((input) => input.addEventListener("change", () => {
            this.#kind = input.value;
            this.#present(this.#attack);
        }));
        root.querySelectorAll("[data-attack]").forEach((button) =>
            button.addEventListener("click", () => this.#present(button.dataset.attack)));
        this.#kind = root.querySelector("[name=kind]:checked").value;
        root.dataset.state = "ready";
        this.#present("none");
    }

    #pair(kind) {
        this.#keys[kind] ??= { own: KINDS[kind].key(this.#cb2), forged: KINDS[kind].key(this.#cb2) };
        return this.#keys[kind];
    }

    #claims(now) {
        const form = new FormData(this.#root.querySelector("#issue"));
        return {
            iss: ISSUER,
            sub: form.get("sub"),
            aud: form.get("aud"),
            exp: new Date((now + Number(form.get("ttl"))) * 1000).toISOString(),
            jti: crypto.randomUUID(),
            role: form.get("role"),
        };
    }

    #present(attack) {
        this.#attack = attack;
        this.#root.querySelectorAll("[data-attack]").forEach((button) =>
            button.setAttribute("aria-pressed", String(button.dataset.attack === attack)));
        const kind = KINDS[this.#kind];
        const { own, forged } = this.#pair(this.#kind);
        const now = Math.floor(Date.now() / 1000);
        const claims = this.#claims(now);
        const rules = { issuer: ISSUER, audience: claims.aud, now };
        let token;
        try {
            token = kind.issue(this.#cb2, attack === "key" ? forged.setKeyId(own.keyId) : own, claims);
        } catch (error) {
            this.#showToken("");
            this.#refuse(error.name, "No token was made. ");
            return;
        }
        let changed = -1;
        if (attack === "tamper") ({ text: token, at: changed } = tamper(token));
        if (attack === "late") rules.now = Math.floor(Date.parse(claims.exp) / 1000) + 1;
        if (attack === "audience") rules.audience = `${claims.aud}-of-someone-else`;
        if (attack === "replay") rules.seen_jti = [claims.jti];
        this.#showToken(token, changed, kind.readable);
        try {
            this.#accept(kind.open(this.#cb2, token, kind.check(own), rules));
        } catch (error) {
            this.#refuse(error.name);
        }
    }

    #showToken(token, changed = -1, readable = "") {
        const box = this.#root.querySelector("#token");
        box.replaceChildren();
        const start = token.indexOf(".", token.indexOf(".") + 1) + 1;
        const dot = token.indexOf(".", start);
        const end = dot < 0 ? token.length : dot;
        const span = (name, text) => Object.assign(document.createElement("span"), { className: name, textContent: text });
        box.append(span("h", token.slice(0, start)));
        box.append(...(changed < 0
            ? [token.slice(start, end)]
            : [token.slice(start, changed), span("x", token[changed]), token.slice(changed + 1, end)]));
        box.append(span("f", token.slice(end)));
        if (changed >= 0) box.scrollTop = box.querySelector(".x").offsetTop - box.offsetTop - box.clientHeight / 2;
        this.#root.querySelector("#facts").textContent = token ? `${token.length.toLocaleString("en")} characters` : "No token";
        this.#root.querySelector("#readable").textContent = readable;
    }

    #answer(ok, word, why, opened) {
        this.#root.querySelector("#verdict").dataset.ok = String(ok);
        this.#root.querySelector("#word").textContent = word;
        this.#root.querySelector("#why").textContent = why;
        this.#root.querySelector("#opened").textContent = opened;
    }

    #accept(claims) {
        this.#answer(true, "Accepted", "The token is authentic and fits the rules. Your code gets the claims:", JSON.stringify(claims, null, 2));
    }

    #refuse(name, before = "") {
        this.#answer(false, "Refused", before + explain(name), `error: ${name}`);
    }
}
