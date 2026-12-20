import { keyAddress } from "./address.js";
import { OAuthError } from "./error.js";

const MAX_BYTES = 1_000_000;
const COOLDOWN_MS = 30_000;
const FRESH_MS = 600_000;

/** The document with your public keys, for services that check cb2.public tokens. Serve it as JSON. */
export function keyList(cb2, keys) {
    return {
        keys: keys.map((key) => {
            const half = key instanceof cb2.SecretKey ? key.publicKey() : key;
            if (!(half instanceof cb2.PublicKey)) throw new TypeError("only public keys can be published");
            return { kid: key.keyId, key: half.toPaserk() };
        }),
    };
}

/** The keys behind the address of such a document, fetched when needed and again for an id that is not in it. */
export function remoteKeys(cb2, address, { fetch = globalThis.fetch, clock = Date.now } = {}) {
    const url = keyAddress(address);
    let known = new Map();
    let fetched = -Infinity;
    let pending;

    const read = (list) => new Map(list.keys.map(({ kid, key }) => {
        const before = known.get(kid);
        return [kid, before?.text === key ? before : { text: key, key: cb2.PublicKey.fromPaserk(key).setKeyId(kid) }];
    }));

    const load = async () => {
        const answer = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(5_000), headers: { accept: "application/json" } });
        if (!answer.ok) throw new Error(`the key list answered ${answer.status}`);
        const text = await answer.text();
        if (text.length > MAX_BYTES) throw new Error("the key list is too long");
        known = read(JSON.parse(text));
        fetched = clock();
    };

    const refresh = async () => {
        pending ??= load().finally(() => {
            pending = undefined;
        });
        try {
            await pending;
        } catch (cause) {
            throw new OAuthError("temporarily_unavailable", "keys", { cause });
        }
    };

    return {
        async find(id) {
            const age = clock() - fetched;
            if (age > FRESH_MS || (!known.has(id) && age > COOLDOWN_MS)) await refresh();
            return known.get(id)?.key;
        },
    };
}
