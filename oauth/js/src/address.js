const LOCAL = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** The URL of a key list: HTTPS, or HTTP on this computer for development. */
export function keyAddress(text) {
    const url = new URL(text);
    if (url.protocol !== "https:" && !(url.protocol === "http:" && LOCAL.has(url.hostname)))
        throw new TypeError(`the keys of an issuer have to come over https: ${url.origin}`);
    return url;
}
