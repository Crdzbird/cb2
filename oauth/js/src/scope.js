import { OAuthError } from "./error.js";

/** The names in a scope text, each once. */
export const scopeNames = (text) => [...new Set((text ?? "").split(" ").filter(Boolean))];

/**
 * The scope a new token gets: what the old token has, cut to what the
 * service allows; asked names have to be among them.
 */
export function narrowScope(has, asked, allowed) {
    const possible = allowed === undefined ? has : has.filter((name) => allowed.includes(name));
    if (asked === undefined) return possible;
    const names = scopeNames(asked);
    if (names.some((name) => !possible.includes(name))) throw new OAuthError("invalid_scope", "scope");
    return names;
}
