import { OAuthError } from "./error.js";

/** The services tokens may be made for: a list of names, or an object from a name to { scopes }. */
export function services(given) {
    const map = new Map(Array.isArray(given) ? given.map((name) => [name, {}]) : Object.entries(given ?? {}));
    if (!map.size) throw new TypeError("name the services tokens may be made for");
    return {
        get(name) {
            const service = map.get(name);
            if (!service) throw new OAuthError("invalid_target", "audience");
            return service;
        },
    };
}

/** The claims of a token that were named, and no others. */
export const pick = (claims, names) => Object.fromEntries(names.filter((name) => name in claims).map((name) => [name, claims[name]]));
