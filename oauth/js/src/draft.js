import { scopeNames } from "./scope.js";

/**
 * Runs the functions that may change a token before it is made. Each gets
 * the draft, to change in place, and a copy of the claims of the old token. What it
 * cannot change is who makes the token, for whom it is, and that it ends
 * with the old one.
 */
export async function changed(draft, from, changes) {
    for (const change of changes) if (change) await change(draft, structuredClone(from));
    if (typeof draft.subject !== "string" || !draft.subject) throw new TypeError("a token needs a subject");
    return { ...draft, scope: scopeNames([draft.scope].flat().join(" ")) };
}
