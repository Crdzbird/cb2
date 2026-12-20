/** What each error of cb2 means, for a reader who meets it the first time. */
export const VERDICTS = {
    invalid: "It is not a token made with this key, or someone changed it. cb2 does not say which, so an attacker learns nothing.",
    expired: "The token is authentic, but its time is over.",
    audience_mismatch: "The token is authentic, but it was made for another service.",
    issuer_mismatch: "The token is authentic, but another issuer made it.",
    subject_mismatch: "The token is authentic, but it is about someone else.",
    replayed: "This exact token was used before, and the service accepts each one once.",
    rules_incomplete: "The verifier did not say which issuer and audience it expects.",
    claims_malformed: "The token is authentic, but its claims are not written the way cb2 requires.",
    argument: "cb2 refuses to put this in a token. Text with invisible or reversed characters is one reason.",
    too_large: "The token is longer than the verifier accepts.",
    missing_exp: "The token has no end date.",
};

/** The plain sentence for an error name. */
export function explain(name) {
    return VERDICTS[name] ?? "The verifier refused the token.";
}
