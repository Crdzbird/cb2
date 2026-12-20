//! The committed vectors, which the C++ library made and every
//! implementation must agree with.

use std::fs;
use std::path::Path;

use cb2::compact::{self, ClaimTable};
use cb2::{
    Claims, Error, LocalKey, PublicKey, RecipientKey, Request, Rules, SecretKey, holder, key_transport, raw, token,
};
use serde_json::Value;

const NOW: i64 = 1_700_000_000;

fn load(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../tests/vectors/{name}.json"));
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn list<'a>(from: &'a Value, name: &str) -> &'a Vec<Value> {
    from[name].as_array().unwrap()
}

fn text<'a>(from: &'a Value, name: &str) -> &'a str {
    from[name].as_str().unwrap_or("")
}

fn texts<'a>(from: &'a Value, name: &str) -> Vec<&'a str> {
    from[name].as_array().into_iter().flatten().map(|item| item.as_str().unwrap()).collect()
}

fn bytes(from: &Value, name: &str) -> Vec<u8> {
    let hex = text(from, name);
    (0..hex.len()).step_by(2).map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap()).collect()
}

fn flag(from: &Value, name: &str, otherwise: bool) -> bool {
    from[name].as_bool().unwrap_or(otherwise)
}

fn seconds(from: &Value, name: &str) -> Option<u32> {
    from[name].as_u64().map(|value| u32::try_from(value).unwrap())
}

fn rules<'a>(given: &'a Value, seen: &'a [&'a str]) -> Rules<'a> {
    let mut rules =
        Rules::default().now(given["now"].as_i64().unwrap()).clock_skew(seconds(given, "clock-skew").unwrap_or(0));
    if let Some(issuer) = given["issuer"].as_str() {
        rules = rules.issuer(issuer);
    }
    if let Some(audience) = given["audience"].as_str() {
        rules = rules.audience(audience);
    }
    if !given["subject"].is_null() {
        rules = rules.subject(text(given, "subject"));
    }
    if !seen.is_empty() || !given["seen-jti"].is_null() {
        rules = rules.seen_jti(seen);
    }
    if let Some(limit) = seconds(given, "max-token-bytes") {
        rules = rules.max_token_bytes(limit);
    }
    if let Some(limit) = seconds(given, "max-lifetime") {
        rules = rules.max_lifetime(limit.into());
    }
    if !flag(given, "require-exp", true) {
        rules = rules.optional_exp();
    }
    expectations(rules, given)
}

/// An issuer or an audience the vector neither names nor waives is left out of the rules.
fn expectations<'a>(rules: Rules<'a>, given: &Value) -> Rules<'a> {
    let rules = match (given["issuer"].is_null(), flag(given, "require-issuer", true)) {
        (true, false) => rules.any_issuer(),
        _ => rules,
    };
    match (given["audience"].is_null(), flag(given, "require-audience", true)) {
        (true, false) => rules.any_audience(),
        _ => rules,
    }
}

fn verdict<T>(result: &Result<T, Error>) -> &'static str {
    result.as_ref().err().map_or("ok", |error| error.name())
}

#[test]
fn claims_tokens() {
    for test in list(&load("claims"), "tests") {
        let seen = texts(&test["rules"], "seen-jti");
        let rules = rules(&test["rules"], &seen);
        let implicit = text(test, "implicit-assertion").as_bytes();
        let id = [text(test, "verifier-key-id"), text(test, "key-id")].into_iter().find(|id| !id.is_empty());
        let result: Result<Claims, Error> = if text(test, "purpose") == "local" {
            let mut key = LocalKey::from_bytes(&bytes(test, "key")).unwrap();
            if let Some(id) = id {
                key.set_key_id(id).unwrap();
            }
            token::open(text(test, "token"), &key, &rules, implicit)
        } else {
            let mut key = PublicKey::from_bytes(&bytes(test, "public-key")).unwrap();
            if let Some(id) = test["verifier-key-id"].as_str() {
                key.set_key_id(id).unwrap();
            }
            token::verify(text(test, "token"), &key, &rules, implicit)
        };
        assert_eq!(verdict(&result), text(test, "expect"), "{}", test["name"]);
        if let Ok(claims) = result {
            assert_eq!(claims, serde_json::from_str::<Claims>(text(test, "payload")).unwrap(), "{}", test["name"]);
        }
    }
}

#[test]
fn holder_proofs() {
    let vectors = load("proofs");
    for test in list(&vectors, "tests") {
        let access = &vectors["access-tokens"][text(test, "access-token")];
        let given = &test["rules"];
        let seen = texts(given, "seen-jti");
        let mut rules = Rules::new(text(&vectors, "issuer"), text(&vectors, "audience"))
            .now(given["now"].as_i64().unwrap())
            .clock_skew(seconds(given, "clock-skew").unwrap_or(0))
            .proof_lifetime(seconds(given, "proof-lifetime").unwrap())
            .proof_seen_jti(&seen);
        if flag(given, "require-cnf", false) {
            rules = rules.require_cnf();
        }
        if flag(given, "ignore-cnf", false) {
            rules = rules.ignore_cnf();
        }
        let request = &test["request"];
        if !text(test, "proof").is_empty() {
            let request = Request {
                method: text(request, "htm"),
                target: text(request, "htu"),
                nonce: request["nonce"].as_str(),
            };
            rules = rules.proof(text(test, "proof"), request);
        }
        let opened: Result<Claims, Error> = if text(access, "purpose") == "local" {
            token::open(text(access, "token"), &LocalKey::from_bytes(&bytes(access, "key")).unwrap(), &rules, b"")
        } else {
            let key = PublicKey::from_bytes(&bytes(access, "issuer-public-key")).unwrap();
            token::verify(text(access, "token"), &key, &rules, b"")
        };
        assert_eq!(verdict(&opened), text(test, "expect"), "{}", test["name"]);
    }
    for test in list(&vectors, "normalisation") {
        let found = holder::normalize_target(text(test, "input"));
        match test["output"].as_str() {
            Some(output) => assert_eq!(found.unwrap(), output),
            None => assert_eq!(found, Err(Error::Argument), "{}", test["input"]),
        }
    }
}

#[test]
fn compact_tokens() {
    let vectors = load("cb3");
    for test in list(&vectors, "opens").iter().chain(list(&vectors["table"], "opens")) {
        let mut key = LocalKey::from_bytes(&bytes(&vectors, "open-key")).unwrap();
        if let Some(id) = test["verifier-key-id"].as_str() {
            key.set_key_id(id).unwrap();
        }
        let table = test["table"].is_array().then(|| ClaimTable::new(&texts(test, "table")).unwrap());
        let seen = texts(&test["rules"], "seen-jti");
        let rules = rules(&test["rules"], &seen);
        let implicit = text(test, "implicit-assertion").as_bytes();
        let opened = compact::open::<Claims>(text(test, "token"), &key, &rules, implicit, table.as_ref());
        assert_eq!(verdict(&opened), text(test, "expect"), "{}", test["name"]);
    }
    for test in list(&vectors, "public") {
        let key = PublicKey::from_bytes(&bytes(test, "public-key")).unwrap();
        let rules = Rules::default().any_issuer().any_audience().optional_exp().ignore_cnf().now(NOW);
        let implicit = text(test, "implicit-assertion").as_bytes();
        let claims: Claims = compact::verify(text(test, "token"), &key, &rules, implicit, None).unwrap();
        assert_eq!(claims, serde_json::from_str::<Claims>(text(test, "claims")).unwrap());
    }
    let key = LocalKey::generate().unwrap();
    for test in list(&vectors, "refused") {
        let claims: Claims = serde_json::from_str(text(test, "claims")).unwrap();
        assert_eq!(compact::seal(&key, &claims, b"", None), Err(Error::Argument), "{claims:?}");
    }
    for test in list(&vectors["table"], "digests") {
        assert_eq!(
            ClaimTable::new(&texts(test, "entries")).unwrap().digest().unwrap().as_slice(),
            bytes(test, "digest")
        );
    }
}

#[test]
fn raw_tokens() {
    for (name, purpose) in [("cb2_local", "key"), ("cb2_public", "public-key")] {
        for test in list(&load(name), "tests") {
            let (footer, implicit) = (text(test, "footer").as_bytes(), text(test, "implicit-assertion").as_bytes());
            let key = bytes(test, purpose);
            let opened = if purpose == "key" {
                raw::open(text(test, "token"), &LocalKey::from_bytes(&key).unwrap(), footer, implicit, None)
            } else {
                raw::verify(text(test, "token"), &PublicKey::from_bytes(&key).unwrap(), footer, implicit, None)
            };
            assert_eq!(opened.is_err(), flag(test, "expect-fail", false), "{}", test["name"]);
            if let Ok(message) = opened {
                assert_eq!(message.as_slice(), text(test, "payload").as_bytes(), "{}", test["name"]);
            }
        }
    }
    let tamper = &load("cb2_local")["tamper"];
    let key = LocalKey::from_bytes(&bytes(tamper, "key")).unwrap();
    let open = |from: &Value| {
        let (footer, implicit) = (text(tamper, "footer").as_bytes(), text(tamper, "implicit-assertion").as_bytes());
        raw::open(text(from, "token"), &key, footer, implicit, None)
    };
    open(tamper).unwrap();
    for test in list(tamper, "cases") {
        assert_eq!(open(test), Err(Error::Invalid), "{}", test["position"]);
    }
}

#[test]
fn keys() {
    let vectors = load("paserk");
    let local = LocalKey::from_bytes(&bytes(&vectors["local"], "key")).unwrap();
    assert_eq!(local.to_paserk().as_str(), text(&vectors["local"], "kcb2.local"));
    assert_eq!(local.paserk_id(), text(&vectors["local"], "kcb2.lid"));
    let wrapping = LocalKey::from_bytes(&bytes(&vectors["local-wrap"], "wrapping-key")).unwrap();
    let unwrapped = key_transport::unwrap(text(&vectors["local-wrap"], "kcb2.local-wrap"), &wrapping).unwrap();
    assert_eq!(unwrapped.to_paserk(), local.to_paserk());
    let public = PublicKey::from_bytes(&bytes(&vectors["public"], "public-key")).unwrap();
    assert_eq!(public.to_paserk(), text(&vectors["public"], "kcb2.public"));
    assert_eq!(public.paserk_id(), text(&vectors["public"], "kcb2.pid"));

    let vectors = load("seal");
    let recipient = RecipientKey::from_bytes(&bytes(&vectors["recipient"], "secret")).unwrap();
    let sealing = recipient.public_key().unwrap();
    assert_eq!(recipient.to_paserk().as_str(), text(&vectors["recipient"], "kcb2.recipient-secret"));
    assert_eq!(sealing.to_paserk(), text(&vectors["recipient"], "kcb2.recipient"));
    assert_eq!(sealing.paserk_id(), text(&vectors["recipient"], "kcb2.rid"));
    let key = key_transport::unseal(text(&vectors["sealed"], "kcb2.seal"), &recipient).unwrap();
    let expected = LocalKey::from_bytes(&bytes(&vectors["sealed"], "key")).unwrap();
    assert_eq!(key.to_paserk(), expected.to_paserk());
    for test in list(&vectors, "failures") {
        let other = RecipientKey::from_bytes(&bytes(test, "recipient-secret")).unwrap();
        assert!(key_transport::unseal(text(test, "kcb2.seal"), &other).is_err(), "{}", test["name"]);
    }

    for test in list(&load("cb2_local"), "weak-keys") {
        assert_eq!(LocalKey::from_bytes(&bytes(test, "key")).err(), Some(Error::Argument));
    }
    for test in list(&load("cb2_public"), "rejected-secret-keys") {
        assert_eq!(SecretKey::from_bytes(&bytes(test, "secret-key")).err(), Some(Error::Argument));
    }
}
