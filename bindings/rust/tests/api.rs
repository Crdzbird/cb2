//! What the crate promises, one test for each promise.

use std::collections::HashSet;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;
use std::thread;

use cb2::compact::{self, ClaimTable};
use cb2::holder::Proof;
use cb2::{Claims, Error, LocalKey, PublicKey, RecipientKey, Request, Rules, SecretKey, key_transport, raw, token};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const ISSUER: &str = "https://issuer.example";

fn claims() -> Value {
    json!({ "iss": ISSUER, "aud": "api", "sub": "user-1", "jti": "id-1", "exp": "2099-01-01T00:00:00Z" })
}

fn rules<'a>() -> Rules<'a> {
    Rules::new(ISSUER, "api")
}

#[test]
fn a_type_of_your_own_goes_in_and_comes_out() {
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct Session {
        iss: String,
        aud: String,
        exp: String,
        role: Option<String>,
        teams: Vec<u32>,
    }
    let key = LocalKey::generate().unwrap();
    let session = Session {
        iss: ISSUER.into(),
        aud: "api".into(),
        exp: "2099-01-01T00:00:00+00:00".into(),
        role: Some("admin".into()),
        teams: vec![1, 2],
    };
    let token = token::seal(&key, &session, b"").unwrap();
    assert_eq!(token::open::<Session>(&token, &key, &rules(), b"").unwrap(), session);
    assert_eq!(token::open::<Vec<u32>>(&token, &key, &rules(), b""), Err(Error::ClaimsMalformed));
}

#[test]
fn signed_tokens_open_with_the_published_key() {
    let signer = SecretKey::generate().unwrap();
    let token = token::sign(&signer, &claims(), b"context").unwrap();
    let published: PublicKey = signer.public_key().unwrap().to_paserk().parse().unwrap();
    let opened: Claims = token::verify(&token, &published, &rules(), b"context").unwrap();
    assert_eq!(opened["sub"], "user-1");
    assert_eq!(token::verify::<Claims>(&token, &published, &rules(), b"other"), Err(Error::Invalid));
    let stranger = SecretKey::generate().unwrap().public_key().unwrap();
    assert_eq!(token::verify::<Claims>(&token, &stranger, &rules(), b"context"), Err(Error::Invalid));
    assert_eq!(SecretKey::from_paserk(&signer.to_paserk()).unwrap().public_key().unwrap(), published);
}

#[test]
fn every_rule_refuses_by_its_name() {
    let key = LocalKey::generate().unwrap();
    let token = token::seal(&key, &claims(), b"").unwrap();
    let refused = |rules: Rules<'_>| token::open::<Claims>(&token, &key, &rules, b"").unwrap_err().name();
    assert_eq!(refused(Rules::new("https://other.example", "api")), "issuer_mismatch");
    assert_eq!(refused(Rules::new(ISSUER, "billing")), "audience_mismatch");
    assert_eq!(refused(rules().subject("user-2")), "subject_mismatch");
    assert_eq!(refused(rules().now(4_070_908_800)), "expired");
    assert_eq!(refused(rules().max_lifetime(60)), "lifetime_exceeded");
    assert_eq!(refused(rules().max_token_bytes(10)), "too_large");
    assert_eq!(refused(rules().seen_jti(&["id-1"])), "replayed");
    assert_eq!(refused(rules().require_cnf()), "missing_cnf");
    assert_eq!(refused(Rules::default()), "rules_incomplete");
    token::open::<Claims>(&token, &key, &Rules::default().any_issuer().any_audience(), b"").unwrap();
    let spoof = json!({ "sub": "adm\u{200b}in" });
    assert_eq!(token::seal(&key, &spoof, b""), Err(Error::Argument));
    assert_eq!(token::seal(&key, &[1], b""), Err(Error::Argument));
    let endless = token::seal(&key, &json!({ "iss": ISSUER, "aud": "api" }), b"").unwrap();
    assert_eq!(token::open::<Claims>(&endless, &key, &rules(), b""), Err(Error::MissingExp));
    token::open::<Claims>(&endless, &key, &rules().optional_exp(), b"").unwrap();
}

#[test]
fn a_replay_check_sees_each_id_once() {
    let key = LocalKey::generate().unwrap();
    let token = token::seal(&key, &claims(), b"").unwrap();
    let seen = Mutex::new(HashSet::new());
    let rules = rules().replay(|jti| seen.lock().unwrap().insert(jti.to_owned()));
    let accepted = thread::scope(|scope| {
        let open = || token::open::<Claims>(&token, &key, &rules, b"").is_ok();
        let threads: Vec<_> = (0..8).map(|_| scope.spawn(open)).collect();
        threads.into_iter().map(|thread| usize::from(thread.join().unwrap())).sum::<usize>()
    });
    assert_eq!(accepted, 1);
    assert_eq!(token::open::<Claims>(&token, &key, &rules, b""), Err(Error::Replayed));
}

#[test]
fn a_panic_in_a_check_goes_on_after_the_call() {
    let key = LocalKey::generate().unwrap();
    let token = token::seal(&key, &claims(), b"").unwrap();
    let rules = rules().replay(|_| panic!("the store is down"));
    let panic = catch_unwind(AssertUnwindSafe(|| token::open::<Claims>(&token, &key, &rules, b""))).unwrap_err();
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"the store is down"));
}

#[test]
fn a_check_may_open_a_token_itself() {
    let key = LocalKey::generate().unwrap();
    let token = token::seal(&key, &claims(), b"").unwrap();
    let inner = rules().replay(|jti| jti == "id-1");
    let outer = rules().replay(|_| token::open::<Claims>(&token, &key, &inner, b"").is_ok());
    token::open::<Claims>(&token, &key, &outer, b"").unwrap();
}

#[test]
fn keys_are_found_by_their_id() {
    let mut key = LocalKey::generate().unwrap();
    assert_eq!(key.key_id(), Some(key.paserk_id()));
    key.set_key_id("2026-12").unwrap();
    let token = token::seal(&key, &claims(), b"").unwrap();
    assert_eq!(token::peek_key_id(&token).unwrap().as_deref(), Some("2026-12"));
    assert_eq!(key.set_key_id("a\u{202e}b"), Err(Error::Argument));
    key.clear_key_id();
    assert_eq!(key.key_id(), None);
    assert_eq!(token::open::<Claims>(&token, &key, &rules(), b""), Err(Error::Invalid));
    assert_eq!(token::peek_key_id(&token::seal(&key, &claims(), b"").unwrap()), Ok(None));
    assert_eq!(token::peek_key_id("nonsense"), Ok(None));
}

#[test]
fn a_stolen_token_is_useless_without_its_proof() {
    let key = LocalKey::generate().unwrap();
    let client = SecretKey::generate().unwrap();
    let proof_key = LocalKey::generate().unwrap();
    let request = Request { nonce: Some("n-1"), ..Request::new("GET", "https://API.example/v1/me?x=1") };
    let tie = |cnf: &str| {
        let mut claims = claims();
        claims["cnf"] = cnf.into();
        token::seal(&key, &claims, b"").unwrap()
    };
    let local = tie(&proof_key.to_paserk());
    let public = tie(&client.public_key().unwrap().to_paserk());
    let made = [
        (&local, Proof::new(request, &local, "p-1").with_local_key(&proof_key).unwrap()),
        (&public, Proof::new(request, &public, "p-1").with_secret_key(&client).unwrap()),
    ];
    for (bound, proof) in &made {
        let open = |rules: Rules<'_>| token::open::<Claims>(bound, &key, &rules, b"").map(|_| ());
        assert_eq!(open(rules()), Err(Error::MissingProof));
        assert_eq!(open(rules().proof(proof, request)), Err(Error::RulesIncomplete));
        assert_eq!(open(rules().proof(proof, request).proof_replay(|id| id == "p-1")), Ok(()));
        assert_eq!(open(rules().proof(proof, request).proof_replay(|_| false)), Err(Error::ProofReplayed));
        let elsewhere = Request::new("POST", request.target);
        assert_eq!(open(rules().proof(proof, elsewhere).proof_seen_jti(&[])), Err(Error::ProofMismatch));
    }
    let old = Proof::new(request, &local, "p-2").at(1_000_000_000).lifetime(30).with_local_key(&proof_key).unwrap();
    let late = token::open::<Claims>(&local, &key, &rules().proof(&old, request).proof_seen_jti(&[]), b"");
    assert_eq!(late, Err(Error::ProofExpired));
}

#[test]
fn compact_tokens_are_shorter_and_apart() {
    let key = LocalKey::generate().unwrap();
    let pair = SecretKey::generate().unwrap();
    let table = ClaimTable::new(&[ISSUER, "api"]).unwrap();
    let full = token::seal(&key, &claims(), b"").unwrap();
    let short = compact::seal(&key, &claims(), b"", None).unwrap();
    let shorter = compact::seal(&key, &claims(), b"", Some(&table)).unwrap();
    assert!(shorter.len() < short.len() && short.len() < full.len());
    let opened: Claims = compact::open(&shorter, &key, &rules(), b"", Some(&table)).unwrap();
    assert_eq!(opened["aud"], "api");
    assert_eq!(compact::open::<Claims>(&shorter, &key, &rules(), b"", None), Err(Error::Invalid));
    assert_eq!(compact::open::<Claims>(&full, &key, &rules(), b"", None), Err(Error::Invalid));
    let signed = compact::sign(&pair, &claims(), b"", Some(&table)).unwrap();
    compact::verify::<Claims>(&signed, &pair.public_key().unwrap(), &rules(), b"", Some(&table)).unwrap();
    let digest = compact::key_digest(&key.key_id().unwrap()).unwrap();
    assert_eq!(compact::peek_key_digest(&short), Ok(Some(digest)));
    assert_eq!(ClaimTable::new(&["a", "a"]).err(), Some(Error::Argument));
}

#[test]
fn keys_travel_wrapped_and_sealed() {
    let key = LocalKey::generate().unwrap();
    let other = LocalKey::generate().unwrap();
    let wrapped = key_transport::wrap(&other, &key).unwrap();
    assert_eq!(key_transport::unwrap(&wrapped, &other).unwrap().to_paserk(), key.to_paserk());
    assert_eq!(key_transport::unwrap(&wrapped, &key).err(), Some(Error::Invalid));
    let recipient = RecipientKey::generate().unwrap();
    let sealed = key_transport::seal(&recipient.public_key().unwrap(), &key).unwrap();
    assert_eq!(key_transport::unseal(&sealed, &recipient).unwrap().to_paserk(), key.to_paserk());
    assert_eq!(key_transport::unseal(&sealed, &RecipientKey::generate().unwrap()).err(), Some(Error::Invalid));
}

#[test]
fn raw_tokens_carry_any_bytes() {
    let key = LocalKey::generate().unwrap();
    let token = raw::seal(&key, &[0, 255, 0], b"footer", b"").unwrap();
    assert_eq!(raw::open(&token, &key, b"footer", b"", None).unwrap().as_slice(), [0, 255, 0]);
    assert_eq!(raw::open(&token, &key, b"", b"", None), Err(Error::Invalid));
    assert_eq!(raw::open(&token, &key, b"footer", b"", Some(10)), Err(Error::TooLarge));
    let signer = SecretKey::generate().unwrap();
    let empty = raw::sign(&signer, b"", b"", b"").unwrap();
    assert!(raw::verify(&empty, &signer.public_key().unwrap(), b"", b"", None).unwrap().is_empty());
}

#[test]
fn secrets_stay_out_of_debug_output() {
    let key = LocalKey::generate().unwrap();
    assert_eq!(format!("{key:?}"), "LocalKey { .. }");
    assert_eq!(cb2::version(), env!("CARGO_PKG_VERSION"));
    assert_eq!(Error::Expired.to_string(), "cb2: expired");
}
