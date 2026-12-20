use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};

/// Stands in for Google, Auth0, Entra or Keycloak, so that the example runs
/// without an account. A real provider signs the user in, makes the JWT and
/// publishes its keys; your server does none of this.
pub(crate) struct LoginProvider {
    private: EncodingKey,
    pub(crate) keys: Value,
}

pub(crate) fn new_pair() -> (EcdsaKeyPair, EncodingKey) {
    let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).expect("a key pair");
    let private = pair.to_pkcs8v1().expect("its private half");
    let private = EncodingKey::from_ec_der(private.as_ref());
    (pair, private)
}

impl LoginProvider {
    pub(crate) fn new() -> Self {
        let (pair, private) = new_pair();
        let (x, y) = pair.public_key().as_ref()[1..].split_at(32);
        let (x, y) = (URL_SAFE_NO_PAD.encode(x), URL_SAFE_NO_PAD.encode(y));
        let key = json!({ "kty": "EC", "crv": "P-256", "kid": "login-1", "alg": "ES256", "x": x, "y": y });
        Self { private, keys: json!({ "keys": [key] }) }
    }

    pub(crate) fn sign_in(&self, user: &str) -> String {
        let claims = json!({
            "iss": "https://login.example", "aud": "my-api", "sub": user, "client_id": "web",
            "scope": "read write", "exp": jiff::Timestamp::now().as_second() + 600,
        });
        let mut header = Header::new(Algorithm::ES256);
        (header.typ, header.kid) = (Some("at+jwt".into()), Some("login-1".into()));
        encode(&header, &claims, &self.private).expect("a JWT")
    }
}

/// The claims, unchecked, only to show them.
pub(crate) fn read_jwt(token: &str) -> cb2::Claims {
    let claims = token.split('.').nth(1).expect("the claims of a JWT");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(claims).expect("base64url")).expect("JSON")
}
