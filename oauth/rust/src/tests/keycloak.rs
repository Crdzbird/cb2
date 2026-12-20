use std::sync::Arc;

use serde_json::Value;

use super::{own, refused};
use crate::{AccessTokens, Algorithm, Code, Exchange, JwtIssuer, JwtVerifier, KeySet};

/// Takes real tokens of a Keycloak server. `oauth/keycloak/run.sh` starts it and sets the two variables.
#[tokio::test]
async fn keycloak() {
    let (Ok(file), Ok(realm)) = (std::env::var("TOKENS"), std::env::var("ISSUER")) else {
        return;
    };
    let from: Value = serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
    let token = |client: &str, name: &str| from[client][name].as_str().unwrap().to_owned();
    let tokens = own();
    let exchange = |kind: &str| -> Exchange {
        let keys = KeySet::At(format!("{realm}/protocol/openid-connect/certs"));
        let issuer = JwtIssuer::new(&realm, "my-api", [Algorithm::RS256], keys).token_type(kind);
        let tokens: Arc<AccessTokens> = Arc::clone(&tokens);
        Exchange::new(JwtVerifier::new([issuer]).unwrap(), tokens, ["orders"]).unwrap().copy(["preferred_username"])
    };
    for (kind, client) in [("JWT", "web"), ("at+jwt", "rfc9068")] {
        let made = exchange(kind).exchange(&token(client, "access_token"), "orders").await.unwrap();
        assert_eq!(tokens.verify(&made.token, "orders").await.unwrap()["preferred_username"], "ana");
        exchange(kind).exchange(&token(client, "id_token"), "orders").await.unwrap_err();
    }
    let found = exchange("JWT").exchange(&token("no_audience", "access_token"), "orders").await;
    refused(found, Code::InvalidToken, "audience");
    println!("real tokens of Keycloak are exchanged");
}
