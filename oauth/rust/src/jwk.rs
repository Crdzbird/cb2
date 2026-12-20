//! The public keys of a provider in a JSON Web Key Set.

use std::collections::HashMap;
use std::sync::Arc;

use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, Jwk};
use jsonwebtoken::{Algorithm, AlgorithmFamily, DecodingKey};
use serde_json::Value;

const ANY_TENANT: &str = "{tenantid}";

pub(crate) struct ProviderKey {
    pub(crate) key: DecodingKey,
    algorithms: Vec<Algorithm>,
}

impl ProviderKey {
    pub(crate) fn takes(&self, algorithm: Algorithm) -> bool {
        self.algorithms.contains(&algorithm)
    }

    fn read(entry: &Value) -> Option<Self> {
        let jwk: Jwk = serde_json::from_value(entry.clone()).ok()?;
        let key = DecodingKey::from_jwk(&jwk).ok()?;
        let possible = match &jwk.algorithm {
            AlgorithmParameters::RSA(_) => AlgorithmFamily::Rsa.algorithms().to_vec(),
            AlgorithmParameters::EllipticCurve(point) => match point.curve {
                EllipticCurve::P256 => vec![Algorithm::ES256],
                EllipticCurve::P384 => vec![Algorithm::ES384],
                _ => return None,
            },
            AlgorithmParameters::OctetKeyPair(pair) if pair.curve == EllipticCurve::Ed25519 => vec![Algorithm::EdDSA],
            _ => return None,
        };
        let named = entry.get("alg").map(|name| name.as_str()?.parse::<Algorithm>().ok());
        let algorithms = match named {
            Some(named) => vec![named.filter(|named| possible.contains(named))?],
            None => possible,
        };
        Some(Self { key, algorithms })
    }
}

/// The keys for signatures of this issuer. One that cannot be read is left out.
pub(crate) fn read(document: &Value, issuer: &str) -> Option<HashMap<String, Arc<ProviderKey>>> {
    let mut found = HashMap::new();
    for entry in document.get("keys")?.as_array()? {
        let usable = entry.get("use").is_none_or(|usage| usage == "sig") && is_for(entry.get("issuer"), issuer);
        if let (true, Some(id)) = (usable, entry.get("kid").and_then(Value::as_str))
            && let Some(key) = ProviderKey::read(entry)
        {
            found.insert(id.to_owned(), Arc::new(key));
        }
    }
    Some(found)
}

/// Whether a key that says whose it is belongs to this issuer. `{tenantid}`
/// stands for any tenant of Microsoft Entra.
fn is_for(owner: Option<&Value>, issuer: &str) -> bool {
    let Some(owner) = owner else { return true };
    let Some(owner) = owner.as_str() else { return false };
    let tenant = owner.split_once(ANY_TENANT).and_then(|(before, after)| {
        let rest = issuer.strip_prefix(before)?;
        rest.strip_suffix(after)
    });
    owner == issuer || tenant.is_some_and(is_tenant)
}

fn is_tenant(text: &str) -> bool {
    let lengths = text.split('-').map(str::len).eq([8, 4, 4, 4, 12]);
    lengths && text.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f' | b'-'))
}
