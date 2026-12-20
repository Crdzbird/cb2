//! cb2 access tokens where OAuth and JWT are in play.
//!
//! [`Bridge`] does all of it and is what most programs need. Under it are
//! three ways, and each works without the others:
//!
//! - [`Exchange`]: someone else signs your users in, and their JWT becomes
//!   your cb2 token.
//! - [`AccessTokens`], [`introspect`] and [`key_list`]: you run the login
//!   server, and it issues cb2.
//! - [`HandOut`]: an outside service wants a JWT, and your cb2 token becomes
//!   one.
//!
//! What is checked, and in which order, is written in
//! [cb2 with OAuth and JWT](https://crdzbird.github.io/cb2/docs/oauth.html).
//! JWTs are read by [`jsonwebtoken`].

mod access_tokens;
mod bridge;
mod clock;
mod draft;
mod error;
mod exchange;
mod hand_out;
mod introspection;
mod jwk;
mod jwt_issuer;
mod jwt_verifier;
mod keys;
mod options;
pub mod providers;
mod remote;
mod scope;
mod services;
mod token_endpoint;

#[cfg(test)]
mod tests;

pub use access_tokens::{AccessTokens, Expect, Grant, Issued};
pub use bridge::{Bridge, BridgeBuilder, SigningKey};
pub use draft::{Becomes, Change, Draft};
pub use error::{Code, Error};
pub use exchange::{Ask, Exchange};
pub use hand_out::{HandOut, Signing};
pub use introspection::introspect;
pub use jsonwebtoken::{Algorithm, EncodingKey};
pub use jwt_issuer::{JwtIssuer, KeySet, Kind};
pub use jwt_verifier::{JwtChecks, JwtVerifier, VerifiedJwt};
pub use keys::{Keys, key_list};
pub use options::Options;
pub use services::{Service, Services};
pub use token_endpoint::{Answer, TokenEndpoint};
