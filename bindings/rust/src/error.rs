use std::ffi::c_int;
use std::fmt;

macro_rules! errors {
    ($($code:literal $variant:ident $name:literal $doc:literal;)*) => {
        /// Why something was refused. The names are the same in every language
        /// cb2 exists for.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum Error {
            $(#[doc = $doc] $variant = $code,)*
        }

        impl Error {
            /// The stable name, such as `expired`.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)*
                }
            }

            const fn from_code(code: c_int) -> Self {
                match code {
                    $($code => Self::$variant,)*
                    _ => Self::Internal,
                }
            }
        }
    };
}

errors! {
    1 Invalid "invalid" "Not made with this key, or changed. cb2 does not say which.";
    2 TooLarge "too_large" "The token is longer than the rules accept.";
    3 Argument "argument" "A claim, a rule or a key is not acceptable.";
    4 RulesIncomplete "rules_incomplete" "The rules name no issuer or no audience.";
    5 Internal "internal" "The engine failed, for example for lack of memory.";
    6 Unavailable "unavailable" "The engine was built without this.";
    7 ClaimsMalformed "claims_malformed" "Authentic, but the claims are not what they have to be.";
    8 MissingExp "missing_exp" "The token has no end.";
    9 Expired "expired" "The token has ended.";
    10 NotYetValid "not_yet_valid" "The token is not valid yet.";
    11 IssuedInFuture "issued_in_future" "The token was made later than now.";
    12 LifetimeExceeded "lifetime_exceeded" "The token ends later than the rules accept.";
    13 IssuerMismatch "issuer_mismatch" "Another issuer made it.";
    14 AudienceMismatch "audience_mismatch" "It is for another service.";
    15 SubjectMismatch "subject_mismatch" "It is about someone else.";
    16 MissingJti "missing_jti" "A replay check needs an id the token lacks.";
    17 Replayed "replayed" "The replay check refused its id.";
    18 MissingCnf "missing_cnf" "The rules want a token tied to a client.";
    19 MissingProof "missing_proof" "The token is tied to a client, and no proof came with it.";
    20 ProofInvalid "proof_invalid" "The proof was not made with the key the token names.";
    21 ProofMalformed "proof_malformed" "The proof is not what it has to be.";
    22 ProofExpired "proof_expired" "The proof has ended.";
    23 ProofMismatch "proof_mismatch" "The proof is for another request or another token.";
    24 ProofReplayed "proof_replayed" "The replay check refused the proof.";
}

impl Error {
    /// The result a code of the engine stands for.
    pub(crate) fn check(code: c_int) -> Result<(), Self> {
        match code {
            0 => Ok(()),
            code => Err(Self::from_code(code)),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cb2: {}", self.name())
    }
}

impl std::error::Error for Error {}
