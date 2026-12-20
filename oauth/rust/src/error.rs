use std::fmt;

/// The OAuth error to answer with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Code {
    /// The token is not accepted.
    InvalidToken,
    /// A scope was asked for that the token does not have.
    InvalidScope,
    /// No token may be made for that service.
    InvalidTarget,
    /// The request is not what it has to be.
    InvalidRequest,
    /// The token is good and does not allow this.
    InsufficientScope,
    /// The keys of an issuer could not be fetched.
    TemporarilyUnavailable,
}

impl Code {
    /// Its name in OAuth, such as `invalid_token`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::InvalidToken => "invalid_token",
            Self::InvalidScope => "invalid_scope",
            Self::InvalidTarget => "invalid_target",
            Self::InvalidRequest => "invalid_request",
            Self::InsufficientScope => "insufficient_scope",
            Self::TemporarilyUnavailable => "temporarily_unavailable",
        }
    }
}

/// A refusal, or a mistake in how this crate is used.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A refusal. `code` is what to answer; `reason` says which check failed,
    /// for the log and not for the client.
    Refused {
        /// What to answer.
        code: Code,
        /// Which check failed.
        reason: &'static str,
    },
    /// The program asked for something this crate does not do.
    Mistake(String),
}

impl Error {
    /// The answer and the reason of a refusal, or `None` for a mistake.
    #[must_use]
    pub const fn refusal(&self) -> Option<(Code, &'static str)> {
        match self {
            Self::Refused { code, reason } => Some((*code, reason)),
            Self::Mistake(_) => None,
        }
    }

    /// The HTTP status that goes with a refusal when a service refuses a
    /// request, and 500 for a mistake.
    #[must_use]
    pub const fn status(&self) -> u16 {
        match self {
            Self::Refused { code: Code::InvalidToken, .. } => 401,
            Self::Refused { code: Code::InsufficientScope, .. } => 403,
            Self::Refused { code: Code::TemporarilyUnavailable, .. } => 503,
            Self::Refused { .. } => 400,
            Self::Mistake(_) => 500,
        }
    }

    pub(crate) const fn token(reason: &'static str) -> Self {
        Self::Refused { code: Code::InvalidToken, reason }
    }

    pub(crate) fn mistake(text: impl Into<String>) -> Self {
        Self::Mistake(text.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused { code, reason } => write!(f, "{}: {reason}", code.name()),
            Self::Mistake(text) => f.write_str(text),
        }
    }
}

impl std::error::Error for Error {}

/// A refusal of the engine is one of the token, and a misuse of it a mistake.
impl From<cb2::Error> for Error {
    fn from(error: cb2::Error) -> Self {
        match error {
            cb2::Error::Argument | cb2::Error::RulesIncomplete | cb2::Error::Internal | cb2::Error::Unavailable => {
                Self::mistake(error.to_string())
            }
            refused => Self::token(refused.name()),
        }
    }
}
