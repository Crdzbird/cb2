use std::sync::Arc;

use jiff::Timestamp;

use crate::Error;

/// Gives the time in Unix seconds.
pub(crate) type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

pub(crate) fn system() -> Clock {
    Arc::new(|| Timestamp::now().as_second())
}

/// A time as cb2 writes it, in RFC 3339 form.
pub(crate) fn text(at: i64) -> Result<String, Error> {
    Timestamp::from_second(at).map(|time| time.to_string()).map_err(|_| Error::mistake("a time out of range"))
}

/// A time of an opened token in Unix seconds.
pub(crate) fn seconds(claims: &cb2::Claims, name: &str) -> Result<i64, Error> {
    let time = claims.get(name).and_then(|time| time.as_str()).and_then(|time| time.parse::<Timestamp>().ok());
    time.map(Timestamp::as_second).ok_or(Error::token("claims_malformed"))
}
