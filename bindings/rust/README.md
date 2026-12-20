# cb2 for Rust

Tokens that carry claims, like a JWT, with the checks built in and
signatures that hold against quantum computers. This is the Rust crate of
[cb2](https://crdzbird.github.io/cb2/): safe Rust over the engine, a C
library that is inside the crate.

- Shared-key tokens (`cb2.local`) are encrypted: only holders of the key can
  read them.
- Signed tokens (`cb2.public`) carry an Ed25519 and an ML-DSA-65 signature,
  and both must verify.
- Opening a token always checks its end, issuer and audience. There is no way
  to get the claims of a token that was refused.

cb2 is version 0.5.0, and nobody but its author has reviewed it yet.

## Install

```sh
cargo add cb2-token
```

The crate is on crates.io from version 0.5.0 on. It is named `cb2-token`,
since `cb2` is another project there, and used as `cb2`. Nothing else is
needed: the engine for each platform is inside.

| platform | needs |
|---|---|
| macOS, arm64 and x86_64 | macOS 11 or later |
| Linux, x86_64 and arm64 | glibc 2.28 or later |
| Windows, x86_64 | `cb2_c.dll` beside the program, see below |

It needs Rust 1.88 or later and a linker, as any crate with C inside.

**On Windows** the engine is a DLL. `cargo run` and `cargo test` find it, and
the build puts a copy into `target\release`. Ship `cb2_c.dll` together with
your program.

**Elsewhere,** on Alpine for one, build
[the C library](https://github.com/Crdzbird/cb2/blob/main/bindings/c/README.md)
and name its folder in `CB2_LIB_DIR`.

## Quick start

```rust
use cb2::{LocalKey, Rules, token};
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize)]
struct Session {
    iss: String,
    aud: String,
    sub: String,
    exp: String,
    role: String,
}

fn main() -> Result<(), cb2::Error> {
    let key = LocalKey::generate()?;
    let session = Session {
        iss: "https://issuer.example".into(),
        aud: "api".into(),
        sub: "user-1".into(),
        exp: "2099-01-01T00:00:00Z".into(),
        role: "admin".into(),
    };
    let token = token::seal(&key, &session, b"")?;

    let rules = Rules::new("https://issuer.example", "api");
    let opened: Session = token::open(&token, &key, &rules, b"")?;
    println!("{} is {}", opened.sub, opened.role);

    let billing = Rules::new("https://issuer.example", "billing");
    if let Err(refused) = token::open::<Session>(&token, &key, &billing, b"") {
        println!("refused: {}", refused.name());
    }
    Ok(())
}
```

It prints `user-1 is admin` and `refused: audience_mismatch`. In a real
service the key comes from a secret store: `key.to_paserk()` gives its text
form, and `LocalKey::from_paserk(text)` reads it back.

Claims are anything serde can write as a JSON object: a type of yours,
`cb2::Claims` or `serde_json::json!`. Times are text in RFC 3339 form, not
numbers. The last argument is the implicit assertion, something both sides
know and that is not sent; give `b""` when there is none.

`cargo run --example token_tour` shows every kind of token.

## What is in it

| module or type | for |
|---|---|
| `token` | `seal` and `open` with a shared key, `sign` and `verify` with a key pair, `peek_key_id` |
| `Rules` | what a service expects: issuer and audience, and what else it wants |
| `LocalKey`, `SecretKey`, `PublicKey` | the keys. They are wiped when dropped and may be shared between threads |
| `holder` | proofs that a client holds the key its token is tied to |
| `key_transport` | keys wrapped under another key or sealed to a `RecipientPublicKey` |
| `compact` | the experimental `cb3` forms, about half as long with a shared key |
| `raw` | the formats with any bytes as the message, and no claims |
| `Error` | why something was refused, by the same names in every language |

### Use a token once

A replay check gets the id of each token that passed every other rule, and
says whether it sees it for the first time:

```rust
use std::{collections::HashSet, sync::Mutex};
use cb2::Rules;

let seen = Mutex::new(HashSet::new());
let rules = Rules::new("https://issuer.example", "api")
    .replay(|jti| seen.lock().is_ok_and(|mut seen| seen.insert(jti.to_owned())));
```

With more than one server the ids belong in a store they share.

### Change keys

Every token names its key. Find the key by that id, then open:

```rust
use std::collections::HashMap;
use cb2::{Claims, Error, LocalKey, Rules, token};

fn open(token: &str, keys: &HashMap<String, LocalKey>, rules: &Rules<'_>) -> Result<Claims, Error> {
    let id = token::peek_key_id(token)?.ok_or(Error::Invalid)?;
    let key = keys.get(&id).ok_or(Error::Invalid)?;
    token::open(token, key, rules, b"")
}
```

## Speed

Apple M3 Max, macOS 27.2.1, Rust 1.100.1, 2026-12-20, with other work running
on the machine (load average about 30 on 14 cores). Each crate issues the
same seven claims, and a check covers the key, the end, the issuer and the
audience. Microseconds per token, median of 101 rounds, lower is better:

| token | issue | check | characters |
|---|--:|--:|--:|
| cb2.local | 3.7 | 3.6 | 430 |
| cb3.local, compact | 3.4 | 2.6 | 224 |
| cb3.local, claim table | 3.8 | 2.6 | 191 |
| JWT HS256 (jsonwebtoken 12.0.0) | 0.8 | 1.2 | 285 |
| PASETO v4.local (pasetors 0.8.1) | 3.8 | 3.4 | 369 |
| cb2.public | 100 | 72 | 4843 |
| JWT EdDSA (jsonwebtoken 12.0.0) | 11 | 25 | 328 |
| JWT ES256 (jsonwebtoken 12.0.0) | 21 | 34 | 328 |
| PASETO v4.public (pasetors 0.8.1) | 13 | 32 | 370 |

- JWT HS256 is three to five times as fast. It signs and does not encrypt:
  anyone can read its claims. Against PASETO v4.local, which encrypts too,
  cb2.local takes about the same time.
- cb2.public is the slowest and largest by far. It is the only one here with
  a signature made to resist quantum computers.

To run it: `cargo run --release` in `bindings/rust/bench` of the repository.

## Work on the crate

In a clone of the repository `build.rs` takes the engine from `engines/` at
its root, which `scripts/engine/build_engines.sh` fills.

```sh
cargo test
cargo clippy --all-targets -- -D warnings
bash scripts/bundle_engines.sh && bash scripts/check_crate.sh
```

The last line puts every engine into the crate, packs it and uses it from an
empty project.

## Licence

MIT. `THIRD_PARTY_NOTICES.txt` has the licences of libsodium, BLAKE3 and
liboqs, which are inside.
