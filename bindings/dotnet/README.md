# Cb2 for .NET

Tokens that carry claims, like a JWT, with the checks built in and
signatures that hold against quantum computers. This is the C# package of
[cb2](https://github.com/Crdzbird/cb2).

- Shared-key tokens (`cb2.local`) are encrypted: only the holders of the
  key can read them.
- Signed tokens (`cb2.public`) carry an Ed25519 and an ML-DSA-65
  signature, and both must verify.
- Opening a token always checks its expiry, issuer and audience. There is
  no way to get the claims of a token that was refused.

Cb2 is version 0.5.0 and has had no outside review yet.

## Install

```
dotnet add package Cb2
```

The package is not on nuget.org yet; until then, build it as described
under [Building the package](#building-the-package).

It needs nothing else: the engine for each platform is inside.

| platform | needs |
|---|---|
| .NET | 8 or later |
| Windows | x64 |
| macOS | arm64 or x64, macOS 11 or later |
| Linux | x64 or arm64, glibc 2.28 or later |

Alpine (musl), Windows on arm64, Unity, .NET Framework and phones are not
covered. Trimming, single-file and native AOT publishing work.

## Use

```csharp
using Cb2;

using var key = LocalKey.Generate();

var token = Token.Seal(key, new Claims
{
    Issuer = "https://issuer.example",
    Subject = "user-1",
    Audience = "api",
    ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(15),
    ["role"] = "admin",
});

var rules = new Rules { Issuer = "https://issuer.example", Audience = "api" };
var claims = Token.Open(key, token, rules);
Console.WriteLine(claims.Subject);
```

Signed tokens work the same way, with a pair of keys:

```csharp
using var signing = SecretKey.Generate();
using var verifying = signing.ToPublicKey();

var token = Token.Sign(signing, claims);
var verified = Token.Verify(verifying, token, rules);
```

[examples/TokenTour](https://github.com/Crdzbird/cb2/tree/main/bindings/dotnet/examples/TokenTour)
runs through every feature.

### Refusals

A token, a key or an argument that the library refuses is a
`Cb2Exception`. Its `Code` says why, and `CodeName` is the name every cb2
binding uses for it:

```csharp
try
{
    return Token.Open(key, token, rules);
}
catch (Cb2Exception refusal)
{
    logger.LogInformation("token refused: {Reason}", refusal.CodeName);
    return null;
}
```

A null argument is an `ArgumentNullException` and a disposed key an
`ObjectDisposedException`, as elsewhere in .NET.

### Keys

| type | what for | its text starts with |
|---|---|---|
| `LocalKey` | seals and opens tokens; wraps other keys | `kcb2.local.` (secret) |
| `SecretKey` | signs tokens | `kcb2.secret.` (secret) |
| `PublicKey` | verifies tokens | `kcb2.public.` |
| `RecipientKey` | opens keys sealed to its public half | `kcb2.recipient-secret.` (secret) |
| `RecipientPublicKey` | seals keys to a recipient | `kcb2.recipient.` |

`ToPaserk` and `FromPaserk` turn a key into text and back. Dispose a key
when it is no longer needed: that wipes it. A key that is never disposed
is wiped when the garbage collector finds it. A key may be used from any
number of threads at once, also while its `KeyId` changes or while it is
disposed.

`ToPaserk` of a secret key returns an ordinary string, which .NET cannot
wipe. Read keys from a secret store, and keep their texts out of logs.

`KeyWrap` encrypts a `LocalKey` under another one; `KeySeal` encrypts it
to a `RecipientPublicKey`.

### Rules

An issuer and an audience are required, or `AllowAnyIssuer` and
`AllowAnyAudience` must say that any will do. `Rules` is an immutable
record: make it once, share it, and use `with` for what changes.

| rule | default |
|---|---|
| `Issuer`, `Audience` | required |
| `Subject` | any |
| `RequireExpiry` | true |
| `ClockSkew` | none |
| `MaxLifetime` | any |
| `MaxTokenBytes` | 16384 |
| `Replay` | no check |
| `RequireConfirmation` | false |

`Replay` gets the id of the token and decides whether to accept it:

```csharp
var rules = new Rules
{
    Issuer = "https://issuer.example",
    Audience = "api",
    Replay = id => store.AddIfNew(id),
};
```

If the check throws, the token is refused as `Replayed` and the exception
is the `InnerException` of the `Cb2Exception`. The check runs inside the
call, on its thread, so it cannot be asynchronous.

### Holder proofs

A stolen token is of no use to a thief when it is bound to a key of its
owner. The issuer puts that key into the claims as `Confirmation`, the
client sends a proof with every request, and the server checks it:

```csharp
var request = new HolderRequest("GET", "https://api.example/v1/me");
var proof = Holder.Prove(clientKey, request, token);

var bound = rules with { Proof = proof, Request = request, ProofReplay = store.AddIfNew };
var claims = Token.Open(key, token, bound);
```

### Compact tokens

`Compact` has the same methods as `Token` and makes tokens of about half
the length for a shared key. The format (`cb3`) is experimental and may
still change. A `ClaimTable` that the issuer and the server agree on makes
them shorter still.

### Raw tokens

`RawToken` seals and signs any bytes instead of claims. Nothing expires
and no rule is checked, so use `Token` unless the message is not a set of
claims.

## Speed

Apple M3 Max, macOS 27.2.1, .NET 8.0.7, BenchmarkDotNet 0.15.8,
2026-12-16, with other work running on the machine (load average about 19
on 14 cores). Each library issues the same seven claims, and verifying
checks the key, the expiry, the issuer and the audience. Microseconds and
memory allocated per token, lower is better:

| key | token | issue | verify | allocated, issue / verify | token bytes |
|---|---|--:|--:|--:|--:|
| shared | cb2.local | 4.6 | 4.6 | 1.9 / 2.2 KB | 430 |
| shared | cb3.local, compact | 4.1 | 3.3 | 1.5 / 2.2 KB | 224 |
| shared | cb3.local, claim table | 4.1 | 3.3 | 1.4 / 2.2 KB | 191 |
| shared | JWT HS256 (Microsoft.IdentityModel 8.25.0) | 1.4 | 2.4 | 2.2 / 3.9 KB | 285 |
| shared | PASETO v4.local (Paseto.Core 1.6.2) | 11.3 | 12.7 | 11.5 / 14.3 KB | 349 |
| pair | cb2.public | 110 | 78 | 10.5 / 2.2 KB | 4843 |
| pair | cb3.public, compact | 106 | 74 | 10.1 / 2.2 KB | 4637 |
| pair | JWT ES256 (Microsoft.IdentityModel 8.25.0) | 110 | 104 | 2.5 / 5.1 KB | 328 |
| pair | PASETO v4.public (Paseto.Core 1.6.2) | 32 | 81 | 7.2 / 11.9 KB | 350 |

- HS256 is the fastest with a shared key. It signs and does not encrypt:
  anyone can read its claims. Against PASETO v4.local, which also
  encrypts, cb2.local takes about a third of the time.
- cb2.public costs the same to issue as ES256 and less to verify, with two
  signatures instead of one. The price is the size: the ML-DSA-65
  signature, which holds against quantum computers, is 3,309 bytes.

To run it: `dotnet run -c Release` in `bindings/dotnet/benchmarks/Cb2.Benchmarks`.
From the root of the repository it searches every engine build first.

## Building the package

From the root of the repository, build the engines (this needs Docker for
Linux and mingw-w64 for Windows) and pack them:

```
bash scripts/engine/build_engines.sh
dotnet pack bindings/dotnet/src/Cb2 -c Release -o artifacts
```

`EnginesDirectory` names another place to take the engines from:
`dotnet pack ... -p:EnginesDirectory=/path/to/engines/`.

`dotnet test bindings/dotnet/tests/Cb2.Tests` runs the tests, which
include every committed vector. They need only the engine of this
computer: `bash scripts/engine/build_engines.sh macosx-arm64`. The test
tools want an SDK of 8.0.400 or later; building the package does not.
`bash bindings/dotnet/scripts/check_package.sh --aot` installs the
finished package into an empty project and runs the example there, also
compiled ahead of time.

## Layout

```
bindings/dotnet/
  src/Cb2/                  the library, one type per file
  src/Cb2/Interop/          the calls into the C library
  tests/Cb2.Tests/          tests and the committed vectors
  examples/TokenTour/       every feature in one program
  benchmarks/Cb2.Benchmarks against JWT libraries
  scripts/check_package.sh  installs the package into an empty project
```

## Licence

MIT. The engine contains libsodium, BLAKE3 and liboqs, whose licences are
in `THIRD_PARTY_NOTICES.txt` in the package.
