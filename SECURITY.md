# Security policy

## Reporting a weakness

Report it privately, through GitHub:
https://github.com/Crdzbird/cb2/security/advisories/new

Please do not open a public issue for something that could harm users.
Say which package and version it is about, on which system, and how to see
it happen. A small program that shows it helps most.

You get an answer, and credit in the release notes if you want it. A fix
comes as a new version of every package it concerns; a version that is out
is never changed.

## Versions

Only the newest version gets fixes while cb2 is below 1.0.

## What to expect of cb2

cb2 has not been reviewed by anyone but its author.
[docs/SECURITY.md](docs/SECURITY.md) says what it protects against, what it
does not, and what it leaves to the application.

The engine contains libsodium, BLAKE3 and liboqs. Report a weakness in one
of them to its own project as well.
