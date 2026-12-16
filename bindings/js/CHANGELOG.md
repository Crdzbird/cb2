# Changelog

## 0.5.0

The first release on npm.

- `cb2.local`, `cb2.public`, `kcb2.seal`, key wrapping, holder proofs and
  the experimental compact `cb3` tokens, for Node 22.12 and later and for
  browsers, with `import` and `require` and type declarations.
- Everything is in the package: the engine is a 248 KB WebAssembly file,
  so there is no install script, no compiler and no dependency.
- Rules are checked strictly. An unknown name, a value of the wrong type
  or a number out of range throws `argument` instead of skipping a check,
  and the type declarations refuse an unknown name in the editor.
- The engine asks for random bytes one buffer at a time instead of one
  byte at a time, which makes sealing a token about five times faster.
- A replay function costs almost nothing: the engine keeps one callback
  instead of compiling a new one for every call.
