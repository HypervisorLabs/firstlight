# Third-party software

The release binary statically links the crates below (the dependency graph of
`Cargo.lock` for `x86_64-unknown-linux-musl`, build-time-only crates marked).
Each is under the licence shown; their licence texts are in each crate's source
on crates.io. Regenerate with `cargo metadata` after a dependency change.

Notes:

- **webpki-roots** carries the Mozilla CA root list under the
  CDLA-Permissive-2.0 data licence. A binary distribution should keep this
  notice.
- **ring** is "Apache-2.0 AND ISC" and contains code derived from BoringSSL
  and OpenSSL; see its `LICENSE` file.
- **secp256k1-sys** (CC0-1.0) contains Bitcoin Core's libsecp256k1, which is
  MIT-licensed; see `depend/secp256k1/COPYING` in the crate.
- **musl libc** (statically linked by the `x86_64-unknown-linux-musl` target)
  is MIT-licensed.

| crate | version | licence |
|---|---|---|
| cc (build only) | 1.11.2 | MIT OR Apache-2.0 |
| cfg-if | 1.0.5 | MIT OR Apache-2.0 |
| crunchy | 0.2.4 | MIT |
| find-msvc-tools (build only) | 0.1.15 | MIT OR Apache-2.0 |
| getrandom | 0.2.17 | MIT OR Apache-2.0 |
| itoa | 1.0.19 | MIT OR Apache-2.0 |
| libc | 0.2.191 | MIT OR Apache-2.0 |
| lz4_flex | 0.11.7 | MIT |
| memchr | 2.8.3 | Unlicense OR MIT |
| once_cell | 1.21.4 | MIT OR Apache-2.0 |
| ring | 0.17.14 | Apache-2.0 AND ISC |
| rustls | 0.23.46 | Apache-2.0 OR ISC OR MIT |
| rustls-pki-types | 1.16.0 | MIT OR Apache-2.0 |
| rustls-webpki | 0.103.17 | ISC |
| secp256k1 | 0.33.1 | CC0-1.0 |
| secp256k1-sys | 0.14.1 | CC0-1.0 |
| serde_core | 1.0.229 | MIT OR Apache-2.0 |
| serde_json | 1.0.154 | MIT OR Apache-2.0 |
| shlex (build only) | 2.0.1 | MIT OR Apache-2.0 |
| subtle | 2.6.1 | BSD-3-Clause |
| tiny-keccak | 2.0.2 | CC0-1.0 |
| untrusted | 0.9.0 | ISC |
| webpki-roots | 1.0.12 | CDLA-Permissive-2.0 |
| zeroize | 1.9.2 | Apache-2.0 OR MIT |
| zmij | 1.0.23 | MIT |
