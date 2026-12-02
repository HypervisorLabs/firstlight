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
- **musl libc** (statically linked by the `x86_64-unknown-linux-musl` target)
  is MIT-licensed.

| crate | version | licence |
|---|---|---|
| base16ct | 0.2.0 | Apache-2.0 OR MIT |
| block-buffer | 0.10.4 | MIT OR Apache-2.0 |
| cc (build only) | 1.11.2 | MIT OR Apache-2.0 |
| cfg-if | 1.0.5 | MIT OR Apache-2.0 |
| const-oid | 0.9.6 | Apache-2.0 OR MIT |
| cpufeatures | 0.2.17 | MIT OR Apache-2.0 |
| crunchy | 0.2.4 | MIT |
| crypto-bigint | 0.5.5 | Apache-2.0 OR MIT |
| crypto-common | 0.1.6 | MIT OR Apache-2.0 |
| der | 0.7.10 | Apache-2.0 OR MIT |
| digest | 0.10.7 | MIT OR Apache-2.0 |
| ecdsa | 0.16.9 | Apache-2.0 OR MIT |
| elliptic-curve | 0.13.8 | Apache-2.0 OR MIT |
| ff | 0.13.1 | MIT/Apache-2.0 |
| find-msvc-tools (build only) | 0.1.15 | MIT OR Apache-2.0 |
| generic-array | 0.14.9 | MIT |
| getrandom | 0.2.17 | MIT OR Apache-2.0 |
| group | 0.13.0 | MIT/Apache-2.0 |
| hmac | 0.12.1 | MIT OR Apache-2.0 |
| itoa | 1.0.19 | MIT OR Apache-2.0 |
| k256 | 0.13.4 | Apache-2.0 OR MIT |
| libc | 0.2.191 | MIT OR Apache-2.0 |
| lz4_flex | 0.11.7 | MIT |
| memchr | 2.8.3 | Unlicense OR MIT |
| once_cell | 1.21.4 | MIT OR Apache-2.0 |
| rand_core | 0.6.4 | MIT OR Apache-2.0 |
| rfc6979 | 0.4.0 | Apache-2.0 OR MIT |
| ring | 0.17.14 | Apache-2.0 AND ISC |
| rustls | 0.23.46 | Apache-2.0 OR ISC OR MIT |
| rustls-pki-types | 1.16.0 | MIT OR Apache-2.0 |
| rustls-webpki | 0.103.17 | ISC |
| sec1 | 0.7.3 | Apache-2.0 OR MIT |
| serde_core | 1.0.229 | MIT OR Apache-2.0 |
| serde_json | 1.0.154 | MIT OR Apache-2.0 |
| sha2 | 0.10.9 | MIT OR Apache-2.0 |
| shlex (build only) | 2.0.1 | MIT OR Apache-2.0 |
| signature | 2.2.0 | Apache-2.0 OR MIT |
| subtle | 2.6.1 | BSD-3-Clause |
| tiny-keccak | 2.0.2 | CC0-1.0 |
| typenum | 1.20.1 | MIT OR Apache-2.0 |
| untrusted | 0.9.0 | ISC |
| version_check (build only) | 0.9.5 | MIT/Apache-2.0 |
| webpki-roots | 1.0.12 | CDLA-Permissive-2.0 |
| zeroize | 1.9.2 | Apache-2.0 OR MIT |
| zmij | 1.0.23 | MIT |
