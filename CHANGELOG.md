# Changelog

## 1.1.0

First public release.

- One TLS 1.3 connection to a Hyperliquid mempool stream server; one record per
  unique transaction bundle ("mpx1" binary frames, protocol v2).
- Certificate checking against the public CAs (the Mozilla root set, compiled
  in) for the `--server` hostname by default; `--ca-file PEM` trusts a private
  CA instead; `--fingerprint` pins the leaf certificate by its SHA-256 (several,
  comma-separated, during a rotation). The API key is sent only after the
  certificate check passes.
- Resumable and gap-aware: contiguous sequence numbers, a checkpoint that
  survives a kill without duplicate or partial records, announced gaps and
  upstream outages logged to `gaps.ndjson` and the status line.
- Server-side filters `--assets` / `--kinds` (protocol v3) and `--actions`
  (protocol v4).
- `--per-action`: one record per matching signed action, in its signed form,
  with the signer recovered and verified by the client on a pool of worker
  threads (`--verify async|strict|off`, `--verify-threads N`).
  `--format json|msgpack` writes one JSON line / msgpack message per action;
  duplicates are dropped by (bundle hash, action index).
- `--server2`: read two servers at once; the first copy of each bundle (or
  action) wins.
- Output to hourly files, `--stdout` or a `--unix` socket; `--format frames`
  (default) or `bundles` (uncompressed).
- Options can come from `FIRSTLIGHT_*` environment variables (`HLML_*` names
  are accepted too).
- A static x86_64 musl release binary with a reproducible build
  (`scripts/build-release.sh`, `scripts/check-reproducible.sh`), a systemd user
  unit, a Python standard-library example reader, and an end-to-end test suite
  against an in-process fixture server.
