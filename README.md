<p align="center">
  <img src=".github/assets/firstlight-readme-banner-1600x440.png" width="100%" alt="Firstlight: Hyperliquid mempool stream client. Two servers, one stream, in a static Rust binary.">
</p>

<p align="center">
  <a href="#license"><img src=".github/assets/badge-mit-apache2-client.svg" height="26" alt="Client licence: MIT or Apache-2.0"></a>
  <img src=".github/assets/badge-paid-stream.svg" height="26" alt="Hosted stream: paid subscription">
  <a href="https://github.com/HypervisorLabs/firstlight/releases/latest"><img src="https://img.shields.io/github/v/release/HypervisorLabs/firstlight?label=version&labelColor=091124&color=00F0D0&style=for-the-badge" height="26" alt="Latest release"></a>
</p>

# Firstlight

Firstlight (`firstlight`) is a small command-line client for a **Hyperliquid
mempool stream** server. It opens one TLS connection to the server and receives one
record per unique transaction bundle, as soon as the server first sees it. It
needs no node of its own.

- One static Linux x86_64 binary with no runtime dependencies (musl, CA roots
  compiled in).
- Resumable and gap-aware. Every record carries a sequence number. The client
  checks each one, resumes from the last one it wrote after any disconnect,
  and logs every gap the server announces, so a gap is never silent.
- Server-side filters by asset and action type. Optionally, one record per
  signed action, with **the signer recovered and verified by the client**.
- Output to hourly files, stdout or a local Unix socket. The formats are raw
  frames, uncompressed bundles, JSON lines or msgpack.
- Optional second server: both streams are read at once, and the earliest copy
  of each bundle wins.

The client needs an API key for a compatible server. To request a key for the
hosted stream, write to hypervisor.hl@gmail.com; the server address comes with
the key. The bundle bytes are passed through as they arrived.

## What you need

| item | example |
|---|---|
| server | `HOST:PORT`, the address you received with your key (or your own server) |
| API key | a file containing one line |
| certificate fingerprint (SHA-256) | optional, **only** if you pin the certificate or the server has no public certificate: 64 hex characters (two, comma-separated, during a certificate rotation) |

## Install

Download the release binary and its `SHA256SUMS`, check the checksum, then
install:

```sh
sha256sum -c SHA256SUMS --ignore-missing
sudo install -m 0755 firstlight-1.1.0-x86_64-linux-musl /usr/local/bin/firstlight
install -d -m 0700 ~/.config/firstlight
install -m 0600 /dev/stdin ~/.config/firstlight/key <<< 'PASTE-YOUR-KEY-HERE'
```

Or build it yourself (see [Reproducible builds](#reproducible-builds)):

```sh
cargo build --release --locked        # glibc build for this machine
scripts/build-release.sh              # the static musl release binary + SHA256SUMS in dist/
```

## Connect

```sh
firstlight --server HOST:PORT \
  --key-file ~/.config/firstlight/key --out ~/firstlight
```

The certificate is checked against the public CAs for the hostname, so
nothing else needs to be set. Pinning is optional:

```sh
# pin the certificate instead (or for a server with a self-signed certificate)
firstlight --server <host:port> --fingerprint <64 hex> \
  --key-file ~/.config/firstlight/key --out ~/firstlight
```

**Certificate checking.** Without `--fingerprint`, the server certificate must:

- chain to a public CA (the Mozilla root set, compiled into the binary, so
  nothing is read from the host);
- be valid for the hostname in `--server`;
- be in date.

`--ca-file PEM` trusts only the CAs in that file instead, for a private CA.
With `--fingerprint`, the leaf certificate is pinned and nothing else is
checked, so a self-signed certificate works.

Other connection details:

- TLS 1.3 only.
- SNI: without `--fingerprint`, the `--server` hostname (an IP address sends
  none). With `--fingerprint`, the fixed name `server`, whatever
  `--server` is.
- The API key is sent only after the certificate check passes.

To rotate a pinned certificate, run with `--fingerprint OLD,NEW` until the
server switches certificates, then drop `OLD`.

Every option can also come from the environment: `FIRSTLIGHT_SERVER`,
`FIRSTLIGHT_FINGERPRINT`, `FIRSTLIGHT_CA_FILE`, `FIRSTLIGHT_KEY_FILE` (or
`FIRSTLIGHT_KEY` with the key itself), `FIRSTLIGHT_OUT`, and
`FIRSTLIGHT_SERVER2` / `FIRSTLIGHT_FINGERPRINT2` / `FIRSTLIGHT_KEY_FILE2` /
`FIRSTLIGHT_KEY2`. Each is also read under its older `HLML_` name (for example
`HLML_SERVER`); the `FIRSTLIGHT_` name wins when both are set.

### Run it as a service

`contrib/systemd/firstlight.service` is a user unit. Set its `--server` line to
your server's `HOST:PORT`, and install it:

```sh
install -D -m 0644 contrib/systemd/firstlight.service ~/.config/systemd/user/firstlight.service
systemctl --user daemon-reload && systemctl --user enable --now firstlight
journalctl --user -u firstlight -f
```

The unit sets `RestartPreventExitStatus=3`, because exit status 3 means another
client took over the same API key (see Exit status, below).

## Options

| option | what |
|---|---|
| `--out DIR` | write records to `DIR/frames/<YYYYMMDD>/<H>` (UTC hour of `rx_ns`, H not zero-padded) |
| `--format bundles` | write `DIR/bundles/...` instead: same header, bundle uncompressed |
| `--format json` / `msgpack` | with `--per-action`: one JSON line / msgpack message per action, signer included |
| `--unix PATH` | also serve every record to local programs that connect to this Unix socket (best effort: a reader that stops reading is dropped; the files are the durable copy) |
| `--stdout` | write records to stdout instead of files |
| `--trace PATH` | one TSV line per record copy: `seq flags actions bytes rx_ns tx_ns recv_ns hash path first` |
| `--status-secs N`, `--stats-file PATH` | a status line every N s on stderr (rate, latency percentiles, gaps), optionally also as JSON lines |
| `--assets N[,N]`, `--kinds K[,K]` | ask the server for a **filtered stream** (see [Filter](#filter)) |
| `--actions` | with a filter: one record per bundle carrying only its matching signed actions (protocol v4) |
| `--per-action` | with a filter: **one record per matching signed action**, signer verified here (protocol v4) |
| `--verify async\|strict\|off` | with `--per-action`: how signers are verified, and in what order records come out (default `async`; see [below](#one-record-per-action-signers-verified---per-action)) |
| `--verify-threads N` | with `--per-action`: signer-verification threads, 1 to 64 (default: one fewer than the CPUs, at most 8) |
| `--no-verify` | the same as `--verify off` |
| `--server2 HOST:PORT` (`--fingerprint2`, `--key-file2`) | read a **second server** at the same time (see [Two servers](#two-servers)) |
| `--ca-file PEM` | without `--fingerprint`: trust only these CAs instead of the built-in roots |
| `--max-secs N` | exit after N seconds (testing) |

**Exit status:**

| status | meaning |
|---|---|
| 0 | `--max-secs` reached |
| 1 | a local I/O error, or a malformed checkpoint |
| 2 | bad arguments, or a second client on the same `--out` |
| 3 | another client connected with the same key and took over |

**Reconnects:**

- The client never reconnects sooner than 1 s after a disconnect, and backs
  off to 30 s on repeated failures. It always waits at least as long as the
  server asks (`retry_ms`).
- Every wait is randomised (x0.5 to x1.5), so clients dropped together do not
  come back together.
- `busy` (the server's session limit) retries from the server's floor with the
  same capped backoff.
- A refused key or version waits at least a minute.

## Each record

- `seq`: contiguous per server epoch. It is checked, used to resume, and any
  gap is logged.
- `rx_ns`: when the server had the whole transaction (unix ns).
- `tx_ns`: when the server sent it (unix ns). Together with your own clock,
  this splits the server's time from the network's.
- `hash`: keccak256 of the bundle, the same value a block lists for it.
- the bundle itself, exactly as the network carried it.

## Filter

`--assets` and/or `--kinds` make the client ask the server for only the bundles
in which at least one signed action is of a named type AND on a named asset
(protocol v3).

- Asset ids are the exchange's: perp index; spot `10000 + index`;
  builder-deployed markets `100000 + ...`.
- Types: `order`, `cancel`, `cancelByCloid`, `modify`, `batchModify`,
  `twapOrder`, `twapCancel`, `scheduleCancel`, `updateLeverage`,
  `updateIsolatedMargin`, `topUpIsolatedOnlyMargin`, `noop`, `evmRawTx`, and
  `other` (anything else).

You still get **whole bundles**. A bundle is what a block lists by hash, so it
is the only unit you can check against the header's `hash`. How much a filter
saves therefore depends on the market: a busy market appears in most large
bundles, while a quiet market saves far more.

**Sequence numbers under a filter.** The `seq` numbers skip what the server
filtered out. That is not a loss, because losses are always announced as
gaps. The client resumes from the last seq the server scanned for it
(reported in heartbeats). A server that cannot filter refuses the client with
a message saying so. It never sends an unfiltered stream in its place.

### One record per action, signers verified (`--per-action`)

```sh
firstlight --server HOST:PORT --key-file KEY \
  --assets 0 --kinds order,modify,batchModify --per-action --format json --out DIR
```

The server sends one record per matching signed action: the exact bytes its
signer signed, with the nonce, vault, expiresAfter and signature.

**How the client verifies each signer.** It uses the standard Hyperliquid L1
action signature: keccak256 of the action, nonce and vault, then the EIP-712
"phantom agent" digest, then secp256k1 public-key recovery. Records are
checked in parallel on a pool of worker threads (`--verify-threads`). The
recovered address is the key that signed, usually an API (agent) wallet, so
compare it with the signers you expect.

Verification is for mainnet: a testnet action recovers a wrong address.

**`--verify` modes:**

| mode | what | output order |
|---|---|---|
| `async` (default) | every signer is verified; each record is written as soon as its own check is done | records of one bundle can come out of `idx` order. The record flagged `last` is always the bundle's final one, and on each connection bundles stay in stream order and never interleave |
| `strict` | every signer is verified | stream order; one slow check holds the records behind it |
| `off` | no check, the lowest delay; `signer` is null | stream order |

Every record carries `seq`, `idx`, `n` and `last`, so a reader can restore the
order itself. Per-action output is
flushed after every record, so a bundle's first action is not held back by the
rest of its burst.

**`verify` values in the output:**

| value | meaning |
|---|---|
| `ok` | verified; the record carries `signer` |
| `bad_signature` | the signature does not recover |
| `unverifiable` | the record does not carry the signed bytes, so it cannot be checked; rare, and never an order or a cancel |
| `off` | not checked (`--verify off`) |

The status line adds `verified= bad_sig= unverifiable= verify_us p50= p99=` and
`ready_ms p50= p95= p99=`: the time a record was verified and written, minus
the server's `rx_ns`.

**Output formats:**

- `--format json`: one JSON line per action under `DIR/json/<YYYYMMDD>/<H>`,
  with these fields:

  ```
  t seq idx n last hash rx_ns tx_ns recv_ns inline kind asset nonce vault
  expires_after sig{r,s,v} signed signer verify action path
  ```

  `action` is decoded to JSON. An `unverifiable` record carries
  `action_hex` instead.
- `--format msgpack`: the same fields as `[u32 big-endian length][msgpack map]`,
  with `action` kept as the exact signed bytes.
- `--format frames`: the records as received.

`t` is `action`, or `tx` for a bundle the server could not split (written
whole). On `--stdout` / `--unix`, `t` can also be `gap` or `upstream`, for
control messages.

**Partial bundles and duplicates.** A bundle's records share its seq and
arrive together; the last one is flagged. After a reconnect or restart, the
server replays a bundle the client had in part, and the client drops the
actions it already wrote by (bundle hash, action index). With `--server2`, the
earliest copy of each (hash, index) wins.

`--actions` is a different mode: one record per bundle, carrying its matching
actions. The client does not verify signers in this mode; use `--per-action`
for that.

## Two servers

`--server2` reads a second server at the same time. Each bundle is delivered
once, from whichever path brought it first (by its header `hash`). The other
copy is dropped, and its arrival is timed.

- **Marking.** A record from the second path has bit 2 (`0x04`) of its flags
  byte set by this client. The `seq`, `rx_ns` and `tx_ns` in a record are that
  path's server's. Use the `hash` as the record's identity, because seqs from
  two servers are not one sequence.
- **Defaults.** `--fingerprint2` defaults to `--fingerprint`, so a pinned first
  server means the second is pinned too. `--key-file2` defaults to the same
  key. `--ca-file` applies to every path that is not pinned.
- **Status line.** It adds, per path: copies, earliest copies, win share, and how
  late the losing copies were. It also shows:
  - `first_ms`: earliest copy here minus the earlier of the two servers' receive
    times;
  - `rx2-rx1_ms`: the difference between the two receive times.

  Both depend on the servers' clocks.
- **Positions and restarts.**
  - Each path keeps its own position, and the checkpoint holds both. Keep
    `--server` and `--server2` the same way round across restarts.
  - Near an hour boundary, a record goes into the newest hour file already
    open.
  - After a restart, the client reads back the hashes already on disk, so a
    copy still coming on the slower path is not written twice.
  - If either path's key is taken over by another client, the client exits
    with status 3.

## Gaps and upstream outages

| event | what it means | what the client does |
|---|---|---|
| **seq gap** (`gap` from the server) | records `from..=to` were published but cannot be sent to you. You were away longer than the server's resume buffer, you fell behind it, or the server restarted | logs `gap announced by server`, counts `gaps`/`missing` |
| **upstream outage** (`upstream down`, then `up`) | the server's feed was interrupted. The seq numbers stay contiguous, but **the stream is possibly incomplete in that interval** | logs `UPSTREAM DOWN`, then `upstream gap: ... down N ms`, counts `upstream_outages`/`upstream_down_ms` |

**Where events are recorded:**

- Each event is appended to `DIR/gaps.ndjson` (one JSON object per line,
  `"kind":"seq"` or `"kind":"upstream"`).
- The server's control message is forwarded to `--unix` readers and to
  `--stdout`.
- An upstream event carries `after_seq`: the record right before it.
- The status line and `--stats-file` show `upstream` (1 = the server's feed is
  up now).

## Frame format ("mpx1")

All integers are little-endian.

| offset | size | field |
|---|---|---|
| 0 | 4 | length of the rest of the frame |
| 4 | 1 | type: `0x01` record, `0x02` control (JSON follows at offset 8), `0x03` multi-action record (`--actions`), `0x04` one-action record (`--per-action`) |
| 5 | 1 | flags: bit 0 = arrived inline in a block (else as a standalone mempool tx); bit 1 = payload is LZ4; bit 2 = set by this client only: the second path delivered it |
| 6 | 2 | signed actions in the bundle (saturating) |
| 8 | 8 | seq |
| 16 | 8 | rx_ns |
| 24 | 8 | tx_ns |
| 32 | 32 | keccak256(bundle) |
| 64 | n | payload |

**Payloads.** An LZ4 payload is `[u32 LE uncompressed size][LZ4 block]`. It
decompresses to `0x01`, a length, then the bundle. The length is 1 byte up to
250, else `0xfb` + u16 LE, `0xfc` + u32 LE, or `0xfd` + u64 LE. A raw payload
is the bundle itself. `--format bundles` writes every record uncompressed.
Readers skip unknown frame types and unknown control messages.

**Multi-action record (type `0x03`, `--actions`).** The same 64-byte header (bit
1 of the flags is never set; offset 6 counts the actions in THIS record),
then:

1. `[u16 LE actions in the whole bundle]`;
2. per action: `[u16 LE index in the bundle][u32 LE length][the signed action]`.

**One-action record (type `0x04`, `--per-action`).** The same first 64 bytes,
except that offset 6 is the action's index in its bundle and the flags add:

- bit 3: the last record of this bundle;
- bit 4: the action is the exact signed bytes;
- bit 5: a vault is present;
- bit 6: expiresAfter is present.

Then (little-endian):

| offset | size | field |
|---|---|---|
| 64 | 2 | actions in the whole bundle |
| 66 | 1 | kind: an index into the type list in [Filter](#filter) |
| 67 | 1 | v |
| 68 | 4 | asset (`0xffffffff` = none) |
| 72 | 8 | nonce |
| 80 | 8 | expiresAfter |
| 88 | 20 | vault |
| 108 | 32 | r |
| 140 | 32 | s |
| 172 | n | the action |

**Control messages** a `--unix` / `--stdout` reader may see:

- `{"t":"gap","from":A,"to":B,"reason":"ring"|"epoch"}`
- `{"t":"upstream","state":"down"|"up","at_ms":T,"down_ms":D|null,"after_seq":S|null}`

## Reading the output

`examples/python/read_stream.py` is a reader that uses only the Python
standard library. It reads frames from an hour file, from stdin (`--stdout`)
or from the `--unix` socket, and reads `--per-action --format json` lines:

```sh
firstlight --server HOST:PORT --key-file KEY --stdout \
  | python3 examples/python/read_stream.py --format frames -
python3 examples/python/read_stream.py --format frames ~/firstlight/frames/20261202/14
python3 examples/python/read_stream.py --format json --unix /run/user/1000/firstlight.sock
```

## Files

- `DIR/.firstlight.state`: the checkpoint (`epoch seq hour offset`, then
  `epoch2 seq2` with `--server2`).
  - On start, the client cuts the hour file back to the checkpoint offset and
    the server re-sends from there, so a kill never leaves a duplicate or
    partial record.
  - Delete the checkpoint only to start fresh. Records published in the
    meantime are then skipped.
- `DIR/.firstlight.lock`: allows one client per `--out`.
- `DIR/gaps.ndjson`: every seq gap and upstream outage.

## Reproducible builds

`scripts/build-release.sh` builds the static release binary. It uses:

- the toolchain pinned in `rust-toolchain.toml`;
- the committed `Cargo.lock` (`--locked`);
- path remapping, so the build directory does not end up in the binary.

The script writes `dist/firstlight-<version>-x86_64-linux-musl` and
`dist/SHA256SUMS`.

```sh
rustup show                     # installs the pinned toolchain and the musl target
scripts/build-release.sh
cat dist/SHA256SUMS
```

Two builds of the same commit with the same toolchain give the same SHA-256,
whatever directory they run in. `scripts/check-reproducible.sh` builds twice,
in two temporary directories, and compares the results. The C code of ring
and libsecp256k1 is compiled by the host C compiler (`gcc` by default; set
`CC_x86_64_unknown_linux_musl` to change it). Use the same compiler version to
get identical bytes.

## Tests

```sh
cargo test --locked
```

The tests need no server:

- unit tests;
- `tests/e2e_fixture.rs`, which runs the built binary against an in-process
  TLS 1.3 fixture server, using the test-only certificates in
  `tests/fixtures/`. It covers pinned, CA-file and public-root certificate
  checks, a name mismatch, frames and bundles output, gaps, upstream events,
  per-action records with signer verification, and the Python reader;
- `tests/dependency_allowlist.rs`, which keeps the dependency set to the
  reviewed list.

## Contact

Questions, API keys and security reports: hypervisor.hl@gmail.com (see
[SECURITY.md](SECURITY.md) for vulnerabilities). Source:
https://github.com/HypervisorLabs/firstlight

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option. Third-party notices are in
[THIRD_PARTY.md](THIRD_PARTY.md).
