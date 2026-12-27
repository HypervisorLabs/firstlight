<p align="center">
  <img src=".github/assets/firstlight-readme-banner-1600x440.png" width="100%" alt="Firstlight: Hyperliquid mempool stream client. One static Rust binary.">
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
  checks each one, resumes from the last one it wrote after a disconnect, and
  reports every gap the server announces and every restart of the server.
- Server-side filters by asset and action type. Optionally, one record per
  signed action, with **the signer recovered and verified by the client**.
- Output to hourly files, stdout or a local Unix socket. The formats are raw
  frames, uncompressed bundles, JSON lines or msgpack.

The client needs an API key for a compatible server. To request a key for the
hosted stream, write to hypervisor.hl@gmail.com; the server address comes with
the key. Bundles are passed through as raw bytes. For transactions you can read,
ask for [one record per action](#one-record-per-action-signers-verified---per-action).

## What you need

| item | example |
|---|---|
| server | `HOST:PORT`, the address you received with your key (or your own server) |
| an admitted address | the server only answers the public IP addresses registered for your key. From any other address the connection times out |
| API key | a file containing one line |
| a Linux machine, x86-64 | Intel or AMD; `uname -m` prints `x86_64`. For ARM, [build it](#build-it-yourself) |
| disk and line, for the full stream | about 110 GB a day, up to about 9 GB an hour when the US market opens. A [filter](#filter) needs far less |
| certificate fingerprint (SHA-256) | optional, **only** if you pin the certificate or the server has no public certificate: 64 hex characters (two, comma-separated, during a certificate rotation) |

## Install

Download the release binary and its `SHA256SUMS`, check the checksum, then
install:

```sh
curl -fLO https://github.com/HypervisorLabs/firstlight/releases/download/v1.4.0/firstlight-1.4.0-x86_64-linux-musl
curl -fLO https://github.com/HypervisorLabs/firstlight/releases/download/v1.4.0/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
sudo install -m 0755 firstlight-1.4.0-x86_64-linux-musl /usr/local/bin/firstlight
```

Put the key in a file that only you can read. Run this, paste the key, press
Enter, then Ctrl-D:

```sh
install -d -m 0700 ~/.config/firstlight
(umask 077; cat > ~/.config/firstlight/key)
```

Never put the key itself on a command line: other users of the machine can see
it there, and the shell keeps it in its history.

### Build it yourself

The release file is for x86-64 only. On ARM (`uname -m` prints `aarch64`), or if
you prefer your own build, use the source and [Rust](https://rustup.rs):

```sh
git clone https://github.com/HypervisorLabs/firstlight && cd firstlight
cargo build --release --locked        # for this machine: target/release/firstlight
sudo install -m 0755 target/release/firstlight /usr/local/bin/firstlight
```

`scripts/build-release.sh` makes the static release binary (see
[Reproducible builds](#reproducible-builds)).

## Connect

If you received a certificate fingerprint with your key, set it. Without it the
client refuses the server (`UnknownIssuer`):

```sh
export FIRSTLIGHT_SERVER='HOST:PORT' FIRSTLIGHT_FINGERPRINT='64-HEX' \
       FIRSTLIGHT_KEY_FILE=~/.config/firstlight/key
```

See it work: the first three BTC orders as JSON lines, each with its signer:

```sh
firstlight --assets 0 --kinds order --per-action --format json --stdout --max-secs 10 | head -3
```

(`head` closes the pipe after three lines, so the client ends with a `Broken
pipe` message. That is normal here.)

Then run it for real, in one of these two ways:

```sh
# transactions you can read: BTC orders as JSON lines, into hourly files
firstlight --assets 0 --kinds order --per-action --format json --out ~/firstlight-btc

# everything, as raw bundles, into hourly files
firstlight --out ~/firstlight
```

The files of the full stream hold raw bundles, not text, and this client does
not decode them. [Reading the output](#reading-the-output) says more. For
everything in readable form, see [all types](#all-types-in-readable-form).

**Stopping and starting.** With `--out`, the client goes on where it stopped.
The server keeps about the last 60 seconds for you, less in a very busy market.
After a longer stop, the records in between are lost, and the client reports
them as a gap. `--stdout`, and `--unix` without `--out`, keep no place: a restart
begins with the newest record, and nothing tells you what you missed.

**Disk.** The client never deletes old files. The full stream is about 110 GB a
day, so clean up, for example every hour from cron. This removes hour files that
have not changed for a day, and never the one in use:

```sh
find ~/firstlight/frames -type f -mmin +1440 -delete
```

(With another `--format` the folder is `bundles`, `json` or `msgpack`.)

| you see | it means |
|---|---|
| `connected to ... as <label>` | it works |
| nothing for 10 seconds, then `connection timed out` | you are not on an admitted address, or the server is unreachable |
| `invalid peer certificate: UnknownIssuer` | `--fingerprint` is missing |
| `fingerprint mismatch` | the server has another certificate than the one you pinned. Check the fingerprint in your mail and the address. If both are right, write to us before you change anything |
| `does not speak TLS; check the port` | the port in `--server` is wrong |
| `server refused: bad_auth` | the key is wrong, incomplete or no longer valid; the client tries again after 60 seconds. After you put a new key in the file, restart the client |
| `server said bye: revoked` | your key was turned off: your access ended, or the key was replaced |
| `server refused: ip_not_allowed` | this key does not include your address |
| `server refused: forbidden` | your key does not include what you asked for |
| `server refused: bad_filter` | the server does not take this filter; its words say why. The client ends with status 2 if this filter has not worked before in this `--out` folder (without `--out`: since the start); otherwise it keeps trying |
| `server busy (...)` | no free place now. The words in brackets are the reason, if the server gives one (so far only for filtered streams). The client keeps trying |
| `the server is restarting` | the client comes back by itself |
| `no data from the server for 30 s` | the line or the server is down; the client connects again |
| `shed by the server for falling behind` | you read more slowly than the stream comes: a slow line, disk or program behind `--stdout`. The client connects again; use a filter if it repeats |
| `the program reading --stdout has not read for 5 s` | that program holds everything up |
| exit status 3 | more clients use this key than it allows, and this one was the oldest. It stays stopped |
| `Exec format error` | the file is for another CPU type; see [Build it yourself](#build-it-yourself) |

While the client has no server it keeps running and trying. So do not watch the
process: watch `connected=0` in the [status line](#the-status-line).

For a server with a certificate from a public CA, leave the fingerprint out:
the certificate is then checked for the hostname in `--server`.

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

These options can also come from the environment. All others work on the command
line only.

| variable | option |
|---|---|
| `FIRSTLIGHT_SERVER` | `--server` |
| `FIRSTLIGHT_FINGERPRINT` | `--fingerprint` |
| `FIRSTLIGHT_KEY_FILE` | `--key-file` |
| `FIRSTLIGHT_KEY` | the key itself; a `--key-file` on the command line wins |
| `FIRSTLIGHT_CA_FILE` | `--ca-file` |
| `FIRSTLIGHT_OUT` | `--out` |
| `FIRSTLIGHT_SIGN_ROOT` | `--sign-root` |
| `FIRSTLIGHT_JSON_DIRECT` | no option: with `0`, `--format json` uses the slower writer of 1.1.0; the lines are the same |

Each is also read under its older `HLML_` name (for example `HLML_SERVER`); the
`FIRSTLIGHT_` name wins when both are set.

### Run it as a service

`contrib/systemd/firstlight.service` (in this repository, not in the release
download) is a user unit. Install it and open it:

```sh
curl -fL --create-dirs -o ~/.config/systemd/user/firstlight.service \
  https://raw.githubusercontent.com/HypervisorLabs/firstlight/v1.4.0/contrib/systemd/firstlight.service
nano ~/.config/systemd/user/firstlight.service
```

Replace the whole `ExecStart=` line with the command that worked for you, with
full paths. Or keep the line and put in your `HOST:PORT` and your fingerprint
(delete `--fingerprint 64-HEX` if you received none). A service does not see what
you set with `export`. Then start it:

```sh
systemctl --user daemon-reload && systemctl --user enable --now firstlight
loginctl enable-linger                # keep it running after you log out, and start it at boot
journalctl --user -u firstlight -f    # look for "connected to"
```

If `loginctl` refuses, use `sudo loginctl enable-linger "$USER"`.

The service stays stopped after exit status 2 (a wrong option, or a file or
filter that cannot be used) and 3 (more clients than the key allows), because
starting it again would not help. Fix the cause, then run
`systemctl --user start firstlight`.

With `--out`, the client remembers a filter that has worked. So the service keeps
trying if a server refuses that filter for a while, also after your machine
restarts. With `--stdout` or only `--unix`, it cannot remember: a start at such a
moment ends with status 2, and you start the service again.

### Upgrade and remove

The client never updates itself, and it does not tell you about new versions.
Watch the [releases](https://github.com/HypervisorLabs/firstlight/releases) (on
GitHub: Watch, Custom, Releases) and read the [changelog](CHANGELOG.md).

To upgrade, repeat the first install block with the new version, then restart the
client (`systemctl --user restart firstlight`) with the same `--out`. It goes on
where it stopped.

To remove it:

```sh
systemctl --user disable --now firstlight
rm ~/.config/systemd/user/firstlight.service
sudo rm /usr/local/bin/firstlight
rm -r ~/.config/firstlight            # your key
```

Your records in `~/firstlight` stay until you delete them.

## Options

| option | what |
|---|---|
| `--out DIR` | write records to `DIR/frames/<YYYYMMDD>/<H>` (UTC hour of `rx_ns`, H not zero-padded) |
| `--format bundles` | write `DIR/bundles/...` instead: same header, bundle uncompressed |
| `--format json` / `msgpack` | with `--per-action`: one JSON line / msgpack message per action, signer included |
| `--unix PATH` | also serve every record to local programs that connect to this Unix socket (best effort: a reader that stops reading is dropped; the files are the durable copy) |
| `--stdout` | write records to stdout instead of files. It keeps no place in the stream, and a program that reads too slowly holds the client up until the server drops it |
| `--trace PATH` | one TSV line per record copy: `seq flags actions bytes rx_ns tx_ns recv_ns hash path first` |
| `--status-secs N`, `--stats-file PATH` | a [status line](#the-status-line) every N s on stderr (default 10), optionally also as JSON lines |
| `--assets N[,N]`, `--kinds K[,K]` | ask the server for a **filtered stream** (see [Filter](#filter)) |
| `--actions` | with a filter: one record per bundle carrying only its matching signed actions (protocol v4) |
| `--per-action` | with a filter: **one record per matching signed action**, signer verified here (protocol v4) |
| `--verify async\|strict\|after\|off` | with `--per-action`: how signers are verified, and in what order records come out (default `async`; see [below](#one-record-per-action-signers-verified---per-action)) |
| `--verify-threads N` | with `--per-action`: signer-verification threads, 1 to 64 (default: one fewer than the CPUs, at most 8) |
| `--no-verify` | the same as `--verify off` |
| `--ca-file PEM` | without `--fingerprint`: trust only these CAs instead of the built-in roots |
| `--sign-root HEX[,HEX]` | leave it out for now: no root key is published yet. Accept only a stream signed under one of these operator root keys (see [Signed streams](#signed-streams)) |
| `--allow-unsigned` | with a root key set: accept an unsigned stream all the same, for your own test servers |
| `--max-secs N` | exit after N seconds (testing) |

**Exit status:**

| status | meaning |
|---|---|
| 0 | `--max-secs` reached |
| 1 | a file could not be written while running (the message names it), or a malformed checkpoint |
| 2 | something to fix first: a wrong option, a file or folder that cannot be opened, a second client on the same `--out`, or a filter that the server refuses and that has not worked before in this `--out` folder (without `--out`: since the start) |
| 3 | more clients connected than the key allows, and this one was the oldest |

**Reconnects:**

- The client waits at least 1 s before it connects again. While a server
  cannot be reached, the waits grow to at most 5 s, so it is back well within
  the 60 seconds the server keeps for it. After a session that worked they start
  over.
- When the server names a wait (`retry_ms`), the client waits at least that long.
  For `busy` and for a client that fell behind, the waits grow to at most 45 s.
- Every wait is randomised, so clients dropped together do not come back
  together.
- A refused key or version waits at least a minute.
- With `--out`, a restarted client takes its own place back. It does not push out
  another client of yours that uses the same key.

### The status line

| field | meaning |
|---|---|
| `connected` | 1 while at least one server has an open session. **Alert when it is 0** |
| `seq` | the last sequence number written |
| `rec/s`, `MB/s` | records and data received |
| `rx->here_ms` | from the server's receive time to here. If `p50` stays above a few hundred, you read too slowly or your clock is off |
| `send->here_ms` | from the server sending it to here: the line and your clock |
| `gaps`, `missing` | gaps since the start, and the records in them. A server restart is one gap; how many records it cost is not known |
| `dups`, `reconnects` | records dropped because they were already written, and new connections |
| `upstream` | 1 while the server's own feed is up, 0 while it is down, `-` while not connected |
| `upstream_outages`, `upstream_down_ms` | how often and how long that feed was down |

`--stats-file` has the same as JSON, with times in microseconds (`lag_us_*` is
`rx->here`, `wire_us_*` is `send->here`), and null in place of `-`. Both times
compare two clocks, so keep yours in sync.

## Each record

- `seq`: contiguous per server epoch. It is checked, used to resume, and any
  gap is logged.
- `rx_ns`: when the server had the whole transaction (unix ns).
- `tx_ns`: when the server sent it (unix ns). Together with your own clock,
  this splits the server's time from the network's.
- `hash`: keccak256 of the bundle, the same value a block lists for it.
- the bundle itself, as raw bytes, exactly as the network carried it. This client
  does not decode it.

## Filter

`--assets` and/or `--kinds` make the client ask the server for only the bundles
in which at least one signed action is of a named type AND on a named asset
(protocol v3).

- Asset ids are the exchange's: perp index (BTC is 0, ETH is 1); spot
  `10000 + index`; builder-deployed markets `100000 + ...`.
- Types: `order`, `cancel`, `cancelByCloid`, `modify`, `batchModify`,
  `twapOrder`, `twapCancel`, `scheduleCancel`, `updateLeverage`,
  `updateIsolatedMargin`, `topUpIsolatedOnlyMargin`, `noop`, `evmRawTx`, and
  `other` (anything else).

To list the id and name of every perp, ask the exchange's public API:

```sh
curl -s https://api.hyperliquid.xyz/info -H 'Content-Type: application/json' -d '{"type":"meta"}' \
  | python3 -c 'import json,sys
for i, m in enumerate(json.load(sys.stdin)["universe"]): print(i, m["name"])'
```

For spot, send `{"type":"spotMeta"}`: the id is 10000 plus the `index` of the
pair in its `universe` list.

You still get **whole bundles**. A bundle is what a block lists by hash, so it
is the only unit you can check against the header's `hash`. How much a filter
saves therefore depends on the market: a busy market appears in most large
bundles, while a quiet market saves far more.

**Sequence numbers under a filter.** The `seq` numbers skip what the server
filtered out. That is not a loss, because losses are always announced as
gaps. The client resumes from the last seq the server scanned for it
(reported in heartbeats). A server that cannot filter refuses the client with
a message saying so. It never sends an unfiltered stream in its place.

### The lowest delay

- Whole bundles are the fastest form: `--format bundles`, or `stream` below.
- With `--per-action`, take `--format msgpack` and not `json`: most programs need
  longer to parse the JSON than this client needs for everything else.
- Checking signers is the largest cost. `--verify after` hands over first
  and checks behind it (read what that means [below](#one-record-per-action-signers-verified---per-action));
  a narrower filter makes less to check.
- From Rust, call the client as a library and leave out the pipe and the second program:

```rust
// Cargo.toml: firstlight = { git = "https://github.com/HypervisorLabs/firstlight", tag = "v1.4.0" }
use firstlight::{stream, Event};

stream(&["--server", "HOST:PORT", "--key-file", "KEY"], |event| {
    if let Event::Bundle { seq, hash, data, .. } = event {
        // `data` is the uncompressed bundle
    }
    true // false ends the call
})?;
```

It takes the program's options except `--out`, `--stdout`, `--unix`, `--format` and
`--actions`, and keeps nothing on disk. With `--per-action` it gives an
`Event::Action`, with `--verify after` also an `Event::Check`. Your function runs
on the thread that called: give long work to another one. A longer example:
[`examples/library.rs`](examples/library.rs).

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
| `async` (default) | every signer is verified, except in a huge bundle ([below](#huge-bundles)); each record is written as soon as it is checked (up to 4 are checked together) | records of one bundle can come out of `idx` order. The record flagged `last` is always the bundle's final one, and on each connection bundles stay in stream order and never interleave |
| `strict` | every signer is verified, in huge bundles too | stream order; one slow check holds the records behind it |
| `after` | **each record is handed over before its signer is checked**, marked `"verify":"pending"`; what the check said follows in a record of its own (`"t":"check"`). Not in a [huge bundle](#huge-bundles): there most say `not_checked`, and no check follows. Only with `--stdout` and `json` or `msgpack` | actions in stream order, each check somewhere behind its action |
| `off` | no check at all; `signer` is null | stream order |

With `after`, do not act on who sent an action until its check has come, says `ok`
and names the signer you expect (a changed action usually gives another address):

```json
{"hash":"0x...","idx":0,"path":1,"seq":10381925,"signer":"0x...","t":"check","verify":"ok"}
```

`hash` and `idx` say which action it is about (for a multi-signature account it has
`multi_sig` too). A record that could not be checked at
all says `unverifiable` at once, and no check follows. A connection or a program that
ends can leave actions without their check, and so can a `--unix` reader that was dropped for
being slow: treat those as unchecked.

Every record carries `seq`, `idx`, `n` and `last`, so a reader can restore the
order itself. The first record after a quiet moment is written at once; the
rest of its burst follows in pieces of 8 to 64 KB, and nothing waits for data
that has not arrived. One exception: the records of a bundle that looks huge
may wait until it is clear whether it is: normally at most 50 ms, longer only
if the line stalls or is very slow in the middle of it.

<a id="huge-bundles"></a>**Huge bundles and `not_checked`.** Some bundles hold over a thousand
actions. If this client checked them all, every bundle behind would have to wait. So it
does not check the ordinary actions of a huge bundle: they come with
`"verify":"not_checked"` and `signer` null.

- It does not mean that something is wrong with the action. It means that nobody
  checked who signed it here: do not rely on who sent it.
- A bundle is huge if it gives you more than 256 KB of records and at least about three
  quarters of its actions pass your filter. The client judges this while they arrive, on
  the part it has so far: the first ones of such a bundle may still be checked, and a
  bundle once found huge stays so, even if few of the later ones pass.
- An action that cannot be checked at all says `unverifiable`, as everywhere else.
- Actions of multi-signature accounts are always checked, there too.
- With a filter on one or a few assets it is rare. With all orders and cancels of all
  assets it was one action in ten in one hour we measured, and one in four in another.
- Client 1.3.0 mostly did not check them either: it got nearly all such bundles whole (`t: tx`).
- To have every signer checked, use `--verify strict`. In busy moments records then come
  later.

**`verify` values in the output:**

| value | meaning |
|---|---|
| `ok` | a signer was recovered. Compare `signer` with the address you expect: an action that was changed also gives `ok`, with another address |
| `bad_signature` | the signature does not recover. For a multi-signature account also: it is not that of the sender the action names |
| `missing` | an action of a multi-signature account without a signature it needs |
| `unverifiable` | the record does not carry the signed bytes, so it cannot be checked. Mostly price updates and other actions of asset deployers. `signer` is null; where `action` is null too, `action_hex` has the raw bytes |
| `not_checked` | this client did not check who signed it, because it came in a [huge bundle](#huge-bundles). `signer` is null |
| `off` | not checked (`--verify off`) |
| `pending` | not checked yet (`--verify after`): a `check` record follows |

The status line adds `verified= bad_sig= unverifiable= not_checked= verify_us p50= p99=` and
`ready_ms p50= p95= p99=`: the time a record was verified and written, minus
the server's `rx_ns` (with `--verify after`: written, and not yet verified).

**Output formats:**

- `--format json`: one JSON line per action under `DIR/json/<YYYYMMDD>/<H>`.
- `--format msgpack`: `[u32 big-endian length][msgpack map]` per action. The
  fields are those of JSON, except that `r`, `s` and `v` stand at the top level (no
  `sig`), and `hash`, `vault`, `signer`, `r`, `s` and `action` (the exact signed
  bytes; with `multi_sig`, the msgpack of the action) are raw bytes. The example reader does not read this format.
- `--format frames`: the records as received.

A real line, shortened (`...`) and wrapped to fit here:

```json
{"action":{"grouping":"na","orders":[{"a":0,"b":true,"c":"0x0000...75f0","p":"43063","r":false,
"s":"0.00469","t":{"limit":{"tif":"Alo"}}}],"type":"order"},"asset":0,"expires_after":1797083101521,
"hash":"0x1a7c...","idx":66,"inline":false,"kind":"order","last":false,"n":132,"nonce":1797083096521,
"path":1,"recv_ns":1798114035201483790,"rx_ns":1798114035197579868,"seq":24667,
"sig":{"r":"0x...","s":"0x...","v":27},"signed":true,"signer":"0x95a9...","t":"action",
"tx_ns":1798114035197960643,"vault":"0x5323...","verify":"ok"}
```

| field | meaning |
|---|---|
| `t` | `action`; other values are below |
| `action` | the action as its signer sent it, in the form of the exchange's API (below) |
| `kind`, `asset` | the action's type (see [Filter](#filter)) and an asset it names, or null |
| `seq` | the bundle's sequence number; all its actions share it |
| `idx`, `n`, `last` | the action's place in the bundle, how many signed actions the whole bundle has (also those you did not ask for), and true on the last line of this bundle |
| `hash` | the bundle's hash. `hash` and `idx` together name one action |
| `rx_ns`, `tx_ns`, `recv_ns` | server received it, server sent it, this client received it (unix nanoseconds) |
| `nonce`, `expires_after` | unix milliseconds, set by the sender; `expires_after` can be null |
| `vault` | the vault or sub-account it acts for, or null |
| `signer`, `verify` | who signed it, and the result of the check (above) |
| `multi_sig` | only on an action of a multi-signature account: for whom, and who signed it (below) |
| `sig`, `signed` | the signature, and whether the record carries the exact signed bytes |
| `inline` | true when it arrived inside a block, not on its own before it |
| `path` | always 1 |

In an order, `a` is the asset id, `b` is true for a buy, `p` the price and `s` the
size (both text), `r` reduce-only, `t` the order type and `c` your own order id.
The [exchange's API pages](https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/api/exchange-endpoint)
describe every action.

- **One action can hold several orders, also for other assets.** The filter
  picks whole actions, so go through `action.orders` and check each `a`.
- The `_ns` numbers are larger than 2^53. JavaScript rounds them silently; read
  them with a parser that keeps big integers.

Other values of `t`:

- `tx`: a bundle the server could not split, written whole. It has `seq`, `hash`,
  the three times, `inline`, `path`, `actions` (how many) and `bundle` (hex).
- on `--stdout` / `--unix` also `gap`, `upstream`, `restart` and `new_server` (see
  [Gaps](#gaps-and-upstream-outages)).

**Partial bundles and duplicates.** A bundle's records share its seq and
arrive together; the last one is flagged. After a reconnect or restart, the
server replays a bundle the client had in part, and the client drops the
actions it already wrote by (bundle hash, action index).

`--actions` is a different mode: one record per bundle, carrying its matching
actions. The client does not verify signers in this mode; use `--per-action`
for that.

#### Multi-signature accounts

An order, cancel or other action of a multi-signature account has type `multiSig`,
and the account's own action is inside it. The filter, `kind` and `asset` go by the
action inside:

```json
{"action":{"payload":{"action":{"grouping":"na","orders":[...],"type":"order"},
"multiSigUser":"0xab12...","outerSigner":"0x19e7..."},"signatureChainId":"0x66eee",
"signatures":[...],"type":"multiSig"},"kind":"order","multi_sig":{"account":"0xab12...",
"outer_signer":"0x19e7...","outer_verify":"ok","signatures":[{"signer":"0x19e7...",
"verify":"ok"},{"signer":"0x1563...","verify":"ok"}]},"signed":false,"signer":"0x19e7...",
"verify":"ok", ...}
```

- `account` is the multi-signature account, `outer_signer` who sent the action. That
  can be an API wallet of one of its signers.
- `outer_verify` is `ok` only if the sender's own signature is that of `outer_signer`.
  That signature covers the whole action with everyone's signatures.
- `signatures` says which address each signature in the action gives, in its order.
  Without a good signature of the sender it names nobody.
- `verify` puts all of it in one word: `ok` only if the sender's signature is good and
  each of the others, at least one, gives an address. `signer` is then the sender.

**`ok` does not say that they were allowed to.** Which signers an account has, and how
many it needs, is not in the stream. A signature made for something else also gives
`ok`, with an address nobody knows, and one signer can stand there twice. So count only
different addresses that you know as signers of this account.

The bytes that were signed are not in such a record. The server writes out the
action's fields, and this client builds the signed bytes from those again and checks
them. So a field that was changed on the way gives `bad_signature`. Two kinds stay
`unverifiable`: transfers, withdrawals and other actions that a wallet signs field by field
(`outer_verify` still says whether the sender's signature is good), and actions the
server cannot read, where `action` has the type and the raw bytes (`undecoded`).

A server that does not write out the fields yet sends such an action raw: then `action`
and `signer` are null, `verify` is `unverifiable` and `action_hex` has the bytes.
`--format frames` always has it raw.

If the server had to write out an action of another kind, the record has `server` in place
of `multi_sig`: what the server found when it checked the signature (`check`, `signer`,
`account`). That is the server's word; `verify` says `unverifiable`.

#### All types in readable form

`--per-action` needs a filter, and naming every type is no filter. So name all
but `noop`, which does nothing on the market:

```sh
firstlight --per-action --format json --out ~/firstlight-all \
  --kinds order,cancel,cancelByCloid,modify,batchModify,twapOrder,twapCancel,scheduleCancel,updateLeverage,updateIsolatedMargin,topUpIsolatedOnlyMargin,evmRawTx,other
```

This is larger than the full stream of raw bundles, and needs more CPU.

## Signed streams

In every release binary since 1.2.1. **Our servers do not sign yet, and no root key
is published. Leave `--sign-root` out until one is:** with it, the client refuses
every stream that is not signed.

The client asks every server for a signed stream. A server that signs then
sends an Ed25519 signature over everything it has sent so far, right after the
hello and again within about a second of any record. The client checks them and
logs `signed stream, id ...`. A server that does not sign works as before.

What the client does with the result depends on whether it has the operator's
**root public key**:

| | no root key (this version's default) | with `--sign-root HEX[,HEX]` (or `FIRSTLIGHT_SIGN_ROOT`) |
|---|---|---|
| signed by the operator | accepted; the log says the key was not checked with a root | accepted |
| unsigned | accepted | refused (`--allow-unsigned` accepts it, and the log says so) |
| signatures wrong or missing | a warning in the log | refused, or the session ends |

Several root keys, separated by commas, are for a change of the key: a stream
signed under any of them is accepted.

This version has no root key built in. A later one may; it will then insist on
signed streams by default.

- **Records do not wait for signatures.** The first signature is checked before
  any record is accepted. After that, records go on at once and are checked
  just behind, usually within about a second. So some records are written
  before a wrong signature ends the session, and the last second before a
  connection breaks may never be signed for; the log then usually says so. If
  signatures stop coming, the session ends after 20 s of waiting or about 8 MiB
  of records; if that repeats, the stream is refused. A link so slow that one
  record takes 20 s to arrive looks the same.
- **Each signed stream carries an id**, a random number that is new on every
  connection and is part of what is signed. The operator can look up which API
  key it was given to; the id itself says nothing about you. If the received
  stream is passed on as it is, the id goes with it.
- **What it proves:** with a root key, that the signed part of the stream comes
  from the operator and was made for this TLS connection. A recording, a copy
  of someone else's stream, or a server in between that opens the encryption
  and passes the stream on fails. A plain TCP tunnel to the operator's server
  does not: it cannot read or change anything. It does not say that the
  records are complete or correct, and it cannot stop anyone from writing
  another client or passing on the output.

Format, for other clients. Add `"signed":{"v":1,"nonce":"<64 hex>"}` with 32
random bytes to the auth line (protocol v2, v3, v4). A server that signs
answers with `"signed":{"v":1,"id":"<32 hex>"}` in the hello, and sends frames
of type `0x06`:

| offset | size | field |
|---|---|---|
| 0 | 4 | length of the rest (u32 LE) |
| 4 | 4 | `0x06`, then three zero bytes |
| 8 | 16 | stream id |
| 24 | 8 | server time, unix ms (u64 LE) |
| 32 | 32 | `h`, the chain hash |
| 64 | 64 | Ed25519 signature over `"firstlight stream v1\0"` and bytes 8 to 63 |
| 128 | n | certificate, in the first one and whenever the server's key changes |

The chain starts as `h = SHA256("firstlight chain v1\0" || nonce || id || tls)`,
where `tls` is 32 bytes of keying material that both ends export from their TLS
1.3 connection (RFC 8446, section 7.5), with the label
`EXPORTER-firstlight-stream-v1` and no context. Every
frame `f` received, the hello included and type `0x06` left out, makes it
`h = SHA256(h || f[..64] || SHA256(f[64..]))` (a frame under 64 bytes: all of
it, and the hash of nothing). The certificate is the text `KEY EXPIRY SIG`: the
server's public key (hex), unix seconds, and the root key's signature (hex) over
`"firstlight signer v1\0" || KEY (32 bytes) || EXPIRY (u64 LE)`.

Signature frames are used up here: files, `--stdout` and `--unix` never contain
them.

## Gaps and upstream outages

| event | what it means | what the client does |
|---|---|---|
| **seq gap** (`gap` from the server) | records `from..=to` were published but cannot be sent to you. You were away longer than the server keeps records (about 60 seconds), or you fell behind it | logs `gap announced by server`, counts `gaps`/`missing` |
| **server restart** | the server starts new sequence numbers. What it published between your last record and its restart may be missing; how many records that is, nobody can say | logs `server restarted` with the last seq and its time, counts one in `gaps` |
| **upstream outage** (`upstream down`, then `up`) | the server's feed was interrupted. The seq numbers stay contiguous, but **the stream is possibly incomplete in that interval** | logs `UPSTREAM DOWN`, then `upstream gap: the server's feed was interrupted for N ms, back at ...`, counts `upstream_outages`/`upstream_down_ms` |

**Where events are recorded:**

- Each event is appended to `DIR/gaps.ndjson`, one JSON object per line. The
  file appears with the first event. `kind` is one of:

  | `kind` | fields |
  |---|---|
  | `seq` | `from`, `to`, `reason`: these records cannot be sent to you |
  | `restart` | `old_epoch`, `after_seq` and `last_rx_ns` (the last record before it, and its server time; null if not known), `epoch` (the new one) |
  | `new_server` | the same fields: `--server` now names another server than last time. This is not a loss |
  | `upstream` | `state` (`down` or `up`), `down_ms`, `after_seq` |
  | `partial_bundle` | `seq`: a bundle of which only some actions arrived |

  All have `recv_ms`, your clock in unix milliseconds.
- The same events go to `--unix` readers and to `--stdout`, except
  `partial_bundle`.
- A jump in the sequence numbers that the server did not announce should not
  happen. If it does, the client logs it.
- An upstream event carries `after_seq`: the record right before it.
- `connected` in the status line and `--stats-file` is 1 (`true`) while at least
  one server has an open session. The status keeps coming while none has.
- The status line and `--stats-file` show `upstream` (1 = the server's feed is
  up now).

## Frame format ("mpx1")

All integers are little-endian.

| offset | size | field |
|---|---|---|
| 0 | 4 | length of the rest of the frame |
| 4 | 1 | type: `0x01` record, `0x02` control (JSON follows at offset 8), `0x03` multi-action record (`--actions`), `0x04` one-action record (`--per-action`) |
| 5 | 1 | flags: bit 0 = arrived inline in a block (else as a standalone mempool tx); bit 1 = payload is LZ4 |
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
- made by this client: `{"t":"restart","old_epoch":E,"after_seq":S|null,"last_rx_ns":T|null,"epoch":E,"recv_ms":T}`,
  and `{"t":"new_server",...}` with the same fields

## Reading the output

**Raw bundles** (`frames`, `bundles`): the example reader below lists the header
of each record: sequence number, times, hash and size. It does not decode the
bundle, and neither does the client. **Readable transactions**: use `--per-action
--format json`.

`examples/python/read_stream.py` uses only the Python standard library. It is in
this repository, not in the release download:
`git clone https://github.com/HypervisorLabs/firstlight`.

```sh
# an hour file of the full stream
python3 examples/python/read_stream.py --format frames ~/firstlight/frames/20261202/14

# the client's --stdout
firstlight --stdout | python3 examples/python/read_stream.py --format frames -

# a live socket: start the client first, then the reader in a second terminal
firstlight --assets 0 --kinds order --per-action --format json \
  --out ~/firstlight-btc --unix "$XDG_RUNTIME_DIR/firstlight.sock"
python3 examples/python/read_stream.py --format json --unix "$XDG_RUNTIME_DIR/firstlight.sock"
```

`--format` must be the one the client writes. The last record of the file in use
can be incomplete; the reader says so.

**From your own program**, in any language: connect to the `--unix` socket and read
JSON lines, or start the client with `--stdout` and read its output. A `--unix`
reader that is too slow is dropped and can connect again; a slow `--stdout` reader
holds the client up. The socket path must be free or an old socket: the client
does not touch another kind of file, nor a socket that a program still serves.

## Files

- `DIR/.firstlight.state`: the checkpoint (`epoch seq hour offset`).
  - After a kill, the client keeps the whole records behind the checkpoint and cuts
    off a broken last one. With `--actions` or `--per-action` it cuts
    back to the checkpoint, and the server sends the rest again if you are back within about
    60 seconds. Either way no record is there twice or in part.
  - Delete the checkpoint only to start fresh. Records published in the
    meantime are then skipped.
- `DIR/.firstlight.format`: the `--format` the checkpoint's hour file was
  written in. You can change `--format` under the same `--out`: the client
  keeps its place in the stream and leaves the other format's files alone.
- `DIR/.firstlight.server`: which server the position belongs to. For another
  server, a new `--out` folder is the clean way. If you keep the folder, the client
  says `new server`, does not count that server's past as missing, and writes
  nothing twice: for two minutes it remembers what is on disk already, which takes
  at most about 250 MB. A folder of 1.1.0 learns its server
  at the first connection of 1.2.1: upgrade first, and change the server after that.
- `DIR/.firstlight.filter`: the filter that last worked in this folder. If a server
  refuses it later, the client keeps trying and does not end with status 2.
- `DIR/.firstlight.instance`: a secret that tells the server that this is the same
  client after a restart. Two clients need two folders. A copy of a folder counts
  as another client.
- `DIR/.firstlight.lock`: allows one client per `--out`.
- `DIR/gaps.ndjson`: every announced gap, server restart and upstream outage; not
  there until the first one.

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
