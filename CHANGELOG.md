# Changelog

## 1.4.0

Orders of multi-signature accounts are readable with `--per-action`. An action that
1.3.0 could check comes out the same, byte for byte.

- `--per-action` with `--format json` or `msgpack`, and the library: an action of a
  multi-signature account now comes with its fields in `action`, where 1.3.0 had
  `action: null` and raw bytes in `action_hex`.
- New field `multi_sig` on those records only: the account, who sent the action, and
  the address each signature gives, worked out on your machine. It does not say that
  they were allowed to: the stream does not carry an account's signers.
- A huge bundle (more than 256 KB of records, about three quarters or more of its
  actions asked for) now comes as actions. 1.3.0 got nearly all of them whole (`t: tx`),
  unchecked. Its multi-signature actions are checked. The
  other signed ones say `verify: not_checked`, a new value, so that they do not hold up the bundles
  behind them; `--verify strict` checks them too. With a filter on one or a few assets
  that is rare; with all orders and cancels of all assets it was one action in ten in
  one hour we measured and one in four in another.
- An action in a form that this client cannot read and the server can has its fields in
  `action` too, and what the server found in the new field `server`.
- `verify` can be `ok`, `bad_signature` or the new `missing` there; it was always
  `unverifiable`. What still cannot be checked says so (README, "Multi-signature
  accounts").
- When a lot comes at once, records are written in larger pieces (up to 64 KB), which
  costs less.
- Library: `Act::multi_sig()`, `MultiSig`, `Act::server`, `Verify::Missing`,
  `Verify::NotChecked`.
- `--format frames` and `bundles` are unchanged.

## 1.3.0

Records reach your program sooner. Options, file formats and exit statuses keep
their meaning, and the records are the same, byte for byte.

- Less work between the network and your program: larger reads, memory kept from
  one bundle to the next, one write per bundle, signer checks handed to the threads
  in small groups, and a build made for speed (the file is about 0.6 MB larger).
- With `--per-action`, records are no longer flushed one by one: the first one after
  a quiet moment is, then every 8 KB, and always when nothing more is waiting.
- New, only if you ask for it: `--verify after` hands over each action before its
  signer is checked, marked `pending`. A `check` record with the result follows.
  The default is unchanged: `--per-action` checks before it hands over.
- New: `firstlight::stream`, the client as a Rust library, without a pipe
  (`examples/library.rs`).

## 1.2.1

The first release binary since 1.1.0; it includes 1.2.0 below. Options, file
formats and exit statuses of 1.1.0 keep their meaning. An `--out` folder of 1.1.0
works as it is. If you also want to change the server, let 1.2.1 connect to the old
one first, so that the folder knows which server it was.

Speed:

- `--per-action --format json` writes each action's line directly: about a quarter
  of the time for the writing. Checking the signer takes as long as before. The
  lines are the same, byte for byte. `FIRSTLIGHT_JSON_DIRECT=0` (or
  `HLML_JSON_DIRECT=0`) goes back to the writer of 1.1.0.

Restarts and gaps:

- A restart of the server is now reported: one `restart` row in `gaps.ndjson`,
  one gap in the status, a log line with the last record and its time, and a
  `restart` control message on `--stdout` and `--unix`. With two servers, all of
  them say which one. Before, what was lost there was not mentioned.
- Another server under the same `--out` is called a new server. Its past is not
  counted as missing, and nothing is written twice, also when the client is stopped
  and started again meanwhile (with two servers, its past can then still count as a
  gap of that path). The folder now holds `.firstlight.server` for this.
- After a kill, the client keeps the whole records behind the checkpoint and cuts
  only a broken last one (one server, whole bundles). Before, it cut up to a
  second of records, which were gone if the server no longer had them.
- A quick restart of the client takes its own place back on the server. Before,
  it could be refused as `busy` or push out another client with the same key. The
  folder now holds `.firstlight.instance` for this; two folders are two clients.
- With `--server2 --per-action` on a broad filter, records could be written twice
  after one server was away. The client now remembers them for two minutes, in
  at most about 250 MB.

Connecting:

- An ordinary retry waits at most 5 s (before: 45 s), and the waits start over
  after a session that worked.
- A filter that the server refuses ends the client with status 2 and the server's
  words, if that filter has not worked before in this `--out` folder (without
  `--out`: since the start). Otherwise the client keeps trying, as 1.1.0 did. The
  folder now holds `.firstlight.filter` for this; in a folder of 1.1.0 it appears
  with the first connection. The "needs assets" refusal says what to add.
- `busy` shows the server's own reason if it gives one (so far only for filtered
  streams). A server that is restarting is called that.
- Plain words for a silent server ("no data from the server for 30 s") and for a
  port that does not speak TLS.

Status:

- The status line and `--stats-file` come on time while a server does not answer.
- With `--server2`, `connected`, `upstream`, `gaps` and `missing` for each path.
- `upstream` is `-` (null in the file) while no server is connected; it was 1.
- A log line when the program that reads `--stdout` stops reading.
- The start line comes at once, before the files on disk are read back; with
  `--per-action` and one server, much less is read.

Local mistakes:

- A mistake on the command line gives one line and points to `--help`, no longer
  the whole help text.
- A key given to `--key-file` or `--key-file2` (or their environment variables)
  where a file name belongs is never printed.
- `--unix` no longer deletes a file that is not a socket, and does not take a
  socket that another program still serves.
- A `--stats-file` that cannot be written stops the start. Write errors name the
  file. A closed stderr no longer ends the client with a crash.

Signed streams:

- `--sign-root` takes several keys, separated by commas.
- With a root key and `--allow-unsigned`, the log says when a stream was not
  signed.

Example reader and service:

- `read_stream.py` says so when the input is not in the format you named, and when
  the last record is incomplete.
- The systemd unit has a place for the fingerprint, and stays stopped after exit
  status 2 as well as 3. If you use the 1.1.0 unit, compare the two.

Also fixed; before 1.2.1:

- Changing `--format` and back within the same hour, under the same
  `--out`, could cut records off that hour's file. The checkpoint did not say
  which format's file it was about. It now does (`.firstlight.format`).
  A checkpoint from 1.1.0 is read correctly too. If you run 1.1.0, use a
  separate `--out` for each format.
- With `--server2` or `--per-action` the status said `connected=1` while
  no server could be reached. With one server there was no status at all until
  it was back; now there is one, with `connected=0`.
- A key in the environment silently replaced the one in an explicit
  `--key-file` (and `--key-file2`). The command line now wins.
- With `--server2`, a restart that wrote nothing made the next restart
  forget which bundles were on disk, so some could be written twice.

## 1.2.0 (never released as a binary; in 1.2.1)

- Signed streams: the client asks for one, and checks the signatures of a
  server that offers it. Without a root key nothing is refused that 1.1.0
  accepted. `--sign-root HEX` accepts only streams signed under that operator
  key and made for the client's own TLS connection; `--allow-unsigned` makes
  an exception for unsigned ones. Each signed
  stream carries a random id that the operator can match to an API key. See
  README, "Signed streams", also for what this does not prove.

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
