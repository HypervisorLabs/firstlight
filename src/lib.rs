//! Firstlight: a client for a Hyperliquid mempool stream server
//! (protocol v2 / v3 / v4, "mpx1" binary frames).
//!
//! Connects to the server over TLS 1.3 (the server certificate is checked
//! against public CAs for the `--server` hostname, or the CAs of a
//! `--ca-file`, or pinned by its SHA-256 with `--fingerprint`), authenticates
//! with an API key, and receives one binary frame per unique mempool
//! transaction bundle: a 64-byte header (seq, server receive time, server send
//! time, bundle hash) and the bundle. It checks that seqs are contiguous,
//! resumes after a disconnect from the last seq it wrote, and writes:
//!
//! * `--format frames` (default): each frame exactly as received, appended to
//!   `<out>/frames/<YYYYMMDD>/<H>` (UTC hour of the server receive time);
//! * `--format bundles`: the same header, then the bundle uncompressed
//!   (`<out>/bundles/...`), so a reader never needs LZ4;
//! * `--format json` / `msgpack` (with `--per-action`): one JSON line /
//!   msgpack message per signed action, its signer verified here;
//! * `--unix PATH`: additionally, every record to each local consumer
//!   connected to a Unix socket (best effort: a consumer that falls behind is
//!   dropped; disk is the durable copy);
//! * `--stdout`: records to stdout instead of files.
//!
//! Server-side filters: `--assets` / `--kinds` (protocol v3: only bundles with
//! a signed action of a named type on a named asset; seqs then skip what the
//! filter dropped, which is never a loss); `--actions` (v4: per bundle, only
//! its matching signed actions as the network carried them); `--per-action`
//! (v4: one record per matching signed action, in the exact bytes its
//! signer signed, verified by the `peraction` module). `--server2` reads a
//! second server at the same time; the first copy of each bundle (by its
//! header hash, or of each action by (hash, index)) wins, and the status line
//! reports each path's win share and how late its losing copies were.
//!
//! Gaps are never silent. A seq gap the server announces (`gap`) and an
//! upstream outage (`upstream down` / `up`: the server's own feed was
//! interrupted, so the seq stream stayed contiguous but may be incomplete for
//! that interval) are logged, counted in the status line and
//! `--stats-file`, appended to `<out>/gaps.ndjson`, and forwarded as the
//! server's control frame to `--unix` consumers and `--stdout`. So is a restart
//! of the server (a new epoch), in a control frame of this client's own: what
//! was lost there cannot be counted, but it is said.
//!
//! The record layout is the server's (see README.md "Frame format"). This
//! program carries no Hyperliquid networking or wire decoding: a bundle is
//! opaque bytes here.

//!
//! As a library, [`stream`] calls a function of yours with every record, with
//! no file, pipe or second program in between.

mod multisig;
mod peraction;
mod signed;

pub use multisig::MultiSig;
pub use peraction::{msgpack_to_json, msgpack_write_json, Act, Server, Verify};

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{sync_channel, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Spoken without a filter (any v1 or v1.1 server).
const PROTO: u32 = 2;
/// Spoken with `--assets` / `--kinds` (a v1.1 server).
const PROTO_FILTER: u32 = 3;
/// Spoken with `--actions` (per-action records).
const PROTO_ACTIONS: u32 = 4;
const FORMAT: &str = "mpx1";
/// Output flag bit set by THIS client (never by the server) on a record the
/// second path delivered first (`--server2`).
const F_PATH2: u8 = 0x04;
/// Two paths: how long a hash is remembered to drop the later copy, and when
/// a bundle seen on one path only is counted as such.
const SEEN_KEEP: Duration = Duration::from_secs(600);
/// Past this many hashes the old ones go sooner, but with two paths not before
/// SEEN_SURE: a server that was away sends its last 60 s again, and all of it
/// must still be known.
const SEEN_MAX: usize = 400_000;
const SEEN_SURE: Duration = Duration::from_secs(120);
/// The memory guard, whatever their age: 12,500 records a second for SEEN_SURE
/// (one record per action of the whole market is about 11,000), about 250 MB
/// with the queue beside it. A table of 2^21 places holds this many with room
/// to spare; one that is nearly full would double when old hashes go.
const SEEN_CAP: usize = 1_500_000;
const PAIR_WAIT: Duration = Duration::from_secs(2);
/// Per-action: a checkpoint waits at most this long for a bundle's last
/// record (a session stuck mid-bundle must not stop the other path's)
const PARTIAL_HOLD: Duration = Duration::from_secs(5);
const STATE_FILE: &str = ".firstlight.state";
/// Which format's hour files the checkpoint is about (`Sink::recover`).
const FORMAT_FILE: &str = ".firstlight.format";
/// The directory of each `--format` under `--out`.
const SUBS: [&str; 4] = ["frames", "bundles", "json", "msgpack"];
const LOCK_FILE: &str = ".firstlight.lock";
/// What this folder's instance id is made from (`Instance`).
const INSTANCE_FILE: &str = ".firstlight.instance";
/// Which server each epoch belongs to (`Servers`).
const SERVER_FILE: &str = ".firstlight.server";
/// The filter a server last accepted for this folder (`Opts::filter_worked`).
const FILTER_FILE: &str = ".firstlight.filter";
/// Gap events (announced seq gaps, upstream outages), one JSON per line.
const GAPS_FILE: &str = "gaps.ndjson";
/// Never reconnect sooner than this after any disconnect (no connect/shed
/// hot loop), whatever the server says.
const RETRY_FLOOR: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(30);
/// The longest wait before an ordinary retry is this plus half of it (the
/// jitter), 5 s: the server keeps about 60 s for a client that comes back.
const RETRY_EACH: Duration = Duration::from_millis(3_333);
/// A session that delivered records for this long worked: the waits start over.
const WORKED: Duration = Duration::from_secs(5);
/// A server that sends nothing for this long (its heartbeats come every few
/// seconds) is gone.
const SILENT: Duration = Duration::from_secs(30);
/// How often a wait for the server is interrupted for the status line.
const POLL: Duration = Duration::from_millis(500);
/// Largest frame accepted from the server (a sanity bound, not a policy: the
/// server's own record cap is 4 MiB by default).
const MAX_FRAME: usize = 64 << 20;
/// Output is flushed whenever this much of it waits, though more is coming; if it
/// comes faster than one such piece in `FLUSH_GAP`, in larger pieces (up to the 64 KB
/// that the output buffer and a pipe hold): each write wakes the reader and costs
/// the CPUs more than the copying does.
const FLUSH_AT: usize = 8 << 10;
const FLUSH_GAP: Duration = Duration::from_micros(500);
/// The merger's buffer is kept between records up to this size.
const JSON_BUF_KEEP: usize = 1 << 20;
/// Restart seeding first tries the last this-many bytes of an hour file.
const SEED_TAIL: u64 = 32 << 20;
/// What of a binary record is read to walk on to the next one.
const HEAD: usize = 80;

// frame layout (README "Frame format")
const T_TX: u8 = 0x01;
const T_CTL: u8 = 0x02;
/// v4 per-action record: the TX header, then `[u16 total][entries]` (README)
const T_ACTS: u8 = 0x03;
/// one signed action per record (`--per-action`; `peraction`)
const T_ACT: u8 = peraction::T_ACT;
/// dedup key index of a whole-bundle record (TX / ACTS)
const WHOLE: u32 = u32::MAX;
/// (bundle hash, action index | WHOLE)
type Key = ([u8; 32], u32);
const F_LZ4: u8 = 0x02;
const TX_HDR: usize = 64;
const CTL_HDR: usize = 8;
/// Longest auth line a server reads.
const MAX_AUTH: usize = 4096;

const USAGE: &str = "\
firstlight — receive the mempool stream (protocol v2/v3/v4, binary frames)

USAGE: firstlight [OPTIONS]

  --server HOST:PORT     server address                 (env FIRSTLIGHT_SERVER)
  --fingerprint HEX[,HEX] pin the server cert by its SHA-256, 64 hex; several
                         (comma-separated) are accepted during a certificate rotation
                         (env FIRSTLIGHT_FINGERPRINT). Without it the certificate must be
                         valid for HOST under a public CA (built-in Mozilla roots)
  --ca-file PATH         without --fingerprint: trust only the CA certificates in this
                         PEM file instead of the built-in roots (env FIRSTLIGHT_CA_FILE;
                         applies to every path that is not pinned)
  --key-file PATH        file holding the API key       (env FIRSTLIGHT_KEY_FILE)
                         (or env FIRSTLIGHT_KEY with the key itself)
  --server2 HOST:PORT    a second server: read both, keep the first copy of
                         each bundle (env FIRSTLIGHT_SERVER2); with
  --fingerprint2 HEX     its pin (default: --fingerprint, else CA-checked) (env FIRSTLIGHT_FINGERPRINT2)
  --key-file2 PATH       its key (default: the same key) (env FIRSTLIGHT_KEY_FILE2 / FIRSTLIGHT_KEY2)
  --assets N[,N]         only bundles with an action on these asset ids (protocol v3);
                         the README says how to find an id
  --kinds K[,K]          ... of these action types (order, cancel, cancelByCloid,
                         modify, batchModify, twapOrder, twapCancel, ... ; protocol v3)
  --actions              per-action records: only the matching signed actions of each
                         bundle (protocol v4; with --assets/--kinds); a bundle the server
                         cannot cut small comes whole (README)
  --per-action           ONE record per matching signed action, in its signed form, each
                         signer verified here (protocol v4; with --assets/--kinds; README)
  --verify MODE          with --per-action: async (default) | strict | after | off. async: each
                         record goes out as soon as its signer is verified (up to 4
                         are checked together), so a
                         bundle's records may come out of idx order (each carries seq,
                         idx, n, last; a bundle's last record is always its final one);
                         strict: every signer, in stream order; after: UNCHECKED records at once, marked
                         verify=pending, and what the check said in a record of its own
                         (t=check) right behind (--stdout with json or msgpack).
                         async and after check only multi-signature actions of a huge
                         bundle (more than 256 KB of records, and three quarters or
                         more of its actions pass); the others say verify=not_checked;
                         off: no verification (README)
  --verify-threads N     signer-verification threads (default: CPUs - 1, at most 8)
  --no-verify            the same as --verify off
  --sign-root HEX[,HEX]  accept only a stream signed by the operator with one of these root
                         public keys, 64 hex. No server signs yet and no root key is
                         published: leave it out until one is (README, Signed streams)
                         (env FIRSTLIGHT_SIGN_ROOT)
  --allow-unsigned       accept an unsigned stream all the same (your own test servers)
  --out DIR              output directory               (env FIRSTLIGHT_OUT)
  --format F             frames (default) | bundles | json | msgpack (json/msgpack: with
                         --per-action, one JSON line / msgpack message per action, signer included)
  --unix PATH            also serve every record to local consumers on this Unix socket
  --stdout               write records to stdout instead of files (nothing is kept: a
                         restart begins with the newest record)
  --trace PATH           append one TSV line per record copy (seq, flags, actions, bytes,
                         rx_ns, tx_ns, recv_ns, hash, path, first) for latency analysis
  --status-secs N        status line interval on stderr (default 10)
  --stats-file PATH      also append each status as one JSON line here
  --max-secs N           exit after N seconds (testing)
  -h, --help / -V, --version

Only the options marked (env ...) can come from the environment. Each of these
variables is also read under its older HLML_* name (FIRSTLIGHT_* wins).
FIRSTLIGHT_JSON_DIRECT=0 (or HLML_JSON_DIRECT=0) makes --format json use the slower
writer of 1.1.0; the lines are the same.
";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Format {
    Frames,
    Bundles,
    /// `--per-action`: one JSON line per record (`peraction::json_line`)
    Json,
    /// `--per-action`: one `[u32 BE len][msgpack map]` per record
    Msgpack,
}

/// One server to read from.
struct PathCfg {
    server: String,
    /// pinned leaf-certificate SHA-256s; empty = verify against CAs
    /// (`--ca-file`, else the built-in Mozilla roots) for the server's hostname
    fingerprints: Vec<[u8; 32]>,
    key: String,
}

struct Opts {
    instance: Instance,
    /// one or two (`--server2`)
    paths: Vec<PathCfg>,
    /// the v3 `filter` object, if `--assets` / `--kinds` were given
    filter: Option<serde_json::Value>,
    /// `--per-action` (filter mode "per_action")
    per_action: bool,
    /// ask for the readable form of the actions this client cannot read itself
    decoded: bool,
    /// verify each per-action record's signer (default; `--verify off`)
    verify: bool,
    /// `--verify async` (default) | `strict`
    verify_order: VerifyOrder,
    /// `--verify-threads N` (default `verify_threads()`)
    verify_threads: usize,
    /// CA mode (no pin): the roots to trust instead of the built-in ones
    ca_file: Option<PathBuf>,
    /// the operator's root public keys (`signed`; several while one is being
    /// replaced); none = nothing to insist on
    sign_roots: Vec<[u8; 32]>,
    allow_unsigned: bool,
    /// a server accepted this filter, now or before this start
    filter_known: AtomicBool,
    /// per path: a server accepted a session; the server refused the filter
    worked: [AtomicBool; 2],
    no_filter: [AtomicBool; 2],
    /// per path: sessions in a row whose records nobody signed for
    unproven: [AtomicU32; 2],
    out: Option<PathBuf>,
    format: Format,
    /// `--format json` action records are written straight out instead of
    /// through a value tree (same bytes); `FIRSTLIGHT_JSON_DIRECT=0` = off
    json_direct: bool,
    unix: Option<PathBuf>,
    stdout: bool,
    trace: Option<PathBuf>,
    status_secs: u64,
    stats_file: Option<PathBuf>,
    max_secs: Option<u64>,
}

impl Opts {
    /// Whether records go to the merger over threads, which then keep the
    /// frames they are given; else the merger runs on the reading thread.
    fn threaded(&self) -> bool {
        self.paths.len() > 1 || (self.per_action && self.verify)
    }

    fn filter_file(&self) -> Option<PathBuf> {
        self.out.as_ref().filter(|_| !self.stdout).map(|d| d.join(FILTER_FILE))
    }

    /// Whether this filter has worked in this folder before: then a refusal is
    /// the server's change and not a mistake here.
    fn filter_worked_before(&self) -> bool {
        let last = self.filter_file().and_then(|f| fs::read_to_string(f).ok());
        let now = self.filter.as_ref().map(|f| format!("{f}\n"));
        now.is_some() && now == last
    }

    /// A server accepted the filter: remember it.
    fn filter_worked(&self) {
        let (Some(f), false) = (&self.filter, self.filter_known.swap(true, Relaxed)) else { return };
        if let Some(Err(e)) = self.filter_file().map(|p| replace_file(&p, &format!("{f}\n"))) {
            log(&format!("cannot remember the filter: {e}"));
        }
    }
}

/// What `stream` calls its function with. Later versions can add events and
/// fields: match with `..` and `_`.
#[non_exhaustive]
pub enum Event<'a> {
    /// A whole bundle, uncompressed (without `--per-action`, or where the
    /// server cannot cut it into actions). `recv_ns`: when it was whole here
    /// (unix ns); `rx_ns` / `tx_ns`: when the server received and sent it.
    #[non_exhaustive]
    Bundle { seq: u64, hash: &'a [u8; 32], actions: u16, rx_ns: u64, tx_ns: u64, recv_ns: u64, path: usize, data: &'a [u8] },
    /// `--per-action`: one action. Look at `verify` before you trust its
    /// sender: only `Verify::Ok` holds one. With `--verify after` it is
    /// `Pending` and a `Check` follows. In a huge bundle (README) an ordinary
    /// action is `NotChecked`, except with `--verify strict`.
    #[non_exhaustive]
    Action { act: &'a Act<'a>, verify: Verify, recv_ns: u64, path: usize },
    /// `--verify after`: what the check of an action handed over before said.
    #[non_exhaustive]
    Check { act: &'a Act<'a>, verify: Verify, path: usize },
    /// A gap, an outage or a restart of the server, as JSON (README "Control messages").
    Control(&'a [u8]),
}

type Handler<'a> = Box<dyn FnMut(Event<'_>) -> bool + 'a>;

/// The function of `stream`. Once it has said stop it is never called again,
/// whatever is still on its way to it.
struct Caller<'a> {
    f: Handler<'a>,
    stopped: bool,
}

impl Caller<'_> {
    fn tell(&mut self, e: Event<'_>) {
        if !self.stopped {
            self.stopped = !(self.f)(e);
        }
    }
}

/// Why `stream` ended before its function said so: the program's exit status
/// (2 a mistake in the options, 3 another client took over, 1 anything else)
/// and what was wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Failed {
    pub status: i32,
    pub why: String,
}

impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

impl std::error::Error for Failed {}

std::thread_local! {
    /// this thread is inside `stream`: an error ends that call, not the process
    static CALLED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Read the stream and call `on` with every event until it returns false (or
/// `--max-secs` is over). `args` are the program's options (`--server`,
/// `--key-file`, `--assets`, `--per-action`, `--verify` ...) without `--out`,
/// `--stdout`, `--unix`, `--format` and `--actions`; the environment counts as it does
/// there, and connections that break are made again. Nothing is kept: a new
/// call begins with the newest record.
///
/// `on` runs on the thread that called, which with whole bundles is also the
/// one that reads the socket: what takes long belongs on a thread of yours.
/// The log goes to stderr. Errors come back as `Failed`, except in a program
/// built with `panic = "abort"`, which they end.
pub fn stream<S: AsRef<str>>(args: &[S], on: impl FnMut(Event<'_>) -> bool) -> Result<(), Failed> {
    let args = std::iter::once("firstlight").chain(args.iter().map(AsRef::as_ref)).map(str::to_string).collect();
    let before = CALLED.replace(true);
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(parse_opts(args, true), Some(Box::new(on)))));
    CALLED.set(before);
    r.map_err(|p| match p.downcast::<Failed>() {
        Ok(f) => *f,
        Err(p) => std::panic::resume_unwind(p),
    })
}

/// End the program, or the call of `stream`.
fn leave(status: i32, why: &str) -> ! {
    if CALLED.get() {
        // (without the panic message: this is no fault of the program)
        std::panic::resume_unwind(Box::new(Failed { status, why: why.into() }))
    }
    std::process::exit(status)
}

fn die(msg: &str) -> ! {
    if !CALLED.get() {
        let _ = writeln!(io::stderr(), "firstlight: {msg}\nsee firstlight --help");
    }
    leave(2, msg)
}

/// 16 random bytes in hex.
fn random_id() -> String {
    let mut r = [0u8; 16];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut r).unwrap_or_else(|_| die("no randomness"));
    hex(&r)
}

/// Who this client says it is. The server gives a session's place to a newcomer
/// with the same id, so a client that comes back before the server noticed that
/// it was gone takes its own place back and nobody else's. A client that was
/// replaced by another one is refused for ten minutes under its old id.
///
/// With `--out` the id lasts as long as the folder: it is made from a secret
/// kept there, the machine and the folder's path. So a copy of the folder, here
/// or on another machine, is another client, and the two cannot take turns
/// replacing each other. (Where even the machine id was cloned, the first one
/// ends with status 3 and gets a new secret.)
#[derive(Default)]
struct Instance {
    dir: Option<PathBuf>,
    /// the id, and whether a refused one was already changed for a new one
    now: Mutex<(String, bool)>,
}

impl Instance {
    fn random() -> Instance {
        Instance { dir: None, now: Mutex::new((random_id(), false)) }
    }

    fn of_folder(dir: &Path) -> Instance {
        let secret = fs::read_to_string(dir.join(INSTANCE_FILE)).ok().map(|s| s.trim().to_string());
        let i = Instance { dir: Some(dir.to_path_buf()), now: Mutex::default() };
        match secret.filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())) {
            Some(s) => *i.lock() = (Self::id(&s, &Self::machine(), dir), false),
            None => i.renew(),
        }
        i
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, (String, bool)> {
        self.now.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn get(&self) -> String {
        self.lock().0.clone()
    }

    fn machine() -> String {
        let read = |p: &str| fs::read_to_string(p).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        read("/etc/machine-id").or_else(|| read("/proc/sys/kernel/hostname")).unwrap_or_default()
    }

    fn id(secret: &str, machine: &str, dir: &Path) -> String {
        let dir = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        let all = format!("firstlight instance\0{secret}\0{machine}\0{}", dir.display());
        hex(&ring::digest::digest(&ring::digest::SHA256, all.as_bytes()).as_ref()[..16])
    }

    /// A new client from now on (this one was replaced).
    fn renew(&self) {
        let secret = random_id();
        let mut now = self.lock();
        now.0 = match &self.dir {
            Some(dir) => {
                if let Err(e) = replace_file_as(&dir.join(INSTANCE_FILE), &format!("{secret}\n"), 0o600) {
                    log(&format!("cannot write {}: {e}; the next start is a new client to the server", dir.join(INSTANCE_FILE).display()));
                }
                Self::id(&secret, &Self::machine(), dir)
            }
            None => secret,
        };
    }

    /// `used` was refused as replaced before it had a session: whoever did that
    /// did it while we were not running. Then we are the newcomer, once.
    fn try_another(&self, used: &str) -> bool {
        {
            let mut now = self.lock();
            if now.0 != used {
                return true; // the other path changed it meanwhile
            }
            if std::mem::replace(&mut now.1, true) {
                return false;
            }
        }
        self.renew();
        true
    }
}

fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    let s: String = s.chars().filter(|c| *c != ':').collect();
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// One or more pins, comma-separated (a certificate rotation publishes the
/// new pin first, then switches the cert, with no flag day).
fn parse_fingerprints(s: &str) -> Option<Vec<[u8; 32]>> {
    let v: Option<Vec<[u8; 32]>> = s.split(',').map(|x| parse_hex32(x.trim())).collect();
    v.filter(|v| !v.is_empty() && v.len() <= 8)
}

/// `--assets 0,5` / `--kinds order,modify` [`--actions`] -> the v3/v4 filter object.
#[cfg(test)]
fn parse_filter(assets: Option<&str>, kinds: Option<&str>, actions: bool) -> Result<Option<serde_json::Value>, String> {
    parse_filter_mode(assets, kinds, if actions { "actions" } else { "bundle" })
}

/// The filter object for `mode` ("bundle", "actions" or "per_action").
fn parse_filter_mode(assets: Option<&str>, kinds: Option<&str>, mode: &str) -> Result<Option<serde_json::Value>, String> {
    if assets.is_none() && kinds.is_none() {
        if mode != "bundle" {
            let flag = if mode == "actions" { "--actions" } else { "--per-action" };
            return Err(format!("{flag} needs --assets and/or --kinds (per-action records of everything are larger than bundles)"));
        }
        return Ok(None);
    }
    let mut f = serde_json::json!({"mode": mode});
    if let Some(a) = assets {
        let v: Result<Vec<u32>, _> = a.split(',').map(|x| x.trim().parse::<u32>()).collect();
        let v = v.map_err(|_| format!("--assets wants asset ids (numbers), got {a:?}"))?;
        if v.is_empty() {
            return Err("--assets is empty".into());
        }
        f["assets"] = serde_json::json!(v);
    }
    if let Some(k) = kinds {
        let v: Vec<&str> = k.split(',').map(str::trim).filter(|x| !x.is_empty()).collect();
        if v.is_empty() || v.iter().any(|x| !x.bytes().all(|b| b.is_ascii_alphanumeric())) {
            return Err(format!("--kinds wants action type names, got {k:?}"));
        }
        f["kinds"] = serde_json::json!(v);
    }
    Ok(Some(f))
}

/// The protocol version a filter needs: v2 none, v3 bundle filter, v4 per-action.
fn proto_for(filter: Option<&serde_json::Value>) -> u32 {
    match filter {
        None => PROTO,
        Some(f) if f["mode"] == "actions" || f["mode"] == "per_action" => PROTO_ACTIONS,
        Some(_) => PROTO_FILTER,
    }
}

/// The API key, from the file named by option `flag`, else from the environment
/// (`FIRSTLIGHT_<name>` itself, or the file `FIRSTLIGHT_KEY_FILE..` names).
fn read_key(arg: Option<String>, env_key: Option<String>, file: Option<String>, what: &str, flag: &str, var: &str) -> Option<String> {
    let named = if arg.is_some() { flag } else { var };
    let (env_key, file) = if arg.is_some() { (None, arg) } else { (env_key, file) };
    let k = match (env_key, file) {
        (Some(k), _) => k,
        (None, Some(p)) => fs::read_to_string(&p).unwrap_or_else(|e| {
            // a name that leads nowhere may be the key itself: never print it
            if Path::new(&p).exists() {
                die(&format!("read {what} {p}: {e}"))
            }
            die(&format!("read {what}: there is no such file as {named} says ({e}); it takes the name of a file with the key in it"))
        }),
        (None, None) => return None,
    };
    let k = k.split_whitespace().next().unwrap_or("").to_string();
    if k.is_empty() {
        die(&format!("{what} is empty"));
    }
    Some(k)
}

/// `called`: for `stream`, whose function gets the records.
fn parse_opts(args: Vec<String>, called: bool) -> Opts {
    // FIRSTLIGHT_<NAME>, else the older HLML_<NAME>
    let env = |k: &str| {
        let get = |p: &str| std::env::var(format!("{p}{k}")).ok().filter(|v| !v.is_empty());
        get("FIRSTLIGHT_").or_else(|| get("HLML_"))
    };
    let (mut server, mut fp, key_file, mut out) = (env("SERVER"), env("FINGERPRINT"), env("KEY_FILE"), env("OUT"));
    let (mut server2, mut fp2, key_file2) = (env("SERVER2"), env("FINGERPRINT2"), env("KEY_FILE2"));
    // on the command line they win over a key in the environment
    let (mut key_arg, mut key_arg2): (Option<String>, Option<String>) = (None, None);
    let mut ca_file = env("CA_FILE");
    let (mut sign_root, mut allow_unsigned) = (env("SIGN_ROOT"), false);
    let (mut assets, mut kinds): (Option<String>, Option<String>) = (None, None);
    let (mut actions, mut per_action, mut verify) = (false, false, true);
    let (mut verify_order, mut vthreads, mut verify_set): (VerifyOrder, Option<usize>, bool) = (VerifyOrder::Async, None, false);
    let (mut stdout, mut status_secs, mut stats_file, mut max_secs) = (false, 10, None, None);
    let (mut format, mut unix, mut trace) = (Format::Frames, None, None);
    let mut it = args.into_iter().skip(1);
    while let Some(a) = it.next() {
        let mut val = |name: &str| it.next().unwrap_or_else(|| die(&format!("{name} needs a value")));
        match a.as_str() {
            "--out" | "--stdout" | "--unix" | "--format" | "-h" | "--help" | "-V" | "--version" if called => die(&format!("{a} is for the program")),
            "--server" => server = Some(val("--server")),
            "--fingerprint" => fp = Some(val("--fingerprint")),
            "--ca-file" => ca_file = Some(val("--ca-file")),
            "--key-file" => key_arg = Some(val("--key-file")),
            "--server2" => server2 = Some(val("--server2")),
            "--fingerprint2" => fp2 = Some(val("--fingerprint2")),
            "--sign-root" => sign_root = Some(val("--sign-root")),
            "--allow-unsigned" => allow_unsigned = true,
            "--key-file2" => key_arg2 = Some(val("--key-file2")),
            "--assets" => assets = Some(val("--assets")),
            "--kinds" => kinds = Some(val("--kinds")),
            "--actions" => actions = true,
            "--per-action" => per_action = true,
            "--no-verify" => {
                verify = false;
                verify_set = true;
            }
            "--verify" => {
                verify_set = true;
                match val("--verify").as_str() {
                    "off" => verify = false,
                    "async" => (verify, verify_order) = (true, VerifyOrder::Async),
                    "strict" => (verify, verify_order) = (true, VerifyOrder::Strict),
                    "after" => (verify, verify_order) = (true, VerifyOrder::After),
                    _ => die("--verify is async, strict, after or off"),
                }
            }
            "--verify-threads" => {
                vthreads = Some(val("--verify-threads").parse().ok().filter(|n| (1..=64).contains(n)).unwrap_or_else(|| die("--verify-threads is 1 to 64")))
            }
            "--out" => out = Some(val("--out")),
            "--format" => {
                format = match val("--format").as_str() {
                    "frames" => Format::Frames,
                    "bundles" => Format::Bundles,
                    "json" => Format::Json,
                    "msgpack" => Format::Msgpack,
                    _ => die("--format is frames, bundles, json or msgpack"),
                }
            }
            "--unix" => unix = Some(PathBuf::from(val("--unix"))),
            "--stdout" => stdout = true,
            "--trace" => trace = Some(PathBuf::from(val("--trace"))),
            "--status-secs" => status_secs = val("--status-secs").parse().unwrap_or_else(|_| die("bad --status-secs")),
            "--stats-file" => stats_file = Some(PathBuf::from(val("--stats-file"))),
            "--max-secs" => max_secs = Some(val("--max-secs").parse().unwrap_or_else(|_| die("bad --max-secs"))),
            "-h" | "--help" => {
                print!("{USAGE}");
                std::process::exit(0)
            }
            "-V" | "--version" => {
                println!("firstlight {VERSION} (protocol v{PROTO}, v{PROTO_FILTER} with a filter, v{PROTO_ACTIONS} with --actions / --per-action; {FORMAT})");
                std::process::exit(0)
            }
            // (what follows a `=`, or stands alone, could be the key)
            other if other.starts_with('-') => die(&format!("unknown argument {} (options take their value after a space)", other.split('=').next().unwrap_or_default())),
            _ => die("an argument without an option in front of it"),
        }
    }
    let key = read_key(key_arg, env("KEY"), key_file, "API key", "--key-file", "FIRSTLIGHT_KEY_FILE").unwrap_or_else(|| die("no API key (use --key-file or FIRSTLIGHT_KEY)"));
    let server = server.unwrap_or_else(|| die("--server is required"));
    // no --fingerprint: CA mode (the certificate must be valid for the host)
    let fingerprints = match fp.as_deref() {
        Some(f) => parse_fingerprints(f).unwrap_or_else(|| die("--fingerprint must be one or more 64-hex values, comma-separated")),
        None => Vec::new(),
    };
    // a bad name exits here (2), not as a refusal retried forever
    if let Err(e) = tls_name(&server) {
        die(&format!("--server: {e}"));
    }
    let mut paths = vec![PathCfg { server, fingerprints, key: key.clone() }];
    if let Some(s2) = server2 {
        if let Err(e) = tls_name(&s2) {
            die(&format!("--server2: {e}"));
        }
        let fingerprints = match fp2.as_deref().or(fp.as_deref()) {
            Some(f) => parse_fingerprints(f).unwrap_or_else(|| die("--fingerprint2 must be one or more 64-hex values, comma-separated")),
            None => Vec::new(),
        };
        let key = read_key(key_arg2, env("KEY2"), key_file2, "second API key", "--key-file2", "FIRSTLIGHT_KEY_FILE2").unwrap_or(key);
        if s2 == paths[0].server {
            die("--server2 is the same as --server");
        }
        paths.push(PathCfg { server: s2, fingerprints, key });
    } else if fp2.is_some() || key_file2.is_some() || key_arg2.is_some() {
        die("--fingerprint2 / --key-file2 need --server2");
    }
    if ca_file.is_some() && paths.iter().all(|p| !p.fingerprints.is_empty()) {
        die("--ca-file is for a server checked against CAs; it has no effect with --fingerprint");
    }
    if actions && per_action {
        die("--actions and --per-action are two different record forms; pick one");
    }
    if matches!(format, Format::Json | Format::Msgpack) && !per_action {
        die("--format json / msgpack need --per-action");
    }
    if (verify_set || vthreads.is_some()) && !per_action {
        die("--verify / --no-verify / --verify-threads need --per-action");
    }
    if vthreads.is_some() && !verify {
        die("--verify-threads: verification is off");
    }
    if !called && verify && verify_order == VerifyOrder::After && (!stdout || !matches!(format, Format::Json | Format::Msgpack)) {
        die("--verify after needs --stdout and --format json or msgpack: a file would keep records without their checks");
    }
    if called && actions {
        die("--actions is for the program; `stream` has --per-action");
    }
    if called {
        (out, stdout) = (None, true);
    }
    let sign_roots = sign_root.as_deref().or(signed::ROOT).map(|r| parse_fingerprints(r).unwrap_or_else(|| die("--sign-root must be one or more 64-hex values, comma-separated")));
    let mode = if per_action { "per_action" } else if actions { "actions" } else { "bundle" };
    let filter = parse_filter_mode(assets.as_deref(), kinds.as_deref(), mode).unwrap_or_else(|e| die(&e));
    if out.is_none() && !stdout && unix.is_none() {
        die("--out DIR, --stdout or --unix PATH is required");
    }
    Opts {
        // (`--format frames` keeps the records as they always were)
        decoded: per_action && (called || matches!(format, Format::Json | Format::Msgpack)),
        instance: Instance::random(), paths, filter, per_action, verify, verify_order, verify_threads: vthreads.unwrap_or_else(verify_threads), ca_file: ca_file.map(PathBuf::from), sign_roots: sign_roots.unwrap_or_default(), allow_unsigned,
        filter_known: AtomicBool::new(false), worked: Default::default(), no_filter: Default::default(), unproven: Default::default(), out: out.map(PathBuf::from), format, json_direct: env("JSON_DIRECT").as_deref() != Some("0"), unix, stdout, trace,
        status_secs: status_secs.max(1), stats_file, max_secs,
    }
}

// ---------------------------------------------------------------- TLS: pin or CA

/// The host part of `HOST:PORT` / `[v6]:PORT` (None if there is no port).
fn host_of(server: &str) -> Option<&str> {
    let (host, port) = match server.strip_prefix('[') {
        // brackets hold an IPv6 address only
        Some(rest) => {
            let (h, p) = rest.split_once(']')?;
            h.parse::<std::net::Ipv6Addr>().ok()?;
            (h, p.strip_prefix(':')?)
        }
        // an IPv6 address needs brackets: `2001:db8::1:9000` is ambiguous
        None => server.rsplit_once(':').filter(|(h, _)| !h.contains(':'))?,
    };
    (!host.is_empty() && port.parse::<u16>().is_ok()).then_some(host)
}

/// The SNI a pinning client sends, whatever `--server` is: a server with two
/// certificates then answers with the pinned one, not the CA-issued one.
const PINNED_SNI: &str = "server";

/// The server name a path's TLS session uses: CA mode, the `--server` name
/// (checked against the certificate); pinned, `PINNED_SNI` (the pin is the
/// whole check).
fn sni_for(p: &PathCfg) -> Result<ServerName<'static>, String> {
    if p.fingerprints.is_empty() {
        tls_name(&p.server)
    } else {
        ServerName::try_from(PINNED_SNI).map_err(|e| e.to_string())
    }
}

/// The TLS server name for `--server`: the hostname (sent as SNI, and what a
/// CA-issued certificate must be valid for) or the IP address.
fn tls_name(server: &str) -> Result<ServerName<'static>, String> {
    let host = host_of(server).ok_or_else(|| format!("{server} is not HOST:PORT"))?;
    ServerName::try_from(host.to_string()).map_err(|e| format!("{host} is not a valid TLS server name: {e}"))
}

#[derive(Debug)]
struct Pinned {
    /// any of these leaf-certificate SHA-256s is accepted
    sha256: Vec<[u8; 32]>,
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let got = ring::digest::digest(&ring::digest::SHA256, end_entity.as_ref());
        if self.sha256.iter().any(|p| got.as_ref() == p) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(format!("server certificate fingerprint mismatch (got {})", hex(got.as_ref()))))
        }
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.algs)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.algs)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// The roots CA mode trusts: the PEM file's certificates, or the built-in
/// Mozilla set (webpki-roots, compiled in: nothing to install on the host).
fn ca_roots(ca_file: Option<&Path>) -> Result<rustls::RootCertStore, String> {
    let mut roots = rustls::RootCertStore::empty();
    let Some(p) = ca_file else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        return Ok(roots);
    };
    let certs = CertificateDer::pem_file_iter(p).map_err(|e| format!("read {}: {e}", p.display()))?;
    for c in certs {
        let c = c.map_err(|e| format!("parse {}: {e}", p.display()))?;
        roots.add(c).map_err(|e| format!("{}: not a usable CA certificate: {e}", p.display()))?;
    }
    if roots.is_empty() {
        return Err(format!("{}: no CA certificate in it", p.display()));
    }
    Ok(roots)
}

/// TLS 1.3 only. A non-empty `fp` pins the leaf certificate (any of the
/// SHA-256s; chain, name and dates are not checked: a self-signed server
/// certificate works; SNI is `PINNED_SNI`). An empty `fp` is CA mode: the
/// standard WebPKI checks (chain to a trusted root, valid for the `--server`
/// hostname, in date; SNI is that hostname).
fn tls_config(fp: Vec<[u8; 32]>, ca_file: Option<&Path>) -> Result<Arc<rustls::ClientConfig>, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let algs = provider.signature_verification_algorithms;
    let b = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS 1.3 unavailable: {e}"))?;
    let cfg = if fp.is_empty() {
        b.with_root_certificates(ca_roots(ca_file)?).with_no_client_auth()
    } else {
        b.dangerous().with_custom_certificate_verifier(Arc::new(Pinned { sha256: fp, algs })).with_no_client_auth()
    };
    Ok(Arc::new(cfg))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The socket under the TLS layer, which asks for 4 KB at a time: read in
/// large pieces, so that a bundle takes one or two system calls and not dozens.
struct Sock {
    s: TcpStream,
    buf: Vec<u8>,
    at: usize,
    end: usize,
}

impl Sock {
    fn new(s: TcpStream) -> Sock {
        Sock { s, buf: vec![0; 256 << 10], at: 0, end: 0 }
    }
}

impl Read for Sock {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        if self.at == self.end {
            (self.at, self.end) = (0, 0);
            self.end = self.s.read(&mut self.buf)?;
        }
        let n = b.len().min(self.end - self.at);
        b[..n].copy_from_slice(&self.buf[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

impl Write for Sock {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.s.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.s.flush()
    }
}

// ------------------------------------------------------------- frames

/// One TX frame's header fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TxHdr {
    flags: u8,
    actions: u16,
    seq: u64,
    rx_ns: u64,
    tx_ns: u64,
    hash: [u8; 32],
}

fn le64(b: &[u8], o: usize) -> u64 {
    let mut x = [0u8; 8];
    x.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(x)
}

/// The 64-byte header of a TX or ACTS record (same layout; for ACTS the
/// `actions` field counts the actions in the record, not the bundle).
fn tx_hdr(f: &[u8]) -> Option<TxHdr> {
    if f.len() < TX_HDR || (f[4] != T_TX && f[4] != T_ACTS && f[4] != T_ACT) {
        return None;
    }
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&f[32..64]);
    Some(TxHdr { flags: f[5], actions: u16::from_le_bytes([f[6], f[7]]), seq: le64(f, 8), rx_ns: le64(f, 16), tx_ns: le64(f, 24), hash })
}

/// The record written for `--format bundles`: the same header (LZ4 flag
/// cleared, length fixed up) followed by the uncompressed bundle. A LZ4 payload
/// is `[u32 LE size][LZ4 block]` and decompresses to `0x01, varint(len),
/// bundle` (README "Frame format"; the varint is 1 byte up to 250, 0xfb + u16
/// LE, 0xfc + u32 LE, 0xfd + u64 LE). It is unpacked in `room`, which is kept
/// from record to record: fresh memory costs more than the unpacking.
fn bundle_record<'a>(f: &'a [u8], room: &'a mut Vec<u8>) -> Result<&'a [u8], String> {
    let h = tx_hdr(f).ok_or("not a TX frame")?;
    // an ACTS / ACT record is never compressed: written as received
    if h.flags & F_LZ4 == 0 || f[4] == T_ACTS || f[4] == T_ACT {
        return Ok(f);
    }
    let p = &f[TX_HDR..];
    if p.len() < 4 {
        return Err("short LZ4 payload".into());
    }
    let unc = u32::from_le_bytes([p[0], p[1], p[2], p[3]]) as usize;
    if unc > MAX_FRAME {
        return Err(format!("LZ4 payload declares {unc} bytes"));
    }
    if room.len() < TX_HDR + unc {
        room.resize(TX_HDR + unc, 0);
    }
    let n = lz4_flex::block::decompress_into(&p[4..], &mut room[TX_HDR..TX_HDR + unc]).map_err(|e| format!("LZ4: {e}"))?;
    let d = &room[TX_HDR..TX_HDR + n];
    let (len, off) = match d.get(..2) {
        Some([1, n]) if *n <= 0xfa => (*n as u64, 2),
        Some([1, 0xfb]) => (d.get(2..4).map(|x| u16::from_le_bytes([x[0], x[1]]) as u64).ok_or("short varint")?, 4),
        Some([1, 0xfc]) => (d.get(2..6).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]) as u64).ok_or("short varint")?, 6),
        Some([1, 0xfd]) => (d.get(2..10).map(|x| u64::from_le_bytes(x.try_into().unwrap_or([0; 8]))).ok_or("short varint")?, 10),
        _ => return Err("LZ4 payload is not a single-bundle payload".into()),
    };
    if off as u64 + len != n as u64 {
        return Err("bundle length does not match the payload".into());
    }
    // the header goes right in front of the bundle, over the prefix
    let out = &mut room[off..TX_HDR + n];
    out[..TX_HDR].copy_from_slice(&f[..TX_HDR]);
    out[5] &= !F_LZ4;
    let n = (out.len() - 4) as u32;
    out[..4].copy_from_slice(&n.to_le_bytes());
    Ok(out)
}

#[cfg(test)]
fn as_bundle_record(f: &[u8]) -> Result<Vec<u8>, String> {
    bundle_record(f, &mut Vec::new()).map(<[u8]>::to_vec)
}

/// A control message (the JSON of a CTL frame), with the fields this client uses.
#[derive(Debug, Default)]
struct Ctl {
    t: String,
    v: Option<u64>,
    format: Option<String>,
    epoch: Option<u64>,
    label: Option<String>,
    head: Option<u64>,
    from: Option<u64>,
    to: Option<u64>,
    reason: Option<String>,
    error: Option<String>,
    retry_ms: Option<u64>,
    /// upstream: "down" | "up"
    state: Option<String>,
    at_ms: Option<u64>,
    down_ms: Option<u64>,
    after_seq: Option<u64>,
    /// hello / hb: the server's upstream (its own feed) state, 0 | 1
    upstream: Option<u64>,
    /// error: why (bad_filter)
    detail: Option<String>,
    /// v3 hello: the filter the server applies
    filter: Option<serde_json::Value>,
    /// hb: the last seq sent, or (filtered) scanned
    seq: Option<u64>,
    /// hello: the server signs this stream (`signed`)
    signed: Option<serde_json::Value>,
}

fn parse_ctl(json: &[u8]) -> Option<Ctl> {
    let v: serde_json::Value = serde_json::from_slice(json).ok()?;
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_string);
    let u = |k: &str| v.get(k).and_then(|x| x.as_u64());
    Some(Ctl {
        t: s("t")?, v: u("v"), format: s("format"), epoch: u("epoch"), label: s("label"), head: u("head"), from: u("from"), to: u("to"),
        reason: s("reason"), error: s("error"), retry_ms: u("retry_ms"), state: s("state"), at_ms: u("at_ms"), down_ms: u("down_ms"),
        after_seq: u("after_seq"), upstream: u("upstream"), detail: s("detail"), filter: v.get("filter").filter(|f| !f.is_null()).cloned(),
        seq: u("seq"), signed: v.get("signed").cloned(),
    })
}

/// `f`, again whenever the socket's short read timeout (POLL) ends it, until the
/// server was silent for SILENT. `idle` is called in between; when it says stop,
/// that is an `Interrupted` error.
fn patient<T>(idle: &mut dyn FnMut() -> bool, mut f: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let mut since: Option<Instant> = None;
    loop {
        match f() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut && e.raw_os_error().is_none() => {
                if since.get_or_insert_with(Instant::now).elapsed() + POLL > SILENT {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, format!("no data from the server for {} s", SILENT.as_secs())));
                }
                if !idle() {
                    return Err(io::ErrorKind::Interrupted.into());
                }
            }
            r => return r,
        }
    }
}

/// `read_exact` that keeps what it has when the socket's read timeout ends a read.
fn read_full<R: Read>(r: &mut R, mut b: &mut [u8], idle: &mut dyn FnMut() -> bool) -> io::Result<()> {
    while !b.is_empty() {
        let n = patient(idle, || r.read(b))?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        b = &mut b[n..];
    }
    Ok(())
}

/// Read one whole frame into `buf` (reused).
fn read_frame<R: Read>(r: &mut R, buf: &mut Vec<u8>) -> io::Result<()> {
    next_frame(r, buf, &mut || true)
}

/// `read_frame` from the server, calling `idle` while nothing comes.
fn next_frame<R: Read>(r: &mut R, buf: &mut Vec<u8>, idle: &mut dyn FnMut() -> bool) -> io::Result<()> {
    let mut l = [0u8; 4];
    read_full(r, &mut l, idle)?;
    let n = u32::from_le_bytes(l) as usize;
    if !(4..=MAX_FRAME).contains(&n) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("frame length {n} out of range")));
    }
    buf.clear();
    buf.extend_from_slice(&l);
    buf.resize(4 + n, 0);
    read_full(r, &mut buf[4..], idle)
}

/// A control frame of our own making, for live readers.
fn ctl_frame(j: &serde_json::Value) -> Vec<u8> {
    let j = j.to_string();
    let mut f = ((CTL_HDR - 4 + j.len()) as u32).to_le_bytes().to_vec();
    f.extend_from_slice(&[T_CTL, 0, 0, 0]);
    f.extend_from_slice(j.as_bytes());
    f
}

/// Whether a record's hash is that of its bundle.
fn intact(f: &[u8], h: &TxHdr) -> bool {
    bundle_record(f, &mut Vec::new()).is_ok_and(|b| peraction::keccak(&[&b[TX_HDR..]]) == h.hash)
}

// ------------------------------------------------------------- output + checkpoint

/// Where the stream stands: the server epoch and the last seq written.
#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
struct Pos {
    epoch: u64,
    seq: Option<u64>,
}

/// `YYYYMMDD/H` with H in 0..=23 (rejects anything that could leave `out`).
fn valid_hour(h: &str) -> bool {
    let Some((d, hh)) = h.split_once('/') else { return false };
    d.len() == 8
        && d.bytes().all(|b| b.is_ascii_digit())
        && (1..=2).contains(&hh.len())
        && hh.bytes().all(|b| b.is_ascii_digit())
        && hh.parse::<u8>().map(|x| x < 24).unwrap_or(false)
}

/// The hour file before `YYYYMMDD/H` (across a day boundary too).
fn prev_hour(h: &str) -> Option<String> {
    if !valid_hour(h) {
        return None;
    }
    let (d, hh) = h.split_once('/')?;
    let secs = hour_secs(d, hh)?.checked_sub(3600)?;
    Some(hour_of(secs * 1_000_000_000))
}

/// The hour file after `YYYYMMDD/H`.
fn next_hour(h: &str) -> Option<String> {
    let prev = prev_hour(h)?;
    let (pd, ph) = prev.split_once('/')?;
    // prev + 2 h: step back once to find the hour's unix time, then forward
    let base = hour_secs(pd, ph)?;
    Some(hour_of((base + 2 * 3600) * 1_000_000_000))
}

/// Unix seconds of `YYYYMMDD` + hour `hh` (UTC).
fn hour_secs(d: &str, hh: &str) -> Option<u64> {
    if d.len() != 8 {
        return None;
    }
    let (y, m, day): (i64, i64, i64) = (d[..4].parse().ok()?, d[4..6].parse().ok()?, d[6..].parse().ok()?);
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + hh.parse::<i64>().ok()? * 3600;
    (secs >= 0).then_some(secs as u64)
}

/// `YYYYMMDD/H` (UTC, hour not padded) for a unix ns time.
fn hour_of(ns: u64) -> String {
    let (y, m, d, h, _, _) = civil(ns / 1_000_000_000);
    format!("{y:04}{m:02}{d:02}/{h}")
}

/// Writes records to the hourly files and keeps the checkpoint
/// (`<out>/.firstlight.state`: `epoch seq hour offset`, then
/// `epoch2 seq2` for a second path) consistent with them: the checkpoint names the current file and the byte offset at which
/// every record up to `seq` is on disk. At start-up anything past that offset
/// (records written after the last checkpoint, or a frame cut short by a kill)
/// is truncated away; the server then re-sends those records on resume. With
/// one path and whole bundles (`tail`), records that are complete and follow on
/// from the checkpoint stay, and the position moves to the last one: the server
/// may no longer have them. A new
/// hour file is only ever written after a checkpoint naming it.
struct Sink {
    out: Option<PathBuf>,
    sub: &'static str,
    cur: String,
    file: Option<BufWriter<File>>,
    /// bytes in `cur` once everything buffered is flushed
    off: u64,
    /// the hour file the checkpoint named at start-up (`recover`)
    recovered_hour: String,
    /// and our bytes in it: the checkpoint keeps naming that file until this
    /// run writes one (the next restart reads the hashes in it back)
    recovered_off: u64,
    so: Option<BufWriter<Stdout>>,
    /// bytes written since the last flush
    waiting: usize,
    format: Format,
    /// keep whole records behind the checkpoint (see above); true = under a
    /// filter, where seqs may skip
    tail: Option<bool>,
}

/// Stdout, with the time (unix ms, 0 = none) since when a write has been
/// waiting for the program that reads it.
struct Stdout {
    out: File,
    since: Arc<AtomicU64>,
}

impl Stdout {
    /// A thread that says so when the reader has stopped: the client itself
    /// waits in that write.
    fn watched() -> io::Result<Stdout> {
        let since = Arc::new(AtomicU64::new(0));
        let s = since.clone();
        let _ = std::thread::Builder::new().name("stdout-watch".into()).spawn(move || {
            let mut told = 0;
            loop {
                std::thread::sleep(Duration::from_secs(1));
                let (now, at) = (now_ms(), s.load(Relaxed));
                if told != 0 && at != told {
                    log(&format!("the program reading --stdout goes on after {} s", now.saturating_sub(told) / 1000));
                    told = 0;
                }
                if at != 0 && at != told && now.saturating_sub(at) > 5_000 {
                    log("the program reading --stdout has not read for 5 s; the records wait for it, and the server hangs up if it takes long");
                    told = at;
                }
            }
        });
        // the descriptor itself: std's own stdout writes a binary record in
        // pieces, one up to its last newline byte and one for the rest
        let out = std::os::fd::AsFd::as_fd(&io::stdout()).try_clone_to_owned().map_err(|e| at_file(Path::new("stdout"), e))?;
        Ok(Stdout { out: File::from(out), since })
    }

    fn timed<T>(&mut self, f: impl FnOnce(&mut File) -> io::Result<T>) -> io::Result<T> {
        self.since.store(now_ms(), Relaxed);
        let r = f(&mut self.out);
        self.since.store(0, Relaxed);
        r.map_err(|e| at_file(Path::new("stdout"), e))
    }
}

impl Write for Stdout {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.timed(|o| o.write(b))
    }
    fn flush(&mut self) -> io::Result<()> {
        self.timed(|o| o.flush())
    }
}

/// The error with the file it is about.
fn at_file(path: &Path, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{}: {e}", path.display()))
}

/// The records of `file` from `off` on that are whole and follow on from seq
/// `last` (under a filter: rise): where they end, and the last one's seq.
fn whole_records(file: &Path, mut off: u64, mut last: Option<u64>, filtered: bool) -> io::Result<(u64, Option<u64>)> {
    use std::io::Seek;
    let mut f = File::open(file)?;
    f.seek(io::SeekFrom::Start(off))?;
    let (mut r, mut buf) = (BufReader::with_capacity(1 << 20, f), Vec::new());
    while read_frame(&mut r, &mut buf).is_ok() {
        let Some(h) = tx_hdr(&buf).filter(|_| buf[4] == T_TX) else { break };
        let follows = if filtered { last.is_none_or(|l| h.seq > l) } else { h.seq == last.map_or(0, |l| l + 1) };
        if !follows || !intact(&buf, &h) {
            break;
        }
        off += buf.len() as u64;
        last = Some(h.seq);
    }
    Ok((off, last))
}

/// Replace a small file so that a crash leaves the old or the new one, whole.
fn replace_file(path: &Path, text: &str) -> io::Result<()> {
    replace_file_as(path, text, 0o666).map_err(|e| at_file(path, e))
}

fn replace_file_as(path: &Path, text: &str, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let _ = fs::remove_file(&tmp);
    let mut t = OpenOptions::new().write(true).create(true).truncate(true).mode(mode).open(&tmp)?;
    t.write_all(text.as_bytes())?;
    t.sync_all()?;
    fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

fn die_io(what: &str, e: io::Error) -> ! {
    log(&format!("{what} failed: {e}; exiting"));
    leave(1, &format!("{what} failed: {e}"))
}

impl Sink {
    fn new(out: Option<PathBuf>, stdout: bool, format: Format) -> Self {
        let sub = match format {
            Format::Frames => "frames",
            Format::Bundles => "bundles",
            Format::Json => "json",
            Format::Msgpack => "msgpack",
        };
        Sink { out, sub, cur: String::new(), file: None, off: 0, recovered_hour: String::new(), recovered_off: 0, so: stdout.then(|| BufWriter::with_capacity(1 << 16, Stdout::watched().unwrap_or_else(|e| die_io("open", e)))), waiting: 0, format, tail: None }
    }

    fn state_path(&self) -> Option<PathBuf> {
        self.out.as_ref().map(|d| d.join(STATE_FILE))
    }

    /// Write one record. `before` is each path's position before this record
    /// (checkpointed if this record opens a new hour file).
    fn write(&mut self, hour: &str, rec: &[u8], before: &[Pos]) -> io::Result<()> {
        self.waiting += rec.len();
        if let Some(so) = self.so.as_mut() {
            return so.write_all(rec);
        }
        if self.out.is_none() {
            return Ok(());
        }
        if self.cur != hour || self.file.is_none() {
            if self.file.is_some() {
                self.checkpoint(before)?;
            }
            let Some((d, h)) = hour.split_once('/') else {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad hour"));
            };
            let Some(out) = self.out.as_ref() else { return Ok(()) };
            let dir = out.join(self.sub).join(d);
            fs::create_dir_all(&dir).map_err(|e| at_file(&dir, e))?;
            let f = OpenOptions::new().create(true).append(true).open(dir.join(h)).map_err(|e| at_file(&dir.join(h), e))?;
            // make the new file's directory entries durable before a
            // checkpoint names it
            File::open(&dir)?.sync_all()?;
            if let Some(p) = dir.parent() {
                File::open(p)?.sync_all()?;
            }
            self.off = f.metadata()?.len();
            self.file = Some(BufWriter::with_capacity(1 << 20, f));
            self.cur = hour.to_string();
            self.checkpoint(before)?;
        }
        if let Some(f) = self.file.as_mut() {
            if let Err(e) = f.write_all(rec) {
                return Err(self.at_cur(e));
            }
            self.off += rec.len() as u64;
        }
        Ok(())
    }

    /// The error with the hour file being written.
    fn at_cur(&self, e: io::Error) -> io::Error {
        at_file(&self.out.clone().unwrap_or_default().join(self.sub).join(&self.cur), e)
    }

    /// A control frame (gap / upstream) for `--stdout` readers; files on
    /// disk hold records only (their gaps go to `gaps.ndjson`).
    fn write_ctl(&mut self, f: &[u8]) -> io::Result<()> {
        match self.so.as_mut() {
            Some(so) => so.write_all(f),
            None => Ok(()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.waiting = 0;
        if let Some(Err(e)) = self.file.as_mut().map(|f| f.flush()) {
            return Err(self.at_cur(e));
        }
        if let Some(s) = self.so.as_mut() {
            s.flush()?;
        }
        Ok(())
    }

    /// Flush and fsync the data, then durably record every path's position
    /// with the current file and offset (the checkpoint never gets ahead of
    /// the data on disk, even across a machine crash).
    fn checkpoint(&mut self, pos: &[Pos]) -> io::Result<()> {
        self.flush()?;
        let Some(path) = self.state_path() else { return Ok(()) };
        if let Some(Err(e)) = self.file.as_ref().map(|f| f.get_ref().sync_data()) {
            return Err(self.at_cur(e));
        }
        let seq = |p: &Pos| p.seq.map(|s| s.to_string()).unwrap_or_else(|| "-".into());
        let (hour, off) = match (self.cur.as_str(), self.recovered_hour.as_str()) {
            ("", "") => ("-", 0),
            ("", h) => (h, self.recovered_off),
            (h, _) => (h, self.off),
        };
        let p0 = pos.first().copied().unwrap_or_default();
        let mut line = format!("{} {} {} {}", p0.epoch, seq(&p0), hour, off);
        for p in pos.iter().skip(1) {
            line.push_str(&format!(" {} {}", p.epoch, seq(p)));
        }
        line.push('\n');
        replace_file(&path, &line)
    }

    /// The format whose file the checkpoint's offset belongs to. Our own note
    /// says so; a client before 1.2.1 left none, and then it is the file of
    /// that hour written last (one client per directory, so the last writer
    /// also wrote the checkpoint).
    fn checkpoint_sub(&self, out: &Path, hour: &str) -> io::Result<&'static str> {
        match fs::read_to_string(out.join(FORMAT_FILE)) {
            Ok(s) => {
                if let Some(x) = SUBS.iter().find(|x| **x == s.trim()) {
                    return Ok(x);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let written = |sub: &str| fs::metadata(out.join(sub).join(hour)).and_then(|m| m.modified()).ok();
        // on a tie, our own
        let mut best = (written(self.sub), self.sub);
        for sub in SUBS {
            let at = written(sub);
            if at > best.0 {
                best = (at, sub);
            }
        }
        Ok(best.1)
    }

    /// Read the checkpoint and cut the named file back to its offset. The
    /// offset is into the file of the format that wrote it: after a switch of
    /// `--format` that file is cut, never ours, and the checkpoint then names
    /// no file until we write one. One
    /// position per path in the file (a one-path run writes one; a path the
    /// file does not name starts fresh).
    fn recover(&mut self) -> io::Result<Vec<Pos>> {
        let pos = self.recover_checkpoint()?;
        // only now: until here the checkpoint may name another format's file
        if let Some(note) = self.out.as_ref().map(|d| d.join(FORMAT_FILE)) {
            if fs::read_to_string(&note).ok().as_deref().map(str::trim) != Some(self.sub) {
                replace_file(&note, &format!("{}\n", self.sub))?;
            }
        }
        Ok(pos)
    }

    fn recover_checkpoint(&mut self) -> io::Result<Vec<Pos>> {
        let Some(path) = self.state_path() else { return Ok(vec![Pos::default()]) };
        // Only a missing checkpoint means "new client". Anything else that is
        // wrong with it must stop us: starting fresh would silently skip what
        // was published while we were away.
        let s = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![Pos::default()]),
            Err(e) => return Err(io::Error::new(e.kind(), format!("read {}: {e}", path.display()))),
        };
        let bad = || io::Error::new(io::ErrorKind::InvalidData,
            format!("checkpoint {} is malformed; delete it to start fresh (records published meanwhile are then skipped)", path.display()));
        let f: Vec<&str> = s.split_whitespace().collect();
        if f.len() != 4 && f.len() != 6 {
            return Err(bad());
        }
        let pos_at = |e: &str, q: &str| -> io::Result<Pos> {
            let epoch: u64 = e.parse().map_err(|_| bad())?;
            let seq = match q {
                "-" => None,
                x => Some(x.parse::<u64>().map_err(|_| bad())?),
            };
            Ok(Pos { epoch, seq })
        };
        let mut out_pos = vec![pos_at(f[0], f[1])?];
        if f.len() == 6 {
            out_pos.push(pos_at(f[4], f[5])?);
        }
        if f[2] != "-" && !valid_hour(f[2]) || f[3].parse::<u64>().is_err() {
            return Err(bad());
        }
        if let Some(h) = f.get(2).filter(|h| valid_hour(h)) {
            self.recovered_hour = h.to_string();
        }
        if let (Some(hour), Some(off), Some(out)) = (f.get(2).filter(|h| valid_hour(h)), f.get(3).and_then(|x| x.parse::<u64>().ok()), self.out.as_ref()) {
            if let Some((d, h)) = hour.split_once('/') {
                let sub = self.checkpoint_sub(out, hour)?;
                let file = out.join(sub).join(d).join(h);
                if let Ok(md) = fs::metadata(&file) {
                    if md.len() < off {
                        log(&format!("WARNING: {} is {} bytes shorter than the checkpoint says (edited or truncated outside this client)", file.display(), off - md.len()));
                    }
                    let mut keep = off;
                    if let Some(filtered) = self.tail.filter(|_| f.len() == 4 && sub == self.sub && md.len() > off) {
                        (keep, out_pos[0].seq) = whole_records(&file, off, out_pos[0].seq, filtered)?;
                        if let Some(q) = out_pos[0].seq.filter(|_| keep > off) {
                            log(&format!("recovered: kept {} bytes of whole records written after the last checkpoint to {}, up to seq {q}", keep - off, file.display()));
                        }
                    }
                    if md.len() > off {
                        let w = OpenOptions::new().write(true).open(&file)?;
                        w.set_len(keep)?;
                        w.sync_all()?;
                    }
                    if md.len() > keep {
                        log(&format!("recovered: cut {} bytes written after the last checkpoint from {}", md.len() - keep, file.display()));
                    }
                }
                if sub != self.sub {
                    log(&format!("the last run wrote {sub}, this one writes {}: same position, other files", self.sub));
                    let mut line = format!("{} {} - 0", f[0], f[1]);
                    if f.len() == 6 {
                        line.push_str(&format!(" {} {}", f[4], f[5]));
                    }
                    line.push('\n');
                    replace_file(&path, &line)?;
                }
                // (after a format switch: our own file of that hour, if any)
                self.recovered_off = fs::metadata(out.join(self.sub).join(d).join(h)).map(|m| m.len()).unwrap_or(0);
            }
        }
        Ok(out_pos)
    }

    /// The record keys (bundle hash, action index | WHOLE) already on disk,
    /// newest last (at most `max`): a restarting client must not write again a
    /// bundle whose second copy is still to come from the slower path, nor
    /// (per-action) an action of a bundle it had in part. Read back only as far
    /// as the server can send again: `since` = the records it received from
    /// then on (unix ns), in the checkpointed hour file and the hours either
    /// side; None (one path: the replay starts at the checkpoint) = the end of
    /// the checkpointed file.
    fn keys_on_disk(&self, max: usize, since: Option<u64>) -> Vec<Key> {
        use std::os::unix::fs::FileExt;
        let Some(out) = self.out.as_ref() else { return Vec::new() };
        let cur = if self.cur.is_empty() { &self.recovered_hour } else { &self.cur };
        if cur.is_empty() {
            return Vec::new();
        }
        // and the hour after it, in case the checkpoint named the older of
        // two files written around a boundary
        let before = since.and_then(|_| prev_hour(cur));
        let files = before.into_iter().chain([cur.clone()]).chain(next_hour(cur));
        let mut v = std::collections::VecDeque::new();
        let push = |k: Key, v: &mut std::collections::VecDeque<Key>| {
            v.push_back(k);
            if v.len() > max {
                v.pop_front();
            }
        };
        for hour in files {
            let Ok(f) = File::open(out.join(self.sub).join(&hour)) else { continue };
            let len = f.metadata().map(|m| m.len()).unwrap_or(0);
            let mut off = self.read_back_from(&f, len, since.unwrap_or(u64::MAX));
            if self.format == Format::Json {
                use std::io::{BufRead, Seek};
                let mut f = &f;
                if f.seek(io::SeekFrom::Start(off)).is_err() {
                    continue;
                }
                for line in BufReader::new(f).split(b'\n').map_while(Result::ok) {
                    if let Some(k) = peraction::key_of_output(&line, true) {
                        push(k, &mut v);
                    }
                }
                continue;
            }
            // one small positional read per record (an hour file can be
            // several GB; a buffered reader would refill on every skip)
            let mut b = [0u8; HEAD];
            while let Some((n, _)) = f.read_at(&mut b, off).ok().and_then(|n| self.head(&b[..n])).filter(|(n, _)| off + n <= len) {
                if self.format == Format::Msgpack {
                    let mut rec = vec![0u8; n as usize];
                    if let Some(k) = f.read_exact_at(&mut rec, off).ok().and_then(|_| peraction::key_of_output(&rec, false)) {
                        push(k, &mut v);
                    }
                } else {
                    let mut hash = [0u8; 32];
                    hash.copy_from_slice(&b[32..64]);
                    let idx = if b[4] == T_ACT { u16::from_le_bytes([b[6], b[7]]) as u32 } else { WHOLE };
                    push((hash, idx), &mut v);
                }
                off += n;
            }
        }
        v.into()
    }

    /// The length of the binary record that starts with `b` and the time the
    /// server received it (msgpack: 0 if that is not where we write it).
    fn head(&self, b: &[u8]) -> Option<(u64, u64)> {
        let l = [*b.first()?, *b.get(1)?, *b.get(2)?, *b.get(3)?];
        if self.format == Format::Msgpack {
            // (a map as `peraction` writes it)
            if !matches!(b.get(4), Some(0xde | 0x8b)) {
                return None;
            }
            let n = u32::from_be_bytes(l) as usize;
            const RX: &[u8] = b"\xa5rx_ns\xcf";
            let rx = b.windows(RX.len()).position(|w| w == RX).and_then(|at| b.get(at + RX.len()..at + RX.len() + 8));
            let rx = rx.map_or(0, |x| x.iter().fold(0, |a, b| a << 8 | *b as u64));
            return (1..=2 * MAX_FRAME).contains(&n).then_some((4 + n as u64, rx));
        }
        let n = u32::from_le_bytes(l) as usize;
        // a bundles-format record is up to MAX_FRAME of bundle plus its header
        let h = tx_hdr(b)?;
        (TX_HDR - 4..=MAX_FRAME + TX_HDR).contains(&n).then_some((4 + n as u64, h.rx_ns))
    }

    /// Where to start reading an hour file back: the start of a record near its
    /// end, and not after the first one received at `since`. (0 = read it all:
    /// a small file, or no such place was found.)
    fn read_back_from(&self, f: &File, len: u64, since: u64) -> u64 {
        let mut tail = SEED_TAIL;
        while tail < len {
            match self.record_after(f, len - tail, len) {
                Some((at, rx)) if rx <= since => return at,
                _ => tail *= 4,
            }
        }
        0
    }

    /// The first record that starts at `from` or after it.
    fn record_after(&self, f: &File, from: u64, len: u64) -> Option<(u64, u64)> {
        use std::io::{BufRead, Seek};
        use std::os::unix::fs::FileExt;
        if self.format == Format::Json {
            let mut r = BufReader::new(f);
            r.seek(io::SeekFrom::Start(from)).ok()?;
            let mut line = Vec::new();
            let skipped = r.read_until(b'\n', &mut line).ok()?;
            line.clear();
            r.read_until(b'\n', &mut line).ok()?;
            let j: serde_json::Value = serde_json::from_slice(&line).ok()?;
            return Some((from + skipped as u64, j["rx_ns"].as_u64()?));
        }
        // Binary records carry no mark: one starts where a plausible head is
        // followed by many more, each where the one before it ends.
        let real = |b: &[u8]| self.head(b).filter(|(_, rx)| (1_600_000_000_000_000_000..4_000_000_000_000_000_000).contains(rx));
        let mut w = vec![0u8; (len - from).min(8 << 20) as usize];
        f.read_exact_at(&mut w, from).ok()?;
        (0..w.len()).find_map(|i| {
            let (n, rx) = real(&w[i..w.len().min(i + HEAD)])?;
            let (at, mut b) = (from + i as u64, [0u8; HEAD]);
            let mut next = at + n;
            for _ in 0..64 {
                if next == len {
                    break;
                }
                let got = f.read_at(&mut b, next).ok()?;
                next += real(&b[..got])?.0;
            }
            Some((at, rx))
        })
    }
}

// ------------------------------------------------------------- local socket fan-out

/// `--unix PATH`: each connected consumer gets every record. Best effort: a
/// consumer whose queue fills (it stopped reading) is dropped; the files on
/// disk are the durable copy.
type Subscribers = Arc<Mutex<Vec<SyncSender<Arc<[u8]>>>>>;

#[derive(Clone, Default)]
struct Fanout {
    subs: Subscribers,
}

impl Fanout {
    fn listen(path: &PathBuf) -> io::Result<Fanout> {
        use std::os::unix::fs::FileTypeExt;
        use std::os::unix::net::{UnixListener, UnixStream};
        // only a socket nobody serves any more (a killed client's) is ours to remove
        if let Ok(md) = fs::symlink_metadata(path) {
            if !md.file_type().is_socket() {
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, "it exists and is not a socket"));
            }
            match UnixStream::connect(path) {
                Ok(_) => return Err(io::Error::new(io::ErrorKind::AddrInUse, "another program is serving it")),
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => fs::remove_file(path)?,
                Err(e) => return Err(e),
            }
        }
        let l = UnixListener::bind(path)?;
        let f = Fanout::default();
        let subs = f.subs.clone();
        std::thread::Builder::new().name("unix-accept".into()).spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { continue };
                let (tx, rx) = sync_channel::<Arc<[u8]>>(4096);
                if let Ok(mut g) = subs.lock() {
                    g.push(tx);
                }
                let _ = std::thread::Builder::new().name("unix-consumer".into()).spawn(move || {
                    while let Ok(r) = rx.recv() {
                        if s.write_all(&r).is_err() {
                            return;
                        }
                    }
                });
            }
        })?;
        Ok(f)
    }

    fn send(&self, rec: &[u8]) {
        let Ok(mut g) = self.subs.lock() else { return };
        if g.is_empty() {
            return;
        }
        let r: Arc<[u8]> = Arc::from(rec);
        g.retain(|tx| match tx.try_send(r.clone()) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) => {
                log("local consumer fell behind; dropped");
                false
            }
            Err(TrySendError::Disconnected(_)) => false,
        });
    }
}

// ------------------------------------------------------------- stats

#[derive(Default)]
struct Stats {
    /// records delivered (first copies) in this interval
    records: u64,
    bytes: u64,
    gaps: u64,
    missing: u64,
    dups: u64,
    reconnects: u64,
    /// server receive -> here, µs (two clocks), first copies
    lags: Vec<u64>,
    /// server send -> here, µs (two clocks), first copies
    wire: Vec<u64>,
    /// two paths: first copy here minus the EARLIER of the two servers'
    /// receive times (both clocks), µs: the latency from the earliest server
    /// sighting over the paths this client reads
    first_lag: Vec<u64>,
    /// two paths: path 2's server receive time minus path 1's, µs (signed;
    /// the two clocks' offset is in it)
    rx_delta: Vec<i64>,
    /// two paths: bundles seen on one path only (in PAIR_WAIT)
    single: u64,
    /// per-action, cumulative: signers verified, signatures that do not
    /// recover, records without the signed bytes (not verifiable); and this interval's
    /// verification time per record, µs
    verified: u64,
    bad_sig: u64,
    unverifiable: u64,
    /// ordinary actions of huge bundles
    not_checked: u64,
    verify_us: Vec<u64>,
    /// per-action: record verified and written (this client's clock) minus
    /// the server's rx_ns, µs: what a consumer can act on, verification included
    ready: Vec<u64>,
    since: Option<Instant>,
}

fn now_ns() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0)
}

fn now_ms() -> u64 {
    now_ns() / 1_000_000
}

/// (y, m, d, H, M, S) from unix seconds (UTC), civil-from-days (H. Hinnant).
fn civil(secs: u64) -> (i64, i64, i64, u64, u64, u64) {
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d, sod / 3600, sod / 60 % 60, sod % 60)
}

fn utc(secs: u64) -> String {
    let (y, m, d, hh, mm, ss) = civil(secs);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

fn log(msg: &str) {
    // a closed log must not end the client
    let _ = writeln!(io::stderr(), "{} {msg}", utc(now_ms() / 1000));
}

fn pct(v: &mut [u64], p: f64) -> Option<u64> {
    if v.is_empty() {
        return None;
    }
    v.sort_unstable();
    Some(v[((v.len() as f64 - 1.0) * p).round() as usize])
}

// ------------------------------------------------------------- reconnect policy

/// How a session ended.
#[derive(Debug, PartialEq, Eq)]
enum End {
    /// reconnect after backoff
    Retry(String),
    /// the server shed us for falling behind; it may name a floor
    Shed(Option<u64>),
    /// refused (bad key, wrong version, bad request); the server may name a floor
    Refused(String, Option<u64>),
    /// no place on the server now (transient), in its own words if it gave
    /// any: retry soon, backing off
    Busy(Option<u64>, String),
    /// the server is on its way down or up; it names a short wait
    Restarting(Option<u64>),
    /// a filter this server never took: exit (status 2), a retry cannot help
    BadFilter(String),
    /// --max-secs reached
    Done,
    /// another client took over this key: exit (status 3), do not fight it
    Replaced,
}

impl End {
    /// What the log says before `retrying in N ms`.
    fn why(&self) -> String {
        match self {
            End::Retry(why) => format!("disconnected: {why}"),
            End::Shed(_) => "shed by the server for falling behind".into(),
            End::Refused(why, _) | End::BadFilter(why) => why.clone(),
            End::Busy(_, why) => format!("server busy ({why})"),
            End::Restarting(_) => "the server is restarting".into(),
            End::Done | End::Replaced => String::new(),
        }
    }
}

/// A hard refusal (bad key, wrong version) waits at least this long.
const REFUSED_FLOOR: Duration = Duration::from_secs(60);

/// The wait before the next connection attempt (there is always a floor,
/// and repeated failures back off exponentially, an ordinary one to 5 s: the
/// server keeps a returning client's records for about a minute). Every wait
/// gets full jitter (x0.5..x1.5) so clients dropped together (a server
/// restart) do not come back as a herd; `busy` (the session limit) retries
/// from the server's floor with a capped backoff instead of a flat minute,
/// because the resume ring holds only ~60 s.
struct Backoff {
    next: Duration,
    /// uniform in [0, 1)
    rand: Box<dyn FnMut() -> f64>,
}

impl Default for Backoff {
    fn default() -> Self {
        let rng = ring::rand::SystemRandom::new();
        Backoff::with_rand(Box::new(move || {
            let mut b = [0u8; 4];
            match ring::rand::SecureRandom::fill(&rng, &mut b) {
                Ok(()) => u32::from_le_bytes(b) as f64 / (u32::MAX as f64 + 1.0),
                Err(_) => 0.5,
            }
        }))
    }
}

impl Backoff {
    fn with_rand(rand: Box<dyn FnMut() -> f64>) -> Self {
        Backoff { next: RETRY_FLOOR, rand }
    }

    /// `lasted` = how long the session that just ended was up, `delivered` =
    /// whether it brought records.
    fn wait(&mut self, end: &End, lasted: Duration, delivered: bool) -> Duration {
        let worked = delivered && lasted > WORKED && matches!(end, End::Retry(_) | End::Restarting(_));
        if worked || lasted > Duration::from_secs(60) {
            self.next = RETRY_FLOOR;
        }
        let server_floor = |ms: &Option<u64>| Duration::from_millis(ms.unwrap_or(0));
        // (base, floor): the jittered base never goes under the floor
        let (base, floor) = match end {
            End::Retry(_) => (self.next.min(RETRY_EACH), RETRY_FLOOR),
            End::Restarting(ms) => (self.next.min(RETRY_EACH).max(server_floor(ms)), server_floor(ms).max(RETRY_FLOOR)),
            // a shed client is slow for this stream: coming straight back only
            // repeats the shed, so it backs off like any failure, from the
            // server's floor
            End::Shed(ms) | End::Busy(ms, _) => (self.next.max(server_floor(ms)).min(RETRY_MAX), server_floor(ms).max(RETRY_FLOOR)),
            End::Refused(_, ms) => (server_floor(ms).max(REFUSED_FLOOR), server_floor(ms).max(REFUSED_FLOOR)),
            End::Done | End::Replaced | End::BadFilter(_) => return Duration::ZERO,
        };
        self.next = (self.next * 2).min(RETRY_MAX);
        let j = 0.5 + (self.rand)().clamp(0.0, 1.0);
        base.mul_f64(j).max(floor)
    }
}

// ------------------------------------------------------------- session

/// Positions per path, shared between the merger (which advances them as it
/// handles records) and each path's transport (which resumes from them).
type Shared = Arc<Mutex<Vec<Pos>>>;

fn shared_get(s: &Shared, path: usize) -> Pos {
    s.lock().map(|g| g.get(path).copied().unwrap_or_default()).unwrap_or_default()
}

/// What a path's transport hands the merger.
enum Ev<'a> {
    /// a session is up (hello checked)
    Hello { path: usize, epoch: u64, head: Option<u64>, upstream: Option<u64> },
    /// one whole frame (TX or CTL); `more` = further bytes are already buffered
    Frame { path: usize, frame: &'a mut Vec<u8>, recv_ns: u64, more: bool },
    /// nothing came for a moment: the status may be due
    Idle,
}

/// `Ev` with an owned frame, sent from a path thread (two paths, or signer checks).
enum OwnedEv {
    Hello { path: usize, epoch: u64, head: Option<u64>, upstream: Option<u64> },
    Frame { path: usize, frame: Vec<u8>, recv_ns: u64 },
    /// per-action records; `Checked` once the pool has seen them
    Acts { path: usize, run: Run, checked: Option<Checked> },
    End { path: usize, end: End },
}

/// Per-action records of one bundle that came together: the frames back to
/// back, and when each of them was whole here. They go through the threads as
/// one, since handing over costs about as much as checking a signer.
#[derive(Default)]
struct Run {
    frames: Vec<u8>,
    recv: Vec<u64>,
    /// of a huge bundle (`Huge`): only its multi-signature actions are checked
    huge: bool,
}

impl Run {
    fn push(&mut self, frame: &[u8], recv_ns: u64) {
        self.frames.extend_from_slice(frame);
        self.recv.push(recv_ns);
    }

    fn each(&self) -> impl Iterator<Item = (&[u8], u64)> {
        let mut b = &self.frames[..];
        self.recv.iter().map(move |t| {
            let (f, rest) = b.split_at(frame_len(b));
            b = rest;
            (f, *t)
        })
    }
}

/// A bundle whose records take more than this is huge, if the filter passes most
/// of it. Checking its ordinary actions too (often over a thousand) would hold up
/// every bundle behind it, so they go out as `not_checked`, except with
/// `--verify strict`. A client that does not ask for readable fields gets a bundle
/// whole when its records take more than this and more than the bundle itself, which
/// a part of it hardly ever does. So what such a client can check is checked here as well.
const HUGE: usize = 256 << 10;
/// The longest that a bundle's records wait here for the rest of it, counted from its
/// first one and looked at as each comes; if none does, `POLL` ends the wait.
const HOLD_NS: u64 = 50_000_000;

/// Sorts the bundles of one connection into huge ones and the rest. The
/// records of one that looks huge wait until it is clear: until there are `HUGE`
/// bytes, or its last one, or `HOLD_NS`. The server sends them in one go.
#[derive(Default)]
struct Sizer {
    seq: Option<u64>,
    since: u64,
    bytes: usize,
    count: usize,
    huge: bool,
}

/// What `Sizer` says of a record.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Size {
    Fits,
    /// not known yet: hold it
    Maybe,
    /// this one and those held before it
    Huge,
}

impl Sizer {
    fn add(&mut self, a: &peraction::Act<'_>, len: usize, recv_ns: u64) -> Size {
        if self.seq != Some(a.seq) {
            *self = Sizer { seq: Some(a.seq), since: recv_ns, ..Default::default() };
        }
        self.bytes += len;
        self.count += 1;
        let (so_far, total) = (a.index as usize + 1, a.total as usize);
        let most = self.count * 4 >= so_far * 3;
        self.huge |= self.bytes > HUGE && most;
        match () {
            _ if self.huge => Size::Huge,
            // what it comes to if the rest is like the part so far
            _ if !a.last() && most && self.bytes / so_far * total > HUGE && recv_ns.saturating_sub(self.since) < HOLD_NS => Size::Maybe,
            _ => Size::Fits,
        }
    }
}

/// The length of the whole frame `b` begins with.
fn frame_len(b: &[u8]) -> usize {
    b.get(..4).map_or(0, |l| u32::from_le_bytes([l[0], l[1], l[2], l[3]]) as usize + 4).min(b.len())
}

/// A run as the pool hands it back.
struct Checked {
    run: Run,
    each: Vec<One>,
    /// `--format json` / `msgpack`: the output records, back to back
    /// (`--verify after`: the check records)
    out: Vec<u8>,
}

/// One record of a checked run.
struct One {
    vf: peraction::Verify,
    /// the signer check alone, µs
    us: u64,
    /// where its output record ends in `out`
    end: usize,
}

/// `--verify async|strict|after`: in what order a path's checked per-action
/// records go on to the merger.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum VerifyOrder {
    /// each record as soon as its own signer is checked (the default since
    /// 1.1): a bundle's records can come out of `idx` order; every record
    /// carries `seq`, `idx`, `n` and `last` to re-order by. A bundle's `last`
    /// record is always its final one, and bundles never interleave.
    Async,
    /// stream order: each record waits for the one before it
    Strict,
    /// each record at once, marked `pending`; what the check said follows in a
    /// record of its own
    After,
}

/// `--per-action`: signer recovery (and the json / msgpack rendering) on
/// worker threads, so a bundle's records (often dozens) are
/// checked in parallel instead of one after another on the reading path. Each
/// path thread hands every event to the merger and every run of ACT records to
/// the pool; the path's emitter lets events go in stream order, except
/// that with `--verify async` a bundle's records go as soon as they are
/// checked, so the first one does not wait for a slower neighbour.
struct VerifyJob {
    /// the emitter's id for this run's event
    id: u64,
    path: usize,
    run: Run,
    done: SyncSender<(usize, EmitMsg)>,
}

/// What a path's emitter receives: the reader's events in stream order, and
/// the pool's results in completion order.
enum EmitMsg {
    /// `pooled`: a run whose result comes as `Done(id, ..)`: its bundle's seq
    /// and whether it holds the bundle's last record
    Ev { id: u64, ev: OwnedEv, pooled: Option<(u64, bool)> },
    Done(u64, Checked),
}

/// How the pool renders what it checked.
#[derive(Clone, Copy)]
struct Render {
    format: Format,
    json_direct: bool,
    /// two paths: records name theirs
    two: bool,
    order: VerifyOrder,
}

#[derive(Default)]
struct Jobs {
    /// (waiting, no more will come)
    q: Mutex<(std::collections::VecDeque<VerifyJob>, bool)>,
    more: Condvar,
    room: Condvar,
}

impl Jobs {
    fn lock(&self) -> std::sync::MutexGuard<'_, (std::collections::VecDeque<VerifyJob>, bool)> {
        self.q.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn next(&self) -> Option<VerifyJob> {
        let mut g = self.lock();
        loop {
            if let Some(j) = g.0.pop_front() {
                drop(g);
                self.room.notify_one();
                return Some(j);
            }
            if g.1 {
                return None;
            }
            g = self.more.wait(g).unwrap_or_else(|e| e.into_inner());
        }
    }
}

struct VerifyPool {
    jobs: Arc<Jobs>,
    how: Render,
}

impl VerifyPool {
    fn start(threads: usize, how: Render) -> VerifyPool {
        let jobs = Arc::new(Jobs::default());
        for i in 0..threads.max(1) {
            let jobs = jobs.clone();
            let spawned = std::thread::Builder::new().name(format!("verify{i}")).spawn(move || {
                while let Some(j) = jobs.next() {
                    let _ = j.done.send((j.path, EmitMsg::Done(j.id, check(j.run, j.path, how))));
                }
            });
            // (one is enough to go on; with none every record would wait forever)
            if let Err(e) = spawned {
                if i == 0 {
                    die_io("start a signer-check thread", e);
                }
                log(&format!("only {i} signer-check thread(s): {e}"));
                break;
            }
        }
        VerifyPool { jobs, how }
    }

    /// Queue one run, waiting for room; its result goes to `done` as
    /// `EmitMsg::Done(id, ..)`.
    fn submit(&self, id: u64, path: usize, run: Run, done: &SyncSender<(usize, EmitMsg)>) {
        let mut g = self.jobs.lock();
        while g.0.len() >= VERIFY_QUEUE {
            g = self.jobs.room.wait(g).unwrap_or_else(|e| e.into_inner());
        }
        g.0.push_back(VerifyJob { id, path, run, done: done.clone() });
        drop(g);
        self.jobs.more.notify_one();
    }

    /// The same for the merger, which must never wait for the pool (the pool
    /// waits for it): the run comes back when there is no room.
    fn try_submit(&self, path: usize, run: Run, done: &SyncSender<(usize, EmitMsg)>) -> Option<Run> {
        let mut g = self.jobs.lock();
        if g.0.len() >= VERIFY_QUEUE {
            return Some(run);
        }
        g.0.push_back(VerifyJob { id: 0, path, run, done: done.clone() });
        drop(g);
        self.jobs.more.notify_one();
        None
    }
}

impl Drop for VerifyPool {
    fn drop(&mut self) {
        self.jobs.lock().1 = true;
        self.jobs.more.notify_all();
    }
}

/// One ACT record's JSON line, appended to `buf`: `direct` writes it straight in,
/// otherwise (`FIRSTLIGHT_JSON_DIRECT=0`) the value-tree writer. Same bytes.
fn render_json(buf: &mut Vec<u8>, direct: bool, a: &peraction::Act<'_>, vf: &peraction::Verify, ms: Option<&MultiSig>, recv_ns: u64, tag: Option<usize>) {
    if direct {
        peraction::json_line_into(buf, a, vf, ms, recv_ns, tag);
    } else {
        buf.extend_from_slice(&peraction::json_line(a, vf, ms, recv_ns, tag));
    }
}

/// Check the signers of a run and render its records (json / msgpack).
fn check(run: Run, path: usize, how: Render) -> Checked {
    let tag = how.two.then_some(path);
    let room = if how.order == VerifyOrder::After { 256 * run.recv.len() } else { run.each().filter_map(|(f, _)| peraction::Act::parse(f)).map(|a| peraction::json_line_room(&a)).sum() };
    let (mut each, mut out) = (Vec::with_capacity(run.recv.len()), Vec::with_capacity(room));
    for (f, recv_ns) in run.each() {
        let (mut vf, mut us) = (peraction::Verify::Off, 0);
        if let Some(a) = peraction::Act::parse(f) {
            let t0 = Instant::now();
            let ms;
            (vf, ms) = if run.huge && a.signed() { (peraction::Verify::NotChecked, None) } else { multisig::verify(&a) };
            let ms = ms.as_ref();
            us = t0.elapsed().as_micros() as u64;
            match (how.format, how.order) {
                (f @ (Format::Json | Format::Msgpack), VerifyOrder::After) => peraction::check_record_into(&mut out, &a, &vf, ms, tag, f == Format::Json),
                (Format::Json, _) => render_json(&mut out, how.json_direct, &a, &vf, ms, recv_ns, tag),
                (Format::Msgpack, _) => peraction::msgpack_record_into(&mut out, &a, &vf, ms, recv_ns, tag),
                _ => {}
            }
        }
        each.push(One { vf, us, end: out.len() });
    }
    Checked { run, each, out }
}

/// One event waiting in a path's emitter.
struct Slot {
    id: u64,
    ev: OwnedEv,
    /// a run on the pool: (seq, holds the last record), its result keyed by `id`
    act: Option<(u64, bool)>,
}

/// The emitter's queue: events in stream order, results by id.
#[derive(Default)]
struct Emitter {
    q: std::collections::VecDeque<Slot>,
    done: std::collections::HashMap<u64, Checked>,
}

impl Emitter {
    fn take(&mut self, msg: EmitMsg) {
        match msg {
            EmitMsg::Ev { id, ev, pooled } => self.q.push_back(Slot { id, ev, act: pooled }),
            EmitMsg::Done(id, c) => {
                self.done.insert(id, c);
            }
        }
    }

    /// The events that can go on now, in the order they go.
    fn release(&mut self, order: VerifyOrder, out: &mut Vec<OwnedEv>) {
        loop {
            let Some(f) = self.q.front() else { return };
            let Some((seq, _)) = f.act else {
                let s = self.q.pop_front().unwrap_or_else(|| unreachable!());
                out.push(s.ev);
                continue;
            };
            if order == VerifyOrder::Strict {
                match self.done.remove(&f.id) {
                    Some(c) => {
                        let s = self.q.pop_front().unwrap_or_else(|| unreachable!());
                        out.push(attach(s.ev, c));
                        continue;
                    }
                    None => return,
                }
            }
            // async: the head bundle's checked records go now, its last one
            // only once it is the bundle's only record left here
            let mut end = self.q.iter().position(|s| s.act.map(|a| a.0) != Some(seq)).unwrap_or(self.q.len());
            let mut i = 0;
            while i < end {
                let s = &self.q[i];
                let last = s.act.is_some_and(|a| a.1);
                if !(last && end > 1) && self.done.contains_key(&s.id) {
                    let s = self.q.remove(i).unwrap_or_else(|| unreachable!());
                    let c = self.done.remove(&s.id).unwrap_or_else(|| unreachable!());
                    out.push(attach(s.ev, c));
                    end -= 1;
                    // a last record skipped while others were left may go now
                    i = 0;
                } else {
                    i += 1;
                }
            }
            if end > 0 {
                // still waiting on this bundle (later bundles wait behind it)
                return;
            }
        }
    }
}

fn attach(mut ev: OwnedEv, mut c: Checked) -> OwnedEv {
    if let OwnedEv::Acts { run, checked, .. } = &mut ev {
        *run = std::mem::take(&mut c.run);
        *checked = Some(c);
    }
    ev
}

/// The most records of one run: few where each has a signer to check, so that
/// the pool's threads share a bundle evenly; more for the runs of a huge one.
const RUN_CHECK: usize = 4;
const RUN_PLAIN: usize = 32;
/// `--verify after`: checks wait for the end of a bundle, or for this many
/// records, or this long once nothing more comes.
const AFTER_MOST: usize = 1024;
const AFTER_WAIT: Duration = Duration::from_secs(1);
/// ... and its bytes.
const RUN_BYTES: usize = 64 << 10;

/// Runs a path may have between reading and the merger while their signers
/// are checked (bounded so back-pressure still reaches the socket, as the
/// merger's 16-frame channel does)
const VERIFY_QUEUE: usize = 512;

/// Default verify workers: one per CPU but one (the reader, emitter and
/// merger need one), 1..=8; `--verify-threads N` sets it.
fn verify_threads() -> usize {
    std::thread::available_parallelism().map_or(2, |n| n.get().saturating_sub(1)).clamp(1, 8)
}

/// The merger's answer to an event (single path: whether to go on).
enum Flow {
    Go,
    Stop(End),
}

/// One session on path `path`: connect, authenticate (resuming from the
/// shared position), check the hello, then hand every frame to `on` until
/// the stream ends. Never writes output itself.
fn transport(o: &Opts, path: usize, tls: &Arc<rustls::ClientConfig>, shared: &Shared, on: &mut dyn FnMut(Ev<'_>) -> Flow) -> End {
    let p = &o.paths[path];
    let sock = {
        let mut idle = || matches!(on(Ev::Idle), Flow::Go);
        match dial(&p.server, &mut idle) {
            Some(Ok(s)) => s,
            Some(Err(why)) => return End::Retry(why),
            None => return End::Done,
        }
    };
    let _ = sock.set_nodelay(true);
    let _ = sock.set_read_timeout(Some(POLL));
    let _ = sock.set_write_timeout(Some(Duration::from_secs(10)));
    let name = match sni_for(p) {
        Ok(n) => n,
        Err(e) => return End::Refused(format!("tls name: {e}"), None),
    };
    let conn = match rustls::ClientConnection::new(tls.clone(), name) {
        Ok(c) => c,
        Err(e) => return End::Retry(format!("tls: {e}")),
    };
    let mut tls_stream = rustls::StreamOwned::new(conn, Sock::new(sock));
    // epoch 0 = a new client (no checkpoint): ask for live records only.
    // Otherwise resume after `seq`, or from seq 0 of the epoch if we hold none.
    let pos = shared_get(shared, path);
    let resume = (pos.epoch != 0).then(|| serde_json::json!({"epoch": pos.epoch, "seq": pos.seq}));
    let v = proto_for(o.filter.as_ref());
    let instance = o.instance.get();
    let mut auth = serde_json::json!({
        "v": v, "key": p.key, "resume": resume,
        "client": format!("firstlight/{VERSION}"),
        "instance": instance,
    });
    // a server that does not sign ignores this
    let mut nonce = [0u8; 32];
    if ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce).is_err() {
        return End::Retry("no randomness".into());
    }
    auth["signed"] = serde_json::json!({"v": signed::V, "nonce": hex(&nonce)});
    if let Some(f) = &o.filter {
        auth["filter"] = f.clone();
    }
    if o.decoded {
        // a server that cannot do it ignores this
        auth["decoded"] = serde_json::json!(true);
    }
    let mut a = serde_json::to_vec(&auth).unwrap_or_default();
    if a.len() >= MAX_AUTH && o.decoded {
        auth.as_object_mut().and_then(|a| a.remove("decoded"));
        a = serde_json::to_vec(&auth).unwrap_or_default();
    }
    if a.len() >= MAX_AUTH && o.sign_roots.is_empty() {
        // a very long filter that only just fits
        auth.as_object_mut().and_then(|a| a.remove("signed"));
        a = serde_json::to_vec(&auth).unwrap_or_default();
    }
    a.push(b'\n');
    let shaken = patient(&mut || matches!(on(Ev::Idle), Flow::Go), || {
        if tls_stream.conn.is_handshaking() {
            tls_stream.conn.complete_io(&mut tls_stream.sock)?;
        }
        Ok(())
    });
    if let Err(e) = shaken.and_then(|_| tls_stream.write_all(&a)).and_then(|_| tls_stream.flush()) {
        // a certificate the CA check refuses says how to fix it
        let hint = if p.fingerprints.is_empty() && e.to_string().contains("invalid peer certificate") {
            " (the server certificate is not valid for this host under the trusted CAs; for a self-signed server certificate use --fingerprint)"
        } else if e.to_string().contains("InvalidContentType") {
            return End::Retry(format!("{} does not speak TLS; check the port", p.server));
        } else {
            ""
        };
        return match ended(&e, "tls/auth write") {
            End::Retry(why) => End::Retry(why + hint),
            end => end,
        };
    }
    let mut r = BufReader::with_capacity(1 << 20, tls_stream);
    let mut buf: Vec<u8> = Vec::with_capacity(1 << 20);
    // A v1 server answers a v2 auth with a JSON line, `{"t":...`.
    // Those 4 bytes read as a v2 length are ~578 MB, over MAX_FRAME, so the
    // check cannot fire on a real v2 frame (a single `{` can: it is just a
    // length byte of 123).
    match patient(&mut || matches!(on(Ev::Idle), Flow::Go), || r.fill_buf_peek()) {
        Ok(pk) if looks_like_v1(&pk) => return End::Refused("server speaks protocol v1 (JSON lines); this client needs v2".into(), None),
        Ok(_) => {}
        Err(e) => return ended(&e, "hello read"),
    }
    if let Err(e) = next_frame(&mut r, &mut buf, &mut || matches!(on(Ev::Idle), Flow::Go)) {
        return ended(&e, "hello read");
    }
    let hello = match (buf.get(4), buf.get(CTL_HDR..).and_then(parse_ctl)) {
        (Some(&T_CTL), Some(c)) => c,
        _ => return End::Retry("first frame is not a hello".into()),
    };
    if hello.t == "error" {
        let err = hello.error.clone().unwrap_or_else(|| "?".into());
        let detail = hello.detail.as_deref().map(|d| format!(" ({d})")).unwrap_or_default();
        return match err.as_str() {
            "replaced" if !o.worked[path].load(Relaxed) && o.instance.try_another(&instance) => {
                End::Retry("another client took this one's place while it was not running; trying once more as a new one".into())
            }
            "replaced" => End::Replaced,
            "busy" => busy(&hello),
            // (with a long wait it is about something the server does not offer)
            "unavailable" if hello.retry_ms.is_some_and(|ms| ms < 30_000) => End::Restarting(hello.retry_ms),
            "bad_version" if v == PROTO_FILTER => End::Refused(
                "server does not support filters (protocol v3): upgrade the server or run without --assets/--kinds".into(),
                hello.retry_ms,
            ),
            "bad_version" if v == PROTO_ACTIONS => End::Refused(
                "server does not support per-action records (protocol v4): upgrade the server or run without --actions / --per-action".into(),
                hello.retry_ms,
            ),
            "bad_filter" => {
                let why = if v == PROTO_ACTIONS && detail.contains("needs assets") {
                    format!("the filter is too wide for --actions / --per-action: add --assets, or leave at least one kind out of --kinds{detail}")
                } else if o.per_action && detail.contains("per_action") {
                    format!("server does not offer one record per action{detail}: upgrade the server, or use --actions")
                } else {
                    format!("server refused: {err}{detail}")
                };
                // it never took this filter, and no other server did: a mistake,
                // not a server that was rolled back
                o.no_filter[path].store(true, Relaxed);
                let all = o.no_filter.iter().take(o.paths.len()).all(|x| x.load(Relaxed));
                if all && !o.filter_known.load(Relaxed) {
                    End::BadFilter(why)
                } else {
                    End::Refused(why, hello.retry_ms)
                }
            }
            _ => End::Refused(format!("server refused: {err}{detail}"), hello.retry_ms),
        };
    }
    if hello.t != "hello" || hello.v != Some(v as u64) || hello.format.as_deref() != Some(FORMAT) {
        return End::Refused(format!("unsupported server hello (t={} v={:?} format={:?})", hello.t, hello.v, hello.format), None);
    }
    if o.filter.is_some() && !hello.filter.as_ref().is_some_and(|f| f.is_object()) {
        // a v3 server always echoes the filter it applies; without it we
        // cannot know the stream is the one we asked for
        return End::Refused("server did not confirm the filter".into(), None);
    }
    let want_mode = o.filter.as_ref().map(|f| f["mode"].clone()).unwrap_or_default();
    if v == PROTO_ACTIONS && hello.filter.as_ref().map(|f| &f["mode"]) != Some(&want_mode) {
        // per-action records were asked for; never accept a different stream silently
        return End::Refused("server did not confirm per-action mode".into(), None);
    }
    o.worked[path].store(true, Relaxed);
    o.filter_worked();
    let epoch = hello.epoch.unwrap_or(0);
    let tag = if o.paths.len() > 1 { format!("[path {}] ", path + 1) } else { String::new() };
    // a signed stream proves itself before anything of it is used
    let (mut proof, mut unread) = (None, false);
    match hello.signed.as_ref().and_then(signed::id_of) {
        Some(id) => {
            let conn = match r.get_ref().conn.export_keying_material([0u8; 32], signed::TLS_LABEL, None) {
                Ok(c) => c,
                Err(e) => return End::Retry(format!("tls: {e}")),
            };
            let mut c = signed::Checker::new(&o.sign_roots, &nonce, &conn, id);
            let (at, now) = (Duration::ZERO, now_ns() / 1_000_000_000);
            let mut checked = c.frame(&buf, at, now);
            if let Err(e) = next_frame(&mut r, &mut buf, &mut || matches!(on(Ev::Idle), Flow::Go)) {
                return ended(&e, "read");
            }
            if checked.is_ok() {
                checked = c.frame(&buf, at, now);
            }
            match checked.map(|_| c.signer().map(|k| hex(k))) {
                Ok(Some(key)) => {
                    let how = if !o.sign_roots.is_empty() { "checked with the operator's root key".into() } else { format!("server key {key}, not checked with a root key: none is set") };
                    log(&format!("{tag}signed stream, id {} ({how})", hex(&id)));
                    match signed::Proof::start(c) {
                        Ok(p) => proof = Some(p),
                        Err(e) => return End::Retry(format!("cannot start the signature thread: {e}")),
                    }
                }
                bad => {
                    let why = bad.err().map_or_else(|| "no signature after the hello".to_string(), |e| e.to_string());
                    if !o.sign_roots.is_empty() {
                        return End::Refused(format!("stream refused: {why}"), None);
                    }
                    log(&format!("{tag}WARNING: the server says it signs this stream, but {why}; going on without checking it"));
                    unread = true;
                }
            }
        }
        None if o.sign_roots.is_empty() => {}
        None if o.allow_unsigned => log(&format!("{tag}this stream is not signed; accepted because of --allow-unsigned")),
        None => {
            return End::Refused("stream refused: it is not signed, so nothing shows that it is the operator's (--allow-unsigned accepts it)".into(), None);
        }
    }
    let fdesc = hello.filter.as_ref().map(|f| format!(", filter {f}")).unwrap_or_default();
    log(&format!("{tag}connected to {} as {} (epoch {epoch}, resume {:?}{fdesc})", p.server, hello.label.as_deref().unwrap_or("?"), pos.seq));
    if let Flow::Stop(e) = on(Ev::Hello { path, epoch, head: hello.head, upstream: hello.upstream }) {
        return e;
    }
    let end = frames(&mut r, &mut buf, unread, path, &mut proof, o, on);
    let checked = proof.is_some();
    let told = proof.as_ref().is_some_and(|p| p.told());
    let (failed, unsigned) = proof.map_or((None, 0), signed::Proof::finish);
    if failed.is_none() && unsigned > 0 {
        log(&format!("{tag}the last {unsigned} record(s) before the end came without a signature"));
    }
    match failed {
        Some(why) if o.sign_roots.is_empty() => {
            if !told {
                log(&did_not_check(&tag, &why));
            }
            end
        }
        Some(why) if matches!(end, End::Done | End::Replaced) => {
            log(&format!("{tag}the end of this stream did not check: {why}"));
            end
        }
        // once can be a connection that broke or stalled at the wrong moment
        Some(signed::Fail::Late) if o.unproven[path].fetch_add(1, Relaxed) == 0 => End::Retry(signed::Fail::Late.to_string()),
        Some(why) => End::Refused(format!("stream refused: {why}"), None),
        None => {
            if checked {
                o.unproven[path].store(0, Relaxed);
            }
            end
        }
    }
}

/// Why a read from the server ended (see `patient`), as the end of the session.
fn ended(e: &io::Error, what: &str) -> End {
    match e.kind() {
        io::ErrorKind::Interrupted => End::Done,
        io::ErrorKind::TimedOut if e.raw_os_error().is_none() => End::Retry(e.to_string()),
        io::ErrorKind::WouldBlock => End::Retry("the server takes no data".into()),
        io::ErrorKind::UnexpectedEof if what == "read" => End::Retry("server closed the stream".into()),
        _ => End::Retry(format!("{what}: {e}")),
    }
}

fn busy(m: &Ctl) -> End {
    End::Busy(m.retry_ms, m.detail.clone().unwrap_or_else(|| "it gave no reason: too many clients or reconnects for this key or account, or the server is full or restarting".into()))
}

/// Look the server up and connect, on a thread: neither can be interrupted, and
/// the status line must not wait for them. None = `idle` said stop.
fn dial(server: &str, idle: &mut dyn FnMut() -> bool) -> Option<Result<TcpStream, String>> {
    let (tx, rx) = sync_channel(1);
    let at = server.to_string();
    if let Err(e) = std::thread::Builder::new().name("dial".into()).spawn(move || tx.send(connect(&at))) {
        return Some(Err(format!("cannot start a thread: {e}")));
    }
    loop {
        match rx.recv_timeout(POLL) {
            Ok(r) => return Some(r),
            Err(RecvTimeoutError::Disconnected) => return Some(Err(format!("cannot connect to {server}"))),
            Err(RecvTimeoutError::Timeout) if !idle() => return None,
            Err(RecvTimeoutError::Timeout) => {}
        }
    }
}

/// Every resolved address in turn (a host whose first address, e.g. an IPv6
/// one, is unreachable still connects).
fn connect(server: &str) -> Result<TcpStream, String> {
    let addrs = server.to_socket_addrs().map_err(|e| format!("cannot resolve {server}: {e}"))?;
    let mut last_err = format!("cannot resolve {server}");
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(10)) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = format!("connect {addr}: {e}"),
        }
    }
    Err(last_err)
}

fn did_not_check(tag: &str, why: &signed::Fail) -> String {
    format!("{tag}WARNING: this stream did not check: {why}; it is used all the same, as no root key is set")
}

/// Whether another whole frame for the output is already here, so that a flush
/// can wait for it. One that is only begun does not count: its rest may take
/// as long as the network likes. Nor does a signature frame: nothing is written
/// for it, and the record before it would sit unflushed until the next record.
fn more_to_come(mut b: &[u8]) -> bool {
    while b.len() > 4 {
        let n = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize;
        if b.len() < n.saturating_add(4) {
            return false;
        }
        if b[4] != signed::T_SIG {
            return true;
        }
        b = &b[n + 4..];
    }
    false
}

/// The session's frames, handed to `on` until the stream ends. `unread`: the
/// first one is already in `buf`. With a root key,
/// stop once `proof` has failed; without one, say so once.
fn frames<R: Read>(r: &mut BufReader<R>, buf: &mut Vec<u8>, mut unread: bool, path: usize, proof: &mut Option<signed::Proof>, o: &Opts, on: &mut dyn FnMut(Ev<'_>) -> Flow) -> End {
    let (strict, moves) = (!o.sign_roots.is_empty(), o.threaded());
    loop {
        let t0 = Instant::now();
        if std::mem::take(&mut unread) {
        } else if let Err(e) = next_frame(r, buf, &mut || matches!(on(Ev::Idle), Flow::Go)) {
            return ended(&e, "read");
        }
        let recv_ns = now_ns();
        let more = more_to_come(r.buffer());
        // a large record is not copied: the checker gets it once it was passed on
        let wait = t0.elapsed();
        let whole = !moves && buf.len() >= signed::WHOLE && buf.get(4) != Some(&T_CTL) && buf.get(4) != Some(&signed::T_SIG);
        if let Some(p) = proof.as_mut() {
            if strict && p.failed().is_some() {
                return End::Retry("signature check failed".into());
            }
            if let Some(why) = p.news() {
                let tag = if o.paths.len() > 1 { format!("[path {}] ", path + 1) } else { String::new() };
                log(&did_not_check(&tag, why));
            }
            if !whole {
                p.push(buf, wait);
            }
            if buf.get(4) == Some(&signed::T_SIG) {
                p.after(more);
                continue;
            }
        }
        if buf.get(4) == Some(&T_CTL) {
            // the session-ending messages are the transport's to act on
            if let Some(m) = buf.get(CTL_HDR..).and_then(parse_ctl) {
                match m.t.as_str() {
                    "bye" => {
                        return match m.reason.as_deref().unwrap_or("?") {
                            "replaced" => End::Replaced,
                            "shed" => End::Shed(m.retry_ms),
                            "shutdown" => End::Restarting(m.retry_ms),
                            // (a key that was turned off)
                            why if m.retry_ms.is_some_and(|ms| ms >= 60_000) => End::Refused(format!("server said bye: {why}"), m.retry_ms),
                            why => End::Retry(format!("server said bye: {why}")),
                        };
                    }
                    "error" if m.error.as_deref() == Some("busy") => return busy(&m),
                    "error" => return End::Refused(format!("server error: {}", m.error.as_deref().unwrap_or("?")), m.retry_ms),
                    _ => {}
                }
            } else {
                return End::Retry("bad control frame".into());
            }
        }
        let flow = on(Ev::Frame { path, frame: buf, recv_ns, more });
        if let Some(p) = proof.as_mut() {
            if whole {
                p.give(buf, wait);
            } else {
                p.after(more);
            }
        }
        if let Flow::Stop(e) = flow {
            return e;
        }
        if buf.capacity() == 0 {
            // the frame was moved out (two paths): start the next one small
            *buf = Vec::with_capacity(64 << 10);
        }
    }
}

/// Per-path state the merger keeps.
#[derive(Default)]
struct PathSt {
    pos: Pos,
    /// the current session's server epoch
    epoch: u64,
    /// nothing of this epoch has come yet: its first gap or record says where
    /// it begins
    switching: bool,
    /// how this epoch replaced the one before it, until that first event
    fresh: Fresh,
    /// the position is another server's (`Servers`)
    moved: bool,
    /// when the server received the last record of `pos` (unix ns; 0 = not known)
    last_rx: u64,
    gaps: u64,
    missing: u64,
    upstream_down: bool,
    /// a session is open (its hello came, its end has not)
    up: bool,
    /// per-action: the seq of a bundle whose last record has not come yet
    /// (the position stays before it; no checkpoint is taken meanwhile)
    partial: Option<u64>,
    /// when that bundle's first record came (checkpoints wait for it at most
    /// PARTIAL_HOLD)
    partial_at: Option<Instant>,
    upstream_outages: u64,
    upstream_down_ms: u64,
    /// (at_ms, state) of recent upstream events handled (a resume may re-send them)
    upstream_handled: std::collections::VecDeque<(u64, bool)>,
    /// two paths, this interval: copies received, first copies, and how much
    /// later (µs, this client's clock) the losing copies arrived
    copies: u64,
    firsts: u64,
    loser_lag: Vec<u64>,
    /// cumulative firsts / copies
    firsts_total: u64,
    copies_total: u64,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Fresh {
    #[default]
    No,
    /// the server restarted: already counted as a gap
    Restart,
    /// another server: what it sent before we came is no loss
    NewServer,
}

/// `<out>/.firstlight.server`: the server each epoch was read from, newest
/// first, one `EPOCH HOST:PORT` per line. The checkpoint has epochs only (its
/// form is older), and an unknown epoch can be a restart or another server.
#[derive(Default)]
struct Servers {
    file: Option<PathBuf>,
    known: Vec<(u64, String)>,
}

impl Servers {
    fn load(out: Option<&Path>) -> Servers {
        let file = out.map(|d| d.join(SERVER_FILE));
        let text = file.as_ref().and_then(|f| fs::read_to_string(f).ok()).unwrap_or_default();
        let known = text.lines().filter_map(|l| l.split_once(' ')).filter_map(|(e, s)| Some((e.parse().ok()?, s.to_string()))).collect();
        Servers { file, known }
    }

    fn of(&self, epoch: u64) -> Option<&str> {
        self.known.iter().find(|k| k.0 == epoch).map(|k| k.1.as_str())
    }

    /// A path is at `server` now. `new`: its position was of another epoch. A
    /// server this folder knows already comes to the front again, and the file's
    /// time is that of the move (`moving`). Two paths do not take turns at that.
    fn note(&mut self, epoch: u64, server: &str, new: bool, two: bool) -> io::Result<()> {
        let first = self.known.first().is_some_and(|k| k.0 == epoch);
        if self.file.is_none() || !new && (two || first) && self.of(epoch) == Some(server) {
            return Ok(());
        }
        self.known.retain(|k| k.0 != epoch);
        self.known.insert(0, (epoch, server.to_string()));
        // (two paths, and the epochs a checkpoint may still name)
        self.known.truncate(4);
        let text: String = self.known.iter().map(|(e, s)| format!("{e} {s}\n")).collect();
        self.file.as_ref().map_or(Ok(()), |f| replace_file(f, &text))
    }

    /// One path moved here from another server so recently that a client which
    /// was stopped meanwhile may not have had all of the new one's past.
    fn moving(&self) -> bool {
        let other = matches!(&self.known[..], [new, old, ..] if new.1 != old.1);
        let written = self.file.as_ref().and_then(|f| fs::metadata(f).ok()?.modified().ok());
        other && written.is_some_and(|t| t.elapsed().is_ok_and(|e| e < SEEN_SURE))
    }

    /// Each path's position among those the checkpoint has: its own server's,
    /// wherever that stood, else the one in its place, which is then another
    /// server's (true) if we know whose it is.
    fn place(&self, saved: &[Pos], paths: &[PathCfg]) -> Vec<(Pos, bool)> {
        let own: Vec<_> = paths.iter().map(|p| saved.iter().position(|x| self.of(x.epoch) == Some(p.server.as_str()))).collect();
        let place = |(i, own_at): (usize, &Option<usize>)| match (own_at, saved.get(i)) {
            (Some(j), _) => (saved[*j], false),
            (None, Some(x)) if !own.contains(&Some(i)) => (*x, self.of(x.epoch).is_some()),
            _ => (Pos::default(), false),
        };
        own.iter().enumerate().map(place).collect()
    }
}

/// Two paths: one bundle hash seen.
struct SeenE {
    first_path: u8,
    first_recv: u64,
    /// each path's server receive time (0 = no copy from it yet)
    rx: [u64; 2],
    paired: bool,
}

#[derive(Default)]
struct Seen {
    map: std::collections::HashMap<Key, SeenE>,
    /// (when first seen, hash), for forgetting after SEEN_KEEP / SEEN_MAX
    order: std::collections::VecDeque<(u64, Key)>,
    /// (when first seen, hash), for counting a one-path bundle after PAIR_WAIT
    pending: std::collections::VecDeque<(u64, Key)>,
}

/// Owns everything durable: output, checkpoint, gap log, stats, and (two
/// paths) the first-copy-wins dedup.
struct Merger<'a> {
    o: &'a Opts,
    sink: Sink,
    fan: Option<Fanout>,
    trace: Option<BufWriter<File>>,
    st: Stats,
    paths: Vec<PathSt>,
    shared: Shared,
    seen: Option<Seen>,
    /// one path: until then `seen` is also for what a new server sends again
    seen_until: Option<Instant>,
    /// the memory guard of `seen` was hit (said once)
    seen_full: bool,
    servers: Servers,
    last_save: Instant,
    deadline: Option<Instant>,
    /// the last record rendered or unpacked here, its room kept for the next (up to `JSON_BUF_KEEP`)
    json_buf: Vec<u8>,
    /// something came since the output was last flushed with nothing more to come
    busy: bool,
    flushed: Instant,
    after: Option<After<'a>>,
    /// the function of `stream`, in place of any output
    on: Option<Caller<'a>>,
}

/// `--verify after`: records that went out and whose signers are still to check.
struct After<'a> {
    pool: &'a VerifyPool,
    done: SyncSender<(usize, EmitMsg)>,
    path: usize,
    run: Run,
    /// a bundle in it is complete
    due: bool,
    /// runs on the pool
    out: usize,
}

/// A record's signer check done before the merger got it, and its output
/// record if that was rendered too.
type Pre<'a> = (peraction::Verify, u64, &'a [u8]);

impl<'a> Merger<'a> {
    fn positions(&self) -> Vec<Pos> {
        self.paths.iter().map(|p| p.pos).collect()
    }

    fn publish(&self, path: usize) {
        if let Ok(mut g) = self.shared.lock() {
            if let Some(x) = g.get_mut(path) {
                *x = self.paths[path].pos;
            }
        }
    }

    fn checkpoint(&mut self) {
        let pos = self.positions();
        self.sink.checkpoint(&pos).unwrap_or_else(|e| die_io("checkpoint", e));
        if let Some(t) = self.trace.as_mut() {
            let _ = t.flush();
        }
        self.last_save = Instant::now();
        if self.seen_until.is_some_and(|t| self.last_save > t) {
            self.seen_until = None;
            if self.o.per_action {
                // needed on, for a bundle that came in part, but much smaller
                self.expire_seen(now_ns());
                if let Some(s) = self.seen.as_mut() {
                    s.map.shrink_to(SEEN_MAX);
                    s.order.shrink_to(SEEN_MAX);
                }
            } else {
                self.seen = None;
            }
        }
    }

    fn count_gap(&mut self, path: usize, gaps: u64, missing: u64) {
        self.st.gaps += gaps;
        self.st.missing += missing;
        self.paths[path].gaps += gaps;
        self.paths[path].missing += missing;
    }

    /// A gap event about `path`: with two paths it names it.
    fn gap_event(&self, path: usize, mut j: serde_json::Value) {
        if self.paths.len() > 1 {
            j["path"] = serde_json::json!(path + 1);
        }
        gap_event(self.o, j);
    }

    /// `path` has a session of an epoch that is not the one of `old`: the
    /// server restarted (what it sent between our last record and its end is
    /// lost, and nobody can say how much that was), or it is another server.
    fn new_epoch(&mut self, path: usize, old: Pos, epoch: u64) {
        let tag = self.tag(path);
        let ps = &mut self.paths[path];
        let rx = Some(ps.last_rx).filter(|t| *t > 0);
        let after = old.seq.map_or("-".to_string(), |q| q.to_string()) + &rx.map_or(String::new(), |t| format!(" ({})", utc(t / 1_000_000_000)));
        let kind = if std::mem::take(&mut ps.moved) {
            ps.fresh = Fresh::NewServer;
            log(&format!("{tag}new server (epoch {} -> {epoch}): the position in this folder, after seq {after}, is another server's. Records this one still holds are written once; what it no longer holds is not counted as missing", old.epoch));
            "new_server"
        } else {
            ps.fresh = Fresh::Restart;
            let other = if self.paths.len() > 1 { "; the other server may have delivered them" } else { "" };
            log(&format!("{tag}server restarted (epoch {} -> {epoch}); its sequence numbers start over. Records after seq {after} until it was back may be missing, how many is not known{other}", old.epoch));
            self.count_gap(path, 1, 0);
            "restart"
        };
        let mut j = serde_json::json!({"kind": kind, "old_epoch": old.epoch, "after_seq": old.seq, "last_rx_ns": rx, "epoch": epoch, "recv_ms": now_ms()});
        if self.paths.len() > 1 {
            j["path"] = serde_json::json!(path + 1);
        }
        self.gap_event(path, j.clone());
        if let Some(m) = j.as_object_mut() {
            m.remove("kind");
            m.insert("t".into(), kind.into());
        }
        self.forward_ctl(&ctl_frame(&j));
    }

    fn tag(&self, path: usize) -> String {
        if self.paths.len() > 1 {
            format!("[path {}] ", path + 1)
        } else {
            String::new()
        }
    }

    /// The function of `stream` said stop.
    fn stopped(&self) -> bool {
        self.on.as_ref().is_some_and(|c| c.stopped)
    }

    /// ... or `--max-secs` is over.
    fn over(&self) -> bool {
        self.stopped() || self.deadline.is_some_and(|d| Instant::now() >= d)
    }

    fn handle(&mut self, ev: Ev<'_>) -> Flow {
        if self.over() {
            self.sink.flush().unwrap_or_else(|e| die_io("flush", e));
            return Flow::Stop(End::Done);
        }
        match ev {
            Ev::Hello { path, epoch, head, upstream } => {
                self.paths[path].up = true;
                self.paths[path].epoch = epoch;
                self.paths[path].partial = None;
                let new = self.paths[path].pos.epoch != epoch;
                self.servers.note(epoch, &self.o.paths[path].server, new, self.paths.len() > 1).unwrap_or_else(|e| die_io("checkpoint", e));
                // Seqs are per server epoch. A fresh client starts live after
                // the server's head, so that head is its baseline. After a
                // server restart the position is "nothing of the new epoch"
                // until its first gap or record arrives, so a drop in between
                // re-asks for the full replay instead of resuming live-only.
                let pos = self.paths[path].pos;
                if pos.epoch == 0 {
                    self.paths[path].pos = Pos { epoch, seq: head };
                    self.publish(path);
                    self.checkpoint();
                } else if epoch != pos.epoch {
                    self.new_epoch(path, pos, epoch);
                    self.paths[path].pos = Pos { epoch, seq: None };
                    self.paths[path].switching = true;
                    self.publish(path);
                    self.checkpoint();
                } else {
                    self.paths[path].switching = pos.seq.is_none();
                    self.paths[path].moved = false;
                }
                if let Some(u) = upstream {
                    self.upstream_state(path, u == 1, "hello");
                }
                Flow::Go
            }
            Ev::Frame { path, frame, recv_ns, more } => {
                match frame.get(4).copied() {
                    Some(T_TX) | Some(T_ACTS) | Some(T_ACT) => self.on_tx(path, frame, recv_ns, None, false),
                    Some(T_CTL) => self.on_ctl(path, frame),
                    _ => {} // unknown frame types are skipped (forward compatible)
                }
                self.after(more);
                if self.stopped() { Flow::Stop(End::Done) } else { Flow::Go }
            }
            Ev::Idle => {
                self.status();
                Flow::Go
            }
        }
    }

    /// Per-action records from a path thread.
    fn on_acts(&mut self, path: usize, mut run: Run, checked: Option<Checked>) {
        let (mut b, mut at) = (&mut run.frames[..], 0);
        for (i, recv_ns) in run.recv.iter().enumerate() {
            let (f, rest) = b.split_at_mut(frame_len(b));
            b = rest;
            let pre = checked.as_ref().and_then(|c| {
                let one = c.each.get(i)?;
                let rec = &c.out[at..one.end];
                at = one.end;
                Some((one.vf, one.us, rec))
            });
            self.on_tx(path, f, *recv_ns, pre, run.huge);
            if self.stopped() {
                return;
            }
            self.flush_due();
        }
        self.after(true);
    }

    /// Flush when a reader has waited long enough: the first record after a
    /// quiet moment at once, then every `FLUSH_AT` bytes or more. (A flush for each
    /// small record costs more than it brings.)
    fn flush_due(&mut self) {
        let w = self.sink.waiting;
        if (!self.busy && w > 0) || (w >= FLUSH_AT && (w >= 7 * FLUSH_AT || self.flushed.elapsed() >= FLUSH_GAP)) {
            self.busy = true;
            self.flushed = Instant::now();
            self.sink.flush().unwrap_or_else(|e| die_io("flush", e));
            self.check_after();
        }
    }

    fn checks_due(&mut self) {
        if let Some(a) = self.after.as_mut() {
            a.due = !a.run.recv.is_empty();
        }
    }

    /// `--verify after`: what went out goes to the pool, once its bundle is
    /// complete: the checks would take the CPUs from the records still to go.
    fn check_after(&mut self) {
        let Some(a) = self.after.as_mut().filter(|a| a.due || a.run.recv.len() >= AFTER_MOST) else { return };
        a.due = false;
        let (path, all) = (a.path, std::mem::take(&mut a.run));
        let mut run = Run::default();
        for (i, (f, t)) in all.each().enumerate() {
            run.push(f, t);
            if run.recv.len() < RUN_CHECK && i + 1 < all.recv.len() {
                continue;
            }
            let Some(a) = self.after.as_mut() else { return };
            match a.pool.try_submit(path, std::mem::take(&mut run), &a.done) {
                None => a.out += 1,
                Some(run) => {
                    let c = check(run, path, a.pool.how);
                    self.checks(path, c);
                }
            }
        }
    }

    /// `--verify after`: the checks of records written before.
    fn checks(&mut self, path: usize, c: Checked) {
        for (one, (f, _)) in c.each.iter().zip(c.run.each()) {
            if let Some(a) = peraction::Act::parse(f) {
                self.count_check(path, a.seq, a.index as u32, &one.vf, one.us);
                if let Some(on) = self.on.as_mut() {
                    on.tell(Event::Check { act: &a, verify: one.vf, path: path + 1 });
                }
            }
        }
        self.sink.write_ctl(&c.out).unwrap_or_else(|e| die_io("write", e));
        if let Some(f) = self.fan.as_ref() {
            f.send(&c.out);
        }
    }

    /// `--verify after`, at the end: say so if checks are still out.
    fn unchecked(&self) {
        if self.after.as_ref().is_some_and(|a| a.out > 0 || !a.run.recv.is_empty()) {
            log("--verify after: the last records went out without their check; treat them as unchecked");
        }
    }

    fn count_check(&mut self, path: usize, seq: u64, idx: u32, vf: &peraction::Verify, us: u64) {
        match vf {
            peraction::Verify::Ok(_) => self.st.verified += 1,
            peraction::Verify::BadSignature => {
                self.st.bad_sig += 1;
                if self.st.bad_sig <= 10 {
                    log(&format!("{}seq {seq} action {idx}: signature does not recover, or not to the sender it names (bad_signature)", self.tag(path)));
                }
            }
            peraction::Verify::Missing => {
                self.st.bad_sig += 1;
                if self.st.bad_sig <= 10 {
                    log(&format!("{}seq {seq} action {idx}: a signature is missing (missing)", self.tag(path)));
                }
            }
            peraction::Verify::Unverifiable => self.st.unverifiable += 1,
            peraction::Verify::NotChecked => {
                self.st.not_checked += 1;
                return;
            }
            peraction::Verify::Off | peraction::Verify::Pending => return,
        }
        self.st.verify_us.push(us);
    }

    /// Checkpoint about once a second; otherwise flush once everything
    /// already received is written, or sooner (`flush_due`);
    /// status; two-path bookkeeping.
    fn after(&mut self, more: bool) {
        // per-action: not between a bundle's records (the checkpoint then names
        // a bundle boundary), unless a bundle stayed partial past PARTIAL_HOLD;
        // a mid-bundle checkpoint is still safe (the position stays before the
        // bundle, and its replay is deduplicated by the keys seeded from disk)
        let mid_bundle = self.paths.iter().any(|p| p.partial.is_some() && p.partial_at.is_some_and(|t| t.elapsed() < PARTIAL_HOLD));
        if self.last_save.elapsed() >= Duration::from_secs(1) && !mid_bundle {
            self.checkpoint();
            self.busy = more;
        } else if !more {
            self.busy = false;
            self.sink.flush().unwrap_or_else(|e| die_io("flush", e));
        } else {
            self.flush_due();
        }
        if !more {
            // (a bundle that stays open does not keep its checks for ever)
            if self.after.as_ref().is_some_and(|a| a.run.recv.first().is_some_and(|t| now_ns().saturating_sub(*t) >= AFTER_WAIT.as_nanos() as u64)) {
                self.checks_due();
            }
            self.check_after();
        }
        self.expire_seen(now_ns());
        self.status();
    }

    /// The status line, when due: also while no server is reachable.
    fn status(&mut self) {
        let pos = self.paths.first().map(|p| p.pos).unwrap_or_default();
        let up = self.paths.iter().any(|p| p.up);
        maybe_status(self.o, &mut self.st, &mut self.paths, &pos, up);
    }

    fn on_tx(&mut self, path: usize, frame: &mut [u8], recv_ns: u64, pre: Option<Pre<'_>>, huge: bool) {
        if self.stopped() {
            return;
        }
        let Some(h) = tx_hdr(frame) else { return };
        let filtered = self.o.filter.is_some();
        let epoch = self.paths[path].epoch;
        // per-action: (hash, index) and whether this record closes its bundle
        let act = frame[4] == T_ACT;
        if self.o.per_action && frame[4] == T_ACTS {
            // never asked for: a per-action session gets ACT and whole TX records only
            log(&format!("{}seq {}: unexpected ACTS record on a per-action session; skipped", self.tag(path), h.seq));
            return;
        }
        let (key, closes): (Key, bool) = if act {
            match peraction::Act::parse(frame) {
                Some(a) => ((h.hash, a.index as u32), a.last()),
                None => {
                    log(&format!("{}seq {}: malformed per-action record; skipped", self.tag(path), h.seq));
                    return;
                }
            }
        } else {
            ((h.hash, WHOLE), true)
        };
        if self.paths[path].switching {
            // first record of the new epoch with no gap before it: the server
            // replays its ring from seq 0 (a filtered one: its first match)
            self.paths[path].pos = Pos { epoch, seq: None };
            self.paths[path].switching = false;
            let fresh = std::mem::take(&mut self.paths[path].fresh);
            if h.seq != 0 && !filtered && fresh != Fresh::NewServer {
                self.count_gap(path, (fresh == Fresh::No) as u64, h.seq);
                log(&format!("{}UNANNOUNCED gap: new epoch starts at seq {}", self.tag(path), h.seq));
            }
        }
        if let Some(last) = self.paths[path].pos.seq {
            if h.seq <= last {
                self.st.dups += 1;
                return;
            }
            // under a filter the server's seqs skip what it filtered out:
            // that is not a loss (losses are announced gaps)
            if h.seq != last + 1 && !filtered {
                self.count_gap(path, 1, h.seq - last - 1);
                log(&format!("{}UNANNOUNCED gap: seq {last} -> {} ({} missing)", self.tag(path), h.seq, h.seq - last - 1));
            }
        }
        // a new bundle while one was in part: its last record never came (not
        // expected: a session sends a bundle's records back to back)
        if let Some(p) = self.paths[path].partial.filter(|p| *p != h.seq) {
            // its remaining actions are lost: announced like a gap (count unknown)
            self.count_gap(path, 1, 0);
            log(&format!("{}seq {p}: per-action bundle ended without its last record; its remaining actions are missing", self.tag(path)));
            self.gap_event(path, serde_json::json!({"kind": "partial_bundle", "epoch": epoch, "seq": p, "recv_ms": now_ms()}));
        }
        // two paths (and per-action replays): is this the first copy?
        let first = match self.seen.as_mut() {
            None => true,
            Some(seen) => match seen.map.get_mut(&key) {
                Some(e) => {
                    if e.rx[path] == 0 {
                        e.rx[path] = h.rx_ns.max(1);
                    }
                    let lag = recv_ns.saturating_sub(e.first_recv) / 1000;
                    if !e.paired && e.first_path as usize != path {
                        e.paired = true;
                        self.paths[path].loser_lag.push(lag);
                        let early = e.rx[0].min(e.rx[1]);
                        self.st.first_lag.push(e.first_recv.saturating_sub(early) / 1000);
                        self.st.rx_delta.push((e.rx[1] as i64 - e.rx[0] as i64) / 1000);
                    }
                    false
                }
                // recorded as seen only once it is written (below), so a copy
                // that fails to unpack does not hide the other path's copy
                None => true,
            },
        };
        self.paths[path].copies += 1;
        self.paths[path].copies_total += 1;
        if first {
            if path == 1 {
                // a client-side mark (README): the second path delivered it
                frame[5] |= F_PATH2;
            }
            let tagp = (self.paths.len() > 1).then_some(path);
            let rec = if act {
                let a = peraction::Act::parse(frame);
                let unchecked = |a: &peraction::Act<'_>, v| multisig::read(a, Some(v));
                let (vf, us, pre_rec, ms) = match (&a, self.o.verify, pre) {
                    (Some(_), true, Some((vf, us, rec))) => (vf, us, rec, None),
                    (Some(a), true, None) if huge && a.signed() => (peraction::Verify::NotChecked, 0, &[][..], None),
                    (Some(a), true, None) => {
                        let later = self.after.is_some().then(|| unchecked(a, peraction::Verify::Pending));
                        match later {
                            Some(ms) if a.signed() || ms.as_ref().is_some_and(|m| m.verify() == peraction::Verify::Pending) => (peraction::Verify::Pending, 0, &[][..], ms),
                            _ => {
                                let t0 = Instant::now();
                                let (v, ms) = multisig::verify(a);
                                (v, t0.elapsed().as_micros() as u64, &[][..], ms)
                            }
                        }
                    }
                    (a, ..) => (peraction::Verify::Off, 0, &[][..], a.as_ref().and_then(|a| unchecked(a, peraction::Verify::Off))),
                };
                self.count_check(path, h.seq, key.1, &vf, us);
                if vf == peraction::Verify::Pending && self.after.as_ref().is_some_and(|x| x.path != path) {
                    // a run belongs to one path
                    self.checks_due();
                    self.check_after();
                    if self.stopped() {
                        return;
                    }
                }
                if let (peraction::Verify::Pending, Some(x)) = (vf, self.after.as_mut()) {
                    x.path = path;
                    x.run.push(frame, recv_ns);
                }
                self.json_buf.clear();
                match (self.o.format, &a) {
                    (_, Some(a)) if self.on.is_some() => {
                        if let Some(on) = self.on.as_mut() {
                            self.sink.waiting += frame.len();
                            on.tell(Event::Action { act: a, verify: vf, recv_ns, path: path + 1 });
                        }
                        std::borrow::Cow::Borrowed(&[][..])
                    }
                    // rendered on the verify pool (same bytes as below)
                    (Format::Json | Format::Msgpack, _) if !pre_rec.is_empty() => std::borrow::Cow::Borrowed(pre_rec),
                    (Format::Json, Some(a)) => {
                        render_json(&mut self.json_buf, self.o.json_direct, a, &vf, ms.as_ref(), recv_ns, tagp);
                        std::borrow::Cow::Borrowed(&self.json_buf[..])
                    }
                    (Format::Msgpack, Some(a)) => {
                        peraction::msgpack_record_into(&mut self.json_buf, a, &vf, ms.as_ref(), recv_ns, tagp);
                        std::borrow::Cow::Borrowed(&self.json_buf[..])
                    }
                    _ => std::borrow::Cow::Borrowed(&frame[..]),
                }
            } else {
                match self.o.format {
                    Format::Frames if self.on.is_none() => std::borrow::Cow::Borrowed(&frame[..]),
                    f => match bundle_record(frame, &mut self.json_buf) {
                        Ok(b) if self.on.is_some() => {
                            if let Some(on) = self.on.as_mut() {
                                let data = b.get(TX_HDR..).unwrap_or_default();
                                on.tell(Event::Bundle { seq: h.seq, hash: &h.hash, actions: h.actions, rx_ns: h.rx_ns, tx_ns: h.tx_ns, recv_ns, path: path + 1, data });
                            }
                            std::borrow::Cow::Borrowed(&[][..])
                        }
                        Ok(b) if f == Format::Bundles => std::borrow::Cow::Borrowed(b),
                        Ok(b) => {
                            // a whole bundle in a per-action json / msgpack stream
                            let (inline, bundle) = (h.flags & 0x01 != 0, b.get(TX_HDR..).unwrap_or_default());
                            std::borrow::Cow::Owned(if f == Format::Json {
                                peraction::json_tx_line(h.seq, &h.hash, h.rx_ns, h.tx_ns, recv_ns, inline, h.actions, bundle, tagp)
                            } else {
                                peraction::msgpack_tx(h.seq, &h.hash, h.rx_ns, h.tx_ns, recv_ns, inline, h.actions, bundle, tagp)
                            })
                        }
                        Err(e) => {
                            // a payload we cannot unpack is not written; the seq still advances
                            log(&format!("{}seq {}: {e}; record not written", self.tag(path), h.seq));
                            self.paths[path].pos.seq = Some(h.seq);
                            self.paths[path].partial = None;
                            self.publish(path);
                            self.json_buf = Vec::new();
                            return;
                        }
                    },
                }
            };
            // two paths: the servers' clocks differ by ms, so near an hour
            // boundary their records would flip between two hour files (and
            // the checkpoint with them); the newest hour already open wins.
            // One path keeps the record's own UTC hour.
            // only the hour just before the open one is pulled forward, so a
            // record with a wild timestamp cannot drag the file
            let written = if self.sink.so.is_some() || self.on.is_some() {
                self.sink.write("", &rec, &[])
            } else {
                let mut hour = hour_of(h.rx_ns);
                if self.paths.len() > 1 && prev_hour(&self.sink.cur).as_deref() == Some(hour.as_str()) {
                    hour = self.sink.cur.clone();
                }
                self.sink.write(&hour, &rec, &self.paths.iter().map(|p| p.pos).collect::<Vec<_>>())
            };
            if let Err(e) = written {
                die_io("write", e);
            }
            if let Some(f) = self.fan.as_ref() {
                f.send(&rec);
            }
            if act {
                self.st.ready.push(now_ns().saturating_sub(h.rx_ns) / 1000);
            }
            if let Some(seen) = self.seen.as_mut() {
                let mut rx = [0u64; 2];
                rx[path] = h.rx_ns.max(1);
                seen.map.insert(key, SeenE { first_path: path as u8, first_recv: recv_ns, rx, paired: false });
                seen.order.push_back((recv_ns, key));
                if self.paths.len() > 1 {
                    seen.pending.push_back((recv_ns, key));
                }
            }
            self.paths[path].firsts += 1;
            self.paths[path].firsts_total += 1;
            self.st.records += 1;
            self.st.bytes += frame.len() as u64;
            self.st.lags.push(recv_ns.saturating_sub(h.rx_ns) / 1000);
            self.st.wire.push(recv_ns.saturating_sub(h.tx_ns) / 1000);
        }
        if self.json_buf.capacity() > JSON_BUF_KEEP {
            // one huge record must not hold its room for the whole session
            self.json_buf = Vec::new();
        }
        if let Some(t) = self.trace.as_mut() {
            let _ = writeln!(t, "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}", h.seq, h.flags, h.actions, frame.len(), h.rx_ns, h.tx_ns, recv_ns, hex(&h.hash), path + 1, first as u8);
        }
        // the position moves past a bundle only once its last record is in
        if closes {
            self.checks_due();
            self.paths[path].pos.seq = Some(h.seq);
            self.paths[path].last_rx = h.rx_ns;
            self.paths[path].partial = None;
            self.publish(path);
        } else if self.paths[path].partial != Some(h.seq) {
            self.paths[path].partial = Some(h.seq);
            self.paths[path].partial_at = Some(Instant::now());
        }
    }

    fn on_ctl(&mut self, path: usize, frame: &[u8]) {
        let Some(m) = frame.get(CTL_HDR..).and_then(parse_ctl) else { return };
        let epoch = self.paths[path].epoch;
        match m.t.as_str() {
            "gap" => {
                let (from, to) = (m.from.unwrap_or(0), m.to.unwrap_or(0));
                match std::mem::take(&mut self.paths[path].fresh) {
                    Fresh::NewServer if from == 0 => {}
                    fresh => {
                        // (the beginning of a new epoch: part of the restart, counted there)
                        let counted = fresh == Fresh::Restart && from == 0;
                        self.count_gap(path, !counted as u64, to.saturating_sub(from) + 1);
                        log(&format!("{}gap announced by server: seq {from}..={to} not available ({})", self.tag(path), m.reason.as_deref().unwrap_or("?")));
                        self.gap_event(path, serde_json::json!({"kind": "seq", "epoch": epoch, "from": from, "to": to, "reason": m.reason, "recv_ms": now_ms()}));
                        self.forward_ctl(frame);
                    }
                }
                // records up to `to` will never come; continue after it
                self.paths[path].pos = Pos { epoch, seq: Some(to) };
                self.paths[path].partial = None;
                self.paths[path].switching = false;
                self.publish(path);
            }
            "hb" => {
                if let Some(u) = m.upstream {
                    self.upstream_state(path, u == 1, "hb");
                }
                // under a filter, hb's seq is the last seq the server SCANNED
                // for us (sent or filtered out): resume from there
                if self.o.filter.is_some() {
                    if let Some(q) = m.seq {
                        let p = &mut self.paths[path].pos;
                        if p.epoch == epoch && p.seq.is_none_or(|s| q > s) {
                            p.seq = Some(q);
                            self.paths[path].switching = false;
                            self.paths[path].fresh = Fresh::No;
                            self.paths[path].partial = None;
                            self.publish(path);
                        }
                    }
                }
            }
            "upstream" => {
                let up = m.state.as_deref() == Some("up");
                // a resume may re-send events already handled
                let id = m.at_ms.map(|t| (t, up));
                let ps = &mut self.paths[path];
                if id.is_none_or(|id| !ps.upstream_handled.contains(&id)) {
                    if let Some(id) = id {
                        ps.upstream_handled.push_back(id);
                        if ps.upstream_handled.len() > 64 {
                            ps.upstream_handled.pop_front();
                        }
                    }
                    self.upstream_event(path, &m, up, epoch);
                    self.forward_ctl(frame);
                }
            }
            _ => {} // unknown control messages are ignored (forward compatible)
        }
    }

    /// A session on `path` ended (already logged by whoever retries it).
    fn on_end(&mut self, path: usize, end: &End) {
        self.checks_due();
        self.paths[path].up = false;
        self.sink.flush().unwrap_or_else(|e| die_io("flush", e));
        if self.paths.iter().all(|p| p.partial.is_none()) {
            self.checkpoint();
        }
        // the resumed session replays that bundle from its first record (its
        // records already written are deduplicated by (hash, index))
        self.paths[path].partial = None;
        if let End::BadFilter(why) = end {
            die(why);
        }
        if *end == End::Replaced {
            self.o.instance.renew();
            self.unchecked();
            log(&format!("{}another client connected with this API key and took over; exiting (status 3)", self.tag(path)));
            leave(3, "another client connected with this API key and took over");
        }
        if *end != End::Done {
            self.st.reconnects += 1;
        }
    }

    /// Two paths: count bundles that stayed one-path past PAIR_WAIT (their
    /// earliest-sighting time is their only copy's). Forget old hashes; not the
    /// last two minutes' where a server can send those again: one that was away
    /// (two paths) or one that is new to this folder.
    fn expire_seen(&mut self, now: u64) {
        let Some(seen) = self.seen.as_mut() else { return };
        let wait = PAIR_WAIT.as_nanos() as u64;
        while let Some(&(t, h)) = seen.pending.front() {
            if now.saturating_sub(t) < wait {
                break;
            }
            seen.pending.pop_front();
            if let Some(e) = seen.map.get(&h) {
                if !e.paired {
                    self.st.single += 1;
                    let rx = e.rx[0].max(e.rx[1]);
                    self.st.first_lag.push(e.first_recv.saturating_sub(rx) / 1000);
                }
            }
        }
        let (keep, sure) = (SEEN_KEEP.as_nanos() as u64, SEEN_SURE.as_nanos() as u64);
        let two = self.paths.len() > 1;
        let all = two || self.seen_until.is_some();
        while let Some(&(t, h)) = seen.order.front() {
            let (age, n) = (now.saturating_sub(t), seen.map.len());
            if age < keep && (n <= SEEN_MAX || all && age < sure && n <= SEEN_CAP) {
                break;
            }
            // (one path: the oldest are from two minutes before the start, and
            // the new server sends one)
            if two && age < sure && !std::mem::replace(&mut self.seen_full, true) {
                log(&format!("more than {SEEN_CAP} records in {} s: the older ones are forgotten early, so a server that was away can bring some of them a second time", SEEN_SURE.as_secs()));
            }
            seen.order.pop_front();
            seen.map.remove(&h);
        }
    }

    /// Forward a gap/upstream control frame to live consumers (`--unix`,
    /// `--stdout`); they skip types they do not handle (README "Frame format").
    fn forward_ctl(&mut self, f: &[u8]) {
        if let Some(on) = self.on.as_mut() {
            on.tell(Event::Control(f.get(CTL_HDR..).unwrap_or_default()));
            return;
        }
        // json / msgpack output: the control message in that format, so a
        // reader of `--stdout` / `--unix` never meets an mpx1 frame
        let rendered = match self.o.format {
            Format::Json | Format::Msgpack => match peraction::render_ctl(f.get(CTL_HDR..).unwrap_or_default(), self.o.format == Format::Json) {
                Some(r) => std::borrow::Cow::Owned(r),
                None => return,
            },
            _ => std::borrow::Cow::Borrowed(f),
        };
        if let Some(fan) = self.fan.as_ref() {
            fan.send(&rendered);
        }
        self.sink.write_ctl(&rendered).unwrap_or_else(|e| die_io("write", e));
    }

    /// An `upstream` control message: the server's feed was interrupted or
    /// came back. The seq stream stays contiguous across it, but the interval
    /// may be incomplete, which no seq can express. Logged, counted, written as a
    /// gap event.
    fn upstream_event(&mut self, path: usize, m: &Ctl, up: bool, epoch: u64) {
        let at = m.at_ms.map(|t| utc(t / 1000)).unwrap_or_else(|| "?".into());
        let after = m.after_seq.map(|s| s.to_string()).unwrap_or_else(|| "-".into());
        let tag = self.tag(path);
        let ps = &mut self.paths[path];
        // before a server's first record, its count of the time starts with the
        // server itself: how long the feed was away it cannot know
        let known = m.after_seq.is_some();
        if up && !known {
            ps.upstream_down = false;
            log(&format!("{tag}the server has its feed since {at}; how long it had been without it is not known"));
        } else if up {
            let d = m.down_ms.unwrap_or(0);
            if ps.upstream_down {
                ps.upstream_down_ms += d;
            }
            ps.upstream_down = false;
            log(&format!("{tag}upstream gap: the server's feed was interrupted for {d} ms, back at {at} (after seq {after}); the stream may be incomplete in that interval"));
        } else {
            if !ps.upstream_down {
                ps.upstream_outages += 1;
            }
            ps.upstream_down = true;
            log(&format!("{tag}UPSTREAM DOWN at {at} (after seq {after}): the server's feed is interrupted; records may be missing until it is back"));
        }
        self.gap_event(path, serde_json::json!({"kind": "upstream", "state": if up { "up" } else { "down" }, "epoch": epoch,
            "at_ms": m.at_ms, "down_ms": m.down_ms.filter(|_| known), "after_seq": m.after_seq, "recv_ms": now_ms()}));
    }

    /// The upstream state as `hello` / `hb` report it; catches an event that was
    /// missed (e.g. while this client was disconnected and not resuming).
    fn upstream_state(&mut self, path: usize, up: bool, from: &str) {
        let tag = self.tag(path);
        let ps = &mut self.paths[path];
        if up == !ps.upstream_down {
            return;
        }
        if up {
            ps.upstream_down = false;
            log(&format!("{tag}upstream is back ({from}); the outage length is unknown here"));
        } else {
            ps.upstream_down = true;
            ps.upstream_outages += 1;
            log(&format!("{tag}UPSTREAM DOWN ({from}): the server's feed is interrupted; records may be missing until it is back"));
        }
        self.gap_event(path, serde_json::json!({"kind": "upstream", "state": if up { "up" } else { "down" }, "source": from, "recv_ms": now_ms()}));
    }
}

/// Append one gap event to `<out>/gaps.ndjson` (not with `--stdout`).
fn gap_event(o: &Opts, j: serde_json::Value) {
    let Some(dir) = o.out.as_ref().filter(|_| !o.stdout) else { return };
    match OpenOptions::new().create(true).append(true).open(dir.join(GAPS_FILE)) {
        Ok(mut f) => {
            let _ = writeln!(f, "{j}");
        }
        Err(e) => log(&format!("cannot append to {}: {e}", dir.join(GAPS_FILE).display())),
    }
}

struct StopOnDrop<'a>(&'a AtomicBool);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Relaxed);
    }
}

/// What a path thread needs of the run it belongs to.
struct Lane<'a> {
    o: &'a Opts,
    tls: &'a Arc<rustls::ClientConfig>,
    shared: &'a Shared,
    tx: SyncSender<(usize, EmitMsg)>,
    stop: &'a AtomicBool,
    /// checks records before they go out (`--verify async` / `strict`)
    pool: Option<&'a VerifyPool>,
}

/// Two paths (or one path with per-action verification): one thread per path
/// runs sessions back to back (with its own
/// backoff) and sends every event to the merger on the main thread.
fn path_loop(l: &Lane<'_>, path: usize) {
    let (o, stop) = (l.o, l.stop);
    let next = std::cell::Cell::new(0u64);
    let id = || next.replace(next.get() + 1);
    let send = |ev: OwnedEv| l.tx.send((path, EmitMsg::Ev { id: id(), ev, pooled: None })).is_ok();
    let send_run = |run: &mut Run, bundle: (u64, bool)| -> bool {
        let run = std::mem::take(run);
        // of a huge bundle only the runs with a multi-signature action have a
        // check to make; the others must not queue between the checks of others
        let unchecked = run.huge && run.each().all(|(f, _)| peraction::Act::parse(f).is_none_or(|a| a.signed()));
        let Some(pool) = l.pool.filter(|_| !unchecked) else { return send(OwnedEv::Acts { path, run, checked: None }) };
        // the event first, so its result always comes after it
        let id = id();
        let ev = OwnedEv::Acts { path, run: Run::default(), checked: None };
        let ok = l.tx.send((path, EmitMsg::Ev { id, ev, pooled: Some(bundle) })).is_ok();
        if ok {
            pool.submit(id, path, run, &l.tx);
        }
        ok
    };
    let most = |huge: bool| if l.pool.is_some() && !huge { RUN_CHECK } else { RUN_PLAIN };
    // the held records of one bundle, now that it is clear whether it is huge
    let send_held = |held: &mut Run, huge: bool| -> bool {
        let (all, mut run) = (std::mem::take(held), Run { huge, ..Default::default() });
        let mut bundle = (0, false);
        for (f, t) in all.each() {
            run.push(f, t);
            bundle = peraction::Act::parse(f).map_or(bundle, |a| (a.seq, a.last()));
            if (run.recv.len() >= most(huge) || run.frames.len() >= RUN_BYTES) && !send_run(&mut run, bundle) {
                return false;
            }
            run.huge = huge;
        }
        run.recv.is_empty() || send_run(&mut run, bundle)
    };
    let sized = o.verify && o.verify_order != VerifyOrder::Strict;
    let mut backoff = Backoff::default();
    while !stop.load(Relaxed) {
        let (t0, mut got) = (Instant::now(), false);
        // the run being collected, its bundle, and whether it is the first since a quiet moment
        let (mut run, mut bundle, mut first) = (Run::default(), (0, false), true);
        // records held until it is clear whether their bundle is huge
        let (mut sizer, mut held) = (Sizer::default(), Run::default());
        let end = transport(o, path, l.tls, l.shared, &mut |ev| {
            got |= matches!(&ev, Ev::Frame { frame, .. } if frame.get(4) != Some(&T_CTL));
            let (act, size) = match &ev {
                Ev::Frame { frame, recv_ns, .. } => peraction::Act::parse(frame).map(|a| ((a.seq, a.last()), if sized { sizer.add(&a, frame.len(), *recv_ns) } else { Size::Fits })),
                _ => None,
            }
            .unzip();
            // another bundle, something else, or nothing for a while
            if act.is_none_or(|a| a.0 != bundle.0) && !((held.recv.is_empty() || send_held(&mut held, false)) && (run.recv.is_empty() || send_run(&mut run, bundle))) {
                return Flow::Stop(End::Done);
            }
            let ok = match (ev, act) {
                (Ev::Frame { frame, recv_ns, .. }, Some(a)) if size == Some(Size::Maybe) => {
                    bundle = a;
                    // (records sent before this one go first)
                    let ok = run.recv.is_empty() || send_run(&mut run, bundle);
                    held.push(frame, recv_ns);
                    ok
                }
                (Ev::Frame { frame, recv_ns, more, .. }, Some(a)) => {
                    let huge = size == Some(Size::Huge);
                    if !held.recv.is_empty() && !send_held(&mut held, huge) {
                        return Flow::Stop(End::Done);
                    }
                    if run.huge != huge && !run.recv.is_empty() && !send_run(&mut run, bundle) {
                        return Flow::Stop(End::Done);
                    }
                    run.huge = huge;
                    run.push(frame, recv_ns);
                    bundle = a;
                    // the first record does not wait for the ones behind it
                    let go = !more || first || a.1 || run.recv.len() >= most(huge) || run.frames.len() >= RUN_BYTES;
                    first = !more;
                    !go || send_run(&mut run, bundle)
                }
                (Ev::Idle, _) => !stop.load(Relaxed),
                (Ev::Hello { path, epoch, head, upstream }, _) => send(OwnedEv::Hello { path, epoch, head, upstream }),
                (Ev::Frame { path, frame, recv_ns, .. }, None) => send(OwnedEv::Frame { path, frame: std::mem::take(frame), recv_ns }),
            };
            if !ok || stop.load(Relaxed) {
                return Flow::Stop(End::Done);
            }
            Flow::Go
        });
        if !((held.recv.is_empty() || send_held(&mut held, false)) && (run.recv.is_empty() || send_run(&mut run, bundle))) {
            return;
        }
        let wait = backoff.wait(&end, t0.elapsed(), got);
        let tag = if o.paths.len() > 1 { format!("[path {}] ", path + 1) } else { String::new() };
        let last = matches!(end, End::Replaced | End::Done | End::BadFilter(_));
        if !last {
            log(&format!("{tag}{}; retrying in {} ms", end.why(), wait.as_millis()));
        }
        if !send(OwnedEv::End { path, end }) || last {
            return;
        }
        let until = Instant::now() + wait;
        while Instant::now() < until && !stop.load(Relaxed) {
            std::thread::sleep(Duration::from_millis(50).min(until.saturating_duration_since(Instant::now())));
        }
    }
}

/// The first bytes of a v1 server's JSON-lines reply.
const V1_PREFIX: &[u8; 4] = b"{\"t\"";

fn looks_like_v1(first: &[u8]) -> bool {
    first.starts_with(V1_PREFIX)
}

/// Peek at what is buffered (up to 4 bytes) without consuming it. If a TLS
/// record split the first 4 bytes, the prefix check simply does not match and
/// a v1 reply then fails the frame-length check instead (a Retry, not a hang).
trait PeekHead {
    fn fill_buf_peek(&mut self) -> io::Result<Vec<u8>>;
}

impl<R: Read> PeekHead for BufReader<R> {
    fn fill_buf_peek(&mut self) -> io::Result<Vec<u8>> {
        use std::io::BufRead;
        let b = self.fill_buf()?;
        Ok(b[..b.len().min(4)].to_vec())
    }
}

fn maybe_status(o: &Opts, st: &mut Stats, paths: &mut [PathSt], pos: &Pos, connected: bool) {
    let since = *st.since.get_or_insert_with(Instant::now);
    let el = since.elapsed();
    if el < Duration::from_secs(o.status_secs) {
        return;
    }
    let secs = el.as_secs_f64();
    let ms = |x: Option<u64>| x.map(|v| format!("{:.2}", v as f64 / 1000.0)).unwrap_or_else(|| "-".into());
    let (p50, p90, p99) = (pct(&mut st.lags, 0.5), pct(&mut st.lags, 0.9), pct(&mut st.lags, 0.99));
    let (w50, w99) = (pct(&mut st.wire, 0.5), pct(&mut st.wire, 0.99));
    let fmt = |x: Option<u64>| x.map(|v| v.to_string()).unwrap_or_else(|| "-".into());
    // of the servers with an open session: nobody else knows
    let feed = |p: &PathSt| p.up.then_some(!p.upstream_down as u8);
    let up = paths.iter().filter_map(feed).min();
    let outages: u64 = paths.iter().map(|p| p.upstream_outages).sum();
    let down_ms: u64 = paths.iter().map(|p| p.upstream_down_ms).sum();
    let mut line = format!(
        "status connected={} seq={} rec/s={:.1} MB/s={:.2} rx->here_ms p50={} p90={} p99={} send->here_ms p50={} p99={} gaps={} missing={} dups={} reconnects={} upstream={} upstream_outages={} upstream_down_ms={}",
        connected as u8, fmt(pos.seq), st.records as f64 / secs, st.bytes as f64 / secs / 1e6,
        ms(p50), ms(p90), ms(p99), ms(w50), ms(w99), st.gaps, st.missing, st.dups, st.reconnects,
        up.map_or("-".into(), |u| u.to_string()), outages, down_ms
    );
    let mut j = serde_json::json!({
        "ts": now_ms(), "connected": connected, "epoch": pos.epoch, "seq": pos.seq, "secs": secs,
        "records": st.records, "bytes": st.bytes,
        "lag_us_p50": p50, "lag_us_p90": p90, "lag_us_p99": p99, "lag_us_max": st.lags.last(),
        "wire_us_p50": w50, "wire_us_p99": w99,
        "gaps": st.gaps, "missing": st.missing, "dups": st.dups, "reconnects": st.reconnects,
        "upstream": up, "upstream_outages": outages, "upstream_down_ms": down_ms,
    });
    if o.per_action {
        let (v50, v99) = (pct(&mut st.verify_us, 0.5), pct(&mut st.verify_us, 0.99));
        let (r50, r95, r99) = (pct(&mut st.ready, 0.5), pct(&mut st.ready, 0.95), pct(&mut st.ready, 0.99));
        line.push_str(&format!(" verified={} bad_sig={} unverifiable={} not_checked={} verify_us p50={} p99={} ready_ms p50={} p95={} p99={}",
            st.verified, st.bad_sig, st.unverifiable, st.not_checked, fmt(v50), fmt(v99), ms(r50), ms(r95), ms(r99)));
        j["ready_us_p50"] = serde_json::json!(r50);
        j["ready_us_p95"] = serde_json::json!(r95);
        j["ready_us_p99"] = serde_json::json!(r99);
        st.ready.clear();
        j["verified"] = serde_json::json!(st.verified);
        j["bad_sig"] = serde_json::json!(st.bad_sig);
        j["unverifiable"] = serde_json::json!(st.unverifiable);
        j["not_checked"] = serde_json::json!(st.not_checked);
        j["verify_us_p50"] = serde_json::json!(v50);
        j["verify_us_p99"] = serde_json::json!(v99);
        st.verify_us.clear();
    }
    if paths.len() > 1 {
        let (f50, f95, f99) = (pct(&mut st.first_lag, 0.5), pct(&mut st.first_lag, 0.95), pct(&mut st.first_lag, 0.99));
        st.rx_delta.sort_unstable();
        let d50 = st.rx_delta.get(st.rx_delta.len().saturating_sub(1) / 2).copied();
        line.push_str(&format!(" first_ms p50={} p95={} p99={} single={} rx2-rx1_ms p50={}", ms(f50), ms(f95), ms(f99), st.single,
            d50.map(|d| format!("{:.2}", d as f64 / 1000.0)).unwrap_or_else(|| "-".into())));
        let mut pj = Vec::new();
        for (i, p) in paths.iter_mut().enumerate() {
            let share = if p.copies > 0 { 100.0 * p.firsts as f64 / (st.records.max(1)) as f64 } else { 0.0 };
            let (l50, l99) = (pct(&mut p.loser_lag, 0.5), pct(&mut p.loser_lag, 0.99));
            line.push_str(&format!(" p{}: seq={} copies={} first={} win%={:.1} late_ms p50={} p99={} connected={} upstream={} gaps={} missing={}", i + 1, fmt(p.pos.seq), p.copies, p.firsts, share, ms(l50), ms(l99),
                p.up as u8, feed(p).map_or("-".into(), |u| u.to_string()), p.gaps, p.missing));
            pj.push(serde_json::json!({"path": i + 1, "epoch": p.pos.epoch, "seq": p.pos.seq, "copies": p.copies, "firsts": p.firsts,
                "win_pct": share, "late_us_p50": l50, "late_us_p99": l99, "firsts_total": p.firsts_total, "copies_total": p.copies_total,
                "connected": p.up, "upstream": feed(p), "gaps": p.gaps, "missing": p.missing}));
            p.copies = 0;
            p.firsts = 0;
            p.loser_lag.clear();
        }
        j["paths"] = serde_json::json!(pj);
        j["first_us_p50"] = serde_json::json!(f50);
        j["first_us_p95"] = serde_json::json!(f95);
        j["first_us_p99"] = serde_json::json!(f99);
        j["single"] = serde_json::json!(st.single);
        j["rx_delta_us_p50"] = serde_json::json!(d50);
    }
    log(&line);
    if let Some(p) = &o.stats_file {
        if let Err(e) = OpenOptions::new().create(true).append(true).open(p).and_then(|mut f| writeln!(f, "{j}")) {
            log(&format!("cannot write to {}: {e}", p.display()));
        }
    }
    // interval counters reset; gap/dup/reconnect totals are cumulative
    st.records = 0;
    st.bytes = 0;
    st.lags.clear();
    st.wire.clear();
    st.first_lag.clear();
    st.rx_delta.clear();
    st.since = Some(Instant::now());
}

/// The `firstlight` program.
#[doc(hidden)]
pub fn program(args: Vec<String>) {
    run(parse_opts(args, false), None)
}

fn run<'a>(mut o: Opts, on: Option<Handler<'a>>) {
    // One process per output directory: held for the whole run, released by
    // the kernel when the process exits (however it exits).
    let _lock = o.out.clone().filter(|_| !o.stdout).as_deref().map(|dir| {
        if let Err(e) = fs::create_dir_all(dir) {
            die(&format!("create {}: {e}", dir.display()));
        }
        let f = OpenOptions::new().create(true).truncate(false).write(true).open(dir.join(LOCK_FILE))
            .unwrap_or_else(|e| die(&format!("open lock file in {}: {e}", dir.display())));
        if f.try_lock().is_err() {
            die(&format!("another firstlight is already writing to {}", dir.display()));
        }
        o.instance = Instance::of_folder(dir);
        o.filter_known = AtomicBool::new(o.filter_worked_before());
        f
    });
    let tls: Vec<Arc<rustls::ClientConfig>> = o.paths.iter()
        .map(|p| tls_config(p.fingerprints.clone(), o.ca_file.as_deref()).unwrap_or_else(|e| die(&format!("TLS setup: {e}"))))
        .collect();
    let fan = o.unix.as_ref().map(|p| Fanout::listen(p).unwrap_or_else(|e| die(&format!("listen on {}: {e}", p.display()))));
    let append = |p: &PathBuf| OpenOptions::new().create(true).append(true).open(p).unwrap_or_else(|e| die(&format!("open {}: {e}", p.display())));
    let trace = o.trace.as_ref().map(|p| BufWriter::with_capacity(1 << 16, append(p)));
    // (opened for each status, so that it can be moved away)
    if let Some(p) = &o.stats_file {
        append(p);
    }
    let servers: Vec<&str> = o.paths.iter().map(|p| p.server.as_str()).collect();
    let trust: Vec<&str> = o.paths.iter().map(|p| if !p.fingerprints.is_empty() { "pinned" } else if o.ca_file.is_some() { "ca-file" } else { "public-ca" }).collect();
    let jdesc = if !o.json_direct && o.format == Format::Json { " (FIRSTLIGHT_JSON_DIRECT=0)" } else { "" };
    log(&format!("firstlight {VERSION} (protocol v{}, {FORMAT}) starting; server {} (tls {}) out {}{}{jdesc}",
        proto_for(o.filter.as_ref()), servers.join(" + "), trust.join(" + "),
        if o.stdout { "<stdout>".to_string() } else { o.out.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "-".into()) },
        o.filter.as_ref().map(|f| format!(" filter {f}")).unwrap_or_default()));

    if o.verify && o.verify_order == VerifyOrder::After {
        log("--verify after: records are handed over BEFORE their signer is checked (\"verify\":\"pending\"); a \"check\" record follows for each of them. Do not trust the sender of an action until its check says ok");
    }

    let out = o.out.clone().filter(|_| !o.stdout);
    let servers = Servers::load(out.as_deref());
    let mut sink = Sink::new(out, o.stdout && on.is_none(), o.format);
    let two = o.paths.len() > 1;
    // whole bundles on one path: what a kill left behind the checkpoint is kept
    let whole = matches!(o.format, Format::Frames | Format::Bundles) && !o.per_action && !two;
    sink.tail = whole.then_some(o.filter.is_some());
    let placed = servers.place(&sink.recover().unwrap_or_else(|e| die_io("checkpoint recovery", e)), &o.paths);
    let resumed = !two && servers.moving();
    let moved = resumed || placed.iter().any(|p| p.1);
    // per-action: a bundle's records are deduplicated by (hash, index) even on
    // one path (a reconnect replays a bundle the client had in part)
    let mut seen = (two || o.per_action || moved).then(Seen::default);
    if let Some(s) = seen.as_mut() {
        // a restart must not write again what the faster path (or another
        // server) already wrote
        let now = now_ns();
        let since = (two || moved).then_some(now - SEEN_SURE.as_nanos() as u64);
        for h in sink.keys_on_disk(if since.is_some() { SEEN_CAP } else { SEEN_MAX / 2 }, since) {
            s.map.insert(h, SeenE { first_path: 0, first_recv: now, rx: [1, 1], paired: true });
            s.order.push_back((now, h));
        }
    }
    let shared: Shared = Arc::new(Mutex::new(placed.iter().map(|p| p.0).collect()));
    let paths: Vec<PathSt> = placed.iter().map(|&(pos, moved)| PathSt { pos, moved, fresh: if resumed && pos.seq.is_none() { Fresh::NewServer } else { Fresh::No }, ..Default::default() }).collect();
    let deadline = o.max_secs.map(|s| Instant::now() + Duration::from_secs(s));
    // per-action with verification: the threaded path (reader -> verify pool
    // -> merger), on one path too
    let pool = (o.per_action && o.verify).then(|| VerifyPool::start(o.verify_threads, Render { format: o.format, json_direct: o.json_direct, two, order: o.verify_order }));
    // bounded in frames: 16 x the server's 4 MiB record cap is the worst
    // case (typically ~2 MB; per-action with verification adds VERIFY_QUEUE
    // runs of at most RUN_PLAIN records, no whole TX records); a slow disk
    // back-pressures both sockets
    let (tx, rx) = sync_channel::<(usize, EmitMsg)>(if pool.is_some() { VERIFY_QUEUE } else { 16 });
    let order = o.verify_order;
    let late = pool.as_ref().filter(|_| order == VerifyOrder::After).map(|pool| After { pool, done: tx.clone(), path: 0, run: Run::default(), due: false, out: 0 });
    let mut m = Merger { o: &o, sink, fan, trace, st: Stats::default(), paths, shared: shared.clone(), seen,
        seen_until: (moved && !two).then(|| Instant::now() + SEEN_SURE), seen_full: false, servers, last_save: Instant::now(), deadline, json_buf: Vec::new(), busy: false, flushed: Instant::now(), after: late, on: on.map(|f| Caller { f, stopped: false }) };

    if !o.threaded() {
        // one path: the merger runs inline on the reading thread (no hop)
        let mut backoff = Backoff::default();
        loop {
            let (t0, before) = (Instant::now(), m.paths[0].copies_total);
            let end = transport(&o, 0, &tls[0], &shared, &mut |ev| m.handle(ev));
            m.on_end(0, &end);
            if end == End::Done || m.stopped() {
                let pos = m.paths[0].pos;
                maybe_status(&o, &mut m.st, &mut m.paths, &pos, false);
                log(if m.stopped() { "stopped" } else { "max-secs reached; exiting" });
                return;
            }
            let wait = backoff.wait(&end, t0.elapsed(), m.paths[0].copies_total > before);
            log(&format!("{}; retrying in {} ms", end.why(), wait.as_millis()));
            if deadline.is_some_and(|d| Instant::now() + wait >= d) {
                log("max-secs reached; exiting");
                return;
            }
            let until = Instant::now() + wait;
            loop {
                m.status();
                let left = until.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                std::thread::sleep(left.min(Duration::from_millis(500)));
            }
        }
    }

    // two paths: a reader thread per path, the merger here
    let stop = std::sync::atomic::AtomicBool::new(false);
    let (o, shared, pool, tls, stop) = (&o, &shared, pool.as_ref(), &tls, &stop);
    std::thread::scope(move |sc| {
        // however this ends, the readers end too (they also see `rx` go)
        let _stop = StopOnDrop(stop);
        for (i, t) in tls.iter().enumerate() {
            let lane = Lane { o, tls: t, shared, tx: tx.clone(), stop, pool: pool.filter(|_| order != VerifyOrder::After) };
            let spawned = std::thread::Builder::new().name(format!("path{}", i + 1)).spawn_scoped(sc, move || path_loop(&lane, i));
            if let Err(e) = spawned {
                die_io("start a reader thread", e);
            }
        }
        drop(tx);
        let mut em = [Emitter::default(), Emitter::default()];
        let mut out = Vec::new();
        let mut take = |m: &mut Merger<'_>, (path, msg): (usize, EmitMsg)| -> bool {
            if order == VerifyOrder::After {
                if let EmitMsg::Done(_, c) = msg {
                    if let Some(a) = m.after.as_mut() {
                        a.out -= 1;
                    }
                    m.checks(path, c);
                    return !m.stopped();
                }
            }
            em[path].take(msg);
            em[path].release(order, &mut out);
            let mut go = true;
            for ev in out.drain(..) {
                go &= match ev {
                    OwnedEv::Hello { path, epoch, head, upstream } => matches!(m.handle(Ev::Hello { path, epoch, head, upstream }), Flow::Go),
                    OwnedEv::Frame { path, mut frame, recv_ns } => matches!(m.handle(Ev::Frame { path, frame: &mut frame, recv_ns, more: true }), Flow::Go),
                    OwnedEv::Acts { path, run, checked } => {
                        m.on_acts(path, run, checked);
                        !m.over()
                    }
                    OwnedEv::End { path, end } => {
                        m.on_end(path, &end);
                        true
                    }
                };
            }
            go
        };
        loop {
            let go = match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(msg) => {
                    let mut go = take(&mut m, msg);
                    // drain what is already queued, then flush once
                    while go {
                        match rx.try_recv() {
                            Ok(msg) => go = take(&mut m, msg),
                            Err(_) => break,
                        }
                    }
                    go
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => true,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => false,
            };
            m.after(false);
            if !go || deadline.is_some_and(|d| Instant::now() >= d) {
                stop.store(true, Relaxed);
                // the checks of what went out still belong to it
                m.checks_due();
                m.check_after();
                let until = Instant::now() + Duration::from_secs(5);
                while m.after.as_ref().is_some_and(|a| a.out > 0) {
                    match rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
                        Ok(msg @ (_, EmitMsg::Done(..))) => drop(take(&mut m, msg)),
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
                m.unchecked();
                m.checkpoint();
                let pos = m.paths[0].pos;
                maybe_status(o, &mut m.st, &mut m.paths, &pos, false);
                log(if m.stopped() { "stopped" } else { "max-secs reached; exiting" });
                if m.on.is_some() {
                    return;
                }
                // the readers may sit in a blocking read for up to the read
                // timeout; everything durable is written, so leave now
                std::process::exit(0);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn tx(flags: u8, seq: u64, rx_ns: u64, payload: &[u8]) -> Vec<u8> {
        let mut v = ((TX_HDR - 4 + payload.len()) as u32).to_le_bytes().to_vec();
        v.extend_from_slice(&[T_TX, flags]);
        v.extend_from_slice(&3u16.to_le_bytes());
        v.extend_from_slice(&seq.to_le_bytes());
        v.extend_from_slice(&rx_ns.to_le_bytes());
        v.extend_from_slice(&7u64.to_le_bytes());
        v.extend_from_slice(&[9u8; 32]);
        v.extend_from_slice(payload);
        v
    }

    #[test]
    fn a_signature_behind_a_record_does_not_hold_it_back() {
        let f = |t: u8, n: usize| [&((n + 4) as u32).to_le_bytes()[..], &[t, 0, 0, 0], &vec![9; n][..]].concat();
        let (sig, rec) = (f(signed::T_SIG, 120), f(1, 50));
        assert!(!more_to_come(&[]));
        assert!(more_to_come(&rec));
        for cut in 0..=sig.len() {
            assert!(!more_to_come(&sig[..cut]), "{cut}");
        }
        assert!(!more_to_come(&[&sig[..], &sig].concat()));
        assert!(more_to_come(&[&sig[..], &rec].concat()));
        // a record that is only begun is not there yet: nothing waits for its rest
        for cut in 0..rec.len() {
            assert!(!more_to_come(&rec[..cut]), "{cut}");
            assert!(!more_to_come(&[&sig[..], &rec[..cut]].concat()), "{cut}");
        }
    }

    #[test]
    fn actions_flag_builds_the_v4_filter_and_records_are_handled_like_tx() {
        let f = parse_filter(Some("0"), Some("order"), true).unwrap().unwrap();
        assert_eq!(f["mode"], "actions");
        assert_eq!(proto_for(Some(&f)), PROTO_ACTIONS);
        assert_eq!(proto_for(parse_filter(Some("0"), None, false).unwrap().as_ref()), PROTO_FILTER);
        assert_eq!(proto_for(None), PROTO);
        assert!(parse_filter(None, None, true).is_err(), "--actions alone is refused");
        // an ACTS record: the TX header (type 0x03), never LZ4, written as is
        let mut a = tx(0, 9, 1_795_000_000_000_000_000, &[4, 0, 1, 0, 3, 0, 0, 0, 1, 2, 3]);
        a[4] = T_ACTS;
        let h = tx_hdr(&a).unwrap();
        assert_eq!(h.seq, 9);
        assert_eq!(as_bundle_record(&a).unwrap(), a);
        a[5] |= F_LZ4; // even if a server set it, an ACTS payload is not unpacked
        assert_eq!(as_bundle_record(&a).unwrap(), a);
    }

    #[test]
    fn filter_flags_build_the_v3_filter() {
        assert_eq!(parse_filter(None, None, false).unwrap(), None);
        let f = parse_filter(Some("0, 5"), Some("order,modify"), false).unwrap().unwrap();
        assert_eq!(f, serde_json::json!({"mode": "bundle", "assets": [0, 5], "kinds": ["order", "modify"]}));
        assert_eq!(parse_filter(Some("3"), None, false).unwrap().unwrap()["assets"], serde_json::json!([3]));
        assert!(parse_filter(Some("btc"), None, false).is_err());
        assert!(parse_filter(None, Some("or der"), false).is_err());
        assert!(parse_filter(None, Some(","), false).is_err());
    }

    #[test]
    fn checkpoint_carries_one_position_per_path_and_reads_v02_files() {
        let dir = std::env::temp_dir().join(format!("hlml-2path-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut s = Sink::new(Some(dir.clone()), false, Format::Frames);
        let (a, b) = (Pos { epoch: 7, seq: Some(41) }, Pos { epoch: 9, seq: None });
        s.write("20261121/20", &tx(0, 41, 1, b"x"), &[a, b]).unwrap();
        s.checkpoint(&[a, b]).unwrap();
        let st = fs::read_to_string(dir.join(STATE_FILE)).unwrap();
        assert_eq!(st.trim(), format!("7 41 20261121/20 {} 9 -", tx(0, 41, 1, b"x").len()));
        assert_eq!(Sink::new(Some(dir.clone()), false, Format::Frames).recover().unwrap(), vec![a, b]);
        // a one-path checkpoint reads too; 5 fields is malformed
        fs::write(dir.join(STATE_FILE), "7 41 - 0\n").unwrap();
        assert_eq!(Sink::new(Some(dir.clone()), false, Format::Frames).recover().unwrap(), vec![a]);
        fs::write(dir.join(STATE_FILE), "7 41 - 0 9\n").unwrap();
        assert!(Sink::new(Some(dir.clone()), false, Format::Frames).recover().is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    fn tx_h(flags: u8, seq: u64, rx_ns: u64, hash: u8, payload: &[u8]) -> Vec<u8> {
        let mut f = tx(flags, seq, rx_ns, payload);
        f[32..64].copy_from_slice(&[hash; 32]);
        f
    }

    #[test]
    fn a_restart_finds_the_hashes_already_on_disk() {
        let dir = std::env::temp_dir().join(format!("hlml-seed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut s = Sink::new(Some(dir.clone()), false, Format::Frames);
        let p = [Pos { epoch: 1, seq: None }];
        s.write("20261121/19", &tx_h(0, 1, 1, 0xa1, b"one"), &p).unwrap();
        s.write("20261121/20", &tx_h(0, 2, 1, 0xa2, &[7u8; 5000]), &p).unwrap();
        s.write("20261121/20", &tx_h(0, 3, 1, 0xa3, b"three"), &p).unwrap();
        s.checkpoint(&[Pos { epoch: 1, seq: Some(3) }]).unwrap();
        let mut s2 = Sink::new(Some(dir.clone()), false, Format::Frames);
        s2.recover().unwrap();
        // a record the faster path wrote in the NEXT hour before the kill
        OpenOptions::new().create(true).append(true).open(dir.join("frames/20261121/21")).unwrap().write_all(&tx_h(0, 4, 1, 0xa4, b"four")).unwrap();
        let w = |b: u8| ([b; 32], WHOLE);
        assert_eq!(s2.keys_on_disk(100, Some(0)), vec![w(0xa1), w(0xa2), w(0xa3), w(0xa4)], "previous hour, this one, the next");
        assert_eq!(s2.keys_on_disk(2, Some(0)), vec![w(0xa3), w(0xa4)], "newest kept");
        fs::remove_file(dir.join("frames/20261121/21")).unwrap();
        // runs that write nothing keep the hour for the next one
        let state = fs::read_to_string(dir.join(STATE_FILE)).unwrap();
        for _ in 0..2 {
            let mut idle = Sink::new(Some(dir.clone()), false, Format::Frames);
            let p = idle.recover().unwrap();
            idle.checkpoint(&p).unwrap();
            assert_eq!(fs::read_to_string(dir.join(STATE_FILE)).unwrap(), state);
            assert_eq!(idle.keys_on_disk(100, Some(0)), vec![w(0xa1), w(0xa2), w(0xa3)]);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// Hour files of two formats in one directory: (path, bytes written).
    fn write_as(dir: &Path, f: Format, seq: u64, n: usize) -> PathBuf {
        let mut s = Sink::new(Some(dir.to_path_buf()), false, f);
        s.recover().unwrap();
        let p = |q| [Pos { epoch: 7, seq: Some(q) }];
        s.write("20261223/1", &vec![b'x'; n], &p(seq - 1)).unwrap();
        s.checkpoint(&p(seq)).unwrap();
        dir.join(s.sub).join("20261223/1")
    }

    fn size(p: &Path) -> u64 {
        fs::metadata(p).unwrap().len()
    }

    #[test]
    fn a_format_switch_and_back_cuts_no_hour_file() {
        let dir = std::env::temp_dir().join(format!("fl-fmt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let frames = write_as(&dir, Format::Frames, 10, 5000);
        let json = write_as(&dir, Format::Json, 11, 70);
        assert_eq!((size(&frames), size(&json)), (5000, 70));
        // back within the hour: the checkpoint's offset (70) is json's, not ours
        assert_eq!(size(&write_as(&dir, Format::Frames, 12, 100)), 5100);
        assert_eq!(size(&json), 70);
        // a kill leaves unrecorded bytes in frames; the next run writes json:
        // frames is cut to its own offset, the position is kept
        OpenOptions::new().append(true).open(&frames).unwrap().write_all(b"half a record").unwrap();
        let mut s = Sink::new(Some(dir.clone()), false, Format::Json);
        assert_eq!(s.recover().unwrap(), vec![Pos { epoch: 7, seq: Some(12) }]);
        assert_eq!((size(&frames), size(&json)), (5100, 70));
        assert_eq!(fs::read_to_string(dir.join(STATE_FILE)).unwrap(), "7 12 - 0\n");
        // killed before it wrote anything, and back again: still nothing lost
        let mut s = Sink::new(Some(dir.clone()), false, Format::Frames);
        assert_eq!(s.recover().unwrap(), vec![Pos { epoch: 7, seq: Some(12) }]);
        assert_eq!((size(&frames), size(&json)), (5100, 70));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_format_switch_after_an_older_client_cuts_no_hour_file() {
        let dir = std::env::temp_dir().join(format!("fl-fmt-old-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        write_as(&dir, Format::Frames, 10, 5000);
        std::thread::sleep(Duration::from_millis(30));
        let json = write_as(&dir, Format::Json, 11, 70);
        // what 1.1.0 leaves: the checkpoint, and no note of the format
        fs::remove_file(dir.join(FORMAT_FILE)).unwrap();
        assert_eq!(size(&write_as(&dir, Format::Frames, 12, 100)), 5100);
        assert_eq!(size(&json), 70);
        let _ = fs::remove_dir_all(&dir);
    }

    fn opts(paths: usize, out: Option<PathBuf>, filter: Option<serde_json::Value>) -> Opts {
        let pc = |i: usize| PathCfg { server: format!("127.0.0.1:{}", 1 + i), fingerprints: vec![[0; 32]], key: "k".into() };
        Opts { instance: Instance::random(), sign_roots: Vec::new(), allow_unsigned: false, filter_known: AtomicBool::new(false), worked: Default::default(), no_filter: Default::default(), unproven: Default::default(), paths: (0..paths).map(pc).collect(), filter, per_action: false, decoded: false, verify: true, verify_order: VerifyOrder::Async, verify_threads: 1, ca_file: None, out, format: Format::Frames, json_direct: true, unix: None, stdout: false,
            trace: None, status_secs: 3600, stats_file: None, max_secs: None }
    }

    fn merger<'a>(o: &'a Opts, dir: &Path) -> Merger<'a> {
        let n = o.paths.len();
        Merger { o, sink: Sink::new(Some(dir.to_path_buf()), false, Format::Frames), fan: None, trace: None, st: Stats::default(),
            paths: (0..n).map(|_| PathSt::default()).collect(), shared: Arc::new(Mutex::new(vec![Pos::default(); n])),
            seen: (n > 1).then(Seen::default), seen_until: None, seen_full: false, servers: Servers::default(), last_save: Instant::now(), deadline: None, json_buf: Vec::new(), busy: false, flushed: Instant::now(), after: None, on: None }
    }

    fn feed(m: &mut Merger<'_>, path: usize, f: Vec<u8>, recv_ns: u64) {
        let mut f = f;
        let _ = m.handle(Ev::Frame { path, frame: &mut f, recv_ns, more: false });
    }

    fn written(dir: &Path) -> Vec<TxHdr> {
        let mut out = Vec::new();
        let mut files: Vec<PathBuf> = Vec::new();
        for d in fs::read_dir(dir.join("frames")).into_iter().flatten().flatten() {
            for f in fs::read_dir(d.path()).into_iter().flatten().flatten() {
                files.push(f.path());
            }
        }
        files.sort();
        for p in files {
            let b = fs::read(p).unwrap();
            let mut r = &b[..];
            let mut buf = Vec::new();
            while read_frame(&mut r, &mut buf).is_ok() {
                out.push(tx_hdr(&buf).unwrap());
            }
        }
        out
    }

    #[test]
    fn two_paths_write_the_first_copy_once_and_measure_the_loser() {
        let dir = std::env::temp_dir().join(format!("hlml-merge-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let o = opts(2, Some(dir.clone()), None);
        let mut m = merger(&o, &dir);
        let rx = now_ns() - 1_000_000_000;
        let _ = m.handle(Ev::Hello { path: 0, epoch: 100, head: Some(9), upstream: Some(1) });
        let _ = m.handle(Ev::Hello { path: 1, epoch: 200, head: Some(49), upstream: Some(1) });
        // A: path 1 first, path 2 3 ms later (its server saw it 1 ms later)
        feed(&mut m, 0, tx_h(0, 10, rx, 0xaa, b"A"), rx + 2_000_000);
        feed(&mut m, 1, tx_h(0, 50, rx + 1_000_000, 0xaa, b"A"), rx + 5_000_000);
        // B: path 2 first; path 1's copy comes later
        feed(&mut m, 1, tx_h(0, 51, rx + 10_000_000, 0xbb, b"B"), rx + 11_000_000);
        feed(&mut m, 0, tx_h(0, 11, rx + 9_000_000, 0xbb, b"B"), rx + 12_000_000);
        // C: only path 1
        feed(&mut m, 0, tx_h(0, 12, rx + 20_000_000, 0xcc, b"C"), rx + 21_000_000);
        m.sink.flush().unwrap();
        let w = written(&dir);
        assert_eq!(w.iter().map(|h| h.hash[0]).collect::<Vec<_>>()[..3], [0xaa, 0xbb, 0xcc], "each bundle once");
        assert_eq!(w[1].flags & F_PATH2, F_PATH2, "B came from path 2 and is marked");
        assert_eq!(w[0].flags & F_PATH2, 0);
        assert_eq!((m.paths[0].firsts, m.paths[1].firsts, m.paths[0].copies, m.paths[1].copies), (2, 1, 3, 2));
        assert_eq!(m.paths[0].firsts_total, 2);
        assert_eq!(m.paths[1].loser_lag, vec![3_000], "path 2's copy of A was 3 ms late");
        assert_eq!(m.paths[0].loser_lag, vec![1_000], "path 1's copy of B was 1 ms late");
        // earliest sighting: A first here at rx+2ms vs the earlier server rx (path 1) = 2 ms;
        // B: first here rx+11ms vs the earlier rx (path 1's, rx+9ms) = 2 ms
        assert_eq!(m.st.first_lag, vec![2_000, 2_000]);
        assert_eq!(m.st.rx_delta, vec![1_000, 1_000]);
        assert_eq!((m.paths[0].pos.seq, m.paths[1].pos.seq), (Some(12), Some(51)), "both positions advance, dup copies included");
        // near an hour boundary a record stamped in the older hour goes to the
        // newest hour file already open (no flip-flop)
        let next_h = (rx / 3_600_000_000_000 + 1) * 3_600_000_000_000;
        feed(&mut m, 0, tx_h(0, 13, next_h + 1_000, 0xdd, b"D"), rx + 30_000_000);
        feed(&mut m, 1, tx_h(0, 52, next_h - 1_000, 0xee, b"E"), rx + 31_000_000);
        assert_eq!(m.sink.cur, hour_of(next_h), "E stayed in the newer file");
        // but a record two hours older keeps its own hour (no unbounded pull)
        feed(&mut m, 1, tx_h(0, 53, next_h - 7_200_000_000_000, 0xef, b"F"), rx + 32_000_000);
        assert_eq!(m.sink.cur, hour_of(next_h - 7_200_000_000_000));
        m.sink.flush().unwrap();
        let w = written(&dir);
        let mut got: Vec<u8> = w.iter().map(|h| h.hash[0]).collect();
        got.sort_unstable();
        assert_eq!(got, vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xef]);
        // C pairs never: counted as one-path after PAIR_WAIT
        m.expire_seen(rx + 21_000_000 + PAIR_WAIT.as_nanos() as u64 + 1);
        assert!(m.seen.as_ref().unwrap().map.contains_key(&([0xaa; 32], WHOLE)), "hashes are kept past PAIR_WAIT (late copies are still dropped)");
        assert_eq!(m.st.single, 1);
        assert_eq!(m.st.gaps, 0);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A server that was away replays the last 60 s: every action of that time
    /// must still be known, also at 11,000 a second.
    #[test]
    fn two_paths_remember_two_minutes_of_a_broad_stream() {
        let dir = std::env::temp_dir().join(format!("fl-seen-{}", std::process::id()));
        let o = opts(2, None, None);
        let mut m = merger(&o, &dir);
        let (t0, s) = (now_ns(), 1_000_000_000u64);
        let key = |i: u64| {
            let mut h = [0u8; 32];
            h[..8].copy_from_slice(&i.to_le_bytes());
            (h, 0)
        };
        for i in 0..11_000 * 60 {
            let at = t0 + i * s / 11_000;
            let seen = m.seen.as_mut().unwrap();
            seen.map.insert(key(i), SeenE { first_path: 0, first_recv: at, rx: [1, 0], paired: true });
            seen.order.push_back((at, key(i)));
        }
        m.expire_seen(t0 + 60 * s);
        assert_eq!(m.seen.as_ref().unwrap().map.len(), 11_000 * 60);
        // past two minutes the broad stream's keys go, down to what a small one keeps
        m.expire_seen(t0 + 200 * s);
        assert_eq!(m.seen.as_ref().unwrap().map.len(), SEEN_MAX);
        m.expire_seen(t0 + 700 * s);
        assert!(m.seen.as_ref().unwrap().map.is_empty());
    }

    /// After a move to another server its replay must find all that is on disk,
    /// also on one path; then a small memory is enough again.
    #[test]
    fn one_path_remembers_all_of_a_folder_that_moved() {
        for per_action in [false, true] {
            let dir = std::env::temp_dir().join(format!("fl-moved-{per_action}-{}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            let mut o = opts(1, None, None);
            o.per_action = per_action;
            let mut m = merger(&o, &dir);
            let (t0, n) = (now_ns(), 660_000u32);
            let mut s = Seen::default();
            for i in 0..n {
                let mut h = [0u8; 32];
                h[..4].copy_from_slice(&i.to_le_bytes());
                s.map.insert((h, 0), SeenE { first_path: 0, first_recv: t0, rx: [1, 1], paired: true });
                s.order.push_back((t0, (h, 0)));
            }
            (m.seen, m.seen_until) = (Some(s), Some(Instant::now() + SEEN_SURE));
            m.expire_seen(t0 + 1);
            assert_eq!(m.seen.as_ref().unwrap().map.len(), n as usize);
            // the time is over: per-action still needs the bundles it has in part
            m.seen_until = Some(Instant::now());
            std::thread::sleep(Duration::from_millis(2));
            m.checkpoint();
            m.expire_seen(t0 + 2);
            assert_eq!(m.seen.as_ref().map(|s| s.map.len()), per_action.then_some(SEEN_MAX));
            assert!(m.seen.as_ref().is_none_or(|s| s.map.capacity().max(s.order.capacity()) < 2 * SEEN_MAX), "the memory is given back");
            assert!(m.seen_until.is_none());
            let _ = fs::remove_dir_all(&dir);
        }
    }

    /// A folder that is copied, here or to another machine, is another client.
    #[test]
    fn an_instance_id_belongs_to_one_folder_on_one_machine() {
        let (a, b) = (Path::new("/nonexistent/a"), Path::new("/nonexistent/b"));
        let id = Instance::id("secret", "machine", a);
        assert_eq!(id, Instance::id("secret", "machine", a));
        assert!(id.len() == 32 && id != Instance::id("secret", "machine", b) && id != Instance::id("secret", "other", a) && id != Instance::id("new", "machine", a));
        // one more try after a refusal, whichever path asks first
        let i = Instance::random();
        let first = i.get();
        assert!(i.try_another(&first) && i.get() != first);
        assert!(i.try_another(&first), "the other path had the old one");
        assert!(!i.try_another(&i.get()), "a second refusal is final");
    }

    #[test]
    fn a_position_goes_with_its_server() {
        let pc = |s: &str| PathCfg { server: s.into(), fingerprints: Vec::new(), key: "k".into() };
        let (a, b) = (Pos { epoch: 7, seq: Some(1) }, Pos { epoch: 9, seq: Some(2) });
        let known = Servers { file: None, known: vec![(9, "b:1".into()), (7, "a:1".into())] };
        let place = |s: &[&str]| known.place(&[a, b], &s.iter().map(|x| pc(x)).collect::<Vec<_>>());
        assert_eq!(place(&["a:1", "b:1"]), [(a, false), (b, false)]);
        assert_eq!(place(&["b:1", "a:1"]), [(b, false), (a, false)], "swapped");
        assert_eq!(place(&["b:1"]), [(b, false)], "the first one dropped");
        assert_eq!(place(&["c:1", "b:1"]), [(a, true), (b, false)], "the first one replaced");
        assert_eq!(place(&["b:1", "c:1"]), [(b, false), (Pos::default(), false)], "one added");
        // a checkpoint of an older client: as it stands
        assert_eq!(Servers::default().place(&[a, b], &[pc("x:1"), pc("y:1"), pc("z:1")]), [(a, false), (b, false), (Pos::default(), false)]);
    }

    /// The file's time is that of the last move, also of one back to a server it
    /// has already; reconnecting does not touch it.
    #[test]
    fn a_move_is_noted_when_it_happens() {
        let dir = std::env::temp_dir().join(format!("fl-note-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let mut s = Servers::load(Some(&dir));
        let file = dir.join(SERVER_FILE);
        let age = || File::options().write(true).open(&file).unwrap().set_modified(std::time::SystemTime::now() - Duration::from_secs(600)).unwrap();
        s.note(7, "a:1", true, false).unwrap();
        s.note(9, "b:1", true, false).unwrap();
        assert!(s.moving());
        age();
        s.note(9, "b:1", false, false).unwrap();
        assert!(!s.moving(), "a reconnect is no move");
        s.note(7, "a:1", true, false).unwrap();
        assert!(s.moving() && s.known[0].0 == 7 && s.known.len() == 2, "back to the first one");
        // killed before the checkpoint had it: the move happens again
        age();
        s.note(7, "a:1", true, false).unwrap();
        assert!(s.moving());
        // two paths in turn, then only the second one
        age();
        s.note(9, "b:1", false, true).unwrap();
        s.note(7, "a:1", false, true).unwrap();
        assert!(!s.moving() && s.known[0].0 == 7);
        s.note(9, "b:1", false, false).unwrap();
        assert_eq!(Servers::load(Some(&dir)).known[0], (9, "b:1".to_string()));
        let _ = fs::remove_dir_all(&dir);
    }

    /// A big hour file is read back from near its end, at a record boundary.
    #[test]
    fn the_read_back_starts_near_the_end_of_a_big_file() {
        let t = 1_795_000_000_000_000_000u64;
        for format in [Format::Frames, Format::Msgpack, Format::Json] {
            let dir = std::env::temp_dir().join(format!("fl-back-{format:?}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            // 1 MiB records, one a second; the payload looks like small lengths
            let body: Vec<u8> = [100, 0, 0, 0, 1, 0, 0, 0].repeat(1 << 17);
            let mut s = Sink::new(Some(dir.clone()), false, format);
            let hex_body = &body[..body.len() / 2];
            for i in 0..80u64 {
                let (mut f, rx) = (tx_h(0, i, t + i * 1_000_000_000, i as u8, &body), t + i * 1_000_000_000);
                match format {
                    Format::Msgpack => f = peraction::msgpack_tx(i, &[i as u8; 32], rx, 7, 8, false, 1, &body, None),
                    Format::Json => f = peraction::json_tx_line(i, &[i as u8; 32], rx, 7, 8, false, 1, hex_body, None),
                    _ => {}
                }
                s.write("20261118/11", &f, &[Pos::default()]).unwrap();
            }
            s.flush().unwrap();
            let f = File::open(dir.join(s.sub).join("20261118/11")).unwrap();
            let len = f.metadata().unwrap().len();
            let from = s.read_back_from(&f, len, u64::MAX);
            assert!(from > 0 && len - from <= SEED_TAIL, "{format:?} {from}");
            let last = |v: Vec<Key>| v.iter().map(|k| k.0[0]).collect::<Vec<u8>>();
            let got = last(s.keys_on_disk(1000, None));
            assert!(got.len() >= 30 && got.len() <= 32 && got.ends_with(&[78, 79]), "{format:?} {got:?}");
            // further back when what was received since then starts earlier
            let got = last(s.keys_on_disk(1000, Some(t + 20 * 1_000_000_000)));
            assert!(got.contains(&20) && got.ends_with(&[79]), "{format:?} {got:?}");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_filtered_stream_skips_seqs_without_gaps_and_resumes_from_the_heartbeat() {
        let dir = std::env::temp_dir().join(format!("hlml-filt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let o = opts(1, Some(dir.clone()), parse_filter(Some("0"), None, false).unwrap());
        let mut m = merger(&o, &dir);
        let _ = m.handle(Ev::Hello { path: 0, epoch: 5, head: Some(100), upstream: Some(1) });
        feed(&mut m, 0, tx_h(0, 104, 1, 1, b"x"), 2);
        feed(&mut m, 0, tx_h(0, 190, 1, 2, b"y"), 2);
        assert_eq!((m.st.gaps, m.st.missing), (0, 0), "filtered skips are not losses");
        let mut hb = br#"{"t":"hb","seq":250,"head":250,"ms":1,"upstream":1}"#.to_vec();
        let mut f = ((4 + hb.len()) as u32).to_le_bytes().to_vec();
        f.extend_from_slice(&[T_CTL, 0, 0, 0]);
        f.append(&mut hb);
        feed(&mut m, 0, f, 3);
        assert_eq!(m.paths[0].pos.seq, Some(250), "resume from the last seq the server scanned");
        assert_eq!(shared_get(&m.shared, 0).seq, Some(250));
        // unfiltered: the same skip is an unannounced gap
        let o2 = opts(1, Some(dir.clone()), None);
        let mut m2 = merger(&o2, &dir);
        let _ = m2.handle(Ev::Hello { path: 0, epoch: 5, head: Some(100), upstream: Some(1) });
        feed(&mut m2, 0, tx_h(0, 104, 1, 3, b"x"), 2);
        assert_eq!((m2.st.gaps, m2.st.missing), (1, 3));
        let _ = fs::remove_dir_all(&dir);
    }

    /// A signed ACT record whose signature recovers (key 7).
    fn signed_act(flags: u8, index: u16, seq: u64, hash: u8) -> Vec<u8> {
        use k256::ecdsa::SigningKey;
        let action = b"\x82\xa4type\xa4noop\xa5nonce\x01";
        let d = peraction::l1_digest(&peraction::connection_id(action, 9, None, None));
        let (sig, rid) = SigningKey::from_slice(&[7u8; 32]).unwrap().sign_prehash_recoverable(&d).unwrap();
        let b = sig.to_bytes();
        peraction::tests::act_frame(flags | peraction::F_SIGNED, index, seq, [hash; 32], 9, None, None, b[..32].try_into().unwrap(), b[32..].try_into().unwrap(), 27 + rid.to_byte(), action)
    }

    #[test]
    fn per_action_records_move_the_position_on_last_dedup_a_replay_by_index_and_verify() {
        let dir = std::env::temp_dir().join(format!("hlml-peract-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut o = opts(1, Some(dir.clone()), Some(serde_json::json!({"mode": "per_action", "assets": [0]})));
        o.per_action = true;
        o.format = Format::Json;
        assert_eq!(proto_for(o.filter.as_ref()), PROTO_ACTIONS);
        let mut m = merger(&o, &dir);
        m.sink = Sink::new(Some(dir.clone()), false, Format::Json);
        m.seen = Some(Seen::default());
        let _ = m.handle(Ev::Hello { path: 0, epoch: 5, head: Some(3), upstream: None });
        let last = peraction::F_LAST;
        feed(&mut m, 0, signed_act(0, 1, 10, 0xb1), now_ns());
        assert_eq!((m.paths[0].pos.seq, m.paths[0].partial), (Some(3), Some(10)), "the position waits for the bundle's last record");
        feed(&mut m, 0, signed_act(last, 3, 10, 0xb1), now_ns());
        assert_eq!((m.paths[0].pos.seq, m.paths[0].partial), (Some(10), None));
        // a reconnect mid-bundle replays it from its first record: written once
        feed(&mut m, 0, signed_act(0, 0, 12, 0xb2), now_ns());
        m.on_end(0, &End::Retry("x".into()));
        let _ = m.handle(Ev::Hello { path: 0, epoch: 5, head: Some(12), upstream: None });
        feed(&mut m, 0, signed_act(0, 0, 12, 0xb2), now_ns());
        let mut bad = signed_act(last, 2, 12, 0xb2);
        bad[108..140].copy_from_slice(&[0u8; 32]);
        feed(&mut m, 0, bad, now_ns());
        m.sink.flush().unwrap();
        let text: String = fs::read_dir(dir.join("json")).unwrap().flatten().flat_map(|d| fs::read_dir(d.path()).unwrap().flatten())
            .map(|f| fs::read_to_string(f.path()).unwrap()).collect();
        let lines: Vec<serde_json::Value> = text.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        let got: Vec<(u64, u64, &str)> = lines.iter().map(|j| (j["seq"].as_u64().unwrap(), j["idx"].as_u64().unwrap(), j["verify"].as_str().unwrap())).collect();
        assert_eq!(got, vec![(10, 1, "ok"), (10, 3, "ok"), (12, 0, "ok"), (12, 2, "bad_signature")]);
        assert_eq!(lines[0]["signer"], lines[1]["signer"]);
        assert_eq!(lines[0]["action"]["type"], "noop");
        assert_eq!((m.st.verified, m.st.bad_sig, m.paths[0].pos.seq), (3, 1, Some(12)));
        assert_eq!(m.st.dups, 0, "the replayed action is a copy, not a seq dup");
        // a restart seeds (hash, index) from the json files (up to the last
        // checkpoint, taken here at a bundle boundary)
        m.checkpoint();
        let mut s2 = Sink::new(Some(dir.clone()), false, Format::Json);
        s2.recover().unwrap();
        let keys = s2.keys_on_disk(100, Some(0));
        assert!(keys.contains(&([0xb2; 32], 0)) && keys.contains(&([0xb1; 32], 3)), "{keys:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn two_paths_keep_the_first_copy_of_each_action_and_msgpack_output_seeds_a_restart() {
        let dir = std::env::temp_dir().join(format!("hlml-peract2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut o = opts(2, Some(dir.clone()), Some(serde_json::json!({"mode": "per_action", "assets": [0]})));
        o.per_action = true;
        o.format = Format::Msgpack;
        let mut m = merger(&o, &dir);
        m.sink = Sink::new(Some(dir.clone()), false, Format::Msgpack);
        for p in 0..2 {
            let _ = m.handle(Ev::Hello { path: p, epoch: 5, head: Some(3), upstream: None });
        }
        let last = peraction::F_LAST;
        feed(&mut m, 0, signed_act(0, 0, 10, 0xc1), now_ns());
        feed(&mut m, 1, signed_act(0, 0, 10, 0xc1), now_ns());
        feed(&mut m, 1, signed_act(last, 4, 10, 0xc1), now_ns());
        feed(&mut m, 0, signed_act(last, 4, 10, 0xc1), now_ns());
        assert_eq!((m.st.records, m.paths[0].firsts_total, m.paths[1].firsts_total), (2, 1, 1), "each (hash, index) written once, by its first path");
        assert_eq!((m.paths[0].pos.seq, m.paths[1].pos.seq), (Some(10), Some(10)));
        m.checkpoint();
        let mut s2 = Sink::new(Some(dir.clone()), false, Format::Msgpack);
        s2.recover().unwrap();
        let mut keys = s2.keys_on_disk(100, Some(0));
        keys.sort();
        assert_eq!(keys, vec![([0xc1; 32], 0), ([0xc1; 32], 4)]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// The emitter's view of one record: (seq, idx) of each event it lets go.
    fn released(out: &mut Vec<OwnedEv>) -> Vec<(u64, u16, bool)> {
        out.drain(..)
            .map(|ev| match ev {
                OwnedEv::Acts { run, checked, .. } => {
                    let a = peraction::Act::parse(&run.frames).unwrap();
                    (a.seq, a.index, checked.is_some())
                }
                OwnedEv::Frame { .. } => panic!("no such event was sent"),
                OwnedEv::End { .. } => (u64::MAX, 0, false),
                OwnedEv::Hello { .. } => (0, 0, false),
            })
            .collect()
    }

    /// A run of one record, as the reader announces it.
    fn pooled(id: u64, frame: Vec<u8>) -> EmitMsg {
        let a = peraction::Act::parse(&frame).unwrap();
        let bundle = Some((a.seq, a.last()));
        EmitMsg::Ev { id, ev: OwnedEv::Acts { path: 0, run: Run::default(), checked: None }, pooled: bundle }
    }

    fn run<'a>(records: impl IntoIterator<Item = (&'a Vec<u8>, u64)>) -> Run {
        let mut r = Run::default();
        records.into_iter().for_each(|(f, t)| r.push(f, t));
        r
    }

    fn how(format: Format, json_direct: bool, order: VerifyOrder) -> Render {
        Render { format, json_direct, two: false, order }
    }

    fn ok(frame: Vec<u8>) -> Checked {
        Checked { run: run([(&frame, 1)]), each: vec![One { vf: peraction::Verify::Ok([1; 20]), us: 1, end: 0 }], out: Vec::new() }
    }

    /// Feed an emitter seq 10 (idx 0, 1, 2 = last), seq 11 (idx 0 = last)
    /// and an End, as the reader would.
    fn emitter_with_two_bundles() -> Emitter {
        let mut em = Emitter::default();
        for id in 0..4 {
            em.take(pooled(id, two_bundles(id)));
        }
        em.take(EmitMsg::Ev { id: 4, ev: OwnedEv::End { path: 0, end: End::Done }, pooled: None });
        em
    }

    fn two_bundles(id: u64) -> Vec<u8> {
        let last = peraction::F_LAST;
        [signed_act(0, 0, 10, 0xa1), signed_act(0, 1, 10, 0xa1), signed_act(last, 2, 10, 0xa1), signed_act(last, 0, 11, 0xa2)][id as usize].clone()
    }

    #[test]
    fn async_emitter_lets_each_record_go_once_checked_and_a_bundles_last_record_last() {
        let mut em = emitter_with_two_bundles();
        let mut out = Vec::new();
        em.release(VerifyOrder::Async, &mut out);
        assert!(out.is_empty(), "nothing checked yet");
        // the last record and the next bundle finish first: neither may go
        em.take(EmitMsg::Done(2, ok(two_bundles(2))));
        em.take(EmitMsg::Done(3, ok(two_bundles(3))));
        em.release(VerifyOrder::Async, &mut out);
        assert!(out.is_empty(), "{:?}", released(&mut out));
        // idx 1 is checked: it goes ahead of idx 0
        em.take(EmitMsg::Done(1, ok(two_bundles(1))));
        em.release(VerifyOrder::Async, &mut out);
        assert_eq!(released(&mut out), vec![(10, 1, true)]);
        // idx 0 closes the bundle: then its last record, the next bundle, the End
        em.take(EmitMsg::Done(0, ok(two_bundles(0))));
        em.release(VerifyOrder::Async, &mut out);
        assert_eq!(released(&mut out), vec![(10, 0, true), (10, 2, true), (11, 0, true), (u64::MAX, 0, false)]);
        assert!(em.q.is_empty() && em.done.is_empty());
    }

    #[test]
    fn strict_emitter_keeps_stream_order() {
        let mut em = emitter_with_two_bundles();
        let mut out = Vec::new();
        for id in [3, 2, 1] {
            em.take(EmitMsg::Done(id, ok(two_bundles(id))));
        }
        em.release(VerifyOrder::Strict, &mut out);
        assert!(out.is_empty(), "idx 0 still being checked");
        em.take(EmitMsg::Done(0, ok(two_bundles(0))));
        em.release(VerifyOrder::Strict, &mut out);
        assert_eq!(released(&mut out), vec![(10, 0, true), (10, 1, true), (10, 2, true), (11, 0, true), (u64::MAX, 0, false)]);
    }

    #[test]
    fn async_emitter_does_not_wait_for_a_bundle_whose_last_record_has_not_come() {
        // a bundle still arriving: its checked records go; a new seq closes it
        let mut em = Emitter::default();
        let mut out = Vec::new();
        em.take(pooled(0, signed_act(0, 0, 20, 0xa3)));
        em.take(EmitMsg::Done(0, ok(signed_act(0, 0, 20, 0xa3))));
        em.release(VerifyOrder::Async, &mut out);
        assert_eq!(released(&mut out), vec![(20, 0, true)]);
        em.take(pooled(1, signed_act(peraction::F_LAST, 1, 20, 0xa3)));
        em.take(EmitMsg::Done(1, ok(signed_act(peraction::F_LAST, 1, 20, 0xa3))));
        em.release(VerifyOrder::Async, &mut out);
        assert_eq!(released(&mut out), vec![(20, 1, true)]);
    }

    #[test]
    fn the_pool_checks_and_renders_good_bad_and_unverifiable_records() {
        pool_results(false);
        pool_results(true);
    }

    fn pool_results(json_direct: bool) {
        let (tx, rx) = sync_channel::<(usize, EmitMsg)>(16);
        let pool = VerifyPool::start(3, how(Format::Json, json_direct, VerifyOrder::Async));
        let good = signed_act(0, 0, 30, 0xa4);
        let mut bad = signed_act(0, 1, 30, 0xa4);
        bad[140..172].copy_from_slice(&[0xff; 32]); // s above the group order
        let mut flipped = signed_act(0, 2, 30, 0xa4);
        flipped[108] ^= 0x55; // another r: no such point, or another signer
        let mut unsigned = signed_act(peraction::F_LAST, 3, 30, 0xa4);
        unsigned[5] &= !peraction::F_SIGNED;
        for (id, f) in [good.clone(), bad, flipped, unsigned].into_iter().enumerate() {
            pool.submit(id as u64, 0, run([(&f, 77)]), &tx);
        }
        let mut got = std::collections::BTreeMap::new();
        for _ in 0..4 {
            match rx.recv_timeout(Duration::from_secs(10)).unwrap().1 {
                EmitMsg::Done(id, c) => {
                    got.insert(id, c);
                }
                EmitMsg::Ev { .. } => panic!("the pool sends results only"),
            }
        }
        let want = peraction::verify(&peraction::Act::parse(&good).unwrap());
        assert!(matches!(want, peraction::Verify::Ok(_)));
        assert_eq!(got[&0].each[0].vf, want);
        assert_eq!(got[&1].each[0].vf, peraction::Verify::BadSignature);
        assert!(got[&2].each[0].vf != want, "a changed r does not give the signer: {:?}", got[&2].each[0].vf);
        assert_eq!(got[&3].each[0].vf, peraction::Verify::Unverifiable);
        // rendered on the pool exactly as the merger would
        let a = peraction::Act::parse(&good).unwrap();
        assert_eq!(&got[&0].out[..], &peraction::json_line(&a, &want, None, 77, None)[..]);
        let j: serde_json::Value = serde_json::from_slice(&got[&1].out).unwrap();
        assert_eq!((j["verify"].as_str(), j["idx"].as_u64()), (Some("bad_signature"), Some(1)));
    }

    #[test]
    fn the_merger_writes_a_bundle_released_out_of_order_and_uses_the_pools_rendering() {
        let dir = std::env::temp_dir().join(format!("hlml-peract3-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut o = opts(1, Some(dir.clone()), Some(serde_json::json!({"mode": "per_action", "assets": [0]})));
        o.per_action = true;
        o.format = Format::Json;
        let mut m = merger(&o, &dir);
        m.sink = Sink::new(Some(dir.clone()), false, Format::Json);
        m.seen = Some(Seen::default());
        let _ = m.handle(Ev::Hello { path: 0, epoch: 5, head: Some(3), upstream: None });
        let last = peraction::F_LAST;
        // idx 2 and 0 checked before idx 1; idx 3 (last) at the end
        for (i, fl) in [(2u16, 0u8), (0, 0), (1, 0), (3, last)] {
            let f = signed_act(fl, i, 40, 0xa5);
            let mut c = check(run([(&f, 5)]), 0, how(Format::Json, false, VerifyOrder::Async));
            assert!(matches!(c.each[0].vf, peraction::Verify::Ok(_)));
            m.on_acts(0, std::mem::take(&mut c.run), Some(c));
            assert_eq!(m.paths[0].pos.seq, if fl == last { Some(40) } else { Some(3) });
        }
        m.sink.flush().unwrap();
        let text: String = fs::read_dir(dir.join("json")).unwrap().flatten().flat_map(|d| fs::read_dir(d.path()).unwrap().flatten())
            .map(|f| fs::read_to_string(f.path()).unwrap()).collect();
        let idx: Vec<u64> = text.lines().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["idx"].as_u64().unwrap()).collect();
        assert_eq!(idx, vec![2, 0, 1, 3]);
        assert_eq!((m.st.records, m.st.verified, m.st.gaps, m.st.dups, m.paths[0].partial), (4, 4, 0, 0, None));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_run_checked_as_one_gives_each_record_its_own_result() {
        let last = peraction::F_LAST;
        let mut bad = signed_act(0, 1, 30, 0xa4);
        bad[140..172].copy_from_slice(&[0xff; 32]);
        let f = [signed_act(0, 0, 30, 0xa4), bad, signed_act(last, 2, 30, 0xa4)];
        for (format, order) in [(Format::Json, VerifyOrder::Strict), (Format::Msgpack, VerifyOrder::Async), (Format::Frames, VerifyOrder::Async)] {
            let c = check(run(f.iter().zip(70..)), 1, Render { two: true, ..how(format, true, order) });
            let mut at = 0;
            for (i, one) in c.each.iter().enumerate() {
                let a = peraction::Act::parse(&f[i]).unwrap();
                assert_eq!(one.vf, peraction::verify(&a));
                let want = match format {
                    Format::Json => peraction::json_line(&a, &one.vf, None, 70 + i as u64, Some(1)),
                    Format::Msgpack => peraction::msgpack_record(&a, &one.vf, None, 70 + i as u64, Some(1)),
                    _ => Vec::new(),
                };
                assert_eq!(&c.out[at..one.end], &want[..], "record {i}");
                at = one.end;
            }
            assert_eq!((at, c.each.len(), &c.run.frames), (c.out.len(), 3, &f.concat()));
        }
    }

    #[test]
    fn verify_after_marks_records_pending_and_a_full_pool_makes_the_merger_check() {
        let dir = std::env::temp_dir().join(format!("hlml-after-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut o = opts(1, Some(dir.clone()), Some(serde_json::json!({"mode": "per_action", "assets": [0]})));
        (o.per_action, o.format, o.verify_order) = (true, Format::Json, VerifyOrder::After);
        // no thread takes anything from this pool
        let pool = VerifyPool { jobs: Arc::default(), how: how(Format::Json, true, VerifyOrder::After) };
        let (tx, _rx) = sync_channel(1);
        for _ in 0..VERIFY_QUEUE - 1 {
            assert!(pool.try_submit(0, Run::default(), &tx).is_none());
        }
        let mut m = merger(&o, &dir);
        m.sink = Sink::new(Some(dir.clone()), false, Format::Json);
        m.after = Some(After { pool: &pool, done: tx, path: 0, run: Run::default(), due: false, out: 0 });
        let _ = m.handle(Ev::Hello { path: 0, epoch: 5, head: Some(3), upstream: None });
        let mut unsigned = signed_act(peraction::F_LAST, 1, 40, 0xa5);
        unsigned[5] &= !peraction::F_SIGNED;
        feed(&mut m, 0, signed_act(0, 0, 40, 0xa5), now_ns());
        assert_eq!((m.after.as_ref().unwrap().out, m.st.verified, m.st.records), (0, 0, 1), "its bundle is not complete");
        // nothing to check in it: said at once, and no check follows
        feed(&mut m, 0, unsigned, 5);
        assert_eq!((m.after.as_ref().unwrap().out, m.st.verified, m.st.unverifiable), (1, 0, 1), "one place was left in the pool");
        feed(&mut m, 0, signed_act(peraction::F_LAST, 0, 41, 0xa6), 5);
        assert_eq!((m.after.as_ref().unwrap().out, m.st.verified, m.st.records), (1, 1, 3), "no room: checked here");
        m.sink.flush().unwrap();
        let text: String = fs::read_dir(dir.join("json")).unwrap().flatten().flat_map(|d| fs::read_dir(d.path()).unwrap().flatten())
            .map(|f| fs::read_to_string(f.path()).unwrap()).collect();
        let v: Vec<String> = text.lines().map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["verify"].as_str().unwrap().into()).collect();
        assert_eq!(v, ["pending", "unverifiable", "pending"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_bundle_is_huge_by_its_size_if_the_filter_passes_most_of_it() {
        // (index, bytes) of its records, the last one flagged: what is said of each
        let timed = |s: &mut Sizer, seq, total: u16, recs: &[(u16, usize)], step: u64| -> Vec<Size> {
            let end = recs.len() - 1;
            recs.iter().enumerate().map(|(i, &(idx, len))| {
                let mut f = signed_act(if i == end { peraction::F_LAST } else { 0 }, idx, seq, 0xa7);
                f[TX_HDR..TX_HDR + 2].copy_from_slice(&total.to_le_bytes());
                let a = peraction::Act::parse(&f).unwrap();
                assert_eq!((a.total, a.index), (total, idx));
                s.add(&a, len, seq * 1_000_000_000 + i as u64 * step)
            }).collect()
        };
        let say = |s: &mut Sizer, seq, total, recs: &[(u16, usize)]| timed(s, seq, total, recs, 1);
        let (mut s, k) = (Sizer::default(), 1 << 10);
        use Size::*;
        assert_eq!(say(&mut s, 1, 3, &[(0, 300), (1, 300), (2, 300)]), [Fits; 3]);
        assert_eq!(say(&mut s, 2, 4, &[(0, 100 * k), (1, 100 * k), (2, 100 * k), (3, 100)]), [Maybe, Maybe, Huge, Huge]);
        // the one before was huge: that says nothing about this one
        assert_eq!(say(&mut s, 3, 4, &[(0, 60 * k), (1, 60 * k), (2, 60 * k), (3, 60 * k)]), [Fits; 4]);
        // it looked huge and is not: its last record settles it
        assert_eq!(say(&mut s, 4, 4, &[(0, 100 * k), (1, 100 * k), (2, 100), (3, 100)]), [Maybe, Maybe, Maybe, Fits]);
        // two records of a bundle of 2,000 others
        assert_eq!(say(&mut s, 5, 2000, &[(900, 300), (1500, 300)]), [Fits; 2]);
        // a quarter of a very large one, over the limit: a server gives 1.3.0 these singly too
        let quarter: Vec<_> = (0..800).map(|i| (i * 4 + 3, 400)).collect();
        assert_eq!(say(&mut s, 8, 3200, &quarter), [Fits; 800]);
        // on a slow line none waits longer than 50 ms, and what is over the limit is still huge
        assert_eq!(timed(&mut s, 9, 6, &[(0, 60 * k), (1, 60 * k), (2, 60 * k), (3, 60 * k), (4, 60 * k), (5, 9)], 20_000_000), [Maybe, Maybe, Maybe, Fits, Huge, Huge]);
        // exactly the limit is not over it
        assert_eq!(say(&mut s, 6, 1, &[(0, HUGE)]), [Fits]);
        assert_eq!(say(&mut s, 7, 1, &[(0, HUGE + 1)]), [Huge]);
    }

    #[test]
    fn a_kept_buffer_gives_the_same_bundles_as_a_new_one() {
        let mut room = Vec::new();
        // large, small, large: nothing of the one before may show
        for (i, n) in [70_000usize, 10, 300, 66_000, 251, 0].into_iter().enumerate() {
            let body: Vec<u8> = (0..n).map(|x| (x * 7 / 5 + i) as u8).collect();
            let mut p = vec![1u8];
            match n {
                0..=0xfa => p.push(n as u8),
                0xfb..=0xffff => p.extend_from_slice(&[&[0xfb][..], &(n as u16).to_le_bytes()].concat()),
                _ => p.extend_from_slice(&[&[0xfc][..], &(n as u32).to_le_bytes()].concat()),
            }
            p.extend_from_slice(&body);
            let lz = [&(p.len() as u32).to_le_bytes()[..], &lz4_flex::block::compress(&p)].concat();
            let packed = tx(F_LZ4 | 1, 9 + i as u64, 77, &lz);
            assert_eq!(bundle_record(&packed, &mut room).unwrap(), &tx(1, 9 + i as u64, 77, &body)[..], "{n} bytes");
            for cut in [TX_HDR, TX_HDR + 3, packed.len() - 1] {
                assert!(bundle_record(&packed[..cut], &mut room).is_err());
            }
        }
    }

    #[test]
    fn the_merger_keeps_its_json_buffer_but_not_a_huge_records_room() {
        let dir = std::env::temp_dir().join(format!("hlml-jsonbuf-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut o = opts(1, Some(dir.clone()), Some(serde_json::json!({"mode": "per_action", "assets": [0]})));
        o.per_action = true;
        o.verify = false;
        o.format = Format::Json;
        o.json_direct = true;
        let mut m = merger(&o, &dir);
        m.sink = Sink::new(Some(dir.clone()), false, Format::Json);
        let _ = m.handle(Ev::Hello { path: 0, epoch: 5, head: Some(3), upstream: None });
        let mut want = Vec::new();
        for (seq, n) in [(10u64, 100u32), (11, 100), (12, 1 << 20), (13, 100)] {
            // {"k": n control characters}: 6 bytes each in JSON
            let mut action = b"\x81\xa1k\xdb".to_vec();
            action.extend_from_slice(&n.to_be_bytes());
            action.resize(action.len() + n as usize, 1);
            let f = peraction::tests::act_frame(peraction::F_SIGNED | peraction::F_LAST, 0, seq, [seq as u8; 32], 9, None, None, [1; 32], [2; 32], 27, &action);
            let line = peraction::json_line(&peraction::Act::parse(&f).unwrap(), &peraction::Verify::Off, None, 5, None);
            assert_eq!(line.len() > JSON_BUF_KEEP, n > 100);
            want.extend_from_slice(&line);
            feed(&mut m, 0, f, 5);
            let kept = m.json_buf.capacity();
            assert!(kept <= JSON_BUF_KEEP, "seq {seq}: {kept} bytes held");
            assert_eq!(kept > 0, n == 100, "seq {seq}: a usual line's room is kept");
        }
        m.sink.flush().unwrap();
        let got: Vec<u8> = fs::read_dir(dir.join("json")).unwrap().flatten().flat_map(|d| fs::read_dir(d.path()).unwrap().flatten())
            .flat_map(|f| fs::read(f.path()).unwrap()).collect();
        assert!(got == want, "{} bytes written, {} expected", got.len(), want.len());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn per_action_flags_build_the_filter() {
        let f = parse_filter_mode(Some("0"), Some("order"), "per_action").unwrap().unwrap();
        assert_eq!((f["mode"].as_str(), proto_for(Some(&f))), (Some("per_action"), PROTO_ACTIONS));
        assert!(parse_filter_mode(None, None, "per_action").unwrap_err().contains("--per-action"));
    }

    #[test]
    fn hour_validation() {
        assert!(valid_hour("20261023/0"));
        assert!(valid_hour("20261023/23"));
        assert!(!valid_hour("20261023/24"));
        assert!(!valid_hour("../../etc/x"));
        assert!(!valid_hour("20261023/../1"));
        assert!(!valid_hour("2026102/1"));
    }

    #[test]
    fn previous_hour_crosses_days_months_and_years() {
        assert_eq!(prev_hour("20261121/20").as_deref(), Some("20261121/19"));
        assert_eq!(prev_hour("20261121/0").as_deref(), Some("20261120/23"));
        assert_eq!(prev_hour("20261201/0").as_deref(), Some("20261130/23"));
        assert_eq!(prev_hour("20270101/0").as_deref(), Some("20261231/23"));
        assert_eq!(prev_hour("20280301/0").as_deref(), Some("20280229/23"), "leap year");
        assert_eq!(prev_hour("../x"), None);
        assert_eq!(next_hour("20261231/23").as_deref(), Some("20270101/0"));
        assert_eq!(next_hour("20261121/9").as_deref(), Some("20261121/10"));
    }

    #[test]
    fn time_formatting() {
        assert_eq!(utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc(1_792_700_976), "2026-10-22T20:29:36Z");
        assert_eq!(hour_of(1_792_700_976_000_000_000), "20261022/20");
        assert_eq!(hour_of(1_792_627_200_000_000_000), "20261022/0", "hour not padded");
    }

    #[test]
    fn fingerprint_parsing() {
        let h = "ab".repeat(32);
        assert_eq!(parse_hex32(&h), Some([0xab; 32]));
        let colon: Vec<String> = (0..32).map(|_| "AB".to_string()).collect();
        assert_eq!(parse_hex32(&colon.join(":")), Some([0xab; 32]));
        assert_eq!(parse_hex32("abcd"), None);
    }

    #[test]
    fn header_parsing() {
        let f = tx(F_LZ4, 42, 5, b"xyz");
        assert_eq!(tx_hdr(&f), Some(TxHdr { flags: F_LZ4, actions: 3, seq: 42, rx_ns: 5, tx_ns: 7, hash: [9; 32] }));
        assert_eq!(tx_hdr(&f[..63]), None);
        let mut r = &f[..];
        let mut buf = Vec::new();
        read_frame(&mut r, &mut buf).unwrap();
        assert_eq!(buf, f);
        let mut bad: &[u8] = &[0xff, 0xff, 0xff, 0x7f];
        assert!(read_frame(&mut bad, &mut buf).is_err(), "absurd length refused");
    }

    #[test]
    fn bundle_records_strip_lz4_and_the_payload_prefix() {
        let bundle: Vec<u8> = (0..3000u32).map(|i| (i % 7) as u8).collect();
        let mut p = vec![1u8, 0xfb];
        p.extend_from_slice(&(bundle.len() as u16).to_le_bytes());
        p.extend_from_slice(&bundle);
        let mut body = (p.len() as u32).to_le_bytes().to_vec();
        body.extend_from_slice(&lz4_flex::block::compress(&p));
        let f = tx(F_LZ4, 1, 2, &body);
        let b = as_bundle_record(&f).unwrap();
        let h = tx_hdr(&b).unwrap();
        assert_eq!(h.flags & F_LZ4, 0);
        assert_eq!(h.seq, 1);
        assert_eq!(&b[TX_HDR..], &bundle[..]);
        assert_eq!(u32::from_le_bytes(b[..4].try_into().unwrap()) as usize, b.len() - 4);
        // raw frames pass through unchanged
        let raw = tx(0, 2, 2, &bundle);
        assert_eq!(as_bundle_record(&raw).unwrap(), raw);
        // a corrupt LZ4 payload is an error, not a panic
        let mut bad = f.clone();
        let n = bad.len();
        bad[n - 1] ^= 0xff;
        bad.truncate(n - 5);
        let blen = (bad.len() - 4) as u32;
        bad[..4].copy_from_slice(&blen.to_le_bytes());
        assert!(as_bundle_record(&bad).is_err());
    }

    #[test]
    fn retry_has_a_floor_and_backs_off_on_repeated_sheds() {
        // jitter pinned to x1.0 so the schedule itself is checked
        let mut b = Backoff::with_rand(Box::new(|| 0.5));
        let short = Duration::from_secs(2);
        // a shed with no server floor still waits at least 1 s
        assert_eq!(b.wait(&End::Shed(None), short, false), Duration::from_secs(1));
        assert_eq!(b.wait(&End::Shed(Some(1000)), short, false), Duration::from_secs(2));
        assert_eq!(b.wait(&End::Shed(Some(1000)), short, false), Duration::from_secs(4));
        for _ in 0..10 {
            b.wait(&End::Retry("x".into()), short, false);
        }
        // an ordinary retry stays inside the server's 60 s, a shed waits longer
        assert_eq!(b.wait(&End::Retry("x".into()), short, false), RETRY_EACH);
        assert_eq!(b.wait(&End::Restarting(Some(250)), short, false), RETRY_EACH);
        assert_eq!(b.wait(&End::Shed(None), short, false), RETRY_MAX);
        // six seconds of records are a session that worked, unless it was shed
        let six = Duration::from_secs(6);
        assert_eq!(b.wait(&End::Shed(None), six, true), RETRY_MAX);
        assert_eq!(b.wait(&End::Retry("x".into()), six, false), RETRY_EACH);
        assert_eq!(b.wait(&End::Retry("x".into()), six, true), RETRY_FLOOR);
        // a session that lasted resets the backoff
        assert_eq!(b.wait(&End::Retry("x".into()), Duration::from_secs(61), false), RETRY_FLOOR);
        // hard refusals wait at least a minute, or the server's floor if longer
        assert_eq!(b.wait(&End::Refused("bad_auth".into(), Some(5000)), short, false), Duration::from_secs(60));
        assert_eq!(b.wait(&End::Refused("k".into(), Some(120_000)), short, false), Duration::from_secs(120));
    }

    #[test]
    fn busy_retries_from_the_server_floor_with_a_capped_backoff() {
        let mut b = Backoff::with_rand(Box::new(|| 0.5));
        let short = Duration::from_secs(2);
        // the server says 5 s: the first retry is 5 s, not a minute
        assert_eq!(b.wait(&End::Busy(Some(5000), String::new()), short, false), Duration::from_secs(5));
        let mut last = Duration::ZERO;
        for _ in 0..10 {
            last = b.wait(&End::Busy(Some(5000), String::new()), short, false);
            assert!(last <= RETRY_MAX, "capped: {last:?}");
        }
        assert_eq!(last, RETRY_MAX);
        assert!(RETRY_MAX < Duration::from_secs(60), "well inside the ~60 s resume ring");
    }

    #[test]
    fn backoff_has_full_jitter_but_never_goes_under_a_floor() {
        // extremes of the jitter: x0.5 and x1.5
        let mut lo = Backoff::with_rand(Box::new(|| 0.0));
        let mut hi = Backoff::with_rand(Box::new(|| 0.999_999));
        let short = Duration::from_secs(2);
        for _ in 0..3 {
            lo.wait(&End::Retry("x".into()), short, false);
            hi.wait(&End::Retry("x".into()), short, false);
        }
        // the 4th retry's base is at its cap
        assert_eq!(lo.wait(&End::Retry("x".into()), short, false), RETRY_EACH / 2);
        let most = hi.wait(&End::Retry("x".into()), short, false);
        assert!(most > Duration::from_millis(4_990) && most <= Duration::from_secs(5), "{most:?}");
        // x0.5 of the 1 s base is still the 1 s floor; of a server floor, the floor
        assert_eq!(Backoff::with_rand(Box::new(|| 0.0)).wait(&End::Retry("x".into()), short, false), RETRY_FLOOR);
        assert_eq!(Backoff::with_rand(Box::new(|| 0.0)).wait(&End::Busy(Some(5000), String::new()), short, false), Duration::from_secs(5));
        assert_eq!(Backoff::with_rand(Box::new(|| 0.0)).wait(&End::Refused("k".into(), None), short, false), REFUSED_FLOOR);
        // the real source spreads clients out
        // about half the draws land on the floor (x0.5..x1.0 of a base equal
        // to it), so draw enough that "several distinct" is not a coin flip
        // (20 draws failed ~0.6 % of runs)
        let mut seen = std::collections::HashSet::new();
        for _ in 0..80 {
            seen.insert(Backoff::default().wait(&End::Shed(Some(4000)), short, false).as_millis());
        }
        assert!(seen.len() > 5, "jittered waits differ: {seen:?}");
    }

    #[test]
    fn server_host_and_tls_name() {
        assert_eq!(host_of("mempool.example.com:443"), Some("mempool.example.com"));
        assert_eq!(host_of("192.0.2.10:9000"), Some("192.0.2.10"));
        assert_eq!(host_of("[2001:db8::1]:9000"), Some("2001:db8::1"));
        for bad in ["example.com", "example.com:", ":443", "example.com:99999", "[::1]", "[::1]9000", "2001:db8::1", "[example.com]:443"] {
            assert_eq!(host_of(bad), None, "{bad}");
        }
        assert!(matches!(tls_name("mempool.example.com:443").unwrap(), ServerName::DnsName(d) if d.as_ref() == "mempool.example.com"));
        assert!(matches!(tls_name("192.0.2.10:9000").unwrap(), ServerName::IpAddress(_)));
        assert!(matches!(tls_name("[2001:db8::1]:9000").unwrap(), ServerName::IpAddress(_)));
        assert!(tls_name("bad_host!:1").is_err());
        let path = |server: &str, pinned: bool| PathCfg { server: server.into(), fingerprints: if pinned { vec![[1; 32]] } else { Vec::new() }, key: "k".into() };
        let dns = |n: ServerName<'static>| match n {
            ServerName::DnsName(d) => d.as_ref().to_string(),
            other => format!("{other:?}"),
        };
        assert_eq!(dns(sni_for(&path("mempool.example.com:443", true)).unwrap()), PINNED_SNI, "pinned: the fixed name, whatever --server is");
        assert_eq!(dns(sni_for(&path("192.0.2.10:443", true)).unwrap()), PINNED_SNI);
        assert_eq!(dns(sni_for(&path("mempool.example.com:443", false)).unwrap()), "mempool.example.com", "CA mode: the hostname");
        assert!(matches!(sni_for(&path("192.0.2.10:443", false)).unwrap(), ServerName::IpAddress(_)), "CA mode, an IP: no SNI");
    }

    #[test]
    fn ca_mode_uses_the_built_in_roots_or_a_pem_file() {
        assert!(ca_roots(None).unwrap().len() > 100, "the Mozilla set is compiled in");
        let dir = std::env::temp_dir().join(format!("hlml-ca-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let empty = dir.join("empty.pem");
        fs::write(&empty, "not a certificate\n").unwrap();
        assert!(ca_roots(Some(&empty)).unwrap_err().contains("no CA certificate"));
        assert!(ca_roots(Some(&dir.join("missing.pem"))).is_err());
        assert!(tls_config(Vec::new(), None).is_ok(), "CA mode");
        assert!(tls_config(vec![[1; 32]], None).is_ok(), "pinned");
        assert!(tls_config(Vec::new(), Some(&empty)).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fingerprints_accept_a_list_for_rotation() {
        let a = "ab".repeat(32);
        let b = "cd".repeat(32);
        assert_eq!(parse_fingerprints(&a).unwrap().len(), 1);
        let v = parse_fingerprints(&format!("{a}, {b}")).unwrap();
        assert_eq!((v[0][0], v[1][0]), (0xab, 0xcd));
        assert!(parse_fingerprints(&format!("{a},zz")).is_none());
        assert!(parse_fingerprints("").is_none());
    }

    #[test]
    fn upstream_control_messages_parse() {
        let c = parse_ctl(br#"{"t":"upstream","state":"up","at_ms":1700000000000,"down_ms":1500,"after_seq":41}"#).unwrap();
        assert_eq!((c.t.as_str(), c.state.as_deref(), c.down_ms, c.after_seq), ("upstream", Some("up"), Some(1500), Some(41)));
        let c = parse_ctl(br#"{"t":"hb","seq":3,"head":3,"ms":1,"upstream":0,"last_frame_ms":null}"#).unwrap();
        assert_eq!(c.upstream, Some(0));
    }

    #[test]
    fn v1_detection_needs_the_whole_prefix() {
        // a v2 hello of length 123 starts with 0x7b = '{'
        assert!(!looks_like_v1(&[0x7b, 0, 0, 0]));
        assert!(!looks_like_v1(&[0x7b]));
        assert!(looks_like_v1(br#"{"t":"error"}"#));
        // read as a v2 length the v1 prefix is far over MAX_FRAME
        assert!(u32::from_le_bytes(*V1_PREFIX) as usize > MAX_FRAME);
    }

    #[test]
    fn control_messages_parse() {
        let c = parse_ctl(br#"{"t":"hello","v":2,"format":"mpx1","epoch":5,"label":"a\"b","head":3}"#).unwrap();
        assert_eq!((c.t.as_str(), c.v, c.format.as_deref(), c.epoch, c.label.as_deref(), c.head), ("hello", Some(2), Some("mpx1"), Some(5), Some("a\"b"), Some(3)));
        let c = parse_ctl(br#"{"t":"bye","reason":"shed","retry_ms":1000}"#).unwrap();
        assert_eq!((c.reason.as_deref(), c.retry_ms), (Some("shed"), Some(1000)));
        assert!(parse_ctl(b"nope").is_none());
    }

    #[test]
    fn output_dir_lock_is_exclusive() {
        let dir = std::env::temp_dir().join(format!("hlml-lock-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let a = OpenOptions::new().create(true).truncate(false).write(true).open(dir.join(LOCK_FILE)).unwrap();
        a.try_lock().unwrap();
        let b = OpenOptions::new().create(true).truncate(false).write(true).open(dir.join(LOCK_FILE)).unwrap();
        assert!(b.try_lock().is_err(), "a second process must not get the output dir");
        drop(a);
        assert!(b.try_lock().is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_checkpoint_is_an_error_not_a_fresh_start() {
        let dir = std::env::temp_dir().join(format!("hlml-bad-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut s = Sink::new(Some(dir.clone()), false, Format::Frames);
        assert_eq!(s.recover().unwrap(), vec![Pos::default()], "missing = fresh");
        for bad in ["garbage", "9 x 20261023/7 0", "9 41", "9 41 ../x 0", "\u{0}"] {
            fs::write(dir.join(STATE_FILE), bad).unwrap();
            assert!(s.recover().is_err(), "{bad:?} must not be read as a fresh start");
        }
        fs::write(dir.join(STATE_FILE), "9 - - 0\n").unwrap();
        assert_eq!(s.recover().unwrap(), vec![Pos { epoch: 9, seq: None }]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn checkpoint_and_crash_recovery_cut_unacknowledged_bytes() {
        let dir = std::env::temp_dir().join(format!("hlml-state-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut s = Sink::new(Some(dir.clone()), false, Format::Frames);
        let f1 = tx(0, 41, 1, b"one");
        let p0 = Pos { epoch: 9, seq: None };
        s.write("20261023/7", &f1, &[p0]).unwrap();
        let p1 = Pos { epoch: 9, seq: Some(41) };
        s.checkpoint(&[p1]).unwrap();
        // written after the checkpoint, then a kill mid-frame
        s.write("20261023/7", &tx(0, 42, 1, b"two"), &[p1]).unwrap();
        s.flush().unwrap();
        OpenOptions::new().append(true).open(dir.join("frames/20261023/7")).unwrap().write_all(&tx(0, 43, 1, b"three")[..20]).unwrap();
        drop(s);
        let mut s2 = Sink::new(Some(dir.clone()), false, Format::Frames);
        assert_eq!(s2.recover().unwrap(), vec![p1]);
        assert_eq!(fs::read(dir.join("frames/20261023/7")).unwrap(), f1);
        // an hour rollover checkpoints the old file, then names the new one
        s2.write("20261023/7", &tx(0, 42, 1, b"two"), &[p1]).unwrap();
        let p2 = Pos { epoch: 9, seq: Some(42) };
        s2.write("20261023/8", &tx(0, 43, 1, b"three"), &[p2]).unwrap();
        let st = fs::read_to_string(dir.join(STATE_FILE)).unwrap();
        assert_eq!(st.trim(), "9 42 20261023/8 0");
        let _ = fs::remove_dir_all(&dir);
    }
}
