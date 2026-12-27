//! Signed streams: telling the operator's stream from a copy of it.
//!
//! A client that sends a random `nonce` in its auth line gets, from a server
//! that signs, a stream id in the hello and SIG frames: Ed25519 signatures
//! over a hash chain of every frame before them (README "Signed streams"). The
//! server's key comes with a certificate made by the operator's root key.
//!
//! The first signature follows the hello and is checked before any record is
//! accepted. After that nothing waits: each frame is copied for a checking
//! thread and goes on at once, and a signature that is wrong or does not come
//! ends the session at the next frame.

use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc::{channel, sync_channel, Receiver, SyncSender};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ring::digest::{digest, Context, SHA256};
use ring::signature::{UnparsedPublicKey, ED25519};

/// The operator's root public key this build trusts, 64 hex digits (or the old
/// and the new one, comma-separated, while it is being replaced). None: a
/// signed stream is checked against the key the server shows, an unsigned one
/// is accepted, and `--sign-root` gives a root to insist on.
pub const ROOT: Option<&str> = None;

pub const V: u64 = 1;
pub const T_SIG: u8 = 0x06;
const CERT_CTX: &[u8] = b"firstlight signer v1\0";
const CHAIN_CTX: &[u8] = b"firstlight chain v1\0";
const SIG_CTX: &[u8] = b"firstlight stream v1\0";
/// The TLS exporter value the chain starts from: it differs on every
/// connection, so a stream passed on over another one does not check.
pub const TLS_LABEL: &[u8] = b"EXPORTER-firstlight-stream-v1";
/// A server signs within about a second of sending, and after every large
/// batch. Longer than this without a signature, in time spent waiting for the
/// server (a slow reader of ours is not its fault) or in bytes, is too long ...
const MAX_WAIT: Duration = Duration::from_secs(20);
const MAX_OPEN: usize = 8 << 20;
/// ... and so is this when the session ends.
const MAX_TAIL: Duration = Duration::from_secs(3);
/// Hand what was copied to the checking thread at this size or age, or when
/// nothing more has been received.
const BATCH: usize = 256 << 10;
/// A record from this size on is handed over whole instead of copied.
pub const WHOLE: usize = 16 << 10;
/// The largest used buffer that is kept for the next record.
const KEEP: usize = 1 << 20;
const BATCH_AGE: Duration = Duration::from_millis(250);
const QUEUE: usize = 32;
/// ... and at most this many bytes (plus one batch) wait for the thread.
const QUEUE_BYTES: usize = 64 << 20;

/// Why a stream is not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fail {
    /// not what the operator's server sent to this client
    Bad(String),
    /// no signature came for too long (a stalled link does this too)
    Late,
}

impl std::fmt::Display for Fail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Fail::Bad(why) => write!(f, "{why}"),
            Fail::Late => write!(f, "records came without a signature for them"),
        }
    }
}

fn bad<T>(why: &str) -> Result<T, Fail> {
    Err(Fail::Bad(why.into()))
}

fn h32(d: ring::digest::Digest) -> [u8; 32] {
    let mut h = [0; 32];
    h.copy_from_slice(d.as_ref());
    h
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()).collect()
}

/// The stream id of a hello's `signed` object, if it is a version we check.
pub fn id_of(signed: &serde_json::Value) -> Option<[u8; 16]> {
    (signed["v"].as_u64() == Some(V)).then(|| unhex(signed["id"].as_str()?)?.try_into().ok()).flatten()
}

/// The server key a certificate `pubkey expiry signature` names. With roots:
/// only if one of them signed it and it has not run out.
fn check_cert(roots: &[[u8; 32]], cert: &[u8], now: u64) -> Result<[u8; 32], Fail> {
    let w: Vec<&str> = std::str::from_utf8(cert).unwrap_or("").split(' ').collect();
    let parsed = match w[..] {
        [pk, exp, sig] => unhex(pk).and_then(|p| <[u8; 32]>::try_from(p).ok()).zip(exp.parse::<u64>().ok()).zip(unhex(sig)),
        _ => None,
    };
    let Some(((pk, exp), sig)) = parsed else { return bad("malformed signer certificate") };
    if !roots.is_empty() {
        let text = [CERT_CTX, &pk, &exp.to_le_bytes()].concat();
        if !roots.iter().any(|root| UnparsedPublicKey::new(&ED25519, root).verify(&text, &sig).is_ok()) {
            return bad("the server's signing key is not certified by the operator's root key: this is not the operator's stream");
        }
        if exp < now {
            return bad("the server's signing certificate has expired (if this machine's clock is right, tell the operator)");
        }
    }
    Ok(pk)
}

/// One session's hash chain, fed every frame after the auth line, in order.
pub struct Checker {
    roots: Vec<[u8; 32]>,
    id: [u8; 16],
    pk: Option<[u8; 32]>,
    h: [u8; 32],
    /// frames without a signature: when the first came (`waited`), their bytes
    open: Option<Duration>,
    bytes: usize,
    /// how many of them are records
    unsigned: usize,
    /// a record was passed on; a signature came after one
    records: bool,
    proven: bool,
}

impl Checker {
    pub fn new(roots: &[[u8; 32]], nonce: &[u8; 32], tls: &[u8; 32], id: [u8; 16]) -> Checker {
        let h = h32(digest(&SHA256, &[CHAIN_CTX, nonce, &id, tls].concat()));
        Checker { roots: roots.to_vec(), id, pk: None, h, open: None, bytes: 0, unsigned: 0, records: false, proven: false }
    }

    /// The server's key, once a signature has been checked.
    pub fn signer(&self) -> Option<&[u8; 32]> {
        self.pk.as_ref()
    }

    /// One whole frame. `waited`: how long this session has waited for the
    /// server so far; `now`: unix seconds.
    pub fn frame(&mut self, f: &[u8], waited: Duration, now: u64) -> Result<(), Fail> {
        if f.get(4) != Some(&T_SIG) {
            if waited.saturating_sub(*self.open.get_or_insert(waited)) > MAX_WAIT || self.bytes > MAX_OPEN {
                return Err(Fail::Late);
            }
            self.bytes += f.len();
            if f.get(4) != Some(&crate::T_CTL) {
                self.records = true;
                self.unsigned += 1;
            }
            let (head, body) = f.split_at(f.len().min(64));
            let mut c = Context::new(&SHA256);
            c.update(&self.h);
            c.update(head);
            c.update(digest(&SHA256, body).as_ref());
            self.h = h32(c.finish());
            return Ok(());
        }
        if f.len() < 128 {
            return bad("malformed signature frame");
        }
        if f.len() > 128 {
            self.pk = Some(check_cert(&self.roots, &f[128..], now)?);
        }
        let Some(pk) = &self.pk else { return bad("signature without a certificate") };
        if UnparsedPublicKey::new(&ED25519, pk).verify(&[SIG_CTX, &f[8..64]].concat(), &f[64..128]).is_err() {
            return bad("wrong signature");
        }
        if f[8..24] != self.id {
            return bad("the signature is for another stream");
        }
        if f[32..64] != self.h {
            return bad("the stream is not the one the server signed: frames were changed, dropped, reordered, or it was sent over another connection and passed on");
        }
        self.proven |= self.records;
        (self.open, self.bytes, self.unsigned) = (None, 0, 0);
        Ok(())
    }

    /// The session ended: were its records signed for? (The last second may not
    /// be, when the connection just broke.)
    fn end(&self, waited: Duration) -> Result<(), Fail> {
        let tail = self.open.is_some_and(|t| waited.saturating_sub(t) > MAX_TAIL);
        if self.records && (tail || !self.proven) {
            return Err(Fail::Late);
        }
        Ok(())
    }
}

struct Batch {
    frames: Vec<u8>,
    waited: Duration,
}

/// The checking thread of one session.
pub struct Proof {
    jobs: Option<SyncSender<Batch>>,
    free: Receiver<Vec<u8>>,
    buf: Vec<u8>,
    /// when the first frame in `buf` came
    since: Option<Instant>,
    waited: Duration,
    verdict: Arc<OnceLock<Fail>>,
    /// bytes handed over and not checked yet
    queued: Arc<AtomicUsize>,
    /// `news` gave the verdict
    told: bool,
    /// ends with the number of records nobody signed for
    thread: Option<JoinHandle<usize>>,
}

impl Proof {
    /// `c` has checked the hello and its signature.
    pub fn start(mut c: Checker) -> std::io::Result<Proof> {
        let (jobs, rx) = sync_channel::<Batch>(QUEUE);
        let (back, free) = channel();
        let verdict = Arc::new(OnceLock::new());
        let v = verdict.clone();
        let queued = Arc::new(AtomicUsize::new(0));
        let q = queued.clone();
        let thread = std::thread::Builder::new().name("signed".into()).spawn(move || {
            let mut waited = Duration::ZERO;
            while let Ok(mut b) = rx.recv() {
                waited = b.waited;
                let (mut rest, now) = (&b.frames[..], crate::now_ns() / 1_000_000_000);
                while let Some(l) = rest.first_chunk::<4>() {
                    let (f, r) = rest.split_at((4 + u32::from_le_bytes(*l) as usize).min(rest.len()));
                    if let Err(e) = c.frame(f, waited, now) {
                        let _ = v.set(e);
                        return c.unsigned;
                    }
                    rest = r;
                }
                q.fetch_sub(b.frames.len(), Relaxed);
                // reading into a used buffer is faster than into a new one, but
                // one very large record must not be held on to
                if b.frames.capacity() <= KEEP {
                    b.frames.clear();
                    let _ = back.send(b.frames);
                }
            }
            if let Err(e) = c.end(waited) {
                let _ = v.set(e);
            }
            c.unsigned
        })?;
        Ok(Proof { jobs: Some(jobs), free, buf: Vec::new(), since: None, waited: Duration::ZERO, verdict, queued, told: false, thread: Some(thread) })
    }

    /// Copy one received frame for checking; reading it took `wait`.
    pub fn push(&mut self, f: &[u8], wait: Duration) {
        self.waited += wait;
        self.since.get_or_insert_with(Instant::now);
        self.buf.extend_from_slice(f);
    }

    /// After a frame was passed on: hand over what was copied, unless more is
    /// already waiting to be read (for a moment only: a sender must not be able
    /// to put checking off).
    pub fn after(&mut self, more: bool) {
        if !(more && self.buf.len() < BATCH && self.since.is_some_and(|t| t.elapsed() < BATCH_AGE)) {
            self.hand_over();
        }
    }

    /// Hand over a large frame that was passed on already, without copying it:
    /// `f` gets an empty buffer for the next one.
    pub fn give(&mut self, f: &mut Vec<u8>, wait: Duration) {
        self.hand_over();
        self.waited += wait;
        std::mem::swap(f, &mut self.buf);
        self.hand_over();
    }

    fn hand_over(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        self.since = None;
        let frames = std::mem::replace(&mut self.buf, self.free.try_recv().unwrap_or_default());
        // far behind (never at the stream's own pace): wait, do not pile up
        while self.queued.load(Relaxed) > QUEUE_BYTES && self.verdict.get().is_none() && !self.thread.as_ref().is_none_or(|t| t.is_finished()) {
            std::thread::sleep(Duration::from_millis(1));
        }
        self.queued.fetch_add(frames.len(), Relaxed);
        if self.jobs.as_ref().is_some_and(|j| j.send(Batch { frames, waited: self.waited }).is_err()) {
            self.died();
        }
    }

    pub fn failed(&self) -> Option<&Fail> {
        self.verdict.get()
    }

    /// The verdict, the first time it is asked for.
    pub fn news(&mut self) -> Option<&Fail> {
        let new = self.verdict.get().is_some() && !std::mem::replace(&mut self.told, self.verdict.get().is_some());
        self.verdict.get().filter(|_| new)
    }

    pub fn told(&self) -> bool {
        self.told
    }

    /// The thread is gone; without a verdict of its own, nothing was checked.
    fn died(&self) {
        let _ = self.verdict.set(Fail::Bad("the checking thread stopped".into()));
    }

    /// The session is over: check the rest. Also the number of records at the
    /// end that no signature came for.
    pub fn finish(mut self) -> (Option<Fail>, usize) {
        self.after(false);
        self.jobs = None;
        let unsigned = self.thread.take().and_then(|t| t.join().ok());
        if unsigned.is_none() {
            self.died();
        }
        (self.verdict.get().cloned(), unsigned.unwrap_or(0))
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    const TLS: [u8; 32] = [4; 32];

    /// A server's side of a signed stream, from the format in the README.
    pub struct Server {
        pub root: Ed25519KeyPair,
        pub key: Ed25519KeyPair,
        pub h: [u8; 32],
        pub id: [u8; 16],
    }

    fn hex(b: &[u8]) -> String {
        crate::hex(b)
    }

    impl Server {
        fn new(nonce: &[u8; 32]) -> Server {
            let k = |x: u8| Ed25519KeyPair::from_seed_unchecked(&[x; 32]).unwrap();
            let id = [9; 16];
            Server { root: k(1), key: k(2), h: h32(digest(&SHA256, &[CHAIN_CTX, nonce, &id, &TLS].concat())), id }
        }
        fn root(&self) -> [u8; 32] {
            self.root.public_key().as_ref().try_into().unwrap()
        }
        fn cert(&self, exp: u64) -> String {
            let pk = self.key.public_key().as_ref();
            format!("{} {exp} {}", hex(pk), hex(self.root.sign(&[CERT_CTX, pk, &exp.to_le_bytes()].concat()).as_ref()))
        }
        fn send(&mut self, f: Vec<u8>) -> Vec<u8> {
            let (a, b) = f.split_at(f.len().min(64));
            self.h = h32(digest(&SHA256, &[&self.h[..], a, digest(&SHA256, b).as_ref()].concat()));
            f
        }
        fn sig(&self, cert: &str) -> Vec<u8> {
            let body = [&self.id[..], &7u64.to_le_bytes(), &self.h].concat();
            let s = self.key.sign(&[SIG_CTX, &body].concat());
            let mut f = ((124 + cert.len()) as u32).to_le_bytes().to_vec();
            f.extend_from_slice(&[T_SIG, 0, 0, 0]);
            f.extend_from_slice(&body);
            f.extend_from_slice(s.as_ref());
            f.extend_from_slice(cert.as_bytes());
            f
        }
    }

    fn rec(n: usize, x: u8) -> Vec<u8> {
        let mut f = ((n - 4) as u32).to_le_bytes().to_vec();
        f.push(1);
        f.resize(n, x);
        f
    }

    /// hello, its signature, three records, a signature
    fn stream(nonce: &[u8; 32]) -> (Server, Vec<Vec<u8>>) {
        let mut s = Server::new(nonce);
        let mut hello = rec(40, 1);
        hello[4] = crate::T_CTL;
        let mut v = vec![s.send(hello)];
        v.push(s.sig(&s.cert(1000)));
        for i in 0..3 {
            v.push(s.send(rec(80 + 1000 * i, i as u8)));
        }
        v.push(s.sig(""));
        (s, v)
    }

    fn run(root: Option<[u8; 32]>, nonce: &[u8; 32], v: &[Vec<u8>], now: u64) -> Result<(), Fail> {
        let mut c = Checker::new(root.as_slice(), nonce, &TLS, [9; 16]);
        v.iter().try_for_each(|f| c.frame(f, Duration::ZERO, now))
    }

    #[test]
    fn accepts_the_real_stream_and_nothing_else() {
        let n = [5; 32];
        let (s, v) = stream(&n);
        let root = Some(s.root());
        assert_eq!(run(root, &n, &v, 999), Ok(()));
        assert_eq!(run(None, &n, &v, 999), Ok(()));
        // another client's nonce, another root, an expired certificate
        assert!(run(root, &[6; 32], &v, 999).is_err());
        assert!(run(Some([3; 32]), &n, &v, 999).unwrap_err().to_string().contains("root key"));
        // while the root key is being replaced: either of two
        let mut c = Checker::new(&[[3; 32], s.root()], &n, &TLS, [9; 16]);
        assert_eq!(v.iter().try_for_each(|f| c.frame(f, Duration::ZERO, 999)), Ok(()));
        assert!(run(root, &n, &v, 1001).unwrap_err().to_string().contains("expired"));
        assert_eq!(run(None, &n, &v, 1001), Ok(()), "without a root the date proves nothing");
        // the same frames over another connection
        let mut c = Checker::new(root.as_slice(), &n, &[8; 32], [9; 16]);
        assert!(v.iter().try_for_each(|f| c.frame(f, Duration::ZERO, 999)).is_err());
        // dropped, doubled, swapped frames; a missing certificate
        for i in 0..v.len() - 1 {
            let mut w = v.clone();
            w.remove(i);
            assert!(run(root, &n, &w, 999).is_err(), "dropped {i}");
            if v[i][4] != T_SIG {
                let mut w = v.clone();
                w.insert(i, v[i].clone());
                assert!(run(root, &n, &w, 999).is_err(), "doubled {i}");
            }
        }
        let mut w = v.clone();
        w.swap(2, 3);
        assert!(run(root, &n, &w, 999).is_err());
        // any changed bit past the length and the unsigned reserved bytes of a SIG
        for i in 0..v.len() {
            for b in 4..v[i].len() {
                if v[i][4] == T_SIG && b < 8 {
                    continue;
                }
                let mut w = v.clone();
                w[i][b] ^= 1;
                assert!(run(root, &n, &w, 999).is_err(), "frame {i} byte {b}");
            }
        }
    }

    #[test]
    fn a_new_server_key_takes_over_in_mid_stream() {
        let n = [5; 32];
        let (mut s, mut v) = stream(&n);
        s.key = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).unwrap();
        v.push(s.send(rec(70, 1)));
        let (with, without) = (s.sig(&s.cert(2000)), s.sig(""));
        v.push(without);
        assert_eq!(run(Some(s.root()), &n, &v, 999), bad("wrong signature"));
        *v.last_mut().unwrap() = with;
        assert_eq!(run(Some(s.root()), &n, &v, 999), Ok(()));
    }

    #[test]
    fn a_stream_whose_signatures_stop_is_late() {
        let n = [5; 32];
        let (s, v) = stream(&n);
        let mut c = Checker::new(&[s.root()], &n, &TLS, [9; 16]);
        let t = Duration::from_secs(9);
        v.iter().for_each(|f| c.frame(f, t, 999).unwrap());
        assert_eq!(c.end(t * 9), Ok(()), "all of it is signed");
        let later = t + MAX_WAIT * 3;
        assert_eq!(c.frame(&rec(70, 1), later, 999), Ok(()), "a quiet hour is not late");
        assert_eq!(c.end(later + MAX_TAIL), Ok(()), "a connection that just broke");
        assert_eq!(c.end(later + MAX_TAIL * 2), Err(Fail::Late));
        assert_eq!(c.frame(&rec(MAX_OPEN, 1), later + MAX_WAIT, 999), Ok(()));
        assert_eq!(c.frame(&rec(70, 1), later + MAX_WAIT, 999), Err(Fail::Late), "too many bytes");
        // the real beginning, then records nobody signed for
        let mut c = Checker::new(&[s.root()], &n, &TLS, [9; 16]);
        v[..3].iter().for_each(|f| c.frame(f, t, 999).unwrap());
        assert_eq!(c.end(t), Err(Fail::Late));
        assert_eq!(c.frame(&rec(70, 1), t + MAX_WAIT * 2, 999), Err(Fail::Late));
    }

    #[test]
    fn a_sender_cannot_put_checking_off() {
        let n = [5; 32];
        let (s, v) = stream(&n);
        let mut c = Checker::new(&[s.root()], &n, &TLS, [9; 16]);
        v[..2].iter().for_each(|f| c.frame(f, Duration::ZERO, 999).unwrap());
        let mut p = Proof::start(c).unwrap();
        let t = Instant::now();
        // always more waiting to be read, and a signature that is not for it
        while p.failed().is_none() {
            assert!(t.elapsed() < Duration::from_secs(20));
            p.push(&rec(70, 3), Duration::ZERO);
            p.after(true);
            p.push(&v[5], Duration::ZERO);
            p.after(true);
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn the_thread_reports_a_failure_and_a_clean_end() {
        let n = [5; 32];
        let (s, v) = stream(&n);
        for (broken, whole) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut c = Checker::new(&[s.root()], &n, &TLS, [9; 16]);
            v[..2].iter().for_each(|f| c.frame(f, Duration::ZERO, 999).unwrap());
            let mut p = Proof::start(c).unwrap();
            for (i, f) in v[2..].iter().enumerate() {
                let mut f = f.clone();
                f[30] ^= (broken && i == 1) as u8;
                // copied and whole frames mixed must keep their order
                if whole && i % 3 != 0 {
                    p.give(&mut f, Duration::ZERO);
                    assert!(f.is_empty());
                } else {
                    p.push(&f, Duration::ZERO);
                    p.after(i % 2 == 0);
                }
            }
            assert_eq!(p.finish().0.is_some(), broken);
        }
        // records after the last signature are counted; a dead thread is no pass
        for dead in [false, true] {
            let mut c = Checker::new(&[s.root()], &n, &TLS, [9; 16]);
            v[..2].iter().for_each(|f| c.frame(f, Duration::ZERO, 999).unwrap());
            let mut p = Proof::start(c).unwrap();
            v[2..].iter().chain([&rec(70, 1), &rec(90, 1)]).for_each(|f| p.push(f, Duration::ZERO));
            if dead {
                let jobs = p.jobs.take();
                p.thread = Some(std::thread::spawn(|| panic!("a test's dead checker")));
                drop(jobs);
            }
            let (why, unsigned) = p.finish();
            assert_eq!((why.is_some(), unsigned), (dead, if dead { 0 } else { 2 }));
        }
    }

    /// Random and mutated input: never a panic, never accepted.
    #[test]
    fn fuzz_signature_frames() {
        let n = [5; 32];
        let (s, v) = stream(&n);
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut rnd = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let rounds = std::env::var("FUZZ_ROUNDS").ok().and_then(|r| r.parse().ok()).unwrap_or(20_000);
        for i in 0..rounds {
            let mut c = Checker::new((i % 2 == 0).then(|| s.root()).as_slice(), &n, &TLS, [9; 16]);
            c.frame(&v[0], Duration::ZERO, 999).unwrap();
            let mut f = v[1].clone();
            match rnd() % 4 {
                0 => f = (0..rnd() % 400).map(|_| rnd() as u8).collect(),
                1 => f.truncate(rnd() as usize % f.len()),
                2 => f.extend((0..1 + rnd() % 40).map(|_| rnd() as u8)),
                _ => {
                    let at = 8 + rnd() as usize % (f.len() - 8);
                    f[at] ^= 1 << (rnd() % 8);
                }
            }
            if f.len() > 4 {
                f[4] = T_SIG;
                // without a root the certificate's own signature and date are not checked
                let r = c.frame(&f, Duration::ZERO, 999);
                assert!(r.is_err() || i % 2 == 1, "{f:?}");
            } else {
                let _ = c.frame(&f, Duration::ZERO, 999);
            }
        }
    }
}
