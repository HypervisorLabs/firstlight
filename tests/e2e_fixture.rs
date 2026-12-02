//! End to end, without a real server: the built client binary against an
//! in-process fixture server that speaks the mpx1 framing over TLS 1.3 with
//! the test-only certificates in `tests/fixtures/` (see its README). Covers
//! the three ways of checking the server certificate (pinned, a CA file, the
//! built-in public roots, which must refuse the fixture CA), a name mismatch,
//! whole-bundle records in `frames` / `bundles` output, announced gaps and
//! upstream events, and per-action records with their signer verified.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

const BIN: &str = env!("CARGO_BIN_EXE_firstlight");
const KEY: &str = "fixture-api-key";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)
}

fn leaf_der() -> CertificateDer<'static> {
    CertificateDer::from_pem_file(fixture("server.pem")).expect("tests/fixtures/server.pem")
}

/// The pin of the fixture server certificate (SHA-256 of its DER).
fn leaf_fingerprint() -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, leaf_der().as_ref());
    d.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("hlml-e2e-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

// ------------------------------------------------------------ frames

fn ctl(json: &serde_json::Value) -> Vec<u8> {
    let j = serde_json::to_vec(json).unwrap();
    let mut f = ((4 + j.len()) as u32).to_le_bytes().to_vec();
    f.extend_from_slice(&[0x02, 0, 0, 0]);
    f.extend_from_slice(&j);
    f
}

fn tx(flags: u8, seq: u64, hash: u8, payload: &[u8]) -> Vec<u8> {
    let rx_ns = 1_795_000_000_000_000_000u64 + seq;
    let mut f = ((60 + payload.len()) as u32).to_le_bytes().to_vec();
    f.extend_from_slice(&[0x01, flags]);
    f.extend_from_slice(&2u16.to_le_bytes());
    f.extend_from_slice(&seq.to_le_bytes());
    f.extend_from_slice(&rx_ns.to_le_bytes());
    f.extend_from_slice(&(rx_ns + 1000).to_le_bytes());
    f.extend_from_slice(&[hash; 32]);
    f.extend_from_slice(payload);
    f
}

/// An LZ4 TX payload as the server sends it: `[u32 LE size][LZ4 block of 0x01, len, bundle]`.
fn lz4_payload(bundle: &[u8]) -> Vec<u8> {
    let mut p = vec![1u8, 0xfb];
    p.extend_from_slice(&(bundle.len() as u16).to_le_bytes());
    p.extend_from_slice(bundle);
    let mut out = (p.len() as u32).to_le_bytes().to_vec();
    out.extend_from_slice(&lz4_flex::block::compress(&p));
    out
}

fn keccak(b: &[&[u8]]) -> [u8; 32] {
    use tiny_keccak::{Hasher, Keccak};
    let mut h = Keccak::v256();
    for x in b {
        h.update(x);
    }
    let mut o = [0u8; 32];
    h.finalize(&mut o);
    o
}

/// The mainnet L1 phantom-agent digest of a signed-form action (the public
/// scheme the client verifies; written out here independently of src/).
fn l1_digest(action: &[u8], nonce: u64) -> [u8; 32] {
    let cid = keccak(&[action, &nonce.to_be_bytes(), &[0]]);
    let mut chain = [0u8; 32];
    chain[30..].copy_from_slice(&1337u16.to_be_bytes());
    let dom = keccak(&[
        &keccak(&[b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"]),
        &keccak(&[b"Exchange"]),
        &keccak(&[b"1"]),
        &chain,
        &[0u8; 32],
    ]);
    let st = keccak(&[&keccak(&[b"Agent(string source,bytes32 connectionId)"]), &keccak(&[b"a"]), &cid]);
    keccak(&[b"\x19\x01", &dom, &st])
}

/// A one-action record (type 0x04), signed by `sk`, flags SIGNED (+ LAST).
fn act(sk: &k256::ecdsa::SigningKey, seq: u64, index: u16, last: bool, hash: u8, action: &[u8], nonce: u64) -> Vec<u8> {
    let (sig, rid) = sk.sign_prehash_recoverable(&l1_digest(action, nonce)).unwrap();
    let sb = sig.to_bytes();
    let rx_ns = 1_795_000_000_000_000_000u64 + seq;
    let mut f = ((168 + action.len()) as u32).to_le_bytes().to_vec();
    f.push(0x04);
    f.push(0x10 | if last { 0x08 } else { 0 });
    f.extend_from_slice(&index.to_le_bytes());
    f.extend_from_slice(&seq.to_le_bytes());
    f.extend_from_slice(&rx_ns.to_le_bytes());
    f.extend_from_slice(&(rx_ns + 1000).to_le_bytes());
    f.extend_from_slice(&[hash; 32]);
    f.extend_from_slice(&4u16.to_le_bytes()); // actions in the bundle
    f.push(0); // kind: order
    f.push(27 + rid.to_byte());
    f.extend_from_slice(&0u32.to_le_bytes()); // asset 0
    f.extend_from_slice(&nonce.to_le_bytes());
    f.extend_from_slice(&0u64.to_le_bytes()); // expiresAfter (absent)
    f.extend_from_slice(&[0u8; 20]); // vault (absent)
    f.extend_from_slice(&sb[..32]);
    f.extend_from_slice(&sb[32..]);
    f.extend_from_slice(action);
    f
}

fn address_of(sk: &k256::ecdsa::SigningKey) -> String {
    let pt = sk.verifying_key().to_encoded_point(false);
    let h = keccak(&[&pt.as_bytes()[1..]]);
    format!("0x{}", h[12..].iter().map(|b| format!("{b:02x}")).collect::<String>())
}

// ------------------------------------------------------------ fixture server

/// One TLS session at a time on `localhost`: reads the client's auth line,
/// sends `hello` (plus `filter` when the client asked for one), the given
/// frames, then a heartbeat every 100 ms until the client goes away. Each
/// session's auth object is sent back on the channel, with the client's SNI
/// added as `_sni`.
fn serve(frames: Vec<Vec<u8>>, head: u64) -> (u16, mpsc::Receiver<serde_json::Value>) {
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf_der()], PrivateKeyDer::from_pem_file(fixture("server.key")).unwrap())
        .unwrap();
    let cfg = Arc::new(cfg);
    // IPv4 loopback: a `localhost` dial reaches it whatever the resolver
    // lists first (the client tries every address), and the name-mismatch
    // case's `127.0.0.1` dial reaches TLS on every platform
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (atx, arx) = mpsc::channel();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(s) = s else { continue };
            let Ok(conn) = rustls::ServerConnection::new(cfg.clone()) else { continue };
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let mut t = rustls::StreamOwned::new(conn, s);
            let mut line = Vec::new();
            {
                let mut r = BufReader::new(&mut t);
                if r.read_until(b'\n', &mut line).is_err() || line.is_empty() {
                    continue; // handshake refused by the client, or no auth
                }
            }
            let Ok(mut auth) = serde_json::from_slice::<serde_json::Value>(&line) else { continue };
            // the SNI the client sent, for the tests to check
            auth["_sni"] = serde_json::json!(t.conn.server_name());
            let mut hello = serde_json::json!({"t": "hello", "v": auth["v"], "format": "mpx1", "epoch": 77,
                "label": "fixture", "head": head, "upstream": 1});
            if !auth["filter"].is_null() {
                hello["filter"] = auth["filter"].clone();
            }
            let _ = atx.send(auth);
            if t.write_all(&ctl(&hello)).is_err() {
                continue;
            }
            for f in &frames {
                if t.write_all(f).is_err() {
                    break;
                }
            }
            let _ = t.flush();
            let t0 = Instant::now();
            while t0.elapsed() < Duration::from_secs(20) {
                let hb = ctl(&serde_json::json!({"t": "hb", "head": head, "ms": 1, "upstream": 1}));
                if t.write_all(&hb).and_then(|_| t.flush()).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    });
    (port, arx)
}

fn run(dir: &Path, args: &[&str]) -> Output {
    let key = dir.join("key");
    std::fs::write(&key, format!("{KEY}\n")).unwrap();
    let out = Command::new(BIN)
        .args(args)
        .args(["--key-file", key.to_str().unwrap(), "--max-secs", "2", "--status-secs", "1"])
        .env_remove("HLML_SERVER")
        .env_remove("FIRSTLIGHT_SERVER")
        .env_remove("HLML_FINGERPRINT")
        .env_remove("FIRSTLIGHT_FINGERPRINT")
        .env_remove("HLML_CA_FILE")
        .env_remove("FIRSTLIGHT_CA_FILE")
        .env_remove("HLML_KEY")
        .env_remove("FIRSTLIGHT_KEY")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    eprintln!("--- client stderr ---\n{err}");
    out
}

/// Every file under `dir/<sub>`, concatenated in name order.
fn read_tree(dir: &Path) -> Vec<u8> {
    let mut files = Vec::new();
    for d in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        for f in std::fs::read_dir(d.path()).into_iter().flatten().flatten() {
            files.push(f.path());
        }
    }
    files.sort();
    files.iter().flat_map(|f| std::fs::read(f).unwrap()).collect()
}

/// (type, seq, hash byte, payload) of each mpx1 record in `b`.
fn records(mut b: &[u8]) -> Vec<(u8, u64, u8, Vec<u8>)> {
    let mut out = Vec::new();
    while b.len() >= 4 {
        let n = u32::from_le_bytes(b[..4].try_into().unwrap()) as usize;
        let f = &b[..4 + n];
        out.push((f[4], u64::from_le_bytes(f[8..16].try_into().unwrap()), f[32], f[64..].to_vec()));
        b = &b[4 + n..];
    }
    out
}

fn bundle_stream() -> Vec<Vec<u8>> {
    vec![
        tx(0, 101, 0xa1, b"bundle-one"),
        tx(0x02, 102, 0xa2, &lz4_payload(&[7u8; 3000])),
        ctl(&serde_json::json!({"t": "gap", "from": 103, "to": 104, "reason": "ring"})),
        ctl(&serde_json::json!({"t": "upstream", "state": "down", "at_ms": 1_795_000_000_000u64, "down_ms": null, "after_seq": 104})),
        ctl(&serde_json::json!({"t": "upstream", "state": "up", "at_ms": 1_795_000_001_500u64, "down_ms": 1500, "after_seq": 104})),
        tx(0x01, 105, 0xa5, b"bundle-five"),
    ]
}

#[test]
fn pinned_frames_records_gaps_and_upstream_events() {
    let dir = tmpdir("pin");
    let (port, auth) = serve(bundle_stream(), 100);
    let fp = leaf_fingerprint();
    let out = run(&dir, &["--server", &format!("localhost:{port}"), "--fingerprint", &fp, "--out", dir.join("out").to_str().unwrap()]);
    assert!(out.status.success(), "exit {:?}", out.status);
    let a = auth.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_eq!((a["v"].as_u64(), a["key"].as_str(), a["resume"].is_null(), a["filter"].is_null()), (Some(2), Some(KEY), true, true));
    assert_eq!(a["_sni"], "hl-mempool-api", "a pinning client sends the fixed SNI, whatever --server is");
    assert_eq!(a["client"], format!("firstlight/{}", env!("CARGO_PKG_VERSION")), "the client string in the auth line");
    let recs = records(&read_tree(&dir.join("out/frames")));
    let got: Vec<(u8, u64, u8)> = recs.iter().map(|r| (r.0, r.1, r.2)).collect();
    assert_eq!(got, vec![(1, 101, 0xa1), (1, 102, 0xa2), (1, 105, 0xa5)], "frames are written as received");
    assert_eq!(recs[0].3, b"bundle-one");
    let gaps = std::fs::read_to_string(dir.join("out/gaps.ndjson")).unwrap();
    let kinds: Vec<serde_json::Value> = gaps.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert!(kinds.iter().any(|g| g["kind"] == "seq" && g["from"] == 103 && g["to"] == 104), "{gaps}");
    assert!(kinds.iter().any(|g| g["kind"] == "upstream" && g["state"] == "down"), "{gaps}");
    assert!(kinds.iter().any(|g| g["kind"] == "upstream" && g["state"] == "up" && g["down_ms"] == 1500), "{gaps}");
    let state = std::fs::read_to_string(dir.join("out/.firstlight.state")).unwrap();
    assert!(state.starts_with("77 105 "), "checkpoint at the last record: {state}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ca_file_bundles_output_unpacks_lz4() {
    let dir = tmpdir("cafile");
    let (port, auth) = serve(bundle_stream(), 100);
    let out = run(&dir, &["--server", &format!("localhost:{port}"), "--ca-file", fixture("ca.pem").to_str().unwrap(),
        "--format", "bundles", "--out", dir.join("out").to_str().unwrap()]);
    assert!(out.status.success());
    assert_eq!(auth.recv_timeout(Duration::from_secs(1)).unwrap()["_sni"], "localhost", "CA mode sends the --server hostname");
    assert!(String::from_utf8_lossy(&out.stderr).contains("tls ca-file"));
    let recs = records(&read_tree(&dir.join("out/bundles")));
    assert_eq!(recs.iter().map(|r| r.1).collect::<Vec<_>>(), vec![101, 102, 105]);
    assert_eq!(recs[1].3, vec![7u8; 3000], "the LZ4 bundle is written uncompressed");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn public_roots_refuse_the_fixture_ca_and_names_must_match() {
    let dir = tmpdir("refuse");
    let (port, auth) = serve(bundle_stream(), 100);
    // built-in roots: the fixture CA is unknown, so nothing is written
    let out = run(&dir, &["--server", &format!("localhost:{port}"), "--out", dir.join("a").to_str().unwrap()]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "max-secs still exits 0");
    assert!(err.contains("tls public-ca") && err.contains("invalid peer certificate") && err.contains("--fingerprint"), "{err}");
    assert!(auth.try_recv().is_err(), "the API key is never sent to an unverified server");
    assert!(!dir.join("a/frames").exists());
    // the fixture CA, but the certificate is for `localhost`, not 127.0.0.1
    let out = run(&dir, &["--server", &format!("127.0.0.1:{port}"), "--ca-file", fixture("ca.pem").to_str().unwrap(), "--out", dir.join("b").to_str().unwrap()]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("invalid peer certificate") && err.contains("not valid for name"), "{err}");
    assert!(!dir.join("b/frames").exists());
    // a wrong pin
    let out = run(&dir, &["--server", &format!("localhost:{port}"), "--fingerprint", &"00".repeat(32), "--out", dir.join("c").to_str().unwrap()]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("fingerprint mismatch"));
    assert!(auth.try_recv().is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bad_arguments_exit_2() {
    let dir = tmpdir("args");
    for args in [
        vec!["--server", "localhost", "--stdout"],
        vec!["--server", "bad_host!:1", "--stdout"],
        vec!["--server", "[example.com]:443", "--stdout"],
        vec!["--server", "localhost:1", "--stdout", "--fingerprint", &"ab".repeat(32), "--ca-file", "/nonexistent"],
        vec!["--server", "localhost:1", "--stdout", "--ca-file", "/nonexistent"],
    ] {
        let out = run(&dir, &args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn per_action_json_verifies_each_signer() {
    let dir = tmpdir("peract");
    let sk = k256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap();
    let order = b"\x83\xa4type\xa5order\xa6orders\x90\xa8grouping\xa2na";
    let mut bad = act(&sk, 201, 3, true, 0xb1, order, 1_795_000_000_002);
    let n = bad.len();
    bad[n - 1] ^= 1; // a changed action byte: the signature recovers another address
    let frames = vec![act(&sk, 201, 0, false, 0xb1, order, 1_795_000_000_001), bad];
    let (port, auth) = serve(frames, 200);
    let out = run(&dir, &["--server", &format!("localhost:{port}"), "--fingerprint", &leaf_fingerprint(),
        "--assets", "0", "--kinds", "order", "--per-action", "--format", "json", "--out", dir.join("out").to_str().unwrap()]);
    assert!(out.status.success());
    let a = auth.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_eq!(a["v"], 4);
    assert_eq!(a["filter"], serde_json::json!({"mode": "per_action", "assets": [0], "kinds": ["order"]}));
    let text = String::from_utf8(read_tree(&dir.join("out/json"))).unwrap();
    let lines: Vec<serde_json::Value> = text.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert_eq!((lines[0]["seq"].as_u64(), lines[0]["idx"].as_u64(), lines[0]["verify"].as_str()), (Some(201), Some(0), Some("ok")));
    assert_eq!(lines[0]["signer"].as_str().unwrap(), address_of(&sk));
    assert_eq!(lines[0]["action"]["type"], "order");
    assert_eq!(lines[1]["idx"], 3);
    assert_ne!(lines[1]["signer"], lines[0]["signer"], "a changed byte does not recover the signer");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The Python example reader parses what the client writes to `--stdout`
/// (skipped when no `python3` is on PATH).
#[test]
fn python_example_reads_stdout_frames() {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/python/read_stream.py");
    if !script.exists() || Command::new("python3").arg("-c").arg("pass").status().map(|s| !s.success()).unwrap_or(true) {
        eprintln!("skipped: no python3 or no example");
        return;
    }
    let dir = tmpdir("py");
    let (port, _auth) = serve(bundle_stream(), 100);
    let out = run(&dir, &["--server", &format!("localhost:{port}"), "--fingerprint", &leaf_fingerprint(), "--stdout"]);
    assert!(out.status.success());
    let mut py = Command::new("python3").arg("-I").arg(&script).arg("--format").arg("frames").arg("-")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    py.stdin.take().unwrap().write_all(&out.stdout).unwrap();
    let mut text = String::new();
    py.stdout.take().unwrap().read_to_string(&mut text).unwrap();
    assert!(py.wait().unwrap().success());
    let seqs: Vec<&str> = text.lines().filter(|l| l.starts_with("record")).collect();
    assert_eq!(seqs.len(), 3, "{text}");
    assert!(seqs[0].contains("seq=101") && seqs[1].contains("lz4=1") && seqs[2].contains("inline=1"), "{text}");
    assert!(text.lines().any(|l| l.starts_with("control") && l.contains("\"gap\"")), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}
