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
/// The fixture's records were received by the server from this time on.
const RX: u64 = 1_795_000_000_000_000_000;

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
    serve_signed(frames, head, Sign::No)
}

/// How the fixture server signs its stream (README "Signed streams").
#[derive(Clone, Copy, PartialEq, Debug)]
enum Sign {
    No,
    Yes,
    /// says it does, sends no signature
    Claimed,
    /// signed for another client's nonce (a recorded stream passed on)
    Relayed,
    /// signed for this nonce, on another connection (passed on live)
    Live,
    /// a server key the root never certified
    Foreign,
    /// the real beginning, then records without a signature, then hangs up
    Withheld,
    /// changes a byte of the second record after signing
    Altered,
}

fn sha(b: &[&[u8]]) -> [u8; 32] {
    ring::digest::digest(&ring::digest::SHA256, &b.concat()).as_ref().try_into().unwrap()
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn ed(seed: u8) -> ring::signature::Ed25519KeyPair {
    ring::signature::Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}

/// The fixture operator's root public key.
fn root_hex() -> String {
    use ring::signature::KeyPair;
    hexs(ed(1).public_key().as_ref())
}

const STREAM_ID: [u8; 16] = [0xc4; 16];

/// `frames` (hello first) as a signing server sends them: a signature after
/// the hello and one after the rest.
fn signed(frames: &[Vec<u8>], nonce: &str, tls: [u8; 32], how: Sign) -> Vec<Vec<u8>> {
    use ring::signature::KeyPair;
    let nonce: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&nonce[2 * i..2 * i + 2], 16).unwrap()).collect();
    let key = ed(2);
    let pk = key.public_key().as_ref();
    let exp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() + 3600;
    let root = ed(if how == Sign::Foreign { 3 } else { 1 });
    let cert = format!("{} {exp} {}", hexs(pk), hexs(root.sign(&[b"firstlight signer v1\0", pk, &exp.to_le_bytes()].concat()).as_ref()));
    let nonce = if how == Sign::Relayed { vec![0; 32] } else { nonce };
    let mut h = sha(&[b"firstlight chain v1\0", &nonce, &STREAM_ID, &tls]);
    let mut out = Vec::new();
    for (i, f) in frames.iter().enumerate() {
        let (a, b) = f.split_at(f.len().min(64));
        h = sha(&[&h, a, &sha(&[b])]);
        let mut f = f.clone();
        if how == Sign::Altered && i == 2 {
            *f.last_mut().unwrap() ^= 1;
        }
        out.push(f);
        if (i == 0 || i == frames.len() - 1 && how != Sign::Withheld) && how != Sign::Claimed {
            let body = [&STREAM_ID[..], &1u64.to_le_bytes(), &h].concat();
            let sig = key.sign(&[&b"firstlight stream v1\0"[..], &body].concat());
            let cert = if i == 0 { cert.as_bytes() } else { b"" };
            let mut s = ((4 + body.len() + 64 + cert.len()) as u32).to_le_bytes().to_vec();
            s.extend_from_slice(&[6, 0, 0, 0]);
            for p in [&body[..], sig.as_ref(), cert] {
                s.extend_from_slice(p);
            }
            out.push(s);
        }
    }
    out
}

/// The fixture's TLS 1.3 server side.
fn tls_server() -> Arc<rustls::ServerConfig> {
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf_der()], PrivateKeyDer::from_pem_file(fixture("server.key")).unwrap())
        .unwrap();
    Arc::new(cfg)
}

fn serve_signed(frames: Vec<Vec<u8>>, head: u64, how: Sign) -> (u16, mpsc::Receiver<serde_json::Value>) {
    let cfg = tls_server();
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
            if how != Sign::No {
                hello["signed"] = serde_json::json!({"v": 1, "id": hexs(&STREAM_ID)});
            }
            let mut all = vec![ctl(&hello)];
            all.extend(frames.iter().cloned());
            if how != Sign::No {
                let own = t.conn.export_keying_material([0; 32], b"EXPORTER-firstlight-stream-v1", None).unwrap();
                all = signed(&all, auth["signed"]["nonce"].as_str().unwrap(), if how == Sign::Live { [7; 32] } else { own }, how);
            }
            let _ = atx.send(auth);
            for f in &all {
                if t.write_all(f).is_err() {
                    break;
                }
            }
            let _ = t.flush();
            if how == Sign::Withheld {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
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
    run_env(dir, args, &[])
}

fn run_env(dir: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let key = dir.join("key");
    std::fs::write(&key, format!("{KEY}\n")).unwrap();
    let out = Command::new(BIN)
        .args(["--key-file", key.to_str().unwrap(), "--max-secs", "2", "--status-secs", "1"])
        .args(args)
        .env_remove("HLML_SERVER")
        .env_remove("FIRSTLIGHT_SERVER")
        .env_remove("HLML_FINGERPRINT")
        .env_remove("FIRSTLIGHT_FINGERPRINT")
        .env_remove("HLML_CA_FILE")
        .env_remove("FIRSTLIGHT_CA_FILE")
        .env_remove("HLML_SIGN_ROOT")
        .env_remove("FIRSTLIGHT_SIGN_ROOT")
        .env_remove("HLML_KEY")
        .env_remove("FIRSTLIGHT_KEY")
        .env_remove("HLML_JSON_DIRECT")
        .env_remove("FIRSTLIGHT_JSON_DIRECT")
        .envs(env.iter().copied())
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
    assert_eq!(a["_sni"], "server", "a pinning client sends the fixed SNI, whatever --server is");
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

/// A multi-signature account's action as a server that named its fields sends it
/// (made and signed by Hyperliquid's SDK: `fixtures/README.md`), and that line.
fn multi_sig(i: usize, seq: u64) -> (Vec<u8>, serde_json::Value) {
    let j: serde_json::Value = serde_json::from_str(include_str!("fixtures/multi_sig_sdk.jsonl").lines().nth(i).unwrap()).unwrap();
    let hex = |v: &serde_json::Value| -> Vec<u8> {
        let s = v.as_str().unwrap().trim_start_matches("0x");
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    };
    let sk = k256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap();
    let body = [&[1][..], &[0; 43], &hex(&j["action"])].concat();
    let mut f = act(&sk, seq, 0, true, seq as u8, &body, j["nonce"].as_u64().unwrap());
    f[5] = (f[5] & !0x10) | 0x80;
    f[67] = j["sig"]["v"].as_u64().unwrap() as u8;
    if let Some(e) = j["expires_after"].as_u64() {
        f[5] |= 0x60;
        f[80..88].copy_from_slice(&e.to_le_bytes());
        f[88..108].copy_from_slice(&hex(&j["vault"]));
    }
    f[108..140].copy_from_slice(&hex(&j["sig"]["r"]));
    f[140..172].copy_from_slice(&hex(&j["sig"]["s"]));
    (f, j)
}

/// Orders of multi-signature accounts come readable and with who signed them,
/// in every way of checking; the records around them are what they were.
#[test]
fn multi_signature_actions_are_readable_and_checked_in_every_mode() {
    let dir = tmpdir("multisig");
    let sk = k256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap();
    let plain = act(&sk, 201, 0, true, 0xb1, b"\x81\xa4type\xa4noop", 1_795_000_000_001);
    let sent: Vec<_> = (0..3).map(|i| multi_sig(i, 202 + i as u64)).collect();
    for verify in ["async", "strict", "after", "off"] {
        let frames = [&[plain.clone()][..], &sent.iter().map(|x| x.0.clone()).collect::<Vec<_>>()].concat();
        let (port, auth) = serve(frames, 200);
        let out = run(&dir, &["--server", &format!("localhost:{port}"), "--fingerprint", &leaf_fingerprint(),
            "--assets", "0", "--per-action", "--format", "json", "--verify", verify, "--stdout"]);
        assert!(out.status.success());
        assert_eq!(auth.recv_timeout(Duration::from_secs(1)).unwrap()["decoded"], true);
        let lines: Vec<serde_json::Value> = String::from_utf8(out.stdout).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        let (checks, acts): (Vec<_>, Vec<_>) = lines.into_iter().partition(|j| j["t"] == "check");
        assert_eq!((acts.len(), checks.len()), (4, if verify == "after" { 4 } else { 0 }), "{verify}");
        assert!(acts[0].get("multi_sig").is_none() && acts[0]["action"]["type"] == "noop", "{verify}");
        for (i, (_, made)) in sent.iter().enumerate() {
            let a = &acts[1 + i];
            assert_eq!((&a["action"]["type"], &a["multi_sig"]["account"], &a["multi_sig"]["outer_signer"]), (&"multiSig".into(), &made["account"], &made["outer_signer"]), "{verify}");
            assert!(a["action"]["payload"]["action"]["type"].is_string());
            let said = match verify {
                "off" => {
                    assert_eq!((&a["verify"], &a["signer"], &a["multi_sig"]["outer_verify"]), (&"off".into(), &serde_json::Value::Null, &"off".into()));
                    continue;
                }
                "after" => {
                    assert_eq!((&a["verify"], &a["signer"], &a["multi_sig"]["outer_verify"]), (&"pending".into(), &serde_json::Value::Null, &"pending".into()));
                    checks.iter().find(|c| c["seq"] == a["seq"]).unwrap()
                }
                _ => a,
            };
            assert_eq!(said["multi_sig"]["outer_verify"], "ok", "{verify} {i}");
            let signers: Vec<_> = said["multi_sig"]["signatures"].as_array().unwrap().iter().map(|x| x["signer"].clone()).collect();
            if i < 2 {
                assert_eq!((&said["verify"], &said["signer"], &serde_json::Value::from(signers)), (&"ok".into(), &made["outer_signer"], &made["signers"]), "{verify} {i}");
            } else {
                assert_eq!((&said["verify"], signers), (&"unverifiable".into(), vec![serde_json::Value::Null; 2]), "{verify} {i}");
            }
        }
    }
    // only where the client writes actions in a readable form
    for (args, want) in [(&["--per-action", "--format", "msgpack"][..], true), (&["--per-action", "--format", "frames"], false), (&["--actions"], false)] {
        let (port, auth) = serve(vec![plain.clone()], 100);
        run(&dir, &[&["--server", &format!("localhost:{port}"), "--fingerprint", &leaf_fingerprint(), "--assets", "0", "--stdout"], args].concat());
        assert_eq!(auth.recv_timeout(Duration::from_secs(1)).unwrap().get("decoded").is_some(), want, "{args:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The `check` records of `--verify after` say what `--verify async` says in
/// the action itself, and no action claims to be checked before.
#[test]
fn verify_after_hands_over_first_and_says_so() {
    let dir = tmpdir("after");
    let sk = k256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap();
    let order = b"\x83\xa4type\xa5order\xa6orders\x90\xa8grouping\xa2na";
    let mut frames = Vec::new();
    for seq in 0..20u64 {
        for i in 0..40u16 {
            let mut f = act(&sk, 201 + seq, i, i == 39, seq as u8, order, 1_795_000_000_000 + seq * 40 + i as u64);
            if i == 7 {
                f[140..172].fill(0xff); // s above the group order: no signature at all
            }
            frames.push(f);
        }
    }
    let go = |verify: &str| -> Vec<serde_json::Value> {
        let (port, _auth) = serve(frames.clone(), 200);
        let out = run(&dir, &["--server", &format!("localhost:{port}"), "--fingerprint", &leaf_fingerprint(),
            "--assets", "0", "--per-action", "--format", "json", "--verify", verify, "--stdout"]);
        assert!(out.status.success());
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(err.contains("BEFORE their signer is checked"), verify == "after", "{err}");
        String::from_utf8(out.stdout).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect()
    };
    let key = |j: &serde_json::Value| (j["seq"].as_u64().unwrap(), j["idx"].as_u64().unwrap());
    let say = |j: &serde_json::Value| (j["hash"].clone(), j["signer"].clone(), j["verify"].clone());
    let want: std::collections::BTreeMap<_, _> = go("async").iter().map(|j| (key(j), say(j))).collect();
    assert_eq!(want.len(), 800);
    assert_eq!(want[&(201, 0)].1, address_of(&sk).as_str());
    assert_eq!((want[&(203, 7)].1.clone(), want[&(203, 7)].2.as_str()), (serde_json::Value::Null, Some("bad_signature")));
    let (mut seen, mut got) = (Vec::new(), std::collections::BTreeMap::new());
    for j in go("after") {
        if j["t"] == "check" {
            assert!(seen.contains(&key(&j)), "a check never comes before its action");
            assert!(got.insert(key(&j), say(&j)).is_none(), "one check for each");
        } else {
            assert_eq!((&j["verify"], &j["signer"]), (&"pending".into(), &serde_json::Value::Null));
            seen.push(key(&j));
        }
    }
    assert_eq!(got, want);
    assert!(seen.is_sorted() && seen.len() == 800, "stream order");
    // a file would keep records that look like any other without their checks
    let o = run(&dir, &["--server", "localhost:1", "--fingerprint", &leaf_fingerprint(), "--assets", "0", "--per-action", "--format", "json",
        "--verify", "after", "--out", dir.join("out").to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(2));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A JSON line without its `recv_ns` value, the one thing two runs differ in.
fn without_recv(line: &str) -> String {
    let (a, b) = line.split_once("\"recv_ns\":").expect("recv_ns");
    format!("{a}{}", b.trim_start_matches(|c: char| c.is_ascii_digit()))
}

/// `FIRSTLIGHT_JSON_DIRECT=0` (the writer of 1.1.0) gives the same lines, from
/// the reading thread (`--verify off`) and from the verify pool.
#[test]
fn both_json_writers_give_the_same_lines() {
    let dir = tmpdir("direct");
    let sk = k256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap();
    let order = b"\x83\xa4type\xa5order\xa6orders\x90\xa8grouping\xa2na";
    let mut frames = vec![
        act(&sk, 201, 0, false, 0xb1, order, 1_795_000_000_001),
        // a string JSON escapes, a float and a key that is no string
        act(&sk, 201, 1, false, 0xb1, b"\x83\xa4type\xa4a\"\n\xff\x01\xcb\x3f\xf8\0\0\0\0\0\0\xa1z\xc4\x01\xab", 1_795_000_000_002),
        // signed, but not one whole msgpack value
        act(&sk, 201, 2, false, 0xb1, b"\x92\x01", 1_795_000_000_003),
        act(&sk, 201, 3, true, 0xb1, order, 1_795_000_000_004),
    ];
    // not flagged as signed: it comes as `action_hex`
    frames[3][5] &= !0x10;
    for verify in ["off", "strict"] {
        let mut texts = Vec::new();
        for (i, env) in [&[][..], &[("HLML_JSON_DIRECT", "0")], &[("FIRSTLIGHT_JSON_DIRECT", "0")], &[("FIRSTLIGHT_JSON_DIRECT", "1")]].into_iter().enumerate() {
            let (port, _auth) = serve(frames.clone(), 200);
            let out = dir.join(format!("out-{verify}-{i}"));
            let o = run_env(&dir, &["--server", &format!("localhost:{port}"), "--fingerprint", &leaf_fingerprint(),
                "--assets", "0", "--per-action", "--verify", verify, "--format", "json", "--out", out.to_str().unwrap()], env);
            assert!(o.status.success());
            assert_eq!(text(&o.stderr).contains("(FIRSTLIGHT_JSON_DIRECT=0)"), i == 1 || i == 2);
            let lines = String::from_utf8(read_tree(&out.join("json"))).unwrap();
            assert!(lines.ends_with('\n') && lines.lines().count() == 4, "{lines}");
            texts.push(lines.lines().map(without_recv).collect::<Vec<_>>());
        }
        assert!(texts.iter().all(|t| *t == texts[0]), "--verify {verify}: {texts:?}");
        assert_eq!(texts[0].iter().filter(|l| l.contains("\"action_hex\":")).count(), 2);
    }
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

#[test]
fn signed_streams_are_checked_and_a_root_key_makes_the_client_insist() {
    // (server, with --sign-root, more flags) -> (records written, what the log says)
    let list = format!("{},{}", "ab".repeat(32), root_hex());
    let two: &'static [&'static str] = vec!["--sign-root", &*list.leak()].leak();
    let cases: [(Sign, bool, &[&str], usize, &str); 17] = [
        // during a change of root key: the old and the new one
        (Sign::Yes, false, two, 3, "checked with the operator's root key"),
        (Sign::Foreign, false, two, 0, "not certified by the operator's root key"),
        (Sign::No, true, &["--allow-unsigned"], 3, "this stream is not signed"),
        (Sign::Withheld, true, &["--max-secs", "6"], 3, "stream refused: records came without a signature"),
        (Sign::Withheld, false, &[], 3, "did not check: records came without"),
        (Sign::Yes, true, &[], 3, "checked with the operator's root key"),
        (Sign::Yes, false, &[], 3, "not checked with a root key"),
        (Sign::No, false, &[], 3, "connected to"),
        (Sign::No, true, &[], 0, "it is not signed"),
        (Sign::No, true, &["--allow-unsigned"], 3, "connected to"),
        (Sign::Claimed, true, &[], 0, "stream refused: no signature after the hello"),
        (Sign::Claimed, false, &[], 3, "going on without checking it"),
        (Sign::Relayed, true, &["--allow-unsigned"], 0, "stream refused: the stream is not the one the server signed"),
        (Sign::Live, true, &[], 0, "stream refused: the stream is not the one the server signed"),
        (Sign::Foreign, true, &[], 0, "not certified by the operator's root key"),
        (Sign::Altered, true, &[], 3, "stream refused: the stream is not the one the server signed"),
        (Sign::Altered, false, &[], 3, "did not check: the stream is not"),
    ];
    let threads: Vec<_> = cases.into_iter().enumerate().map(|(i, (how, root, more, want, says))| {
        std::thread::spawn(move || {
            let dir = tmpdir(&format!("signed{i}"));
            let (port, _auth) = serve_signed(bundle_stream(), 100, how);
            let (server, fp, root_key, out) = (format!("localhost:{port}"), leaf_fingerprint(), root_hex(), dir.join("out"));
            let mut args = vec!["--server", &server, "--fingerprint", &fp, "--out", out.to_str().unwrap()];
            if root {
                args.extend(["--sign-root", &root_key]);
            }
            args.extend(more);
            let o = run(&dir, &args);
            let err = String::from_utf8_lossy(&o.stderr);
            assert!(err.contains(says), "{how:?} root {root}: {err}");
            // of a refused stream nothing is written, and no position taken
            let mut seqs: Vec<u64> = records(&read_tree(&out.join("frames"))).iter().map(|r| r.1).collect();
            seqs.sort_unstable();
            seqs.dedup(); // this server sends everything again after a reconnect
            assert_eq!(seqs.len(), want, "{how:?} root {root}: {err}");
            let state = std::fs::read_to_string(out.join(".firstlight.state")).unwrap_or_default();
            assert!(want > 0 || state.is_empty() || state.starts_with("0 - "), "{how:?}: {state}");
            let _ = std::fs::remove_dir_all(&dir);
        })
    }).collect();
    threads.into_iter().for_each(|t| t.join().unwrap());
}

/// Large records, which the checker is given without a copy, in every way the
/// client hands frames on.
#[test]
fn signed_large_records_check_in_every_mode() {
    let sk = k256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap();
    let action = [&b"\x82\xa4type\xa4noop\xa1x\xc5\x4e\x20"[..], &[7; 20_000]].concat();
    let acts: Vec<_> = (0..4).map(|i| act(&sk, 201 + i, 0, true, 0xb1 + i as u8, &action, 1_795_000_000_001 + i)).collect();
    let whole: Vec<_> = (0..4).map(|i| tx(0, 201 + i, 0xa1 + i as u8, &vec![i as u8; 10_000 + 9_000 * i as usize])).collect();
    type Case<'a> = (&'a [Vec<u8>], &'a [&'a str], bool);
    let cases: [Case; 4] =
        [(&acts, &["--per-action", "--kinds", "order"], false), (&acts, &["--per-action", "--kinds", "order", "--verify", "off"], false), (&whole, &[], false), (&whole, &[], true)];
    for (i, (frames, more, two)) in cases.into_iter().enumerate() {
        let dir = tmpdir(&format!("large{i}"));
        let (server, second) = (serve_signed(frames.to_vec(), 200, Sign::Yes), serve_signed(frames.to_vec(), 200, Sign::Yes));
        let (at, at2) = (format!("localhost:{}", server.0), format!("localhost:{}", second.0));
        let (fp, root, out) = (leaf_fingerprint(), root_hex(), dir.join("out"));
        let mut args = vec!["--server", &at, "--fingerprint", &fp, "--sign-root", &root, "--out", out.to_str().unwrap()];
        args.extend(more);
        let key2 = dir.join("key2");
        std::fs::write(&key2, format!("{KEY}\n")).unwrap();
        if two {
            args.extend(["--server2", &at2, "--fingerprint2", &fp, "--key-file2", key2.to_str().unwrap()]);
        }
        let o = run(&dir, &args);
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(o.status.success() && err.contains("checked with the operator's root key"), "case {i}: {err}");
        assert!(!err.contains("refused") && !err.contains("did not check"), "case {i}: {err}");
        let all = read_tree(&out.join("frames"));
        assert_eq!(all.len(), frames.iter().map(Vec::len).sum::<usize>(), "case {i}: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A client that is not up yet, or no longer: every status says so.
#[test]
fn the_status_is_not_connected_while_no_server_answers() {
    let dir = tmpdir("down");
    // a port nobody listens on
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let (one, two) = (format!("localhost:{port}"), format!("127.0.0.1:{port}"));
    let fp = "ab".repeat(32);
    let modes: [(&str, Vec<&str>); 3] = [("one", vec![]), ("two", vec!["--server2", &two]), ("actions", vec!["--per-action", "--assets", "0"])];
    for (name, extra) in modes {
        let stats = dir.join(format!("{name}.ndjson"));
        let out = dir.join(name);
        let mut args = vec!["--server", &one, "--fingerprint", &fp, "--out", out.to_str().unwrap(), "--stats-file", stats.to_str().unwrap()];
        args.extend(extra);
        run(&dir, &args);
        let text = std::fs::read_to_string(&stats).unwrap_or_default();
        let lines: Vec<serde_json::Value> = text.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert!(!lines.is_empty(), "{name}: a status while disconnected");
        assert!(lines.iter().all(|j| j["connected"] == false), "{name}: {text}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_key_file_on_the_command_line_wins_over_the_environment() {
    let dir = tmpdir("keyprec");
    let (port, auth) = serve(bundle_stream(), 100);
    let key = dir.join("key");
    std::fs::write(&key, format!("{KEY}\n")).unwrap();
    let server = format!("localhost:{port}");
    let fp = leaf_fingerprint();
    let sent = |args: &[&str]| {
        let out = Command::new(BIN)
            .args(["--server", &server, "--fingerprint", &fp, "--stdout", "--max-secs", "1"])
            .args(args)
            .env("FIRSTLIGHT_KEY", "from-the-environment")
            .stdin(Stdio::null())
            .output()
            .unwrap();
        eprintln!("{}", String::from_utf8_lossy(&out.stderr));
        auth.recv_timeout(Duration::from_secs(1)).unwrap()["key"].as_str().unwrap().to_string()
    };
    assert_eq!(sent(&["--key-file", key.to_str().unwrap()]), KEY);
    assert_eq!(sent(&[]), "from-the-environment");
    let _ = std::fs::remove_dir_all(&dir);
}

// ------------------------------------------------------------ faults and restarts

/// What a scripted server does in one session, after reading the auth line.
#[derive(Clone)]
enum Do {
    Send(Vec<u8>),
    /// heartbeats for so many ms
    Beat(u64),
    /// the link stays open and silent for so many ms
    Hang(u64),
}

fn hello(epoch: u64, head: u64) -> Do {
    Do::Send(ctl(&serde_json::json!({"t": "hello", "epoch": epoch, "head": head, "upstream": 1})))
}

fn refuse(error: serde_json::Value) -> Vec<Do> {
    let mut e = error;
    e["t"] = serde_json::json!("error");
    vec![Do::Send(ctl(&e))]
}

/// A server that plays one script per session (the last one again and again)
/// and then hangs up. `hello` gets the version and filter the client asked for.
fn serve_script(sessions: Vec<Vec<Do>>) -> (u16, mpsc::Receiver<serde_json::Value>) {
    let (cfg, l) = (tls_server(), TcpListener::bind("127.0.0.1:0").unwrap());
    let port = l.local_addr().unwrap().port();
    let (atx, arx) = mpsc::channel();
    let n = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    std::thread::spawn(move || {
        for s in l.incoming() {
            let (Ok(s), cfg, atx, n, sessions) = (s, cfg.clone(), atx.clone(), n.clone(), sessions.clone()) else { continue };
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                let mut t = rustls::StreamOwned::new(rustls::ServerConnection::new(cfg).unwrap(), s);
                let mut line = Vec::new();
                if BufReader::new(&mut t).read_until(b'\n', &mut line).is_err() || line.is_empty() {
                    return;
                }
                let auth: serde_json::Value = serde_json::from_slice(&line).unwrap();
                let i = n.fetch_add(1, std::sync::atomic::Ordering::SeqCst).min(sessions.len() - 1);
                let _ = atx.send(auth.clone());
                for d in &sessions[i] {
                    let ok = match d {
                        Do::Send(f) => {
                            let mut f = f.clone();
                            if f[4] == 0x02 {
                                let mut j: serde_json::Value = serde_json::from_slice(&f[8..]).unwrap();
                                if j["t"] == "hello" {
                                    (j["v"], j["format"], j["label"]) = (auth["v"].clone(), serde_json::json!("mpx1"), serde_json::json!("fixture"));
                                    if !auth["filter"].is_null() {
                                        j["filter"] = auth["filter"].clone();
                                    }
                                    f = ctl(&j);
                                }
                            }
                            t.write_all(&f).and_then(|_| t.flush()).is_ok()
                        }
                        Do::Beat(ms) => {
                            let t0 = Instant::now();
                            let mut up = true;
                            while up && t0.elapsed() < Duration::from_millis(*ms) {
                                up = t.write_all(&ctl(&serde_json::json!({"t": "hb", "ms": 1, "upstream": 1}))).and_then(|_| t.flush()).is_ok();
                                std::thread::sleep(Duration::from_millis(100));
                            }
                            up
                        }
                        Do::Hang(ms) => {
                            std::thread::sleep(Duration::from_millis(*ms));
                            true
                        }
                    };
                    if !ok {
                        return;
                    }
                }
            });
        }
    });
    (port, arx)
}

/// A record whose hash is the one of its bundle, as a real one's is.
fn real(seq: u64, bundle: &[u8]) -> Vec<u8> {
    let mut f = tx(0, seq, 0, bundle);
    f[32..64].copy_from_slice(&keccak(&[bundle]));
    f
}

fn seqs(dir: &Path) -> Vec<u64> {
    records(&read_tree(dir)).iter().map(|r| r.1).collect()
}

fn ndjson(path: &Path) -> Vec<serde_json::Value> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    text.lines().map(|l| serde_json::from_str(l).unwrap()).collect()
}

/// The waits the log announces, in ms.
fn waits(err: &str) -> Vec<u64> {
    err.lines().filter_map(|l| l.split_once("retrying in ")?.1.split_once(' ')?.0.parse().ok()).collect()
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// A client on this server, pinned.
fn at(port: u16) -> Vec<String> {
    vec!["--server".into(), format!("localhost:{port}"), "--fingerprint".into(), leaf_fingerprint()]
}

fn run_at(dir: &Path, port: u16, more: &[&str]) -> Output {
    let mut a = at(port);
    a.extend(more.iter().map(|s| s.to_string()));
    run(dir, &a.iter().map(String::as_str).collect::<Vec<_>>())
}

/// The new server process: it has records 0..=4 no longer, and calls the time
/// since its own start an outage of the feed.
fn restarted(epoch: u64) -> Vec<Do> {
    vec![
        hello(epoch, 6),
        Do::Send(ctl(&serde_json::json!({"t": "gap", "from": 0, "to": 4, "reason": "epoch"}))),
        Do::Send(ctl(&serde_json::json!({"t": "upstream", "state": "up", "at_ms": 1_795_000_009_000u64, "down_ms": 5, "after_seq": null}))),
        Do::Send(real(5, b"five")),
        Do::Send(real(6, b"six")),
        Do::Beat(20_000),
    ]
}

#[test]
fn a_server_restart_is_one_gap_and_says_so() {
    let dir = tmpdir("epoch");
    let before = vec![hello(77, 100), Do::Send(real(101, b"a")), Do::Send(real(102, b"b"))];
    let (port, _auth) = serve_script(vec![before.clone(), restarted(99)]);
    let (out, stats) = (dir.join("out"), dir.join("stats"));
    let o = run_at(&dir, port, &["--out", out.to_str().unwrap(), "--stats-file", stats.to_str().unwrap(), "--max-secs", "5"]);
    let err = text(&o.stderr);
    let gaps = ndjson(&out.join("gaps.ndjson"));
    let r: Vec<_> = gaps.iter().filter(|g| g["kind"] == "restart").collect();
    assert_eq!(r.len(), 1, "{gaps:?}");
    assert_eq!((&r[0]["old_epoch"], &r[0]["after_seq"], &r[0]["last_rx_ns"], &r[0]["epoch"]), (&77.into(), &102.into(), &(RX + 102).into(), &99.into()));
    assert!(r[0]["recv_ms"].is_u64() && r[0].get("path").is_none());
    let s = ndjson(&stats);
    let last = s.last().unwrap();
    assert_eq!((&last["gaps"], &last["missing"]), (&1.into(), &5.into()), "one event, the five known ones missing: {err}");
    assert!(err.contains("server restarted (epoch 77 -> 99)") && err.contains("after seq 102 (2026-11-18T"), "{err}");
    assert!(!err.contains("interrupted for 5 ms"), "that is the new process's own age: {err}");
    assert_eq!(seqs(&out.join("frames")), [101, 102, 5, 6]);

    // live readers get it too, and it is there when the client was away as well
    let (port, _auth) = serve_script(vec![before.clone(), restarted(99)]);
    let o = run_at(&dir, port, &["--stdout", "--max-secs", "4"]);
    let mut b = &o.stdout[..];
    let mut told = 0;
    while b.len() >= 4 {
        let (f, r) = b.split_at(4 + u32::from_le_bytes(b[..4].try_into().unwrap()) as usize);
        let is = f[4] == 2 && serde_json::from_slice::<serde_json::Value>(&f[8..]).is_ok_and(|j| j["t"] == "restart" && j["after_seq"] == 102);
        told += is as u32;
        b = r;
    }
    assert_eq!(told, 1);
    let (port, _auth) = serve_script(vec![before.into_iter().chain([Do::Beat(20_000)]).collect(), restarted(99)]);
    let out = dir.join("away");
    for _ in 0..3 {
        run_at(&dir, port, &["--out", out.to_str().unwrap()]);
    }
    let gaps = ndjson(&out.join("gaps.ndjson"));
    assert_eq!(gaps.iter().filter(|g| g["kind"] == "restart" && g["after_seq"] == 102).count(), 1, "{gaps:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn with_two_servers_a_restart_names_the_path() {
    let dir = tmpdir("epoch2");
    let (one, _a) = serve_script(vec![vec![hello(77, 100), Do::Send(real(101, b"a")), Do::Send(real(102, b"b"))], restarted(99)]);
    let (two, _b) = serve_script(vec![vec![hello(55, 10), Do::Send(real(11, b"a")), Do::Beat(20_000)]]);
    let (out, second) = (dir.join("out"), format!("127.0.0.1:{two}"));
    let o = run_at(&dir, one, &["--server2", &second, "--out", out.to_str().unwrap(), "--max-secs", "5"]);
    let err = text(&o.stderr);
    let gaps = ndjson(&out.join("gaps.ndjson"));
    let r: Vec<_> = gaps.iter().filter(|g| g["kind"] == "restart").collect();
    assert!(r.len() == 1 && r[0]["path"] == 1, "{gaps:?}");
    assert!(err.lines().any(|l| l.contains("[path 1] server restarted") && l.contains("other server")), "{err}");
    // a reader of --stdout has no gaps.ndjson: the message itself says which server
    let (one, _a) = serve_script(vec![vec![hello(77, 100), Do::Send(real(101, b"a"))], restarted(99)]);
    let o = run_at(&dir, one, &["--server2", &second, "--stdout", "--max-secs", "5"]);
    let (mut b, mut told) = (&o.stdout[..], Vec::new());
    while b.len() >= 4 {
        let (f, r) = b.split_at(4 + u32::from_le_bytes(b[..4].try_into().unwrap()) as usize);
        told.extend((f[4] == 2).then(|| serde_json::from_slice::<serde_json::Value>(&f[8..]).unwrap()).filter(|j| j["t"] == "restart"));
        b = r;
    }
    assert!(told.len() == 1 && told[0]["path"] == 1, "{told:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_restarted_client_is_the_same_instance_until_it_was_replaced() {
    let dir = tmpdir("instance");
    let live = || vec![hello(77, 100), Do::Send(real(101, b"a")), Do::Beat(20_000)];
    let id = |auth: &mpsc::Receiver<serde_json::Value>| auth.recv_timeout(Duration::from_secs(1)).unwrap()["instance"].as_str().unwrap().to_string();
    let (port, auth) = serve_script(vec![live()]);
    let (a, b, copy) = (dir.join("a"), dir.join("b"), dir.join("copy"));
    let go = |port: u16, out: &Path| run_at(&dir, port, &["--out", out.to_str().unwrap()]);
    go(port, &a);
    let first = id(&auth);
    assert_eq!(first.len(), 32);
    go(port, &a);
    assert_eq!(id(&auth), first, "the server lets it take its own place back");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(a.join(".firstlight.instance")).unwrap().permissions().mode() & 0o777, 0o600);
    go(port, &b);
    assert_ne!(id(&auth), first, "two folders are two clients");
    // a copied folder is another client too: the two must not replace each other
    std::fs::create_dir_all(&copy).unwrap();
    for f in std::fs::read_dir(&a).unwrap().flatten().filter(|f| f.path().is_file()) {
        std::fs::copy(f.path(), copy.join(f.file_name())).unwrap();
    }
    go(port, &copy);
    assert_ne!(id(&auth), first);

    // replaced: status 3, and the next start is a new client (the server
    // refuses the old one for a while)
    let bye = Do::Send(ctl(&serde_json::json!({"t": "bye", "reason": "replaced", "retry_ms": 60_000})));
    let (port, auth) = serve_script(vec![vec![hello(77, 101), bye.clone()], live()]);
    assert_eq!(go(port, &a).status.code(), Some(3));
    assert_eq!(id(&auth), first);
    assert_eq!(go(port, &a).status.code(), Some(0));
    let second = id(&auth);
    assert_ne!(second, first);

    // replaced while it was not running (it never heard of it): the first
    // refusal costs one more try with a new id, a second one is final
    let no = || refuse(serde_json::json!({"error": "replaced", "retry_ms": 60_000}));
    let (port, auth) = serve_script(vec![no(), live()]);
    assert_eq!(go(port, &a).status.code(), Some(0));
    assert_eq!(id(&auth), second);
    let third = id(&auth);
    assert_ne!(third, second);
    let (port, auth) = serve_script(vec![no()]);
    assert_eq!(go(port, &a).status.code(), Some(3));
    assert_eq!((id(&auth), id(&auth) != third, auth.try_recv().is_err()), (third, true, true), "two tries, no more");
    // a session that was up and is then refused was replaced just now: no second try
    let (port, auth) = serve_script(vec![vec![hello(77, 101)], no()]);
    assert_eq!(run_at(&dir, port, &["--out", a.to_str().unwrap(), "--max-secs", "6"]).status.code(), Some(3));
    assert_eq!(auth.try_iter().count(), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn whole_records_behind_the_checkpoint_survive_a_kill() {
    /// written after the last checkpoint, filter, the position it resumes from, on disk
    type Case = (Vec<Vec<u8>>, bool, u64, &'static [u64]);
    let half = real(104, b"cut short")[..30].to_vec();
    let mut torn = real(103, b"a page that never reached the disk");
    *torn.last_mut().unwrap() = 0;
    let cases: [(&str, Case); 5] = [
        ("whole", (vec![real(102, b"b"), real(103, b"c"), half], false, 103, &[101, 102, 103])),
        ("jump", (vec![real(102, b"b"), real(104, b"d")], false, 102, &[101, 102])),
        ("torn", (vec![real(102, b"b"), torn, real(104, b"d")], false, 102, &[101, 102])),
        ("filter", (vec![real(107, b"b"), real(120, b"d"), real(3, b"e")], true, 120, &[101, 107, 120])),
        ("older", (vec![real(101, b"a")], false, 101, &[101])),
    ];
    for (name, (tail, filter, resume, want)) in cases {
        let dir = tmpdir(&format!("tail-{name}"));
        let (port, auth) = serve_script(vec![vec![hello(77, 100), Do::Send(real(101, b"a")), Do::Beat(20_000)], vec![hello(77, 200), Do::Beat(20_000)]]);
        let out = dir.join("out");
        let mut args = vec!["--out", out.to_str().unwrap()];
        if filter {
            args.extend(["--assets", "0"]);
        }
        run_at(&dir, port, &args);
        let state = std::fs::read_to_string(out.join(".firstlight.state")).unwrap();
        assert!(state.starts_with("77 101 "), "{state}");
        let file = out.join("frames").join(state.split(' ').nth(2).unwrap());
        std::fs::OpenOptions::new().append(true).open(&file).unwrap().write_all(&tail.concat()).unwrap();
        let o = run_at(&dir, port, &args);
        assert_eq!(auth.try_iter().nth(1).unwrap()["resume"], serde_json::json!({"epoch": 77, "seq": resume}), "{name}: {}", text(&o.stderr));
        assert_eq!(seqs(&out.join("frames")), want, "{name}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn a_session_that_worked_starts_the_waits_over() {
    let dir = tmpdir("backoff");
    let short = || vec![hello(77, 100)];
    let long = vec![hello(77, 100), Do::Send(real(101, b"a")), Do::Beat(6_000)];
    let (port, _auth) = serve_script(vec![short(), short(), short(), long, short()]);
    let o = run_at(&dir, port, &["--stdout", "--max-secs", "20"]);
    let w = waits(&text(&o.stderr));
    assert!(w.len() >= 4 && w[3] <= 1_500, "the fourth wait follows a good session: {w:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// One server: the status and the stats file come on time while it does not
/// answer, and after 30 s the log says so in words.
#[test]
fn the_status_comes_while_a_server_does_not_answer() {
    let mute = TcpListener::bind("127.0.0.1:0").unwrap();
    let mute_port = mute.local_addr().unwrap().port();
    let (hangs, _auth) = serve_script(vec![vec![hello(77, 100), Do::Hang(60_000)]]);
    let runs: Vec<_> = [("mute", mute_port, false), ("hangs", hangs, true)].into_iter().map(|(name, port, up)| {
        std::thread::spawn(move || {
            let dir = tmpdir(name);
            let stats = dir.join("stats");
            let o = run_at(&dir, port, &["--stdout", "--stats-file", stats.to_str().unwrap(), "--max-secs", "36"]);
            let (err, s) = (text(&o.stderr), ndjson(&stats));
            assert!(s.len() >= 18, "{name}: {} statuses in 36 s", s.len());
            assert!(s.iter().take(15).all(|j| j["connected"] == up), "{name}: {err}");
            assert!(err.contains("disconnected: no data from the server for 30 s;"), "{name}: {err}");
            assert!(!err.contains("os error 11"), "{name}: {err}");
            let _ = std::fs::remove_dir_all(&dir);
        })
    }).collect();
    runs.into_iter().for_each(|t| t.join().unwrap());
    drop(mute);
}

#[test]
fn a_port_without_tls_is_named_as_such() {
    let dir = tmpdir("notls");
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let _ = s.read(&mut [0; 64]);
            let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
            std::thread::sleep(Duration::from_millis(200));
        }
    });
    let err = text(&run_at(&dir, port, &["--stdout"]).stderr);
    assert!(err.contains("does not speak TLS; check the port"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_stdout_reader_that_stops_is_named() {
    let dir = tmpdir("stuck");
    let mut s = vec![hello(77, 100)];
    s.extend((101..120).map(|q| Do::Send(real(q, &[q as u8; 100_000]))));
    s.push(Do::Beat(20_000));
    let (port, _auth) = serve_script(vec![s]);
    let (key, log) = (dir.join("key"), dir.join("log"));
    std::fs::write(&key, KEY).unwrap();
    let mut c = Command::new(BIN).args(at(port)).args(["--stdout", "--max-secs", "60", "--key-file", key.to_str().unwrap()])
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(std::fs::File::create(&log).unwrap()).spawn().unwrap();
    std::thread::sleep(Duration::from_secs(9));
    let said = std::fs::read_to_string(&log).unwrap();
    c.kill().unwrap();
    let _ = c.wait();
    assert!(said.contains("the program reading --stdout"), "{said}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_filter_the_server_refuses_ends_the_first_start_only() {
    let dir = tmpdir("badfilter");
    let unknown = || refuse(serde_json::json!({"error": "bad_filter", "retry_ms": 60_000, "detail": "unknown kind \"orders\"; known: order,cancel"}));
    let (port, _auth) = serve_script(vec![unknown()]);
    let o = run_at(&dir, port, &["--stdout", "--assets", "0", "--kinds", "orders"]);
    let err = text(&o.stderr);
    assert_eq!(o.status.code(), Some(2), "{err}");
    assert!(err.contains("unknown kind \"orders\"; known: order,cancel"), "{err}");
    // it worked before: a server rolled back must not end the client
    let (port, _auth) = serve_script(vec![vec![hello(77, 100), Do::Send(real(101, b"a"))], unknown()]);
    let o = run_at(&dir, port, &["--stdout", "--assets", "0", "--kinds", "orders", "--max-secs", "4"]);
    let err = text(&o.stderr);
    assert!(o.status.code() == Some(0) && err.contains("bad_filter") && waits(&err).iter().any(|w| *w >= 60_000), "{err}");
    // also when it worked before this start: a service must not stay stopped
    // because its machine restarted at the wrong moment
    let (port, _auth) = serve_script(vec![vec![hello(77, 100), Do::Send(real(101, b"a")), Do::Beat(20_000)], unknown()]);
    let (out, other) = (dir.join("out"), dir.join("other"));
    let start = |out: &Path, asset: &str| run_at(&dir, port, &["--out", out.to_str().unwrap(), "--assets", asset]);
    assert_eq!(start(&out, "0").status.code(), Some(0));
    let o = start(&out, "0");
    let err = text(&o.stderr);
    assert!(o.status.code() == Some(0) && err.contains("bad_filter") && waits(&err).iter().any(|w| *w >= 60_000), "{err}");
    assert_eq!(start(&out, "1").status.code(), Some(2), "another filter");
    assert_eq!(start(&other, "0").status.code(), Some(2), "another folder");
    // too wide for one record per action: what to add, not "upgrade the server"
    let wide = refuse(serde_json::json!({"error": "bad_filter", "retry_ms": 60_000,
        "detail": "mode \"per_action\" needs assets and/or a subset of kinds (per-action records of everything are larger than bundles)"}));
    let (port, _auth) = serve_script(vec![wide]);
    let o = run_at(&dir, port, &["--stdout", "--kinds", "order,noop", "--per-action"]);
    let err = text(&o.stderr);
    assert!(o.status.code() == Some(2) && err.contains("too wide for --actions / --per-action: add --assets") && err.contains("--kinds") && !err.contains("upgrade"), "{err}");
    // one of two servers refuses it: the other one goes on
    let (good, _a) = serve_script(vec![vec![hello(77, 100), Do::Send(real(101, b"a")), Do::Beat(20_000)]]);
    let (bad, _b) = serve_script(vec![unknown()]);
    for (one, two) in [(good, bad), (bad, good)] {
        let second = format!("127.0.0.1:{two}");
        let o = run_at(&dir, one, &["--stdout", "--assets", "0", "--server2", &second]);
        assert_eq!((o.status.code(), records(&o.stdout).len()), (Some(0), 1), "{}", text(&o.stderr));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn busy_and_restarting_servers_are_told_apart() {
    let dir = tmpdir("busy");
    let (port, _auth) = serve_script(vec![refuse(serde_json::json!({"error": "busy", "retry_ms": 30_000, "detail": "the account's session limit is reached"}))]);
    let err = text(&run_at(&dir, port, &["--stdout"]).stderr);
    assert!(err.contains("server busy (the account's session limit is reached); retrying in"), "{err}");
    // the full stream gets no reason from the server: do not make one up
    let (port, _auth) = serve_script(vec![refuse(serde_json::json!({"error": "busy", "retry_ms": 30_000}))]);
    let err = text(&run_at(&dir, port, &["--stdout"]).stderr);
    assert!(err.contains("server busy (it gave no reason: ") && err.contains("or restarting)"), "{err}");
    // the goodbye of a server that stops
    let (port, _auth) = serve_script(vec![vec![hello(77, 100), Do::Send(ctl(&serde_json::json!({"t": "bye", "reason": "shutdown", "retry_ms": 1_000})))]]);
    let err = text(&run_at(&dir, port, &["--stdout"]).stderr);
    assert!(err.contains("the server is restarting; retrying in") && !err.contains("bye"), "{err}");
    // on its way down or up: back in a moment, not in a minute
    let (port, _auth) = serve_script(vec![refuse(serde_json::json!({"error": "unavailable", "retry_ms": 300})), vec![hello(77, 100), Do::Send(real(101, b"a")), Do::Beat(20_000)]]);
    let o = run_at(&dir, port, &["--stdout", "--max-secs", "4"]);
    let err = text(&o.stderr);
    assert!(err.contains("the server is restarting; retrying in") && records(&o.stdout).len() == 1, "{err}");
    // the same word with a long wait is about a feature
    let (port, _auth) = serve_script(vec![refuse(serde_json::json!({"error": "unavailable", "retry_ms": 60_000}))]);
    let err = text(&run_at(&dir, port, &["--stdout"]).stderr);
    assert!(err.contains("server refused: unavailable") && waits(&err)[0] >= 60_000, "{err}");
    // and a wait the server asks for with its goodbye is kept
    let (port, _auth) = serve_script(vec![vec![hello(77, 100), Do::Send(ctl(&serde_json::json!({"t": "bye", "reason": "revoked", "retry_ms": 60_000})))]]);
    let err = text(&run_at(&dir, port, &["--stdout"]).stderr);
    assert!(err.contains("server said bye: revoked") && waits(&err)[0] >= 60_000, "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_status_tells_the_two_paths_apart() {
    let dir = tmpdir("paths");
    let dead = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let (live, _auth) = serve_script(vec![vec![hello(77, 100), Do::Send(real(101, b"a")),
        Do::Send(ctl(&serde_json::json!({"t": "gap", "from": 102, "to": 104, "reason": "ring"}))), Do::Beat(20_000)]]);
    let (stats, second) = (dir.join("stats"), format!("127.0.0.1:{live}"));
    let o = run_at(&dir, dead, &["--server2", &second, "--stdout", "--stats-file", stats.to_str().unwrap(), "--max-secs", "4"]);
    let err = text(&o.stderr);
    let s = ndjson(&stats);
    let j = s.iter().rfind(|j| j["connected"] == true).expect("one is up");
    let (a, b) = (&j["paths"][0], &j["paths"][1]);
    assert_eq!((&a["connected"], &a["upstream"], &a["gaps"], &a["missing"]), (&false.into(), &serde_json::Value::Null, &0.into(), &0.into()), "{j}");
    assert_eq!((&b["connected"], &b["upstream"], &b["gaps"], &b["missing"]), (&true.into(), &1.into(), &1.into(), &3.into()), "{j}");
    assert_eq!(j["upstream"], 1);
    let line = err.lines().rfind(|l| l.contains("status connected=1")).unwrap();
    let (p1, p2) = line.split_once(" p1:").unwrap().1.split_once(" p2:").unwrap();
    assert!(p1.contains("connected=0") && p1.contains("gaps=0") && p2.contains("connected=1") && p2.contains("gaps=1 missing=3"), "{line}");
    // no server at all: nobody knows how the feed is
    let stats = dir.join("none");
    let err = text(&run_at(&dir, dead, &["--stdout", "--stats-file", stats.to_str().unwrap()]).stderr);
    assert!(ndjson(&stats).iter().all(|j| j["upstream"].is_null()) && err.contains(" upstream=- "), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn local_mistakes_get_one_clear_line() {
    let dir = tmpdir("oneline");
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let err = |o: Output| {
        assert_eq!(o.status.code(), Some(2));
        let e = text(&o.stderr);
        assert!(e.lines().count() <= 2 && e.starts_with("firstlight: ") && e.contains("see firstlight --help"), "{e}");
        e
    };
    err(run_at(&dir, port, &["--bogus"]));
    err(run_at(&dir, port, &["--assets", "BTC", "--stdout"]));
    let e = err(run_at(&dir, port, &["--stdout", "--stats-file", "/nonexistent/stats"]));
    assert!(e.contains("/nonexistent/stats"), "{e}");
    // a key where a file name belongs stays out of the terminal and the journal
    let secret = "Zm9vYmFyLXNlY3JldA";
    for a in [vec!["--key-file", secret], vec!["--server2", "localhost:1", "--key-file2", secret]] {
        let e = err(run_at(&dir, port, &[&a[..], &["--stdout"]].concat()));
        assert!(!e.contains(secret) && e.contains(a[a.len() - 2]), "{e}");
    }
    for more in [vec![format!("--key-file={secret}")], vec![format!("/{secret}")], vec![secret.into()], vec!["--key-file".into(), format!("/{secret}")]] {
        let e = err(run_at(&dir, port, &more.iter().map(String::as_str).collect::<Vec<_>>()));
        assert!(!e.contains(secret), "{e}");
    }
    let o = Command::new(BIN).args(at(port)).arg("--stdout").env("FIRSTLIGHT_KEY_FILE", secret).stdin(Stdio::null()).output().unwrap();
    let e = err(o);
    assert!(!e.contains(secret) && e.contains("FIRSTLIGHT_KEY_FILE"), "{e}");
    // a file that is there but unusable is named
    let e = err(run_at(&dir, port, &["--stdout", "--key-file", dir.to_str().unwrap()]));
    assert!(e.contains(dir.to_str().unwrap()), "{e}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_write_error_names_the_file_and_a_closed_log_is_no_crash() {
    let dir = tmpdir("ioerr");
    let live = vec![hello(77, 100), Do::Send(real(101, b"a")), Do::Beat(20_000)];
    let (port, _auth) = serve_script(vec![live]);
    let out = dir.join("out");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(out.join("frames"), "in the way").unwrap();
    let o = run_at(&dir, port, &["--out", out.to_str().unwrap()]);
    let err = text(&o.stderr);
    assert!(o.status.code() == Some(1) && err.lines().any(|l| l.contains("write failed") && l.contains("out/frames/")), "{err}");

    let key = dir.join("key");
    let mut c = Command::new(BIN).args(at(port)).args(["--stdout", "--max-secs", "2", "--status-secs", "1", "--key-file", key.to_str().unwrap()])
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
    drop(c.stderr.take());
    assert_eq!(c.wait().unwrap().code(), Some(0));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn another_server_under_the_same_folder_is_not_a_loss() {
    let dir = tmpdir("moved");
    let out = dir.join("out");
    let args = ["--out", out.to_str().unwrap()];
    // received a moment ago, or the client would not expect them again
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64;
    let rec = |seq: u64, b: &[u8]| {
        let mut f = real(seq, b);
        f[16..24].copy_from_slice(&now.to_le_bytes());
        Do::Send(f)
    };
    let (old, _a) = serve_script(vec![vec![hello(77, 100), rec(101, b"a"), rec(102, b"b"), Do::Beat(20_000)]]);
    run_at(&dir, old, &args);
    let far = ctl(&serde_json::json!({"t": "gap", "from": 0, "to": 41_999_999, "reason": "epoch"}));
    let (new, _b) = serve_script(vec![vec![hello(500, 42_000_002), Do::Send(far), rec(42_000_000, b"b"), rec(42_000_001, b"c"), rec(42_000_002, b"d"), Do::Beat(20_000)]]);
    let stats = dir.join("stats");
    let o = run_at(&dir, new, &[&args[..], &["--stats-file", stats.to_str().unwrap()]].concat());
    let err = text(&o.stderr);
    let s = ndjson(&stats);
    assert_eq!(s.last().unwrap()["missing"], 0, "{err}");
    assert!(err.contains("new server") && !err.contains("server restarted"), "{err}");
    let gaps = ndjson(&out.join("gaps.ndjson"));
    assert!(gaps.iter().all(|g| g["to"].is_null()) && gaps.iter().any(|g| g["kind"] == "new_server" && g["after_seq"] == 102), "{gaps:?}");
    let all: Vec<Vec<u8>> = records(&read_tree(&out.join("frames"))).into_iter().map(|r| r.3).collect();
    assert_eq!(all, [b"a", b"b", b"c", b"d"], "none twice: {err}");
    // the same server under another name goes on as if nothing had happened
    let o = run(&dir, &["--server", &format!("127.0.0.1:{new}"), "--fingerprint", &leaf_fingerprint(), args[0], args[1]]);
    let err = text(&o.stderr);
    assert!(err.contains("resume Some(42000002)") && !err.contains("new server"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Stopped while the new server was still sending its past: the next start
/// knows as well what is on disk already, and that this past is no loss.
#[test]
fn a_move_to_another_server_can_be_interrupted() {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64;
    let rec = |seq: u64, b: &[u8]| {
        let mut f = real(seq, b);
        f[16..24].copy_from_slice(&now.to_le_bytes());
        Do::Send(f)
    };
    let far = || Do::Send(ctl(&serde_json::json!({"t": "gap", "from": 0, "to": 41_999_999, "reason": "epoch"})));
    let rest = || vec![rec(42_000_000, b"b"), rec(42_000_001, b"c"), Do::Beat(20_000)];
    let head = || hello(500, 42_000_001);
    // and back to the first server, which is the same process still
    let far_back = || Do::Send(ctl(&serde_json::json!({"t": "gap", "from": 0, "to": 100, "reason": "epoch"})));
    let rest_back = || vec![rec(101, b"a"), rec(102, b"b"), rec(103, b"c"), rec(104, b"d"), Do::Beat(20_000)];
    let head_back = || hello(77, 104);
    let cases = [
        ("nothing", vec![head(), Do::Beat(20_000)], [vec![head(), far()], rest()].concat(),
            vec![head_back(), Do::Beat(20_000)], [vec![head_back(), far_back()], rest_back()].concat()),
        ("begun", vec![head(), far(), Do::Beat(20_000)], [vec![head()], rest()].concat(),
            vec![head_back(), far_back(), Do::Beat(20_000)], [vec![head_back()], rest_back()].concat()),
    ];
    for (name, first, second, back, back_again) in cases {
        let dir = tmpdir(&format!("moving-{name}"));
        let (out, stats) = (dir.join("out"), dir.join("stats"));
        let args = ["--out", out.to_str().unwrap(), "--stats-file", stats.to_str().unwrap()];
        let (old, _a) = serve_script(vec![vec![hello(77, 100), rec(101, b"a"), rec(102, b"b"), Do::Beat(20_000)], back, back_again]);
        let (new, _b) = serve_script(vec![first, second]);
        run_at(&dir, old, &args);
        run_at(&dir, new, &args);
        let err = text(&run_at(&dir, new, &args).stderr);
        let all: Vec<Vec<u8>> = records(&read_tree(&out.join("frames"))).into_iter().map(|r| r.3).collect();
        assert_eq!(all, [b"a", b"b", b"c"], "{name}: {err}");
        assert_eq!(ndjson(&stats).last().unwrap()["missing"], 0, "{name}: {err}");
        // (the first move was ten minutes ago)
        let known = std::fs::OpenOptions::new().write(true).open(out.join(".firstlight.server")).unwrap();
        known.set_modified(std::time::SystemTime::now() - Duration::from_secs(600)).unwrap();
        run_at(&dir, old, &args);
        let err = text(&run_at(&dir, old, &args).stderr);
        let all: Vec<Vec<u8>> = records(&read_tree(&out.join("frames"))).into_iter().map(|r| r.3).collect();
        assert_eq!(all, [b"a", b"b", b"c", b"d"], "{name}, and back: {err}");
        assert_eq!(ndjson(&stats).last().unwrap()["missing"], 0, "{name}, and back: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// More records on disk than are remembered in normal service: another server
/// under the same folder sends them all again, and none is written twice.
#[test]
fn a_large_folder_moved_to_another_server_is_written_once() {
    const N: u64 = 450_000;
    let dir = tmpdir("movedbig");
    let out = dir.join("out");
    let args = ["--out", out.to_str().unwrap(), "--assets", "0", "--per-action", "--verify", "off"];
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64;
    let rec = |seq: u64| {
        let mut f = tx(0, seq, 0, b"x");
        f[16..24].copy_from_slice(&now.to_le_bytes());
        f[32..40].copy_from_slice(&seq.to_le_bytes());
        f
    };
    let (old, _a) = serve_script(vec![vec![hello(77, 0), Do::Send(rec(1)), Do::Beat(20_000)]]);
    run_at(&dir, old, &args);
    // the rest of the old server's records, and a checkpoint behind them
    let all: Vec<u8> = (1..=N).flat_map(rec).collect();
    let state = std::fs::read_to_string(out.join(".firstlight.state")).unwrap();
    let f: Vec<&str> = state.split_whitespace().collect();
    assert_eq!(f[..2], ["77", "1"], "{state}");
    std::fs::write(out.join("frames").join(f[2]), &all).unwrap();
    std::fs::write(out.join(".firstlight.state"), format!("77 {N} {} {}\n", f[2], all.len())).unwrap();
    let again: Vec<u8> = (1..=N + 1).flat_map(rec).collect();
    let (new, _b) = serve_script(vec![vec![hello(500, 0), Do::Send(again), Do::Beat(60_000)]]);
    let o = run_at(&dir, new, &[&args[..], &["--max-secs", "25"]].concat());
    let err = text(&o.stderr);
    let state = std::fs::read_to_string(out.join(".firstlight.state")).unwrap();
    assert!(state.starts_with(&format!("500 {} ", N + 1)), "all of it was read: {state} {err}");
    let len = records(&read_tree(&out.join("frames"))).len() as u64;
    assert_eq!(len, N + 1, "written twice: {}", len.saturating_sub(N + 1));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_unix_socket_never_takes_what_is_not_its_own() {
    use std::os::unix::net::{UnixListener, UnixStream};
    let dir = tmpdir("sock");
    let (port, _auth) = serve_script(vec![vec![hello(77, 100), Do::Send(real(101, b"a")), Do::Beat(20_000)]]);
    let file = dir.join("notes.txt");
    std::fs::write(&file, "mine").unwrap();
    let o = run_at(&dir, port, &["--unix", file.to_str().unwrap()]);
    assert_eq!((o.status.code(), std::fs::read_to_string(&file).unwrap().as_str()), (Some(2), "mine"));
    assert!(text(&o.stderr).contains("is not a socket"));
    let sock = dir.join("s");
    let l = UnixListener::bind(&sock).unwrap();
    let o = run_at(&dir, port, &["--unix", sock.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o.stderr));
    assert!(UnixStream::connect(&sock).is_ok(), "the other program still has it");
    // what a killed client left behind is reused
    drop(l);
    assert_eq!(run_at(&dir, port, &["--unix", sock.to_str().unwrap()]).status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Reading back what is on disk can take a while: the start line comes first.
#[test]
fn the_start_line_comes_before_the_read_back() {
    let dir = tmpdir("first");
    let (port, _auth) = serve_script(vec![vec![hello(77, 100), Do::Send(real(101, b"a")), Do::Beat(20_000)]]);
    let out = dir.join("out");
    let args = ["--out", out.to_str().unwrap()];
    run_at(&dir, port, &args);
    let state = std::fs::read_to_string(out.join(".firstlight.state")).unwrap();
    let file = out.join("frames").join(state.split(' ').nth(2).unwrap());
    std::fs::OpenOptions::new().append(true).open(&file).unwrap().write_all(b"rest").unwrap();
    let err = text(&run_at(&dir, port, &args).stderr);
    let at = |what: &str| err.lines().position(|l| l.contains(what)).unwrap_or_else(|| panic!("no {what:?}: {err}"));
    assert!(at("starting; server") < at("recovered: cut 4 bytes"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_python_reader_explains_what_it_cannot_read() {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/python/read_stream.py");
    if Command::new("python3").arg("-c").arg("pass").status().map(|s| !s.success()).unwrap_or(true) {
        eprintln!("skipped: no python3");
        return;
    }
    let dir = tmpdir("pyerr");
    let file = dir.join("14");
    let whole = [real(101, b"a"), real(102, b"b")].concat();
    let read = |format: &str, bytes: &[u8]| {
        std::fs::write(&file, bytes).unwrap();
        let o = Command::new("python3").arg("-I").arg(&script).args(["--format", format]).arg(&file).output().unwrap();
        (o.status.code(), text(&o.stdout), text(&o.stderr))
    };
    let (code, out, err) = read("frames", &whole[..whole.len() - 1]);
    assert!(code == Some(0) && out.lines().count() == 1 && err.contains("incomplete") && !err.contains("Traceback"), "{code:?} {out} {err}");
    // binary frames, and a line that is cut short
    let odd = [&b"\xd6\x00\x00\x00"[..], &whole].concat();
    let (code, _, err) = read("json", &odd);
    assert!(code == Some(1) && err.contains("--format frames") && !err.contains("Traceback"), "{code:?} {err}");
    let line = br#"{"t":"gap","from":1,"to":2,"reason":"ring"}"#;
    let (code, out, err) = read("json", &[&line[..], b"\n", &line[..20]].concat());
    assert!(code == Some(0) && out.lines().count() == 1 && err.contains("incomplete") && !err.contains("Traceback"), "{code:?} {out} {err}");
    let (code, _, err) = read("frames", &[&line[..], b"\n"].concat());
    assert!(code == Some(1) && err.contains("--format json") && !err.contains("Traceback"), "{code:?} {err}");
    let _ = std::fs::remove_dir_all(&dir);
}
