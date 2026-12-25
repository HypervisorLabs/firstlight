//! `firstlight::stream` against an in-process TLS server: every record reaches
//! the function, a false ends the call, and an error comes back as one.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use firstlight::{Event, Verify};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};

fn fixture(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name).display().to_string()
}

fn frame(kind: u8, rest: &[u8]) -> Vec<u8> {
    [&((1 + rest.len()) as u32).to_le_bytes()[..], &[kind], rest].concat()
}

/// A record's first 64 bytes after its kind: flags, a number, seq, times, hash.
fn head(flags: u8, n: u16, seq: u64) -> Vec<u8> {
    [&[flags][..], &n.to_le_bytes(), &seq.to_le_bytes(), &7u64.to_le_bytes(), &8u64.to_le_bytes(), &[seq as u8; 32]].concat()
}

fn bundle(seq: u64) -> Vec<u8> {
    frame(1, &[&head(0, 3, seq)[..], b"bundle ", &[seq as u8; 9]].concat())
}

/// An action whose r is no point's: its check says bad_signature.
fn action(seq: u64, idx: u16, last: bool) -> Vec<u8> {
    let fields = [&3u16.to_le_bytes()[..], &[0, 27], &0u32.to_le_bytes(), &5u64.to_le_bytes(), &[0; 8], &[0; 20], &[0xff; 32], &[1; 32]].concat();
    frame(4, &[&head(0x10 | if last { 8 } else { 0 }, idx, seq)[..], &fields, b"\x81\xa4type\xa4noop"].concat())
}

fn control(j: serde_json::Value) -> Vec<u8> {
    frame(2, &[&[0, 0, 0][..], j.to_string().as_bytes()].concat())
}

/// Serves one client `frames`, then stays silent until it is gone.
fn serve(frames: Vec<Vec<u8>>) -> (Vec<String>, PathBuf) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions().unwrap().with_no_client_auth()
        .with_single_cert(vec![CertificateDer::from_pem_file(fixture("server.pem")).unwrap()], PrivateKeyDer::from_pem_file(fixture("server.key")).unwrap()).unwrap();
    std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let mut s = rustls::StreamOwned::new(rustls::ServerConnection::new(Arc::new(cfg)).unwrap(), s);
        let mut b = vec![0; 4096];
        let n = s.read(&mut b).unwrap();
        let a: serde_json::Value = serde_json::from_slice(&b[..n]).unwrap();
        s.write_all(&control(serde_json::json!({"t": "hello", "v": a["v"], "format": "mpx1", "label": "t", "epoch": 1, "head": 9, "upstream": 1, "filter": a["filter"]}))).unwrap();
        s.write_all(&frames.concat()).unwrap();
        let _ = s.read(&mut b);
    });
    let key = std::env::temp_dir().join(format!("firstlight-lib-{}-{port}", std::process::id()));
    std::fs::write(&key, "k\n").unwrap();
    let args = ["--server", &format!("localhost:{port}"), "--ca-file", &fixture("ca.pem"), "--key-file", key.to_str().unwrap()].map(str::to_string).to_vec();
    (args, key)
}

#[test]
fn whole_bundles_and_control_messages_reach_the_function_until_it_says_stop() {
    let gap = control(serde_json::json!({"t": "gap", "from": 11, "to": 12, "reason": "test"}));
    let (args, key) = serve(vec![bundle(10), gap, bundle(13), bundle(14), bundle(15)]);
    let mut got = Vec::new();
    let r = firstlight::stream(&args, |e| {
        got.push(match e {
            Event::Bundle { seq, hash, actions, rx_ns, tx_ns, recv_ns, path, data, .. } => {
                assert!((hash[0] as u64, actions, rx_ns, tx_ns, path) == (seq, 3, 7, 8, 1) && recv_ns > 1 << 60);
                assert_eq!(data, [b"bundle ", &[seq as u8; 9][..]].concat());
                seq
            }
            Event::Control(j) => serde_json::from_slice::<serde_json::Value>(j).unwrap()["from"].as_u64().unwrap() * 100,
            _ => panic!("no actions were asked for"),
        });
        got.len() < 4
    });
    assert_eq!((r, got), (Ok(()), vec![10, 1100, 13, 14]), "and not 15");
    let _ = std::fs::remove_file(key);
}

#[test]
fn actions_come_checked_or_with_their_check_behind_them() {
    let frames = || (10..30).flat_map(|s| (0..30).map(move |i| action(s, i, i == 29))).collect::<Vec<_>>();
    for (mode, before) in [("strict", Verify::BadSignature), ("off", Verify::Off), ("after", Verify::Pending)] {
        let (mut args, key) = serve(frames());
        args.extend(["--per-action", "--assets", "0", "--verify", mode].map(str::to_string));
        let (mut acts, mut checks) = (Vec::new(), Vec::new());
        let want: Vec<(u64, u16)> = (10..30).flat_map(|s| (0..30).map(move |i| (s, i))).collect();
        let r = firstlight::stream(&args, |e| {
            match e {
                Event::Action { act, verify, .. } => {
                    assert_eq!((verify, act.kind_name(), act.last()), (before, "order", act.index == 29));
                    assert_eq!(firstlight::msgpack_to_json(act.action).unwrap()["type"], "noop");
                    acts.push((act.seq, act.index));
                }
                Event::Check { act, verify, .. } => {
                    assert!(verify == Verify::BadSignature && acts.contains(&(act.seq, act.index)));
                    checks.push((act.seq, act.index));
                }
                _ => panic!("neither bundles nor control messages were sent"),
            }
            acts.len() < want.len() || mode == "after" && checks.len() < want.len()
        });
        assert_eq!((r, &acts), (Ok(()), &want), "{mode}");
        checks.sort();
        assert_eq!(checks.len(), if mode == "after" { want.len() } else { 0 });
        assert!(checks.is_empty() || checks == want);
        let _ = std::fs::remove_file(key);
    }
}

/// From both ways of reading: on the calling thread, and with threads of its own.
#[test]
fn another_client_taking_over_is_an_error_and_no_exit() {
    for more in [&[][..], &["--per-action", "--assets", "0"]] {
        let (mut args, key) = serve(vec![control(serde_json::json!({"t": "bye", "reason": "replaced"}))]);
        args.extend(more.iter().map(|s| s.to_string()));
        assert_eq!(firstlight::stream(&args, |_| true).unwrap_err().status, 3);
        let _ = std::fs::remove_file(key);
    }
}

/// `--max-secs` ends a stream that never pauses.
#[test]
fn a_time_limit_holds_while_records_keep_coming() {
    let (mut args, key) = serve((10..20_010).map(|s| action(s, 0, true)).collect());
    args.extend(["--per-action", "--assets", "0", "--verify", "off", "--server2", "127.0.0.1:9", "--max-secs", "1"].map(str::to_string));
    let t = std::time::Instant::now();
    let r = firstlight::stream(&args, |_| { std::thread::sleep(std::time::Duration::from_micros(500)); true });
    assert_eq!(r, Ok(()));
    assert!(t.elapsed().as_secs() < 6, "{:?}", t.elapsed());
    let _ = std::fs::remove_file(key);
}

#[test]
fn a_mistake_comes_back_as_an_error_and_a_panic_stays_one() {
    let e = firstlight::stream(&["--server", "localhost"], |_| true).unwrap_err();
    assert_eq!(e.status, 2, "{e}");
    let (mut args, key) = serve(vec![bundle(10)]);
    args.push("--stdout".into());
    assert!(firstlight::stream(&args, |_| true).unwrap_err().why.contains("--stdout"));
    args.pop();
    let r = std::panic::catch_unwind(|| firstlight::stream(&args, |_| panic!("of the caller")));
    assert!(r.unwrap_err().downcast_ref::<&str>() == Some(&"of the caller"));
    let _ = std::fs::remove_file(key);
}

/// After a false the function is not called again, in no mode and whichever
/// event it was said to.
#[test]
fn a_false_is_the_last_call() {
    for (mode, threads, at_check) in [("async", "4", false), ("strict", "4", false), ("off", "", false), ("after", "1", false), ("after", "1", true), ("after", "4", true)] {
        for stop_at in [1, 5, 42, 1500] {
            let (mut args, key) = serve((10..60).flat_map(|s| (0..60).map(move |i| action(s, i, i == 59))).collect());
            args.extend(["--per-action", "--assets", "0", "--verify", mode].map(str::to_string));
            if !threads.is_empty() {
                args.extend(["--verify-threads", threads].map(str::to_string));
            }
            let (mut n, mut late, mut stopped) = (0, 0, false);
            let r = firstlight::stream(&args, |e| {
                late += stopped as u32;
                n += (matches!(e, Event::Check { .. }) == at_check) as u32;
                stopped |= n == stop_at;
                !stopped
            });
            assert_eq!((r, late, n), (Ok(()), 0, stop_at), "{mode} {threads} {at_check}");
            let _ = std::fs::remove_file(key);
        }
    }
}

/// A bundle whose last record does not come: its checks come all the same.
#[test]
fn an_open_bundle_does_not_keep_its_checks() {
    let (mut args, key) = serve((0..5).map(|i| action(10, i, false)).collect());
    args.extend(["--per-action", "--assets", "0", "--verify", "after", "--max-secs", "20"].map(str::to_string));
    let (t, mut checks) = (std::time::Instant::now(), 0);
    let r = firstlight::stream(&args, |e| {
        checks += matches!(e, Event::Check { .. }) as u32;
        checks < 5
    });
    assert_eq!((r, checks), (Ok(()), 5));
    assert!(t.elapsed().as_secs() < 10, "{:?}", t.elapsed());
    let _ = std::fs::remove_file(key);
}

#[test]
fn matching_actions_do_not_come_as_a_whole_bundle() {
    let (mut args, key) = serve(vec![]);
    args.extend(["--assets", "0", "--actions"].map(str::to_string));
    let e = firstlight::stream(&args, |_| true).unwrap_err();
    assert!(e.status == 2 && e.why.contains("--actions"), "{e}");
    let _ = std::fs::remove_file(key);
}
