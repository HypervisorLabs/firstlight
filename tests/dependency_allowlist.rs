//! Supply-chain guard: the client's direct dependencies are a short, reviewed
//! list (Cargo.toml says why each is there), none comes from a path or a git
//! repository, and every package in Cargo.lock is from crates.io. Adding a
//! dependency means updating this list on purpose.

use std::path::Path;

const CRATE: &str = env!("CARGO_MANIFEST_DIR");

const ALLOWED: &[&str] = &["rustls", "ring", "serde_json", "lz4_flex", "tiny-keccak", "secp256k1", "webpki-roots"];

fn manifest() -> String {
    std::fs::read_to_string(Path::new(CRATE).join("Cargo.toml")).unwrap()
}

#[test]
fn direct_dependencies_are_the_reviewed_list() {
    let toml = manifest();
    let mut in_deps = false;
    let mut found = Vec::new();
    for line in toml.lines() {
        let l = line.trim();
        if l.starts_with('[') {
            in_deps = l == "[dependencies]";
            continue;
        }
        if in_deps && !l.is_empty() && !l.starts_with('#') {
            let name = l.split(['=', ' ']).next().unwrap().trim().to_string();
            assert!(ALLOWED.contains(&name.as_str()), "dependency {name:?} is not in the reviewed list (tests/dependency_allowlist.rs)");
            found.push(name);
        }
    }
    found.sort();
    let mut want: Vec<String> = ALLOWED.iter().map(|s| s.to_string()).collect();
    want.sort();
    assert_eq!(found, want);
    assert!(!toml.contains("path =") && !toml.contains("git ="), "no path or git dependencies");
    assert!(!toml.contains("[build-dependencies]") && !Path::new(CRATE).join("build.rs").exists(), "no build script");
}

#[test]
fn every_locked_package_is_from_crates_io() {
    let lock = std::fs::read_to_string(Path::new(CRATE).join("Cargo.lock")).expect("Cargo.lock is committed");
    for src in lock.lines().filter(|l| l.starts_with("source = ")) {
        assert_eq!(src, "source = \"registry+https://github.com/rust-lang/crates.io-index\"", "non crates.io source in Cargo.lock");
    }
}
