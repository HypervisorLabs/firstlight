//! Actions of multi-signature accounts, and who signed them.
//!
//! The server names such an action's fields (`{type: "multiSig", signatureChainId,
//! signatures, payload: {multiSigUser, outerSigner, action}}`, as in the exchange's
//! API); every signature in it is checked here, by the rules of Hyperliquid's
//! published SDK (`hyperliquid/utils/signing.py`):
//!
//! * each of `signatures` covers `[multiSigUser, outerSigner, action]`, hashed and
//!   signed like any L1 action (`sign_multi_sig_l1_action_payload`);
//! * the record's own signature is the sender's (`outerSigner`) and covers the
//!   whole action without its `type`, those signatures included
//!   (`sign_multi_sig_action`).
//!
//! A signature that recovers gives an address, whatever was signed. The sender's
//! is the one address the action itself states, so it also proves that the bytes
//! hashed here are the bytes that were signed: unless it matches, the others
//! prove nothing and are not named. Whether the signers may act for the account, and whether they
//! are enough, only the exchange knows.

use crate::peraction::{connection_id, hex0x, keccak, key_text, l1_digest, recover, skip_value, take, Act, Verify};

/// With more signatures than this nothing is checked (an account has at most 10 signers).
const MAX_SIGNATURES: usize = 32;

/// Who signed an action of a multi-signature account (`Act::multi_sig`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MultiSig {
    /// the multi-signature account the action is for
    pub account: [u8; 20],
    /// who sent it, as the action states it
    pub outer_signer: [u8; 20],
    /// the sender's own signature: `Ok` only if it is `outer_signer`'s
    pub outer: Verify,
    /// the signatures in the action, in its order: `Ok` holds an address.
    /// A signature made for something else also gives one, but one nobody knows, and
    /// one signer can stand here twice: count only different addresses that you know
    /// as the account's signers (the stream does not carry them). `Unverifiable`
    /// where `outer` is not `Ok`: then an address would mean nothing
    pub signatures: Vec<Verify>,
}

impl MultiSig {
    /// All of it in one word: `Ok` (with the sender) only if the sender's
    /// signature is good and every other one gives an address, and there is at
    /// least one.
    pub fn verify(&self) -> Verify {
        let has = |v: Verify| self.outer == v || self.signatures.contains(&v);
        if matches!(self.outer, Verify::Off | Verify::Pending) {
            self.outer
        } else if has(Verify::BadSignature) {
            Verify::BadSignature
        } else if self.signatures.is_empty() || has(Verify::Missing) {
            Verify::Missing
        } else if has(Verify::Unverifiable) {
            Verify::Unverifiable
        } else {
            self.outer
        }
    }

    /// `multi_sig` of a JSON line.
    pub(crate) fn json(&self) -> serde_json::Value {
        let signatures: Vec<_> = self.signatures.iter().map(|v| serde_json::json!({"signer": v.signer().map(|x| hex0x(x)), "verify": v.name()})).collect();
        serde_json::json!({
            "account": hex0x(&self.account), "outer_signer": hex0x(&self.outer_signer),
            "outer_verify": self.outer.name(), "signatures": signatures,
        })
    }
}

/// The parts of the named action.
struct Parts<'a> {
    chain: u64,
    account: &'a [u8],
    outer_signer: &'a [u8],
    signatures: Vec<([u8; 32], [u8; 32], u8)>,
    action: &'a [u8],
    /// what follows the outer map's `type`
    after_type: &'a [u8],
    /// can be checked: the whole action is here (the server could name the inner
    /// one), with no more signatures than an account can have
    whole: bool,
}

/// The next key, which must be `want`.
fn key(r: &mut &[u8], want: &str) -> Option<()> {
    (key_text(r, 0)? == want).then_some(())
}

fn marker(r: &mut &[u8], want: u8) -> Option<()> {
    (*take(r, 1)?.first()? == want).then_some(())
}

/// One value's bytes.
fn value<'a>(r: &mut &'a [u8]) -> Option<&'a [u8]> {
    let all = *r;
    skip_value(r, 1)?;
    all.get(..all.len() - r.len())
}

/// A string value's text.
fn text<'a>(r: &mut &'a [u8]) -> Option<&'a [u8]> {
    let v = value(r)?;
    match *v.first()? {
        0xa0..=0xbf => v.get(1..),
        0xd9 => v.get(2..),
        _ => None,
    }
}

/// `0x` and up to 64 hex digits (a dropped leading zero is allowed) as 32 bytes.
fn word(t: &[u8]) -> Option<[u8; 32]> {
    let t = t.strip_prefix(b"0x")?;
    if t.is_empty() || t.len() > 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, c) in t.iter().rev().enumerate() {
        out[31 - i / 2] |= ((*c as char).to_digit(16)? as u8) << (4 * (i % 2));
    }
    Some(out)
}

fn address(t: &[u8]) -> Option<[u8; 20]> {
    if t.len() != 42 {
        return None;
    }
    word(t)?[12..].try_into().ok()
}

fn parts(b: &[u8]) -> Option<Parts<'_>> {
    let r = &mut &b[..];
    // a fifth field: what the server could not name
    let n = *take(r, 1)?.first()?;
    if !matches!(n, 0x84 | 0x85) {
        return None;
    }
    key(r, "type")?;
    if text(r)? != b"multiSig" {
        return None;
    }
    let after_type = *r;
    key(r, "signatureChainId")?;
    let chain = word(text(r)?)?;
    key(r, "signatures")?;
    let count = match *take(r, 1)?.first()? {
        c @ 0x90..=0x9f => (c & 15) as usize,
        0xdc => u16::from_be_bytes(take(r, 2)?.try_into().ok()?) as usize,
        _ => return None,
    };
    let mut signatures = Vec::with_capacity(count.min(MAX_SIGNATURES));
    for _ in 0..count {
        marker(r, 0x83)?;
        key(r, "r")?;
        let x = word(text(r)?)?;
        key(r, "s")?;
        let s = word(text(r)?)?;
        key(r, "v")?;
        // 0, 1, 27 or 28; anything else recovers nothing
        let v = match value(r)? {
            [v @ 0..=0x7f] => *v,
            _ => u8::MAX,
        };
        signatures.push((x, s, v));
    }
    key(r, "payload")?;
    marker(r, 0x83)?;
    key(r, "multiSigUser")?;
    let account = text(r)?;
    key(r, "outerSigner")?;
    let outer_signer = text(r)?;
    key(r, "action")?;
    let action = value(r)?;
    if n == 0x85 {
        key(r, "undecoded")?;
        value(r)?;
    }
    (r.is_empty() && chain[..24] == [0; 24]).then_some(Parts {
        chain: u64::from_be_bytes(chain[24..].try_into().ok()?),
        account,
        outer_signer,
        signatures,
        action,
        after_type,
        whole: n == 0x84 && count <= MAX_SIGNATURES,
    })
}

/// An action its own wallet type signs field by field, as typed data
/// (transfers, `approveAgent`, ...): it carries its own `signatureChainId`.
fn typed_data(action: &[u8]) -> Option<bool> {
    let r = &mut &action[..];
    let n = match *take(r, 1)?.first()? {
        c @ 0x80..=0x8f => (c & 15) as usize,
        0xde => u16::from_be_bytes(take(r, 2)?.try_into().ok()?) as usize,
        _ => return None,
    };
    for _ in 0..n {
        if key_text(r, 0)? == "signatureChainId" {
            return Some(true);
        }
        skip_value(r, 1)?;
    }
    Some(false)
}

fn address_text(out: &mut Vec<u8>, t: &[u8]) {
    // 42 characters (`address`)
    out.extend_from_slice(&[0xd9, t.len() as u8]);
    out.extend_from_slice(t);
}

/// What the sender signs: EIP-712 `HyperliquidTransaction:SendMultiSig`.
fn outer_digest(chain: u64, action_hash: &[u8; 32], nonce: u64) -> [u8; 32] {
    let word = |x: u64| {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&x.to_be_bytes());
        w
    };
    let domain = keccak(&[
        &keccak(&[b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"]),
        &keccak(&[b"HyperliquidSignTransaction"]),
        &keccak(&[b"1"]),
        &word(chain),
        &[0u8; 32],
    ]);
    let message = keccak(&[
        &keccak(&[b"HyperliquidTransaction:SendMultiSig(string hyperliquidChain,bytes32 multiSigActionHash,uint64 nonce)"]),
        &keccak(&[b"Mainnet"]),
        action_hash,
        &word(nonce),
    ]);
    keccak(&[b"\x19\x01", &domain, &message])
}

/// The result for one record: its signer, or all of a multi-signature
/// account's signatures in one word, and those.
pub(crate) fn verify(a: &Act<'_>) -> (Verify, Option<MultiSig>) {
    if a.server.is_none() {
        return (crate::peraction::verify(a), None);
    }
    let m = read(a, None);
    (m.as_ref().map_or(Verify::Unverifiable, MultiSig::verify), m)
}

/// `None`: not a multi-signature account's action, or not in a form known here.
/// `unchecked`: who it names, with this in place of every result (`Off`,
/// `Pending`); what cannot be checked says so at once, unless checks are off.
pub(crate) fn read(a: &Act<'_>, unchecked: Option<Verify>) -> Option<MultiSig> {
    a.server?;
    let p = parts(a.action)?;
    let (account, outer_signer) = (address(p.account)?, address(p.outer_signer)?);
    let all = |v: Verify| MultiSig { account, outer_signer, outer: v, signatures: vec![v; p.signatures.len()] };
    if !p.whole && unchecked != Some(Verify::Off) {
        return Some(all(Verify::Unverifiable));
    }
    if let Some(v) = unchecked {
        return Some(all(v));
    }
    let signer = |digest: Option<&[u8; 32]>, r: &[u8; 32], s: &[u8; 32], v: u8| {
        if *r == [0; 32] && *s == [0; 32] {
            return Verify::Missing;
        }
        digest.map_or(Verify::Unverifiable, |d| recover(d, r, s, v).map_or(Verify::BadSignature, Verify::Ok))
    };
    let hash = |b: &[u8]| connection_id(b, a.nonce, a.vault, a.expires_after);
    let mut b = Vec::with_capacity(96 + p.after_type.len());
    b.push(0x83);
    b.extend_from_slice(p.after_type);
    let outer = match signer(Some(&outer_digest(p.chain, &hash(&b), a.nonce)), a.r, a.s, a.v) {
        Verify::Ok(x) if x != outer_signer => Verify::BadSignature,
        v => v,
    };
    // without the sender's good signature a recovered address means nothing
    let digest = if typed_data(p.action)? || !matches!(outer, Verify::Ok(_)) {
        None
    } else {
        b.clear();
        b.push(0x93);
        address_text(&mut b, p.account);
        address_text(&mut b, p.outer_signer);
        b.extend_from_slice(p.action);
        Some(l1_digest(&hash(&b)))
    };
    let signatures = p.signatures.iter().map(|(r, s, v)| signer(digest.as_ref(), r, s, *v)).collect();
    Some(MultiSig { account, outer_signer, outer, signatures })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::peraction::{check_record_into, json_line, json_line_into, msgpack_record, msgpack_to_json, tests::act_frame, F_LAST};

    fn unhex(s: &str) -> Vec<u8> {
        let s = s.strip_prefix("0x").unwrap_or(s);
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// An action as Hyperliquid's own SDK made and signed it (`fixtures/README.md`).
    pub struct Made {
        pub j: serde_json::Value,
        pub action: Vec<u8>,
        pub r: [u8; 32],
        pub s: [u8; 32],
    }

    pub fn made(i: usize) -> Made {
        let line = include_str!("../tests/fixtures/multi_sig_sdk.jsonl").lines().nth(i).unwrap();
        let j: serde_json::Value = serde_json::from_str(line).unwrap();
        let w = |k: &str| word(j["sig"][k].as_str().unwrap().as_bytes()).unwrap();
        Made { action: unhex(j["action"].as_str().unwrap()), r: w("r"), s: w("s"), j }
    }

    impl Made {
        fn address(&self, k: &str) -> [u8; 20] {
            address(self.j[k].as_str().unwrap().as_bytes()).unwrap()
        }

        fn signers(&self) -> Vec<Verify> {
            self.j["signers"].as_array().unwrap().iter().map(|x| Verify::Ok(address(x.as_str().unwrap().as_bytes()).unwrap())).collect()
        }

        /// As a server sends it; `said`: what it read and checked.
        pub fn frame(&self, said: [u8; 3], index: u16, seq: u64) -> Vec<u8> {
            let vault = self.j["vault"].as_str().map(|x| unhex(x).try_into().unwrap());
            let v = self.j["sig"]["v"].as_u64().unwrap() as u8;
            let mut b = [0u8; 44];
            b[..3].copy_from_slice(&said);
            b[4..24].fill(0xe1);
            b[24..].fill(0xe2);
            act_frame(0x80 | F_LAST, index, seq, [seq as u8; 32], self.j["nonce"].as_u64().unwrap(), vault, self.j["expires_after"].as_u64(), self.r, self.s, v, &[&b[..], &self.action].concat())
        }

        fn read(&self) -> MultiSig {
            Act::parse(&self.frame([1, 0, 0], 0, 1)).unwrap().multi_sig().unwrap()
        }

        /// The first place of `what` in the action.
        fn at(&self, what: &[u8]) -> usize {
            self.action.windows(what.len()).position(|w| w == what).unwrap()
        }

        /// As a server that cannot read the account's own action gives it.
        fn unread(mut self) -> Made {
            let at = self.at(b"\xa6action") + 7;
            self.action.truncate(at);
            self.action[0] += 1;
            self.action.extend_from_slice(b"\x81\xa4type\xa5other\xa9undecoded\xc4\x03\x01\x02\x03");
            self
        }
    }

    #[test]
    fn what_the_sdk_signed_names_its_signers() {
        for (i, all) in [(0, true), (1, true), (2, false)] {
            let x = made(i);
            let m = x.read();
            assert_eq!((m.account, m.outer_signer), (x.address("account"), x.address("outer_signer")), "{}", x.j["name"]);
            assert_eq!(m.outer, Verify::Ok(m.outer_signer));
            if all {
                assert_eq!((m.verify(), m.signatures), (m.outer, x.signers()));
            } else {
                // signed field by field: not checked, and it says so
                assert_eq!((m.verify(), m.signatures), (Verify::Unverifiable, vec![Verify::Unverifiable; 2]));
            }
        }
    }

    #[test]
    fn a_changed_byte_is_never_ok() {
        for i in 0..2 {
            // (from the chain id's text on: before it stand only fixed names)
            for at in made(i).at(b"0x66eee")..made(i).action.len() {
                let mut x = made(i);
                x.action[at] ^= 1;
                let f = x.frame([1, 0, 0], 0, 1);
                let a = Act::parse(&f).unwrap();
                let (v, m) = verify(&a);
                assert_eq!(v.signer(), None, "{i} {at}");
                assert!(m.is_none_or(|m| m.signatures.iter().all(|v| v.signer().is_none())), "{i} {at}: names nobody");
            }
            for at in 0..64 {
                let mut x = made(i);
                if at < 32 { x.r[at] ^= 1 } else { x.s[at - 32] ^= 1 }
                let m = x.read();
                assert_eq!((m.outer, m.verify()), (Verify::BadSignature, Verify::BadSignature), "{i} {at}");
                assert_eq!(m.signatures, [Verify::Unverifiable; 2], "an address would mean nothing");
            }
        }
    }

    #[test]
    fn another_sender_than_it_states_is_a_bad_signature() {
        // the sender's signature is good, but made by the first signer
        let mut x = made(1);
        let (stated, signer) = (x.j["outer_signer"].as_str().unwrap().to_string(), x.j["signers"][0].as_str().unwrap().to_string());
        assert_ne!(stated, signer);
        let at = x.at(stated.as_bytes());
        x.action[at..at + 42].copy_from_slice(signer.as_bytes());
        assert_eq!((x.read().outer, x.read().verify()), (Verify::BadSignature, Verify::BadSignature));
    }

    #[test]
    fn a_missing_signature_is_said() {
        let mut x = made(0);
        (x.r, x.s) = ([0; 32], [0; 32]);
        assert_eq!((x.read().outer, x.read().verify()), (Verify::Missing, Verify::Missing));
        assert_eq!(x.read().signatures, [Verify::Unverifiable; 2]);
        // a transfer's
        let mut x = made(2);
        for k in [b"\xa1r\xd9\x42", b"\xa1s\xd9\x42"] {
            let at = x.at(k) + 4;
            x.action[at + 2..at + 66].fill(b'0');
        }
        assert_eq!(x.read().signatures, [Verify::Missing, Verify::Unverifiable]);
        // none in the action
        let mut x = made(0);
        let (from, to) = (x.at(b"\xaasignatures") + 11, x.at(b"\xa7payload"));
        x.action.splice(from..to, [0x90]);
        assert_eq!((x.read().signatures.len(), x.read().outer), (0, Verify::BadSignature));
        let m = MultiSig { outer: Verify::Ok([1; 20]), ..x.read() };
        assert_eq!(m.verify(), Verify::Missing);
        // one of two is all zeros
        let m = MultiSig { signatures: vec![Verify::Ok([1; 20]), Verify::Missing], ..m };
        assert_eq!(m.verify(), Verify::Missing);
    }

    #[test]
    fn more_signatures_than_an_account_can_have_are_not_checked() {
        let mut x = made(0);
        let (from, to) = (x.at(b"\xaasignatures") + 11, x.at(b"\xa7payload"));
        let two = x.action[from + 1..to].to_vec();
        x.action.splice(from..to, [&[0xdc, 0, 34][..], &two.repeat(17)].concat());
        let m = x.read();
        assert_eq!((m.account, m.signatures.len(), m.verify()), (x.address("account"), 34, Verify::Unverifiable));
    }

    #[test]
    fn every_output_says_who_signed() {
        let x = made(1);
        let f = x.frame([1, 0, 0], 4, 9);
        let a = Act::parse(&f).unwrap();
        let (vf, ms) = verify(&a);
        let line = json_line(&a, &vf, ms.as_ref(), 5, None);
        let mut direct = Vec::new();
        json_line_into(&mut direct, &a, &vf, ms.as_ref(), 5, None);
        assert_eq!(direct, line);
        let j: serde_json::Value = serde_json::from_slice(&line).unwrap();
        let (s, all) = (&x.j["signers"], |v: &str| serde_json::json!([{"signer": x.j["signers"][0], "verify": v}, {"signer": x.j["signers"][1], "verify": v}]));
        assert_eq!(j["multi_sig"], serde_json::json!({"account": x.j["account"], "outer_signer": x.j["outer_signer"], "outer_verify": "ok", "signatures": all("ok")}));
        assert_ne!((&j["signer"], &x.j["outer_signer"]), (&s[0], &s[0]));
        assert_eq!((&j["signer"], j["verify"].as_str(), j["signed"].as_bool()), (&x.j["outer_signer"], Some("ok"), Some(false)));
        assert_eq!(j["action"]["payload"]["action"], serde_json::json!({"type": "cancel", "cancels": [{"a": 0, "o": 123456789012u64}]}));
        assert!(j.get("action_hex").is_none() && j.get("server").is_none());
        let m = msgpack_to_json(&msgpack_record(&a, &vf, ms.as_ref(), 5, None)[4..]).unwrap();
        assert_eq!((&m["multi_sig"], &m["signer"], &m["verify"], &m["action"]), (&j["multi_sig"], &j["signer"], &j["verify"], &serde_json::json!(hex0x(a.action))));
        for json in [true, false] {
            let mut out = Vec::new();
            check_record_into(&mut out, &a, &vf, ms.as_ref(), None, json);
            let c = if json { serde_json::from_slice(&out).unwrap() } else { msgpack_to_json(&out[4..]).unwrap() };
            assert_eq!((&c["multi_sig"], &c["signer"], c["idx"].as_u64(), c["seq"].as_u64()), (&j["multi_sig"], &j["signer"], Some(4), Some(9)));
        }
        // with checks off it names who, and says it did not look
        let ms = read(&a, Some(Verify::Off));
        let j: serde_json::Value = serde_json::from_slice(&json_line(&a, &Verify::Off, ms.as_ref(), 5, None)).unwrap();
        assert_eq!((&j["multi_sig"]["account"], j["multi_sig"]["outer_verify"].as_str(), &j["multi_sig"]["signatures"][1]), (&x.j["account"], Some("off"), &serde_json::json!({"signer": null, "verify": "off"})));
    }

    #[test]
    fn an_action_the_server_could_not_read_says_so() {
        let f = made(0).unread().frame([2, 0, 0], 0, 1);
        let a = Act::parse(&f).unwrap();
        for unchecked in [None, Some(Verify::Pending)] {
            let m = read(&a, unchecked).unwrap();
            assert_eq!((m.account, m.verify(), m.outer, m.signatures), ([0xab; 20], Verify::Unverifiable, Verify::Unverifiable, vec![Verify::Unverifiable; 2]));
        }
        let (vf, ms) = verify(&a);
        let j: serde_json::Value = serde_json::from_slice(&json_line(&a, &vf, ms.as_ref(), 5, None)).unwrap();
        assert_eq!((j["verify"].as_str(), j["signer"].is_null(), j["action"]["undecoded"].as_str()), (Some("unverifiable"), true, Some("0x010203")));
    }

    #[test]
    fn what_the_server_says_of_other_actions_is_passed_on_as_its_word() {
        for (said, want) in [
            ([1, 1, 3], serde_json::json!({"check": "ok", "signer": format!("0x{}", "e1".repeat(20)), "account": format!("0x{}", "e2".repeat(20))})),
            ([1, 2, 0], serde_json::json!({"check": "bad_signature", "signer": null, "account": null})),
        ] {
            let mut x = made(0);
            x.action = b"\x81\xa4type\xa4noop".to_vec();
            let f = x.frame(said, 0, 1);
            let a = Act::parse(&f).unwrap();
            let (vf, ms) = verify(&a);
            assert_eq!((vf, &ms), (Verify::Unverifiable, &None), "never checked here");
            let j: serde_json::Value = serde_json::from_slice(&json_line(&a, &vf, None, 5, None)).unwrap();
            assert_eq!((&j["server"], &j["action"], &j["signer"]), (&want, &serde_json::json!({"type": "noop"}), &serde_json::Value::Null));
            let m = msgpack_to_json(&msgpack_record(&a, &vf, None, 5, None)[4..]).unwrap();
            assert_eq!(m["server"], want);
        }
        // what it could not read stays raw bytes, whatever they look like
        let mut x = made(0);
        x.action = b"\x81\xa4type\xa4noop".to_vec();
        let f = x.frame([2, 0, 0], 0, 1);
        let j: serde_json::Value = serde_json::from_slice(&json_line(&Act::parse(&f).unwrap(), &Verify::Unverifiable, None, 5, None)).unwrap();
        assert_eq!((j["action"].is_null(), j["action_hex"].as_str()), (true, Some("0x81a474797065a46e6f6f70")));
        // a record too short for it
        let f = act_frame(0x80, 0, 1, [1; 32], 1, None, None, [1; 32], [1; 32], 27, &[0; 43]);
        assert!(Act::parse(&f).is_none());
    }

    #[test]
    fn any_cut_or_changed_action_is_refused_without_a_panic() {
        let x = made(0);
        for n in 0..x.action.len() {
            assert!(parts(&x.action[..n]).is_none(), "{n}");
        }
        for at in 0..x.action.len() {
            for v in [0, 0x90, 0xc1, 0xdb, 0xdf, 0xff] {
                let mut x = made(0);
                x.action[at] = v;
                let f = x.frame([1, 0, 0], 0, 1);
                assert!(verify(&Act::parse(&f).unwrap()).0.signer().is_none() || x.action == made(0).action);
            }
        }
    }
}
