//! Per-action records (filter mode "per_action", `--per-action`):
//! the ACT record layout, client-side signer verification, and the JSON /
//! msgpack output of one record.
//!
//! An ACT record carries ONE signed action in the exact bytes its signer
//! signed, plus the nonce, vault, expiresAfter and signature. Verifying it is
//! the public Hyperliquid L1 signing scheme, which every SDK implements: `connectionId =
//! keccak256(action ‖ nonce u64 BE ‖ (0x00 | 0x01 ‖ vault) [‖ 0x00 ‖
//! expiresAfter u64 BE])`, the EIP-712 phantom-agent struct ("Agent", source
//! "a", domain "Exchange" / "1" / chain 1337 / zero contract), then
//! secp256k1 public-key recovery. The action bytes are plain msgpack, so
//! `--format json` turns them into JSON with a generic msgpack reader.
//!
//! **What a recovered address means.** It is the key that signed the
//! action, usually an API (agent) wallet rather than the account. The
//! signature binds it to exactly these action bytes: a changed byte gives a
//! different, random address. Compare it with the signers you expect (your
//! own agents, or the account's approved agents).

use std::sync::OnceLock;

use crate::multisig::{self, MultiSig};

use tiny_keccak::{Hasher, Keccak};

pub const T_ACT: u8 = 0x04;
/// bytes before the action, length field included
pub const ACT_HDR: usize = 172;
pub const F_INLINE: u8 = 0x01;
pub const F_LAST: u8 = 0x08;
pub const F_SIGNED: u8 = 0x10;
const F_VAULT: u8 = 0x20;
const F_EXPIRES: u8 = 0x40;
/// The server named the action's fields: `SERVER_BLOCK` bytes about it, then the
/// action in that form. Only in sessions that asked for it (`"decoded"`), and
/// only where the signed bytes are not the API's form of the action.
const F_SERVER: u8 = 0x80;
const SERVER_BLOCK: usize = 44;
const NO_ASSET: u32 = u32::MAX;

/// The server's action kinds, by the index an ACT record carries.
pub const KINDS: &[&str] = &[
    "order", "cancel", "cancelByCloid", "modify", "batchModify", "twapOrder", "twapCancel", "scheduleCancel",
    "updateLeverage", "updateIsolatedMargin", "topUpIsolatedOnlyMargin", "noop", "evmRawTx", "other",
];

/// One ACT record, borrowed from its frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Act<'a> {
    pub flags: u8,
    pub index: u16,
    pub seq: u64,
    pub rx_ns: u64,
    pub tx_ns: u64,
    pub hash: [u8; 32],
    pub total: u16,
    pub kind: u8,
    pub v: u8,
    pub asset: Option<u32>,
    pub nonce: u64,
    pub expires_after: Option<u64>,
    pub vault: Option<&'a [u8; 20]>,
    pub r: &'a [u8; 32],
    pub s: &'a [u8; 32],
    /// the exact signed bytes; where `server` is set, the action with its
    /// fields named by the server (msgpack, in the form of the exchange's API)
    /// if it could (`Server::decoded`)
    pub action: &'a [u8],
    /// what the server said about an action it had to name
    pub server: Option<Server<'a>>,
}

/// The server's word about an action whose signed bytes this client cannot read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Server<'a> {
    /// false: the server could not read all of it either. `action` is then raw
    /// bytes; where there is a `multi_sig`, its fields, with the raw bytes of the
    /// account's own action in `undecoded`
    pub decoded: bool,
    /// the server's own check of the signature: `none`, `ok`, `bad_signature` or
    /// `unverifiable`
    pub check: &'static str,
    pub signer: Option<&'a [u8; 20]>,
    pub account: Option<&'a [u8; 20]>,
}

impl<'a> Server<'a> {
    fn parse(b: &'a [u8; SERVER_BLOCK]) -> Server<'a> {
        let address = |bit: u8, at: usize| -> Option<&'a [u8; 20]> { if b[2] & bit != 0 { b[at..at + 20].try_into().ok() } else { None } };
        Server {
            decoded: b[0] == 1,
            check: match b[1] {
                0 => "none",
                1 => "ok",
                2 => "bad_signature",
                _ => "unverifiable",
            },
            signer: address(1, 4),
            account: address(2, 24),
        }
    }
}

fn le64(f: &[u8], o: usize) -> u64 {
    let mut x = [0u8; 8];
    x.copy_from_slice(&f[o..o + 8]);
    u64::from_le_bytes(x)
}

impl<'a> Act<'a> {
    /// Parse one whole ACT frame (`[u32 LE len][0x04]...`).
    pub(crate) fn parse(f: &'a [u8]) -> Option<Act<'a>> {
        if f.len() < ACT_HDR || f[4] != T_ACT || u32::from_le_bytes([f[0], f[1], f[2], f[3]]) as usize + 4 != f.len() {
            return None;
        }
        let fl = f[5];
        let asset = u32::from_le_bytes([f[68], f[69], f[70], f[71]]);
        let (server, action) = if fl & F_SERVER == 0 {
            (None, &f[ACT_HDR..])
        } else {
            let (b, action) = f[ACT_HDR..].split_first_chunk::<SERVER_BLOCK>()?;
            (Some(Server::parse(b)), action)
        };
        Some(Act {
            flags: fl,
            index: u16::from_le_bytes([f[6], f[7]]),
            seq: le64(f, 8),
            rx_ns: le64(f, 16),
            tx_ns: le64(f, 24),
            hash: f[32..64].try_into().ok()?,
            total: u16::from_le_bytes([f[64], f[65]]),
            kind: f[66],
            v: f[67],
            asset: (asset != NO_ASSET).then_some(asset),
            nonce: le64(f, 72),
            expires_after: (fl & F_EXPIRES != 0).then(|| le64(f, 80)),
            vault: if fl & F_VAULT != 0 { Some(f[88..108].try_into().ok()?) } else { None },
            r: f[108..140].try_into().ok()?,
            s: f[140..172].try_into().ok()?,
            action,
            server,
        })
    }

    pub fn signed(&self) -> bool {
        self.flags & F_SIGNED != 0
    }

    /// An action of a multi-signature account: for whom, and who signed it.
    /// `None` for every other action. Checks the signatures anew on each call.
    pub fn multi_sig(&self) -> Option<MultiSig> {
        multisig::read(self, None)
    }

    pub fn last(&self) -> bool {
        self.flags & F_LAST != 0
    }

    pub fn kind_name(&self) -> &'static str {
        KINDS.get(self.kind as usize).copied().unwrap_or("other")
    }
}

// ------------------------------------------------------------- verification

/// The result of checking one record's signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Verify {
    /// the signer's address
    Ok([u8; 20]),
    /// r/s/v do not recover a key over the digest
    BadSignature,
    /// the record does not carry the signed bytes: not verifiable from it
    Unverifiable,
    /// an action of a multi-signature account without a signature it needs
    Missing,
    /// `--verify off`
    Off,
    /// an ordinary action of a huge bundle, except with `--verify strict`
    NotChecked,
    /// `--verify after`: not checked yet, a check record follows
    Pending,
}

impl Verify {
    pub fn name(&self) -> &'static str {
        match self {
            Verify::Ok(_) => "ok",
            Verify::BadSignature => "bad_signature",
            Verify::Unverifiable => "unverifiable",
            Verify::Missing => "missing",
            Verify::Off => "off",
            Verify::NotChecked => "not_checked",
            Verify::Pending => "pending",
        }
    }

    pub fn signer(&self) -> Option<&[u8; 20]> {
        match self {
            Verify::Ok(a) => Some(a),
            _ => None,
        }
    }
}

pub fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Keccak::v256();
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}

struct Consts {
    domain_sep: [u8; 32],
    agent_typehash: [u8; 32],
    source_a: [u8; 32],
}

fn consts() -> &'static Consts {
    static C: OnceLock<Consts> = OnceLock::new();
    C.get_or_init(|| {
        let mut chain = [0u8; 32];
        // chain id 1337, domain "Exchange" / "1"
        chain[30..].copy_from_slice(&1337u16.to_be_bytes());
        let th = keccak(&[b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"]);
        Consts {
            domain_sep: keccak(&[&th, &keccak(&[b"Exchange"]), &keccak(&[b"1"]), &chain, &[0u8; 32]]),
            agent_typehash: keccak(&[b"Agent(string source,bytes32 connectionId)"]),
            source_a: keccak(&[b"a"]),
        }
    })
}

/// `connectionId` of a signed-form action.
pub fn connection_id(action: &[u8], nonce: u64, vault: Option<&[u8; 20]>, expires_after: Option<u64>) -> [u8; 32] {
    let mut h = Keccak::v256();
    h.update(action);
    h.update(&nonce.to_be_bytes());
    match vault {
        Some(v) => {
            h.update(&[1]);
            h.update(v);
        }
        None => h.update(&[0]),
    }
    if let Some(e) = expires_after {
        h.update(&[0]);
        h.update(&e.to_be_bytes());
    }
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}

/// The mainnet phantom-agent EIP-712 digest of a `connectionId`.
pub fn l1_digest(cid: &[u8; 32]) -> [u8; 32] {
    let c = consts();
    let sh = keccak(&[&c.agent_typehash, &c.source_a, cid]);
    keccak(&[b"\x19\x01", &c.domain_sep, &sh])
}

/// The address whose key produced (r, s, v) over `digest`; v 27/28 or 0/1.
/// libsecp256k1's recovery, which does not
/// require low s: high-s signatures, which the chain accepts, recover too.
pub fn recover(digest: &[u8; 32], r: &[u8; 32], s: &[u8; 32], v: u8) -> Option<[u8; 20]> {
    use secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
    let parity = match v {
        27 | 28 => v - 27,
        0 | 1 => v,
        _ => return None,
    };
    let mut rs = [0u8; 64];
    rs[..32].copy_from_slice(r);
    rs[32..].copy_from_slice(s);
    let id = RecoveryId::try_from(parity as i32).ok()?;
    // r or s zero or not below the group order: an error, as with k256
    let sig = RecoverableSignature::from_compact(&rs, id).ok()?;
    let pk = sig.recover_ecdsa(secp256k1::Message::from_digest(*digest)).ok()?;
    let pt = pk.serialize_uncompressed();
    let h = keccak(&[&pt[1..65]]);
    let mut a = [0u8; 20];
    a.copy_from_slice(&h[12..]);
    Some(a)
}

/// Verify one record's signer from the record alone.
pub fn verify(a: &Act<'_>) -> Verify {
    if !a.signed() {
        return Verify::Unverifiable;
    }
    let d = l1_digest(&connection_id(a.action, a.nonce, a.vault, a.expires_after));
    match recover(&d, a.r, a.s, a.v) {
        Some(x) => Verify::Ok(x),
        None => Verify::BadSignature,
    }
}

// ------------------------------------------------------------- msgpack -> JSON

pub(crate) fn hex0x(b: &[u8]) -> String {
    let mut v = Vec::with_capacity(2 + 2 * b.len());
    hex0x_into(&mut v, b);
    String::from_utf8(v).unwrap_or_default()
}

/// `0x` and lowercase hex, appended (a table, not a format! per byte)
fn hex0x_into(out: &mut Vec<u8>, b: &[u8]) {
    const H: &[u8; 16] = b"0123456789abcdef";
    out.reserve(2 + 2 * b.len());
    out.extend_from_slice(b"0x");
    for x in b {
        out.push(H[(x >> 4) as usize]);
        out.push(H[(x & 15) as usize]);
    }
}

/// A generic msgpack value as JSON: bin and ext as `0x` hex, non-string map
/// keys as their JSON text. `None` on malformed input, trailing bytes, or
/// nesting deeper than 64.
pub fn msgpack_to_json(b: &[u8]) -> Option<serde_json::Value> {
    let mut r = b;
    let v = read_value(&mut r, 0)?;
    r.is_empty().then_some(v)
}

pub(crate) fn take<'a>(r: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if r.len() < n {
        return None;
    }
    let (a, b) = r.split_at(n);
    *r = b;
    Some(a)
}

fn be(r: &mut &[u8], n: usize) -> Option<u64> {
    Some(take(r, n)?.iter().fold(0u64, |a, x| (a << 8) | *x as u64))
}

fn read_value(r: &mut &[u8], depth: usize) -> Option<serde_json::Value> {
    use serde_json::Value as J;
    if depth > 64 {
        return None;
    }
    let c = *take(r, 1)?.first()?;
    let str_of = |r: &mut &[u8], n: usize| -> Option<J> { Some(J::String(String::from_utf8_lossy(take(r, n)?).into_owned())) };
    let arr = |r: &mut &[u8], n: usize| -> Option<J> {
        // each element is at least one byte: a count past what is left is malformed
        if n > r.len() {
            return None;
        }
        (0..n).map(|_| read_value(r, depth + 1)).collect::<Option<Vec<_>>>().map(J::Array)
    };
    let map = |r: &mut &[u8], n: usize| -> Option<J> {
        if n > r.len() {
            return None;
        }
        let mut m = serde_json::Map::new();
        for _ in 0..n {
            // scalar keys only (a nested key's JSON text grows
            // exponentially with depth)
            let k = match read_value(r, depth + 1)? {
                J::String(s) => s,
                J::Array(_) | J::Object(_) => return None,
                other => other.to_string(),
            };
            let v = read_value(r, depth + 1)?;
            m.insert(k, v);
        }
        Some(J::Object(m))
    };
    Some(match c {
        0x00..=0x7f => J::from(c),
        0x80..=0x8f => map(r, (c & 0x0f) as usize)?,
        0x90..=0x9f => arr(r, (c & 0x0f) as usize)?,
        0xa0..=0xbf => str_of(r, (c & 0x1f) as usize)?,
        0xc0 => J::Null,
        0xc2 => J::Bool(false),
        0xc3 => J::Bool(true),
        0xc4..=0xc6 => {
            let n = be(r, 1 << (c - 0xc4))? as usize;
            J::String(hex0x(take(r, n)?))
        }
        0xc7..=0xc9 => {
            let n = be(r, 1 << (c - 0xc7))? as usize;
            J::String(hex0x(take(r, n + 1)?))
        }
        0xca => J::from(f32::from_bits(be(r, 4)? as u32) as f64),
        0xcb => J::from(f64::from_bits(be(r, 8)?)),
        0xcc..=0xcf => J::from(be(r, 1 << (c - 0xcc))?),
        0xd0 => J::from(be(r, 1)? as u8 as i8 as i64),
        0xd1 => J::from(be(r, 2)? as u16 as i16 as i64),
        0xd2 => J::from(be(r, 4)? as u32 as i32 as i64),
        0xd3 => J::from(be(r, 8)? as i64),
        0xd4..=0xd8 => J::String(hex0x(take(r, 1 + (1 << (c - 0xd4)))?)),
        0xd9..=0xdb => {
            let n = be(r, 1 << (c - 0xd9))? as usize;
            str_of(r, n)?
        }
        0xdc | 0xdd => {
            let n = be(r, if c == 0xdc { 2 } else { 4 })? as usize;
            arr(r, n)?
        }
        0xde | 0xdf => {
            let n = be(r, if c == 0xde { 2 } else { 4 })? as usize;
            map(r, n)?
        }
        0xe0..=0xff => J::from(c as i8 as i64),
        _ => return None, // 0xc1 is never used
    })
}

/// `msgpack_to_json(b)` written straight out as JSON text, byte for byte what
/// `serde_json::to_vec` gives for that value (keys sorted, a repeated key's
/// last value), without building the value (the tree costs more than the
/// signature check). `false` on what `msgpack_to_json` refuses;
/// `out` is then left with partial output, which the caller drops.
pub fn msgpack_write_json(b: &[u8], out: &mut Vec<u8>) -> bool {
    let mut r = b;
    write_value(&mut r, 0, out).is_some() && r.is_empty()
}

/// Step over one value, refusing what `read_value` refuses.
pub(crate) fn skip_value(r: &mut &[u8], depth: usize) -> Option<()> {
    if depth > 64 {
        return None;
    }
    let c = *take(r, 1)?.first()?;
    let arr = |r: &mut &[u8], n: usize| -> Option<()> {
        if n > r.len() {
            return None;
        }
        (0..n).try_for_each(|_| skip_value(r, depth + 1))
    };
    let map = |r: &mut &[u8], n: usize| -> Option<()> {
        if n > r.len() {
            return None;
        }
        for _ in 0..n {
            let k = *r.first()?;
            skip_value(r, depth + 1)?;
            if is_container(k) {
                return None;
            }
            skip_value(r, depth + 1)?;
        }
        Some(())
    };
    match c {
        0x00..=0x7f | 0xc0 | 0xc2 | 0xc3 | 0xe0..=0xff => {}
        0x80..=0x8f => map(r, (c & 0x0f) as usize)?,
        0x90..=0x9f => arr(r, (c & 0x0f) as usize)?,
        0xa0..=0xbf => {
            take(r, (c & 0x1f) as usize)?;
        }
        0xc4..=0xc6 => {
            let n = be(r, 1 << (c - 0xc4))? as usize;
            take(r, n)?;
        }
        0xc7..=0xc9 => {
            let n = be(r, 1 << (c - 0xc7))? as usize;
            take(r, n + 1)?;
        }
        0xca => {
            be(r, 4)?;
        }
        0xcb => {
            be(r, 8)?;
        }
        0xcc..=0xcf => {
            be(r, 1 << (c - 0xcc))?;
        }
        0xd0..=0xd3 => {
            be(r, 1 << (c - 0xd0))?;
        }
        0xd4..=0xd8 => {
            take(r, 1 + (1 << (c - 0xd4)))?;
        }
        0xd9..=0xdb => {
            let n = be(r, 1 << (c - 0xd9))? as usize;
            take(r, n)?;
        }
        0xdc | 0xdd => {
            let n = be(r, if c == 0xdc { 2 } else { 4 })? as usize;
            arr(r, n)?
        }
        0xde | 0xdf => {
            let n = be(r, if c == 0xde { 2 } else { 4 })? as usize;
            map(r, n)?
        }
        _ => return None,
    }
    Some(())
}

/// A map or array marker (a key must be neither).
fn is_container(c: u8) -> bool {
    matches!(c, 0x80..=0x9f | 0xdc..=0xdf)
}

fn write_str(out: &mut Vec<u8>, b: &[u8]) {
    let _ = serde_json::to_writer(&mut *out, &*String::from_utf8_lossy(b));
}

fn write_num<T: Into<serde_json::Value>>(out: &mut Vec<u8>, x: T) {
    let _ = serde_json::to_writer(&mut *out, &x.into());
}

/// A scalar map key's text: a string as itself, bin / ext as hex, anything
/// else as its JSON text (as `msgpack_to_json` makes it).
pub(crate) fn key_text<'a>(r: &mut &'a [u8], depth: usize) -> Option<std::borrow::Cow<'a, str>> {
    use std::borrow::Cow;
    let c = *r.first()?;
    let s = |r: &mut &'a [u8], skip: usize, n: usize| -> Option<Cow<'a, str>> {
        take(r, skip)?;
        Some(String::from_utf8_lossy(take(r, n)?))
    };
    match c {
        0xa0..=0xbf if depth <= 64 => s(r, 1, (c & 0x1f) as usize),
        0xd9..=0xdb if depth <= 64 => {
            take(r, 1)?;
            let n = be(r, 1 << (c - 0xd9))? as usize;
            Some(String::from_utf8_lossy(take(r, n)?))
        }
        _ => {
            if is_container(c) {
                return None;
            }
            let mut v = Vec::new();
            write_value(r, depth, &mut v)?;
            // bin / ext are JSON strings of hex: the key is the hex itself
            if matches!(c, 0xc4..=0xc9 | 0xd4..=0xd8) {
                v.pop();
                v.remove(0);
            }
            Some(Cow::Owned(String::from_utf8(v).ok()?))
        }
    }
}

fn write_value(r: &mut &[u8], depth: usize, out: &mut Vec<u8>) -> Option<()> {
    if depth > 64 {
        return None;
    }
    let c = *take(r, 1)?.first()?;
    let arr = |r: &mut &[u8], n: usize, out: &mut Vec<u8>| -> Option<()> {
        if n > r.len() {
            return None;
        }
        out.push(b'[');
        for i in 0..n {
            if i > 0 {
                out.push(b',');
            }
            write_value(r, depth + 1, out)?;
        }
        out.push(b']');
        Some(())
    };
    let map = |r: &mut &[u8], n: usize, out: &mut Vec<u8>| -> Option<()> {
        if n > r.len() {
            return None;
        }
        // (key, the value's bytes), checked whole first, then sorted
        // (a usual one on the stack: an allocation costs as much as the rest)
        let mut few: [(std::borrow::Cow<'_, str>, &[u8]); 8] = [const { (std::borrow::Cow::Borrowed(""), &[]) }; 8];
        let mut many = Vec::with_capacity(if n > few.len() { n } else { 0 });
        for i in 0..n {
            let k = key_text(r, depth + 1)?;
            let v0 = *r;
            skip_value(r, depth + 1)?;
            let x = (k, &v0[..v0.len() - r.len()]);
            if n > few.len() {
                many.push(x);
            } else {
                few[i] = x;
            }
        }
        let e = if n > few.len() { &mut many[..] } else { &mut few[..n] };
        // stable: equal keys keep their order, and the last one wins
        e.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        out.push(b'{');
        let mut first = true;
        for i in 0..e.len() {
            if i + 1 < e.len() && e[i + 1].0 == e[i].0 {
                continue;
            }
            if !first {
                out.push(b',');
            }
            first = false;
            write_str(out, e[i].0.as_bytes());
            out.push(b':');
            let mut v = e[i].1;
            write_value(&mut v, depth + 1, out)?;
        }
        out.push(b'}');
        Some(())
    };
    let hex = |out: &mut Vec<u8>, b: &[u8]| {
        out.push(b'"');
        hex0x_into(out, b);
        out.push(b'"');
    };
    match c {
        0x00..=0x7f => write_num(out, c),
        0x80..=0x8f => map(r, (c & 0x0f) as usize, out)?,
        0x90..=0x9f => arr(r, (c & 0x0f) as usize, out)?,
        0xa0..=0xbf => write_str(out, take(r, (c & 0x1f) as usize)?),
        0xc0 => out.extend_from_slice(b"null"),
        0xc2 => out.extend_from_slice(b"false"),
        0xc3 => out.extend_from_slice(b"true"),
        0xc4..=0xc6 => {
            let n = be(r, 1 << (c - 0xc4))? as usize;
            hex(out, take(r, n)?)
        }
        0xc7..=0xc9 => {
            let n = be(r, 1 << (c - 0xc7))? as usize;
            hex(out, take(r, n + 1)?)
        }
        0xca => write_num(out, f32::from_bits(be(r, 4)? as u32) as f64),
        0xcb => write_num(out, f64::from_bits(be(r, 8)?)),
        0xcc..=0xcf => write_num(out, be(r, 1 << (c - 0xcc))?),
        0xd0 => write_num(out, be(r, 1)? as u8 as i8 as i64),
        0xd1 => write_num(out, be(r, 2)? as u16 as i16 as i64),
        0xd2 => write_num(out, be(r, 4)? as u32 as i32 as i64),
        0xd3 => write_num(out, be(r, 8)? as i64),
        0xd4..=0xd8 => hex(out, take(r, 1 + (1 << (c - 0xd4)))?),
        0xd9..=0xdb => {
            let n = be(r, 1 << (c - 0xd9))? as usize;
            write_str(out, take(r, n)?)
        }
        0xdc | 0xdd => {
            let n = be(r, if c == 0xdc { 2 } else { 4 })? as usize;
            arr(r, n, out)?
        }
        0xde | 0xdf => {
            let n = be(r, if c == 0xde { 2 } else { 4 })? as usize;
            map(r, n, out)?
        }
        0xe0..=0xff => write_num(out, c as i8 as i64),
        _ => return None,
    }
    Some(())
}

// ------------------------------------------------------------- output records

/// One ACT record as a JSON line (with the newline).
pub fn json_line(a: &Act<'_>, vf: &Verify, ms: Option<&MultiSig>, recv_ns: u64, path: Option<usize>) -> Vec<u8> {
    // the action is written straight in; "action" is the first key
    let mut act = Vec::new();
    let decoded = (a.signed() || ms.is_some() || a.server.is_some_and(|x| x.decoded)) && msgpack_write_json(a.action, &mut act);
    let mut j = serde_json::json!({
        "t": "action", "seq": a.seq, "idx": a.index, "n": a.total, "last": a.last(),
        "hash": hex0x(&a.hash), "rx_ns": a.rx_ns, "tx_ns": a.tx_ns, "recv_ns": recv_ns,
        "inline": a.flags & F_INLINE != 0, "kind": a.kind_name(), "asset": a.asset,
        "nonce": a.nonce, "vault": a.vault.map(|v| hex0x(v)), "expires_after": a.expires_after,
        "sig": {"r": hex0x(a.r), "s": hex0x(a.s), "v": a.v},
        "signed": a.signed(), "signer": vf.signer().map(|x| hex0x(x)), "verify": vf.name(),
        "action": null,
    });
    if !decoded {
        j["action_hex"] = serde_json::json!(hex0x(a.action));
    }
    j["path"] = serde_json::json!(path.map_or(1, |p| p + 1));
    if let Some(m) = ms {
        j["multi_sig"] = m.json();
    } else if let Some(x) = &a.server {
        j["server"] = serde_json::json!({"check": x.check, "signer": x.signer.map(|x| hex0x(x)), "account": x.account.map(|x| hex0x(x))});
    }
    let mut v = serde_json::to_vec(&j).unwrap_or_default();
    const NULL: &[u8] = b"{\"action\":null";
    if decoded && v.starts_with(NULL) {
        let mut w = Vec::with_capacity(v.len() + act.len());
        w.extend_from_slice(b"{\"action\":");
        w.extend_from_slice(&act);
        w.extend_from_slice(&v[NULL.len()..]);
        v = w;
    }
    v.push(b'\n');
    v
}

/// The room one record's JSON line needs, so that a fresh buffer seldom
/// grows: about 700 bytes around the action, whose hex or JSON is about
/// twice its msgpack.
pub fn json_line_room(a: &Act<'_>) -> usize {
    768 + 2 * a.action.len()
}

/// `json_line` written straight out, byte for byte the same, without
/// building a value of the record: that tree (a map node and a string per
/// field) is most of what a record costs. `out` is cleared first and keeps
/// its room from one record to the next. The keys are in the order the value
/// tree gives them: sorted.
pub fn json_line_into(out: &mut Vec<u8>, a: &Act<'_>, vf: &Verify, ms: Option<&MultiSig>, recv_ns: u64, path: Option<usize>) {
    if a.server.is_some() {
        // rare: a few in ten thousand
        out.extend_from_slice(&json_line(a, vf, ms, recv_ns, path));
        return;
    }
    fn num(out: &mut Vec<u8>, key: &[u8], x: Option<u64>) {
        out.extend_from_slice(key);
        match x {
            Some(x) => write_num(out, x),
            None => out.extend_from_slice(b"null"),
        }
    }
    fn hex(out: &mut Vec<u8>, key: &[u8], x: Option<&[u8]>) {
        out.extend_from_slice(key);
        match x {
            Some(x) => {
                out.push(b'"');
                hex0x_into(out, x);
                out.push(b'"');
            }
            None => out.extend_from_slice(b"null"),
        }
    }
    fn flag(out: &mut Vec<u8>, key: &[u8], x: bool) {
        out.extend_from_slice(key);
        out.extend_from_slice(if x { b"true" } else { b"false" });
    }
    fn text(out: &mut Vec<u8>, key: &[u8], x: &str) {
        out.extend_from_slice(key);
        write_str(out, x.as_bytes());
    }
    out.extend_from_slice(b"{\"action\":");
    let at = out.len();
    if !(a.signed() && msgpack_write_json(a.action, out)) {
        // drop what a malformed action left behind
        out.truncate(at);
        hex(out, b"null,\"action_hex\":", Some(a.action));
    }
    num(out, b",\"asset\":", a.asset.map(u64::from));
    num(out, b",\"expires_after\":", a.expires_after);
    hex(out, b",\"hash\":", Some(&a.hash));
    num(out, b",\"idx\":", Some(a.index.into()));
    flag(out, b",\"inline\":", a.flags & F_INLINE != 0);
    text(out, b",\"kind\":", a.kind_name());
    flag(out, b",\"last\":", a.last());
    num(out, b",\"n\":", Some(a.total.into()));
    num(out, b",\"nonce\":", Some(a.nonce));
    num(out, b",\"path\":", Some(path.map_or(1, |p| p as u64 + 1)));
    num(out, b",\"recv_ns\":", Some(recv_ns));
    num(out, b",\"rx_ns\":", Some(a.rx_ns));
    num(out, b",\"seq\":", Some(a.seq));
    hex(out, b",\"sig\":{\"r\":", Some(a.r));
    hex(out, b",\"s\":", Some(a.s));
    num(out, b",\"v\":", Some(a.v.into()));
    flag(out, b"},\"signed\":", a.signed());
    hex(out, b",\"signer\":", vf.signer().map(|x| &x[..]));
    num(out, b",\"t\":\"action\",\"tx_ns\":", Some(a.tx_ns));
    hex(out, b",\"vault\":", a.vault.map(|x| &x[..]));
    text(out, b",\"verify\":", vf.name());
    out.extend_from_slice(b"}\n");
}

/// A whole bundle (a TX record a per-action session got whole) as a JSON
/// line; `bundle` is uncompressed.
#[allow(clippy::too_many_arguments)]
pub fn json_tx_line(seq: u64, hash: &[u8; 32], rx_ns: u64, tx_ns: u64, recv_ns: u64, inline: bool, actions: u16, bundle: &[u8], path: Option<usize>) -> Vec<u8> {
    let mut j = serde_json::json!({
        "t": "tx", "seq": seq, "hash": hex0x(hash), "rx_ns": rx_ns, "tx_ns": tx_ns, "recv_ns": recv_ns,
        "inline": inline, "actions": actions, "bundle": hex0x(bundle),
    });
    j["path"] = serde_json::json!(path.map_or(1, |p| p + 1));
    let mut v = serde_json::to_vec(&j).unwrap_or_default();
    v.push(b'\n');
    v
}

struct Mp(Vec<u8>);

impl Mp {
    fn key(&mut self, k: &str) {
        self.str(k);
    }
    fn str(&mut self, s: &str) {
        let n = s.len();
        if n < 32 {
            self.0.push(0xa0 | n as u8);
        } else if n <= 0xff {
            self.0.extend_from_slice(&[0xd9, n as u8]);
        } else if n <= 0xffff {
            self.0.push(0xda);
            self.0.extend_from_slice(&(n as u16).to_be_bytes());
        } else {
            self.0.push(0xdb);
            self.0.extend_from_slice(&(n as u32).to_be_bytes());
        }
        self.0.extend_from_slice(s.as_bytes());
    }
    fn u64(&mut self, x: u64) {
        self.0.push(0xcf);
        self.0.extend_from_slice(&x.to_be_bytes());
    }
    fn u16(&mut self, x: u16) {
        self.0.push(0xcd);
        self.0.extend_from_slice(&x.to_be_bytes());
    }
    fn bool(&mut self, b: bool) {
        self.0.push(if b { 0xc3 } else { 0xc2 });
    }
    fn nil(&mut self) {
        self.0.push(0xc0);
    }
    fn bin(&mut self, b: &[u8]) {
        if b.len() <= 0xff {
            self.0.extend_from_slice(&[0xc4, b.len() as u8]);
        } else {
            self.0.push(0xc6);
            self.0.extend_from_slice(&(b.len() as u32).to_be_bytes());
        }
        self.0.extend_from_slice(b);
    }
    fn address(&mut self, a: Option<&[u8; 20]>) {
        match a {
            Some(x) => self.bin(x),
            None => self.nil(),
        }
    }
    fn multi_sig(&mut self, x: &MultiSig) {
        self.key("multi_sig");
        self.0.push(0x84);
        self.key("account");
        self.bin(&x.account);
        self.key("outer_signer");
        self.bin(&x.outer_signer);
        self.key("outer_verify");
        self.str(x.outer.name());
        self.key("signatures");
        self.0.push(0xdc);
        self.0.extend_from_slice(&(x.signatures.len() as u16).to_be_bytes());
        for v in &x.signatures {
            self.0.push(0x82);
            self.key("signer");
            self.address(v.signer());
            self.key("verify");
            self.str(v.name());
        }
    }
    /// `[u32 BE len]` in front of the map
    fn finish(self) -> Vec<u8> {
        self.finish_at(0)
    }
    /// ... of the message that begins at `at`
    fn finish_at(mut self, at: usize) -> Vec<u8> {
        let n = (self.0.len() - at - 4) as u32;
        self.0[at..at + 4].copy_from_slice(&n.to_be_bytes());
        self.0
    }
}

/// One ACT record as a msgpack message: `[u32 BE len][map]` with the keys
/// of the JSON line (README "Per-action") in a fixed order, `action` as the
/// exact signed bytes, then `recv_ns`, `signer` (bin 20 | nil), `verify` and
/// `path` (1 or 2). An action the server named has one more, last: `multi_sig`
/// or `server`.
pub fn msgpack_record_into(out: &mut Vec<u8>, a: &Act<'_>, vf: &Verify, ms: Option<&MultiSig>, recv_ns: u64, path: Option<usize>) {
    let at = out.len();
    let mut m = Mp(std::mem::take(out));
    m.0.reserve(400 + a.action.len());
    m.0.extend_from_slice(&[0, 0, 0, 0, 0xde, 0, if a.server.is_some() { 24 } else { 23 }]);
    m.key("t");
    m.str("action");
    m.key("seq");
    m.u64(a.seq);
    m.key("idx");
    m.u16(a.index);
    m.key("n");
    m.u16(a.total);
    m.key("last");
    m.bool(a.last());
    m.key("rx_ns");
    m.u64(a.rx_ns);
    m.key("tx_ns");
    m.u64(a.tx_ns);
    m.key("hash");
    m.bin(&a.hash);
    m.key("inline");
    m.bool(a.flags & F_INLINE != 0);
    m.key("kind");
    m.str(a.kind_name());
    m.key("asset");
    match a.asset {
        Some(x) => {
            m.0.push(0xce);
            m.0.extend_from_slice(&x.to_be_bytes());
        }
        None => m.nil(),
    }
    m.key("nonce");
    m.u64(a.nonce);
    m.key("vault");
    match a.vault {
        Some(v) => m.bin(v),
        None => m.nil(),
    }
    m.key("expires_after");
    match a.expires_after {
        Some(e) => m.u64(e),
        None => m.nil(),
    }
    m.key("r");
    m.bin(a.r);
    m.key("s");
    m.bin(a.s);
    m.key("v");
    m.0.extend_from_slice(&[0xcc, a.v]);
    m.key("signed");
    m.bool(a.signed());
    m.key("action");
    m.0.push(0xc6);
    m.0.extend_from_slice(&(a.action.len() as u32).to_be_bytes());
    m.0.extend_from_slice(a.action);
    m.key("recv_ns");
    m.u64(recv_ns);
    m.key("signer");
    match vf.signer() {
        Some(x) => m.bin(x),
        None => m.nil(),
    }
    m.key("verify");
    m.str(vf.name());
    m.key("path");
    m.0.push(path.map_or(1, |p| p + 1) as u8);
    if let Some(x) = &a.server {
        match ms {
            Some(x) => m.multi_sig(x),
            None => {
                m.key("server");
                m.0.push(0x83);
                m.key("check");
                m.str(x.check);
                m.key("signer");
                m.address(x.signer);
                m.key("account");
                m.address(x.account);
            }
        }
    }
    *out = m.finish_at(at);
}

#[cfg(test)]
pub fn msgpack_record(a: &Act<'_>, vf: &Verify, ms: Option<&MultiSig>, recv_ns: u64, path: Option<usize>) -> Vec<u8> {
    let mut v = Vec::new();
    msgpack_record_into(&mut v, a, vf, ms, recv_ns, path);
    v
}

/// `--verify after`: what the check of a record that went out before said.
/// `t: check`, the action it is about (`hash`, `idx`, `seq`), `signer`,
/// `verify` and `path`; for a multi-signature account's action also `multi_sig`.
pub fn check_record_into(out: &mut Vec<u8>, a: &Act<'_>, vf: &Verify, ms: Option<&MultiSig>, path: Option<usize>, json: bool) {
    let path = path.map_or(1, |p| p + 1);
    if json {
        out.extend_from_slice(b"{\"hash\":\"");
        hex0x_into(out, &a.hash);
        let _ = std::io::Write::write_fmt(out, format_args!("\",\"idx\":{},", a.index));
        if let Some(m) = ms {
            let _ = std::io::Write::write_fmt(out, format_args!("\"multi_sig\":{},", m.json()));
        }
        let _ = std::io::Write::write_fmt(out, format_args!("\"path\":{path},\"seq\":{},\"signer\":", a.seq));
        match vf.signer() {
            Some(x) => {
                out.push(b'"');
                hex0x_into(out, x);
                out.push(b'"');
            }
            None => out.extend_from_slice(b"null"),
        }
        let _ = std::io::Write::write_fmt(out, format_args!(",\"t\":\"check\",\"verify\":\"{}\"}}\n", vf.name()));
        return;
    }
    let at = out.len();
    let mut m = Mp(std::mem::take(out));
    m.0.extend_from_slice(&[0, 0, 0, 0, 0x87 + ms.is_some() as u8]);
    m.key("t");
    m.str("check");
    m.key("seq");
    m.u64(a.seq);
    m.key("idx");
    m.u16(a.index);
    m.key("hash");
    m.bin(&a.hash);
    m.key("signer");
    match vf.signer() {
        Some(x) => m.bin(x),
        None => m.nil(),
    }
    m.key("verify");
    m.str(vf.name());
    m.key("path");
    m.0.push(path as u8);
    if let Some(x) = ms {
        m.multi_sig(x);
    }
    *out = m.finish_at(at);
}

/// A whole bundle as a msgpack message (`t: tx`, the header fields, the
/// bundle uncompressed, plus `recv_ns` and `path`).
#[allow(clippy::too_many_arguments)]
pub fn msgpack_tx(seq: u64, hash: &[u8; 32], rx_ns: u64, tx_ns: u64, recv_ns: u64, inline: bool, actions: u16, bundle: &[u8], path: Option<usize>) -> Vec<u8> {
    let mut m = Mp(Vec::with_capacity(160 + bundle.len()));
    m.0.extend_from_slice(&[0, 0, 0, 0, 0x8b]);
    m.key("t");
    m.str("tx");
    m.key("seq");
    m.u64(seq);
    m.key("rx_ns");
    m.u64(rx_ns);
    m.key("tx_ns");
    m.u64(tx_ns);
    m.key("hash");
    m.bin(hash);
    m.key("inline");
    m.bool(inline);
    m.key("actions");
    m.u16(actions);
    m.key("lz4");
    m.bool(false);
    m.key("bundle");
    m.0.push(0xc6);
    m.0.extend_from_slice(&(bundle.len() as u32).to_be_bytes());
    m.0.extend_from_slice(bundle);
    m.key("recv_ns");
    m.u64(recv_ns);
    m.key("path");
    m.0.push(path.map_or(1, |p| p + 1) as u8);
    m.finish()
}

/// A control message (the JSON of an mpx1 CTL frame: gap / upstream) in the
/// json / msgpack output format: the JSON line itself, or the same value as
/// a `[u32 BE len][msgpack map]` message. `None` when it is not JSON.
pub fn render_ctl(json: &[u8], as_json: bool) -> Option<Vec<u8>> {
    let v: serde_json::Value = serde_json::from_slice(json).ok()?;
    if as_json {
        let mut out = serde_json::to_vec(&v).ok()?;
        out.push(b'\n');
        return Some(out);
    }
    let mut m = Mp(vec![0, 0, 0, 0]);
    json_to_msgpack(&mut m, &v, 0)?;
    Some(m.finish())
}

fn json_to_msgpack(m: &mut Mp, v: &serde_json::Value, depth: usize) -> Option<()> {
    use serde_json::Value as J;
    if depth > 16 {
        return None;
    }
    match v {
        J::Null => m.nil(),
        J::Bool(b) => m.bool(*b),
        J::Number(n) => {
            if let Some(u) = n.as_u64() {
                m.u64(u);
            } else if let Some(i) = n.as_i64() {
                m.0.push(0xd3);
                m.0.extend_from_slice(&i.to_be_bytes());
            } else {
                m.0.push(0xcb);
                m.0.extend_from_slice(&n.as_f64()?.to_be_bytes());
            }
        }
        J::String(s) => m.str(s),
        J::Array(a) => {
            m.0.push(0xdd);
            m.0.extend_from_slice(&(a.len() as u32).to_be_bytes());
            for x in a {
                json_to_msgpack(m, x, depth + 1)?;
            }
        }
        J::Object(o) => {
            m.0.push(0xdf);
            m.0.extend_from_slice(&(o.len() as u32).to_be_bytes());
            for (k, x) in o {
                m.str(k);
                json_to_msgpack(m, x, depth + 1)?;
            }
        }
    }
    Some(())
}

/// The dedup key of one output record of `--format json|msgpack` read back
/// from disk: (bundle hash, action index, or u32::MAX for a whole bundle).
pub fn key_of_output(rec: &[u8], json: bool) -> Option<([u8; 32], u32)> {
    let j = if json { serde_json::from_slice::<serde_json::Value>(rec).ok()? } else { msgpack_to_json(rec.get(4..)?)? };
    let h = j["hash"].as_str()?.strip_prefix("0x")?;
    if h.len() != 64 {
        return None;
    }
    let mut hash = [0u8; 32];
    for (i, b) in hash.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()?;
    }
    let idx = match j["t"].as_str()? {
        "action" => j["idx"].as_u64()? as u32,
        _ => u32::MAX,
    };
    Some((hash, idx))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// An ACT frame laid out as the server builds it.
    #[allow(clippy::too_many_arguments)]
    pub fn act_frame(flags: u8, index: u16, seq: u64, hash: [u8; 32], nonce: u64, vault: Option<[u8; 20]>, exp: Option<u64>, r: [u8; 32], s: [u8; 32], v: u8, action: &[u8]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&((ACT_HDR - 4 + action.len()) as u32).to_le_bytes());
        f.push(T_ACT);
        f.push(flags | if vault.is_some() { F_VAULT } else { 0 } | if exp.is_some() { F_EXPIRES } else { 0 });
        f.extend_from_slice(&index.to_le_bytes());
        f.extend_from_slice(&seq.to_le_bytes());
        f.extend_from_slice(&7u64.to_le_bytes());
        f.extend_from_slice(&8u64.to_le_bytes());
        f.extend_from_slice(&hash);
        f.extend_from_slice(&5u16.to_le_bytes());
        f.push(0);
        f.push(v);
        f.extend_from_slice(&0u32.to_le_bytes());
        f.extend_from_slice(&nonce.to_le_bytes());
        f.extend_from_slice(&exp.unwrap_or(0).to_le_bytes());
        f.extend_from_slice(&vault.unwrap_or([0; 20]));
        f.extend_from_slice(&r);
        f.extend_from_slice(&s);
        f.extend_from_slice(action);
        f
    }

    /// A signature made with a known key verifies to that key's address,
    /// the public L1 signing scheme (EIP-712 domain
    /// pinned below); a changed action byte gives a different address.
    #[test]
    fn a_signed_record_recovers_its_signer_and_a_changed_byte_does_not() {
        use k256::ecdsa::SigningKey;
        let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let action = b"\x83\xa4type\xa5order\xa6orders\x90\xa8grouping\xa2na";
        let (nonce, vault, exp) = (1_790_812_295_831u64, Some([0x11u8; 20]), Some(1_790_812_300_830u64));
        let d = l1_digest(&connection_id(action, nonce, vault.as_ref(), exp));
        let (sig, rid) = sk.sign_prehash_recoverable(&d).unwrap();
        let b = sig.to_bytes();
        let (r, s): ([u8; 32], [u8; 32]) = (b[..32].try_into().unwrap(), b[32..].try_into().unwrap());
        let pt = sk.verifying_key().to_encoded_point(false);
        let want: [u8; 20] = keccak(&[&pt.as_bytes()[1..]])[12..].try_into().unwrap();
        let f = act_frame(F_SIGNED | F_LAST, 2, 9, [3; 32], nonce, vault, exp, r, s, 27 + rid.to_byte(), action);
        let a = Act::parse(&f).unwrap();
        assert_eq!((a.index, a.seq, a.last(), a.signed(), a.nonce, a.vault, a.expires_after), (2, 9, true, true, nonce, vault.as_ref(), exp));
        assert_eq!(verify(&a), Verify::Ok(want));
        let mut g = f.clone();
        *g.last_mut().unwrap() ^= 1;
        assert!(matches!(verify(&Act::parse(&g).unwrap()), Verify::Ok(x) if x != want), "a changed byte gives another address");
        let mut w = f.clone();
        w[5] &= !F_SIGNED;
        assert_eq!(verify(&Act::parse(&w).unwrap()), Verify::Unverifiable);
        let bad = act_frame(F_SIGNED, 0, 9, [3; 32], nonce, None, None, [0; 32], s, 27, action);
        assert_eq!(verify(&Act::parse(&bad).unwrap()), Verify::BadSignature);
        assert!(Act::parse(&f[..ACT_HDR - 1]).is_none());
        // pinned EIP-712 domain separator (Exchange, 1, 1337, 0x0)
        assert_eq!(hex0x(&consts().domain_sep[..4]), hex0x(&keccak(&[&keccak(&[b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"]), &keccak(&[b"Exchange"]), &keccak(&[b"1"]), &{ let mut c = [0u8; 32]; c[30] = 5; c[31] = 0x39; c }, &[0u8; 32]])[..4]));
    }

    #[test]
    fn output_records_carry_the_fields_and_read_back_their_dedup_key() {
        let action = b"\x82\xa4type\xa6cancel\xa7cancels\x91\x82\xa1a\x00\xa1o\xcf\x00\x00\x00\x01\x00\x00\x00\x00";
        let f = act_frame(F_SIGNED, 4, 11, [9; 32], 5, None, None, [1; 32], [2; 32], 28, action);
        let a = Act::parse(&f).unwrap();
        let vf = Verify::Ok([0xab; 20]);
        let j: serde_json::Value = serde_json::from_slice(&json_line(&a, &vf, None, 99, Some(1))).unwrap();
        assert_eq!((j["t"].as_str(), j["seq"].as_u64(), j["idx"].as_u64(), j["kind"].as_str(), j["verify"].as_str()), (Some("action"), Some(11), Some(4), Some("order"), Some("ok")));
        assert_eq!(j["signer"].as_str().unwrap(), format!("0x{}", "ab".repeat(20)));
        assert_eq!(j["action"]["type"], "cancel");
        assert_eq!(j["action"]["cancels"][0]["o"], 4294967296u64);
        assert!(j.get("action_hex").is_none());
        assert_eq!((j["path"].as_u64(), j["vault"].is_null(), j["asset"].as_u64()), (Some(2), true, Some(0)));
        assert_eq!(key_of_output(&json_line(&a, &vf, None, 99, None), true), Some(([9; 32], 4)));
        let m = msgpack_record(&a, &vf, None, 99, None);
        assert_eq!(u32::from_be_bytes(m[..4].try_into().unwrap()) as usize + 4, m.len());
        let back = msgpack_to_json(&m[4..]).unwrap();
        assert_eq!((back["t"].as_str(), back["idx"].as_u64(), back["verify"].as_str(), back["recv_ns"].as_u64()), (Some("action"), Some(4), Some("ok"), Some(99)));
        assert_eq!(back["action"].as_str().unwrap(), hex0x(action), "msgpack keeps the exact signed bytes");
        assert_eq!(key_of_output(&m, false), Some(([9; 32], 4)));
        let t = msgpack_tx(3, &[8; 32], 1, 2, 3, false, 7, b"bundle", None);
        assert_eq!(key_of_output(&t, false), Some(([8; 32], u32::MAX)));
        assert_eq!(key_of_output(&json_tx_line(3, &[8; 32], 1, 2, 3, false, 7, b"b", None), true), Some(([8; 32], u32::MAX)));
        // a record without the signed bytes: no decoded action, the bytes in hex
        let w = act_frame(0, 0, 1, [0; 32], 1, None, None, [1; 32], [2; 32], 27, b"\x01\x02");
        let j: serde_json::Value = serde_json::from_slice(&json_line(&Act::parse(&w).unwrap(), &Verify::Unverifiable, None, 0, None)).unwrap();
        assert_eq!((j["action"].is_null(), j["action_hex"].as_str(), j["verify"].as_str()), (true, Some("0x0102"), Some("unverifiable")));
    }

    #[test]
    fn high_s_and_v_as_0_1_recover_the_same_signer() {
        use k256::ecdsa::SigningKey;
        use k256::elliptic_curve::PrimeField;
        let sk = SigningKey::from_slice(&[9u8; 32]).unwrap();
        let d = l1_digest(&connection_id(b"\x80", 1, None, None));
        let (sig, rid) = sk.sign_prehash_recoverable(&d).unwrap();
        let b = sig.to_bytes();
        let (r, s): ([u8; 32], [u8; 32]) = (b[..32].try_into().unwrap(), b[32..].try_into().unwrap());
        let want = recover(&d, &r, &s, 27 + rid.to_byte()).unwrap();
        assert_eq!(recover(&d, &r, &s, rid.to_byte()), Some(want), "v as 0/1");
        let s_hi: [u8; 32] = (-Option::<k256::Scalar>::from(k256::Scalar::from_repr(s.into())).unwrap()).to_repr().into();
        assert_eq!(recover(&d, &r, &s_hi, 27 + (rid.to_byte() ^ 1)), Some(want), "high s, flipped parity");
        assert_eq!(recover(&d, &r, &s, 29), None);
        assert_eq!(recover(&d, &[0xff; 32], &s, 27), None, "r >= n");
    }

    #[test]
    fn control_messages_render_in_the_output_format() {
        let j = br#"{"t":"gap","from":3,"to":9,"reason":"ring"}"#;
        let line = render_ctl(j, true).unwrap();
        assert_eq!(*line.last().unwrap(), b'\n');
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&line).unwrap()["to"], 9);
        let m = render_ctl(j, false).unwrap();
        assert_eq!(u32::from_be_bytes(m[..4].try_into().unwrap()) as usize + 4, m.len());
        assert_eq!(msgpack_to_json(&m[4..]).unwrap(), serde_json::from_slice::<serde_json::Value>(j).unwrap());
        assert!(render_ctl(b"nope", true).is_none());
    }

    #[test]
    fn the_msgpack_reader_handles_every_form_and_refuses_garbage() {
        let v = msgpack_to_json(&[0x93, 0xd0, 0xff, 0xcb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0, 0x81, 0x01, 0xc4, 0x02, 0xaa, 0xbb]).unwrap();
        assert_eq!(v, serde_json::json!([-1, 1.5, {"1": "0xaabb"}]));
        assert!(msgpack_to_json(&[0x92, 0x01]).is_none(), "short");
        assert!(msgpack_to_json(&[0x01, 0x02]).is_none(), "trailing");
        assert!(msgpack_to_json(&[0xdd, 0xff, 0xff, 0xff, 0xff]).is_none(), "a count past the input");
        assert!(msgpack_to_json(&[0xc1]).is_none());
        let deep: Vec<u8> = std::iter::repeat_n(0x91, 100).chain([0x00]).collect();
        assert!(msgpack_to_json(&deep).is_none(), "depth bound");
        // a map or array as a map key is refused (its JSON text would grow exponentially)
        assert!(msgpack_to_json(&[0x81, 0x81, 0x01, 0x02, 0x03]).is_none());
        assert!(msgpack_to_json(&[0x81, 0x91, 0x01, 0x02]).is_none());
        let long = "x".repeat(300);
        let mut m = Mp(vec![0, 0, 0, 0]);
        m.str(&long);
        assert_eq!(msgpack_to_json(&m.finish()[4..]).unwrap(), serde_json::json!(long), "strings over 255 bytes are whole");
    }

    /// A random msgpack value: every marker family, repeated and mixed-type
    /// keys, odd floats, bad UTF-8 and characters JSON escapes.
    fn nx(rng: &mut u64) -> u64 {
        *rng ^= *rng << 13;
        *rng ^= *rng >> 7;
        *rng ^= *rng << 17;
        *rng
    }

    fn gen(rng: &mut u64, depth: u32, out: &mut Vec<u8>) {
        let pick = nx(rng) % if depth > 3 { 14 } else { 18 };
        let strs: [&[u8]; 6] = [b"a", b"b", b"type", b"q\"\\\n\x01", b"\xff\xfe", "\u{e9}x".as_bytes()];
        match pick {
            0 => out.push((nx(rng) % 128) as u8),
            1 => out.push(0xe0 | (nx(rng) % 32) as u8),
            2 => out.push([0xc0, 0xc2, 0xc3][(nx(rng) % 3) as usize]),
            3 => {
                let st = strs[(nx(rng) % 6) as usize];
                out.push(0xa0 | st.len() as u8);
                out.extend_from_slice(st);
            }
            4 => {
                out.extend_from_slice(&[0xd9, 3]);
                out.extend_from_slice(b"k\x7fz");
            }
            5 => {
                out.extend_from_slice(&[0xc4, 2, (nx(rng) % 256) as u8, 7]);
            }
            6 => out.extend_from_slice(&[0xd4, 5, (nx(rng) % 256) as u8]),
            7 => out.extend_from_slice(&[0xc7, 1, 9, 0xab]),
            8 => {
                out.push(0xca);
                let f = [1.5f32, -0.1, f32::NAN, f32::INFINITY, 3.0e-7][(nx(rng) % 5) as usize];
                out.extend_from_slice(&f.to_bits().to_be_bytes());
            }
            9 => {
                out.push(0xcb);
                let f = [0.1f64, -2.0, f64::NAN, 1e300, 123456.789][(nx(rng) % 5) as usize];
                out.extend_from_slice(&f.to_bits().to_be_bytes());
            }
            10 => {
                out.push(0xcf);
                out.extend_from_slice(&nx(rng).to_be_bytes());
            }
            11 => {
                out.push(0xd3);
                out.extend_from_slice(&nx(rng).to_be_bytes());
            }
            12 => out.extend_from_slice(&[0xd1, 0x80, 0x01]),
            13 => out.extend_from_slice(&[0xcd, 0x12, 0x34]),
            14 | 15 => {
                let n = (nx(rng) % 5) as usize;
                if pick == 14 { out.push(0x90 | n as u8) } else { out.extend_from_slice(&[0xdc, 0, n as u8]) }
                for _ in 0..n {
                    gen(rng, depth + 1, out);
                }
            }
            _ => {
                let n = (nx(rng) % 6) as usize;
                if pick == 16 { out.push(0x80 | n as u8) } else { out.extend_from_slice(&[0xde, 0, n as u8]) }
                for _ in 0..n {
                    // keys: mostly strings, some ints, bools, nil, bin, floats
                    match nx(rng) % 8 {
                        0 => out.push((nx(rng) % 4) as u8),
                        1 => out.push(0xc3),
                        2 => out.push(0xc0),
                        3 => out.extend_from_slice(&[0xc4, 1, 0x5a]),
                        4 => {
                            out.push(0xcb);
                            out.extend_from_slice(&f64::NAN.to_bits().to_be_bytes());
                        }
                        _ => {
                            let st = strs[(nx(rng) % 6) as usize];
                            out.push(0xa0 | st.len() as u8);
                            out.extend_from_slice(st);
                        }
                    }
                    gen(rng, depth + 1, out);
                }
            }
        }
    }

    #[test]
    fn the_streamed_json_is_byte_for_byte_the_value_trees_and_refuses_the_same_input() {
        let mut rng = 0x9e3779b97f4a7c15u64;
        let (mut same, mut refused) = (0, 0);
        for i in 0..20000u32 {
            let mut b = Vec::new();
            gen(&mut rng, 0, &mut b);
            // also cut, extended and bit-flipped inputs
            match i % 4 {
                1 if b.len() > 1 => b.truncate((rng % b.len() as u64) as usize),
                2 => b.push((rng % 256) as u8),
                3 if !b.is_empty() => {
                    let k = (rng % b.len() as u64) as usize;
                    b[k] ^= 1 << (rng % 8);
                }
                _ => {}
            }
            let want = msgpack_to_json(&b).map(|v| serde_json::to_vec(&v).unwrap());
            let mut out = Vec::new();
            let got = msgpack_write_json(&b, &mut out).then_some(out);
            assert_eq!(got, want, "input {b:02x?}");
            if want.is_some() { same += 1 } else { refused += 1 }
        }
        assert!(same > 5000 && refused > 2000, "{same} rendered, {refused} refused");
        let mut deep = vec![0x91; 70];
        deep.push(0x01);
        assert!(!msgpack_write_json(&deep, &mut Vec::new()), "depth bound");
        let mut key_deep = vec![0x91; 63];
        key_deep.extend_from_slice(&[0x81, 0xa1, b'k', 0x01]);
        assert_eq!(msgpack_write_json(&key_deep, &mut Vec::new()), msgpack_to_json(&key_deep).is_some());
    }

    #[test]
    fn the_direct_json_line_is_byte_for_byte_the_value_trees_line() {
        let mut rng = 0x2545f4914f6cdd1du64;
        let bytes32 = |rng: &mut u64| {
            let mut b = [0u8; 32];
            b.chunks_mut(8).for_each(|c| c.copy_from_slice(&nx(rng).to_le_bytes()));
            b
        };
        // one buffer for every record, as the merger uses it
        let mut got = Vec::new();
        let (mut decoded, mut hexed, mut forms) = (0, 0, std::collections::HashSet::new());
        for i in 0..20000u32 {
            let mut action = Vec::new();
            gen(&mut rng, 0, &mut action);
            // also actions that are not one whole msgpack value
            match nx(&mut rng) % 4 {
                0 => action.push(0xc1),
                1 => action.truncate((nx(&mut rng) % (action.len() as u64 + 1)) as usize),
                _ => {}
            }
            // small and huge numbers alike
            let num = |rng: &mut u64| nx(rng) >> (nx(rng) % 64);
            let bits = nx(&mut rng);
            let vault = (bits & 1 != 0).then(|| bytes32(&mut rng)[..20].try_into().unwrap());
            let exp = (bits & 2 != 0).then(|| num(&mut rng));
            let (hash, r, s, nonce, seq) = (bytes32(&mut rng), bytes32(&mut rng), bytes32(&mut rng), num(&mut rng), num(&mut rng));
            let mut f = act_frame((bits >> 8) as u8 & !(F_VAULT | F_EXPIRES | F_SERVER), (bits >> 16) as u16, seq, hash, nonce, vault, exp, r, s, (bits >> 32) as u8, &action);
            f[16..24].copy_from_slice(&num(&mut rng).to_le_bytes());
            f[24..32].copy_from_slice(&num(&mut rng).to_le_bytes());
            f[64..66].copy_from_slice(&(num(&mut rng) as u16).to_le_bytes());
            f[66] = (nx(&mut rng) % 17) as u8; // past the known kinds too
            f[68..72].copy_from_slice(&if bits & 4 != 0 { NO_ASSET } else { num(&mut rng) as u32 }.to_le_bytes());
            let a = Act::parse(&f).unwrap();
            let vf = [Verify::Ok(r[..20].try_into().unwrap()), Verify::BadSignature, Verify::Unverifiable, Verify::Off][(i % 4) as usize];
            let path = [None, Some(0), Some(1)][(nx(&mut rng) % 3) as usize];
            let recv_ns = num(&mut rng);
            let want = json_line(&a, &vf, None, recv_ns, path);
            got.clear();
            json_line_into(&mut got, &a, &vf, None, recv_ns, path);
            assert_eq!(String::from_utf8_lossy(&got), String::from_utf8_lossy(&want), "record {i}: {a:?}");
            assert_eq!(got, want);
            if want.windows(14).any(|w| w == b",\"action_hex\":") { hexed += 1 } else { decoded += 1 }
            forms.insert((a.signed(), vf.name(), a.vault.is_some(), a.expires_after.is_some(), a.asset.is_some(), path));
        }
        assert!(decoded > 4000 && hexed > 4000, "{decoded} decoded, {hexed} in hex");
        assert_eq!(forms.len(), 2 * 4 * 2 * 2 * 2 * 3, "every combination seen");
    }
}
