//! Per-action records (filter mode "per_action", `--per-action`):
//! the ACT record layout, client-side signer verification, and the JSON /
//! msgpack output of one record.
//!
//! **What this module knows, and what it does not.** An ACT record carries
//! ONE signed action already in the form its signer hashed (the server
//! re-encodes it; README "Per-action records"), plus the nonce, vault,
//! expiresAfter and signature. Verifying it is the public Hyperliquid L1
//! signing scheme, which every SDK implements: `connectionId =
//! keccak256(action ‖ nonce u64 BE ‖ (0x00 | 0x01 ‖ vault) [‖ 0x00 ‖
//! expiresAfter u64 BE])`, the EIP-712 phantom-agent struct ("Agent", source
//! "a", domain "Exchange" / "1" / chain 1337 / zero contract), then
//! secp256k1 public-key recovery. It needs no knowledge of the network's
//! wire forms: this client still never decodes a bundle or a wire action
//! (`tests/dependency_allowlist.rs` keeps the dependency set small). The action bytes are plain msgpack, so
//! `--format json` turns them into JSON with a generic msgpack reader.
//!
//! **What a recovered address means.** It is the key that signed the
//! action, usually an API (agent) wallet rather than the account. The
//! signature binds it to exactly these action bytes: a changed byte gives a
//! different, random address. Compare it with the signers you expect (your
//! own agents, or the account's approved agents).

use std::sync::OnceLock;

use tiny_keccak::{Hasher, Keccak};

pub const T_ACT: u8 = 0x04;
/// bytes before the action, length field included
pub const ACT_HDR: usize = 172;
pub const F_INLINE: u8 = 0x01;
pub const F_LAST: u8 = 0x08;
pub const F_SIGNED: u8 = 0x10;
const F_VAULT: u8 = 0x20;
const F_EXPIRES: u8 = 0x40;
const NO_ASSET: u32 = u32::MAX;

/// The server's action kinds, by the index an ACT record carries.
pub const KINDS: &[&str] = &[
    "order", "cancel", "cancelByCloid", "modify", "batchModify", "twapOrder", "twapCancel", "scheduleCancel",
    "updateLeverage", "updateIsolatedMargin", "topUpIsolatedOnlyMargin", "noop", "evmRawTx", "other",
];

/// One ACT record, borrowed from its frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    pub action: &'a [u8],
}

fn le64(f: &[u8], o: usize) -> u64 {
    let mut x = [0u8; 8];
    x.copy_from_slice(&f[o..o + 8]);
    u64::from_le_bytes(x)
}

impl<'a> Act<'a> {
    /// Parse one whole ACT frame (`[u32 LE len][0x04]...`).
    pub fn parse(f: &'a [u8]) -> Option<Act<'a>> {
        if f.len() < ACT_HDR || f[4] != T_ACT || u32::from_le_bytes([f[0], f[1], f[2], f[3]]) as usize + 4 != f.len() {
            return None;
        }
        let fl = f[5];
        let asset = u32::from_le_bytes([f[68], f[69], f[70], f[71]]);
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
            action: &f[ACT_HDR..],
        })
    }

    pub fn signed(&self) -> bool {
        self.flags & F_SIGNED != 0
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
pub enum Verify {
    /// the signer's address
    Ok([u8; 20]),
    /// r/s/v do not recover a key over the digest
    BadSignature,
    /// the record carries the action in its wire form (a type the server's
    /// re-encoder does not cover): not verifiable from the record
    Unverifiable,
    /// `--no-verify`
    Off,
}

impl Verify {
    pub fn name(&self) -> &'static str {
        match self {
            Verify::Ok(_) => "ok",
            Verify::BadSignature => "bad_signature",
            Verify::Unverifiable => "unverifiable",
            Verify::Off => "off",
        }
    }

    pub fn signer(&self) -> Option<&[u8; 20]> {
        match self {
            Verify::Ok(a) => Some(a),
            _ => None,
        }
    }
}

fn keccak(parts: &[&[u8]]) -> [u8; 32] {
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
/// Computed directly as `Q = r^-1 (s R - e G)`: high-s signatures, which
/// the chain accepts, recover too.
pub fn recover(digest: &[u8; 32], r: &[u8; 32], s: &[u8; 32], v: u8) -> Option<[u8; 20]> {
    use k256::elliptic_curve::ops::{LinearCombination, Reduce};
    use k256::elliptic_curve::point::DecompressPoint;
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    use k256::elliptic_curve::PrimeField;
    use k256::{AffinePoint, ProjectivePoint, Scalar, U256};
    let parity = match v {
        27 | 28 => v - 27,
        0 | 1 => v,
        _ => return None,
    };
    let r_s = Option::<Scalar>::from(Scalar::from_repr((*r).into()))?;
    let s_s = Option::<Scalar>::from(Scalar::from_repr((*s).into()))?;
    if bool::from(r_s.is_zero()) || bool::from(s_s.is_zero()) {
        return None;
    }
    let big_r = Option::<AffinePoint>::from(AffinePoint::decompress(&(*r).into(), parity.into()))?;
    let e = <Scalar as Reduce<U256>>::reduce_bytes(&(*digest).into());
    let r_inv = Option::<Scalar>::from(r_s.invert())?;
    let q = ProjectivePoint::lincomb(&ProjectivePoint::GENERATOR, &(-(e * r_inv)), &ProjectivePoint::from(big_r), &(s_s * r_inv));
    if q == ProjectivePoint::IDENTITY {
        return None;
    }
    let pt = q.to_affine().to_encoded_point(false);
    let h = keccak(&[pt.as_bytes().get(1..65)?]);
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

fn hex0x(b: &[u8]) -> String {
    let mut s = String::with_capacity(2 + 2 * b.len());
    s.push_str("0x");
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

/// A generic msgpack value as JSON: bin and ext as `0x` hex, non-string map
/// keys as their JSON text. `None` on malformed input, trailing bytes, or
/// nesting deeper than 64.
pub fn msgpack_to_json(b: &[u8]) -> Option<serde_json::Value> {
    let mut r = b;
    let v = read_value(&mut r, 0)?;
    r.is_empty().then_some(v)
}

fn take<'a>(r: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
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

// ------------------------------------------------------------- output records

/// One ACT record as a JSON line (with the newline).
pub fn json_line(a: &Act<'_>, vf: &Verify, recv_ns: u64, path: Option<usize>) -> Vec<u8> {
    let decoded = if a.signed() { msgpack_to_json(a.action) } else { None };
    let mut j = serde_json::json!({
        "t": "action", "seq": a.seq, "idx": a.index, "n": a.total, "last": a.last(),
        "hash": hex0x(&a.hash), "rx_ns": a.rx_ns, "tx_ns": a.tx_ns, "recv_ns": recv_ns,
        "inline": a.flags & F_INLINE != 0, "kind": a.kind_name(), "asset": a.asset,
        "nonce": a.nonce, "vault": a.vault.map(|v| hex0x(v)), "expires_after": a.expires_after,
        "sig": {"r": hex0x(a.r), "s": hex0x(a.s), "v": a.v},
        "signed": a.signed(), "signer": vf.signer().map(|x| hex0x(x)), "verify": vf.name(),
        "action": decoded,
    });
    if j["action"].is_null() {
        j["action_hex"] = serde_json::json!(hex0x(a.action));
    }
    j["path"] = serde_json::json!(path.map_or(1, |p| p + 1));
    let mut v = serde_json::to_vec(&j).unwrap_or_default();
    v.push(b'\n');
    v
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
    /// `[u32 BE len]` in front of the map
    fn finish(mut self) -> Vec<u8> {
        let n = (self.0.len() - 4) as u32;
        self.0[..4].copy_from_slice(&n.to_be_bytes());
        self.0
    }
}

/// One ACT record as a msgpack message: `[u32 BE len][map]` with the keys
/// of the JSON line (README "Per-action") in a fixed order, `action` as the
/// exact signed bytes, then `recv_ns`, `signer` (bin 20 | nil), `verify` and
/// `path` (1 or 2).
pub fn msgpack_record(a: &Act<'_>, vf: &Verify, recv_ns: u64, path: Option<usize>) -> Vec<u8> {
    let mut m = Mp(Vec::with_capacity(320 + a.action.len()));
    m.0.extend_from_slice(&[0, 0, 0, 0, 0xde, 0, 23]);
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
    m.finish()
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
        let j: serde_json::Value = serde_json::from_slice(&json_line(&a, &vf, 99, Some(1))).unwrap();
        assert_eq!((j["t"].as_str(), j["seq"].as_u64(), j["idx"].as_u64(), j["kind"].as_str(), j["verify"].as_str()), (Some("action"), Some(11), Some(4), Some("order"), Some("ok")));
        assert_eq!(j["signer"].as_str().unwrap(), format!("0x{}", "ab".repeat(20)));
        assert_eq!(j["action"]["type"], "cancel");
        assert_eq!(j["action"]["cancels"][0]["o"], 4294967296u64);
        assert!(j.get("action_hex").is_none());
        assert_eq!((j["path"].as_u64(), j["vault"].is_null(), j["asset"].as_u64()), (Some(2), true, Some(0)));
        assert_eq!(key_of_output(&json_line(&a, &vf, 99, None), true), Some(([9; 32], 4)));
        let m = msgpack_record(&a, &vf, 99, None);
        assert_eq!(u32::from_be_bytes(m[..4].try_into().unwrap()) as usize + 4, m.len());
        let back = msgpack_to_json(&m[4..]).unwrap();
        assert_eq!((back["t"].as_str(), back["idx"].as_u64(), back["verify"].as_str(), back["recv_ns"].as_u64()), (Some("action"), Some(4), Some("ok"), Some(99)));
        assert_eq!(back["action"].as_str().unwrap(), hex0x(action), "msgpack keeps the exact signed bytes");
        assert_eq!(key_of_output(&m, false), Some(([9; 32], 4)));
        let t = msgpack_tx(3, &[8; 32], 1, 2, 3, false, 7, b"bundle", None);
        assert_eq!(key_of_output(&t, false), Some(([8; 32], u32::MAX)));
        assert_eq!(key_of_output(&json_tx_line(3, &[8; 32], 1, 2, 3, false, 7, b"b", None), true), Some(([8; 32], u32::MAX)));
        // a wire-form record: no decoded action, the bytes in hex
        let w = act_frame(0, 0, 1, [0; 32], 1, None, None, [1; 32], [2; 32], 27, b"\x01\x02");
        let j: serde_json::Value = serde_json::from_slice(&json_line(&Act::parse(&w).unwrap(), &Verify::Unverifiable, 0, None)).unwrap();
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
}
