//! Section 12.1 and 12.2: encoding rules, the header, and the value ranges.

use crate::Error;

pub const MAGIC: [u8; 2] = *b"MC";
pub const VERSION: u8 = 8;
pub const SUITE_MC1: u16 = 0x0001;
pub const HEADER_LEN: usize = 6;

/// Header types (12.2).
pub mod ty {
    pub const QR_PAYLOAD: u8 = 0x01;
    pub const ISSUE_RECORD: u8 = 0x02;
    pub const ACTIVATE_REQUEST: u8 = 0x03;
    pub const ACTIVATE_RESPONSE: u8 = 0x04;
    pub const COMPONENT_RECORD: u8 = 0x05;
    pub const SITE_ACTIVATE_REQUEST: u8 = 0x06;
    pub const SITE_ACTIVATE_RESPONSE: u8 = 0x07;
    pub const SITE_COMPONENT_RECORD: u8 = 0x08;
    pub const SITE_COMPONENT_REQUEST: u8 = 0x09;
    pub const REVOKE_REQUEST: u8 = 0x0A;
    pub const SITE_COMPONENT_REPLY: u8 = 0x0B;
    pub const COMPONENT_REQUEST: u8 = 0x0C;
    pub const COMPONENT_REPLY: u8 = 0x0D;
    pub const REFUSED: u8 = 0x0F;
    pub const EXCHANGE_REQUEST: u8 = 0x10;
    pub const EXCHANGE_RESPONSE: u8 = 0x11;
    pub const TICKET: u8 = 0x20;
    pub const FIRST_CONTACT: u8 = 0x21;
    pub const FIRST_CONTACT_RESPONSE: u8 = 0x22;
    pub const ASSURANCE_RECORD: u8 = 0x23;
    pub const SESSION_OPEN: u8 = 0x30;
    pub const SESSION_ACCEPT: u8 = 0x31;
    pub const RECORD: u8 = 0x32;
    pub const PSK_IDENTITY: u8 = 0x33;
    // Layer 5 (12.10 and 12.11). 0x4F is not assigned.
    pub const MANIFEST: u8 = 0x40;
    pub const POLICY_TABLE: u8 = 0x41;
    pub const SNAPSHOT: u8 = 0x42;
    pub const SITE_RECORD: u8 = 0x43;
    pub const ONLINE_KEY_CERT: u8 = 0x44;
    pub const OPERATOR_GRANT: u8 = 0x45;
    pub const WITHDRAWAL: u8 = 0x46;
    pub const WITNESS_SIGNATURE: u8 = 0x47;
    pub const WITNESS_SEAL: u8 = 0x48;
    pub const PROOF: u8 = 0x49;
    pub const SNAPSHOT_MESSAGE: u8 = 0x4A;
    pub const WITNESS_REQUEST: u8 = 0x4B;
    pub const WITNESS_START: u8 = 0x4C;
    pub const SIGNED_RECORD: u8 = 0x4D;
    pub const SITE_REGISTRATION: u8 = 0x4E;
    pub const MANIFEST_MESSAGE: u8 = 0x50;
    pub const POLICY_MESSAGE: u8 = 0x51;
    pub const SITE_ANSWER: u8 = 0x52;
    pub const WITNESS_WITHDRAWAL: u8 = 0x53;

    /// Whether `t` is in the tables of 12.2.
    pub fn known(t: u8) -> bool {
        matches!(t, 0x01..=0x0D | 0x0F | 0x10 | 0x11 | 0x20..=0x23 | 0x30..=0x33 | 0x40..=0x4E | 0x50..=0x53)
    }
}

/// `header = "MC" || version u8 (=8) || suite u16 (=0x0001) || type u8`.
pub fn header(t: u8) -> [u8; 6] {
    let s = SUITE_MC1.to_be_bytes();
    [MAGIC[0], MAGIC[1], VERSION, s[0], s[1], t]
}

/// The type of a message, for a receiver that expects one of several: a reply is the reply it
/// asked for or a `Refused` (12.2). Refuses a header that is not as 12.2 gives it and a type
/// that its table does not list. The structure's own decoder then reads the whole message.
pub fn message_type(b: &[u8]) -> Result<u8, Error> {
    let mut r = Reader::new(b);
    let t = r.header_any()?;
    if !ty::known(t) {
        return Err(Error::Malformed("type"));
    }
    Ok(t)
}

/// Exactly N bytes. Printed and (with the `serde` feature) serialised as lower-case hex.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Bytes<const N: usize>(pub [u8; N]);

pub type B16 = Bytes<16>;
pub type B32 = Bytes<32>;
pub type B64 = Bytes<64>;

impl<const N: usize> Default for Bytes<N> {
    fn default() -> Self {
        Bytes([0; N])
    }
}

impl<const N: usize> Bytes<N> {
    pub fn is_zero(&self) -> bool {
        self.0.iter().all(|b| *b == 0)
    }
}

impl<const N: usize> AsRef<[u8]> for Bytes<N> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> std::fmt::Debug for Bytes<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&to_hex(&self.0))
    }
}

/// A byte string whose length the structure determines.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Blob(pub Vec<u8>);

impl std::fmt::Debug for Blob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&to_hex(&self.0))
    }
}

impl AsRef<[u8]> for Blob {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

pub fn to_hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(D[(x >> 4) as usize] as char);
        s.push(D[(x & 15) as usize] as char);
    }
    s
}

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// base64url with no padding (RFC 4648, section 5): the text form of a `QrPayload` (12.4).
pub fn to_base64url(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for chunk in b.chunks(3) {
        let mut group = [0u8; 3];
        group[..chunk.len()].copy_from_slice(chunk);
        let v = u32::from_be_bytes([0, group[0], group[1], group[2]]);
        for i in 0..=chunk.len() {
            s.push(B64URL[(v >> (18 - 6 * i)) as usize & 63] as char);
        }
    }
    s
}

/// The bytes that `s` is the base64url encoding of, with no padding. `None` for any character
/// outside the 64 of RFC 4648 section 5, `=` included, and for a text that is the encoding of
/// no bytes: one whose length is 1 more than a multiple of 4, or whose last character carries
/// bits beyond the last byte.
///
/// 12.4: a reader "refuses any other character, and any text that does not decode to a whole
/// payload. One payload has one text: a reader also refuses a last character whose unused bits
/// are not zero."
pub fn from_base64url(s: &str) -> Option<Vec<u8>> {
    let s = s.as_bytes();
    if s.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 4 * 3 + 2);
    for chunk in s.chunks(4) {
        let mut v = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            let digit = B64URL.iter().position(|d| d == c)? as u32;
            v |= digit << (18 - 6 * i);
        }
        let n = chunk.len() - 1; // the bytes this group carries
        let bytes = v.to_be_bytes();
        if bytes[1 + n..].iter().any(|b| *b != 0) {
            return None;
        }
        out.extend_from_slice(&bytes[1..1 + n]);
    }
    Some(out)
}

pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.as_bytes();
    if s.len() % 2 != 0 {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    s.chunks(2).map(|p| Some(nib(p[0])? << 4 | nib(p[1])?)).collect()
}

#[cfg(feature = "serde")]
mod hex_serde {
    use super::{from_hex, to_hex, Blob, Bytes};
    use serde::de::Error as _;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    /// Lower-case hex in a format made for people, such as JSON. The bytes themselves in any
    /// other, such as the terms of a language binding, where hex would be one more string.
    fn write<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.serialize_str(&to_hex(b))
        } else {
            s.serialize_bytes(b)
        }
    }
    fn read<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        if d.is_human_readable() {
            let s = String::deserialize(d)?;
            return from_hex(&s).ok_or_else(|| D::Error::custom("not lower-case hex"));
        }
        struct Raw;
        impl serde::de::Visitor<'_> for Raw {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("bytes")
            }
            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
                Ok(v.to_vec())
            }
        }
        d.deserialize_bytes(Raw)
    }

    impl<const N: usize> Serialize for Bytes<N> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            write(&self.0, s)
        }
    }
    impl<'de, const N: usize> Deserialize<'de> for Bytes<N> {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            let a: [u8; N] = read(d)?.try_into().map_err(|_| D::Error::custom("wrong length"))?;
            Ok(Bytes(a))
        }
    }
    impl Serialize for Blob {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            write(&self.0, s)
        }
    }
    impl<'de> Deserialize<'de> for Blob {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            read(d).map(Blob)
        }
    }
}

/// Writes fields in order, with no padding or alignment.
#[derive(Default)]
pub struct Writer(pub Vec<u8>);

impl Writer {
    pub fn with_header(t: u8) -> Self {
        Writer(header(t).to_vec())
    }
    pub fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    pub fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    pub fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    pub fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    pub fn put(&mut self, b: impl AsRef<[u8]>) {
        self.0.extend_from_slice(b.as_ref());
    }
    /// `bytes<u8>`.
    pub fn bytes8(&mut self, b: &[u8]) {
        self.u8(b.len() as u8);
        self.put(b);
    }
    /// `bytes<u16>`. The caller has already checked the length against its maximum.
    pub fn bytes16(&mut self, b: &[u8]) {
        self.u16(b.len() as u16);
        self.put(b);
    }
    /// `bytes<u32>`.
    pub fn bytes32(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.put(b);
    }
}

/// Reads fields in order. `end` refuses trailing bytes.
pub struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Reader { b, pos: 0 }
    }
    pub fn remaining(&self) -> usize {
        self.b.len() - self.pos
    }
    /// The bytes consumed so far.
    pub fn consumed(&self) -> &'a [u8] {
        &self.b[..self.pos]
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.remaining() < n {
            return Err(Error::Malformed("truncated"));
        }
        let out = &self.b[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }
    pub fn rest(&mut self) -> &'a [u8] {
        let out = &self.b[self.pos..];
        self.pos = self.b.len();
        out
    }
    pub fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    pub fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    pub fn arr<const N: usize>(&mut self) -> Result<Bytes<N>, Error> {
        Ok(Bytes(self.take(N)?.try_into().unwrap()))
    }
    pub fn blob(&mut self, n: usize) -> Result<Blob, Error> {
        Ok(Blob(self.take(n)?.to_vec()))
    }
    /// `bytes<u8>`: a length of one byte, then that many bytes.
    pub fn bytes8(&mut self) -> Result<Blob, Error> {
        let n = self.u8()? as usize;
        self.blob(n)
    }
    /// `bytes<u16>` of at most `max` bytes. 12.1: where a use states no maximum, the only limit
    /// is that of the structure around it, and `max` is then `u16::MAX`.
    pub fn bytes16(&mut self, max: usize) -> Result<Blob, Error> {
        let n = self.u16()? as usize;
        if n > max {
            return Err(Error::Malformed("length over its maximum"));
        }
        self.blob(n)
    }
    /// `bytes<u32>` of at most `max` bytes.
    pub fn bytes32(&mut self, max: usize) -> Result<Blob, Error> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(Error::Malformed("length over its maximum"));
        }
        self.blob(n)
    }
    /// Check the first five header bytes and return the sixth, the type.
    pub fn header_any(&mut self) -> Result<u8, Error> {
        let got = self.take(HEADER_LEN)?;
        if got[..2] != MAGIC {
            return Err(Error::Malformed("not a Minicrypt structure"));
        }
        if got[2] != VERSION {
            return Err(Error::Malformed("version"));
        }
        if got[3..5] != SUITE_MC1.to_be_bytes() {
            return Err(Error::Malformed("suite"));
        }
        Ok(got[5])
    }
    /// Check the six header bytes for the type expected here.
    pub fn header(&mut self, t: u8) -> Result<(), Error> {
        if self.header_any()? != t {
            return Err(Error::Malformed("type"));
        }
        Ok(())
    }
    pub fn end(&self) -> Result<(), Error> {
        if self.remaining() != 0 {
            return Err(Error::Malformed("trailing bytes"));
        }
        Ok(())
    }
}

fn within(v: u8, lo: u8, hi: u8, what: &'static str) -> Result<u8, Error> {
    if v < lo || v > hi {
        return Err(Error::Malformed(what));
    }
    Ok(v)
}

/// The table of values in 12.1. The rules for fields that go together are in `structs.rs`,
/// beside the structures they name.
pub mod range {
    use super::within;
    use crate::Error;

    /// 12.8 and 5.4: a record's `seq` is below 2^24.
    pub const SEQ_LIMIT: u64 = 1 << 24;

    pub fn profile(v: u8) -> Result<u8, Error> {
        within(v, 1, 2, "profile")
    }
    pub fn mode(v: u8) -> Result<u8, Error> {
        within(v, 1, 2, "mode")
    }
    pub fn channel(v: u8) -> Result<u8, Error> {
        within(v, 1, 4, "channel")
    }
    pub fn level(v: u8) -> Result<u8, Error> {
        within(v, 0, 3, "level")
    }
    /// 12.1: the `kex_bit` of a `ComponentRecord` or a `SiteComponentRecord`, and an
    /// `observed_kex`, is 0 to 15, defined in section 5.9 or not, or 255 for none. 5.9: records
    /// are open, and a receiver accepts an identifier the draft does not define.
    ///
    /// The `kex_bit` of an `FcHead` or an `AssuranceRecord` is 1 or 255, and is not read here:
    /// see `mode_fields` in `structs.rs`. A `kex_alts` takes any value (12.1), so it has no
    /// function.
    pub fn kex_bit(v: u8) -> Result<u8, Error> {
        match v {
            0..=15 | 255 => Ok(v),
            _ => Err(Error::Malformed("kex_bit")),
        }
    }
    pub fn sig_alg(v: u8) -> Result<u8, Error> {
        within(v, 1, 3, "sig_alg")
    }
    /// 12.1: 2 or 3 where an online key signs, and in an `OnlineKeyCert`.
    pub fn online_sig_alg(v: u8) -> Result<u8, Error> {
        within(v, 2, 3, "sig_alg of an online key")
    }
    /// 12.1: 1 TLS, 2 operator relay.
    pub fn path(v: u8) -> Result<u8, Error> {
        within(v, 1, 2, "path")
    }
    /// 12.1: 1 console, 2 SSH, 3 other.
    pub fn hop(v: u8) -> Result<u8, Error> {
        within(v, 1, 3, "hop")
    }
    /// 12.1: a list of `centre_id` values is strictly ascending, so that none appears twice.
    pub fn ascending(ids: impl IntoIterator<Item = u16>) -> Result<(), Error> {
        let mut last: Option<u16> = None;
        for id in ids {
            if last.is_some_and(|l| l >= id) {
                return Err(Error::Malformed("centre_id values not strictly ascending"));
            }
            last = Some(id);
        }
        Ok(())
    }
    /// 12.1: a list of `witness_id`, `cert_id` or `key_index` values, the notices of a
    /// `SealMore` by `site_id`, the leaves of a `Leaves` by `registry` then `key`, and the rows
    /// of a `PolicyTable` and the objections of a `SealMore`, each read as one string of bytes,
    /// are strictly ascending. So nothing is in such a list twice.
    pub fn strictly_ascending<T: Ord>(items: impl IntoIterator<Item = T>, what: &'static str) -> Result<(), Error> {
        let mut items = items.into_iter();
        let Some(mut before) = items.next() else { return Ok(()) };
        for item in items {
            if item <= before {
                return Err(Error::Malformed(what));
            }
            before = item;
        }
        Ok(())
    }
    /// 12.8: `seq` is below 2^24, the limit of 5.4.
    pub fn seq(v: u64) -> Result<u64, Error> {
        if v >= SEQ_LIMIT {
            return Err(Error::Malformed("seq"));
        }
        Ok(v)
    }
    pub fn flag(v: u8) -> Result<u8, Error> {
        within(v, 0, 1, "flag")
    }
    pub fn count(v: u8, lo: u8, hi: u8) -> Result<u8, Error> {
        within(v, lo, hi, "count")
    }
}

/// 12.10: a governance key, a centre's snapshot key, a witness's key and a site's identity key
/// are `sig_alg` 1. A key is 64 bytes and a signature 29,792.
pub const SIG1_LEN: usize = 29_792;
pub const SIG1_KEY_LEN: usize = 64;

/// Signature length for a `sig_alg` (5.5).
pub fn sig_len(sig_alg: u8) -> Result<usize, Error> {
    match sig_alg {
        1 => Ok(29_792),
        2 => Ok(7_856),
        3 => Ok(17_088),
        _ => Err(Error::Malformed("sig_alg")),
    }
}

/// Public key length for a `sig_alg` (5.5).
pub fn sig_pk_len(sig_alg: u8) -> Result<usize, Error> {
    match sig_alg {
        1 => Ok(64),
        2 | 3 => Ok(32),
        _ => Err(Error::Malformed("sig_alg")),
    }
}
