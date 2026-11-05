//! The subset of BER (ITU-T X.690) that SNMP uses.
//!
//! Decoding is strict: definite lengths only (at most 4 length octets), every
//! TLV must fit inside its parent, nesting is limited to [`MAX_DEPTH`], OIDs
//! are limited to [`MAX_OID_ARCS`] arcs with minimal sub-identifier encoding,
//! and integers must fit their declared type. Nothing in this module panics on
//! malformed input; every read is bounds-checked.

use std::fmt;
use std::ops::Range;
use std::str::FromStr;

/// Maximum constructed-type nesting accepted by the decoder. SNMPv3 needs 5
/// (message, scopedPDU, PDU, varbind list, varbind).
pub const MAX_DEPTH: usize = 8;
/// Maximum number of arcs in an OID (RFC 2578 limit).
pub const MAX_OID_ARCS: usize = 128;

/// BER / SNMP tag octets.
pub mod tag {
    /// INTEGER
    pub const INTEGER: u8 = 0x02;
    /// OCTET STRING
    pub const OCTET_STRING: u8 = 0x04;
    /// NULL
    pub const NULL: u8 = 0x05;
    /// OBJECT IDENTIFIER
    pub const OID: u8 = 0x06;
    /// SEQUENCE
    pub const SEQUENCE: u8 = 0x30;
    /// IpAddress (APPLICATION 0)
    pub const IP_ADDRESS: u8 = 0x40;
    /// Counter32 (APPLICATION 1)
    pub const COUNTER32: u8 = 0x41;
    /// Gauge32 / Unsigned32 (APPLICATION 2)
    pub const GAUGE32: u8 = 0x42;
    /// TimeTicks (APPLICATION 3)
    pub const TIMETICKS: u8 = 0x43;
    /// Opaque (APPLICATION 4)
    pub const OPAQUE: u8 = 0x44;
    /// Counter64 (APPLICATION 6)
    pub const COUNTER64: u8 = 0x46;
    /// noSuchObject exception (context 0, primitive)
    pub const NO_SUCH_OBJECT: u8 = 0x80;
    /// noSuchInstance exception (context 1, primitive)
    pub const NO_SUCH_INSTANCE: u8 = 0x81;
    /// endOfMibView exception (context 2, primitive)
    pub const END_OF_MIB_VIEW: u8 = 0x82;
}

/// Why a byte string could not be decoded (or a value could not be built).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// A TLV header or content ran past the end of its container.
    Truncated,
    /// Indefinite-length form (0x80) is not allowed in SNMP.
    IndefiniteLength,
    /// More than 4 length octets.
    LengthTooLong,
    /// High-tag-number form is not used by SNMP.
    HighTagNumber,
    /// A specific tag was required.
    UnexpectedTag {
        /// Tag the grammar required.
        expected: u8,
        /// Tag found on the wire.
        found: u8,
    },
    /// Tag is not a known SNMP value type.
    UnknownValueTag(u8),
    /// Empty or oversized INTEGER content.
    BadInteger,
    /// Integer does not fit the declared type.
    IntegerOverflow,
    /// NULL or exception value with non-empty content.
    BadNull,
    /// Malformed OBJECT IDENTIFIER.
    BadOid,
    /// IpAddress content is not exactly 4 octets.
    BadIpAddress,
    /// Constructed types nested deeper than [`MAX_DEPTH`].
    TooDeep,
    /// Bytes left over after a complete structure.
    TrailingData,
    /// More varbinds than [`crate::pdu::MAX_VARBINDS`].
    TooManyVarbinds,
    /// Message version not handled by this decoder.
    UnsupportedVersion(i64),
    /// PDU tag not supported (for example SNMPv1 Trap).
    UnknownPduType(u8),
    /// Any other structural violation.
    Malformed(&'static str),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedTag { expected, found } => {
                write!(f, "expected tag 0x{expected:02x}, found 0x{found:02x}")
            }
            Self::UnknownValueTag(t) => write!(f, "unknown value tag 0x{t:02x}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNMP version {v}"),
            Self::UnknownPduType(t) => write!(f, "unsupported PDU tag 0x{t:02x}"),
            Self::Malformed(m) => f.write_str(m),
            other => write!(f, "{other:?}"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// An OBJECT IDENTIFIER. Always valid: 2..=128 arcs, first arc 0..=2, second
/// arc below 40 when the first is 0 or 1. Ordering is SNMP lexicographic
/// order, so a `BTreeMap<Oid, _>` iterates like a MIB walk.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Oid(Vec<u32>);

impl Oid {
    /// Build an OID from arcs, validating the X.690 constraints.
    pub fn new(arcs: &[u32]) -> Result<Self, DecodeError> {
        Self::from_vec(arcs.to_vec())
    }

    fn from_vec(arcs: Vec<u32>) -> Result<Self, DecodeError> {
        if arcs.len() < 2 || arcs.len() > MAX_OID_ARCS {
            return Err(DecodeError::BadOid);
        }
        match (arcs.first(), arcs.get(1)) {
            (Some(&a), Some(&b)) if a < 2 && b < 40 => {}
            (Some(&2), Some(&b)) if b <= u32::MAX - 80 => {}
            _ => return Err(DecodeError::BadOid),
        }
        Ok(Self(arcs))
    }

    /// The arcs.
    pub fn arcs(&self) -> &[u32] {
        &self.0
    }

    /// Number of arcs (always at least 2).
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Always false; present for API symmetry with `len`.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// True if `prefix` is a prefix of (or equal to) `self`.
    pub fn starts_with(&self, prefix: &Oid) -> bool {
        self.0.starts_with(&prefix.0)
    }

    /// The arcs after `prefix`, if `prefix` is a prefix of `self`.
    pub fn suffix(&self, prefix: &Oid) -> Option<&[u32]> {
        self.0.strip_prefix(prefix.0.as_slice())
    }

    /// `self` with `more` appended.
    pub fn extend(&self, more: &[u32]) -> Result<Self, DecodeError> {
        let mut v = Vec::with_capacity(self.0.len().saturating_add(more.len()));
        v.extend_from_slice(&self.0);
        v.extend_from_slice(more);
        Self::from_vec(v)
    }
}

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, a) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            write!(f, "{a}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Oid({self})")
    }
}

impl FromStr for Oid {
    type Err = DecodeError;

    /// Parse dotted notation, with or without a leading dot.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.strip_prefix('.').unwrap_or(s);
        let mut arcs = Vec::new();
        for part in s.split('.') {
            if arcs.len() >= MAX_OID_ARCS {
                return Err(DecodeError::BadOid);
            }
            arcs.push(part.parse::<u32>().map_err(|_| DecodeError::BadOid)?);
        }
        Self::from_vec(arcs)
    }
}

/// A varbind value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// INTEGER / Integer32 (decoded from up to 8 content octets).
    Integer(i64),
    /// OCTET STRING.
    OctetString(Vec<u8>),
    /// NULL (used in requests).
    Null,
    /// OBJECT IDENTIFIER.
    ObjectId(Oid),
    /// IpAddress (IPv4 only, by definition).
    IpAddress([u8; 4]),
    /// Counter32.
    Counter32(u32),
    /// Gauge32 / Unsigned32.
    Gauge32(u32),
    /// TimeTicks (hundredths of a second).
    TimeTicks(u32),
    /// Opaque (raw content, not further decoded).
    Opaque(Vec<u8>),
    /// Counter64 (SNMPv2c/v3 only).
    Counter64(u64),
    /// noSuchObject exception.
    NoSuchObject,
    /// noSuchInstance exception.
    NoSuchInstance,
    /// endOfMibView exception.
    EndOfMibView,
}

impl Value {
    /// True for noSuchObject / noSuchInstance / endOfMibView.
    pub fn is_exception(&self) -> bool {
        matches!(
            self,
            Self::NoSuchObject | Self::NoSuchInstance | Self::EndOfMibView
        )
    }

    /// Non-negative integer value of any numeric type.
    pub fn as_u64(&self) -> Option<u64> {
        match *self {
            Self::Integer(i) => u64::try_from(i).ok(),
            Self::Counter32(v) | Self::Gauge32(v) | Self::TimeTicks(v) => Some(u64::from(v)),
            Self::Counter64(v) => Some(v),
            _ => None,
        }
    }

    /// Signed integer value (INTEGER, or an unsigned type that fits).
    pub fn as_i64(&self) -> Option<i64> {
        match *self {
            Self::Integer(i) => Some(i),
            Self::Counter64(v) => i64::try_from(v).ok(),
            _ => self.as_u64().and_then(|v| i64::try_from(v).ok()),
        }
    }

    /// Raw bytes of an OCTET STRING or Opaque.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::OctetString(b) | Self::Opaque(b) => Some(b),
            _ => None,
        }
    }

    /// OID value.
    pub fn as_oid(&self) -> Option<&Oid> {
        match self {
            Self::ObjectId(o) => Some(o),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------- encoding

pub(crate) fn write_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        let sig = bytes.get(skip..).unwrap_or(&[]);
        out.push(0x80 | sig.len() as u8);
        out.extend_from_slice(sig);
    }
}

pub(crate) fn write_tlv(out: &mut Vec<u8>, tag: u8, content: &[u8]) {
    out.push(tag);
    write_len(out, content.len());
    out.extend_from_slice(content);
}

/// Write a constructed TLV whose content is produced by `f`.
pub(crate) fn write_constructed(out: &mut Vec<u8>, tag: u8, f: impl FnOnce(&mut Vec<u8>)) {
    let mut inner = Vec::new();
    f(&mut inner);
    write_tlv(out, tag, &inner);
}

pub(crate) fn int_content(v: i64) -> Vec<u8> {
    let b = v.to_be_bytes();
    let mut i = 0;
    while i < 7 {
        let (cur, next) = (b[i], b[i + 1]);
        if (cur == 0 && next & 0x80 == 0) || (cur == 0xff && next & 0x80 != 0) {
            i += 1;
        } else {
            break;
        }
    }
    b[i..].to_vec()
}

pub(crate) fn uint_content(v: u64) -> Vec<u8> {
    let b = v.to_be_bytes();
    let skip = b.iter().take(7).take_while(|&&x| x == 0).count();
    let sig = &b[skip..];
    let mut out = Vec::with_capacity(9);
    if sig.first().is_some_and(|&x| x & 0x80 != 0) {
        out.push(0);
    }
    out.extend_from_slice(sig);
    out
}

pub(crate) fn write_int(out: &mut Vec<u8>, v: i64) {
    write_tlv(out, tag::INTEGER, &int_content(v));
}

pub(crate) fn write_octets(out: &mut Vec<u8>, v: &[u8]) {
    write_tlv(out, tag::OCTET_STRING, v);
}

fn push_base128(out: &mut Vec<u8>, v: u64) {
    let mut tmp = [0u8; 10];
    let mut n = 0;
    let mut x = v;
    loop {
        tmp[n] = (x & 0x7f) as u8;
        n += 1;
        x >>= 7;
        if x == 0 {
            break;
        }
    }
    for i in (0..n).rev() {
        out.push(if i == 0 { tmp[i] } else { tmp[i] | 0x80 });
    }
}

pub(crate) fn oid_content(oid: &Oid) -> Vec<u8> {
    let mut out = Vec::with_capacity(oid.len() + 4);
    let arcs = oid.arcs();
    let first = u64::from(arcs[0]) * 40 + u64::from(arcs[1]);
    push_base128(&mut out, first);
    for &a in &arcs[2..] {
        push_base128(&mut out, u64::from(a));
    }
    out
}

pub(crate) fn write_oid(out: &mut Vec<u8>, oid: &Oid) {
    write_tlv(out, tag::OID, &oid_content(oid));
}

/// Encode a value TLV.
pub fn write_value(out: &mut Vec<u8>, v: &Value) {
    match v {
        Value::Integer(i) => write_int(out, *i),
        Value::OctetString(b) => write_octets(out, b),
        Value::Null => write_tlv(out, tag::NULL, &[]),
        Value::ObjectId(o) => write_oid(out, o),
        Value::IpAddress(a) => write_tlv(out, tag::IP_ADDRESS, a),
        Value::Counter32(x) => write_tlv(out, tag::COUNTER32, &uint_content(u64::from(*x))),
        Value::Gauge32(x) => write_tlv(out, tag::GAUGE32, &uint_content(u64::from(*x))),
        Value::TimeTicks(x) => write_tlv(out, tag::TIMETICKS, &uint_content(u64::from(*x))),
        Value::Opaque(b) => write_tlv(out, tag::OPAQUE, b),
        Value::Counter64(x) => write_tlv(out, tag::COUNTER64, &uint_content(*x)),
        Value::NoSuchObject => write_tlv(out, tag::NO_SUCH_OBJECT, &[]),
        Value::NoSuchInstance => write_tlv(out, tag::NO_SUCH_INSTANCE, &[]),
        Value::EndOfMibView => write_tlv(out, tag::END_OF_MIB_VIEW, &[]),
    }
}

// ---------------------------------------------------------------- decoding

pub(crate) fn decode_int(c: &[u8]) -> Result<i64, DecodeError> {
    if c.is_empty() || c.len() > 8 {
        return Err(DecodeError::BadInteger);
    }
    let neg = c.first().is_some_and(|&b| b & 0x80 != 0);
    let mut v: i64 = if neg { -1 } else { 0 };
    for &b in c {
        v = (v << 8) | i64::from(b);
    }
    Ok(v)
}

/// Unsigned application types. Accepts the canonical form (leading 0x00 when
/// the top bit is set) and, leniently, the common agent bug of omitting it.
fn decode_uint(c: &[u8], bits: u32) -> Result<u64, DecodeError> {
    let max_len = (bits / 8) as usize + 1;
    if c.is_empty() || c.len() > max_len {
        return Err(DecodeError::BadInteger);
    }
    if c.len() == max_len && c.first() != Some(&0) {
        return Err(DecodeError::IntegerOverflow);
    }
    let mut v: u64 = 0;
    for &b in c {
        v = (v << 8) | u64::from(b);
    }
    Ok(v)
}

fn decode_u32(c: &[u8]) -> Result<u32, DecodeError> {
    u32::try_from(decode_uint(c, 32)?).map_err(|_| DecodeError::IntegerOverflow)
}

pub(crate) fn decode_oid(c: &[u8]) -> Result<Oid, DecodeError> {
    if c.is_empty() {
        return Err(DecodeError::BadOid);
    }
    let mut arcs: Vec<u32> = Vec::with_capacity(c.len().min(MAX_OID_ARCS) + 1);
    let mut acc: u64 = 0;
    let mut in_progress = false;
    for &b in c {
        if !in_progress && b == 0x80 {
            return Err(DecodeError::BadOid); // non-minimal sub-identifier
        }
        acc = (acc << 7) | u64::from(b & 0x7f);
        if acc > u64::from(u32::MAX) + 80 {
            return Err(DecodeError::BadOid);
        }
        if b & 0x80 != 0 {
            in_progress = true;
            continue;
        }
        in_progress = false;
        if arcs.is_empty() {
            let (a, rest) = match acc {
                0..40 => (0, acc),
                40..80 => (1, acc - 40),
                _ => (2, acc - 80),
            };
            arcs.push(a);
            arcs.push(u32::try_from(rest).map_err(|_| DecodeError::BadOid)?);
        } else {
            if arcs.len() >= MAX_OID_ARCS {
                return Err(DecodeError::BadOid);
            }
            arcs.push(u32::try_from(acc).map_err(|_| DecodeError::BadOid)?);
        }
        acc = 0;
    }
    if in_progress {
        return Err(DecodeError::BadOid);
    }
    Oid::from_vec(arcs)
}

/// Decode a value from its tag and content.
pub fn decode_value(t: u8, c: &[u8]) -> Result<Value, DecodeError> {
    let empty = |v: Value| {
        if c.is_empty() {
            Ok(v)
        } else {
            Err(DecodeError::BadNull)
        }
    };
    match t {
        tag::INTEGER => decode_int(c).map(Value::Integer),
        tag::OCTET_STRING => Ok(Value::OctetString(c.to_vec())),
        tag::NULL => empty(Value::Null),
        tag::OID => decode_oid(c).map(Value::ObjectId),
        tag::IP_ADDRESS => <[u8; 4]>::try_from(c)
            .map(Value::IpAddress)
            .map_err(|_| DecodeError::BadIpAddress),
        tag::COUNTER32 => decode_u32(c).map(Value::Counter32),
        tag::GAUGE32 => decode_u32(c).map(Value::Gauge32),
        tag::TIMETICKS => decode_u32(c).map(Value::TimeTicks),
        tag::OPAQUE => Ok(Value::Opaque(c.to_vec())),
        tag::COUNTER64 => decode_uint(c, 64).map(Value::Counter64),
        tag::NO_SUCH_OBJECT => empty(Value::NoSuchObject),
        tag::NO_SUCH_INSTANCE => empty(Value::NoSuchInstance),
        tag::END_OF_MIB_VIEW => empty(Value::EndOfMibView),
        other => Err(DecodeError::UnknownValueTag(other)),
    }
}

/// Bounds-checked TLV reader over `buf[pos..end]`. Offsets are absolute in
/// `buf`, which lets SNMPv3 locate the authentication parameters field.
#[derive(Debug, Clone)]
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    end: usize,
    depth: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            end: buf.len(),
            depth: 0,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.pos >= self.end
    }

    pub(crate) fn position(&self) -> usize {
        self.pos
    }

    pub(crate) fn finish(&self) -> Result<(), DecodeError> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(DecodeError::TrailingData)
        }
    }

    fn byte(&self, i: usize) -> Result<u8, DecodeError> {
        if i >= self.end {
            return Err(DecodeError::Truncated);
        }
        self.buf.get(i).copied().ok_or(DecodeError::Truncated)
    }

    pub(crate) fn peek_tag(&self) -> Result<u8, DecodeError> {
        self.byte(self.pos)
    }

    /// Read the next TLV header; returns the tag and the absolute content range.
    pub(crate) fn next_range(&mut self) -> Result<(u8, Range<usize>), DecodeError> {
        let t = self.byte(self.pos)?;
        if t & 0x1f == 0x1f {
            return Err(DecodeError::HighTagNumber);
        }
        let mut p = self.pos + 1;
        let first = self.byte(p)?;
        p += 1;
        let len = if first < 0x80 {
            usize::from(first)
        } else if first == 0x80 {
            return Err(DecodeError::IndefiniteLength);
        } else {
            let n = usize::from(first & 0x7f);
            if n > 4 {
                return Err(DecodeError::LengthTooLong);
            }
            let mut l: usize = 0;
            for _ in 0..n {
                l = (l << 8) | usize::from(self.byte(p)?);
                p += 1;
            }
            l
        };
        let stop = p.checked_add(len).ok_or(DecodeError::Truncated)?;
        if stop > self.end || stop > self.buf.len() {
            return Err(DecodeError::Truncated);
        }
        self.pos = stop;
        Ok((t, p..stop))
    }

    pub(crate) fn slice(&self, r: Range<usize>) -> Result<&'a [u8], DecodeError> {
        self.buf.get(r).ok_or(DecodeError::Truncated)
    }

    pub(crate) fn next_any(&mut self) -> Result<(u8, &'a [u8]), DecodeError> {
        let (t, r) = self.next_range()?;
        Ok((t, self.slice(r)?))
    }

    pub(crate) fn expect_range(&mut self, want: u8) -> Result<Range<usize>, DecodeError> {
        let (t, r) = self.next_range()?;
        if t != want {
            return Err(DecodeError::UnexpectedTag {
                expected: want,
                found: t,
            });
        }
        Ok(r)
    }

    pub(crate) fn expect(&mut self, want: u8) -> Result<&'a [u8], DecodeError> {
        let r = self.expect_range(want)?;
        self.slice(r)
    }

    /// Enter a TLV with tag `want`, returning a reader over its content.
    pub(crate) fn enter(&mut self, want: u8) -> Result<Reader<'a>, DecodeError> {
        let r = self.expect_range(want)?;
        self.sub(r)
    }

    pub(crate) fn sub(&self, r: Range<usize>) -> Result<Reader<'a>, DecodeError> {
        let depth = self.depth + 1;
        if depth > MAX_DEPTH {
            return Err(DecodeError::TooDeep);
        }
        if r.end > self.buf.len() || r.start > r.end {
            return Err(DecodeError::Truncated);
        }
        Ok(Reader {
            buf: self.buf,
            pos: r.start,
            end: r.end,
            depth,
        })
    }

    pub(crate) fn int(&mut self) -> Result<i64, DecodeError> {
        decode_int(self.expect(tag::INTEGER)?)
    }

    pub(crate) fn int_i32(&mut self) -> Result<i32, DecodeError> {
        i32::try_from(self.int()?).map_err(|_| DecodeError::IntegerOverflow)
    }

    pub(crate) fn octets(&mut self) -> Result<&'a [u8], DecodeError> {
        self.expect(tag::OCTET_STRING)
    }

    pub(crate) fn oid(&mut self) -> Result<Oid, DecodeError> {
        decode_oid(self.expect(tag::OID)?)
    }

    pub(crate) fn value(&mut self) -> Result<Value, DecodeError> {
        let (t, c) = self.next_any()?;
        if t & 0x20 != 0 {
            return Err(DecodeError::UnknownValueTag(t)); // constructed value
        }
        decode_value(t, c)
    }
}
