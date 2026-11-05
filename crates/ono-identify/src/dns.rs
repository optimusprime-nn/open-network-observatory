//! Minimal DNS message codec (RFC 1035 section 4.1) used by mDNS and NetBIOS.
//!
//! Decoding is strict about bounds and lenient about content:
//! - every offset is checked; truncated input is an error, never a panic;
//! - names are limited to 255 octets on the wire and labels to 63
//!   (RFC 1035 2.3.4); label types `01`/`10` (RFC 6891 / reserved) are rejected;
//! - compression pointers (RFC 1035 4.1.4) must point strictly *before* the
//!   start of the label run that contains them, so decoding always terminates;
//!   additionally at most [`MAX_POINTER_JUMPS`] jumps are followed;
//! - record counts are checked against the bytes actually present before any
//!   allocation (a question needs at least 5 bytes, a record at least 11), and
//!   capped at [`MAX_RECORDS`].
//!
//! Encoding compresses owner names and PTR targets (RFC 1035 4.1.4; allowed for
//! PTR by RFC 3597 4) but not SRV targets (RFC 2782 says they must not be).

use std::{
    collections::HashMap,
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
};

pub const TYPE_A: u16 = 1;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_SRV: u16 = 33;
pub const TYPE_ANY: u16 = 255;
pub const CLASS_IN: u16 = 1;
/// Top bit of QCLASS: unicast response requested (RFC 6762 5.4);
/// in a record's CLASS it is the cache-flush bit (RFC 6762 10.2).
pub const CLASS_TOP_BIT: u16 = 0x8000;
/// QR bit in the header flags: this message is a response.
pub const FLAG_RESPONSE: u16 = 0x8000;
/// AA bit in the header flags.
pub const FLAG_AUTHORITATIVE: u16 = 0x0400;

/// Largest message the decoder accepts (RFC 6762 17: 9000 bytes).
pub const MAX_MESSAGE: usize = 9000;
/// Upper bound on questions + records in one decoded message.
pub const MAX_RECORDS: usize = 512;
pub const MAX_POINTER_JUMPS: usize = 32;
const MAX_NAME_WIRE: usize = 255;
const MAX_LABEL: usize = 63;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsError {
    Truncated,
    MessageTooLarge,
    LabelTooLong,
    NameTooLong,
    /// Pointer not strictly backwards (would loop or point forward).
    BadPointer,
    TooManyJumps,
    BadLabelType,
    TooManyRecords,
    /// RDATA length does not match the record type, or RDATA overran.
    BadRdata,
}

impl fmt::Display for DnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Truncated => "truncated message",
            Self::MessageTooLarge => "message too large",
            Self::LabelTooLong => "label longer than 63 octets",
            Self::NameTooLong => "name longer than 255 octets",
            Self::BadPointer => "compression pointer does not point backwards",
            Self::TooManyJumps => "too many compression pointers",
            Self::BadLabelType => "unsupported label type",
            Self::TooManyRecords => "record count exceeds message size or limit",
            Self::BadRdata => "malformed record data",
        };
        f.write_str(s)
    }
}

impl std::error::Error for DnsError {}

/// A domain name as raw labels (labels may contain dots, spaces or UTF-8,
/// as DNS-SD instance names do — RFC 6763 4.3).
#[derive(Debug, Clone, PartialEq, Eq, Default, Hash)]
pub struct Name(pub Vec<Vec<u8>>);

impl Name {
    pub fn root() -> Self {
        Name(Vec::new())
    }

    /// Split a dotted name (no escapes). Empty labels are rejected except a
    /// single trailing dot.
    pub fn from_dotted(s: &str) -> Result<Self, DnsError> {
        let s = s.strip_suffix('.').unwrap_or(s);
        if s.is_empty() {
            return Ok(Self::root());
        }
        let mut labels = Vec::new();
        let mut wire = 1;
        for l in s.split('.') {
            if l.is_empty() {
                return Err(DnsError::BadLabelType);
            }
            if l.len() > MAX_LABEL {
                return Err(DnsError::LabelTooLong);
            }
            wire += 1 + l.len();
            if wire > MAX_NAME_WIRE {
                return Err(DnsError::NameTooLong);
            }
            labels.push(l.as_bytes().to_vec());
        }
        Ok(Name(labels))
    }

    /// Prepend one raw label.
    pub fn child(&self, label: &[u8]) -> Result<Self, DnsError> {
        if label.is_empty() {
            return Err(DnsError::BadLabelType);
        }
        if label.len() > MAX_LABEL {
            return Err(DnsError::LabelTooLong);
        }
        if self.wire_len() + 1 + label.len() > MAX_NAME_WIRE {
            return Err(DnsError::NameTooLong);
        }
        let mut labels = Vec::with_capacity(self.0.len() + 1);
        labels.push(label.to_vec());
        labels.extend(self.0.iter().cloned());
        Ok(Name(labels))
    }

    pub fn wire_len(&self) -> usize {
        1 + self.0.iter().map(|l| 1 + l.len()).sum::<usize>()
    }

    /// ASCII case-insensitive equality (RFC 1035 2.3.3).
    pub fn eq_ignore_case(&self, other: &Name) -> bool {
        self.0.len() == other.0.len()
            && self
                .0
                .iter()
                .zip(&other.0)
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    /// Does this name end with `suffix` (case-insensitive, whole labels)?
    pub fn ends_with(&self, suffix: &Name) -> bool {
        let n = suffix.0.len();
        n <= self.0.len()
            && self.0[self.0.len() - n..]
                .iter()
                .zip(&suffix.0)
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    /// The name without its first `n` labels.
    pub fn parent(&self, n: usize) -> Name {
        Name(self.0.get(n..).unwrap_or_default().to_vec())
    }

    /// The first label as lossy UTF-8.
    pub fn first_label(&self) -> Option<String> {
        self.0
            .first()
            .map(|l| String::from_utf8_lossy(l).into_owned())
    }
}

/// Dotted presentation form; `.` and `\` inside labels are backslash-escaped,
/// non-printable bytes are written `\DDD` (RFC 1035 5.1).
impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return f.write_str(".");
        }
        for (i, label) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            let text = String::from_utf8_lossy(label);
            for c in text.chars() {
                match c {
                    '.' | '\\' => write!(f, "\\{c}")?,
                    c if c.is_control() => write!(f, "\\{:03}", c as u32 & 0xff)?,
                    c => write!(f, "{c}")?,
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub name: Name,
    pub qtype: u16,
    /// Includes the unicast-response bit ([`CLASS_TOP_BIT`]) if set.
    pub qclass: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ptr(Name),
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: Name,
    },
    /// Character-strings (RFC 1035 3.3.14).
    Txt(Vec<Vec<u8>>),
    Other(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: Name,
    pub rtype: u16,
    /// Includes the cache-flush bit ([`CLASS_TOP_BIT`]) if set.
    pub class: u16,
    pub ttl: u32,
    pub data: RData,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Message {
    pub id: u16,
    pub flags: u16,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authorities: Vec<Record>,
    pub additionals: Vec<Record>,
}

impl Message {
    pub fn is_response(&self) -> bool {
        self.flags & FLAG_RESPONSE != 0
    }

    pub fn rcode(&self) -> u8 {
        (self.flags & 0x000f) as u8
    }

    /// Answers, authorities and additionals in order.
    pub fn records(&self) -> impl Iterator<Item = &Record> {
        self.answers
            .iter()
            .chain(&self.authorities)
            .chain(&self.additionals)
    }

    pub fn decode(buf: &[u8]) -> Result<Message, DnsError> {
        if buf.len() > MAX_MESSAGE {
            return Err(DnsError::MessageTooLarge);
        }
        let mut r = Reader::new(buf);
        let id = r.u16()?;
        let flags = r.u16()?;
        let qd = r.u16()? as usize;
        let an = r.u16()? as usize;
        let ns = r.u16()? as usize;
        let ar = r.u16()? as usize;
        let remaining = buf.len() - r.pos;
        let min = qd * 5 + (an + ns + ar) * 11;
        if min > remaining || qd + an + ns + ar > MAX_RECORDS {
            return Err(DnsError::TooManyRecords);
        }
        let mut questions = Vec::with_capacity(qd);
        for _ in 0..qd {
            let name = r.name()?;
            let qtype = r.u16()?;
            let qclass = r.u16()?;
            questions.push(Question {
                name,
                qtype,
                qclass,
            });
        }
        let mut section = |n: usize| -> Result<Vec<Record>, DnsError> {
            let mut out = Vec::with_capacity(n);
            for _ in 0..n {
                out.push(r.record()?);
            }
            Ok(out)
        };
        let answers = section(an)?;
        let authorities = section(ns)?;
        let additionals = section(ar)?;
        Ok(Message {
            id,
            flags,
            questions,
            answers,
            authorities,
            additionals,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, DnsError> {
        let count = |n: usize| u16::try_from(n).map_err(|_| DnsError::TooManyRecords);
        let mut w = Writer {
            buf: Vec::with_capacity(512),
            offsets: HashMap::new(),
        };
        w.u16(self.id);
        w.u16(self.flags);
        w.u16(count(self.questions.len())?);
        w.u16(count(self.answers.len())?);
        w.u16(count(self.authorities.len())?);
        w.u16(count(self.additionals.len())?);
        for q in &self.questions {
            w.name(&q.name, true)?;
            w.u16(q.qtype);
            w.u16(q.qclass);
        }
        for rec in self.records() {
            w.record(rec)?;
        }
        if w.buf.len() > MAX_MESSAGE {
            return Err(DnsError::MessageTooLarge);
        }
        Ok(w.buf)
    }
}

/// Bounds-checked cursor over a whole message (names may point anywhere
/// earlier in it).
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pub(crate) pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], DnsError> {
        let end = self.pos.checked_add(n).ok_or(DnsError::Truncated)?;
        let s = self.buf.get(self.pos..end).ok_or(DnsError::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    pub(crate) fn u16(&mut self) -> Result<u16, DnsError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, DnsError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Read a possibly-compressed name starting at `self.pos`.
    pub(crate) fn name(&mut self) -> Result<Name, DnsError> {
        let mut labels = Vec::new();
        let mut wire = 1usize;
        let mut pos = self.pos;
        // Start of the current run of labels; pointers must target before it.
        let mut run_start = pos;
        let mut jumps = 0usize;
        let mut resume: Option<usize> = None;
        loop {
            let len = *self.buf.get(pos).ok_or(DnsError::Truncated)?;
            match len & 0xc0 {
                0x00 if len == 0 => {
                    pos += 1;
                    break;
                }
                0x00 => {
                    let l = len as usize;
                    let start = pos + 1;
                    let label = self.buf.get(start..start + l).ok_or(DnsError::Truncated)?;
                    wire += 1 + l;
                    if wire > MAX_NAME_WIRE {
                        return Err(DnsError::NameTooLong);
                    }
                    labels.push(label.to_vec());
                    pos = start + l;
                }
                0xc0 => {
                    let lo = *self.buf.get(pos + 1).ok_or(DnsError::Truncated)?;
                    let target = ((len as usize & 0x3f) << 8) | lo as usize;
                    if target >= run_start {
                        return Err(DnsError::BadPointer);
                    }
                    jumps += 1;
                    if jumps > MAX_POINTER_JUMPS {
                        return Err(DnsError::TooManyJumps);
                    }
                    if resume.is_none() {
                        resume = Some(pos + 2);
                    }
                    pos = target;
                    run_start = target;
                }
                _ => return Err(DnsError::BadLabelType),
            }
        }
        self.pos = resume.unwrap_or(pos);
        Ok(Name(labels))
    }

    fn record(&mut self) -> Result<Record, DnsError> {
        let name = self.name()?;
        let rtype = self.u16()?;
        let class = self.u16()?;
        let ttl = self.u32()?;
        let rdlen = self.u16()? as usize;
        let start = self.pos;
        let end = start.checked_add(rdlen).ok_or(DnsError::Truncated)?;
        let rdata = self.buf.get(start..end).ok_or(DnsError::Truncated)?;
        let data = match rtype {
            TYPE_A => {
                let b: [u8; 4] = rdata.try_into().map_err(|_| DnsError::BadRdata)?;
                RData::A(Ipv4Addr::from(b))
            }
            TYPE_AAAA => {
                let b: [u8; 16] = rdata.try_into().map_err(|_| DnsError::BadRdata)?;
                RData::Aaaa(Ipv6Addr::from(b))
            }
            TYPE_PTR => {
                let target = self.name()?;
                if self.pos != end {
                    return Err(DnsError::BadRdata);
                }
                RData::Ptr(target)
            }
            TYPE_SRV => {
                let priority = self.u16()?;
                let weight = self.u16()?;
                let port = self.u16()?;
                let target = self.name()?;
                if self.pos != end {
                    return Err(DnsError::BadRdata);
                }
                RData::Srv {
                    priority,
                    weight,
                    port,
                    target,
                }
            }
            TYPE_TXT => {
                let mut strings = Vec::new();
                let mut i = 0usize;
                while i < rdata.len() {
                    let l = rdata[i] as usize;
                    let s = rdata.get(i + 1..i + 1 + l).ok_or(DnsError::BadRdata)?;
                    strings.push(s.to_vec());
                    i += 1 + l;
                }
                RData::Txt(strings)
            }
            _ => RData::Other(rdata.to_vec()),
        };
        self.pos = end;
        Ok(Record {
            name,
            rtype,
            class,
            ttl,
            data,
        })
    }
}

struct Writer {
    buf: Vec<u8>,
    /// Lower-cased label suffix -> offset of its first occurrence.
    offsets: HashMap<Vec<Vec<u8>>, u16>,
}

impl Writer {
    fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn name(&mut self, name: &Name, compress: bool) -> Result<(), DnsError> {
        if name.wire_len() > MAX_NAME_WIRE {
            return Err(DnsError::NameTooLong);
        }
        for i in 0..name.0.len() {
            let key: Vec<Vec<u8>> = name.0[i..].iter().map(|l| l.to_ascii_lowercase()).collect();
            if compress && let Some(&off) = self.offsets.get(&key) {
                self.u16(0xc000 | off);
                return Ok(());
            }
            let label = &name.0[i];
            if label.is_empty() {
                return Err(DnsError::BadLabelType);
            }
            if label.len() > MAX_LABEL {
                return Err(DnsError::LabelTooLong);
            }
            if compress && self.buf.len() < 0x3fff {
                self.offsets.entry(key).or_insert(self.buf.len() as u16);
            }
            self.buf.push(label.len() as u8);
            self.buf.extend_from_slice(label);
        }
        self.buf.push(0);
        Ok(())
    }

    fn record(&mut self, r: &Record) -> Result<(), DnsError> {
        self.name(&r.name, true)?;
        self.u16(r.rtype);
        self.u16(r.class);
        self.buf.extend_from_slice(&r.ttl.to_be_bytes());
        let len_at = self.buf.len();
        self.u16(0);
        match &r.data {
            RData::A(ip) => self.buf.extend_from_slice(&ip.octets()),
            RData::Aaaa(ip) => self.buf.extend_from_slice(&ip.octets()),
            RData::Ptr(n) => self.name(n, true)?,
            RData::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                self.u16(*priority);
                self.u16(*weight);
                self.u16(*port);
                self.name(target, false)?;
            }
            RData::Txt(strings) => {
                for s in strings {
                    let l = u8::try_from(s.len()).map_err(|_| DnsError::BadRdata)?;
                    self.buf.push(l);
                    self.buf.extend_from_slice(s);
                }
            }
            RData::Other(b) => self.buf.extend_from_slice(b),
        }
        let rdlen = u16::try_from(self.buf.len() - len_at - 2).map_err(|_| DnsError::BadRdata)?;
        self.buf[len_at..len_at + 2].copy_from_slice(&rdlen.to_be_bytes());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Name {
        Name::from_dotted(s).unwrap()
    }

    /// RFC 1035 4.1.1 header + 4.1.2 question; RFC 6762 5.4 QU bit.
    #[test]
    fn encode_ptr_query_bytes() {
        let m = Message {
            questions: vec![Question {
                name: n("1.0.0.127.in-addr.arpa"),
                qtype: TYPE_PTR,
                qclass: CLASS_IN | CLASS_TOP_BIT,
            }],
            ..Default::default()
        };
        let mut want = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        want.extend_from_slice(b"\x011\x010\x010\x03127\x07in-addr\x04arpa\x00");
        want.extend_from_slice(&[0x00, 0x0c, 0x80, 0x01]);
        assert_eq!(m.encode().unwrap(), want);
        assert_eq!(Message::decode(&want).unwrap(), m);
    }

    /// Hand-assembled response with compression pointers (RFC 1035 4.1.4).
    fn sample_response() -> Vec<u8> {
        let mut b = vec![0x00, 0x00, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 1];
        // offset 12: _services._dns-sd._udp.local
        b.extend_from_slice(b"\x09_services\x07_dns-sd\x04_udp\x05local\x00");
        assert_eq!(b.len(), 42);
        b.extend_from_slice(&[0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x11, 0x94, 0x00, 0x0c]);
        // offset 52: _ipp._tcp + pointer to "local" at offset 35 (0x23)
        b.extend_from_slice(b"\x04_ipp\x04_tcp\xc0\x23");
        assert_eq!(b.len(), 64);
        // printer.local A 192.168.1.20, cache-flush class
        b.extend_from_slice(b"\x07printer\xc0\x23");
        b.extend_from_slice(&[0x00, 0x01, 0x80, 0x01, 0, 0, 0, 0x78, 0, 4, 192, 168, 1, 20]);
        b
    }

    #[test]
    fn decode_compressed_response() {
        let m = Message::decode(&sample_response()).unwrap();
        assert!(m.is_response());
        assert_eq!(m.flags & FLAG_AUTHORITATIVE, FLAG_AUTHORITATIVE);
        assert_eq!(m.answers.len(), 1);
        let a = &m.answers[0];
        assert_eq!(a.name.to_string(), "_services._dns-sd._udp.local");
        assert_eq!(a.ttl, 4500);
        assert_eq!(a.data, RData::Ptr(n("_ipp._tcp.local")));
        let ad = &m.additionals[0];
        assert_eq!(ad.name, n("printer.local"));
        assert_eq!(ad.class, CLASS_IN | CLASS_TOP_BIT);
        assert_eq!(ad.data, RData::A(Ipv4Addr::new(192, 168, 1, 20)));
        // Re-encoding compresses identically to the hand-built message.
        assert_eq!(m.encode().unwrap(), sample_response());
    }

    #[test]
    fn round_trip_all_rdata() {
        let m = Message {
            id: 0xbeef,
            flags: FLAG_RESPONSE | FLAG_AUTHORITATIVE,
            questions: vec![],
            answers: vec![
                Record {
                    name: n("_ipp._tcp.local"),
                    rtype: TYPE_PTR,
                    class: CLASS_IN,
                    ttl: 4500,
                    data: RData::Ptr(
                        n("_ipp._tcp.local")
                            .child(b"Office Printer (2nd floor). v2")
                            .unwrap(),
                    ),
                },
                Record {
                    name: n("_ipp._tcp.local")
                        .child(b"Office Printer (2nd floor). v2")
                        .unwrap(),
                    rtype: TYPE_SRV,
                    class: CLASS_IN | CLASS_TOP_BIT,
                    ttl: 120,
                    data: RData::Srv {
                        priority: 0,
                        weight: 0,
                        port: 631,
                        target: n("prn.local"),
                    },
                },
                Record {
                    name: n("_ipp._tcp.local")
                        .child(b"Office Printer (2nd floor). v2")
                        .unwrap(),
                    rtype: TYPE_TXT,
                    class: CLASS_IN,
                    ttl: 4500,
                    data: RData::Txt(vec![
                        b"ty=HP LaserJet".to_vec(),
                        vec![],
                        b"rp=ipp/print".to_vec(),
                    ]),
                },
                Record {
                    name: n("prn.local"),
                    rtype: TYPE_AAAA,
                    class: CLASS_IN,
                    ttl: 120,
                    data: RData::Aaaa("fe80::1".parse().unwrap()),
                },
                Record {
                    name: n("prn.local"),
                    rtype: 47,
                    class: CLASS_IN,
                    ttl: 120,
                    data: RData::Other(vec![1, 2, 3]),
                },
            ],
            authorities: vec![],
            additionals: vec![],
        };
        let bytes = m.encode().unwrap();
        assert_eq!(Message::decode(&bytes).unwrap(), m);
        let shown = m.answers[0].data.clone();
        let RData::Ptr(name) = shown else { panic!() };
        assert_eq!(
            name.to_string(),
            "Office Printer (2nd floor)\\. v2._ipp._tcp.local"
        );
    }

    #[test]
    fn rejects_pointer_loops_and_forward_pointers() {
        // Name at 12 is a pointer to itself.
        let mut b = vec![
            0, 0, 0x84, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1,
        ];
        assert_eq!(Message::decode(&b), Err(DnsError::BadPointer));
        // Label then pointer back to the same label run (a -> a -> ...).
        b = vec![
            0, 0, 0x84, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0xc0, 0x0c, 0, 1, 0, 1,
        ];
        assert_eq!(Message::decode(&b), Err(DnsError::BadPointer));
        // Forward pointer.
        b = vec![
            0, 0, 0x84, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x10, 0, 1, 0, 1, 0,
        ];
        assert_eq!(Message::decode(&b), Err(DnsError::BadPointer));
        // Two names pointing at each other: second (at 16) -> 12, first -> 16.
        b = vec![
            0, 0, 0x84, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0xc0, 0x10, 0, 1, 0xc0, 0x0c, 0, 1, 0, 1,
        ];
        assert_eq!(Message::decode(&b), Err(DnsError::BadPointer));
    }

    #[test]
    fn rejects_malformed() {
        let hdr = |qd: u8, an: u8| vec![0, 0, 0x84, 0, 0, qd, 0, an, 0, 0, 0, 0];
        assert_eq!(Message::decode(&[0; 11]), Err(DnsError::Truncated));
        // Counts larger than the message can hold.
        assert_eq!(Message::decode(&hdr(0, 200)), Err(DnsError::TooManyRecords));
        let mut b = hdr(0xff, 0);
        b[4] = 0xff;
        b.resize(12 + 400, 0);
        assert_eq!(Message::decode(&b), Err(DnsError::TooManyRecords));
        // Extended label type 0x40.
        let mut b = hdr(1, 0);
        b.extend_from_slice(&[0x41, 0, 0, 1, 0, 1]);
        assert_eq!(Message::decode(&b), Err(DnsError::BadLabelType));
        // Label runs past the end.
        let mut b = hdr(1, 0);
        b.extend_from_slice(&[10, b'a', 0, 0, 1]);
        assert_eq!(Message::decode(&b), Err(DnsError::Truncated));
        // A record with 3-byte rdata.
        let mut b = hdr(0, 1);
        b.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 3, 1, 2, 3]);
        assert_eq!(Message::decode(&b), Err(DnsError::BadRdata));
        // PTR whose name overruns rdlength.
        let mut b = hdr(0, 1);
        b.extend_from_slice(&[0, 0, 12, 0, 1, 0, 0, 0, 1, 0, 1, 1, b'x', 0]);
        assert_eq!(Message::decode(&b), Err(DnsError::BadRdata));
        // TXT string longer than rdata.
        let mut b = hdr(0, 1);
        b.extend_from_slice(&[0, 0, 16, 0, 1, 0, 0, 0, 1, 0, 2, 5, b'x']);
        assert_eq!(Message::decode(&b), Err(DnsError::BadRdata));
        assert_eq!(
            Message::decode(&vec![0; MAX_MESSAGE + 1]),
            Err(DnsError::MessageTooLarge)
        );
    }

    #[test]
    fn name_limits() {
        assert_eq!(
            Name::from_dotted(&"a".repeat(64)),
            Err(DnsError::LabelTooLong)
        );
        let long = vec!["abcdefg"; 32].join(".");
        assert_eq!(Name::from_dotted(&long), Err(DnsError::NameTooLong));
        assert_eq!(Name::from_dotted("a..b"), Err(DnsError::BadLabelType));
        assert_eq!(Name::from_dotted("local.").unwrap(), n("local"));
        assert!(n("Foo.LOCAL").eq_ignore_case(&n("foo.local")));
        assert!(n("x._ipp._tcp.local").ends_with(&n("_TCP.local")));
        assert!(!n("local").ends_with(&n("_tcp.local")));
        // Decoded names longer than 255 octets are rejected.
        let mut b = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        for _ in 0..5 {
            b.push(63);
            b.extend_from_slice(&[b'a'; 63]);
        }
        b.push(0);
        b.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(Message::decode(&b), Err(DnsError::NameTooLong));
        // ... including when the length is reached through a pointer:
        // second record's owner is 254 octets of labels + pointer to "hello".
        let mut b = vec![0, 0, 0x84, 0, 0, 0, 0, 2, 0, 0, 0, 0];
        b.extend_from_slice(b"\x05hello\x00");
        b.extend_from_slice(&[0, 99, 0, 1, 0, 0, 0, 0, 0, 0]);
        for _ in 0..3 {
            b.push(63);
            b.extend_from_slice(&[b'a'; 63]);
        }
        b.push(60);
        b.extend_from_slice(&[b'b'; 60]);
        b.extend_from_slice(&[0xc0, 12]);
        b.extend_from_slice(&[0, 99, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(Message::decode(&b), Err(DnsError::NameTooLong));
    }

    #[test]
    fn fuzz_decoder() {
        let encoded_query = Message {
            id: 7,
            questions: vec![Question {
                name: n("_services._dns-sd._udp.local"),
                qtype: TYPE_PTR,
                qclass: 1,
            }],
            ..Default::default()
        }
        .encode()
        .unwrap();
        crate::fuzz::mutate_each(&[&sample_response(), &encoded_query], 4000, 0xd15, |b| {
            if let Ok(m) = Message::decode(b) {
                // Anything that decodes must re-encode (possibly differently).
                let _ = m.encode();
                for r in m.records() {
                    let _ = r.name.to_string();
                }
            }
        });
    }
}
