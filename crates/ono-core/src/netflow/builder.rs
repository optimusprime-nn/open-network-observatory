//! Synthetic NetFlow v9 packet construction for fixtures, tests and the
//! loopback traffic generator. Produces well-formed packets unless a raw
//! FlowSet is added deliberately.

use super::field;
use std::net::Ipv4Addr;

/// Builds one NetFlow v9 datagram.
#[derive(Debug, Clone)]
pub struct PacketBuilder {
    sequence: u32,
    source_id: u32,
    sys_uptime_ms: u32,
    unix_secs: u32,
    count: Option<u16>,
    records: u16,
    body: Vec<u8>,
}

fn push_padded_flowset(body: &mut Vec<u8>, id: u16, content: &[u8]) {
    let pad = (4 - (content.len() + 4) % 4) % 4;
    let len = 4 + content.len() + pad;
    body.extend_from_slice(&id.to_be_bytes());
    body.extend_from_slice(&(len as u16).to_be_bytes());
    body.extend_from_slice(content);
    body.extend(std::iter::repeat_n(0, pad));
}

fn fields_bytes(fields: &[(u16, u16)]) -> Vec<u8> {
    fields
        .iter()
        .flat_map(|(t, l)| t.to_be_bytes().into_iter().chain(l.to_be_bytes()))
        .collect()
}

impl PacketBuilder {
    pub fn new(sequence: u32, source_id: u32) -> Self {
        Self {
            sequence,
            source_id,
            sys_uptime_ms: 60_000,
            unix_secs: 1_700_000_000,
            count: None,
            records: 0,
            body: Vec::new(),
        }
    }

    pub fn uptime(mut self, ms: u32) -> Self {
        self.sys_uptime_ms = ms;
        self
    }

    pub fn unix_secs(mut self, secs: u32) -> Self {
        self.unix_secs = secs;
        self
    }

    /// Override the header record count (default: what was added).
    pub fn count(mut self, count: u16) -> Self {
        self.count = Some(count);
        self
    }

    /// Add a template FlowSet with one data template.
    pub fn template(mut self, id: u16, fields: &[(u16, u16)]) -> Self {
        let mut content = Vec::new();
        content.extend_from_slice(&id.to_be_bytes());
        content.extend_from_slice(&(fields.len() as u16).to_be_bytes());
        content.extend(fields_bytes(fields));
        push_padded_flowset(&mut self.body, 0, &content);
        self.records += 1;
        self
    }

    /// Add an options template FlowSet.
    pub fn options_template(
        mut self,
        id: u16,
        scope: &[(u16, u16)],
        options: &[(u16, u16)],
    ) -> Self {
        let mut content = Vec::new();
        content.extend_from_slice(&id.to_be_bytes());
        content.extend_from_slice(&((scope.len() * 4) as u16).to_be_bytes());
        content.extend_from_slice(&((options.len() * 4) as u16).to_be_bytes());
        content.extend(fields_bytes(scope));
        content.extend(fields_bytes(options));
        push_padded_flowset(&mut self.body, 1, &content);
        self.records += 1;
        self
    }

    /// Add a data FlowSet; each record must already match the template width.
    pub fn data(mut self, template_id: u16, records: &[Vec<u8>]) -> Self {
        let content: Vec<u8> = records.concat();
        push_padded_flowset(&mut self.body, template_id, &content);
        self.records += records.len() as u16;
        self
    }

    /// Add a FlowSet verbatim (header included) for malformed-input fixtures.
    pub fn raw(mut self, bytes: &[u8]) -> Self {
        self.body.extend_from_slice(bytes);
        self
    }

    pub fn build(&self) -> Vec<u8> {
        let mut p = Vec::with_capacity(20 + self.body.len());
        p.extend_from_slice(&9u16.to_be_bytes());
        p.extend_from_slice(&self.count.unwrap_or(self.records).to_be_bytes());
        p.extend_from_slice(&self.sys_uptime_ms.to_be_bytes());
        p.extend_from_slice(&self.unix_secs.to_be_bytes());
        p.extend_from_slice(&self.sequence.to_be_bytes());
        p.extend_from_slice(&self.source_id.to_be_bytes());
        p.extend_from_slice(&self.body);
        p
    }
}

/// A common IPv4 template used by the generator and tests.
pub const STANDARD_V4_TEMPLATE: &[(u16, u16)] = &[
    (field::IPV4_SRC_ADDR, 4),
    (field::IPV4_DST_ADDR, 4),
    (field::L4_SRC_PORT, 2),
    (field::L4_DST_PORT, 2),
    (field::PROTOCOL, 1),
    (field::TCP_FLAGS, 1),
    (field::INPUT_SNMP, 2),
    (field::OUTPUT_SNMP, 2),
    (field::IN_BYTES, 8),
    (field::IN_PKTS, 8),
    (field::FIRST_SWITCHED, 4),
    (field::LAST_SWITCHED, 4),
];

/// One record for [`STANDARD_V4_TEMPLATE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V4Record {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
    pub tcp_flags: u8,
    pub input_if: u16,
    pub output_if: u16,
    pub bytes: u64,
    pub packets: u64,
    pub first_ms: u32,
    pub last_ms: u32,
}

impl V4Record {
    pub fn encode(&self) -> Vec<u8> {
        let mut r = Vec::with_capacity(42);
        r.extend_from_slice(&self.src.octets());
        r.extend_from_slice(&self.dst.octets());
        r.extend_from_slice(&self.src_port.to_be_bytes());
        r.extend_from_slice(&self.dst_port.to_be_bytes());
        r.push(self.protocol);
        r.push(self.tcp_flags);
        r.extend_from_slice(&self.input_if.to_be_bytes());
        r.extend_from_slice(&self.output_if.to_be_bytes());
        r.extend_from_slice(&self.bytes.to_be_bytes());
        r.extend_from_slice(&self.packets.to_be_bytes());
        r.extend_from_slice(&self.first_ms.to_be_bytes());
        r.extend_from_slice(&self.last_ms.to_be_bytes());
        r
    }
}
