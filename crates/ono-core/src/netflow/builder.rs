//! Synthetic flow-export datagrams for fixtures, tests, the demo and the
//! loopback traffic generator: NetFlow v9 ([`PacketBuilder`]), NetFlow v5
//! ([`V5Builder`]), IPFIX ([`IpfixBuilder`]) and sFlow v5 ([`SflowBuilder`],
//! with [`frame`] for sampled packet headers). Builders produce well-formed
//! datagrams unless raw bytes or overrides are added deliberately.

use super::{field, ie};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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

// ---------------------------------------------------------------------------
// NetFlow v5
// ---------------------------------------------------------------------------

/// One 48-byte NetFlow v5 flow record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V5Record {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub next_hop: Ipv4Addr,
    pub input_if: u16,
    pub output_if: u16,
    pub packets: u32,
    pub bytes: u32,
    pub first_ms: u32,
    pub last_ms: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_flags: u8,
    pub protocol: u8,
    pub tos: u8,
    pub src_as: u16,
    pub dst_as: u16,
    pub src_mask: u8,
    pub dst_mask: u8,
}

impl Default for V5Record {
    fn default() -> Self {
        Self {
            src: Ipv4Addr::UNSPECIFIED,
            dst: Ipv4Addr::UNSPECIFIED,
            next_hop: Ipv4Addr::UNSPECIFIED,
            input_if: 0,
            output_if: 0,
            packets: 0,
            bytes: 0,
            first_ms: 0,
            last_ms: 0,
            src_port: 0,
            dst_port: 0,
            tcp_flags: 0,
            protocol: 0,
            tos: 0,
            src_as: 0,
            dst_as: 0,
            src_mask: 0,
            dst_mask: 0,
        }
    }
}

impl V5Record {
    pub fn encode(&self) -> Vec<u8> {
        let mut r = Vec::with_capacity(48);
        r.extend_from_slice(&self.src.octets());
        r.extend_from_slice(&self.dst.octets());
        r.extend_from_slice(&self.next_hop.octets());
        r.extend_from_slice(&self.input_if.to_be_bytes());
        r.extend_from_slice(&self.output_if.to_be_bytes());
        r.extend_from_slice(&self.packets.to_be_bytes());
        r.extend_from_slice(&self.bytes.to_be_bytes());
        r.extend_from_slice(&self.first_ms.to_be_bytes());
        r.extend_from_slice(&self.last_ms.to_be_bytes());
        r.extend_from_slice(&self.src_port.to_be_bytes());
        r.extend_from_slice(&self.dst_port.to_be_bytes());
        r.push(0);
        r.push(self.tcp_flags);
        r.push(self.protocol);
        r.push(self.tos);
        r.extend_from_slice(&self.src_as.to_be_bytes());
        r.extend_from_slice(&self.dst_as.to_be_bytes());
        r.push(self.src_mask);
        r.push(self.dst_mask);
        r.extend_from_slice(&[0, 0]);
        r
    }
}

/// Builds one NetFlow v5 datagram. `sequence` is the flow sequence: the
/// number of flows the exporter sent before this datagram.
#[derive(Debug, Clone)]
pub struct V5Builder {
    sequence: u32,
    sys_uptime_ms: u32,
    unix_secs: u32,
    unix_nsecs: u32,
    engine_type: u8,
    engine_id: u8,
    sampling: u16,
    count: Option<u16>,
    records: Vec<V5Record>,
    trailing: Vec<u8>,
}

impl V5Builder {
    pub fn new(sequence: u32) -> Self {
        Self {
            sequence,
            sys_uptime_ms: 60_000,
            unix_secs: 1_700_000_000,
            unix_nsecs: 0,
            engine_type: 0,
            engine_id: 0,
            sampling: 0,
            count: None,
            records: Vec::new(),
            trailing: Vec::new(),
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

    pub fn unix_nsecs(mut self, nsecs: u32) -> Self {
        self.unix_nsecs = nsecs;
        self
    }

    pub fn engine(mut self, engine_type: u8, engine_id: u8) -> Self {
        self.engine_type = engine_type;
        self.engine_id = engine_id;
        self
    }

    /// Sampling field: 2-bit mode, 14-bit 1-in-N interval (0 = unknown).
    pub fn sampling(mut self, mode: u8, interval: u16) -> Self {
        self.sampling = (u16::from(mode & 3) << 14) | (interval & 0x3fff);
        self
    }

    /// Override the header record count (default: records added).
    pub fn count(mut self, count: u16) -> Self {
        self.count = Some(count);
        self
    }

    pub fn record(mut self, record: V5Record) -> Self {
        self.records.push(record);
        self
    }

    pub fn records(mut self, records: &[V5Record]) -> Self {
        self.records.extend_from_slice(records);
        self
    }

    /// Append bytes after the records (for malformed-input fixtures).
    pub fn raw(mut self, bytes: &[u8]) -> Self {
        self.trailing.extend_from_slice(bytes);
        self
    }

    pub fn build(&self) -> Vec<u8> {
        let mut p = Vec::with_capacity(24 + 48 * self.records.len() + self.trailing.len());
        p.extend_from_slice(&5u16.to_be_bytes());
        let count = self
            .count
            .unwrap_or(u16::try_from(self.records.len()).unwrap_or(u16::MAX));
        p.extend_from_slice(&count.to_be_bytes());
        p.extend_from_slice(&self.sys_uptime_ms.to_be_bytes());
        p.extend_from_slice(&self.unix_secs.to_be_bytes());
        p.extend_from_slice(&self.unix_nsecs.to_be_bytes());
        p.extend_from_slice(&self.sequence.to_be_bytes());
        p.push(self.engine_type);
        p.push(self.engine_id);
        p.extend_from_slice(&self.sampling.to_be_bytes());
        for r in &self.records {
            p.extend(r.encode());
        }
        p.extend_from_slice(&self.trailing);
        p
    }
}

// ---------------------------------------------------------------------------
// IPFIX
// ---------------------------------------------------------------------------

/// One IPFIX field specifier (RFC 7011 section 3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpfixField {
    pub id: u16,
    /// Field length; [`ie::VARIABLE_LENGTH`] for variable-length fields.
    pub length: u16,
    pub enterprise: Option<u32>,
}

impl IpfixField {
    pub const fn new(id: u16, length: u16) -> Self {
        Self {
            id,
            length,
            enterprise: None,
        }
    }

    pub const fn variable(id: u16) -> Self {
        Self::new(id, ie::VARIABLE_LENGTH)
    }

    pub const fn enterprise(id: u16, length: u16, pen: u32) -> Self {
        Self {
            id,
            length,
            enterprise: Some(pen),
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        let id = if self.enterprise.is_some() {
            self.id | ie::ENTERPRISE_BIT
        } else {
            self.id
        };
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&self.length.to_be_bytes());
        if let Some(pen) = self.enterprise {
            out.extend_from_slice(&pen.to_be_bytes());
        }
    }
}

fn ipfix_fields(fields: &[(u16, u16)]) -> Vec<IpfixField> {
    fields
        .iter()
        .map(|&(id, l)| IpfixField::new(id, l))
        .collect()
}

/// Encode a variable-length field value with its RFC 7011 section 7 prefix.
/// Values longer than 65535 bytes are truncated.
pub fn ipfix_varlen(value: &[u8]) -> Vec<u8> {
    let value = &value[..value.len().min(65535)];
    let mut v = Vec::with_capacity(value.len() + 3);
    if value.len() < 255 {
        v.push(value.len() as u8);
    } else {
        v.push(255);
        v.extend_from_slice(&(value.len() as u16).to_be_bytes());
    }
    v.extend_from_slice(value);
    v
}

/// Builds one IPFIX message. `sequence` is the number of data records the
/// exporter sent in this observation domain before this message.
#[derive(Debug, Clone)]
pub struct IpfixBuilder {
    sequence: u32,
    domain: u32,
    export_time: u32,
    length: Option<u16>,
    body: Vec<u8>,
}

fn push_set(body: &mut Vec<u8>, id: u16, content: &[u8]) {
    body.extend_from_slice(&id.to_be_bytes());
    body.extend_from_slice(&((content.len() + 4).min(65535) as u16).to_be_bytes());
    body.extend_from_slice(content);
}

impl IpfixBuilder {
    pub fn new(sequence: u32, observation_domain: u32) -> Self {
        Self {
            sequence,
            domain: observation_domain,
            export_time: 1_700_000_000,
            length: None,
            body: Vec::new(),
        }
    }

    pub fn export_time(mut self, secs: u32) -> Self {
        self.export_time = secs;
        self
    }

    /// Override the header message length (default: actual length).
    pub fn length(mut self, length: u16) -> Self {
        self.length = Some(length);
        self
    }

    /// Template Set (ID 2) with one IANA-only template.
    pub fn template(self, id: u16, fields: &[(u16, u16)]) -> Self {
        self.template_fields(id, &ipfix_fields(fields))
    }

    /// Template Set (ID 2) with one template (enterprise / variable fields).
    pub fn template_fields(mut self, id: u16, fields: &[IpfixField]) -> Self {
        let mut c = Vec::new();
        c.extend_from_slice(&id.to_be_bytes());
        c.extend_from_slice(&(fields.len() as u16).to_be_bytes());
        for f in fields {
            f.encode(&mut c);
        }
        push_set(&mut self.body, 2, &c);
        self
    }

    /// Options Template Set (ID 3): scope fields first, then options fields.
    pub fn options_template(
        mut self,
        id: u16,
        scope: &[IpfixField],
        fields: &[IpfixField],
    ) -> Self {
        let mut c = Vec::new();
        c.extend_from_slice(&id.to_be_bytes());
        c.extend_from_slice(&((scope.len() + fields.len()) as u16).to_be_bytes());
        c.extend_from_slice(&(scope.len() as u16).to_be_bytes());
        for f in scope.iter().chain(fields) {
            f.encode(&mut c);
        }
        push_set(&mut self.body, 3, &c);
        self
    }

    /// Withdraw one data template (Template Set, field count 0).
    pub fn withdraw(mut self, id: u16) -> Self {
        let mut c = id.to_be_bytes().to_vec();
        c.extend_from_slice(&[0, 0]);
        push_set(&mut self.body, 2, &c);
        self
    }

    /// Withdraw one options template (Options Template Set, field count 0).
    pub fn withdraw_options(mut self, id: u16) -> Self {
        let mut c = id.to_be_bytes().to_vec();
        c.extend_from_slice(&[0, 0]);
        push_set(&mut self.body, 3, &c);
        self
    }

    /// Withdraw all data templates of the domain (template ID 2).
    pub fn withdraw_all(self) -> Self {
        self.withdraw(2)
    }

    /// Withdraw all options templates of the domain (template ID 3).
    pub fn withdraw_all_options(self) -> Self {
        self.withdraw_options(3)
    }

    /// Data Set; each record must already be encoded for its template.
    pub fn data(mut self, template_id: u16, records: &[Vec<u8>]) -> Self {
        push_set(&mut self.body, template_id, &records.concat());
        self
    }

    /// Append bytes verbatim (a whole Set, header included).
    pub fn raw(mut self, bytes: &[u8]) -> Self {
        self.body.extend_from_slice(bytes);
        self
    }

    pub fn build(&self) -> Vec<u8> {
        let mut p = Vec::with_capacity(16 + self.body.len());
        let len = self
            .length
            .unwrap_or((16 + self.body.len()).min(65535) as u16);
        p.extend_from_slice(&10u16.to_be_bytes());
        p.extend_from_slice(&len.to_be_bytes());
        p.extend_from_slice(&self.export_time.to_be_bytes());
        p.extend_from_slice(&self.sequence.to_be_bytes());
        p.extend_from_slice(&self.domain.to_be_bytes());
        p.extend_from_slice(&self.body);
        p
    }
}

/// A common IPFIX IPv4 template with absolute millisecond timestamps.
pub const STANDARD_IPFIX_V4_TEMPLATE: &[(u16, u16)] = &[
    (ie::SOURCE_IPV4_ADDRESS, 4),
    (ie::DESTINATION_IPV4_ADDRESS, 4),
    (ie::SOURCE_TRANSPORT_PORT, 2),
    (ie::DESTINATION_TRANSPORT_PORT, 2),
    (ie::PROTOCOL_IDENTIFIER, 1),
    (ie::TCP_CONTROL_BITS, 1),
    (ie::INGRESS_INTERFACE, 4),
    (ie::EGRESS_INTERFACE, 4),
    (ie::OCTET_DELTA_COUNT, 8),
    (ie::PACKET_DELTA_COUNT, 8),
    (ie::FLOW_START_MILLISECONDS, 8),
    (ie::FLOW_END_MILLISECONDS, 8),
];

/// One record for [`STANDARD_IPFIX_V4_TEMPLATE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpfixV4Record {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
    pub tcp_flags: u8,
    pub input_if: u32,
    pub output_if: u32,
    pub bytes: u64,
    pub packets: u64,
    pub start_ms: u64,
    pub end_ms: u64,
}

impl IpfixV4Record {
    pub fn encode(&self) -> Vec<u8> {
        let mut r = Vec::with_capacity(54);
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
        r.extend_from_slice(&self.start_ms.to_be_bytes());
        r.extend_from_slice(&self.end_ms.to_be_bytes());
        r
    }
}

// ---------------------------------------------------------------------------
// sFlow v5
// ---------------------------------------------------------------------------

/// One sFlow flow or counter record: `data_format = enterprise << 12 | format`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SflowRecord {
    pub enterprise: u32,
    pub format: u32,
    pub data: Vec<u8>,
}

fn xdr_opaque(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
    out.extend(std::iter::repeat_n(0, (4 - data.len() % 4) % 4));
}

fn xdr_address(out: &mut Vec<u8>, addr: Option<IpAddr>) {
    match addr {
        None => out.extend_from_slice(&0u32.to_be_bytes()),
        Some(IpAddr::V4(a)) => {
            out.extend_from_slice(&1u32.to_be_bytes());
            out.extend_from_slice(&a.octets());
        }
        Some(IpAddr::V6(a)) => {
            out.extend_from_slice(&2u32.to_be_bytes());
            out.extend_from_slice(&a.octets());
        }
    }
}

impl SflowRecord {
    pub fn new(enterprise: u32, format: u32, data: Vec<u8>) -> Self {
        Self {
            enterprise,
            format,
            data,
        }
    }

    /// Raw packet header record (0:1). `header_protocol`: 1 Ethernet,
    /// 11 IPv4, 12 IPv6.
    pub fn raw_header(
        header_protocol: u32,
        frame_length: u32,
        stripped: u32,
        header: &[u8],
    ) -> Self {
        let mut d = Vec::with_capacity(16 + header.len());
        d.extend_from_slice(&header_protocol.to_be_bytes());
        d.extend_from_slice(&frame_length.to_be_bytes());
        d.extend_from_slice(&stripped.to_be_bytes());
        xdr_opaque(&mut d, header);
        Self::new(0, 1, d)
    }

    /// Raw Ethernet header record carrying the whole `frame`; the frame
    /// length includes the 4-byte FCS the agent stripped.
    pub fn ethernet(frame: &[u8]) -> Self {
        Self::raw_header(1, frame.len() as u32 + 4, 4, frame)
    }

    /// Extended switch record (0:1001).
    pub fn extended_switch(src_vlan: u32, dst_vlan: u32) -> Self {
        let mut d = Vec::with_capacity(16);
        for v in [src_vlan, 0, dst_vlan, 0] {
            d.extend_from_slice(&v.to_be_bytes());
        }
        Self::new(0, 1001, d)
    }

    /// Extended router record (0:1002).
    pub fn extended_router(next_hop: Option<IpAddr>, src_mask: u32, dst_mask: u32) -> Self {
        let mut d = Vec::new();
        xdr_address(&mut d, next_hop);
        d.extend_from_slice(&src_mask.to_be_bytes());
        d.extend_from_slice(&dst_mask.to_be_bytes());
        Self::new(0, 1002, d)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&((self.enterprise << 12) | (self.format & 0xfff)).to_be_bytes());
        xdr_opaque(out, &self.data);
    }
}

/// A flow sample (0:1), or an expanded flow sample (0:3) when `expanded`.
/// `input` / `output` use the compact encoding: 2-bit format, 30-bit value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SflowFlowSample {
    pub expanded: bool,
    pub sequence: u32,
    pub source_id_type: u32,
    pub source_id_index: u32,
    pub sampling_rate: u32,
    pub sample_pool: u32,
    pub drops: u32,
    pub input: u32,
    pub output: u32,
    pub records: Vec<SflowRecord>,
}

impl Default for SflowFlowSample {
    fn default() -> Self {
        Self {
            expanded: false,
            sequence: 1,
            source_id_type: 0,
            source_id_index: 1,
            sampling_rate: 1,
            sample_pool: 1,
            drops: 0,
            input: 0,
            output: 0,
            records: Vec::new(),
        }
    }
}

/// sFlow generic interface counters (counter record 0:1), raw values.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SflowGenericCounters {
    pub if_index: u32,
    pub if_type: u32,
    pub speed: u64,
    pub direction: u32,
    /// Bit 0 admin up, bit 1 operational up.
    pub status: u32,
    pub in_octets: u64,
    pub in_unicast: u32,
    pub in_multicast: u32,
    pub in_broadcast: u32,
    pub in_discards: u32,
    pub in_errors: u32,
    pub in_unknown_protos: u32,
    pub out_octets: u64,
    pub out_unicast: u32,
    pub out_multicast: u32,
    pub out_broadcast: u32,
    pub out_discards: u32,
    pub out_errors: u32,
    pub promiscuous: u32,
}

impl SflowGenericCounters {
    pub fn record(&self) -> SflowRecord {
        let mut d = Vec::with_capacity(88);
        d.extend_from_slice(&self.if_index.to_be_bytes());
        d.extend_from_slice(&self.if_type.to_be_bytes());
        d.extend_from_slice(&self.speed.to_be_bytes());
        d.extend_from_slice(&self.direction.to_be_bytes());
        d.extend_from_slice(&self.status.to_be_bytes());
        d.extend_from_slice(&self.in_octets.to_be_bytes());
        for v in [
            self.in_unicast,
            self.in_multicast,
            self.in_broadcast,
            self.in_discards,
            self.in_errors,
            self.in_unknown_protos,
        ] {
            d.extend_from_slice(&v.to_be_bytes());
        }
        d.extend_from_slice(&self.out_octets.to_be_bytes());
        for v in [
            self.out_unicast,
            self.out_multicast,
            self.out_broadcast,
            self.out_discards,
            self.out_errors,
            self.promiscuous,
        ] {
            d.extend_from_slice(&v.to_be_bytes());
        }
        SflowRecord::new(0, 1, d)
    }
}

/// A counter sample (0:2), or an expanded counter sample (0:4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SflowCounterSample {
    pub expanded: bool,
    pub sequence: u32,
    pub source_id_type: u32,
    pub source_id_index: u32,
    pub records: Vec<SflowRecord>,
}

/// Builds one sFlow v5 datagram. `sequence` counts datagrams per agent and
/// sub-agent.
#[derive(Debug, Clone)]
pub struct SflowBuilder {
    agent: Option<IpAddr>,
    sub_agent_id: u32,
    sequence: u32,
    uptime_ms: u32,
    count: u32,
    count_override: Option<u32>,
    samples: Vec<u8>,
}

impl SflowBuilder {
    /// `agent: None` encodes address type 0 (unknown).
    pub fn new(agent: Option<IpAddr>, sub_agent_id: u32, sequence: u32) -> Self {
        Self {
            agent,
            sub_agent_id,
            sequence,
            uptime_ms: 60_000,
            count: 0,
            count_override: None,
            samples: Vec::new(),
        }
    }

    pub fn uptime(mut self, ms: u32) -> Self {
        self.uptime_ms = ms;
        self
    }

    /// Override the header sample count (default: samples added).
    pub fn sample_count(mut self, count: u32) -> Self {
        self.count_override = Some(count);
        self
    }

    pub fn flow_sample(self, s: &SflowFlowSample) -> Self {
        let mut d = Vec::new();
        d.extend_from_slice(&s.sequence.to_be_bytes());
        if s.expanded {
            d.extend_from_slice(&s.source_id_type.to_be_bytes());
            d.extend_from_slice(&s.source_id_index.to_be_bytes());
        } else {
            let id = (s.source_id_type << 24) | (s.source_id_index & 0x00ff_ffff);
            d.extend_from_slice(&id.to_be_bytes());
        }
        d.extend_from_slice(&s.sampling_rate.to_be_bytes());
        d.extend_from_slice(&s.sample_pool.to_be_bytes());
        d.extend_from_slice(&s.drops.to_be_bytes());
        if s.expanded {
            for v in [
                s.input >> 30,
                s.input & 0x3fff_ffff,
                s.output >> 30,
                s.output & 0x3fff_ffff,
            ] {
                d.extend_from_slice(&v.to_be_bytes());
            }
        } else {
            d.extend_from_slice(&s.input.to_be_bytes());
            d.extend_from_slice(&s.output.to_be_bytes());
        }
        d.extend_from_slice(&(s.records.len() as u32).to_be_bytes());
        for r in &s.records {
            r.encode(&mut d);
        }
        self.raw_sample(0, if s.expanded { 3 } else { 1 }, &d)
    }

    pub fn counter_sample(self, s: &SflowCounterSample) -> Self {
        let mut d = Vec::new();
        d.extend_from_slice(&s.sequence.to_be_bytes());
        if s.expanded {
            d.extend_from_slice(&s.source_id_type.to_be_bytes());
            d.extend_from_slice(&s.source_id_index.to_be_bytes());
        } else {
            let id = (s.source_id_type << 24) | (s.source_id_index & 0x00ff_ffff);
            d.extend_from_slice(&id.to_be_bytes());
        }
        d.extend_from_slice(&(s.records.len() as u32).to_be_bytes());
        for r in &s.records {
            r.encode(&mut d);
        }
        self.raw_sample(0, if s.expanded { 4 } else { 2 }, &d)
    }

    /// Any sample, given its enterprise, format and encoded body.
    pub fn raw_sample(mut self, enterprise: u32, format: u32, data: &[u8]) -> Self {
        self.samples
            .extend_from_slice(&((enterprise << 12) | (format & 0xfff)).to_be_bytes());
        xdr_opaque(&mut self.samples, data);
        self.count += 1;
        self
    }

    pub fn build(&self) -> Vec<u8> {
        let mut p = Vec::with_capacity(40 + self.samples.len());
        p.extend_from_slice(&5u32.to_be_bytes());
        xdr_address(&mut p, self.agent);
        p.extend_from_slice(&self.sub_agent_id.to_be_bytes());
        p.extend_from_slice(&self.sequence.to_be_bytes());
        p.extend_from_slice(&self.uptime_ms.to_be_bytes());
        p.extend_from_slice(&self.count_override.unwrap_or(self.count).to_be_bytes());
        p.extend_from_slice(&self.samples);
        p
    }
}

/// Synthetic packet headers for sFlow raw header records. Checksums are
/// left zero; the decoder does not verify them.
pub mod frame {
    use std::net::{Ipv4Addr, Ipv6Addr};

    pub const ETHERTYPE_IPV4: u16 = 0x0800;
    pub const ETHERTYPE_IPV6: u16 = 0x86dd;
    pub const ETHERTYPE_VLAN: u16 = 0x8100;

    /// Ethernet II frame header, optionally 802.1Q tagged, then `payload`.
    pub fn ethernet(vlan: Option<u16>, ethertype: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![0x02, 0, 0, 0, 0, 0x01, 0x02, 0, 0, 0, 0, 0x02];
        if let Some(id) = vlan {
            f.extend_from_slice(&ETHERTYPE_VLAN.to_be_bytes());
            f.extend_from_slice(&(id & 0x0fff).to_be_bytes());
        }
        f.extend_from_slice(&ethertype.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    /// IPv4 header (no options) followed by `l4`.
    pub fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, tos: u8, l4: &[u8]) -> Vec<u8> {
        let total = (20 + l4.len()).min(65535) as u16;
        let mut h = vec![0x45, tos];
        h.extend_from_slice(&total.to_be_bytes());
        h.extend_from_slice(&[0, 1, 0x40, 0, 64, protocol, 0, 0]);
        h.extend_from_slice(&src.octets());
        h.extend_from_slice(&dst.octets());
        h.extend_from_slice(l4);
        h
    }

    /// IPv6 header followed by `payload` (which may start with extension
    /// headers when `next_header` names one).
    pub fn ipv6(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        next_header: u8,
        traffic_class: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut h = vec![0x60 | (traffic_class >> 4), traffic_class << 4, 0, 0];
        h.extend_from_slice(&(payload.len().min(65535) as u16).to_be_bytes());
        h.push(next_header);
        h.push(64);
        h.extend_from_slice(&src.octets());
        h.extend_from_slice(&dst.octets());
        h.extend_from_slice(payload);
        h
    }

    /// 20-byte TCP header with the given flags byte.
    pub fn tcp(src_port: u16, dst_port: u16, flags: u8) -> Vec<u8> {
        let mut t = Vec::with_capacity(20);
        t.extend_from_slice(&src_port.to_be_bytes());
        t.extend_from_slice(&dst_port.to_be_bytes());
        t.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        t
    }

    /// 8-byte UDP header.
    pub fn udp(src_port: u16, dst_port: u16, payload_len: u16) -> Vec<u8> {
        let mut u = Vec::with_capacity(8);
        u.extend_from_slice(&src_port.to_be_bytes());
        u.extend_from_slice(&dst_port.to_be_bytes());
        u.extend_from_slice(&payload_len.saturating_add(8).to_be_bytes());
        u.extend_from_slice(&[0, 0]);
        u
    }

    /// 8-byte ICMP / ICMPv6 header.
    pub fn icmp(icmp_type: u8, code: u8) -> Vec<u8> {
        vec![icmp_type, code, 0, 0, 0, 1, 0, 1]
    }
}

/// An untagged Ethernet / IPv4 / TCP frame.
pub fn ethernet_ipv4_tcp(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    flags: u8,
) -> Vec<u8> {
    frame::ethernet(
        None,
        frame::ETHERTYPE_IPV4,
        &frame::ipv4(src, dst, 6, 0, &frame::tcp(src_port, dst_port, flags)),
    )
}

/// An untagged Ethernet / IPv6 / UDP frame.
pub fn ethernet_ipv6_udp(src: Ipv6Addr, dst: Ipv6Addr, src_port: u16, dst_port: u16) -> Vec<u8> {
    frame::ethernet(
        None,
        frame::ETHERTYPE_IPV6,
        &frame::ipv6(src, dst, 17, 0, &frame::udp(src_port, dst_port, 0)),
    )
}
