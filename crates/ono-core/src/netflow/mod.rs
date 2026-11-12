//! Strict, bounded flow-export decoder: NetFlow v5, NetFlow v9 (RFC 3954),
//! IPFIX (RFC 7011) and sFlow version 5.
//!
//! One [`Decoder`] accepts every supported protocol and detects which one a
//! datagram carries from its leading bytes (see [`detect`]). The decoder is
//! deterministic and independent of sockets and storage. Each datagram is
//! validated completely before any state changes: a packet that is rejected
//! leaves templates, sampling state and sequence tracking untouched.
//! Template, sampler and exporter tables are bounded and expire on inactivity.
//!
//! ```
//! use ono_core::netflow::{Decoder, FlowProtocol, builder::PacketBuilder, field};
//!
//! let exporter = "192.0.2.1:2055".parse().unwrap();
//! let packet = PacketBuilder::new(1, 7)
//!     .template(256, &[(field::IPV4_SRC_ADDR, 4), (field::IN_BYTES, 4)])
//!     .data(256, &[vec![192, 0, 2, 9, 0, 0, 3, 232]])
//!     .build();
//! let decoded = Decoder::default().decode(exporter, &packet).unwrap();
//! assert_eq!(decoded.protocol, FlowProtocol::NetflowV9);
//! assert_eq!(decoded.flows[0].bytes, Some(1000));
//! ```

pub mod builder;
pub mod field;
pub mod ie;
mod ipfix;
mod sequence;
mod sflow;
mod v5;
mod v9;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_detect;
#[cfg(test)]
mod tests_ipfix;
#[cfg(test)]
mod tests_sflow;
#[cfg(test)]
mod tests_v5;

pub use sequence::SequenceStatus;
use sequence::{Observation, SequenceState, SequenceUnit};

use std::{
    collections::HashMap,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};

/// The export protocol a datagram used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FlowProtocol {
    NetflowV5,
    NetflowV9,
    Ipfix,
    Sflow5,
}

impl FlowProtocol {
    pub const ALL: [FlowProtocol; 4] = [
        FlowProtocol::NetflowV5,
        FlowProtocol::NetflowV9,
        FlowProtocol::Ipfix,
        FlowProtocol::Sflow5,
    ];

    /// Stable lowercase name (`netflow-v5`, `netflow-v9`, `ipfix`, `sflow5`).
    pub fn name(self) -> &'static str {
        match self {
            Self::NetflowV5 => "netflow-v5",
            Self::NetflowV9 => "netflow-v9",
            Self::Ipfix => "ipfix",
            Self::Sflow5 => "sflow5",
        }
    }

    /// Conventional UDP collector port (2055 for NetFlow, 4739 IPFIX, 6343 sFlow).
    pub fn default_port(self) -> u16 {
        match self {
            Self::NetflowV5 | Self::NetflowV9 => 2055,
            Self::Ipfix => 4739,
            Self::Sflow5 => 6343,
        }
    }
}

impl fmt::Display for FlowProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Which protocols a [`Decoder`] accepts. Default: all of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Protocols {
    pub netflow_v5: bool,
    pub netflow_v9: bool,
    pub ipfix: bool,
    pub sflow5: bool,
}

impl Protocols {
    pub const ALL: Protocols = Protocols {
        netflow_v5: true,
        netflow_v9: true,
        ipfix: true,
        sflow5: true,
    };

    /// Accept exactly one protocol.
    pub fn only(protocol: FlowProtocol) -> Self {
        let mut p = Protocols {
            netflow_v5: false,
            netflow_v9: false,
            ipfix: false,
            sflow5: false,
        };
        *p.flag_mut(protocol) = true;
        p
    }

    pub fn allows(&self, protocol: FlowProtocol) -> bool {
        match protocol {
            FlowProtocol::NetflowV5 => self.netflow_v5,
            FlowProtocol::NetflowV9 => self.netflow_v9,
            FlowProtocol::Ipfix => self.ipfix,
            FlowProtocol::Sflow5 => self.sflow5,
        }
    }

    fn flag_mut(&mut self, protocol: FlowProtocol) -> &mut bool {
        match protocol {
            FlowProtocol::NetflowV5 => &mut self.netflow_v5,
            FlowProtocol::NetflowV9 => &mut self.netflow_v9,
            FlowProtocol::Ipfix => &mut self.ipfix,
            FlowProtocol::Sflow5 => &mut self.sflow5,
        }
    }
}

impl Default for Protocols {
    fn default() -> Self {
        Self::ALL
    }
}

/// Identify the export protocol of a datagram from its leading bytes.
///
/// NetFlow v5, v9 and IPFIX start with a 16-bit version (5, 9, 10). sFlow v5
/// starts with a 32-bit version 5 (`00 00 00 05`) followed by an agent
/// address type of 0 (unknown), 1 (IPv4) or 2 (IPv6), so the first two bytes
/// (`00 05` versus `00 00`) separate NetFlow v5 from sFlow v5.
pub fn detect(datagram: &[u8]) -> Option<FlowProtocol> {
    if datagram.len() < 2 {
        return None;
    }
    match be16(datagram) {
        5 => Some(FlowProtocol::NetflowV5),
        9 => Some(FlowProtocol::NetflowV9),
        10 => Some(FlowProtocol::Ipfix),
        0 if datagram.len() >= 8 && be32(datagram) == 5 && be32(&datagram[4..]) <= 2 => {
            Some(FlowProtocol::Sflow5)
        }
        _ => None,
    }
}

/// Limits and policies applied by [`Decoder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecoderConfig {
    /// Inactivity after which a cached template, sampler table or sequence
    /// tracker is discarded.
    pub template_ttl: Duration,
    /// Global cap on cached templates (data and options, NetFlow v9 and IPFIX).
    pub max_templates: usize,
    /// Cap on cached templates belonging to one exporter IP address.
    pub max_templates_per_exporter: usize,
    /// Cap on tracked (protocol, exporter IP, observation domain) entries.
    pub max_domains: usize,
    /// Cap on sampler entries remembered per observation domain.
    pub max_samplers_per_domain: usize,
    /// Maximum fields in one template.
    pub max_fields: usize,
    /// Maximum fixed record width in bytes (variable-length IPFIX fields
    /// count one byte towards this minimum).
    pub max_record_len: usize,
    /// Maximum decoded data + options + counter records in one datagram.
    pub max_records_per_packet: usize,
    /// How far behind the newest sequence number a packet may arrive and
    /// still be classified as late rather than as an exporter restart. In
    /// packets; for record-counting protocols the window is the span of
    /// records carried by this many recent datagrams (at least this many).
    pub reorder_window: u32,
    /// Protocols accepted; others are rejected with
    /// [`DecodeError::ProtocolDisabled`].
    pub protocols: Protocols,
}

impl Default for DecoderConfig {
    fn default() -> Self {
        Self {
            template_ttl: Duration::from_secs(1800),
            max_templates: 4096,
            max_templates_per_exporter: 512,
            max_domains: 4096,
            max_samplers_per_domain: 256,
            max_fields: 128,
            max_record_len: 4096,
            max_records_per_packet: 10_000,
            reorder_window: 64,
            protocols: Protocols::ALL,
        }
    }
}

/// Why a datagram was rejected. Rejection never changes decoder state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// Kept for API compatibility; the multi-protocol decoder reports
    /// [`DecodeError::UnknownProtocol`] instead.
    NotNetflowV9,
    /// The leading bytes match no supported protocol.
    UnknownProtocol,
    /// The protocol was recognised but is disabled in [`DecoderConfig`].
    ProtocolDisabled(FlowProtocol),
    Oversized,
    TruncatedHeader,
    /// A header length / count disagrees with the datagram size.
    InvalidLength {
        declared: usize,
        actual: usize,
    },
    /// NetFlow v5 record count outside 1..=30.
    InvalidRecordCount {
        count: u16,
    },
    TruncatedFlowSetHeader {
        offset: usize,
    },
    InvalidFlowSetLength {
        offset: usize,
        length: usize,
    },
    InvalidTemplate {
        template_id: u16,
        reason: &'static str,
    },
    TruncatedTemplate {
        flowset_offset: usize,
    },
    InvalidPadding {
        flowset_offset: usize,
    },
    /// An IPFIX data record (variable-length field) runs past its Set.
    TruncatedRecord {
        flowset_offset: usize,
    },
    /// Malformed sFlow sample or flow/counter record.
    InvalidSample {
        offset: usize,
        reason: &'static str,
    },
    /// sFlow agent address type other than 0, 1 or 2.
    InvalidAddressType(u32),
    TooManyRecords,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotNetflowV9 => write!(f, "not a NetFlow v9 packet"),
            Self::UnknownProtocol => write!(f, "not NetFlow v5/v9, IPFIX or sFlow v5"),
            Self::ProtocolDisabled(p) => write!(f, "{p} is disabled"),
            Self::Oversized => write!(f, "oversized datagram"),
            Self::TruncatedHeader => write!(f, "truncated packet header"),
            Self::InvalidLength { declared, actual } => {
                write!(f, "header declares {declared} bytes, datagram has {actual}")
            }
            Self::InvalidRecordCount { count } => write!(f, "invalid record count {count}"),
            Self::TruncatedFlowSetHeader { offset } => {
                write!(f, "truncated FlowSet header at byte {offset}")
            }
            Self::InvalidFlowSetLength { offset, length } => {
                write!(f, "invalid FlowSet length {length} at byte {offset}")
            }
            Self::InvalidTemplate {
                template_id,
                reason,
            } => write!(f, "invalid template {template_id}: {reason}"),
            Self::TruncatedTemplate { flowset_offset } => {
                write!(f, "truncated template in FlowSet at byte {flowset_offset}")
            }
            Self::InvalidPadding { flowset_offset } => {
                write!(f, "invalid padding in FlowSet at byte {flowset_offset}")
            }
            Self::TruncatedRecord { flowset_offset } => {
                write!(f, "truncated data record in Set at byte {flowset_offset}")
            }
            Self::InvalidSample { offset, reason } => {
                write!(f, "invalid sFlow sample at byte {offset}: {reason}")
            }
            Self::InvalidAddressType(t) => write!(f, "invalid sFlow agent address type {t}"),
            Self::TooManyRecords => write!(f, "too many records in one datagram"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// The export packet header, normalised across protocols.
///
/// | field | NetFlow v5 | NetFlow v9 | IPFIX | sFlow v5 |
/// | --- | --- | --- | --- | --- |
/// | `count` | flow records | records incl. templates | 0 (no count field) | samples (saturating) |
/// | `sys_uptime_ms` | uptime | uptime | 0 (not carried) | uptime |
/// | `unix_secs` | export time | export time | export time | 0 (not carried) |
/// | `sequence` | flows before this packet | packets | data records before this message | datagrams |
/// | `source_id` | `engine_type << 8 \| engine_id` | source ID | observation domain | sub-agent ID |
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketHeader {
    /// Records the exporter claims the packet carries (see table above).
    pub count: u16,
    pub sys_uptime_ms: u32,
    pub unix_secs: u32,
    /// Export sequence number; its unit depends on the protocol.
    pub sequence: u32,
    pub source_id: u32,
    /// NetFlow v5 residual nanoseconds of the export time.
    pub unix_nsecs: Option<u32>,
    /// NetFlow v5 engine type / slot.
    pub engine_type: Option<u8>,
    /// NetFlow v5 engine ID.
    pub engine_id: Option<u8>,
    /// NetFlow v5 sampling mode (top two bits of the sampling field).
    pub sampling_mode: Option<u8>,
}

impl PacketHeader {
    fn new(count: u16, sys_uptime_ms: u32, unix_secs: u32, sequence: u32, source_id: u32) -> Self {
        Self {
            count,
            sys_uptime_ms,
            unix_secs,
            sequence,
            source_id,
            unix_nsecs: None,
            engine_type: None,
            engine_id: None,
            sampling_mode: None,
        }
    }
}

/// One decoded flow record (or, for sFlow, one sampled packet). Fields the
/// export did not carry stay `None`; nothing is defaulted to zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flow {
    pub exporter: SocketAddr,
    /// Observation domain: see [`PacketHeader`] for each protocol's meaning.
    pub source_id: u32,
    /// Template ID (NetFlow v9 / IPFIX); 0 for NetFlow v5 and sFlow.
    pub template_id: u16,
    /// Export time from the packet header; 0 for sFlow, which carries none.
    pub unix_secs: u32,
    /// Exporter uptime at export; 0 for IPFIX, which carries none (use
    /// `start_ms` / `end_ms` there).
    pub sys_uptime_ms: u32,
    pub src: Option<IpAddr>,
    pub dst: Option<IpAddr>,
    pub next_hop: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub protocol: Option<u8>,
    pub tcp_flags: Option<u8>,
    pub tos: Option<u8>,
    pub src_mask: Option<u8>,
    pub dst_mask: Option<u8>,
    pub input_if: Option<u64>,
    pub output_if: Option<u64>,
    pub direction: Option<u8>,
    pub bytes: Option<u64>,
    pub packets: Option<u64>,
    /// Exporter uptime (ms) when the flow's first packet was switched
    /// (NetFlow v5/v9; IPFIX flowStartSysUpTime, relative to an uptime the
    /// IPFIX header does not carry).
    pub first_switched_ms: Option<u32>,
    pub last_switched_ms: Option<u32>,
    pub sampler_id: Option<u64>,
    /// 1-in-N sampling interval, from the record, the packet header (v5), the
    /// sample (sFlow) or options data. `None` means unknown, not unsampled;
    /// counters are never extrapolated.
    pub sampling_interval: Option<u64>,
    /// Which protocol produced this flow.
    pub export_protocol: FlowProtocol,
    /// Absolute flow start, Unix milliseconds. IPFIX only (from
    /// flowStart{Seconds,Milliseconds,DeltaMicroseconds}, or flowStartSysUpTime
    /// plus a known systemInitTimeMilliseconds); `None` for v5, v9 and sFlow.
    pub start_ms: Option<u64>,
    pub end_ms: Option<u64>,
    /// 802.1Q VLAN ID (v9 SRC_VLAN / IPFIX vlanId 58 / sFlow raw header tag).
    pub vlan: Option<u16>,
}

impl Flow {
    fn empty(
        exporter: SocketAddr,
        header: &PacketHeader,
        template_id: u16,
        protocol: FlowProtocol,
    ) -> Self {
        Self {
            exporter,
            source_id: header.source_id,
            template_id,
            unix_secs: header.unix_secs,
            sys_uptime_ms: header.sys_uptime_ms,
            src: None,
            dst: None,
            next_hop: None,
            src_port: None,
            dst_port: None,
            protocol: None,
            tcp_flags: None,
            tos: None,
            src_mask: None,
            dst_mask: None,
            input_if: None,
            output_if: None,
            direction: None,
            bytes: None,
            packets: None,
            first_switched_ms: None,
            last_switched_ms: None,
            sampler_id: None,
            sampling_interval: None,
            export_protocol: protocol,
            start_ms: None,
            end_ms: None,
            vlan: None,
        }
    }
}

/// One decoded options data record (NetFlow v9 / IPFIX). Only sampling and
/// timing options are interpreted; the scope is retained so consumers can
/// tell what it covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionsRecord {
    pub exporter: SocketAddr,
    pub source_id: u32,
    pub template_id: u16,
    /// (scope type, value) pairs. Values wider than 8 bytes are `None`.
    pub scope: Vec<(u16, Option<u64>)>,
    pub sampling_interval: Option<u64>,
    pub sampling_algorithm: Option<u8>,
    pub sampler_id: Option<u64>,
    pub sampler_mode: Option<u8>,
    pub sampler_random_interval: Option<u64>,
    /// IPFIX selectorId (302).
    pub selector_id: Option<u64>,
    /// IPFIX systemInitTimeMilliseconds (160).
    pub system_init_ms: Option<u64>,
}

/// sFlow generic interface counters (counter record enterprise 0, format 1),
/// one per counter sample. Counters an agent reports as all ones (the sFlow
/// convention for "not available") are `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceCounters {
    pub exporter: SocketAddr,
    /// sFlow agent address from the datagram header, if known.
    pub agent: Option<IpAddr>,
    pub sub_agent_id: u32,
    /// Exporter uptime of the datagram carrying the sample.
    pub sys_uptime_ms: u32,
    /// Counter sample sequence number (per data source).
    pub sample_sequence: u32,
    /// Data source type (0 = ifIndex) and index.
    pub source_id_type: u32,
    pub source_id_index: u32,
    pub if_index: u32,
    pub if_type: u32,
    /// Bits per second.
    pub speed: Option<u64>,
    /// 0 unknown, 1 full duplex, 2 half duplex, 3 in, 4 out.
    pub direction: u32,
    pub admin_up: bool,
    pub oper_up: bool,
    pub in_octets: Option<u64>,
    pub in_unicast: Option<u32>,
    pub in_multicast: Option<u32>,
    pub in_broadcast: Option<u32>,
    pub in_discards: Option<u32>,
    pub in_errors: Option<u32>,
    pub in_unknown_protos: Option<u32>,
    pub out_octets: Option<u64>,
    pub out_unicast: Option<u32>,
    pub out_multicast: Option<u32>,
    pub out_broadcast: Option<u32>,
    pub out_discards: Option<u32>,
    pub out_errors: Option<u32>,
    pub promiscuous: Option<u32>,
}

/// Everything decoded from one accepted datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub exporter: SocketAddr,
    pub protocol: FlowProtocol,
    pub header: PacketHeader,
    /// sFlow agent address; `None` for NetFlow/IPFIX or address type 0.
    pub agent: Option<IpAddr>,
    pub flows: Vec<Flow>,
    pub options: Vec<OptionsRecord>,
    /// sFlow counter samples with generic interface counters.
    pub interface_counters: Vec<InterfaceCounters>,
    pub templates_learned: u32,
    /// IPFIX template withdrawal records processed.
    pub template_withdrawals: u32,
    /// Data FlowSets skipped because their template is not (yet) known.
    pub unknown_template_flowsets: u32,
    pub sequence: SequenceStatus,
    /// The header record count disagreed with what was decoded. Only checked
    /// for NetFlow v9 when every FlowSet was understood. Diagnostic only.
    pub count_mismatch: bool,
    /// FlowSets ending in non-zero padding (accepted: only the sender is
    /// asked to zero it; MikroTik does not). Diagnostic only.
    pub nonzero_padding: u32,
}

impl Packet {
    fn new(exporter: SocketAddr, protocol: FlowProtocol, header: PacketHeader) -> Self {
        Self {
            exporter,
            protocol,
            header,
            agent: None,
            flows: Vec::new(),
            options: Vec::new(),
            interface_counters: Vec::new(),
            templates_learned: 0,
            template_withdrawals: 0,
            unknown_template_flowsets: 0,
            sequence: SequenceStatus::First,
            count_mismatch: false,
            nonzero_padding: 0,
        }
    }

    fn records(&self) -> usize {
        self.flows.len() + self.options.len() + self.interface_counters.len()
    }
}

/// Per-protocol counters (all count up from zero).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProtocolStats {
    pub packets: u64,
    /// Rejected datagrams recognised as this protocol.
    pub malformed: u64,
    pub flows: u64,
    pub sequence_gaps: u64,
    /// Units reported missing by gaps: packets for v9 and sFlow, flow records
    /// for v5 and IPFIX. An upper bound; late arrivals are not subtracted.
    pub sequence_missing: u64,
    pub sequence_late: u64,
    pub sequence_duplicates: u64,
    pub exporter_restarts: u64,
}

/// Decoder counters. `templates_cached` and `domains_tracked` are gauges;
/// everything else counts up from zero. The un-prefixed counters are totals
/// across all protocols; the `netflow_v5` .. `sflow5` blocks split them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DecoderStats {
    pub packets: u64,
    /// Every rejected datagram, whatever the reason (including unknown and
    /// disabled protocols).
    pub malformed: u64,
    pub flows: u64,
    pub options_records: u64,
    pub templates_learned: u64,
    pub templates_expired: u64,
    pub templates_evicted: u64,
    pub unknown_template_flowsets: u64,
    pub reserved_flowsets: u64,
    pub sequence_gaps: u64,
    /// Sum of units reported missing by gaps (see [`ProtocolStats`] for the
    /// unit of each protocol). An upper bound on loss.
    pub sequence_missing: u64,
    pub sequence_late: u64,
    pub sequence_duplicates: u64,
    pub exporter_restarts: u64,
    pub count_mismatches: u64,
    /// FlowSets that ended in non-zero padding (accepted).
    pub nonzero_padding: u64,
    pub templates_cached: u64,
    pub domains_tracked: u64,
    /// Datagrams whose leading bytes matched no supported protocol.
    pub unknown_protocol: u64,
    /// Datagrams of a protocol disabled in the configuration.
    pub disabled_protocol: u64,
    pub template_withdrawals: u64,
    /// sFlow generic interface counter records decoded.
    pub interface_counters: u64,
    /// sFlow samples / records and IPFIX sets skipped as unsupported formats.
    pub unsupported_records: u64,
    pub netflow_v5: ProtocolStats,
    pub netflow_v9: ProtocolStats,
    pub ipfix: ProtocolStats,
    pub sflow5: ProtocolStats,
}

impl DecoderStats {
    pub fn protocol(&self, protocol: FlowProtocol) -> &ProtocolStats {
        match protocol {
            FlowProtocol::NetflowV5 => &self.netflow_v5,
            FlowProtocol::NetflowV9 => &self.netflow_v9,
            FlowProtocol::Ipfix => &self.ipfix,
            FlowProtocol::Sflow5 => &self.sflow5,
        }
    }

    fn protocol_mut(&mut self, protocol: FlowProtocol) -> &mut ProtocolStats {
        match protocol {
            FlowProtocol::NetflowV5 => &mut self.netflow_v5,
            FlowProtocol::NetflowV9 => &mut self.netflow_v9,
            FlowProtocol::Ipfix => &mut self.ipfix,
            FlowProtocol::Sflow5 => &mut self.sflow5,
        }
    }
}

type TemplateKey = (FlowProtocol, IpAddr, u32, u16);
type DomainKey = (FlowProtocol, IpAddr, u32);

fn domain_of(key: &TemplateKey) -> DomainKey {
    (key.0, key.1, key.2)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TemplateKind {
    Data,
    Options { scope_fields: usize },
}

impl TemplateKind {
    fn is_options(self) -> bool {
        matches!(self, TemplateKind::Options { .. })
    }
}

/// One template field. `width: None` is an IPFIX variable-length field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FieldSpec {
    id: u16,
    /// Private enterprise number; 0 for IANA / NetFlow v9 fields.
    enterprise: u32,
    width: Option<usize>,
}

#[derive(Debug, Clone)]
struct Template {
    kind: TemplateKind,
    fields: Vec<FieldSpec>,
    /// Minimum record length (exact length when no field is variable).
    min_length: usize,
    last_seen: Instant,
}

#[derive(Debug, Clone)]
enum TemplateOp {
    Insert(TemplateKey, Template),
    Remove(TemplateKey),
    /// IPFIX "withdraw all" for one domain and template kind.
    RemoveAll {
        domain: DomainKey,
        options: bool,
    },
}

#[derive(Debug, Clone, Default)]
struct SamplingState {
    default_interval: Option<u64>,
    samplers: HashMap<u64, u64>,
}

#[derive(Debug, Clone)]
struct DomainState {
    sequence: SequenceState,
    sampling: SamplingState,
    /// IPFIX systemInitTimeMilliseconds, from options data.
    system_init_ms: Option<u64>,
    last_seen: Instant,
}

/// Changes produced by validating a packet, applied only on success.
struct Staged {
    domain: DomainKey,
    unit: SequenceUnit,
    obs: Observation,
    ops: Vec<TemplateOp>,
    touched: Vec<TemplateKey>,
    sampling: SamplingState,
    system_init_ms: Option<u64>,
    restart: bool,
    reserved_flowsets: u32,
    unsupported_records: u32,
}

impl Staged {
    fn new(domain: DomainKey, unit: SequenceUnit, obs: Observation, restart: bool) -> Self {
        Self {
            domain,
            unit,
            obs,
            ops: Vec::new(),
            touched: Vec::new(),
            sampling: SamplingState::default(),
            system_init_ms: None,
            restart,
            reserved_flowsets: 0,
            unsupported_records: 0,
        }
    }
}

/// Stateful multi-protocol flow decoder. One decoder serves many exporters.
#[derive(Debug, Default)]
pub struct Decoder {
    config: DecoderConfig,
    templates: HashMap<TemplateKey, Template>,
    domains: HashMap<DomainKey, DomainState>,
    stats: DecoderStats,
    last_sweep: Option<Instant>,
}

fn be16(x: &[u8]) -> u16 {
    u16::from_be_bytes([x[0], x[1]])
}

fn be32(x: &[u8]) -> u32 {
    u32::from_be_bytes([x[0], x[1], x[2], x[3]])
}

fn be64(x: &[u8]) -> u64 {
    u64::from_be_bytes([x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7]])
}

/// Unsigned big-endian integer of 1..=8 bytes.
fn number(x: &[u8]) -> Option<u64> {
    if x.is_empty() || x.len() > 8 {
        return None;
    }
    Some(x.iter().fold(0u64, |v, b| (v << 8) | u64::from(*b)))
}

fn all_zero(x: &[u8]) -> bool {
    x.iter().all(|&b| b == 0)
}

fn ipv4(v: &[u8]) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(v[0], v[1], v[2], v[3]))
}

fn ipv6(v: &[u8]) -> Option<IpAddr> {
    <[u8; 16]>::try_from(v)
        .ok()
        .map(|b| IpAddr::V6(Ipv6Addr::from(b)))
}

/// Split one template record off the front of `data`, filling `out` with
/// each field's value. Returns the record length, or `None` if the record
/// does not fit. Variable-length fields use the RFC 7011 section 7 prefix:
/// one length byte, or 255 followed by a two-byte length.
fn split_record<'t, 'd>(
    template: &'t Template,
    data: &'d [u8],
    out: &mut Vec<(&'t FieldSpec, &'d [u8])>,
) -> Option<usize> {
    out.clear();
    let mut q = 0usize;
    for f in &template.fields {
        let width = match f.width {
            Some(w) => w,
            None => {
                let first = usize::from(*data.get(q)?);
                q += 1;
                if first < 255 {
                    first
                } else {
                    let l = data.get(q..q.checked_add(2)?)?;
                    q += 2;
                    usize::from(be16(l))
                }
            }
        };
        let end = q.checked_add(width)?;
        out.push((f, data.get(q..end)?));
        q = end;
    }
    Some(q)
}

impl Decoder {
    pub fn new(config: DecoderConfig) -> Self {
        Self {
            config,
            ..Self::default()
        }
    }

    pub fn config(&self) -> &DecoderConfig {
        &self.config
    }

    pub fn stats(&self) -> DecoderStats {
        let mut stats = self.stats;
        stats.templates_cached = self.templates.len() as u64;
        stats.domains_tracked = self.domains.len() as u64;
        stats
    }

    /// Decode one datagram received from `exporter` now.
    pub fn decode(&mut self, exporter: SocketAddr, packet: &[u8]) -> Result<Packet, DecodeError> {
        self.decode_at(exporter, packet, Instant::now())
    }

    /// Decode one datagram, using `now` as the receive instant (for expiry).
    pub fn decode_at(
        &mut self,
        exporter: SocketAddr,
        packet: &[u8],
        now: Instant,
    ) -> Result<Packet, DecodeError> {
        self.sweep(now);
        let Some(protocol) = detect(packet) else {
            self.stats.malformed += 1;
            self.stats.unknown_protocol += 1;
            return Err(DecodeError::UnknownProtocol);
        };
        if !self.config.protocols.allows(protocol) {
            self.stats.malformed += 1;
            self.stats.disabled_protocol += 1;
            return Err(DecodeError::ProtocolDisabled(protocol));
        }
        let result = if packet.len() > 65535 {
            Err(DecodeError::Oversized)
        } else {
            match protocol {
                FlowProtocol::NetflowV5 => self.validate_v5(exporter, packet),
                FlowProtocol::NetflowV9 => self.validate_v9(exporter, packet),
                FlowProtocol::Ipfix => self.validate_ipfix(exporter, packet),
                FlowProtocol::Sflow5 => self.validate_sflow(exporter, packet),
            }
        };
        match result {
            Ok((decoded, staged)) => {
                self.commit(&decoded, staged, now);
                Ok(decoded)
            }
            Err(err) => {
                self.stats.malformed += 1;
                self.stats.protocol_mut(protocol).malformed += 1;
                Err(err)
            }
        }
    }

    /// Expire idle state at most once per second.
    fn sweep(&mut self, now: Instant) {
        if self
            .last_sweep
            .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(1))
        {
            return;
        }
        self.last_sweep = Some(now);
        let ttl = self.config.template_ttl;
        let before = self.templates.len();
        self.templates
            .retain(|_, t| now.saturating_duration_since(t.last_seen) < ttl);
        self.stats.templates_expired += (before - self.templates.len()) as u64;
        self.domains
            .retain(|_, d| now.saturating_duration_since(d.last_seen) < ttl);
    }

    /// Classify the sequence before parsing (restart decides whether cached
    /// templates are usable).
    fn pre_classify(
        &self,
        domain: &DomainKey,
        obs: Observation,
        unit: SequenceUnit,
    ) -> SequenceStatus {
        sequence::classify(
            self.domains.get(domain).map(|d| &d.sequence),
            obs,
            unit,
            self.config.reorder_window,
        )
    }

    fn lookup<'a>(&'a self, staged: &'a Staged, key: &TemplateKey) -> Option<&'a Template> {
        let mut cleared_data = false;
        let mut cleared_options = false;
        let cleared = |t: &Template, data: bool, options: bool| {
            if t.kind.is_options() { options } else { data }
        };
        for op in staged.ops.iter().rev() {
            match op {
                TemplateOp::Insert(k, t) if k == key => {
                    return (!cleared(t, cleared_data, cleared_options)).then_some(t);
                }
                TemplateOp::Remove(k) if k == key => return None,
                TemplateOp::RemoveAll { domain, options } if *domain == domain_of(key) => {
                    if *options {
                        cleared_options = true;
                    } else {
                        cleared_data = true;
                    }
                }
                _ => {}
            }
        }
        if staged.restart {
            return None;
        }
        self.templates
            .get(key)
            .filter(|t| !cleared(t, cleared_data, cleared_options))
    }

    fn sampling_interval(&self, staged: &Staged, sampler: Option<u64>) -> Option<u64> {
        let committed = if staged.restart {
            None
        } else {
            self.domains.get(&staged.domain).map(|d| &d.sampling)
        };
        if let Some(id) = sampler {
            staged
                .sampling
                .samplers
                .get(&id)
                .or_else(|| committed.and_then(|s| s.samplers.get(&id)))
                .copied()
        } else {
            staged
                .sampling
                .default_interval
                .or_else(|| committed.and_then(|s| s.default_interval))
        }
    }

    fn system_init_ms(&self, staged: &Staged) -> Option<u64> {
        staged.system_init_ms.or_else(|| {
            if staged.restart {
                None
            } else {
                self.domains
                    .get(&staged.domain)
                    .and_then(|d| d.system_init_ms)
            }
        })
    }

    /// Remember sampling information carried by an options record.
    fn stage_sampling(&self, staged: &mut Staged, rec: &OptionsRecord) {
        let max = self.config.max_samplers_per_domain;
        let insert = |staged: &mut Staged, id: u64, interval: u64| {
            if staged.sampling.samplers.len() < max || staged.sampling.samplers.contains_key(&id) {
                staged.sampling.samplers.insert(id, interval);
            }
        };
        let sampler = rec.sampler_id.or(rec.selector_id);
        if let Some(interval) = rec.sampling_interval {
            match sampler {
                Some(id) => insert(staged, id, interval),
                None => staged.sampling.default_interval = Some(interval),
            }
        }
        if let (Some(id), Some(interval)) = (sampler, rec.sampler_random_interval)
            && rec.sampling_interval.is_none()
        {
            insert(staged, id, interval);
        }
        if let Some(init) = rec.system_init_ms {
            staged.system_init_ms = Some(init);
        }
    }

    fn check_record_limit(&self, out: &Packet) -> Result<(), DecodeError> {
        if out.records() >= self.config.max_records_per_packet {
            return Err(DecodeError::TooManyRecords);
        }
        Ok(())
    }

    fn commit(&mut self, packet: &Packet, mut staged: Staged, now: Instant) {
        let domain = staged.domain;
        let s = &mut self.stats;
        s.packets += 1;
        s.flows += packet.flows.len() as u64;
        s.options_records += packet.options.len() as u64;
        s.interface_counters += packet.interface_counters.len() as u64;
        s.templates_learned += u64::from(packet.templates_learned);
        s.template_withdrawals += u64::from(packet.template_withdrawals);
        s.unknown_template_flowsets += u64::from(packet.unknown_template_flowsets);
        s.reserved_flowsets += u64::from(staged.reserved_flowsets);
        s.unsupported_records += u64::from(staged.unsupported_records);
        s.count_mismatches += u64::from(packet.count_mismatch);
        s.nonzero_padding += u64::from(packet.nonzero_padding);
        match packet.sequence {
            SequenceStatus::Gap { missing } => {
                s.sequence_gaps += 1;
                s.sequence_missing += u64::from(missing);
            }
            SequenceStatus::Late { .. } => s.sequence_late += 1,
            SequenceStatus::Duplicate => s.sequence_duplicates += 1,
            SequenceStatus::Restart => s.exporter_restarts += 1,
            SequenceStatus::First | SequenceStatus::InOrder => {}
        }
        let p = s.protocol_mut(packet.protocol);
        p.packets += 1;
        p.flows += packet.flows.len() as u64;
        match packet.sequence {
            SequenceStatus::Gap { missing } => {
                p.sequence_gaps += 1;
                p.sequence_missing += u64::from(missing);
            }
            SequenceStatus::Late { .. } => p.sequence_late += 1,
            SequenceStatus::Duplicate => p.sequence_duplicates += 1,
            SequenceStatus::Restart => p.exporter_restarts += 1,
            SequenceStatus::First | SequenceStatus::InOrder => {}
        }

        if staged.restart {
            self.templates.retain(|k, _| domain_of(k) != domain);
            if let Some(d) = self.domains.get_mut(&domain) {
                d.sampling = SamplingState::default();
                d.system_init_ms = None;
            }
        }
        staged.touched.sort_unstable();
        staged.touched.dedup();
        for key in &staged.touched {
            if let Some(t) = self.templates.get_mut(key) {
                t.last_seen = now;
            }
        }
        for op in staged.ops {
            match op {
                TemplateOp::Insert(key, mut template) => {
                    template.last_seen = now;
                    if !self.templates.contains_key(&key) {
                        self.make_room(key.1);
                    }
                    self.templates.insert(key, template);
                }
                TemplateOp::Remove(key) => {
                    self.templates.remove(&key);
                }
                TemplateOp::RemoveAll { domain, options } => {
                    self.templates
                        .retain(|k, t| !(domain_of(k) == domain && t.kind.is_options() == options));
                }
            }
        }

        if !self.domains.contains_key(&domain)
            && self.domains.len() >= self.config.max_domains
            && let Some(oldest) = self
                .domains
                .iter()
                .min_by_key(|(_, d)| d.last_seen)
                .map(|(k, _)| *k)
        {
            self.domains.remove(&oldest);
        }
        let max_samplers = self.config.max_samplers_per_domain;
        let d = self.domains.entry(domain).or_insert_with(|| DomainState {
            sequence: SequenceState::default(),
            sampling: SamplingState::default(),
            system_init_ms: None,
            last_seen: now,
        });
        d.last_seen = now;
        d.sequence.update(
            packet.sequence,
            staged.obs,
            staged.unit,
            self.config.reorder_window,
        );
        if let Some(interval) = staged.sampling.default_interval {
            d.sampling.default_interval = Some(interval);
        }
        for (id, interval) in staged.sampling.samplers {
            if d.sampling.samplers.len() < max_samplers || d.sampling.samplers.contains_key(&id) {
                d.sampling.samplers.insert(id, interval);
            }
        }
        if let Some(init) = staged.system_init_ms {
            d.system_init_ms = Some(init);
        }
    }

    /// Evict least-recently-used templates so one more can be inserted for `ip`.
    fn make_room(&mut self, ip: IpAddr) {
        let per_exporter = self.templates.keys().filter(|k| k.1 == ip).count();
        if per_exporter >= self.config.max_templates_per_exporter
            && let Some(key) = self
                .templates
                .iter()
                .filter(|(k, _)| k.1 == ip)
                .min_by_key(|(_, t)| t.last_seen)
                .map(|(k, _)| *k)
        {
            self.templates.remove(&key);
            self.stats.templates_evicted += 1;
        }
        while self.templates.len() >= self.config.max_templates {
            let Some(key) = self
                .templates
                .iter()
                .min_by_key(|(_, t)| t.last_seen)
                .map(|(k, _)| *k)
            else {
                break;
            };
            self.templates.remove(&key);
            self.stats.templates_evicted += 1;
        }
    }
}

/// Apply a NetFlow v9 / IANA field (the numbering is shared for IDs below
/// 128) to a flow. Unknown fields and unexpected widths are skipped.
fn apply_common_field(flow: &mut Flow, id: u16, v: &[u8]) {
    match (id, v.len()) {
        (field::IPV4_SRC_ADDR, 4) => flow.src = Some(ipv4(v)),
        (field::IPV4_DST_ADDR, 4) => flow.dst = Some(ipv4(v)),
        (field::IPV4_NEXT_HOP, 4) => flow.next_hop = Some(ipv4(v)),
        (field::IPV6_SRC_ADDR, 16) => flow.src = ipv6(v),
        (field::IPV6_DST_ADDR, 16) => flow.dst = ipv6(v),
        (field::IPV6_NEXT_HOP, 16) => flow.next_hop = ipv6(v),
        (field::L4_SRC_PORT, 2) => flow.src_port = Some(be16(v)),
        (field::L4_DST_PORT, 2) => flow.dst_port = Some(be16(v)),
        (field::PROTOCOL, 1) => flow.protocol = Some(v[0]),
        (field::TCP_FLAGS, 1) => flow.tcp_flags = Some(v[0]),
        (field::SRC_TOS, 1) => flow.tos = Some(v[0]),
        (field::SRC_MASK | field::IPV6_SRC_MASK, 1) => flow.src_mask = Some(v[0]),
        (field::DST_MASK | field::IPV6_DST_MASK, 1) => flow.dst_mask = Some(v[0]),
        (field::DIRECTION, 1) => flow.direction = Some(v[0]),
        (field::SRC_VLAN, 2) => flow.vlan = Some(be16(v) & 0x0fff),
        (field::INPUT_SNMP, _) => flow.input_if = number(v),
        (field::OUTPUT_SNMP, _) => flow.output_if = number(v),
        (field::IN_BYTES, _) => flow.bytes = number(v),
        (field::IN_PKTS, _) => flow.packets = number(v),
        (field::FIRST_SWITCHED, 4) => flow.first_switched_ms = Some(be32(v)),
        (field::LAST_SWITCHED, 4) => flow.last_switched_ms = Some(be32(v)),
        (field::FLOW_SAMPLER_ID, _) => flow.sampler_id = number(v),
        (field::SAMPLING_INTERVAL, _) => flow.sampling_interval = number(v),
        _ => {}
    }
}

/// Apply a NetFlow v9 / IANA options field.
fn apply_common_option(rec: &mut OptionsRecord, id: u16, v: &[u8]) {
    match (id, v.len()) {
        (field::SAMPLING_INTERVAL, _) => rec.sampling_interval = number(v),
        (field::SAMPLING_ALGORITHM, 1) => rec.sampling_algorithm = Some(v[0]),
        (field::FLOW_SAMPLER_ID, _) => rec.sampler_id = number(v),
        (field::FLOW_SAMPLER_MODE, 1) => rec.sampler_mode = Some(v[0]),
        (field::FLOW_SAMPLER_RANDOM_INTERVAL, _) => rec.sampler_random_interval = number(v),
        _ => {}
    }
}

fn empty_options(out: &Packet, template_id: u16, scope_fields: usize) -> OptionsRecord {
    OptionsRecord {
        exporter: out.exporter,
        source_id: out.header.source_id,
        template_id,
        scope: Vec::with_capacity(scope_fields),
        sampling_interval: None,
        sampling_algorithm: None,
        sampler_id: None,
        sampler_mode: None,
        sampler_random_interval: None,
        selector_id: None,
        system_init_ms: None,
    }
}
