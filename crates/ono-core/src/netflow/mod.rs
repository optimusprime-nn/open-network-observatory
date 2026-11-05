//! Strict, bounded NetFlow v9 decoder (RFC 3954).
//!
//! The decoder is deterministic and independent of sockets and storage. Each
//! datagram is validated completely before any state changes: a packet that is
//! rejected leaves templates, sampling state and sequence tracking untouched.
//! Template, sampler and exporter tables are bounded and expire on inactivity.
//!
//! ```
//! use ono_core::netflow::{Decoder, builder::PacketBuilder, field};
//!
//! let exporter = "192.0.2.1:2055".parse().unwrap();
//! let packet = PacketBuilder::new(1, 7)
//!     .template(256, &[(field::IPV4_SRC_ADDR, 4), (field::IN_BYTES, 4)])
//!     .data(256, &[vec![192, 0, 2, 9, 0, 0, 3, 232]])
//!     .build();
//! let decoded = Decoder::default().decode(exporter, &packet).unwrap();
//! assert_eq!(decoded.flows[0].bytes, Some(1000));
//! ```

pub mod builder;
pub mod field;
mod sequence;

#[cfg(test)]
mod tests;

use sequence::SequenceState;
pub use sequence::SequenceStatus;

use std::{
    collections::HashMap,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};

/// Limits and policies applied by [`Decoder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecoderConfig {
    /// Inactivity after which a cached template, sampler table or sequence
    /// tracker is discarded.
    pub template_ttl: Duration,
    /// Global cap on cached templates (data and options).
    pub max_templates: usize,
    /// Cap on cached templates belonging to one exporter IP address.
    pub max_templates_per_exporter: usize,
    /// Cap on tracked (exporter IP, source ID) observation domains.
    pub max_domains: usize,
    /// Cap on sampler entries remembered per observation domain.
    pub max_samplers_per_domain: usize,
    /// Maximum fields in one template.
    pub max_fields: usize,
    /// Maximum record width in bytes.
    pub max_record_len: usize,
    /// Maximum decoded data + options records in one datagram.
    pub max_records_per_packet: usize,
    /// How far behind the newest sequence number a packet may arrive and
    /// still be classified as late rather than as an exporter restart.
    pub reorder_window: u32,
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
        }
    }
}

/// Why a datagram was rejected. Rejection never changes decoder state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    NotNetflowV9,
    Oversized,
    TruncatedHeader,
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
    TooManyRecords,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotNetflowV9 => write!(f, "not a NetFlow v9 packet"),
            Self::Oversized => write!(f, "oversized datagram"),
            Self::TruncatedHeader => write!(f, "truncated packet header"),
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
            Self::TooManyRecords => write!(f, "too many records in one datagram"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// The 20-byte NetFlow v9 packet header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketHeader {
    /// Records the exporter claims the packet carries (templates included).
    pub count: u16,
    pub sys_uptime_ms: u32,
    pub unix_secs: u32,
    /// Export-packet sequence number (counts packets, not records).
    pub sequence: u32,
    pub source_id: u32,
}

/// One decoded data record. Fields the template did not carry stay `None`;
/// nothing is defaulted to zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flow {
    pub exporter: SocketAddr,
    pub source_id: u32,
    pub template_id: u16,
    pub unix_secs: u32,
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
    /// Exporter uptime (ms) when the flow's first packet was switched.
    pub first_switched_ms: Option<u32>,
    pub last_switched_ms: Option<u32>,
    pub sampler_id: Option<u64>,
    /// 1-in-N sampling interval, from the record itself or from options data.
    /// `None` means unknown, not unsampled; counters are never extrapolated.
    pub sampling_interval: Option<u64>,
}

impl Flow {
    fn empty(exporter: SocketAddr, header: &PacketHeader, template_id: u16) -> Self {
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
        }
    }
}

/// One decoded options data record. Only sampling-related options are
/// interpreted; the scope is retained so consumers can tell what it covers.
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
}

/// Everything decoded from one accepted datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub exporter: SocketAddr,
    pub header: PacketHeader,
    pub flows: Vec<Flow>,
    pub options: Vec<OptionsRecord>,
    pub templates_learned: u32,
    /// Data FlowSets skipped because their template is not (yet) known.
    pub unknown_template_flowsets: u32,
    pub sequence: SequenceStatus,
    /// The header record count disagreed with what was decoded. Only checked
    /// when every FlowSet was understood. Diagnostic only.
    pub count_mismatch: bool,
}

/// Decoder counters. `templates_cached` and `domains_tracked` are gauges;
/// everything else counts up from zero.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DecoderStats {
    pub packets: u64,
    pub malformed: u64,
    pub flows: u64,
    pub options_records: u64,
    pub templates_learned: u64,
    pub templates_expired: u64,
    pub templates_evicted: u64,
    pub unknown_template_flowsets: u64,
    pub reserved_flowsets: u64,
    pub sequence_gaps: u64,
    /// Sum of packets reported missing by gaps. Late arrivals are not
    /// subtracted, so this is an upper bound on lost export packets.
    pub sequence_missing: u64,
    pub sequence_late: u64,
    pub sequence_duplicates: u64,
    pub exporter_restarts: u64,
    pub count_mismatches: u64,
    pub templates_cached: u64,
    pub domains_tracked: u64,
}

type TemplateKey = (IpAddr, u32, u16);
type DomainKey = (IpAddr, u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TemplateKind {
    Data,
    Options { scope_fields: usize },
}

#[derive(Debug, Clone)]
struct Template {
    kind: TemplateKind,
    fields: Vec<(u16, usize)>,
    length: usize,
    last_seen: Instant,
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
    last_seen: Instant,
}

/// Changes produced by validating a packet, applied only on success.
struct Staged {
    templates: Vec<(TemplateKey, Template)>,
    touched: Vec<TemplateKey>,
    sampling: SamplingState,
    restart: bool,
    reserved_flowsets: u32,
}

/// Stateful NetFlow v9 decoder. One decoder serves many exporters.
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
        match self.validate(exporter, packet) {
            Ok((decoded, staged)) => {
                self.commit(exporter, &decoded, staged, now);
                Ok(decoded)
            }
            Err(err) => {
                self.stats.malformed += 1;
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

    fn lookup<'a>(&'a self, staged: &'a Staged, key: &TemplateKey) -> Option<&'a Template> {
        if let Some((_, t)) = staged.templates.iter().rev().find(|(k, _)| k == key) {
            return Some(t);
        }
        if staged.restart {
            return None;
        }
        self.templates.get(key)
    }

    fn sampling_interval(
        &self,
        staged: &Staged,
        domain: &DomainKey,
        sampler: Option<u64>,
    ) -> Option<u64> {
        let committed = if staged.restart {
            None
        } else {
            self.domains.get(domain).map(|d| &d.sampling)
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

    /// Parse and validate a whole datagram without changing any state.
    fn validate(
        &self,
        exporter: SocketAddr,
        packet: &[u8],
    ) -> Result<(Packet, Staged), DecodeError> {
        if packet.len() < 2 || be16(packet) != 9 {
            return Err(DecodeError::NotNetflowV9);
        }
        if packet.len() < 20 {
            return Err(DecodeError::TruncatedHeader);
        }
        if packet.len() > 65535 {
            return Err(DecodeError::Oversized);
        }
        let header = PacketHeader {
            count: be16(&packet[2..]),
            sys_uptime_ms: be32(&packet[4..]),
            unix_secs: be32(&packet[8..]),
            sequence: be32(&packet[12..]),
            source_id: be32(&packet[16..]),
        };
        let domain: DomainKey = (exporter.ip(), header.source_id);
        let sequence = sequence::classify(
            self.domains.get(&domain).map(|d| &d.sequence),
            header.sequence,
            header.sys_uptime_ms,
            self.config.reorder_window,
        );
        let mut staged = Staged {
            templates: Vec::new(),
            touched: Vec::new(),
            sampling: SamplingState::default(),
            restart: sequence == SequenceStatus::Restart,
            reserved_flowsets: 0,
        };
        let mut out = Packet {
            exporter,
            header,
            flows: Vec::new(),
            options: Vec::new(),
            templates_learned: 0,
            unknown_template_flowsets: 0,
            sequence,
            count_mismatch: false,
        };
        let mut reserved = 0u32;
        let mut offset = 20;
        while offset < packet.len() {
            if packet.len() - offset < 4 {
                return Err(DecodeError::TruncatedFlowSetHeader { offset });
            }
            let id = be16(&packet[offset..]);
            let length = be16(&packet[offset + 2..]) as usize;
            if length < 4 || length > packet.len() - offset {
                return Err(DecodeError::InvalidFlowSetLength { offset, length });
            }
            let body = &packet[offset + 4..offset + length];
            match id {
                0 => self.parse_templates(body, offset, domain, &mut staged, &mut out)?,
                1 => self.parse_options_templates(body, offset, domain, &mut staged, &mut out)?,
                2..=255 => reserved += 1,
                _ => self.parse_data(body, offset, id, domain, &mut staged, &mut out)?,
            }
            offset += length;
        }
        if out.unknown_template_flowsets == 0 && reserved == 0 {
            let decoded = out.templates_learned as usize + out.flows.len() + out.options.len();
            out.count_mismatch = decoded != header.count as usize;
        }
        staged.reserved_flowsets = reserved;
        staged.touched.sort_unstable();
        staged.touched.dedup();
        Ok((out, staged))
    }

    fn check_fields(
        &self,
        template_id: u16,
        raw: &[u8],
    ) -> Result<(Vec<(u16, usize)>, usize), DecodeError> {
        let invalid = |reason| DecodeError::InvalidTemplate {
            template_id,
            reason,
        };
        let mut fields = Vec::with_capacity(raw.len() / 4);
        let mut size = 0usize;
        for f in raw.as_chunks::<4>().0 {
            let width = be16(&f[2..]) as usize;
            if width == 0 {
                return Err(invalid("zero-width field"));
            }
            if width == 65535 {
                return Err(invalid("variable-length fields are not NetFlow v9"));
            }
            size = size.checked_add(width).ok_or(invalid("record overflow"))?;
            fields.push((be16(f), width));
        }
        if size == 0 {
            return Err(invalid("empty record"));
        }
        if size > self.config.max_record_len {
            return Err(invalid("record too wide"));
        }
        Ok((fields, size))
    }

    fn parse_templates(
        &self,
        body: &[u8],
        flowset_offset: usize,
        domain: DomainKey,
        staged: &mut Staged,
        out: &mut Packet,
    ) -> Result<(), DecodeError> {
        let mut p = 0;
        while body.len() - p >= 4 && !all_zero(&body[p..]) {
            let template_id = be16(&body[p..]);
            let count = be16(&body[p + 2..]) as usize;
            if template_id < 256 {
                return Err(DecodeError::InvalidTemplate {
                    template_id,
                    reason: "template IDs below 256 are reserved",
                });
            }
            if count == 0 || count > self.config.max_fields {
                return Err(DecodeError::InvalidTemplate {
                    template_id,
                    reason: "field count out of range",
                });
            }
            let n = count * 4;
            if body.len() - p - 4 < n {
                return Err(DecodeError::TruncatedTemplate { flowset_offset });
            }
            let (fields, length) = self.check_fields(template_id, &body[p + 4..p + 4 + n])?;
            staged.templates.push((
                (domain.0, domain.1, template_id),
                Template {
                    kind: TemplateKind::Data,
                    fields,
                    length,
                    last_seen: Instant::now(),
                },
            ));
            out.templates_learned += 1;
            p += 4 + n;
        }
        if !all_zero(&body[p..]) {
            return Err(DecodeError::InvalidPadding { flowset_offset });
        }
        Ok(())
    }

    fn parse_options_templates(
        &self,
        body: &[u8],
        flowset_offset: usize,
        domain: DomainKey,
        staged: &mut Staged,
        out: &mut Packet,
    ) -> Result<(), DecodeError> {
        let mut p = 0;
        while body.len() - p >= 6 && !all_zero(&body[p..]) {
            let template_id = be16(&body[p..]);
            let scope_len = be16(&body[p + 2..]) as usize;
            let option_len = be16(&body[p + 4..]) as usize;
            let invalid = |reason| DecodeError::InvalidTemplate {
                template_id,
                reason,
            };
            if template_id < 256 {
                return Err(invalid("template IDs below 256 are reserved"));
            }
            if !scope_len.is_multiple_of(4) || !option_len.is_multiple_of(4) {
                return Err(invalid("options lengths must be multiples of 4"));
            }
            if scope_len == 0 {
                return Err(invalid("options template without scope"));
            }
            let n = scope_len + option_len;
            if n / 4 > self.config.max_fields {
                return Err(invalid("field count out of range"));
            }
            if body.len() - p - 6 < n {
                return Err(DecodeError::TruncatedTemplate { flowset_offset });
            }
            let (fields, length) = self.check_fields(template_id, &body[p + 6..p + 6 + n])?;
            staged.templates.push((
                (domain.0, domain.1, template_id),
                Template {
                    kind: TemplateKind::Options {
                        scope_fields: scope_len / 4,
                    },
                    fields,
                    length,
                    last_seen: Instant::now(),
                },
            ));
            out.templates_learned += 1;
            p += 6 + n;
        }
        if !all_zero(&body[p..]) {
            return Err(DecodeError::InvalidPadding { flowset_offset });
        }
        Ok(())
    }

    fn parse_data(
        &self,
        body: &[u8],
        flowset_offset: usize,
        template_id: u16,
        domain: DomainKey,
        staged: &mut Staged,
        out: &mut Packet,
    ) -> Result<(), DecodeError> {
        let key = (domain.0, domain.1, template_id);
        let Some(template) = self.lookup(staged, &key).cloned() else {
            // Normal when collection starts mid-stream; the template arrives later.
            out.unknown_template_flowsets += 1;
            return Ok(());
        };
        staged.touched.push(key);
        let mut p = 0;
        while body.len() - p >= template.length {
            if out.flows.len() + out.options.len() >= self.config.max_records_per_packet {
                return Err(DecodeError::TooManyRecords);
            }
            let record = &body[p..p + template.length];
            match template.kind {
                TemplateKind::Data => {
                    let flow =
                        self.decode_flow(out, template_id, &template, record, domain, staged);
                    out.flows.push(flow);
                }
                TemplateKind::Options { scope_fields } => {
                    let rec = decode_options(out, template_id, &template, scope_fields, record);
                    if let Some(interval) = rec.sampling_interval {
                        match rec.sampler_id {
                            Some(id) => {
                                if staged.sampling.samplers.len()
                                    < self.config.max_samplers_per_domain
                                    || staged.sampling.samplers.contains_key(&id)
                                {
                                    staged.sampling.samplers.insert(id, interval);
                                }
                            }
                            None => staged.sampling.default_interval = Some(interval),
                        }
                    }
                    if let (Some(id), Some(interval)) =
                        (rec.sampler_id, rec.sampler_random_interval)
                        && rec.sampling_interval.is_none()
                        && (staged.sampling.samplers.len() < self.config.max_samplers_per_domain
                            || staged.sampling.samplers.contains_key(&id))
                    {
                        staged.sampling.samplers.insert(id, interval);
                    }
                    out.options.push(rec);
                }
            }
            p += template.length;
        }
        // Padding aligns FlowSets to 32 bits: at most three zero bytes. For
        // records narrower than four bytes, zero records and padding are
        // indistinguishable and are decoded as records.
        let rest = &body[p..];
        if rest.len() > 3 || !all_zero(rest) {
            return Err(DecodeError::InvalidPadding { flowset_offset });
        }
        Ok(())
    }

    fn decode_flow(
        &self,
        out: &Packet,
        template_id: u16,
        template: &Template,
        record: &[u8],
        domain: DomainKey,
        staged: &Staged,
    ) -> Flow {
        let mut flow = Flow::empty(out.exporter, &out.header, template_id);
        let mut q = 0;
        for &(kind, width) in &template.fields {
            let v = &record[q..q + width];
            q += width;
            match (kind, width) {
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
                (field::INPUT_SNMP, _) => flow.input_if = number(v),
                (field::OUTPUT_SNMP, _) => flow.output_if = number(v),
                (field::IN_BYTES, _) => flow.bytes = number(v),
                (field::IN_PKTS, _) => flow.packets = number(v),
                (field::FIRST_SWITCHED, 4) => flow.first_switched_ms = Some(be32(v)),
                (field::LAST_SWITCHED, 4) => flow.last_switched_ms = Some(be32(v)),
                (field::FLOW_SAMPLER_ID, _) => flow.sampler_id = number(v),
                (field::SAMPLING_INTERVAL, _) => flow.sampling_interval = number(v),
                // Structurally valid unknown fields and unexpected widths are skipped.
                _ => {}
            }
        }
        if flow.sampling_interval.is_none() {
            flow.sampling_interval = self.sampling_interval(staged, &domain, flow.sampler_id);
        }
        flow
    }

    fn commit(&mut self, exporter: SocketAddr, packet: &Packet, staged: Staged, now: Instant) {
        let domain: DomainKey = (exporter.ip(), packet.header.source_id);
        let s = &mut self.stats;
        s.packets += 1;
        s.flows += packet.flows.len() as u64;
        s.options_records += packet.options.len() as u64;
        s.templates_learned += u64::from(packet.templates_learned);
        s.unknown_template_flowsets += u64::from(packet.unknown_template_flowsets);
        s.reserved_flowsets += u64::from(staged.reserved_flowsets);
        s.count_mismatches += u64::from(packet.count_mismatch);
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

        if staged.restart {
            self.templates
                .retain(|k, _| !(k.0 == domain.0 && k.1 == domain.1));
            if let Some(d) = self.domains.get_mut(&domain) {
                d.sampling = SamplingState::default();
            }
        }
        for key in &staged.touched {
            if let Some(t) = self.templates.get_mut(key) {
                t.last_seen = now;
            }
        }
        for (key, mut template) in staged.templates {
            template.last_seen = now;
            if !self.templates.contains_key(&key) {
                self.make_room(key.0);
            }
            self.templates.insert(key, template);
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
            last_seen: now,
        });
        d.last_seen = now;
        d.sequence.update(
            packet.sequence,
            packet.header.sequence,
            packet.header.sys_uptime_ms,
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
    }

    /// Evict least-recently-used templates so one more can be inserted for `ip`.
    fn make_room(&mut self, ip: IpAddr) {
        let per_exporter = self.templates.keys().filter(|k| k.0 == ip).count();
        if per_exporter >= self.config.max_templates_per_exporter
            && let Some(key) = self
                .templates
                .iter()
                .filter(|(k, _)| k.0 == ip)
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

fn ipv4(v: &[u8]) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(v[0], v[1], v[2], v[3]))
}

fn ipv6(v: &[u8]) -> Option<IpAddr> {
    <[u8; 16]>::try_from(v)
        .ok()
        .map(|b| IpAddr::V6(Ipv6Addr::from(b)))
}

fn decode_options(
    out: &Packet,
    template_id: u16,
    template: &Template,
    scope_fields: usize,
    record: &[u8],
) -> OptionsRecord {
    let mut rec = OptionsRecord {
        exporter: out.exporter,
        source_id: out.header.source_id,
        template_id,
        scope: Vec::with_capacity(scope_fields),
        sampling_interval: None,
        sampling_algorithm: None,
        sampler_id: None,
        sampler_mode: None,
        sampler_random_interval: None,
    };
    let mut q = 0;
    for (i, &(kind, width)) in template.fields.iter().enumerate() {
        let v = &record[q..q + width];
        q += width;
        if i < scope_fields {
            rec.scope.push((kind, number(v)));
            continue;
        }
        match (kind, width) {
            (field::SAMPLING_INTERVAL, _) => rec.sampling_interval = number(v),
            (field::SAMPLING_ALGORITHM, 1) => rec.sampling_algorithm = Some(v[0]),
            (field::FLOW_SAMPLER_ID, _) => rec.sampler_id = number(v),
            (field::FLOW_SAMPLER_MODE, 1) => rec.sampler_mode = Some(v[0]),
            (field::FLOW_SAMPLER_RANDOM_INTERVAL, _) => rec.sampler_random_interval = number(v),
            _ => {}
        }
    }
    rec
}
