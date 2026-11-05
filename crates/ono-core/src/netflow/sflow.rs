//! sFlow version 5 datagram validation (sflow.org, "sFlow Version 5",
//! <https://sflow.org/sflow_version_5.txt>). All values are XDR: big-endian
//! 32-bit words, opaque data padded to a multiple of four bytes.
//!
//! ```text
//! datagram: version(4)=5 agent_address_type(4) agent_address(0/4/16)
//!           sub_agent_id(4) sequence_number(4) uptime_ms(4) num_samples(4)
//! sample:   data_format(4) = enterprise(20 bits) << 12 | format(12 bits)
//!           length(4) data(length, padded)
//! ```
//!
//! Decoded: flow samples (0:1), expanded flow samples (0:3), counter
//! samples (0:2) and expanded counter samples (0:4); inside flow samples the
//! raw packet header (0:1), sampled IPv4 (0:3), sampled IPv6 (0:4),
//! extended switch (0:1001) and extended router (0:1002) records; inside
//! counter samples the generic interface counters (0:1). Everything else is
//! skipped by its length and counted as unsupported.
//!
//! Each flow sample becomes one [`Flow`] describing one sampled packet:
//! `packets = Some(1)`, `bytes` = the sampled frame (or IP) length, and
//! `sampling_interval = Some(rate)`. Counters are never multiplied by the
//! sampling rate.

use super::*;

const IF_INTERNAL: u32 = 0x3fff_ffff;

/// Bounds-checked XDR reader over a slice; `base` is the slice's offset in
/// the datagram (for error reporting).
struct Xdr<'a> {
    buf: &'a [u8],
    pos: usize,
    base: usize,
}

impl<'a> Xdr<'a> {
    fn new(buf: &'a [u8], base: usize) -> Self {
        Self { buf, pos: 0, base }
    }

    fn offset(&self) -> usize {
        self.base + self.pos
    }

    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let v = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(v)
    }

    fn u32(&mut self) -> Option<u32> {
        self.bytes(4).map(be32)
    }

    /// XDR variable-length opaque: length word, data, zero to three pad bytes.
    fn opaque(&mut self) -> Option<(usize, &'a [u8])> {
        let n = self.u32()? as usize;
        let at = self.offset();
        let v = self.bytes(n)?;
        self.bytes((4 - n % 4) % 4)?;
        Some((at, v))
    }

    /// sFlow address: type word, then 0, 4 or 16 bytes.
    fn address(&mut self) -> Result<Option<IpAddr>, DecodeError> {
        let at = self.offset();
        let t = self.u32().ok_or(DecodeError::InvalidSample {
            offset: at,
            reason: "truncated address",
        })?;
        let truncated = DecodeError::InvalidSample {
            offset: at,
            reason: "truncated address",
        };
        match t {
            0 => Ok(None),
            1 => Ok(Some(ipv4(self.bytes(4).ok_or(truncated)?))),
            2 => Ok(ipv6(self.bytes(16).ok_or(truncated)?)),
            other => Err(DecodeError::InvalidAddressType(other)),
        }
    }
}

fn bad(offset: usize, reason: &'static str) -> DecodeError {
    DecodeError::InvalidSample { offset, reason }
}

fn set<T>(slot: &mut Option<T>, value: Option<T>) {
    if slot.is_none() {
        *slot = value;
    }
}

fn known32(v: u32) -> Option<u32> {
    (v != u32::MAX).then_some(v)
}

fn known64(v: u64) -> Option<u64> {
    (v != u64::MAX).then_some(v)
}

/// Interface word of a compact flow sample: 2-bit format, 30-bit value.
fn interface(format: u32, value: u32, output: bool) -> Option<u64> {
    // Format 0 is an ifIndex; 0 means unknown and 0x3FFFFFFF the agent
    // itself. Formats 1 (discarded) and 2 (multiple interfaces) carry no
    // single interface.
    (format == 0 && value != 0 && !(output && value == IF_INTERNAL)).then_some(u64::from(value))
}

impl Decoder {
    pub(super) fn validate_sflow(
        &self,
        exporter: SocketAddr,
        packet: &[u8],
    ) -> Result<(Packet, Staged), DecodeError> {
        let mut x = Xdr::new(packet, 0);
        let truncated = DecodeError::TruncatedHeader;
        if x.u32() != Some(5) {
            return Err(DecodeError::UnknownProtocol);
        }
        let agent = match x.address() {
            Ok(a) => a,
            Err(DecodeError::InvalidSample { .. }) => return Err(truncated),
            Err(e) => return Err(e),
        };
        let (Some(sub_agent), Some(sequence), Some(uptime), Some(samples)) =
            (x.u32(), x.u32(), x.u32(), x.u32())
        else {
            return Err(truncated);
        };
        let header = PacketHeader::new(
            u16::try_from(samples).unwrap_or(u16::MAX),
            uptime,
            0,
            sequence,
            sub_agent,
        );
        let domain: DomainKey = (
            FlowProtocol::Sflow5,
            agent.unwrap_or(exporter.ip()),
            sub_agent,
        );
        let obs = Observation {
            sequence,
            uptime_ms: Some(uptime),
            records: None,
        };
        let status = self.pre_classify(&domain, obs, SequenceUnit::Packets);
        let mut staged = Staged::new(
            domain,
            SequenceUnit::Packets,
            obs,
            status == SequenceStatus::Restart,
        );
        let mut out = Packet::new(exporter, FlowProtocol::Sflow5, header);
        out.agent = agent;
        out.sequence = status;
        // Every sample needs at least its 8-byte header.
        if samples as usize > x.remaining() / 8 {
            return Err(bad(x.offset(), "sample count exceeds datagram"));
        }
        for _ in 0..samples {
            let at = x.offset();
            let format = x.u32().ok_or(bad(at, "truncated sample header"))?;
            let (data_at, data) = x.opaque().ok_or(bad(at, "sample runs past datagram"))?;
            let sample = Xdr::new(data, data_at);
            match (format >> 12, format & 0xfff) {
                (0, 1) => self.flow_sample(sample, false, &mut staged, &mut out)?,
                (0, 3) => self.flow_sample(sample, true, &mut staged, &mut out)?,
                (0, 2) => self.counter_sample(sample, false, &mut staged, &mut out)?,
                (0, 4) => self.counter_sample(sample, true, &mut staged, &mut out)?,
                _ => staged.unsupported_records += 1,
            }
        }
        if x.remaining() != 0 {
            return Err(bad(x.offset(), "trailing bytes after samples"));
        }
        Ok((out, staged))
    }

    fn flow_sample(
        &self,
        mut s: Xdr<'_>,
        expanded: bool,
        staged: &mut Staged,
        out: &mut Packet,
    ) -> Result<(), DecodeError> {
        let at = s.offset();
        let short = bad(at, "truncated flow sample");
        let _sample_sequence = s.u32().ok_or(short.clone())?;
        if expanded {
            s.u32().ok_or(short.clone())?; // source_id type
            s.u32().ok_or(short.clone())?; // source_id index
        } else {
            s.u32().ok_or(short.clone())?; // source_id
        }
        let rate = s.u32().ok_or(short.clone())?;
        let _pool = s.u32().ok_or(short.clone())?;
        let _drops = s.u32().ok_or(short.clone())?;
        let (input, output) = if expanded {
            let (f_in, v_in, f_out, v_out) = (
                s.u32().ok_or(short.clone())?,
                s.u32().ok_or(short.clone())?,
                s.u32().ok_or(short.clone())?,
                s.u32().ok_or(short.clone())?,
            );
            (interface(f_in, v_in, false), interface(f_out, v_out, true))
        } else {
            let i = s.u32().ok_or(short.clone())?;
            let o = s.u32().ok_or(short.clone())?;
            (
                interface(i >> 30, i & IF_INTERNAL, false),
                interface(o >> 30, o & IF_INTERNAL, true),
            )
        };
        let records = s.u32().ok_or(short)?;
        if records as usize > s.remaining() / 8 {
            return Err(bad(s.offset(), "record count exceeds sample"));
        }
        let mut flow = Flow::empty(out.exporter, &out.header, 0, FlowProtocol::Sflow5);
        flow.input_if = input;
        flow.output_if = output;
        flow.sampling_interval = (rate > 0).then_some(u64::from(rate));
        let mut described = false;
        for _ in 0..records {
            let rat = s.offset();
            let format = s.u32().ok_or(bad(rat, "truncated record header"))?;
            let (data_at, data) = s.opaque().ok_or(bad(rat, "record runs past sample"))?;
            let mut r = Xdr::new(data, data_at);
            let short = bad(data_at, "truncated flow record");
            match (format >> 12, format & 0xfff) {
                (0, 1) => {
                    // Raw packet header: protocol, frame length, stripped, header.
                    let proto = r.u32().ok_or(short.clone())?;
                    let frame_length = r.u32().ok_or(short.clone())?;
                    let _stripped = r.u32().ok_or(short.clone())?;
                    let (_, bytes) = r.opaque().ok_or(short)?;
                    let mut parsed =
                        Flow::empty(out.exporter, &out.header, 0, FlowProtocol::Sflow5);
                    parse_header(proto, bytes, &mut parsed);
                    parsed.bytes = Some(u64::from(frame_length));
                    merge(&mut flow, parsed);
                    described = true;
                }
                (0, 3) => {
                    let length = r.u32().ok_or(short.clone())?;
                    let protocol = r.u32().ok_or(short.clone())?;
                    let src = r.bytes(4).ok_or(short.clone())?;
                    let dst = r.bytes(4).ok_or(short.clone())?;
                    let sport = r.u32().ok_or(short.clone())?;
                    let dport = r.u32().ok_or(short.clone())?;
                    let flags = r.u32().ok_or(short.clone())?;
                    let tos = r.u32().ok_or(short)?;
                    let mut parsed =
                        Flow::empty(out.exporter, &out.header, 0, FlowProtocol::Sflow5);
                    parsed.bytes = Some(u64::from(length));
                    parsed.protocol = u8::try_from(protocol).ok();
                    parsed.src = Some(ipv4(src));
                    parsed.dst = Some(ipv4(dst));
                    parsed.src_port = u16::try_from(sport).ok();
                    parsed.dst_port = u16::try_from(dport).ok();
                    parsed.tcp_flags = u8::try_from(flags).ok();
                    parsed.tos = u8::try_from(tos).ok();
                    merge(&mut flow, parsed);
                    described = true;
                }
                (0, 4) => {
                    let length = r.u32().ok_or(short.clone())?;
                    let protocol = r.u32().ok_or(short.clone())?;
                    let src = r.bytes(16).ok_or(short.clone())?;
                    let dst = r.bytes(16).ok_or(short.clone())?;
                    let sport = r.u32().ok_or(short.clone())?;
                    let dport = r.u32().ok_or(short.clone())?;
                    let flags = r.u32().ok_or(short.clone())?;
                    let priority = r.u32().ok_or(short)?;
                    let mut parsed =
                        Flow::empty(out.exporter, &out.header, 0, FlowProtocol::Sflow5);
                    parsed.bytes = Some(u64::from(length));
                    parsed.protocol = u8::try_from(protocol).ok();
                    parsed.src = ipv6(src);
                    parsed.dst = ipv6(dst);
                    parsed.src_port = u16::try_from(sport).ok();
                    parsed.dst_port = u16::try_from(dport).ok();
                    parsed.tcp_flags = u8::try_from(flags).ok();
                    parsed.tos = u8::try_from(priority).ok();
                    merge(&mut flow, parsed);
                    described = true;
                }
                (0, 1001) => {
                    // Extended switch: src_vlan, src_priority, dst_vlan, dst_priority.
                    let vlan = r.u32().ok_or(short)?;
                    set(
                        &mut flow.vlan,
                        u16::try_from(vlan).ok().filter(|v| *v > 0 && *v < 4095),
                    );
                }
                (0, 1002) => {
                    // Extended router: next hop, source and destination masks.
                    let next_hop = r.address()?;
                    let src_mask = r.u32().ok_or(short.clone())?;
                    let dst_mask = r.u32().ok_or(short)?;
                    set(&mut flow.next_hop, next_hop);
                    set(&mut flow.src_mask, u8::try_from(src_mask).ok());
                    set(&mut flow.dst_mask, u8::try_from(dst_mask).ok());
                }
                _ => staged.unsupported_records += 1,
            }
        }
        if s.remaining() != 0 {
            return Err(bad(s.offset(), "flow sample length mismatch"));
        }
        if described {
            self.check_record_limit(out)?;
            flow.packets = Some(1);
            out.flows.push(flow);
        } else {
            staged.unsupported_records += 1;
        }
        Ok(())
    }

    fn counter_sample(
        &self,
        mut s: Xdr<'_>,
        expanded: bool,
        staged: &mut Staged,
        out: &mut Packet,
    ) -> Result<(), DecodeError> {
        let short = bad(s.offset(), "truncated counter sample");
        let sample_sequence = s.u32().ok_or(short.clone())?;
        let (source_id_type, source_id_index) = if expanded {
            (s.u32().ok_or(short.clone())?, s.u32().ok_or(short.clone())?)
        } else {
            let id = s.u32().ok_or(short.clone())?;
            (id >> 24, id & 0x00ff_ffff)
        };
        let records = s.u32().ok_or(short)?;
        if records as usize > s.remaining() / 8 {
            return Err(bad(s.offset(), "record count exceeds sample"));
        }
        for _ in 0..records {
            let rat = s.offset();
            let format = s.u32().ok_or(bad(rat, "truncated record header"))?;
            let (data_at, data) = s.opaque().ok_or(bad(rat, "record runs past sample"))?;
            if (format >> 12, format & 0xfff) != (0, 1) {
                staged.unsupported_records += 1;
                continue;
            }
            // Generic interface counters: 88 bytes.
            if data.len() != 88 {
                return Err(bad(data_at, "generic interface counters must be 88 bytes"));
            }
            self.check_record_limit(out)?;
            // Offsets per sFlow v5 `struct if_counters` (all fixed width).
            let w = |at: usize| known32(be32(&data[at..]));
            let status = be32(&data[20..]);
            out.interface_counters.push(InterfaceCounters {
                exporter: out.exporter,
                agent: out.agent,
                sub_agent_id: out.header.source_id,
                sys_uptime_ms: out.header.sys_uptime_ms,
                sample_sequence,
                source_id_type,
                source_id_index,
                if_index: be32(data),
                if_type: be32(&data[4..]),
                speed: known64(be64(&data[8..])),
                direction: be32(&data[16..]),
                admin_up: status & 1 != 0,
                oper_up: status & 2 != 0,
                in_octets: known64(be64(&data[24..])),
                in_unicast: w(32),
                in_multicast: w(36),
                in_broadcast: w(40),
                in_discards: w(44),
                in_errors: w(48),
                in_unknown_protos: w(52),
                out_octets: known64(be64(&data[56..])),
                out_unicast: w(64),
                out_multicast: w(68),
                out_broadcast: w(72),
                out_discards: w(76),
                out_errors: w(80),
                promiscuous: w(84),
            });
        }
        if s.remaining() != 0 {
            return Err(bad(s.offset(), "counter sample length mismatch"));
        }
        Ok(())
    }
}

/// Fill fields of `flow` that are still unset from `parsed`.
fn merge(flow: &mut Flow, parsed: Flow) {
    set(&mut flow.src, parsed.src);
    set(&mut flow.dst, parsed.dst);
    set(&mut flow.src_port, parsed.src_port);
    set(&mut flow.dst_port, parsed.dst_port);
    set(&mut flow.protocol, parsed.protocol);
    set(&mut flow.tcp_flags, parsed.tcp_flags);
    set(&mut flow.tos, parsed.tos);
    set(&mut flow.bytes, parsed.bytes);
    set(&mut flow.vlan, parsed.vlan);
}

/// sFlow header_protocol values (sFlow v5, `enum header_protocol`).
const HEADER_ETHERNET: u32 = 1;
const HEADER_IPV4: u32 = 11;
const HEADER_IPV6: u32 = 12;

/// Parse a sampled packet header as far as it goes (it is usually
/// truncated to the agent's snap length).
fn parse_header(protocol: u32, h: &[u8], flow: &mut Flow) {
    match protocol {
        HEADER_ETHERNET => parse_ethernet(h, flow),
        HEADER_IPV4 => parse_ipv4(h, flow),
        HEADER_IPV6 => parse_ipv6(h, flow),
        _ => {}
    }
}

fn parse_ethernet(h: &[u8], flow: &mut Flow) {
    if h.len() < 14 {
        return;
    }
    let mut ethertype = be16(&h[12..]);
    let mut p = 14;
    // Up to two 802.1Q / 802.1ad tags; the outermost VLAN ID is reported.
    for _ in 0..2 {
        if ethertype != 0x8100 && ethertype != 0x88a8 {
            break;
        }
        let Some(tag) = h.get(p..p + 4) else {
            return;
        };
        set(&mut flow.vlan, Some(be16(tag) & 0x0fff));
        ethertype = be16(&tag[2..]);
        p += 4;
    }
    match ethertype {
        0x0800 => parse_ipv4(&h[p..], flow),
        0x86dd => parse_ipv6(&h[p..], flow),
        _ => {}
    }
}

fn parse_ipv4(h: &[u8], flow: &mut Flow) {
    if h.len() < 20 || h[0] >> 4 != 4 {
        return;
    }
    let ihl = usize::from(h[0] & 0x0f) * 4;
    if ihl < 20 {
        return;
    }
    flow.tos = Some(h[1]);
    flow.protocol = Some(h[9]);
    flow.src = Some(ipv4(&h[12..16]));
    flow.dst = Some(ipv4(&h[16..20]));
    let fragment_offset = be16(&h[6..]) & 0x1fff;
    if fragment_offset == 0
        && let Some(l4) = h.get(ihl..)
    {
        parse_l4(h[9], l4, flow);
    }
}

fn parse_ipv6(h: &[u8], flow: &mut Flow) {
    if h.len() < 40 || h[0] >> 4 != 6 {
        return;
    }
    flow.tos = Some(((h[0] & 0x0f) << 4) | (h[1] >> 4));
    flow.src = ipv6(&h[8..24]);
    flow.dst = ipv6(&h[24..40]);
    let mut next = h[6];
    let mut p = 40;
    // Walk a bounded number of extension headers.
    for _ in 0..8 {
        match next {
            0 | 43 | 60 => {
                let Some(ext) = h.get(p..p + 2) else {
                    return;
                };
                next = ext[0];
                p += (usize::from(ext[1]) + 1) * 8;
            }
            51 => {
                let Some(ext) = h.get(p..p + 2) else {
                    return;
                };
                next = ext[0];
                p += (usize::from(ext[1]) + 2) * 4;
            }
            44 => {
                let Some(ext) = h.get(p..p + 8) else {
                    return;
                };
                next = ext[0];
                p += 8;
                if be16(&ext[2..]) >> 3 != 0 {
                    // Non-first fragment: no transport header.
                    flow.protocol = Some(next);
                    return;
                }
            }
            _ => {
                flow.protocol = Some(next);
                if let Some(l4) = h.get(p..) {
                    parse_l4(next, l4, flow);
                }
                return;
            }
        }
    }
}

fn parse_l4(protocol: u8, d: &[u8], flow: &mut Flow) {
    match protocol {
        6 | 17 | 132 if d.len() >= 4 => {
            flow.src_port = Some(be16(d));
            flow.dst_port = Some(be16(&d[2..]));
            if protocol == 6 && d.len() >= 14 {
                flow.tcp_flags = Some(d[13]);
            }
        }
        // ICMP / ICMPv6: type and code in the destination port, as NetFlow
        // exporters conventionally do; no source port.
        1 | 58 if d.len() >= 2 => flow.dst_port = Some(u16::from(d[0]) << 8 | u16::from(d[1])),
        _ => {}
    }
}
