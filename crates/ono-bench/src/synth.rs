//! Deterministic synthetic exporters built on `ono_core::netflow::builder`.
//!
//! Every generator produces a well-formed stream: in-order sequence numbers
//! in the unit each protocol counts, monotonic uptime, and templates at a
//! configurable cadence. Flow keys cycle through `active_flows` distinct
//! (src, dst, protocol, service port) tuples, so the rollup table sees a
//! bounded, known cardinality.

use clap::ValueEnum;
use ono_core::netflow::builder::{
    IpfixBuilder, IpfixV4Record, PacketBuilder, STANDARD_IPFIX_V4_TEMPLATE, STANDARD_V4_TEMPLATE,
    SflowBuilder, SflowFlowSample, SflowRecord, V4Record, V5Builder, V5Record, frame,
};
use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    V5,
    V9,
    Ipfix,
    Sflow,
}

impl Proto {
    pub const ALL: [Proto; 4] = [Proto::V5, Proto::V9, Proto::Ipfix, Proto::Sflow];

    pub fn name(self) -> &'static str {
        match self {
            Proto::V5 => "NetFlow v5",
            Proto::V9 => "NetFlow v9",
            Proto::Ipfix => "IPFIX",
            Proto::Sflow => "sFlow v5",
        }
    }

    /// Records per datagram that keep the datagram under a 1500-byte MTU:
    /// v5 30 x 48 B, v9 30 x 42 B, IPFIX 24 x 54 B, sFlow 8 sampled headers.
    pub fn default_flows_per_packet(self) -> usize {
        match self {
            Proto::V5 | Proto::V9 => 30,
            Proto::Ipfix => 24,
            Proto::Sflow => 8,
        }
    }

    /// Templates carried by this protocol.
    pub fn has_templates(self) -> bool {
        matches!(self, Proto::V9 | Proto::Ipfix)
    }
}

/// Internal hosts the flow keys use as sources (10.1.0.0/16, `k % HOSTS`).
/// The inventory seeder gives its end hosts the same addresses.
pub const HOSTS: u64 = 1000;
const SERVICE_PORTS: [u16; 8] = [443, 80, 53, 22, 3389, 445, 8080, 123];

pub fn host_ip(i: u64) -> Ipv4Addr {
    let n = (i % 65_536) as u16;
    Ipv4Addr::new(10, 1, (n >> 8) as u8, n as u8)
}

/// Flow key `k`: unique for `k < HOSTS * 65_536`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowKey {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
}

pub fn flow_key(k: u64) -> FlowKey {
    let d = ((k / HOSTS) % 65_536) as u16;
    let dst_port = SERVICE_PORTS[(k % SERVICE_PORTS.len() as u64) as usize];
    FlowKey {
        src: host_ip(k % HOSTS),
        dst: Ipv4Addr::new(172, 16, (d >> 8) as u8, d as u8),
        src_port: 10_000 + (k % 50_000) as u16,
        dst_port,
        protocol: if matches!(dst_port, 53 | 123) { 17 } else { 6 },
    }
}

#[derive(Debug, Clone)]
pub struct GenConfig {
    pub proto: Proto,
    /// Distinguishes exporters: v9 source ID, IPFIX domain, v5 engine ID,
    /// sFlow sub-agent and agent address.
    pub exporter_index: u32,
    pub flows_per_packet: usize,
    /// Re-send the template every N datagrams (0: only in the first).
    pub template_every: u64,
    pub active_flows: u64,
    /// First flow key, so parallel exporters walk disjoint key ranges.
    pub key_offset: u64,
}

pub struct Generator {
    cfg: GenConfig,
    packets: u64,
    flows: u64,
}

impl Generator {
    pub fn new(mut cfg: GenConfig) -> Self {
        cfg.flows_per_packet = cfg.flows_per_packet.clamp(1, 1000);
        cfg.active_flows = cfg.active_flows.max(1);
        Self {
            cfg,
            packets: 0,
            flows: 0,
        }
    }

    pub fn proto(&self) -> Proto {
        self.cfg.proto
    }

    pub fn flows_per_packet(&self) -> usize {
        self.cfg.flows_per_packet
    }

    fn template_due(&self) -> bool {
        self.packets == 0
            || (self.cfg.template_every > 0 && self.packets.is_multiple_of(self.cfg.template_every))
    }

    /// The next datagram. `uptime_ms` must not decrease between calls.
    pub fn next(&mut self, uptime_ms: u32, unix_secs: u32) -> Vec<u8> {
        let n = self.cfg.flows_per_packet;
        let keys: Vec<FlowKey> = (0..n as u64)
            .map(|i| flow_key(self.cfg.key_offset + (self.flows + i) % self.cfg.active_flows))
            .collect();
        let template = self.template_due();
        let idx = self.cfg.exporter_index;
        let first = uptime_ms.saturating_sub(1000);
        let last = uptime_ms.saturating_sub(10);
        let bytes = |k: &FlowKey| 64 + u64::from(k.src_port % 1400);
        let out = match self.cfg.proto {
            Proto::V9 => {
                let records: Vec<Vec<u8>> = keys
                    .iter()
                    .map(|k| {
                        V4Record {
                            src: k.src,
                            dst: k.dst,
                            src_port: k.src_port,
                            dst_port: k.dst_port,
                            protocol: k.protocol,
                            tcp_flags: if k.protocol == 6 { 0x18 } else { 0 },
                            input_if: 1,
                            output_if: 2,
                            bytes: bytes(k) * 10,
                            packets: 10,
                            first_ms: first,
                            last_ms: last,
                        }
                        .encode()
                    })
                    .collect();
                let mut b = PacketBuilder::new(self.packets as u32, idx + 1)
                    .uptime(uptime_ms)
                    .unix_secs(unix_secs);
                if template {
                    b = b.template(256, STANDARD_V4_TEMPLATE);
                }
                b.data(256, &records).build()
            }
            Proto::V5 => {
                let records: Vec<V5Record> = keys
                    .iter()
                    .map(|k| V5Record {
                        src: k.src,
                        dst: k.dst,
                        input_if: 1,
                        output_if: 2,
                        packets: 10,
                        bytes: (bytes(k) * 10) as u32,
                        first_ms: first,
                        last_ms: last,
                        src_port: k.src_port,
                        dst_port: k.dst_port,
                        tcp_flags: if k.protocol == 6 { 0x18 } else { 0 },
                        protocol: k.protocol,
                        ..V5Record::default()
                    })
                    .collect();
                V5Builder::new(self.flows as u32)
                    .uptime(uptime_ms)
                    .unix_secs(unix_secs)
                    .engine(0, idx as u8)
                    .records(&records)
                    .build()
            }
            Proto::Ipfix => {
                let now_ms = u64::from(unix_secs) * 1000;
                let records: Vec<Vec<u8>> = keys
                    .iter()
                    .map(|k| {
                        IpfixV4Record {
                            src: k.src,
                            dst: k.dst,
                            src_port: k.src_port,
                            dst_port: k.dst_port,
                            protocol: k.protocol,
                            tcp_flags: if k.protocol == 6 { 0x18 } else { 0 },
                            input_if: 1,
                            output_if: 2,
                            bytes: bytes(k) * 10,
                            packets: 10,
                            start_ms: now_ms.saturating_sub(1000),
                            end_ms: now_ms,
                        }
                        .encode()
                    })
                    .collect();
                let mut b = IpfixBuilder::new(self.flows as u32, idx + 1).export_time(unix_secs);
                if template {
                    b = b.template(300, STANDARD_IPFIX_V4_TEMPLATE);
                }
                b.data(300, &records).build()
            }
            Proto::Sflow => {
                let agent = IpAddr::V4(Ipv4Addr::new(192, 0, 2, (idx % 250 + 1) as u8));
                let mut b =
                    SflowBuilder::new(Some(agent), idx, self.packets as u32 + 1).uptime(uptime_ms);
                for (i, k) in keys.iter().enumerate() {
                    let l4 = if k.protocol == 17 {
                        frame::udp(k.src_port, k.dst_port, 100)
                    } else {
                        frame::tcp(k.src_port, k.dst_port, 0x18)
                    };
                    let f = frame::ethernet(
                        None,
                        frame::ETHERTYPE_IPV4,
                        &frame::ipv4(k.src, k.dst, k.protocol, 0, &l4),
                    );
                    let seq = (self.flows + i as u64 + 1) as u32;
                    b = b.flow_sample(&SflowFlowSample {
                        sequence: seq,
                        sampling_rate: 1,
                        sample_pool: seq,
                        input: 1,
                        output: 2,
                        records: vec![SflowRecord::ethernet(&f)],
                        ..SflowFlowSample::default()
                    });
                }
                b.build()
            }
        };
        self.packets += 1;
        self.flows += n as u64;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ono_core::netflow::{Decoder, DecoderConfig};

    #[test]
    fn keys_are_distinct() {
        let mut seen = std::collections::HashSet::new();
        for k in 0..50_000 {
            let f = flow_key(k);
            assert!(seen.insert((f.src, f.dst, f.dst_port)));
        }
    }

    /// Every protocol stream decodes cleanly: no rejects, no sequence gaps,
    /// duplicates or restarts, and every record becomes a flow.
    #[test]
    fn streams_decode_cleanly() {
        for proto in Proto::ALL {
            let mut g = Generator::new(GenConfig {
                proto,
                exporter_index: 3,
                flows_per_packet: proto.default_flows_per_packet(),
                template_every: 16,
                active_flows: 1000,
                key_offset: 0,
            });
            let mut d = Decoder::new(DecoderConfig::default());
            let from = "127.0.0.1:5000".parse().unwrap();
            for i in 0..100u32 {
                let p = g.next(100_000 + i * 10, 1_800_000_000 + i / 100);
                assert!(p.len() <= 1472, "{proto:?} datagram {} bytes", p.len());
                let packet = d
                    .decode(from, &p)
                    .unwrap_or_else(|e| panic!("{proto:?}: {e:?}"));
                assert_eq!(packet.flows.len(), g.flows_per_packet(), "{proto:?}");
            }
            let s = d.stats();
            assert_eq!(s.malformed, 0, "{proto:?}");
            assert_eq!(s.sequence_gaps, 0, "{proto:?} {s:?}");
            assert_eq!(s.sequence_duplicates, 0, "{proto:?}");
            assert_eq!(s.exporter_restarts, 0, "{proto:?}");
            assert_eq!(s.flows, 100 * g.flows_per_packet() as u64, "{proto:?}");
        }
    }
}
