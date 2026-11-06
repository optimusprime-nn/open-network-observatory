//! Pure decoder throughput: no sockets, no storage, one thread.
//!
//! Datagrams are generated in untimed chunks; only `Decoder::decode_at`
//! calls are timed. The sequence continues across chunks, so the decoder
//! sees one long, well-formed stream per protocol.

use crate::report::{Table, float, int};
use crate::synth::{GenConfig, Generator, Proto};
use ono_core::netflow::{Decoder, DecoderConfig};
use serde::Serialize;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct DecodeOptions {
    pub protocols: Vec<Proto>,
    pub datagrams: u64,
    pub template_every: u64,
    pub flows_per_packet: Option<usize>,
    pub exporters: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct DecodeResult {
    pub protocol: Proto,
    pub datagrams: u64,
    pub flows: u64,
    pub flows_per_datagram: usize,
    pub avg_datagram_bytes: f64,
    pub template_every: u64,
    pub decode_seconds: f64,
    pub datagrams_per_s: f64,
    pub flows_per_s: f64,
    pub ns_per_datagram: f64,
    pub mib_per_s: f64,
    pub malformed: u64,
    pub sequence_anomalies: u64,
}

const CHUNK: u64 = 4096;

pub fn run(opts: &DecodeOptions) -> Vec<DecodeResult> {
    opts.protocols.iter().map(|&p| one(opts, p)).collect()
}

fn one(opts: &DecodeOptions, proto: Proto) -> DecodeResult {
    let exporters = opts.exporters.max(1);
    let fpp = opts
        .flows_per_packet
        .unwrap_or_else(|| proto.default_flows_per_packet());
    let mut gens: Vec<Generator> = (0..exporters)
        .map(|i| {
            Generator::new(GenConfig {
                proto,
                exporter_index: i,
                flows_per_packet: fpp,
                template_every: opts.template_every,
                active_flows: 100_000,
                key_offset: u64::from(i) * 100_000,
            })
        })
        .collect();
    let addrs: Vec<std::net::SocketAddr> = (0..exporters)
        .map(|i| std::net::SocketAddr::from(([127, 0, 0, 1], 20_000 + i as u16)))
        .collect();
    let mut decoder = Decoder::new(DecoderConfig::default());
    let start = Instant::now();
    let mut timed = Duration::ZERO;
    let mut done = 0u64;
    let mut bytes = 0u64;
    let mut flows = 0u64;
    let mut chunk: Vec<(usize, Vec<u8>)> = Vec::with_capacity(CHUNK as usize);
    while done < opts.datagrams {
        chunk.clear();
        let n = CHUNK.min(opts.datagrams - done);
        for i in 0..n {
            let e = ((done + i) % u64::from(exporters)) as usize;
            let seq = (done + i) / u64::from(exporters);
            // Uptime advances 1 ms per datagram; unix time is fixed per chunk.
            let uptime = 600_000u32.wrapping_add(seq as u32);
            chunk.push((e, gens[e].next(uptime, 1_800_000_000 + (seq / 1000) as u32)));
        }
        // Expiry uses this instant; templates stay fresh (TTL 30 min).
        let now = start + timed;
        let t = Instant::now();
        for (e, d) in &chunk {
            if let Ok(p) = decoder.decode_at(addrs[*e], d, now) {
                flows += p.flows.len() as u64;
            }
        }
        timed += t.elapsed();
        bytes += chunk.iter().map(|(_, d)| d.len() as u64).sum::<u64>();
        done += n;
    }
    let s = decoder.stats();
    let secs = timed.as_secs_f64().max(1e-9);
    DecodeResult {
        protocol: proto,
        datagrams: done,
        flows,
        flows_per_datagram: fpp,
        avg_datagram_bytes: bytes as f64 / done.max(1) as f64,
        template_every: if proto.has_templates() {
            opts.template_every
        } else {
            0
        },
        decode_seconds: secs,
        datagrams_per_s: done as f64 / secs,
        flows_per_s: flows as f64 / secs,
        ns_per_datagram: secs * 1e9 / done.max(1) as f64,
        mib_per_s: bytes as f64 / secs / (1024.0 * 1024.0),
        malformed: s.malformed,
        sequence_anomalies: s.sequence_gaps
            + s.sequence_duplicates
            + s.sequence_late
            + s.exporter_restarts,
    }
}

pub fn print(results: &[DecodeResult]) {
    let mut t = Table::new(&[
        "protocol",
        "datagrams",
        "flows/dg",
        "bytes/dg",
        "tmpl every",
        "datagrams/s",
        "flows/s",
        "ns/datagram",
        "MiB/s",
        "rejected",
        "seq anomalies",
    ]);
    for r in results {
        t.row(vec![
            r.protocol.name().into(),
            int(r.datagrams),
            r.flows_per_datagram.to_string(),
            float(r.avg_datagram_bytes),
            if r.template_every == 0 {
                "-".into()
            } else {
                r.template_every.to_string()
            },
            int(r.datagrams_per_s as u64),
            int(r.flows_per_s as u64),
            float(r.ns_per_datagram),
            float(r.mib_per_s),
            int(r.malformed),
            int(r.sequence_anomalies),
        ]);
    }
    println!("Decoder throughput (single thread, no I/O)");
    t.print();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_counts_every_flow() {
        let r = run(&DecodeOptions {
            protocols: Proto::ALL.to_vec(),
            datagrams: 300,
            template_every: 20,
            flows_per_packet: None,
            exporters: 2,
        });
        for x in r {
            assert_eq!(x.malformed, 0, "{x:?}");
            assert_eq!(x.sequence_anomalies, 0, "{x:?}");
            assert_eq!(x.flows, 300 * x.flows_per_datagram as u64, "{x:?}");
        }
    }
}
