//! NetFlow v5 fixtures. Layout: Cisco "NetFlow Export Datagram Format",
//! version 5 (24-byte header, 48-byte records, 1..=30 records).

use super::builder::{V5Builder, V5Record};
use super::*;

fn exporter() -> SocketAddr {
    "192.0.2.5:2055".parse().unwrap()
}

fn rec(i: u8) -> V5Record {
    V5Record {
        src: Ipv4Addr::new(10, 0, 0, i),
        dst: Ipv4Addr::new(10, 0, 1, i),
        next_hop: Ipv4Addr::new(10, 0, 2, 1),
        input_if: 3,
        output_if: 7,
        packets: 12,
        bytes: 3456,
        first_ms: 1_000,
        last_ms: 5_000,
        src_port: 40000,
        dst_port: 443,
        tcp_flags: 0x1b,
        protocol: 6,
        tos: 0x28,
        src_as: 64512,
        dst_as: 64513,
        src_mask: 24,
        dst_mask: 16,
    }
}

/// Hand-assembled datagram, byte by byte, so the builder is not the only
/// witness of the layout.
#[test]
fn hand_assembled_record_decodes_every_field() {
    #[rustfmt::skip]
    let p: Vec<u8> = vec![
        0, 5,             // version
        0, 1,             // count
        0, 0, 0xea, 0x60, // sys_uptime 60000
        0x65, 0x53, 0xf1, 0x00, // unix_secs 1700000000
        0, 0, 0, 9,       // unix_nsecs
        0, 0, 0, 100,     // flow_sequence
        1, 2,             // engine type 1, engine id 2
        0x40, 0x64,       // sampling: mode 1, interval 100
        // record
        192, 0, 2, 10,    // srcaddr
        198, 51, 100, 20, // dstaddr
        192, 0, 2, 1,     // nexthop
        0, 5, 0, 6,       // input 5, output 6
        0, 0, 0, 3,       // dPkts
        0, 0, 0x05, 0xdc, // dOctets 1500
        0, 0, 0x27, 0x10, // first 10000
        0, 0, 0x4e, 0x20, // last 20000
        0x1f, 0x90, 0, 53, // srcport 8080, dstport 53
        0, 0x12, 17, 0xb8, // pad1, tcp_flags, prot 17, tos
        0, 1, 0, 2,       // src_as, dst_as
        25, 26, 0, 0,     // src_mask, dst_mask, pad2
    ];
    let out = Decoder::default().decode(exporter(), &p).unwrap();
    assert_eq!(out.protocol, FlowProtocol::NetflowV5);
    assert_eq!(out.header.count, 1);
    assert_eq!(out.header.sys_uptime_ms, 60_000);
    assert_eq!(out.header.unix_secs, 1_700_000_000);
    assert_eq!(out.header.unix_nsecs, Some(9));
    assert_eq!(out.header.sequence, 100);
    assert_eq!(out.header.source_id, 0x0102);
    assert_eq!(out.header.engine_type, Some(1));
    assert_eq!(out.header.engine_id, Some(2));
    assert_eq!(out.header.sampling_mode, Some(1));
    let f = &out.flows[0];
    assert_eq!(f.export_protocol, FlowProtocol::NetflowV5);
    assert_eq!(f.src, Some("192.0.2.10".parse().unwrap()));
    assert_eq!(f.dst, Some("198.51.100.20".parse().unwrap()));
    assert_eq!(f.next_hop, Some("192.0.2.1".parse().unwrap()));
    assert_eq!(f.input_if, Some(5));
    assert_eq!(f.output_if, Some(6));
    assert_eq!(f.packets, Some(3));
    assert_eq!(f.bytes, Some(1500));
    assert_eq!(f.first_switched_ms, Some(10_000));
    assert_eq!(f.last_switched_ms, Some(20_000));
    assert_eq!(f.src_port, Some(8080));
    assert_eq!(f.dst_port, Some(53));
    assert_eq!(f.tcp_flags, Some(0x12));
    assert_eq!(f.protocol, Some(17));
    assert_eq!(f.tos, Some(0xb8));
    assert_eq!(f.src_mask, Some(25));
    assert_eq!(f.dst_mask, Some(26));
    assert_eq!(
        f.sampling_interval,
        Some(100),
        "14-bit interval, not extrapolated"
    );
    assert_eq!(
        f.bytes,
        Some(1500),
        "counters are not multiplied by the interval"
    );
    assert_eq!(f.start_ms, None, "v5 carries uptime-relative times only");
    assert_eq!(f.template_id, 0);
    assert!(!out.count_mismatch);
}

#[test]
fn builder_matches_layout_and_sampling_zero_is_unknown() {
    let p = V5Builder::new(0).records(&[rec(1), rec(2)]).build();
    assert_eq!(p.len(), 24 + 2 * 48);
    let out = Decoder::default().decode(exporter(), &p).unwrap();
    assert_eq!(out.flows.len(), 2);
    assert_eq!(out.flows[1].src, Some("10.0.0.2".parse().unwrap()));
    assert_eq!(out.flows[0].sampling_interval, None, "interval 0 = unknown");
    assert_eq!(out.header.sampling_mode, Some(0));
}

#[test]
fn sampling_mode_bits_do_not_leak_into_interval() {
    // Mode 2 (0b10) with interval 0x3fff.
    let p = V5Builder::new(0).sampling(2, 0x3fff).record(rec(1)).build();
    assert_eq!(&p[22..24], &[0xbf, 0xff]);
    let out = Decoder::default().decode(exporter(), &p).unwrap();
    assert_eq!(out.header.sampling_mode, Some(2));
    assert_eq!(out.flows[0].sampling_interval, Some(0x3fff));
}

/// flow_sequence counts flows: 0 (3 flows) -> 3 (2 flows) -> 5 is in order;
/// then 9 means 4 flows were missed.
#[test]
fn sequence_counts_flows_not_packets() {
    let mut d = Decoder::default();
    let send = |d: &mut Decoder, seq: u32, n: u8| {
        let recs: Vec<_> = (0..n).map(rec).collect();
        d.decode(exporter(), &V5Builder::new(seq).records(&recs).build())
            .unwrap()
            .sequence
    };
    assert_eq!(send(&mut d, 0, 3), SequenceStatus::First);
    assert_eq!(send(&mut d, 3, 2), SequenceStatus::InOrder);
    assert_eq!(send(&mut d, 5, 4), SequenceStatus::InOrder);
    assert_eq!(send(&mut d, 13, 1), SequenceStatus::Gap { missing: 4 });
    assert_eq!(send(&mut d, 9, 4), SequenceStatus::Late { behind: 5 });
    assert_eq!(send(&mut d, 9, 4), SequenceStatus::Duplicate);
    assert_eq!(send(&mut d, 14, 1), SequenceStatus::InOrder);
    let s = d.stats();
    assert_eq!(s.netflow_v5.sequence_gaps, 1);
    assert_eq!(s.netflow_v5.sequence_missing, 4, "flows, not packets");
    assert_eq!(s.netflow_v5.sequence_late, 1);
    assert_eq!(s.netflow_v5.sequence_duplicates, 1);
    // Late and duplicate datagrams are still decoded and delivered.
    assert_eq!(s.netflow_v5.flows, 19);
    assert_eq!(s.sequence_missing, 4);
}

#[test]
fn engines_are_separate_domains() {
    let mut d = Decoder::default();
    let a = V5Builder::new(0).engine(0, 1).record(rec(1)).build();
    let b = V5Builder::new(500).engine(0, 2).record(rec(1)).build();
    assert_eq!(
        d.decode(exporter(), &a).unwrap().sequence,
        SequenceStatus::First
    );
    assert_eq!(
        d.decode(exporter(), &b).unwrap().sequence,
        SequenceStatus::First
    );
    assert_eq!(d.stats().domains_tracked, 2);
}

#[test]
fn uptime_reset_is_restart() {
    let mut d = Decoder::default();
    d.decode(
        exporter(),
        &V5Builder::new(1000)
            .uptime(9_000_000)
            .record(rec(1))
            .build(),
    )
    .unwrap();
    let out = d
        .decode(
            exporter(),
            &V5Builder::new(0).uptime(100).record(rec(1)).build(),
        )
        .unwrap();
    assert_eq!(out.sequence, SequenceStatus::Restart);
    assert_eq!(d.stats().netflow_v5.exporter_restarts, 1);
}

#[test]
fn malformed_v5_is_rejected_without_state() {
    let good = V5Builder::new(0).record(rec(1)).build();
    let cases: Vec<(Vec<u8>, DecodeError)> = vec![
        (good[..23].to_vec(), DecodeError::TruncatedHeader),
        (
            V5Builder::new(0).build(),
            DecodeError::InvalidRecordCount { count: 0 },
        ),
        (
            V5Builder::new(0).count(31).records(&[rec(1); 31]).build(),
            DecodeError::InvalidRecordCount { count: 31 },
        ),
        (
            good[..good.len() - 1].to_vec(),
            DecodeError::InvalidLength {
                declared: 72,
                actual: 71,
            },
        ),
        (
            V5Builder::new(0).record(rec(1)).raw(&[0]).build(),
            DecodeError::InvalidLength {
                declared: 72,
                actual: 73,
            },
        ),
        (
            V5Builder::new(0).count(2).record(rec(1)).build(),
            DecodeError::InvalidLength {
                declared: 120,
                actual: 72,
            },
        ),
    ];
    let mut d = Decoder::default();
    for (p, want) in cases {
        assert_eq!(d.decode(exporter(), &p), Err(want));
    }
    assert_eq!(d.stats().domains_tracked, 0);
    assert_eq!(d.stats().netflow_v5.malformed, 6);
    assert_eq!(d.stats().malformed, 6);
}

#[test]
fn thirty_records_is_the_maximum_and_record_limit_applies() {
    let recs = [rec(1); 30];
    let p = V5Builder::new(0).records(&recs).build();
    assert_eq!(
        Decoder::default()
            .decode(exporter(), &p)
            .unwrap()
            .flows
            .len(),
        30
    );
    let mut small = Decoder::new(DecoderConfig {
        max_records_per_packet: 10,
        ..DecoderConfig::default()
    });
    assert_eq!(
        small.decode(exporter(), &p),
        Err(DecodeError::TooManyRecords)
    );
}

/// Deterministic mutation fuzzing: no panic; rejected input leaves no state.
#[test]
fn v5_mutation_fuzz() {
    let seed = V5Builder::new(7)
        .sampling(1, 10)
        .records(&[rec(1), rec(2), rec(3)])
        .build();
    let mut x: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..4000 {
        let mut p = seed.clone();
        for _ in 0..(next() % 4 + 1) {
            let i = (next() as usize) % p.len();
            p[i] = next() as u8;
        }
        if next() % 5 == 0 {
            let cut = (next() as usize) % p.len();
            p.truncate(cut);
        }
        let mut d = Decoder::default();
        if d.decode(exporter(), &p).is_err() {
            assert_eq!(d.stats().domains_tracked, 0);
            assert_eq!(d.stats().packets, 0);
        }
    }
}
