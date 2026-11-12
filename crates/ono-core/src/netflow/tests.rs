use super::builder::{PacketBuilder, STANDARD_V4_TEMPLATE, V4Record};
use super::field::{self, scope};
use super::*;

fn exporter() -> SocketAddr {
    "192.0.2.1:2055".parse().unwrap()
}

fn other_exporter() -> SocketAddr {
    "192.0.2.2:2055".parse().unwrap()
}

const T: &[(u16, u16)] = &[(field::IPV4_SRC_ADDR, 4), (field::IN_BYTES, 4)];

fn rec(a: [u8; 4], bytes: u32) -> Vec<u8> {
    let mut r = a.to_vec();
    r.extend_from_slice(&bytes.to_be_bytes());
    r
}

fn v4() -> V4Record {
    V4Record {
        src: "10.0.0.1".parse().unwrap(),
        dst: "10.0.0.2".parse().unwrap(),
        src_port: 51000,
        dst_port: 443,
        protocol: 6,
        tcp_flags: 0x1b,
        input_if: 3,
        output_if: 4,
        bytes: u64::MAX,
        packets: 12,
        first_ms: 1000,
        last_ms: 2000,
    }
}

#[test]
fn template_and_data_in_one_datagram() {
    let mut d = Decoder::default();
    let p = PacketBuilder::new(1, 0)
        .template(256, T)
        .data(256, &[rec([192, 168, 1, 2], 1000)])
        .build();
    let out = d.decode(exporter(), &p).unwrap();
    assert_eq!(out.flows.len(), 1);
    assert_eq!(out.flows[0].src, Some("192.168.1.2".parse().unwrap()));
    assert_eq!(out.flows[0].bytes, Some(1000));
    assert_eq!(out.flows[0].packets, None, "absent fields stay missing");
    assert!(!out.count_mismatch);
    assert_eq!(out.sequence, SequenceStatus::First);
}

#[test]
fn data_before_template_is_counted_then_decodes() {
    let mut d = Decoder::default();
    let data = PacketBuilder::new(1, 0)
        .data(256, &[rec([1, 2, 3, 4], 5)])
        .build();
    let out = d.decode(exporter(), &data).unwrap();
    assert!(out.flows.is_empty());
    assert_eq!(out.unknown_template_flowsets, 1);
    d.decode(
        exporter(),
        &PacketBuilder::new(2, 0).template(256, T).build(),
    )
    .unwrap();
    let data = PacketBuilder::new(3, 0)
        .data(256, &[rec([1, 2, 3, 4], 5)])
        .build();
    assert_eq!(d.decode(exporter(), &data).unwrap().flows.len(), 1);
    assert_eq!(d.stats().unknown_template_flowsets, 1);
}

#[test]
fn standard_v4_template_with_64_bit_counters() {
    let mut d = Decoder::default();
    let p = PacketBuilder::new(1, 0)
        .template(300, STANDARD_V4_TEMPLATE)
        .data(300, &[v4().encode()])
        .build();
    let f = &d.decode(exporter(), &p).unwrap().flows[0];
    assert_eq!(f.bytes, Some(u64::MAX));
    assert_eq!(f.packets, Some(12));
    assert_eq!(f.src_port, Some(51000));
    assert_eq!(f.dst_port, Some(443));
    assert_eq!(f.protocol, Some(6));
    assert_eq!(f.tcp_flags, Some(0x1b));
    assert_eq!(f.input_if, Some(3));
    assert_eq!(f.output_if, Some(4));
    assert_eq!(f.first_switched_ms, Some(1000));
    assert_eq!(f.last_switched_ms, Some(2000));
}

#[test]
fn ipv6_endpoints() {
    let mut d = Decoder::default();
    let t = &[(field::IPV6_SRC_ADDR, 16), (field::IPV6_DST_ADDR, 16)];
    let src: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let dst: Ipv6Addr = "2001:db8::2".parse().unwrap();
    let r = [src.octets(), dst.octets()].concat();
    let p = PacketBuilder::new(1, 0)
        .template(256, t)
        .data(256, &[r])
        .build();
    let f = &d.decode(exporter(), &p).unwrap().flows[0];
    assert_eq!(f.src, Some(IpAddr::V6(src)));
    assert_eq!(f.dst, Some(IpAddr::V6(dst)));
}

#[test]
fn exporter_and_source_id_isolation() {
    let mut d = Decoder::default();
    d.decode(
        exporter(),
        &PacketBuilder::new(1, 1).template(256, T).build(),
    )
    .unwrap();
    let data = |src| {
        PacketBuilder::new(2, src)
            .data(256, &[rec([1, 1, 1, 1], 1)])
            .build()
    };
    // Same exporter, other source ID: unknown.
    assert_eq!(
        d.decode(exporter(), &data(2))
            .unwrap()
            .unknown_template_flowsets,
        1
    );
    // Other exporter, same source ID: unknown.
    assert_eq!(
        d.decode(other_exporter(), &data(1))
            .unwrap()
            .unknown_template_flowsets,
        1
    );
    // Original scope decodes; source port change is irrelevant.
    let moved: SocketAddr = "192.0.2.1:40000".parse().unwrap();
    assert_eq!(d.decode(moved, &data(1)).unwrap().flows.len(), 1);
}

#[test]
fn template_replacement_changes_layout() {
    let mut d = Decoder::default();
    d.decode(
        exporter(),
        &PacketBuilder::new(1, 0).template(256, T).build(),
    )
    .unwrap();
    let t2 = &[(field::IN_PKTS, 2)];
    d.decode(
        exporter(),
        &PacketBuilder::new(2, 0).template(256, t2).build(),
    )
    .unwrap();
    let p = PacketBuilder::new(3, 0)
        .data(256, &[vec![0, 9], vec![0, 7]])
        .build();
    let flows = d.decode(exporter(), &p).unwrap().flows;
    assert_eq!(flows.len(), 2);
    assert_eq!(flows[0].packets, Some(9));
    assert_eq!(flows[0].bytes, None);
}

#[test]
fn unknown_valid_fields_are_skipped_by_width() {
    let mut d = Decoder::default();
    let t = &[(999, 3), (field::IN_BYTES, 4), (field::IPV4_SRC_ADDR, 4)];
    let r = vec![7, 7, 7, 0, 0, 0, 42, 10, 0, 0, 9];
    let p = PacketBuilder::new(1, 0)
        .template(256, t)
        .data(256, &[r])
        .build();
    let f = &d.decode(exporter(), &p).unwrap().flows[0];
    assert_eq!(f.bytes, Some(42));
    assert_eq!(f.src, Some("10.0.0.9".parse().unwrap()));
}

#[test]
fn malformed_packet_does_not_mutate_templates() {
    let mut d = Decoder::default();
    // Valid template followed by a FlowSet whose length runs past the datagram.
    let p = PacketBuilder::new(1, 0)
        .template(256, T)
        .raw(&[1, 0, 0, 200])
        .build();
    assert!(matches!(
        d.decode(exporter(), &p),
        Err(DecodeError::InvalidFlowSetLength { .. })
    ));
    assert_eq!(d.stats().templates_cached, 0);
    assert_eq!(d.stats().malformed, 1);
    assert_eq!(d.stats().domains_tracked, 0, "sequence state untouched");
}

#[test]
fn rejects_structural_errors() {
    let mut d = Decoder::default();
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (vec![0; 5], "short"),
        (PacketBuilder::new(1, 0).build()[..19].to_vec(), "header"),
        (
            PacketBuilder::new(1, 0).raw(&[0, 0, 0, 0]).build(),
            "zero length",
        ),
        (
            PacketBuilder::new(1, 0).raw(&[0, 0]).build(),
            "flowset header",
        ),
        (
            PacketBuilder::new(1, 0)
                .raw(&[0, 0, 0, 8, 0, 10, 0, 1])
                .build(),
            "template id < 256",
        ),
        (
            PacketBuilder::new(1, 0)
                .raw(&[0, 0, 0, 12, 1, 0, 0, 2, 0, 8, 0, 4])
                .build(),
            "truncated template",
        ),
        (
            PacketBuilder::new(1, 0)
                .raw(&[0, 0, 0, 12, 1, 0, 0, 1, 0, 8, 0, 0])
                .build(),
            "zero width",
        ),
        (
            PacketBuilder::new(1, 0)
                .raw(&[0, 0, 0, 12, 1, 0, 0, 1, 0, 8, 255, 255])
                .build(),
            "variable width",
        ),
        (
            PacketBuilder::new(1, 0)
                .raw(&[0, 0, 0, 8, 1, 0, 0x01, 0x00])
                .build(),
            "too many fields",
        ),
    ];
    for (packet, what) in cases {
        assert!(d.decode(exporter(), &packet).is_err(), "{what}");
    }
    assert_eq!(d.stats().templates_cached, 0);
}

#[test]
fn padding_rules() {
    let mut d = Decoder::default();
    d.decode(
        exporter(),
        &PacketBuilder::new(1, 0).template(256, T).build(),
    )
    .unwrap();
    // 8-byte record + 3 zero bytes padding: legal.
    let mut ok = vec![1, 0, 0, 15];
    ok.extend(rec([1, 1, 1, 1], 1));
    ok.extend([0, 0, 0]);
    assert_eq!(
        d.decode(exporter(), &PacketBuilder::new(2, 0).raw(&ok).build())
            .unwrap()
            .flows
            .len(),
        1
    );
    // Non-zero trailing bytes (MikroTik sends leftovers): accepted, counted.
    let mut odd = vec![1, 0, 0, 14];
    odd.extend(rec([1, 1, 1, 1], 1));
    odd.extend([0, 7]);
    let out = d
        .decode(exporter(), &PacketBuilder::new(3, 0).raw(&odd).build())
        .unwrap();
    assert_eq!((out.flows.len(), out.nonzero_padding), (1, 1));
    // Anything shorter than a record is padding: seven zero bytes too.
    let mut long = vec![1, 0, 0, 19];
    long.extend(rec([1, 1, 1, 1], 1));
    long.extend([0; 7]);
    let out = d
        .decode(exporter(), &PacketBuilder::new(4, 0).raw(&long).build())
        .unwrap();
    assert_eq!((out.flows.len(), out.nonzero_padding), (1, 0));
    assert_eq!(d.stats().nonzero_padding, 1);
}

#[test]
fn options_sampling_applies_to_flows() {
    let mut d = Decoder::default();
    let p = PacketBuilder::new(1, 0)
        .options_template(
            400,
            &[(scope::SYSTEM, 4)],
            &[(field::FLOW_SAMPLER_ID, 1), (field::SAMPLING_INTERVAL, 4)],
        )
        .data(400, &[vec![0, 0, 0, 0, 5, 0, 0, 0, 100]])
        .template(256, &[(field::FLOW_SAMPLER_ID, 1), (field::IN_BYTES, 4)])
        .data(256, &[vec![5, 0, 0, 0, 10], vec![6, 0, 0, 0, 10]])
        .build();
    let out = d.decode(exporter(), &p).unwrap();
    assert_eq!(out.options.len(), 1);
    assert_eq!(out.options[0].scope, vec![(scope::SYSTEM, Some(0))]);
    assert_eq!(out.options[0].sampler_id, Some(5));
    assert_eq!(out.flows[0].sampling_interval, Some(100));
    assert_eq!(out.flows[0].bytes, Some(10), "counts are not extrapolated");
    assert_eq!(
        out.flows[1].sampling_interval, None,
        "unknown sampler stays unknown"
    );
    // Persisted for later packets.
    let later = PacketBuilder::new(2, 0)
        .data(256, &[vec![5, 0, 0, 0, 1]])
        .build();
    assert_eq!(
        d.decode(exporter(), &later).unwrap().flows[0].sampling_interval,
        Some(100)
    );
}

#[test]
fn malformed_options_template_rejected() {
    let mut d = Decoder::default();
    // Scope length not a multiple of 4.
    let raw = [0, 1, 0, 14, 1, 144, 0, 2, 0, 4, 0, 1, 0, 0];
    assert!(
        d.decode(exporter(), &PacketBuilder::new(1, 0).raw(&raw).build())
            .is_err()
    );
}

#[test]
fn restart_invalidates_templates() {
    let mut d = Decoder::default();
    d.decode(
        exporter(),
        &PacketBuilder::new(100, 0)
            .uptime(5_000_000)
            .template(256, T)
            .build(),
    )
    .unwrap();
    let data = PacketBuilder::new(1, 0)
        .uptime(1_000)
        .data(256, &[rec([1, 1, 1, 1], 1)])
        .build();
    let out = d.decode(exporter(), &data).unwrap();
    assert_eq!(out.sequence, SequenceStatus::Restart);
    assert_eq!(out.unknown_template_flowsets, 1);
    assert_eq!(d.stats().exporter_restarts, 1);
    assert_eq!(d.stats().templates_cached, 0);
}

#[test]
fn sequence_stats() {
    let mut d = Decoder::default();
    for seq in [1, 2, 5, 3, 3] {
        d.decode(exporter(), &PacketBuilder::new(seq, 0).build())
            .unwrap();
    }
    let s = d.stats();
    assert_eq!(s.sequence_gaps, 1);
    assert_eq!(s.sequence_missing, 2);
    assert_eq!(s.sequence_late, 1);
    assert_eq!(s.sequence_duplicates, 1);
}

#[test]
fn count_mismatch_is_diagnostic() {
    let mut d = Decoder::default();
    let p = PacketBuilder::new(1, 0).template(256, T).count(9).build();
    assert!(d.decode(exporter(), &p).unwrap().count_mismatch);
    assert_eq!(d.stats().count_mismatches, 1);
}

#[test]
fn template_cache_is_bounded() {
    let mut d = Decoder::new(DecoderConfig {
        max_templates: 8,
        max_templates_per_exporter: 4,
        ..DecoderConfig::default()
    });
    let base = Instant::now();
    for i in 0..10u16 {
        let p = PacketBuilder::new(u32::from(i) + 1, 0)
            .template(256 + i, T)
            .build();
        d.decode_at(exporter(), &p, base + Duration::from_millis(u64::from(i)))
            .unwrap();
    }
    assert_eq!(d.stats().templates_cached, 4);
    for i in 0..10u16 {
        let p = PacketBuilder::new(u32::from(i) + 1, 1)
            .template(256 + i, T)
            .build();
        d.decode_at(
            other_exporter(),
            &p,
            base + Duration::from_millis(100 + u64::from(i)),
        )
        .unwrap();
    }
    assert!(d.stats().templates_cached <= 8);
    assert!(d.stats().templates_evicted >= 12);
}

#[test]
fn templates_expire_after_ttl() {
    let mut d = Decoder::new(DecoderConfig {
        template_ttl: Duration::from_secs(60),
        ..DecoderConfig::default()
    });
    let t0 = Instant::now();
    d.decode_at(
        exporter(),
        &PacketBuilder::new(1, 0).template(256, T).build(),
        t0,
    )
    .unwrap();
    let data = PacketBuilder::new(2, 0)
        .data(256, &[rec([1, 1, 1, 1], 1)])
        .build();
    let out = d
        .decode_at(exporter(), &data, t0 + Duration::from_secs(61))
        .unwrap();
    assert_eq!(out.unknown_template_flowsets, 1);
    assert_eq!(d.stats().templates_expired, 1);
}

#[test]
fn record_limit_per_packet() {
    let mut d = Decoder::new(DecoderConfig {
        max_records_per_packet: 3,
        ..DecoderConfig::default()
    });
    let p = PacketBuilder::new(1, 0)
        .template(256, T)
        .data(256, &vec![rec([1, 1, 1, 1], 1); 4])
        .build();
    assert_eq!(d.decode(exporter(), &p), Err(DecodeError::TooManyRecords));
}

/// Deterministic mutation fuzzing: no input may panic, and rejected input
/// must leave the template cache exactly as it was.
#[test]
fn mutation_fuzz_never_panics_or_leaks_state() {
    let seeds = [
        PacketBuilder::new(1, 0)
            .template(300, STANDARD_V4_TEMPLATE)
            .data(300, &[v4().encode(), v4().encode()])
            .build(),
        PacketBuilder::new(1, 0)
            .options_template(
                400,
                &[(scope::INTERFACE, 4)],
                &[
                    (field::SAMPLING_INTERVAL, 4),
                    (field::SAMPLING_ALGORITHM, 1),
                ],
            )
            .data(400, &[vec![0, 0, 0, 1, 0, 0, 0, 10, 2]])
            .build(),
    ];
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for seed in &seeds {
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
            let before = d.stats().templates_cached;
            if d.decode(exporter(), &p).is_err() {
                assert_eq!(d.stats().templates_cached, before);
                assert_eq!(d.stats().domains_tracked, 0);
            }
        }
    }
}

/// OPNsense (seen on a test firewall): one NetFlow v9 export per interface,
/// all through one socket with source ID 0 and one uptime clock, so two
/// sequence runs interleave (LAN 0x0ffb.., WAN 0x0623..). Each sends its
/// template once. Every flow decodes; no restart drops the templates.
#[test]
fn interleaved_exports_under_one_source_id_keep_their_templates() {
    let mut d = Decoder::default();
    let up = 0x344d_c928u32;
    let lan = |seq: u32, up: u32, with_template: bool| {
        let b = PacketBuilder::new(seq, 0).uptime(up);
        let b = if with_template { b.template(256, T) } else { b };
        b.data(256, &[rec([192, 0, 2, 70], 100)]).build()
    };
    let wan = |seq: u32, up: u32, with_template: bool| {
        let b = PacketBuilder::new(seq, 0).uptime(up);
        let b = if with_template { b.template(256, T) } else { b };
        b.data(256, &[rec([203, 0, 113, 158], 200)]).build()
    };
    let packets = [
        lan(0x0ffb, up, true),
        lan(0x0ffc, up, false),
        wan(0x0623, up, true),
        lan(0x0ffd, up + 1000, false),
        wan(0x0624, up + 1000, false),
        lan(0x0ffe, up + 1000, false),
        wan(0x0625, up + 2000, false),
        lan(0x0fff, up + 2000, false),
        lan(0x1001, up + 2000, false), // 0x1000 lost
        wan(0x0626, up + 3000, false),
    ];
    let mut flows = 0;
    for p in &packets {
        flows += d.decode(exporter(), p).unwrap().flows.len();
    }
    assert_eq!(flows, packets.len());
    let s = d.stats();
    assert_eq!(s.exporter_restarts, 0);
    assert_eq!(s.unknown_template_flowsets, 0);
    assert_eq!((s.sequence_gaps, s.sequence_missing), (1, 1));
    // A real reboot (uptime back near zero) still drops the templates.
    let reboot = PacketBuilder::new(1, 0)
        .uptime(5_000)
        .data(256, &[rec([192, 0, 2, 70], 100)])
        .build();
    let out = d.decode(exporter(), &reboot).unwrap();
    assert_eq!(out.sequence, SequenceStatus::Restart);
    assert!(out.flows.is_empty());
    assert_eq!(out.unknown_template_flowsets, 1);
}

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// A MikroTik RouterOS NetFlow v9 export, modelled on a capture (addresses and
/// MACs replaced with documentation values): its
/// templates (256 for IPv4, 94-byte records; 257 for IPv6), then a data
/// FlowSet of one record and two padding bytes holding leftovers (0x0662)
/// instead of zeros. Rejecting that padding hid two of three MikroTiks.
#[test]
fn mikrotik_export_with_nonzero_padding_decodes() {
    let templates = hex(
        "0009 0002 2294 eeaa 6af5 8b10 0000 00e7 0000 0000 0000 00d8 0100 001a 0015 0004 \
         0016 0004 0002 0008 0001 0008 000a 0004 000e 0004 0008 0004 000c 0004 0004 0001 \
         0005 0001 0007 0002 000b 0002 000f 0004 000d 0001 0009 0001 0006 0001 0022 0004 \
         0023 0001 0050 0006 0038 0006 0039 0006 0051 0006 00e1 0004 00e2 0004 00e3 0002 \
         00e4 0002 0101 0019 003c 0001 001b 0010 001d 0001 000a 0004 001c 0010 001e 0001 \
         000e 0004 003e 0010 0004 0001 0006 0001 0022 0004 0023 0001 0005 0001 0007 0002 \
         000b 0002 001f 0004 0040 0004 0015 0004 0016 0004 0001 0008 0002 0008 0050 0006 \
         0038 0006 0039 0006 0051 0006",
    );
    let data = hex(
        "0009 0001 2294 f2b0 6af5 8b11 0000 00e8 0000 0000 0100 0064 2294 b386 2294 b386 \
         0000 0000 0000 0001 0000 0000 0000 0048 0000 0009 0000 0000 c000 02b9 ffff ffff \
         1100 ffe2 ffe2 0000 0000 0000 0000 0000 0001 ffff ffff ffff 0200 0000 0001 0200 \
         0000 0002 0000 0000 0000 c000 02b9 ffff ffff 0000 ffe2 0662",
    );
    let from: SocketAddr = "192.0.2.102:2057".parse().unwrap();
    let mut d = Decoder::default();
    assert_eq!(d.decode(from, &templates).unwrap().templates_learned, 2);
    let out = d.decode(from, &data).unwrap();
    assert_eq!(out.flows.len(), 1);
    assert_eq!(out.nonzero_padding, 1);
    let f = &out.flows[0];
    assert_eq!(f.src, Some("192.0.2.185".parse().unwrap()));
    assert_eq!(f.dst, Some("255.255.255.255".parse().unwrap()));
    assert_eq!(
        (f.src_port, f.dst_port, f.protocol),
        (Some(65506), Some(65506), Some(17))
    );
    assert_eq!((f.bytes, f.packets), (Some(72), Some(1)));
}
