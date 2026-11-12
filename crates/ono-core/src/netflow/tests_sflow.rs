//! sFlow v5 fixtures. Structure names refer to the sFlow Version 5
//! specification (sflow.org/sflow_version_5.txt): `sample_datagram_v5`,
//! `flow_sample`, `flow_sample_expanded`, `counters_sample`,
//! `sampled_header`, `sampled_ipv4`, `extended_switch`, `extended_router`,
//! `if_counters`.

use super::builder::{
    SflowBuilder, SflowCounterSample, SflowFlowSample, SflowGenericCounters, SflowRecord,
    ethernet_ipv4_tcp, ethernet_ipv6_udp, frame,
};
use super::*;

fn exporter() -> SocketAddr {
    "192.0.2.20:6343".parse().unwrap()
}

fn agent() -> Option<IpAddr> {
    Some("198.51.100.1".parse().unwrap())
}

fn a4(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn a6(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

fn one(records: Vec<SflowRecord>) -> Vec<u8> {
    SflowBuilder::new(agent(), 0, 1)
        .flow_sample(&SflowFlowSample {
            sampling_rate: 512,
            input: 3,
            output: 4,
            records,
            ..SflowFlowSample::default()
        })
        .build()
}

fn decode_one(records: Vec<SflowRecord>) -> Flow {
    let out = Decoder::default()
        .decode(exporter(), &one(records))
        .unwrap();
    assert_eq!(out.flows.len(), 1);
    out.flows[0].clone()
}

/// `sample_datagram_v5` + compact `flow_sample` + `sampled_header`,
/// assembled by hand around a synthetic Ethernet/IPv4/TCP frame.
#[test]
fn hand_assembled_datagram() {
    let frame = ethernet_ipv4_tcp(a4("10.0.0.1"), a4("10.0.0.2"), 40000, 443, 0x18);
    assert_eq!(frame.len(), 54);
    let mut record = Vec::new();
    record.extend_from_slice(&[0, 0, 0, 1]); // data_format 0:1 sampled_header
    record.extend_from_slice(&[0, 0, 0, 72]); // length: 16 + 54 + 2 pad
    record.extend_from_slice(&[0, 0, 0, 1]); // header_protocol ETHERNET-ISO88023
    record.extend_from_slice(&[0, 0, 0x05, 0xee]); // frame_length 1518
    record.extend_from_slice(&[0, 0, 0, 4]); // stripped (FCS)
    record.extend_from_slice(&[0, 0, 0, 54]); // header length
    record.extend_from_slice(&frame);
    record.extend_from_slice(&[0, 0]); // XDR pad of the header opaque
    #[rustfmt::skip]
    let mut sample: Vec<u8> = vec![
        0, 0, 0, 9,          // sequence_number
        0, 0, 0, 3,          // source_id: type 0, index 3
        0, 0, 0x04, 0,       // sampling_rate 1024
        0, 0, 0x10, 0,       // sample_pool
        0, 0, 0, 0,          // drops
        0, 0, 0, 3,          // input ifIndex 3
        0x3f, 0xff, 0xff, 0xff, // output: internal
        0, 0, 0, 1,          // flow record count
    ];
    sample.extend_from_slice(&record);
    #[rustfmt::skip]
    let mut p: Vec<u8> = vec![
        0, 0, 0, 5,          // version 5
        0, 0, 0, 1,          // agent address type IPv4
        198, 51, 100, 1,     // agent address
        0, 0, 0, 2,          // sub_agent_id
        0, 0, 0, 77,         // sequence_number
        0, 0, 0x27, 0x10,    // uptime 10000 ms
        0, 0, 0, 1,          // num_samples
        0, 0, 0, 1,          // sample data_format 0:1 flow_sample
    ];
    p.extend_from_slice(&(sample.len() as u32).to_be_bytes());
    p.extend_from_slice(&sample);
    // The builder produces the same bytes.
    let built = SflowBuilder::new(agent(), 2, 77)
        .uptime(10_000)
        .flow_sample(&SflowFlowSample {
            sequence: 9,
            source_id_index: 3,
            sampling_rate: 1024,
            sample_pool: 4096,
            input: 3,
            output: 0x3fff_ffff,
            records: vec![SflowRecord::raw_header(1, 1518, 4, &frame)],
            ..SflowFlowSample::default()
        })
        .build();
    assert_eq!(p, built);

    let out = Decoder::default().decode(exporter(), &p).unwrap();
    assert_eq!(out.protocol, FlowProtocol::Sflow5);
    assert_eq!(out.agent, agent());
    assert_eq!(out.header.source_id, 2);
    assert_eq!(out.header.sequence, 77);
    assert_eq!(out.header.sys_uptime_ms, 10_000);
    assert_eq!(out.header.unix_secs, 0, "sFlow carries no wall clock");
    assert_eq!(out.header.count, 1);
    let f = &out.flows[0];
    assert_eq!(f.export_protocol, FlowProtocol::Sflow5);
    assert_eq!(f.src, Some("10.0.0.1".parse().unwrap()));
    assert_eq!(f.dst, Some("10.0.0.2".parse().unwrap()));
    assert_eq!(f.src_port, Some(40000));
    assert_eq!(f.dst_port, Some(443));
    assert_eq!(f.protocol, Some(6));
    assert_eq!(f.tcp_flags, Some(0x18));
    assert_eq!(f.bytes, Some(1518), "frame length, not multiplied");
    assert_eq!(f.packets, Some(1));
    assert_eq!(f.sampling_interval, Some(1024));
    assert_eq!(f.input_if, Some(3));
    assert_eq!(f.output_if, None, "0x3FFFFFFF is the agent itself");
    assert_eq!(f.vlan, None);
}

#[test]
fn vlan_tagged_frames() {
    let ip = frame::ipv4(
        a4("10.9.0.1"),
        a4("10.9.0.2"),
        17,
        0xb8,
        &frame::udp(5353, 53, 10),
    );
    let tagged = frame::ethernet(Some(42), frame::ETHERTYPE_IPV4, &ip);
    let f = decode_one(vec![SflowRecord::ethernet(&tagged)]);
    assert_eq!(f.vlan, Some(42));
    assert_eq!(f.src, Some("10.9.0.1".parse().unwrap()));
    assert_eq!(f.protocol, Some(17));
    assert_eq!(f.tos, Some(0xb8));
    assert_eq!(f.src_port, Some(5353));
    assert_eq!(f.dst_port, Some(53));
    assert_eq!(f.tcp_flags, None, "UDP has no flags");
    // QinQ: 802.1ad outer tag 100, inner 802.1Q 200; outer VLAN reported.
    let inner = frame::ethernet(Some(200), frame::ETHERTYPE_IPV4, &ip);
    let mut qinq = inner[..12].to_vec();
    qinq.extend_from_slice(&[0x88, 0xa8, 0, 100]);
    qinq.extend_from_slice(&inner[12..]);
    let f = decode_one(vec![SflowRecord::ethernet(&qinq)]);
    assert_eq!(f.vlan, Some(100));
    assert_eq!(f.dst, Some("10.9.0.2".parse().unwrap()));
}

#[test]
fn ipv6_with_extension_header_and_tcp_flags() {
    // Hop-by-hop options header (8 bytes) then TCP with FIN+PSH+ACK.
    let mut payload = vec![6, 0, 1, 4, 0, 0, 0, 0];
    payload.extend(frame::tcp(22, 50123, 0x19));
    let ip = frame::ipv6(a6("2001:db8::1"), a6("2001:db8::2"), 0, 0x2e, &payload);
    let eth = frame::ethernet(None, frame::ETHERTYPE_IPV6, &ip);
    let f = decode_one(vec![SflowRecord::ethernet(&eth)]);
    assert_eq!(f.src, Some("2001:db8::1".parse().unwrap()));
    assert_eq!(f.dst, Some("2001:db8::2".parse().unwrap()));
    assert_eq!(f.protocol, Some(6));
    assert_eq!(f.tos, Some(0x2e));
    assert_eq!(f.src_port, Some(22));
    assert_eq!(f.dst_port, Some(50123));
    assert_eq!(f.tcp_flags, Some(0x19));
    // header_protocol 12: the header starts at IPv6.
    let f = decode_one(vec![SflowRecord::raw_header(12, 1000, 0, &ip)]);
    assert_eq!(f.tcp_flags, Some(0x19));
    assert_eq!(f.bytes, Some(1000));
    // Plain UDP helper.
    let f = decode_one(vec![SflowRecord::ethernet(&ethernet_ipv6_udp(
        a6("fe80::1"),
        a6("ff02::fb"),
        5353,
        5353,
    ))]);
    assert_eq!(f.protocol, Some(17));
    assert_eq!(f.dst_port, Some(5353));
}

#[test]
fn icmp_fragments_and_truncated_headers() {
    let icmp = frame::ipv4(a4("10.0.0.1"), a4("10.0.0.2"), 1, 0, &frame::icmp(8, 0));
    let f = decode_one(vec![SflowRecord::raw_header(11, 84, 0, &icmp)]);
    assert_eq!(f.protocol, Some(1));
    assert_eq!(f.src_port, None);
    assert_eq!(f.dst_port, Some(0x0800), "type 8 code 0");

    let mut frag = frame::ipv4(a4("10.0.0.1"), a4("10.0.0.2"), 17, 0, &frame::udp(1, 2, 0));
    frag[6] = 0x00;
    frag[7] = 0xb9; // fragment offset 185 (non-first fragment)
    let f = decode_one(vec![SflowRecord::raw_header(11, 1500, 0, &frag)]);
    assert_eq!(f.protocol, Some(17));
    assert_eq!(
        f.src_port, None,
        "no transport header in a non-first fragment"
    );

    // Snap length cut inside the TCP header: addresses and ports, no flags.
    let full = ethernet_ipv4_tcp(a4("10.0.0.1"), a4("10.0.0.2"), 1000, 2000, 0x02);
    let f = decode_one(vec![SflowRecord::raw_header(
        1,
        1514,
        0,
        &full[..14 + 20 + 6],
    )]);
    assert_eq!(f.src_port, Some(1000));
    assert_eq!(f.tcp_flags, None);
    // Cut inside the IP header: nothing beyond Ethernet, but still a sample.
    let f = decode_one(vec![SflowRecord::raw_header(1, 1514, 0, &full[..20])]);
    assert_eq!(f.src, None);
    assert_eq!(f.bytes, Some(1514));
    assert_eq!(f.packets, Some(1));
    // Unknown header protocol: still one sampled packet of known size.
    let f = decode_one(vec![SflowRecord::raw_header(7, 64, 0, &[1, 2, 3])]);
    assert_eq!(f.protocol, None);
    assert_eq!(f.bytes, Some(64));
}

#[test]
fn sampled_ipv4_and_extended_records() {
    let mut ipv4 = Vec::new();
    for v in [1200u32, 6] {
        ipv4.extend_from_slice(&v.to_be_bytes());
    }
    ipv4.extend_from_slice(&[10, 1, 1, 1, 10, 2, 2, 2]);
    for v in [80u32, 33000, 0x10, 0] {
        ipv4.extend_from_slice(&v.to_be_bytes());
    }
    let f = decode_one(vec![
        SflowRecord::new(0, 3, ipv4),
        SflowRecord::extended_switch(30, 31),
        SflowRecord::extended_router(Some("10.0.0.254".parse().unwrap()), 24, 16),
    ]);
    assert_eq!(f.bytes, Some(1200));
    assert_eq!(f.src, Some("10.1.1.1".parse().unwrap()));
    assert_eq!(f.src_port, Some(80));
    assert_eq!(f.dst_port, Some(33000));
    assert_eq!(f.tcp_flags, Some(0x10));
    assert_eq!(f.vlan, Some(30));
    assert_eq!(f.next_hop, Some("10.0.0.254".parse().unwrap()));
    assert_eq!(f.src_mask, Some(24));
    assert_eq!(f.dst_mask, Some(16));
    assert_eq!(f.input_if, Some(3));
    assert_eq!(f.output_if, Some(4));
    assert_eq!(f.sampling_interval, Some(512));
}

/// `flow_sample_expanded` carries 32-bit interface values.
#[test]
fn expanded_flow_sample() {
    let frame = ethernet_ipv4_tcp(a4("10.0.0.1"), a4("10.0.0.2"), 1, 2, 0x02);
    let p = SflowBuilder::new(agent(), 0, 1)
        .flow_sample(&SflowFlowSample {
            expanded: true,
            source_id_index: 70_000_000,
            sampling_rate: 2000,
            input: 20_000_000,
            output: 0x8000_0002, // format 2: multiple interfaces
            records: vec![SflowRecord::ethernet(&frame)],
            ..SflowFlowSample::default()
        })
        .build();
    let f = &Decoder::default().decode(exporter(), &p).unwrap().flows[0];
    assert_eq!(f.input_if, Some(20_000_000));
    assert_eq!(f.output_if, None);
    assert_eq!(f.sampling_interval, Some(2000));
    assert_eq!(f.bytes, Some(frame.len() as u64 + 4));
}

#[test]
fn counter_samples_expose_generic_interface_counters() {
    let c = SflowGenericCounters {
        if_index: 7,
        if_type: 6,
        speed: 1_000_000_000,
        direction: 1,
        status: 3,
        in_octets: 123_456_789_000,
        in_unicast: 10,
        in_multicast: 11,
        in_broadcast: 12,
        in_discards: 13,
        in_errors: 14,
        in_unknown_protos: u32::MAX,
        out_octets: u64::MAX,
        out_unicast: 20,
        out_multicast: 21,
        out_broadcast: 22,
        out_discards: 23,
        out_errors: 24,
        promiscuous: 0,
    };
    let p = SflowBuilder::new(agent(), 1, 5)
        .counter_sample(&SflowCounterSample {
            expanded: false,
            sequence: 99,
            source_id_type: 0,
            source_id_index: 7,
            records: vec![c.record(), SflowRecord::new(0, 2, vec![0; 8])],
        })
        .counter_sample(&SflowCounterSample {
            expanded: true,
            sequence: 100,
            source_id_type: 0,
            source_id_index: 30_000_000,
            records: vec![
                SflowGenericCounters {
                    if_index: 30_000_000,
                    status: 1,
                    ..c
                }
                .record(),
            ],
        })
        .build();
    let mut d = Decoder::default();
    let out = d.decode(exporter(), &p).unwrap();
    assert!(out.flows.is_empty());
    assert_eq!(out.interface_counters.len(), 2);
    let i = &out.interface_counters[0];
    assert_eq!(i.agent, agent());
    assert_eq!(i.sub_agent_id, 1);
    assert_eq!(i.sample_sequence, 99);
    assert_eq!((i.source_id_type, i.source_id_index), (0, 7));
    assert_eq!(i.if_index, 7);
    assert_eq!(i.if_type, 6);
    assert_eq!(i.speed, Some(1_000_000_000));
    assert!(i.admin_up && i.oper_up);
    assert_eq!(i.in_octets, Some(123_456_789_000));
    assert_eq!(i.in_errors, Some(14));
    assert_eq!(i.in_unknown_protos, None, "all ones = not available");
    assert_eq!(i.out_octets, None);
    assert_eq!(i.out_errors, Some(24));
    let e = &out.interface_counters[1];
    assert_eq!(e.source_id_index, 30_000_000);
    assert!(e.admin_up && !e.oper_up);
    let s = d.stats();
    assert_eq!(s.interface_counters, 2);
    assert_eq!(s.unsupported_records, 1, "ethernet counters record skipped");
}

#[test]
fn unknown_samples_and_records_are_skipped_by_length() {
    let frame = ethernet_ipv4_tcp(a4("10.0.0.1"), a4("10.0.0.2"), 1, 2, 0x02);
    let p = SflowBuilder::new(agent(), 0, 1)
        .raw_sample(4413, 5, &[1, 2, 3, 4, 5, 6]) // vendor sample, padded
        .flow_sample(&SflowFlowSample {
            records: vec![
                SflowRecord::new(0, 1005, vec![9; 10]), // unsupported, padded
                SflowRecord::ethernet(&frame),
            ],
            ..SflowFlowSample::default()
        })
        .flow_sample(&SflowFlowSample {
            records: vec![SflowRecord::new(9, 1, vec![0; 4])],
            ..SflowFlowSample::default()
        })
        .build();
    let mut d = Decoder::default();
    let out = d.decode(exporter(), &p).unwrap();
    assert_eq!(out.flows.len(), 1);
    assert_eq!(out.flows[0].dst_port, Some(2));
    // vendor sample + unknown record + enterprise-9 record + the sample
    // that described no packet.
    assert_eq!(d.stats().unsupported_records, 4);
}

/// Sequence numbers count datagrams per agent address + sub-agent.
#[test]
fn sequence_per_agent_and_sub_agent() {
    let mut d = Decoder::default();
    let status = |d: &mut Decoder, from: &str, agent: Option<IpAddr>, sub, seq, up| {
        let p = SflowBuilder::new(agent, sub, seq).uptime(up).build();
        d.decode(from.parse().unwrap(), &p).unwrap().sequence
    };
    let a = agent();
    let b = Some("198.51.100.2".parse().unwrap());
    assert_eq!(
        status(&mut d, "192.0.2.1:1", a, 0, 10, 100),
        SequenceStatus::First
    );
    // Same agent from another UDP source: same domain.
    assert_eq!(
        status(&mut d, "192.0.2.9:1", a, 0, 11, 200),
        SequenceStatus::InOrder
    );
    assert_eq!(
        status(&mut d, "192.0.2.1:1", a, 1, 500, 200),
        SequenceStatus::First
    );
    assert_eq!(
        status(&mut d, "192.0.2.1:1", b, 0, 900, 200),
        SequenceStatus::First
    );
    assert_eq!(
        status(&mut d, "192.0.2.1:1", a, 0, 15, 300),
        SequenceStatus::Gap { missing: 3 }
    );
    assert_eq!(
        status(&mut d, "192.0.2.1:1", a, 0, 13, 250),
        SequenceStatus::Late { behind: 2 }
    );
    assert_eq!(
        status(&mut d, "192.0.2.1:1", a, 0, 13, 250),
        SequenceStatus::Duplicate
    );
    assert_eq!(
        status(&mut d, "192.0.2.1:1", a, 0, 16, 600_000),
        SequenceStatus::InOrder
    );
    // Uptime went far backwards (a reboot): a restart.
    assert_eq!(
        status(&mut d, "192.0.2.1:1", a, 0, 1000, 5),
        SequenceStatus::Restart
    );
    // Agent address type 0: the UDP source address identifies the agent.
    assert_eq!(
        status(&mut d, "192.0.2.3:1", None, 0, 1, 5),
        SequenceStatus::First
    );
    let s = d.stats().sflow5;
    assert_eq!(s.sequence_gaps, 1);
    assert_eq!(s.sequence_missing, 3);
    assert_eq!(s.exporter_restarts, 1);
    assert_eq!(d.stats().domains_tracked, 4);
}

#[test]
fn ipv6_agent_address() {
    let agent6 = Some(IpAddr::V6(a6("2001:db8::99")));
    let p = SflowBuilder::new(agent6, 0, 1).build();
    assert_eq!(p.len(), 4 + 4 + 16 + 16);
    let out = Decoder::default().decode(exporter(), &p).unwrap();
    assert_eq!(out.agent, agent6);
}

#[test]
fn malformed_datagrams_are_rejected_without_state() {
    let frame = ethernet_ipv4_tcp(a4("10.0.0.1"), a4("10.0.0.2"), 1, 2, 0x02);
    let good = one(vec![SflowRecord::ethernet(&frame)]);
    let mut wrong_type = good.clone();
    wrong_type[7] = 3;
    let mut sample_too_long = good.clone();
    sample_too_long[35] = sample_too_long[35].wrapping_add(8);
    let mut records_too_many = good.clone();
    records_too_many[36 + 28 + 3] = 2;
    let mut record_too_long = good.clone();
    record_too_long[36 + 36 + 3] = record_too_long[36 + 36 + 3].wrapping_sub(4);
    let mut trailing = good.clone();
    trailing.extend_from_slice(&[0, 0, 0, 0]);
    let mut bad_counters = SflowGenericCounters::default().record();
    bad_counters.data.truncate(84);
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (good[..7].to_vec(), "shorter than version + address type"),
        (good[..20].to_vec(), "truncated header"),
        (wrong_type, "address type 3"),
        (
            SflowBuilder::new(agent(), 0, 1).sample_count(1).build(),
            "sample count without samples",
        ),
        (
            SflowBuilder::new(agent(), 0, 1)
                .sample_count(1_000_000)
                .raw_sample(0, 9, &[0; 4])
                .build(),
            "huge sample count",
        ),
        (sample_too_long, "sample longer than datagram"),
        (records_too_many, "record count exceeds sample"),
        (record_too_long, "record length mismatch inside sample"),
        (trailing, "trailing bytes"),
        (
            SflowBuilder::new(agent(), 0, 1)
                .counter_sample(&SflowCounterSample {
                    expanded: false,
                    sequence: 1,
                    source_id_type: 0,
                    source_id_index: 1,
                    records: vec![bad_counters],
                })
                .build(),
            "generic counters not 88 bytes",
        ),
        (
            SflowBuilder::new(agent(), 0, 1)
                .flow_sample(&SflowFlowSample {
                    records: vec![SflowRecord::new(0, 3, vec![0; 12])],
                    ..SflowFlowSample::default()
                })
                .build(),
            "truncated sampled_ipv4",
        ),
    ];
    for (p, what) in cases {
        let mut d = Decoder::default();
        assert!(d.decode(exporter(), &p).is_err(), "{what}");
        assert_eq!(d.stats().domains_tracked, 0, "{what}");
        assert_eq!(d.stats().packets, 0, "{what}");
    }
}

#[test]
fn record_limit_applies_to_samples() {
    let frame = ethernet_ipv4_tcp(a4("10.0.0.1"), a4("10.0.0.2"), 1, 2, 0x02);
    let s = SflowFlowSample {
        records: vec![SflowRecord::ethernet(&frame)],
        ..SflowFlowSample::default()
    };
    let p = SflowBuilder::new(agent(), 0, 1)
        .flow_sample(&s)
        .flow_sample(&s)
        .flow_sample(&s)
        .build();
    let mut d = Decoder::new(DecoderConfig {
        max_records_per_packet: 2,
        ..DecoderConfig::default()
    });
    assert_eq!(d.decode(exporter(), &p), Err(DecodeError::TooManyRecords));
}

#[test]
fn sflow_mutation_fuzz() {
    let frame = frame::ethernet(
        Some(7),
        frame::ETHERTYPE_IPV6,
        &frame::ipv6(
            a6("2001:db8::1"),
            a6("2001:db8::2"),
            6,
            0,
            &frame::tcp(1, 2, 0x12),
        ),
    );
    let seed = SflowBuilder::new(agent(), 0, 1)
        .flow_sample(&SflowFlowSample {
            records: vec![
                SflowRecord::ethernet(&frame),
                SflowRecord::extended_router(agent(), 24, 24),
            ],
            ..SflowFlowSample::default()
        })
        .counter_sample(&SflowCounterSample {
            expanded: true,
            sequence: 1,
            source_id_type: 0,
            source_id_index: 1,
            records: vec![SflowGenericCounters::default().record()],
        })
        .build();
    let mut x: u64 = 0x0bad_5eed_0bad_5eed;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..6000 {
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
