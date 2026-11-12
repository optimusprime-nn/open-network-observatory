//! IPFIX fixtures (RFC 7011). Section references are to RFC 7011 unless
//! stated otherwise.

use super::builder::{
    IpfixBuilder, IpfixField, IpfixV4Record, PacketBuilder, STANDARD_IPFIX_V4_TEMPLATE,
    ipfix_varlen,
};
use super::*;

fn exporter() -> SocketAddr {
    "192.0.2.10:4739".parse().unwrap()
}

const T: &[(u16, u16)] = &[(ie::SOURCE_IPV4_ADDRESS, 4), (ie::OCTET_DELTA_COUNT, 4)];

fn rec(a: [u8; 4], bytes: u32) -> Vec<u8> {
    let mut r = a.to_vec();
    r.extend_from_slice(&bytes.to_be_bytes());
    r
}

/// Section 3.1 header, 3.3.2 set header, 3.4.1 template record, 3.2 field
/// specifiers; assembled by hand.
#[test]
fn hand_assembled_message() {
    #[rustfmt::skip]
    let p: Vec<u8> = vec![
        0, 10, 0, 111,          // version 10, length 111
        0x65, 0x53, 0xf1, 0x00, // export time 1700000000
        0, 0, 0, 0,             // sequence 0
        0, 0, 0, 7,             // observation domain 7
        // Template Set: ID 2, length 48
        0, 2, 0, 48,
        1, 0, 0, 10,            // template 256, 10 fields
        0, 8, 0, 4,             // sourceIPv4Address
        0, 12, 0, 4,            // destinationIPv4Address
        0, 7, 0, 2,             // sourceTransportPort
        0, 11, 0, 2,            // destinationTransportPort
        0, 4, 0, 1,             // protocolIdentifier
        0, 6, 0, 2,             // tcpControlBits (RFC 7125: 2 bytes)
        0, 1, 0, 8,             // octetDeltaCount
        0, 2, 0, 4,             // packetDeltaCount (reduced-size encoding)
        0, 152, 0, 8,           // flowStartMilliseconds
        0, 153, 0, 8,           // flowEndMilliseconds
        // Data Set: ID 256, length 47
        1, 0, 0, 47,
        10, 1, 2, 3,
        10, 4, 5, 6,
        0xc3, 0x50,             // 50000
        0, 80,
        6,
        0x00, 0x12,             // SYN+ACK
        0, 0, 0, 0, 0, 0, 0x30, 0x39, // 12345
        0, 0, 0, 9,
        0, 0, 1, 0x8b, 0xcf, 0xe5, 0x68, 0x00, // 1700000000000
        0, 0, 1, 0x8b, 0xcf, 0xe5, 0x6b, 0xe8, // 1700000001000
    ];
    assert_eq!(p.len(), 111);
    let out = Decoder::default().decode(exporter(), &p).unwrap();
    assert_eq!(out.protocol, FlowProtocol::Ipfix);
    assert_eq!(out.header.source_id, 7);
    assert_eq!(out.header.unix_secs, 1_700_000_000);
    assert_eq!(out.header.sys_uptime_ms, 0, "IPFIX has no uptime");
    assert_eq!(out.templates_learned, 1);
    let f = &out.flows[0];
    assert_eq!(f.export_protocol, FlowProtocol::Ipfix);
    assert_eq!(f.template_id, 256);
    assert_eq!(f.src, Some("10.1.2.3".parse().unwrap()));
    assert_eq!(f.dst, Some("10.4.5.6".parse().unwrap()));
    assert_eq!(f.src_port, Some(50000));
    assert_eq!(f.dst_port, Some(80));
    assert_eq!(f.protocol, Some(6));
    assert_eq!(f.tcp_flags, Some(0x12));
    assert_eq!(f.bytes, Some(12345));
    assert_eq!(f.packets, Some(9));
    assert_eq!(f.start_ms, Some(1_700_000_000_000));
    assert_eq!(f.end_ms, Some(1_700_000_001_000));
    assert_eq!(f.first_switched_ms, None);
    assert_eq!(f.input_if, None, "absent fields stay None");
}

#[test]
fn standard_template_round_trip() {
    let r = IpfixV4Record {
        src: "192.0.2.1".parse().unwrap(),
        dst: "192.0.2.2".parse().unwrap(),
        src_port: 1234,
        dst_port: 53,
        protocol: 17,
        tcp_flags: 0,
        input_if: 70_000,
        output_if: 2,
        bytes: u64::MAX,
        packets: 3,
        start_ms: 10,
        end_ms: 20,
    };
    let p = IpfixBuilder::new(0, 1)
        .template(300, STANDARD_IPFIX_V4_TEMPLATE)
        .data(300, &[r.encode(), r.encode()])
        .build();
    let out = Decoder::default().decode(exporter(), &p).unwrap();
    assert_eq!(out.flows.len(), 2);
    assert_eq!(out.flows[0].input_if, Some(70_000));
    assert_eq!(out.flows[0].bytes, Some(u64::MAX));
    assert_eq!(out.flows[0].start_ms, Some(10));
}

/// Section 8.1: field count 0 withdraws one template; template ID = Set ID
/// withdraws all templates of that kind.
#[test]
fn template_withdrawal() {
    let mut d = Decoder::default();
    let opts = [IpfixField::new(ie::SAMPLING_INTERVAL, 4)];
    let scope = [IpfixField::new(ie::OBSERVATION_DOMAIN_ID, 4)];
    d.decode(
        exporter(),
        &IpfixBuilder::new(0, 1)
            .template(256, T)
            .template(257, T)
            .options_template(400, &scope, &opts)
            .build(),
    )
    .unwrap();
    assert_eq!(d.stats().templates_cached, 3);
    let data = |seq| {
        IpfixBuilder::new(seq, 1)
            .data(256, &[rec([1, 1, 1, 1], 1)])
            .data(257, &[rec([2, 2, 2, 2], 2)])
            .build()
    };
    assert_eq!(d.decode(exporter(), &data(0)).unwrap().flows.len(), 2);

    let out = d
        .decode(exporter(), &IpfixBuilder::new(2, 1).withdraw(256).build())
        .unwrap();
    assert_eq!(out.template_withdrawals, 1);
    assert_eq!(d.stats().templates_cached, 2);
    let out = d.decode(exporter(), &data(2)).unwrap();
    assert_eq!(out.flows.len(), 1);
    assert_eq!(out.unknown_template_flowsets, 1);

    // Withdraw-all for data templates leaves the options template.
    d.decode(exporter(), &IpfixBuilder::new(3, 1).withdraw_all().build())
        .unwrap();
    assert_eq!(d.stats().templates_cached, 1);
    d.decode(
        exporter(),
        &IpfixBuilder::new(3, 1).withdraw_all_options().build(),
    )
    .unwrap();
    assert_eq!(d.stats().templates_cached, 0);
    assert_eq!(d.stats().template_withdrawals, 3);
}

#[test]
fn withdrawal_and_redefinition_in_one_message_apply_in_order() {
    let mut d = Decoder::default();
    d.decode(
        exporter(),
        &IpfixBuilder::new(0, 1).template(256, T).build(),
    )
    .unwrap();
    // Withdraw, then data (unknown), then redefine, then data (decodes).
    let p = IpfixBuilder::new(0, 1)
        .withdraw(256)
        .data(256, &[rec([1, 1, 1, 1], 1)])
        .template(256, &[(ie::PACKET_DELTA_COUNT, 2)])
        .data(256, &[vec![0, 9]])
        .build();
    let out = d.decode(exporter(), &p).unwrap();
    assert_eq!(out.unknown_template_flowsets, 1);
    assert_eq!(out.flows.len(), 1);
    assert_eq!(out.flows[0].packets, Some(9));
    // Withdraw-all followed by a new template in the same message.
    let p = IpfixBuilder::new(1, 1)
        .withdraw_all()
        .template(258, T)
        .data(258, &[rec([3, 3, 3, 3], 3)])
        .data(256, &[vec![0, 1]])
        .build();
    let out = d.decode(exporter(), &p).unwrap();
    assert_eq!(out.flows.len(), 1);
    assert_eq!(out.unknown_template_flowsets, 1);
    assert_eq!(d.stats().templates_cached, 1);
}

/// Section 3.2: enterprise bit plus 4-byte PEN; enterprise IEs are skipped
/// by length and never mistaken for the IANA IE with the same number.
#[test]
fn enterprise_fields_are_skipped() {
    let fields = [
        IpfixField::enterprise(ie::OCTET_DELTA_COUNT, 4, 9),
        IpfixField::new(ie::SOURCE_IPV4_ADDRESS, 4),
        IpfixField::enterprise(1000, 3, 29305),
        IpfixField::new(ie::OCTET_DELTA_COUNT, 2),
    ];
    let p = IpfixBuilder::new(0, 1)
        .template_fields(256, &fields)
        .data(256, &[vec![0, 0, 0, 99, 10, 0, 0, 1, 7, 7, 7, 0, 42]])
        .build();
    // Template set: 4 + 4 + (8 + 4 + 8 + 4) bytes.
    assert_eq!(be16(&p[18..]), 32);
    let f = &Decoder::default().decode(exporter(), &p).unwrap().flows[0];
    assert_eq!(f.src, Some("10.0.0.1".parse().unwrap()));
    assert_eq!(
        f.bytes,
        Some(42),
        "enterprise 9 IE 1 is not octetDeltaCount"
    );
}

/// Section 7: length 65535 declares a variable-length field; values < 255
/// bytes use a 1-byte length, longer ones 255 plus a 2-byte length.
#[test]
fn variable_length_fields() {
    let fields = [
        IpfixField::variable(82), // interfaceName
        IpfixField::new(ie::SOURCE_IPV4_ADDRESS, 4),
        IpfixField::enterprise(5, ie::VARIABLE_LENGTH, 9),
        IpfixField::new(ie::PACKET_DELTA_COUNT, 1),
    ];
    let long = vec![b'x'; 300];
    let r1 = [
        ipfix_varlen(b"eth0"),
        vec![10, 0, 0, 1],
        ipfix_varlen(&[]),
        vec![5],
    ]
    .concat();
    let r2 = [
        ipfix_varlen(&long),
        vec![10, 0, 0, 2],
        ipfix_varlen(b"abc"),
        vec![6],
    ]
    .concat();
    assert_eq!(&r2[..3], &[255, 1, 44], "3-byte prefix for 300 bytes");
    let p = IpfixBuilder::new(0, 1)
        .template_fields(256, &fields)
        .data(256, &[r1, r2])
        .build();
    let out = Decoder::default().decode(exporter(), &p).unwrap();
    assert_eq!(out.flows.len(), 2);
    assert_eq!(out.flows[0].src, Some("10.0.0.1".parse().unwrap()));
    assert_eq!(out.flows[0].packets, Some(5));
    assert_eq!(out.flows[1].src, Some("10.0.0.2".parse().unwrap()));
    assert_eq!(out.flows[1].packets, Some(6));
}

#[test]
fn truncated_variable_length_record_is_rejected() {
    let fields = [
        IpfixField::variable(82),
        IpfixField::new(ie::PACKET_DELTA_COUNT, 1),
    ];
    // Declares 20 bytes of name but the set holds 5.
    let p = IpfixBuilder::new(0, 1)
        .template_fields(256, &fields)
        .data(256, &[vec![20, b'a', b'b', b'c', 1]])
        .build();
    let mut d = Decoder::default();
    assert!(matches!(
        d.decode(exporter(), &p),
        Err(DecodeError::TruncatedRecord { .. })
    ));
    assert_eq!(
        d.stats().templates_cached,
        0,
        "template in the same message not kept"
    );
}

/// octetTotalCount / packetTotalCount are used only without delta counters.
#[test]
fn total_counters_only_without_delta() {
    let mut d = Decoder::default();
    let totals = &[(ie::OCTET_TOTAL_COUNT, 8), (ie::PACKET_TOTAL_COUNT, 4)];
    let both = &[
        (ie::OCTET_TOTAL_COUNT, 4),
        (ie::OCTET_DELTA_COUNT, 4),
        (ie::PACKET_TOTAL_COUNT, 4),
    ];
    let p = IpfixBuilder::new(0, 1)
        .template(256, totals)
        .data(
            256,
            &[[1000u64.to_be_bytes().to_vec(), vec![0, 0, 0, 7]].concat()],
        )
        .template(257, both)
        .data(257, &[vec![0, 0, 0x27, 0x10, 0, 0, 0, 50, 0, 0, 0, 2]])
        .build();
    let out = d.decode(exporter(), &p).unwrap();
    assert_eq!(out.flows[0].bytes, Some(1000));
    assert_eq!(out.flows[0].packets, Some(7));
    assert_eq!(out.flows[1].bytes, Some(50), "delta wins over total");
    assert_eq!(out.flows[1].packets, Some(2));
}

#[test]
fn absolute_and_relative_times() {
    let mut d = Decoder::default();
    let secs = &[(ie::FLOW_START_SECONDS, 4), (ie::FLOW_END_SECONDS, 4)];
    let delta = &[
        (ie::FLOW_START_DELTA_MICROSECONDS, 4),
        (ie::FLOW_END_DELTA_MICROSECONDS, 4),
    ];
    let uptime = &[
        (ie::FLOW_START_SYS_UP_TIME, 4),
        (ie::FLOW_END_SYS_UP_TIME, 4),
    ];
    let p = IpfixBuilder::new(0, 1)
        .export_time(1_000)
        .template(256, secs)
        .data(256, &[vec![0, 0, 3, 0xe7, 0, 0, 3, 0xe8]]) // 999, 1000 s
        .template(257, delta)
        .data(
            257,
            &[[2_000_000u32.to_be_bytes(), 500_000u32.to_be_bytes()].concat()],
        )
        .template(258, uptime)
        .data(
            258,
            &[[5_000u32.to_be_bytes(), 6_000u32.to_be_bytes()].concat()],
        )
        .build();
    let out = d.decode(exporter(), &p).unwrap();
    assert_eq!(out.flows[0].start_ms, Some(999_000));
    assert_eq!(out.flows[0].end_ms, Some(1_000_000));
    // Export time 1000 s minus 2 s / 0.5 s.
    assert_eq!(out.flows[1].start_ms, Some(998_000));
    assert_eq!(out.flows[1].end_ms, Some(999_500));
    // Uptime-relative without systemInitTimeMilliseconds: kept, not converted.
    assert_eq!(out.flows[2].first_switched_ms, Some(5_000));
    assert_eq!(out.flows[2].last_switched_ms, Some(6_000));
    assert_eq!(out.flows[2].start_ms, None);

    // Options data carrying systemInitTimeMilliseconds enables conversion.
    let init = 1_699_999_000_000u64;
    let p = IpfixBuilder::new(3, 1)
        .options_template(
            400,
            &[IpfixField::new(ie::OBSERVATION_DOMAIN_ID, 4)],
            &[IpfixField::new(ie::SYSTEM_INIT_TIME_MILLISECONDS, 8)],
        )
        .data(
            400,
            &[[vec![0, 0, 0, 1], init.to_be_bytes().to_vec()].concat()],
        )
        .build();
    let out = d.decode(exporter(), &p).unwrap();
    assert_eq!(out.options[0].system_init_ms, Some(init));
    let p = IpfixBuilder::new(4, 1)
        .data(
            258,
            &[[5_000u32.to_be_bytes(), 6_000u32.to_be_bytes()].concat()],
        )
        .build();
    let f = &d.decode(exporter(), &p).unwrap().flows[0];
    assert_eq!(f.start_ms, Some(init + 5_000));
    assert_eq!(f.end_ms, Some(init + 6_000));
}

/// Section 3.4.2.2 options template with scope; RFC 5477 sampling IEs.
#[test]
fn options_sampling_applies_to_flows() {
    let mut d = Decoder::default();
    let p = IpfixBuilder::new(0, 1)
        .options_template(
            400,
            &[IpfixField::new(ie::SELECTOR_ID, 2)],
            &[
                IpfixField::new(ie::SAMPLING_PACKET_INTERVAL, 4),
                IpfixField::new(ie::SAMPLING_PACKET_SPACE, 4),
            ],
        )
        .data(400, &[vec![0, 5, 0, 0, 0, 1, 0, 0, 0, 99]])
        .options_template(
            401,
            &[IpfixField::new(ie::OBSERVATION_DOMAIN_ID, 4)],
            &[
                IpfixField::new(ie::SAMPLER_ID, 1),
                IpfixField::new(ie::SAMPLING_SIZE, 4),
                IpfixField::new(ie::SAMPLING_POPULATION, 4),
            ],
        )
        // 3 out of 10 is not an exact 1-in-N interval: stays unknown.
        .data(401, &[vec![0, 0, 0, 1, 6, 0, 0, 0, 3, 0, 0, 0, 10]])
        .build();
    let out = d.decode(exporter(), &p).unwrap();
    assert_eq!(out.options.len(), 2);
    assert_eq!(out.options[0].scope, vec![(ie::SELECTOR_ID, Some(5))]);
    assert_eq!(out.options[0].sampling_interval, Some(100));
    assert_eq!(out.options[0].selector_id, Some(5), "taken from the scope");
    assert_eq!(out.options[1].sampling_interval, None);
    // Flows refer to the selector via selectorId 302, which maps to
    // sampler_id when samplerId 48 is absent.
    let p = IpfixBuilder::new(2, 1)
        .template(256, &[(ie::SELECTOR_ID, 2), (ie::OCTET_DELTA_COUNT, 4)])
        .data(256, &[vec![0, 5, 0, 0, 0, 10]])
        .template(
            257,
            &[(ie::SAMPLING_INTERVAL, 4), (ie::OCTET_DELTA_COUNT, 4)],
        )
        .data(257, &[vec![0, 0, 0, 64, 0, 0, 0, 10]])
        .build();
    let out = d.decode(exporter(), &p).unwrap();
    assert_eq!(out.flows[0].sampler_id, Some(5));
    assert_eq!(out.flows[0].sampling_interval, Some(100));
    assert_eq!(out.flows[0].bytes, Some(10), "never extrapolated");
    assert_eq!(out.flows[1].sampling_interval, Some(64));

    // An options record whose selectorId is an option (not scope) feeds the
    // same table and replaces the interval.
    let p = IpfixBuilder::new(4, 1)
        .options_template(
            402,
            &[IpfixField::new(ie::OBSERVATION_DOMAIN_ID, 4)],
            &[
                IpfixField::new(ie::SELECTOR_ID, 2),
                IpfixField::new(ie::SAMPLING_PACKET_INTERVAL, 4),
                IpfixField::new(ie::SAMPLING_PACKET_SPACE, 4),
            ],
        )
        .data(402, &[vec![0, 0, 0, 1, 0, 5, 0, 0, 0, 1, 0, 0, 0, 9]])
        .data(256, &[vec![0, 5, 0, 0, 0, 10]])
        .build();
    let out = d.decode(exporter(), &p).unwrap();
    assert_eq!(out.flows[0].sampling_interval, Some(10));
}

/// Section 3.1: the sequence number counts Data Records (data and options)
/// sent before this message, per observation domain.
#[test]
fn sequence_counts_data_records() {
    let mut d = Decoder::default();
    let status = |d: &mut Decoder, p: Vec<u8>| d.decode(exporter(), &p).unwrap().sequence;
    let tmpl = IpfixBuilder::new(0, 1).template(256, T).build();
    assert_eq!(status(&mut d, tmpl.clone()), SequenceStatus::First);
    // Template refresh with the same sequence is not a duplicate.
    assert_eq!(status(&mut d, tmpl), SequenceStatus::InOrder);
    let data = |seq: u32, n: usize| {
        IpfixBuilder::new(seq, 1)
            .data(256, &vec![rec([1, 1, 1, 1], 1); n])
            .build()
    };
    assert_eq!(status(&mut d, data(0, 3)), SequenceStatus::InOrder);
    assert_eq!(status(&mut d, data(3, 2)), SequenceStatus::InOrder);
    assert_eq!(
        status(&mut d, data(10, 1)),
        SequenceStatus::Gap { missing: 5 }
    );
    assert_eq!(status(&mut d, data(10, 1)), SequenceStatus::Duplicate);
    assert_eq!(
        status(&mut d, data(5, 5)),
        SequenceStatus::Late { behind: 6 }
    );
    // Data for an unknown template: its record count is unknown, so the
    // next message resynchronises instead of reporting a gap.
    let unknown = IpfixBuilder::new(11, 1).data(999, &[vec![0; 8]]).build();
    assert_eq!(status(&mut d, unknown), SequenceStatus::InOrder);
    assert_eq!(status(&mut d, data(40, 1)), SequenceStatus::InOrder);
    assert_eq!(status(&mut d, data(41, 1)), SequenceStatus::InOrder);
    let s = d.stats().ipfix;
    assert_eq!(s.sequence_gaps, 1);
    assert_eq!(s.sequence_missing, 5);
    assert_eq!(s.sequence_duplicates, 1);
    assert_eq!(s.sequence_late, 1);
}

#[test]
fn sequence_reset_is_restart_and_drops_templates() {
    let mut d = Decoder::default();
    d.decode(
        exporter(),
        &IpfixBuilder::new(1_000_000, 1).template(256, T).build(),
    )
    .unwrap();
    let out = d
        .decode(
            exporter(),
            &IpfixBuilder::new(0, 1)
                .data(256, &[rec([1, 1, 1, 1], 1)])
                .build(),
        )
        .unwrap();
    assert_eq!(out.sequence, SequenceStatus::Restart);
    assert_eq!(out.unknown_template_flowsets, 1);
    assert_eq!(d.stats().templates_cached, 0);
    assert_eq!(d.stats().ipfix.exporter_restarts, 1);
}

/// NetFlow v9 and IPFIX state never mix, even with equal domain and
/// template IDs from one exporter.
#[test]
fn v9_and_ipfix_templates_are_isolated() {
    let mut d = Decoder::default();
    d.decode(
        exporter(),
        &PacketBuilder::new(1, 1)
            .template(256, &[(field::IN_PKTS, 2)])
            .build(),
    )
    .unwrap();
    let out = d
        .decode(
            exporter(),
            &IpfixBuilder::new(0, 1).data(256, &[vec![0, 9]]).build(),
        )
        .unwrap();
    assert_eq!(out.unknown_template_flowsets, 1);
    d.decode(
        exporter(),
        &IpfixBuilder::new(0, 1).template(256, T).build(),
    )
    .unwrap();
    let v9 = d
        .decode(
            exporter(),
            &PacketBuilder::new(2, 1).data(256, &[vec![0, 9]]).build(),
        )
        .unwrap();
    assert_eq!(v9.flows[0].packets, Some(9));
    assert_eq!(d.stats().templates_cached, 2);
    assert_eq!(d.stats().domains_tracked, 2);
}

#[test]
fn reserved_set_ids_are_counted_and_skipped() {
    let p = IpfixBuilder::new(0, 1)
        .raw(&[0, 4, 0, 8, 1, 2, 3, 4])
        .raw(&[0, 0, 0, 4])
        .build();
    let mut d = Decoder::default();
    let out = d.decode(exporter(), &p).unwrap();
    assert!(out.flows.is_empty());
    assert_eq!(d.stats().reserved_flowsets, 2);
}

#[test]
fn padding_rules() {
    let mut d = Decoder::default();
    d.decode(
        exporter(),
        &IpfixBuilder::new(0, 1).template(256, T).build(),
    )
    .unwrap();
    let mut ok = vec![1, 0, 0, 15];
    ok.extend(rec([1, 1, 1, 1], 1));
    ok.extend([0, 0, 0]);
    let out = d
        .decode(exporter(), &IpfixBuilder::new(0, 1).raw(&ok).build())
        .unwrap();
    assert_eq!(out.flows.len(), 1);
    // Non-zero padding: accepted (RFC 7011 asks only the exporter to zero
    // it), counted.
    let mut odd = vec![1, 0, 0, 14];
    odd.extend(rec([1, 1, 1, 1], 1));
    odd.extend([0, 7]);
    let out = d
        .decode(exporter(), &IpfixBuilder::new(1, 1).raw(&odd).build())
        .unwrap();
    assert_eq!((out.flows.len(), out.nonzero_padding), (1, 1));
}

#[test]
fn malformed_messages_are_rejected_without_state() {
    let good = IpfixBuilder::new(0, 1).template(256, T).build();
    let mut long = good.clone();
    long.push(0);
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (good[..15].to_vec(), "short header"),
        (
            IpfixBuilder::new(0, 1).template(256, T).length(200).build(),
            "length too big",
        ),
        (long, "trailing byte"),
        (
            IpfixBuilder::new(0, 1).raw(&[0, 2, 0, 2]).build(),
            "set length < 4",
        ),
        (
            IpfixBuilder::new(0, 1).raw(&[0, 2, 0, 40, 1, 0]).build(),
            "set past end",
        ),
        (
            IpfixBuilder::new(0, 1).raw(&[0, 2]).build(),
            "truncated set header",
        ),
        (
            IpfixBuilder::new(0, 1).template(255, T).build(),
            "template id < 256",
        ),
        (
            IpfixBuilder::new(0, 1).template(256, &[(8, 0)]).build(),
            "zero width",
        ),
        (
            IpfixBuilder::new(0, 1)
                .raw(&[0, 2, 0, 12, 1, 0, 0, 1, 0x80, 1, 0, 4])
                .build(),
            "enterprise bit without PEN",
        ),
        (
            IpfixBuilder::new(0, 1)
                .raw(&[0, 2, 0, 12, 1, 0, 0, 2, 0, 8, 0, 4])
                .build(),
            "fewer specifiers than count",
        ),
        (
            IpfixBuilder::new(0, 1)
                .raw(&[0, 3, 0, 14, 1, 144, 0, 1, 0, 0, 0, 149, 0, 4])
                .build(),
            "scope count 0",
        ),
        (
            IpfixBuilder::new(0, 1)
                .raw(&[0, 3, 0, 14, 1, 144, 0, 1, 0, 2, 0, 149, 0, 4])
                .build(),
            "scope count > field count",
        ),
        (
            IpfixBuilder::new(0, 1).withdraw(5).build(),
            "withdrawal of reserved id",
        ),
        (
            IpfixBuilder::new(0, 1)
                .raw(&[0, 2, 0, 8, 1, 0, 0x01, 0x00])
                .build(),
            "too many fields",
        ),
    ];
    for (p, what) in cases {
        let mut d = Decoder::default();
        assert!(d.decode(exporter(), &p).is_err(), "{what}");
        assert_eq!(d.stats().templates_cached, 0, "{what}");
        assert_eq!(d.stats().domains_tracked, 0, "{what}");
        assert_eq!(d.stats().ipfix.malformed, 1, "{what}");
    }
}

#[test]
fn rejected_message_keeps_earlier_state() {
    let mut d = Decoder::default();
    d.decode(
        exporter(),
        &IpfixBuilder::new(0, 1).template(256, T).build(),
    )
    .unwrap();
    let bad = IpfixBuilder::new(0, 1)
        .withdraw_all()
        .raw(&[1, 0, 0, 200])
        .build();
    assert!(d.decode(exporter(), &bad).is_err());
    assert_eq!(d.stats().templates_cached, 1, "withdrawal not applied");
    let out = d
        .decode(
            exporter(),
            &IpfixBuilder::new(0, 1)
                .data(256, &[rec([1, 1, 1, 1], 1)])
                .build(),
        )
        .unwrap();
    assert_eq!(out.flows.len(), 1);
}

#[test]
fn ipfix_mutation_fuzz() {
    let r = IpfixV4Record {
        src: "10.0.0.1".parse().unwrap(),
        dst: "10.0.0.2".parse().unwrap(),
        src_port: 1,
        dst_port: 2,
        protocol: 6,
        tcp_flags: 2,
        input_if: 1,
        output_if: 2,
        bytes: 3,
        packets: 4,
        start_ms: 5,
        end_ms: 6,
    };
    let seeds = [
        IpfixBuilder::new(0, 1)
            .template(300, STANDARD_IPFIX_V4_TEMPLATE)
            .data(300, &[r.encode(), r.encode()])
            .build(),
        IpfixBuilder::new(0, 1)
            .template_fields(
                256,
                &[
                    IpfixField::variable(82),
                    IpfixField::enterprise(7, 2, 9),
                    IpfixField::new(ie::OCTET_DELTA_COUNT, 4),
                ],
            )
            .data(
                256,
                &[[ipfix_varlen(b"ge-0/0/1"), vec![0, 1, 0, 0, 0, 5]].concat()],
            )
            .options_template(
                400,
                &[IpfixField::new(ie::OBSERVATION_DOMAIN_ID, 4)],
                &[IpfixField::new(ie::SAMPLING_INTERVAL, 4)],
            )
            .data(400, &[vec![0, 0, 0, 1, 0, 0, 0, 10]])
            .withdraw(999)
            .build(),
    ];
    let mut x: u64 = 0x1234_5678_9abc_def1;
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
            if d.decode(exporter(), &p).is_err() {
                assert_eq!(d.stats().templates_cached, 0);
                assert_eq!(d.stats().domains_tracked, 0);
            }
        }
    }
}

/// Mutations applied to a decoder that already holds state must not alter
/// that state when rejected.
#[test]
fn ipfix_mutation_fuzz_with_state() {
    let base = IpfixBuilder::new(0, 1).template(256, T).build();
    let seed = IpfixBuilder::new(0, 1)
        .withdraw(256)
        .template(257, T)
        .data(257, &[rec([1, 2, 3, 4], 5)])
        .build();
    let mut x: u64 = 0xdead_beef_cafe_f00d;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..3000 {
        let mut d = Decoder::default();
        d.decode(exporter(), &base).unwrap();
        let before = d.stats();
        let mut p = seed.clone();
        for _ in 0..(next() % 3 + 1) {
            let i = 16 + (next() as usize) % (p.len() - 16);
            p[i] = next() as u8;
        }
        if d.decode(exporter(), &p).is_err() {
            let after = d.stats();
            assert_eq!(after.templates_cached, before.templates_cached);
            assert_eq!(after.packets, before.packets);
            // The original template still decodes.
            let probe = IpfixBuilder::new(0, 1)
                .data(256, &[rec([1, 1, 1, 1], 1)])
                .build();
            assert_eq!(d.decode(exporter(), &probe).unwrap().flows.len(), 1);
        }
    }
}
