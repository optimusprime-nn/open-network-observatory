//! Protocol detection and cross-protocol behaviour of the single decoder.

use super::builder::{
    IpfixBuilder, PacketBuilder, STANDARD_IPFIX_V4_TEMPLATE, STANDARD_V4_TEMPLATE, SflowBuilder,
    V5Builder, V5Record,
};
use super::*;

fn exporter() -> SocketAddr {
    "192.0.2.30:2055".parse().unwrap()
}

fn samples() -> [(FlowProtocol, Vec<u8>); 4] {
    [
        (
            FlowProtocol::NetflowV5,
            V5Builder::new(0).record(V5Record::default()).build(),
        ),
        (
            FlowProtocol::NetflowV9,
            PacketBuilder::new(1, 0)
                .template(256, STANDARD_V4_TEMPLATE)
                .build(),
        ),
        (
            FlowProtocol::Ipfix,
            IpfixBuilder::new(0, 0)
                .template(256, STANDARD_IPFIX_V4_TEMPLATE)
                .build(),
        ),
        (
            FlowProtocol::Sflow5,
            SflowBuilder::new(Some("192.0.2.30".parse().unwrap()), 0, 1).build(),
        ),
    ]
}

#[test]
fn detects_each_protocol() {
    for (protocol, p) in samples() {
        assert_eq!(detect(&p), Some(protocol));
        let out = Decoder::default().decode(exporter(), &p).unwrap();
        assert_eq!(out.protocol, protocol);
    }
}

/// NetFlow v5 starts `00 05` (16-bit version); sFlow v5 starts
/// `00 00 00 05` (32-bit version) followed by address type 0, 1 or 2.
#[test]
fn netflow_v5_and_sflow_v5_are_distinguished() {
    assert_eq!(
        detect(&[0, 5, 0, 1, 0, 0, 0, 0]),
        Some(FlowProtocol::NetflowV5)
    );
    assert_eq!(
        detect(&[0, 0, 0, 5, 0, 0, 0, 1]),
        Some(FlowProtocol::Sflow5)
    );
    assert_eq!(
        detect(&[0, 0, 0, 5, 0, 0, 0, 0]),
        Some(FlowProtocol::Sflow5)
    );
    assert_eq!(
        detect(&[0, 0, 0, 5, 0, 0, 0, 2]),
        Some(FlowProtocol::Sflow5)
    );
    assert_eq!(
        detect(&[0, 0, 0, 5, 0, 0, 0, 3]),
        None,
        "implausible address type"
    );
    assert_eq!(detect(&[0, 0, 0, 5]), None, "too short for sFlow");
    assert_eq!(
        detect(&[0, 0, 0, 4, 0, 0, 0, 1]),
        None,
        "sFlow v4 unsupported"
    );
    assert_eq!(detect(&[0, 9]), Some(FlowProtocol::NetflowV9));
    assert_eq!(detect(&[0, 10]), Some(FlowProtocol::Ipfix));
    for v in [1u16, 7, 8, 11, 0x0100, 0xffff] {
        assert_eq!(detect(&v.to_be_bytes()), None, "version {v}");
    }
    assert_eq!(detect(&[]), None);
    assert_eq!(detect(&[5]), None);
}

#[test]
fn unknown_protocol_is_counted_and_stateless() {
    let mut d = Decoder::default();
    for p in [&b"garbage"[..], &[0, 1, 0, 0][..], &[][..]] {
        assert_eq!(d.decode(exporter(), p), Err(DecodeError::UnknownProtocol));
    }
    let s = d.stats();
    assert_eq!(s.unknown_protocol, 3);
    assert_eq!(s.malformed, 3);
    assert_eq!(s.domains_tracked, 0);
    for p in FlowProtocol::ALL {
        assert_eq!(s.protocol(p).malformed, 0);
    }
}

#[test]
fn disabled_protocols_are_rejected() {
    let mut d = Decoder::new(DecoderConfig {
        protocols: Protocols::only(FlowProtocol::NetflowV9),
        ..DecoderConfig::default()
    });
    for (protocol, p) in samples() {
        let result = d.decode(exporter(), &p);
        if protocol == FlowProtocol::NetflowV9 {
            assert!(result.is_ok());
        } else {
            assert_eq!(result, Err(DecodeError::ProtocolDisabled(protocol)));
        }
    }
    let s = d.stats();
    assert_eq!(s.disabled_protocol, 3);
    assert_eq!(s.packets, 1);
    assert_eq!(s.domains_tracked, 1);
    assert!(Protocols::default().allows(FlowProtocol::Sflow5));
}

#[test]
fn per_protocol_stats_are_separate() {
    let mut d = Decoder::default();
    for (_, p) in samples() {
        d.decode(exporter(), &p).unwrap();
    }
    d.decode(exporter(), &V5Builder::new(0).build())
        .unwrap_err();
    let s = d.stats();
    assert_eq!(s.packets, 4);
    for p in FlowProtocol::ALL {
        assert_eq!(s.protocol(p).packets, 1, "{p}");
    }
    assert_eq!(s.netflow_v5.flows, 1);
    assert_eq!(s.netflow_v5.malformed, 1);
    assert_eq!(s.malformed, 1);
    assert_eq!(s.templates_learned, 2);
    // Same exporter IP and domain number 0 in four protocols: four domains.
    assert_eq!(s.domains_tracked, 4);
}

#[test]
fn oversized_datagrams_are_rejected() {
    let mut p = PacketBuilder::new(1, 0).build();
    p.resize(65_536, 0);
    let mut d = Decoder::default();
    assert_eq!(d.decode(exporter(), &p), Err(DecodeError::Oversized));
    assert_eq!(d.stats().netflow_v9.malformed, 1);
}

#[test]
fn protocol_names_and_ports() {
    let names: Vec<_> = FlowProtocol::ALL.iter().map(|p| p.to_string()).collect();
    assert_eq!(names, ["netflow-v5", "netflow-v9", "ipfix", "sflow5"]);
    assert_eq!(FlowProtocol::Ipfix.default_port(), 4739);
    assert_eq!(FlowProtocol::Sflow5.default_port(), 6343);
    assert_eq!(FlowProtocol::NetflowV5.default_port(), 2055);
}

/// Random bodies behind every protocol prefix: nothing may panic, and a
/// rejected datagram never creates state.
#[test]
fn random_bodies_behind_each_prefix() {
    let prefixes: [&[u8]; 5] = [
        &[0, 5],
        &[0, 9],
        &[0, 10],
        &[0, 0, 0, 5, 0, 0, 0, 1],
        &[0, 0, 0, 5, 0, 0, 0, 2],
    ];
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for prefix in prefixes {
        for _ in 0..2000 {
            let len = (next() % 300) as usize;
            let mut p = prefix.to_vec();
            p.extend((0..len).map(|_| next() as u8));
            // Make IPFIX lengths consistent half of the time so set parsing
            // is exercised.
            if prefix == [0, 10] && p.len() >= 4 && next() % 2 == 0 {
                let n = (p.len() as u16).to_be_bytes();
                p[2] = n[0];
                p[3] = n[1];
            }
            let mut d = Decoder::default();
            if d.decode(exporter(), &p).is_err() {
                assert_eq!(d.stats().domains_tracked, 0);
                assert_eq!(d.stats().templates_cached, 0);
            }
        }
    }
}
