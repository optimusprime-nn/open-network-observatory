use super::*;
use ono_core::{
    inventory::{
        DeviceKind, FdbFacts, HostObservation, InterfaceFacts, Mac, NeighborFacts,
        NeighborProtocol, ObservationSource, SnmpFacts,
    },
    netflow::{Decoder, builder::PacketBuilder, field},
};
use std::net::IpAddr;

fn open() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("t.db"), StoreConfig::default()).unwrap();
    (dir, store)
}

fn mac(s: &str) -> Mac {
    s.parse().unwrap()
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn obs(addr: &str, m: Option<&str>) -> HostObservation {
    let mut o = HostObservation::new(ip(addr), ObservationSource::Probe, now_ms() as u64);
    o.mac = m.map(mac);
    o
}

fn packet(src: [u8; 4], dst: [u8; 4], bytes: u64) -> ono_core::netflow::Packet {
    let t = &[
        (field::IPV4_SRC_ADDR, 4),
        (field::IPV4_DST_ADDR, 4),
        (field::L4_DST_PORT, 2),
        (field::PROTOCOL, 1),
        (field::IN_BYTES, 8),
    ];
    let mut r = src.to_vec();
    r.extend(dst);
    r.extend(443u16.to_be_bytes());
    r.push(6);
    r.extend(bytes.to_be_bytes());
    let p = PacketBuilder::new(1, 0)
        .unix_secs(now_ms() as u32 / 1000)
        .template(256, t)
        .data(256, &[r])
        .build();
    Decoder::default()
        .decode("192.0.2.1:2055".parse().unwrap(), &p)
        .unwrap()
}

#[test]
fn reopen_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("t.db");
    Store::open(&path, StoreConfig::default()).unwrap().close();
    Store::open(&path, StoreConfig::default()).unwrap().close();
}

#[test]
fn flows_roll_up_into_top_talkers_and_series() {
    let (_d, s) = open();
    assert!(s.submit_packet(
        SystemTime::now(),
        packet([10, 0, 0, 1], [10, 0, 0, 2], 1000)
    ));
    assert!(s.submit_packet(SystemTime::now(), packet([10, 0, 0, 1], [10, 0, 0, 3], 500)));
    s.flush();
    let top = s.top(TopBy::Talkers, 60, 10).unwrap();
    assert_eq!(top[0].key, "10.0.0.1");
    assert_eq!(top[0].bytes, 1500);
    let conv = s.top(TopBy::Conversations, 60, 10).unwrap();
    assert_eq!(conv.len(), 2);
    assert_eq!(conv[0].port, Some(443));
    let ports = s.top(TopBy::Ports, 60, 10).unwrap();
    assert_eq!(ports[0].key, "6/443");
    let series = s.series(60, None).unwrap();
    assert_eq!(series.iter().map(|p| p.bytes).sum::<i64>(), 1500);
    assert_eq!(s.flows(5, Some("10.0.0.3"), None, 10).unwrap().len(), 1);
    let ex = s.exporters().unwrap();
    assert_eq!(ex[0].packets, 2);
    assert_eq!(ex[0].flows, 2);
    assert_eq!(s.stats().flows_written, 2);
}

#[test]
fn oversized_counter_is_null_not_wrapped() {
    let (_d, s) = open();
    s.submit_packet(
        SystemTime::now(),
        packet([10, 0, 0, 1], [10, 0, 0, 2], u64::MAX),
    );
    s.flush();
    let f = &s.flows(5, None, None, 10).unwrap()[0];
    assert_eq!(f.bytes, None);
    assert_eq!(s.stats().counters_out_of_range, 1);
}

#[test]
fn identity_follows_mac_and_detects_address_reuse() {
    let (_d, s) = open();
    // Seen first by address only, then with its MAC: same device.
    s.record_discovery(vec![obs("10.0.0.5", None)], None);
    s.record_discovery(vec![obs("10.0.0.5", Some("00:11:22:33:44:55"))], None);
    // MAC moves to a new address: still the same device.
    s.record_discovery(vec![obs("10.0.0.6", Some("00:11:22:33:44:55"))], None);
    // A different MAC takes over the old address: a different device.
    s.record_discovery(vec![obs("10.0.0.5", Some("00:aa:bb:cc:dd:ee"))], None);
    s.flush();
    let devices = s.devices("", 100, 0, 3_600_000).unwrap();
    assert_eq!(devices.len(), 2, "{devices:?}");
    let first = s
        .device(
            devices
                .iter()
                .find(|d| d.mac.as_deref() == Some("00:11:22:33:44:55"))
                .unwrap()
                .id,
            3_600_000,
        )
        .unwrap()
        .unwrap();
    let ips: Vec<_> = first.addresses.iter().map(|a| a.ip.as_str()).collect();
    assert_eq!(ips, vec!["10.0.0.6"]);
}

#[test]
fn snmp_lldp_fdb_and_arp_build_topology() {
    let (_d, s) = open();
    let now = now_ms() as u64;
    let mut sw = HostObservation::new(ip("10.0.0.2"), ObservationSource::Snmp, now);
    sw.snmp = Some(SnmpFacts {
        sys_name: Some("core-sw1".into()),
        kind: DeviceKind::Switch,
        vendor: Some("Cisco".into()),
        interfaces: vec![InterfaceFacts {
            index: 1,
            name: "Gi1/0/1".into(),
            mac: Some(mac("00:00:0c:00:00:01")),
            in_octets: Some(1000),
            out_octets: Some(2000),
            ..Default::default()
        }],
        neighbors: vec![NeighborFacts {
            protocol: NeighborProtocol::Lldp,
            local_port: "Gi1/0/24".into(),
            remote_name: Some("edge-rtr".into()),
            remote_chassis_mac: Some(mac("00:00:0c:99:99:99")),
            remote_port: Some("ge-0/0/0".into()),
            remote_mgmt_ip: Some(ip("10.0.0.1")),
            remote_descr: None,
            remote_kind: DeviceKind::Router,
        }],
        fdb: vec![
            FdbFacts {
                mac: mac("00:50:56:00:00:10"),
                port: "Gi1/0/5".into(),
                vlan: Some(1),
            },
            // Uplink port: many MACs, ignored for placement.
            FdbFacts {
                mac: mac("00:50:56:00:00:20"),
                port: "Gi1/0/24".into(),
                vlan: Some(1),
            },
            FdbFacts {
                mac: mac("00:50:56:00:00:21"),
                port: "Gi1/0/24".into(),
                vlan: Some(1),
            },
            FdbFacts {
                mac: mac("00:50:56:00:00:22"),
                port: "Gi1/0/24".into(),
                vlan: Some(1),
            },
        ],
        arp: vec![
            (ip("10.0.0.10"), mac("00:50:56:00:00:10")),
            (ip("10.0.0.30"), mac("00:50:56:00:00:30")),
        ],
        ..Default::default()
    });
    s.record_discovery(vec![sw], None);
    s.flush();

    let devices = s.devices("", 100, 0, 3_600_000).unwrap();
    let by_name = |n: &str| {
        devices
            .iter()
            .find(|d| d.name == n)
            .unwrap_or_else(|| panic!("{n} in {devices:?}"))
    };
    let sw = by_name("core-sw1");
    assert_eq!(sw.kind, "switch");
    let rtr = by_name("edge-rtr");
    assert_eq!(rtr.kind, "router");
    let host = by_name("10.0.0.10");
    let arp_only = by_name("10.0.0.30");

    let topo = s.topology(3_600_000, 5).unwrap();
    let edge = |a: i64, b: i64| {
        topo.edges
            .iter()
            .find(|e| (e.from == a && e.to == b) || (e.from == b && e.to == a))
    };
    let lldp = edge(sw.id, rtr.id).expect("lldp edge");
    assert_eq!(
        (lldp.kind.as_str(), lldp.from_port.as_str()),
        ("lldp", "Gi1/0/24")
    );
    let fdb = edge(sw.id, host.id).expect("fdb edge");
    assert_eq!(
        (fdb.kind.as_str(), fdb.from_port.as_str()),
        ("fdb", "Gi1/0/5")
    );
    // Host placed by FDB is not also drawn via ARP; the ARP-only host is.
    assert_eq!(
        topo.edges
            .iter()
            .filter(|e| e.to == host.id || e.from == host.id)
            .count(),
        1
    );
    assert_eq!(edge(sw.id, arp_only.id).unwrap().kind, "arp");

    let detail = s.device(sw.id, 3_600_000).unwrap().unwrap();
    assert_eq!(detail.interfaces.len(), 1);
    assert!(
        detail
            .neighbors
            .iter()
            .any(|n| n.name == "edge-rtr" && n.link == "lldp")
    );

    // Polled counters produce rates on the second sample.
    s.record_interfaces(
        sw.id,
        vec![InterfaceFacts {
            index: 1,
            name: "Gi1/0/1".into(),
            in_octets: Some(1000),
            out_octets: Some(2000),
            ..Default::default()
        }],
    );
    s.flush();
}

#[test]
fn traffic_appears_on_nodes_edges_and_external() {
    let (_d, s) = open();
    s.record_discovery(
        vec![
            obs("10.0.0.1", Some("00:00:00:00:00:01")),
            obs("10.0.0.2", Some("00:00:00:00:00:02")),
        ],
        None,
    );
    s.submit_packet(
        SystemTime::now(),
        packet([10, 0, 0, 1], [10, 0, 0, 2], 60_000),
    );
    s.submit_packet(
        SystemTime::now(),
        packet([10, 0, 0, 1], [8, 8, 8, 8], 30_000),
    );
    s.flush();
    let topo = s.topology(3_600_000, 1).unwrap();
    let ext = topo
        .nodes
        .iter()
        .find(|n| n.id == EXTERNAL_NODE)
        .expect("external node");
    assert_eq!(ext.bytes_per_s, 500);
    let busiest = topo
        .nodes
        .iter()
        .find(|n| n.ip.as_deref() == Some("10.0.0.1"))
        .unwrap();
    assert_eq!(busiest.bytes_per_s, 1500);
    assert!(
        topo.edges
            .iter()
            .any(|e| e.kind == "flow" && e.to == EXTERNAL_NODE)
    );
    let o = s.overview(3_600_000).unwrap();
    assert_eq!(o.devices, 2);
    assert_eq!(o.bytes_last_hour, 90_000);
}

#[test]
fn user_edits_lock_kind() {
    let (_d, s) = open();
    s.record_discovery(vec![obs("10.0.0.9", None)], None);
    s.flush();
    let id = s.devices("", 10, 0, 1).unwrap()[0].id;
    assert!(
        s.update_device(id, Some("NAS"), Some("server"), Some("closet"))
            .unwrap()
    );
    assert!(s.update_device(id, None, Some("nonsense"), None).is_err());
    let mut o = obs("10.0.0.9", None);
    o.open_tcp_ports = vec![9100];
    s.record_discovery(vec![o], None);
    s.flush();
    let d = s.device(id, 3_600_000).unwrap().unwrap();
    assert_eq!(d.summary.name, "NAS");
    assert_eq!(d.summary.kind, "server", "locked kind is not reclassified");
    assert_eq!(d.notes.as_deref(), Some("closet"));
    assert_eq!(s.devices("NAS", 10, 0, 1).unwrap().len(), 1);
    assert!(s.delete_device(id).unwrap());
}

#[test]
fn migration_checksum_mismatch_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("t.db");
    Store::open(&path, StoreConfig::default()).unwrap().close();
    let c = Connection::open(&path).unwrap();
    c.execute("UPDATE schema_migrations SET checksum = 'x'", [])
        .unwrap();
    drop(c);
    assert!(Store::open(&path, StoreConfig::default()).is_err());
}
