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

/// For tests that read back the last minute of traffic. It is stored by clock
/// minute, so traffic sent just before a minute ends has left that window
/// once the next one starts: wait for the next minute if this one is nearly
/// over.
fn open_clear_of_the_minute_end() -> (tempfile::TempDir, Store) {
    let left = 60_000 - now_ms().rem_euclid(60_000);
    if left < 15_000 {
        std::thread::sleep(std::time::Duration::from_millis(left as u64 + 50));
    }
    open()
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
    packet_from("192.0.2.1:2055", src, dst, bytes)
}

fn packet_from(
    exporter: &str,
    src: [u8; 4],
    dst: [u8; 4],
    bytes: u64,
) -> ono_core::netflow::Packet {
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
        .decode(exporter.parse().unwrap(), &p)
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
    // Host placed by FDB is not also drawn via ARP.
    assert_eq!(
        topo.edges
            .iter()
            .filter(|e| e.to == host.id || e.from == host.id)
            .count(),
        1
    );
    // A switch's ARP table does not say where a host is: the ARP-only host
    // hangs off the gateway (the only router) instead of the switch.
    assert!(edge(sw.id, arp_only.id).is_none());
    assert_eq!(edge(rtr.id, arp_only.id).unwrap().kind, "gateway");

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
fn arp_lines_come_from_routers_only() {
    let (_d, s) = open();
    let now = now_ms() as u64;
    let agent = |addr: &str, name: &str, kind: DeviceKind, arp: Vec<(std::net::IpAddr, Mac)>| {
        let mut o = HostObservation::new(ip(addr), ObservationSource::Snmp, now);
        o.snmp = Some(SnmpFacts {
            sys_name: Some(name.into()),
            kind,
            arp,
            ..Default::default()
        });
        o
    };
    let nas = (ip("10.0.4.10"), mac("00:50:56:00:04:10"));
    s.record_discovery(
        vec![
            agent("10.0.4.1", "fw", DeviceKind::Firewall, vec![nas]),
            agent("10.0.4.2", "sw", DeviceKind::Switch, vec![nas]),
            agent("10.0.4.3", "ap", DeviceKind::AccessPoint, vec![nas]),
        ],
        None,
    );
    s.flush();
    let t = s.topology(3_600_000, 5).unwrap();
    let id = |ip: &str| {
        t.nodes
            .iter()
            .find(|n| n.ip.as_deref() == Some(ip))
            .unwrap()
            .id
    };
    let lines: Vec<_> = t.edges.iter().filter(|e| e.to == id("10.0.4.10")).collect();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(
        (lines[0].from, lines[0].kind.as_str()),
        (id("10.0.4.1"), "arp")
    );
}

#[test]
fn traffic_appears_on_nodes_edges_and_external() {
    let (_d, s) = open_clear_of_the_minute_end();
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
fn external_traffic_lines_are_capped_at_the_busiest() {
    let (_d, s) = open_clear_of_the_minute_end();
    let n = MAX_EXTERNAL_EDGES + 5;
    let hosts: Vec<_> = (1..=n)
        .map(|i| {
            obs(
                &format!("10.0.1.{i}"),
                Some(&format!("00:00:00:00:01:{i:02x}")),
            )
        })
        .collect();
    s.record_discovery(hosts, None);
    for i in 1..=n {
        // Host i sends i KB, so hosts 6..=35 are the busiest 30.
        s.submit_packet(
            SystemTime::now(),
            packet([10, 0, 1, i as u8], [8, 8, 8, 8], 1_000 * i as u64),
        );
    }
    s.flush();
    let topo = s.topology(3_600_000, 1).unwrap();
    let ip_of: std::collections::HashMap<i64, String> = topo
        .nodes
        .iter()
        .filter_map(|n| n.ip.clone().map(|ip| (n.id, ip)))
        .collect();
    let drawn: Vec<&str> = topo
        .edges
        .iter()
        .filter(|e| e.kind == "flow" && e.to == EXTERNAL_NODE)
        .map(|e| ip_of[&e.from].as_str())
        .collect();
    assert_eq!(drawn.len(), MAX_EXTERNAL_EDGES);
    for quiet in 1..=5 {
        assert!(!drawn.contains(&format!("10.0.1.{quiet}").as_str()));
    }
}

#[test]
fn unlinked_devices_and_outside_traffic_go_through_the_gateway() {
    let (_d, s) = open_clear_of_the_minute_end();
    s.record_discovery(
        vec![
            obs("10.0.2.1", Some("00:00:00:00:02:01")),
            obs("10.0.2.2", Some("00:00:00:00:02:02")),
            obs("10.0.2.3", Some("00:00:00:00:02:03")),
        ],
        None,
    );
    s.submit_packet(
        SystemTime::now(),
        packet([10, 0, 2, 2], [8, 8, 8, 8], 60_000),
    );
    s.submit_packet(
        SystemTime::now(),
        packet([10, 0, 2, 3], [10, 0, 2, 1], 6_000),
    );
    s.flush();
    let id = |t: &Topology, ip: &str| {
        t.nodes
            .iter()
            .find(|n| n.ip.as_deref() == Some(ip))
            .unwrap()
            .id
    };

    // No hint and no router: the old drawing, busiest devices to External.
    let plain = s.topology(3_600_000, 1).unwrap();
    assert_eq!(plain.gateway, None);
    assert!(plain.edges.iter().all(|e| e.kind != "gateway"));
    assert!(
        plain
            .edges
            .iter()
            .any(|e| e.kind == "flow" && e.from == id(&plain, "10.0.2.2") && e.to == EXTERNAL_NODE)
    );

    // The first hint an inventory device owns is the gateway.
    let t = s
        .topology_via(3_600_000, 1, &["192.0.2.99".into(), "10.0.2.1".into()])
        .unwrap();
    let (g, a, b) = (id(&t, "10.0.2.1"), id(&t, "10.0.2.2"), id(&t, "10.0.2.3"));
    assert_eq!(t.gateway, Some(g));
    let line = |to: i64| {
        t.edges
            .iter()
            .find(|e| e.kind == "gateway" && e.from == g && e.to == to)
            .unwrap_or_else(|| panic!("no gateway line to {to}"))
    };
    // 60 kB to the outside over one minute: 1,000 B/s on its gateway line.
    assert_eq!(line(a).bytes_per_s, 1_000);
    assert_eq!(line(b).bytes_per_s, 100);
    let flows: Vec<_> = t.edges.iter().filter(|e| e.kind == "flow").collect();
    assert_eq!(flows.len(), 1, "one line out, from the gateway");
    assert_eq!((flows[0].from, flows[0].to), (g, EXTERNAL_NODE));
    assert_eq!(flows[0].bytes_per_s, 1_000);
}

#[test]
fn clients_go_behind_the_access_point_that_exports_their_traffic() {
    let (_d, s) = open_clear_of_the_minute_end();
    s.record_discovery(
        vec![
            obs("10.0.3.1", Some("00:00:00:00:03:01")),
            obs("10.0.3.11", Some("00:00:00:00:03:11")),
            obs("10.0.3.12", Some("00:00:00:00:03:12")),
            obs("10.0.3.21", Some("00:00:00:00:03:21")),
            obs("10.0.3.22", Some("00:00:00:00:03:22")),
            obs("10.0.3.30", Some("00:00:00:00:03:30")),
        ],
        None,
    );
    let send = |exporter: &str, src: [u8; 4], dst: [u8; 4], bytes: u64| {
        s.submit_packet(SystemTime::now(), packet_from(exporter, src, dst, bytes));
    };
    // Upstairs AP: the phone's and (less of) the laptop's outside traffic,
    // and the phone talking to the wired NAS.
    send("10.0.3.11:9995", [10, 0, 3, 21], [8, 8, 8, 8], 50_000);
    send("10.0.3.11:9995", [10, 0, 3, 22], [1, 1, 1, 1], 10_000);
    send("10.0.3.11:9995", [10, 0, 3, 21], [10, 0, 3, 30], 100_000);
    // Downstairs AP: most of the laptop's outside traffic (it roamed), and
    // the NAS answering a client there.
    send("10.0.3.12:9995", [10, 0, 3, 22], [8, 8, 8, 8], 40_000);
    send("10.0.3.12:9995", [10, 0, 3, 30], [10, 0, 3, 21], 100_000);
    // The firewall exports too and sees everyone's outside traffic.
    send("10.0.3.1:2055", [10, 0, 3, 21], [8, 8, 8, 8], 500_000);
    send("10.0.3.1:2055", [10, 0, 3, 30], [9, 9, 9, 9], 500_000);
    s.flush();

    let t = s.topology_via(3_600_000, 1, &["10.0.3.1".into()]).unwrap();
    let id = |ip: &str| {
        t.nodes
            .iter()
            .find(|n| n.ip.as_deref() == Some(ip))
            .unwrap()
            .id
    };
    let (gw, up, down) = (id("10.0.3.1"), id("10.0.3.11"), id("10.0.3.12"));
    let (phone, laptop, nas) = (id("10.0.3.21"), id("10.0.3.22"), id("10.0.3.30"));
    let to = |host: i64| {
        let lines: Vec<_> = t
            .edges
            .iter()
            .filter(|e| e.to == host && e.kind != "flow")
            .collect();
        assert_eq!(lines.len(), 1, "one line to {host}: {lines:?}");
        (
            lines[0].from,
            lines[0].kind.as_str(),
            lines[0].confidence.as_str(),
            lines[0].bytes_per_s,
        )
    };
    let (from, kind, confidence, bytes) = to(phone);
    assert_eq!((from, kind, confidence), (up, "exporter", "low"));
    assert!(bytes > 0, "the phone's outside traffic is on its AP line");
    assert_eq!(
        to(laptop).0,
        down,
        "the AP that carried most of its traffic"
    );
    assert_eq!(to(laptop).1, "exporter");
    // Traffic between two inventory devices places neither, and the APs
    // themselves are not anyone's client.
    assert_eq!(to(nas).0, gw);
    assert_eq!(to(nas).1, "gateway");
    assert_eq!(to(up).1, "gateway");
    assert_eq!(to(down).1, "gateway");

    // Without a gateway every exporter counts: the firewall's own export,
    // with the most outside traffic, then claims the phone and the NAS.
    let plain = s.topology(3_600_000, 1).unwrap();
    let from = |host: i64| {
        plain
            .edges
            .iter()
            .find(|e| e.to == host && e.kind == "exporter")
            .map(|e| e.from)
    };
    assert_eq!(from(phone), Some(gw));
    assert_eq!(from(nas), Some(gw));
    assert_eq!(from(laptop), Some(down));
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

fn switch_obs(addr: &str, name: &str, up: bool) -> HostObservation {
    let mut o = HostObservation::new(ip(addr), ObservationSource::Snmp, now_ms() as u64);
    o.snmp = Some(SnmpFacts {
        sys_name: Some(name.into()),
        kind: DeviceKind::Switch,
        interfaces: vec![InterfaceFacts {
            index: 1,
            name: "Gi1/0/1".into(),
            oper_up: Some(up),
            ..Default::default()
        }],
        ..Default::default()
    });
    o
}

#[test]
fn monitor_state_machine_events_and_availability() {
    let (_d, s) = open();
    s.record_discovery(
        vec![switch_obs("10.0.0.2", "sw1", true), obs("10.0.0.50", None)],
        None,
    );
    s.flush();
    let targets = s.monitor_targets().unwrap();
    assert_eq!(
        targets.len(),
        1,
        "switches are monitored automatically, unknown hosts are not"
    );
    let id = targets[0].device_id;
    let check = |ok| CheckResult {
        device_id: id,
        ok,
        rtt_ms: ok.then_some(3),
        checked_ms: now_ms(),
    };
    s.record_checks(vec![check(true)], 3);
    s.record_checks(vec![check(false), check(false)], 3);
    s.flush();
    assert_eq!(
        s.availability(id, 1).unwrap().state,
        "up",
        "two failures are below the threshold"
    );
    s.record_checks(vec![check(false), check(false)], 3);
    s.record_checks(vec![check(true)], 3);
    s.flush();
    let kinds: Vec<String> = s
        .events(&EventQuery {
            limit: 50,
            ..Default::default()
        })
        .unwrap()
        .into_iter()
        .map(|e| e.kind)
        .collect();
    assert_eq!(
        kinds,
        vec!["device_up", "device_down", "inventory"],
        "newest first"
    );
    let a = s.availability(id, 1).unwrap();
    assert_eq!(a.state, "up");
    assert!(a.monitored && a.monitored_auto);
    assert_eq!(a.points.iter().map(|p| p.checks).sum::<i64>(), 6);
    assert!((a.uptime_24h.unwrap() - 100.0 * 2.0 / 6.0).abs() < 0.01);
    // Opting out removes it from monitoring.
    assert!(s.set_monitored(id, Some(false)).unwrap());
    assert!(s.monitor_targets().unwrap().is_empty());
}

#[test]
fn new_device_and_interface_events() {
    let (_d, s) = open();
    s.record_discovery(vec![switch_obs("10.0.0.2", "sw1", true)], None);
    s.flush();
    s.record_discovery(
        vec![
            obs("10.0.0.77", Some("00:11:22:33:44:77")),
            switch_obs("10.0.0.2", "sw1", false),
        ],
        None,
    );
    s.flush();
    let ev = s
        .events(&EventQuery {
            limit: 50,
            ..Default::default()
        })
        .unwrap();
    assert!(
        ev.iter()
            .any(|e| e.kind == "new_device" && e.subject.contains("10.0.0.77")),
        "{ev:?}"
    );
    assert!(
        ev.iter()
            .any(|e| e.kind == "interface_down" && e.subject.contains("Gi1/0/1")),
        "{ev:?}"
    );
    assert_eq!(ev.iter().filter(|e| e.kind == "inventory").count(), 1);
    assert_eq!(s.open_alerts().unwrap(), 2);
    // Notification bookkeeping.
    let pending = s.pending_notifications(Severity::Warning, 100).unwrap();
    assert_eq!(pending.len(), 2);
    s.skip_below(Severity::Warning).unwrap();
    s.mark_notified(&pending.iter().map(|e| e.id).collect::<Vec<_>>())
        .unwrap();
    assert!(
        s.pending_notifications(Severity::Info, 100)
            .unwrap()
            .is_empty()
    );
    assert_eq!(s.ack_events(&[]).unwrap(), 3);
    assert_eq!(s.open_alerts().unwrap(), 0);
}

#[test]
fn exporter_silence_and_resume() {
    let (_d, s) = open();
    s.submit_packet(SystemTime::now(), packet([10, 0, 0, 1], [10, 0, 0, 2], 10));
    s.flush();
    s.sweep_exporters(-60_000); // everything counts as silent
    s.flush();
    s.submit_packet(SystemTime::now(), packet([10, 0, 0, 1], [10, 0, 0, 2], 10));
    s.flush();
    s.sweep_exporters(60_000);
    s.flush();
    let kinds: Vec<String> = s
        .events(&EventQuery {
            limit: 10,
            ..Default::default()
        })
        .unwrap()
        .into_iter()
        .map(|e| e.kind)
        .collect();
    assert_eq!(kinds, vec!["exporter_resumed", "exporter_silent"]);
}

#[test]
fn fingerprint_hint_sets_kind_os_and_model() {
    let (_d, s) = open();
    let mut o = obs("10.0.0.60", Some("00:11:22:33:44:60"));
    o.kind_hint = Some(DeviceKind::Printer);
    o.os = Some("embedded".into());
    o.model = Some("HP LaserJet M404".into());
    s.record_discovery(vec![o], None);
    s.flush();
    let id = s.devices("", 10, 0, 3_600_000).unwrap()[0].id;
    let d = s.device(id, 3_600_000).unwrap().unwrap();
    assert_eq!(d.summary.kind, "printer");
    assert_eq!(d.model.as_deref(), Some("HP LaserJet M404"));
    assert_eq!(d.os.as_deref(), Some("embedded"));
}

#[test]
fn utilization_alert_with_hysteresis() {
    let (_d, s) = open();
    s.set_utilization_alert(80);
    s.record_discovery(vec![switch_obs("10.0.0.2", "sw1", true)], None);
    s.flush();
    let id = s.monitor_targets().unwrap()[0].device_id;
    let sample = |octets: u64| InterfaceFacts {
        index: 1,
        name: "Gi1/0/1".into(),
        speed_bps: Some(1_000_000), // 1 Mbit/s
        oper_up: Some(true),
        in_octets: Some(octets),
        out_octets: Some(0),
        ..Default::default()
    };
    // Fake elapsed time by rewinding the previous sample's timestamp.
    let step = |octets: u64| {
        let c = Connection::open(s.path()).unwrap();
        c.execute("UPDATE interfaces SET updated_ms = updated_ms - 10000", [])
            .unwrap();
        drop(c);
        s.record_interfaces(id, vec![sample(octets)]);
        s.flush();
    };
    s.record_interfaces(id, vec![sample(0)]);
    s.flush();
    step(1_125_000); // 900 kbit/s over 10 s = 90 %
    step(2_175_000); // 840 kbit/s = 84 %: still high, no new event
    step(2_250_000); // 60 kbit/s = 6 %: normal again
    let kinds: Vec<String> = s
        .events(&EventQuery {
            limit: 20,
            ..Default::default()
        })
        .unwrap()
        .into_iter()
        .map(|e| e.kind)
        .filter(|k| k.starts_with("interface_"))
        .collect();
    assert_eq!(kinds, vec!["interface_normal", "interface_high"]);
}

#[test]
fn muted_devices_are_not_notified() {
    let (_d, s) = open();
    s.record_discovery(vec![switch_obs("10.0.0.2", "sw1", true)], None);
    s.flush();
    let id = s.monitor_targets().unwrap()[0].device_id;
    s.set_muted(id, Some(now_ms() + 3_600_000)).unwrap();
    let check = |ok| CheckResult {
        device_id: id,
        ok,
        rtt_ms: None,
        checked_ms: now_ms(),
    };
    s.record_checks(vec![check(false)], 1);
    s.flush();
    assert_eq!(s.skip_muted().unwrap(), 1);
    assert!(
        s.pending_notifications(Severity::Info, 10)
            .unwrap()
            .iter()
            .all(|e| e.device_id != Some(id))
    );
    assert!(s.availability(id, 1).unwrap().muted_until.is_some());
    // Events are still recorded.
    assert!(
        s.events(&EventQuery {
            limit: 10,
            ..Default::default()
        })
        .unwrap()
        .iter()
        .any(|e| e.kind == "device_down")
    );
}

#[test]
fn busy_devices_threshold() {
    let (_d, s) = open();
    s.record_discovery(vec![obs("10.0.0.1", Some("00:00:00:00:00:01"))], None);
    s.submit_packet(
        SystemTime::now(),
        packet([10, 0, 0, 1], [10, 0, 0, 2], 30_000_000),
    );
    s.flush();
    // 30 MB over a 5-minute window = 800 kbit/s.
    assert_eq!(s.busy_devices(5, 500_000).unwrap().len(), 1);
    assert!(s.busy_devices(5, 1_000_000).unwrap().is_empty());
}

fn ids(s: &Store, f: DeviceFilter) -> Vec<String> {
    let mut v: Vec<String> = s
        .devices_filtered(&f, 100, 0, 3_600_000)
        .unwrap()
        .into_iter()
        .filter_map(|d| d.ip)
        .collect();
    v.sort();
    v
}

#[test]
fn sites_tags_filters_and_bulk_edit() {
    let (_d, s) = open();
    s.record_discovery(
        vec![
            obs("10.0.0.1", None),
            obs("10.0.0.2", None),
            obs("10.0.0.3", None),
        ],
        None,
    );
    s.flush();
    let all = s.devices("", 10, 0, 3_600_000).unwrap();
    let id = |a: &str| all.iter().find(|d| d.ip.as_deref() == Some(a)).unwrap().id;
    let (a, b, c) = (id("10.0.0.1"), id("10.0.0.2"), id("10.0.0.3"));

    let tags = vec!["Core".to_string(), "rack-1".into(), "core".into()];
    assert!(s.set_site_tags(a, Some("  HQ "), Some(&tags)).unwrap());
    let d = s.device(a, 3_600_000).unwrap().unwrap();
    assert_eq!(d.summary.site.as_deref(), Some("HQ"));
    assert_eq!(
        d.summary.tags,
        ["core", "rack-1"],
        "lower-cased, deduplicated, sorted"
    );
    assert!(!s.set_site_tags(999, Some("x"), None).unwrap());
    assert!(s.set_site_tags(a, None, Some(&["bad tag".into()])).is_err());
    assert!(s.set_site_tags(a, Some(&"x".repeat(65)), None).is_err());

    let n = s
        .bulk_update(
            &[b, c, 999],
            &BulkEdit {
                site: Some(Some("Branch".into())),
                add_tags: vec!["printers".into()],
                kind: Some("printer".into()),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(n, 2, "unknown ids are skipped");
    s.bulk_update(
        &[c],
        &BulkEdit {
            remove_tags: vec!["printers".into()],
            add_tags: vec!["core".into()],
            ..Default::default()
        },
    )
    .unwrap();
    // A rejected bulk edit changes nothing.
    assert!(
        s.bulk_update(
            &[b],
            &BulkEdit {
                kind: Some("toaster".into()),
                ..Default::default()
            }
        )
        .is_err()
    );

    let f = DeviceFilter::default;
    assert_eq!(
        ids(
            &s,
            DeviceFilter {
                site: Some("hq"),
                ..f()
            }
        ),
        ["10.0.0.1"],
        "site match ignores case"
    );
    assert_eq!(
        ids(
            &s,
            DeviceFilter {
                site: Some("Branch"),
                ..f()
            }
        ),
        ["10.0.0.2", "10.0.0.3"]
    );
    assert_eq!(
        ids(
            &s,
            DeviceFilter {
                tag: Some("CORE"),
                ..f()
            }
        ),
        ["10.0.0.1", "10.0.0.3"]
    );
    assert_eq!(
        ids(
            &s,
            DeviceFilter {
                tag: Some("rack"),
                ..f()
            }
        ),
        Vec::<String>::new(),
        "tags match whole"
    );
    assert_eq!(
        ids(
            &s,
            DeviceFilter {
                q: "10.0.0.3",
                tag: Some("core"),
                ..f()
            }
        ),
        ["10.0.0.3"],
        "search and filters combine"
    );
    assert_eq!(
        ids(
            &s,
            DeviceFilter {
                q: "10.0.0.1",
                site: Some("Branch"),
                ..f()
            }
        ),
        Vec::<String>::new()
    );
    s.set_site_tags(a, Some(""), None).unwrap();
    assert_eq!(
        ids(
            &s,
            DeviceFilter {
                site: Some(""),
                ..f()
            }
        ),
        ["10.0.0.1"],
        "empty site selects unassigned"
    );

    let sites = s.sites(3_600_000).unwrap();
    assert_eq!(sites[0].site.as_deref(), Some("Branch"));
    assert_eq!((sites[0].devices, sites[0].up), (2, 2));
    assert_eq!(sites.last().unwrap().site, None);
    let tags = s.tags().unwrap();
    assert_eq!(
        tags,
        [
            TagRow {
                tag: "core".into(),
                devices: 2
            },
            TagRow {
                tag: "printers".into(),
                devices: 1
            },
            TagRow {
                tag: "rack-1".into(),
                devices: 1
            }
        ]
    );
    let topo = s.topology(3_600_000, 5).unwrap();
    assert_eq!(
        topo.nodes
            .iter()
            .find(|n| n.id == b)
            .unwrap()
            .site
            .as_deref(),
        Some("Branch")
    );
}

#[test]
fn import_creates_updates_and_is_all_or_nothing() {
    let (_d, s) = open();
    s.record_discovery(vec![obs("10.0.0.1", None)], None);
    s.flush();
    let row = |a: &str| ImportRow {
        ip: ip(a),
        label: None,
        kind: None,
        site: None,
        tags: None,
        notes: None,
        monitored: None,
        mac: None,
        hostname: Some("imported.test".into()),
    };
    let mut r1 = row("10.0.0.1");
    r1.label = Some("gw".into());
    r1.site = Some("HQ".into());
    let mut r2 = row("10.0.0.50");
    r2.kind = Some("server".into());
    r2.tags = Some(vec!["db".into()]);
    r2.monitored = Some(true);
    let res = s.import_devices(&[r1, r2.clone()]).unwrap();
    assert_eq!(
        res,
        ImportResult {
            created: 1,
            updated: 1,
            skipped: 0
        }
    );
    let devs = s.devices("", 10, 0, 3_600_000).unwrap();
    assert_eq!(devs.len(), 2);
    let gw = devs
        .iter()
        .find(|d| d.ip.as_deref() == Some("10.0.0.1"))
        .unwrap();
    assert_eq!((gw.name.as_str(), gw.site.as_deref()), ("gw", Some("HQ")));
    let db = devs
        .iter()
        .find(|d| d.ip.as_deref() == Some("10.0.0.50"))
        .unwrap();
    assert_eq!(
        (db.kind.as_str(), db.tags.clone()),
        ("server", vec!["db".to_string()])
    );
    // Re-import matches by address instead of duplicating.
    assert_eq!(
        s.import_devices(&[r2]).unwrap(),
        ImportResult {
            created: 0,
            updated: 1,
            skipped: 0
        }
    );
    // Discovery later merges into the imported device.
    s.record_discovery(vec![obs("10.0.0.50", Some("02:00:00:00:00:50"))], None);
    s.flush();
    assert_eq!(s.devices("", 10, 0, 3_600_000).unwrap().len(), 2);
    // One bad row rejects the whole file.
    let mut bad = row("10.0.0.60");
    bad.kind = Some("toaster".into());
    let err = s
        .import_devices(&[row("10.0.0.61"), bad])
        .unwrap_err()
        .to_string();
    assert!(err.contains("row 3"), "{err}");
    assert_eq!(s.devices("", 10, 0, 3_600_000).unwrap().len(), 2);
    assert!(s.import_devices(&[row("224.0.0.1")]).is_err());
}

#[test]
fn backup_is_a_verified_copy() {
    let (d, s) = open();
    s.record_discovery(vec![obs("10.0.0.1", None)], None);
    s.flush();
    let out = d.path().join("backup.db");
    s.backup_to(&out).unwrap();
    assert!(s.backup_to(&out).is_err(), "never overwrites");
    let v = verify_backup(&out).unwrap();
    assert_eq!(v, schema::MIGRATIONS.last().unwrap().0);
    let copy = Store::open(&out, StoreConfig::default()).unwrap();
    assert_eq!(copy.devices("", 10, 0, 3_600_000).unwrap().len(), 1);
    let junk = d.path().join("junk.db");
    std::fs::write(&junk, b"not a database at all, just some bytes to fail on").unwrap();
    assert!(verify_backup(&junk).is_err());
}

#[test]
fn report_summarises_period() {
    let (_d, s) = open();
    s.record_discovery(
        vec![switch_obs("10.0.0.2", "sw1", true), obs("10.0.0.50", None)],
        None,
    );
    s.submit_packet(
        SystemTime::now(),
        packet([10, 0, 0, 50], [10, 0, 0, 2], 5000),
    );
    s.flush();
    let id = s.monitor_targets().unwrap()[0].device_id;
    let check = |ok| CheckResult {
        device_id: id,
        ok,
        rtt_ms: ok.then_some(4),
        checked_ms: now_ms(),
    };
    s.record_checks(vec![check(true), check(true), check(true), check(false)], 3);
    s.flush();
    let r = s.report(24, 3_600_000).unwrap();
    assert_eq!(r.hours, 24);
    assert_eq!(
        (r.inventory.devices, r.inventory.up, r.inventory.down),
        (2, 2, 0)
    );
    assert_eq!(r.inventory.new_devices.len(), 2);
    assert_eq!(r.availability.len(), 1);
    assert!((r.availability[0].uptime - 75.0).abs() < 0.01);
    assert_eq!(r.availability[0].avg_rtt_ms, Some(4.0));
    let e = &r.events;
    assert_eq!(e.total, e.critical + e.warning + e.info);
    assert_eq!(e.total, e.by_kind.iter().map(|k| k.1).sum::<i64>());
    assert_eq!(r.traffic.bytes, 5000);
    assert_eq!(r.traffic.top_talkers.len(), 2);
    assert_eq!(r.traffic.top_conversations[0].key, "10.0.0.50");
    assert_eq!(s.report(0, 1).unwrap().hours, 1, "clamped");
    // A schedule slot is claimed once.
    assert!(s.claim_report_slot("daily 08:00", 1000).unwrap());
    assert!(!s.claim_report_slot("daily 08:00", 1000).unwrap());
    assert!(s.claim_report_slot("daily 08:00", 2000).unwrap());
}

#[test]
fn restore_refuses_live_database_and_keeps_previous() {
    let (d, s) = open();
    s.record_discovery(vec![obs("10.0.0.1", None)], None);
    s.flush();
    let backup = d.path().join("b.db");
    s.backup_to(&backup).unwrap();
    let live = d.path().join("t.db");
    assert!(database_in_use(&live).unwrap(), "store holds it open");
    assert!(
        restore_database(&backup, &live)
            .unwrap_err()
            .to_string()
            .contains("in use")
    );
    s.record_discovery(vec![obs("10.0.0.2", None)], None);
    s.close();
    assert!(!database_in_use(&live).unwrap());
    restore_database(&backup, &live).unwrap();
    assert!(live.with_extension("before-restore").exists());
    let s = Store::open(&live, StoreConfig::default()).unwrap();
    assert_eq!(
        s.devices("", 10, 0, 3_600_000).unwrap().len(),
        1,
        "backup content"
    );
    let prev = Store::open(
        live.with_extension("before-restore"),
        StoreConfig::default(),
    )
    .unwrap();
    assert_eq!(
        prev.devices("", 10, 0, 3_600_000).unwrap().len(),
        2,
        "previous kept whole"
    );
}

#[test]
fn sso_accounts_bind_by_subject_and_follow_provider_role() {
    let (_dir, store) = open();
    let local = store.create_user("alice", "$argon2id$x", "admin").unwrap();
    let iss = "https://sso.example/application/o/ono/";
    // Not created when creation is off.
    assert_eq!(
        store
            .sso_sign_in(iss, "sub-1", &["alice".into()], "viewer", false)
            .unwrap(),
        SsoOutcome::NotProvisioned
    );
    // A provider user named like a local admin gets a new account, never the
    // local one.
    let SsoOutcome::SignedIn {
        user,
        created,
        previous_role,
    } = store
        .sso_sign_in(iss, "sub-1", &["alice".into()], "viewer", true)
        .unwrap()
    else {
        panic!("expected sign-in")
    };
    assert!(created && previous_role.is_none());
    assert_ne!(user.id, local);
    assert_eq!(user.username, "alice-2");
    assert_eq!(user.role, "viewer");
    assert_eq!(user.password_hash, SSO_PASSWORD_HASH);
    // Same subject again: same account, role follows the provider.
    let SsoOutcome::SignedIn {
        user: again,
        created,
        previous_role,
    } = store
        .sso_sign_in(iss, "sub-1", &["other".into()], "admin", true)
        .unwrap()
    else {
        panic!("expected sign-in")
    };
    assert_eq!((again.id, created), (user.id, false));
    assert_eq!(previous_role.as_deref(), Some("viewer"));
    assert_eq!(again.role, "admin");
    // The same subject from another issuer is a different identity.
    let SsoOutcome::SignedIn { user: other, .. } = store
        .sso_sign_in("https://other.example/", "sub-1", &[], "viewer", true)
        .unwrap()
    else {
        panic!("expected sign-in")
    };
    assert_ne!(other.id, user.id);
    assert_eq!(other.username, "sso-user");
    assert_eq!(
        store.sso_user_ids().unwrap(),
        [user.id, other.id].into_iter().collect()
    );
    // Disabled in ONO: refused, and the role is not touched.
    store.update_user(user.id, None, Some(true), None).unwrap();
    assert_eq!(
        store
            .sso_sign_in(iss, "sub-1", &[], "viewer", true)
            .unwrap(),
        SsoOutcome::Disabled("alice-2".into())
    );
    assert_eq!(store.user_by_id(user.id).unwrap().unwrap().role, "admin");
    // Deleting the account removes the binding; the next sign-in creates a
    // fresh account.
    store.delete_user(user.id).unwrap();
    let SsoOutcome::SignedIn { created, .. } = store
        .sso_sign_in(iss, "sub-1", &[], "viewer", true)
        .unwrap()
    else {
        panic!("expected sign-in")
    };
    assert!(created);
    assert!(store.sso_sign_in(iss, "", &[], "viewer", true).is_err());
    assert_eq!(clean_name(" Bob Smith!<script>"), "BobSmithscript");
    assert_eq!(clean_name("..--"), "");
}

#[test]
fn service_checks_state_history_and_events() {
    let (_d, s) = open();
    s.import_devices(&[ImportRow {
        ip: ip("10.0.0.80"),
        label: Some("web".into()),
        kind: None,
        site: None,
        tags: None,
        notes: None,
        monitored: None,
        mac: None,
        hostname: Some("imported.test".into()),
    }])
    .unwrap();
    let dev = s.devices("", 10, 0, 3_600_000).unwrap()[0].id;
    let new = |kind: &str| NewService {
        device_id: Some(dev),
        name: "Intranet".into(),
        kind: kind.into(),
        target: "https://10.0.0.80/".into(),
        options: "{}".into(),
        interval_s: 60,
        timeout_ms: 5000,
        fail_threshold: 2,
        enabled: true,
    };
    // Validation.
    for bad in [
        NewService {
            kind: "ftp".into(),
            ..new("http")
        },
        NewService {
            name: " ".into(),
            ..new("http")
        },
        NewService {
            interval_s: 5,
            ..new("http")
        },
        NewService {
            timeout_ms: 50,
            ..new("http")
        },
        NewService {
            fail_threshold: 0,
            ..new("http")
        },
        NewService {
            device_id: Some(999),
            ..new("http")
        },
    ] {
        assert!(s.create_service(&bad).is_err(), "{bad:?}");
    }
    let id = s.create_service(&new("http")).unwrap();
    let row = s.service(id).unwrap().unwrap();
    assert_eq!(
        (row.state.as_str(), row.device_name.as_deref()),
        ("unknown", Some("web"))
    );
    assert_eq!(s.due_services(now_ms()).unwrap().len(), 1);

    let t0 = now_ms();
    let ok = |ms| ServiceResult {
        ok: true,
        rtt_ms: Some(ms),
        detail: "HTTP 200".into(),
        cert_expires_ms: None,
    };
    let fail = ServiceResult {
        ok: false,
        rtt_ms: None,
        detail: "connection refused".into(),
        cert_expires_ms: None,
    };
    s.record_service(id, &ok(20), t0, None).unwrap();
    assert_eq!(s.service(id).unwrap().unwrap().state, "up");
    // Not due again until the interval has passed.
    assert!(s.due_services(t0 + 1000).unwrap().is_empty());
    assert_eq!(s.due_services(t0 + 60_000).unwrap().len(), 1);
    // One failure is not enough to go down; two are.
    s.record_service(id, &fail, t0 + 60_000, None).unwrap();
    assert_eq!(s.service(id).unwrap().unwrap().state, "up");
    s.record_service(id, &fail, t0 + 120_000, None).unwrap();
    let r = s.service(id).unwrap().unwrap();
    assert_eq!((r.state.as_str(), r.fails), ("down", 2));
    assert_eq!(r.last_detail.as_deref(), Some("connection refused"));
    s.record_service(id, &fail, t0 + 180_000, None).unwrap();
    s.record_service(id, &ok(30), t0 + 240_000, None).unwrap();
    let kinds = |s: &Store| -> Vec<String> {
        s.events(&EventQuery {
            limit: 50,
            ..Default::default()
        })
        .unwrap()
        .into_iter()
        .filter(|e| e.kind.starts_with("service") || e.kind == "cert_expiring")
        .map(|e| e.kind)
        .collect()
    };
    // Newest first: one down, one up; the third failure raised nothing.
    assert_eq!(kinds(&s), vec!["service_up", "service_down"]);
    let ev = s
        .events(&EventQuery {
            limit: 5,
            ..Default::default()
        })
        .unwrap();
    let down = ev.iter().find(|e| e.kind == "service_down").unwrap();
    assert_eq!(down.device_id, Some(dev));
    assert!(down.subject.contains("web (Intranet)"), "{}", down.subject);
    // History: 5 checks, 2 ok, average over the ok ones.
    let h = s.service_history(id, 1).unwrap();
    assert_eq!(h.iter().map(|p| p.checks).sum::<i64>(), 5);
    assert_eq!(h.iter().map(|p| p.ok).sum::<i64>(), 2);
    let r = s.service(id).unwrap().unwrap();
    assert!(
        (r.uptime_24h.unwrap() - 40.0).abs() < 1e-9,
        "{:?}",
        r.uptime_24h
    );

    // Certificates: one warning when inside the window, again only after a
    // renewal took it out of the window.
    let tls = s
        .create_service(&NewService {
            target: "10.0.0.80:443".into(),
            ..new("tls")
        })
        .unwrap();
    let day = 86_400_000;
    let cert = |exp| ServiceResult {
        ok: true,
        rtt_ms: Some(5),
        detail: "certificate ok".into(),
        cert_expires_ms: Some(exp),
    };
    let warn = Some(14 * day);
    s.record_service(tls, &cert(t0 + 30 * day), t0, warn)
        .unwrap();
    s.record_service(tls, &cert(t0 + 10 * day), t0 + 1, warn)
        .unwrap();
    s.record_service(tls, &cert(t0 + 10 * day), t0 + 2, warn)
        .unwrap();
    assert_eq!(
        kinds(&s).iter().filter(|k| *k == "cert_expiring").count(),
        1
    );
    s.record_service(tls, &cert(t0 + 90 * day), t0 + 3, warn)
        .unwrap();
    s.record_service(tls, &cert(t0 + 5 * day), t0 + 4, warn)
        .unwrap();
    assert_eq!(
        kinds(&s).iter().filter(|k| *k == "cert_expiring").count(),
        2
    );
    assert_eq!(s.service_counts(14 * day).unwrap(), (2, 0, 1));

    // Changing what is checked resets the state; renaming does not.
    s.update_service(
        id,
        &NewService {
            name: "Intranet site".into(),
            ..new("http")
        },
    )
    .unwrap();
    assert_eq!(s.service(id).unwrap().unwrap().state, "up");
    s.update_service(
        id,
        &NewService {
            target: "https://10.0.0.80/health".into(),
            ..new("http")
        },
    )
    .unwrap();
    let r = s.service(id).unwrap().unwrap();
    assert_eq!((r.state.as_str(), r.last_ms), ("unknown", None));
    assert!(!s.update_service(9999, &new("http")).unwrap());

    // Listing by device; deleting the device keeps the check, unattached.
    assert_eq!(s.services(Some(dev)).unwrap().len(), 2);
    assert!(s.delete_device(dev).unwrap());
    assert_eq!(s.service(id).unwrap().unwrap().device_id, None);
    assert!(s.delete_service(id).unwrap());
    assert!(s.service_history(id, 1).unwrap().is_empty());
    assert_eq!(s.services(None).unwrap().len(), 1);
}

#[test]
fn config_backups_versions_events_and_retention() {
    let (_d, s) = open();
    s.import_devices(&[ImportRow {
        ip: ip("10.0.0.2"),
        label: Some("core-sw".into()),
        kind: None,
        site: None,
        tags: None,
        notes: None,
        monitored: None,
        mac: None,
        hostname: Some("imported.test".into()),
    }])
    .unwrap();
    let dev = s.devices("", 10, 0, 3_600_000).unwrap()[0].id;
    let new = NewBackup {
        device_id: Some(dev),
        name: "running-config".into(),
        profile: "cisco".into(),
        target: "10.0.0.2".into(),
        interval_hours: 24,
        enabled: true,
    };
    for bad in [
        NewBackup {
            name: "".into(),
            ..new.clone()
        },
        NewBackup {
            interval_hours: 0,
            ..new.clone()
        },
        NewBackup {
            device_id: Some(999),
            ..new.clone()
        },
    ] {
        assert!(s.create_backup(&bad).is_err(), "{bad:?}");
    }
    let id = s.create_backup(&new).unwrap();
    assert_eq!(s.due_backups(now_ms()).unwrap().len(), 1);
    let t0 = now_ms();
    let v1 = "hostname core-sw\ninterface Gi0/1\n shutdown\nend\n";
    assert_eq!(
        s.record_backup(id, Ok(v1), t0, 3).unwrap(),
        BackupOutcome::Changed {
            version: s.backup(id).unwrap().unwrap().latest_version.unwrap(),
            first: true
        }
    );
    // Unchanged: no new version, last seen moves.
    assert!(matches!(
        s.record_backup(id, Ok(v1), t0 + 1000, 3).unwrap(),
        BackupOutcome::Unchanged { .. }
    ));
    let vs = s.config_versions(id).unwrap();
    assert_eq!(vs.len(), 1);
    assert_eq!((vs[0].taken_ms, vs[0].last_seen_ms), (t0, t0 + 1000));
    assert_eq!((vs[0].lines, vs[0].added), (4, None));
    // Not due until the interval passes; a failure retries after an hour.
    assert!(s.due_backups(t0 + 3_600_000).unwrap().is_empty());
    assert_eq!(s.due_backups(t0 + 1000 + 86_400_000).unwrap().len(), 1);
    s.record_backup(id, Err("ssh: connection refused"), t0 + 2000, 3)
        .unwrap();
    s.record_backup(id, Err("ssh: connection refused"), t0 + 3000, 3)
        .unwrap();
    let b = s.backup(id).unwrap().unwrap();
    assert!(b.failing && b.last_ok == Some(false));
    assert_eq!(s.due_backups(t0 + 3000 + 3_600_000).unwrap().len(), 1);
    assert_eq!(s.backup_counts(86_400_000).unwrap(), (1, 1, 0));
    // A change: diff counts on the version and the event.
    let v2 = "hostname core-sw\ninterface Gi0/1\n description uplink\nend\n";
    s.record_backup(id, Ok(v2), t0 + 4000, 3).unwrap();
    let vs = s.config_versions(id).unwrap();
    assert_eq!(vs.len(), 2);
    assert_eq!((vs[0].added, vs[0].removed), (Some(1), Some(1)));
    assert_eq!(s.previous_config_version(vs[0].id).unwrap(), Some(vs[1].id));
    assert_eq!(s.previous_config_version(vs[1].id).unwrap(), None);
    assert_eq!(s.config_version(vs[0].id).unwrap().unwrap().1, v2);
    assert_eq!(s.backup_counts(86_400_000).unwrap(), (1, 0, 1));
    let kinds: Vec<String> = s
        .events(&EventQuery {
            limit: 50,
            ..Default::default()
        })
        .unwrap()
        .into_iter()
        .filter(|e| e.kind.contains("backup") || e.kind == "config_changed")
        .map(|e| e.kind)
        .collect();
    // Newest first; the second failure raised nothing, the first version
    // is not a change.
    assert_eq!(
        kinds,
        vec!["backup_recovered", "config_changed", "backup_failed"]
    );
    // Retention keeps the newest three.
    for (i, v) in ["a\n", "b\n", "c\n"].iter().enumerate() {
        s.record_backup(id, Ok(v), t0 + 5000 + i as i64, 3).unwrap();
    }
    let vs = s.config_versions(id).unwrap();
    assert_eq!(vs.len(), 3);
    assert_eq!(s.config_version(vs[2].id).unwrap().unwrap().1, "a\n");
    // Oversized configurations are refused as a failure.
    let big = "x".repeat(MAX_CONFIG_BYTES + 1);
    assert_eq!(
        s.record_backup(id, Ok(&big), t0 + 9000, 3).unwrap(),
        BackupOutcome::Failed
    );
    // Editing the target clears the last result but keeps versions.
    s.update_backup(
        id,
        &NewBackup {
            target: "10.0.0.3".into(),
            ..new.clone()
        },
    )
    .unwrap();
    let b = s.backup(id).unwrap().unwrap();
    assert!(b.last_ms.is_none() && !b.failing && b.versions == 3);
    assert!(s.delete_backup(id).unwrap());
    assert!(s.config_version(vs[0].id).unwrap().is_none());
    assert_eq!(
        s.record_backup(id, Ok("x"), t0, 3).unwrap(),
        BackupOutcome::Gone
    );
}

#[test]
fn compliance_rules_results_and_events() {
    let (_d, s) = open();
    s.import_devices(&[
        ImportRow {
            ip: ip("10.0.0.2"),
            label: Some("core-sw".into()),
            kind: None,
            site: Some("hq".into()),
            tags: Some(vec!["core".into()]),
            notes: None,
            monitored: None,
            mac: None,
            hostname: Some("imported.test".into()),
        },
        ImportRow {
            ip: ip("10.0.0.3"),
            label: Some("branch-sw".into()),
            kind: None,
            site: Some("branch".into()),
            tags: None,
            notes: None,
            monitored: None,
            mac: None,
            hostname: Some("imported.test".into()),
        },
    ])
    .unwrap();
    let devs = s.devices("", 10, 0, 3_600_000).unwrap();
    let dev = |name: &str| {
        devs.iter()
            .find(|d| d.label.as_deref() == Some(name))
            .unwrap()
            .id
    };
    let job = |device: i64, name: &str| {
        s.create_backup(&NewBackup {
            device_id: Some(device),
            name: name.into(),
            profile: "cisco".into(),
            target: "10.0.0.2".into(),
            interval_hours: 24,
            enabled: true,
        })
        .unwrap()
    };
    let core = job(dev("core-sw"), "core running-config");
    let branch = job(dev("branch-sw"), "branch running-config");
    let secret_line = "snmp-server community Sup3rS3cret RW";
    s.record_backup(
        core,
        Ok(&format!("hostname core\n{secret_line}\nend\n")),
        1_000,
        10,
    )
    .unwrap();
    s.record_backup(
        branch,
        Ok("hostname branch\nntp server 10.0.0.1\nend\n"),
        1_000,
        10,
    )
    .unwrap();
    let ntp = NewRule {
        name: "NTP configured".into(),
        severity: "warning".into(),
        kind: "require".into(),
        patterns: vec!["ntp server *".into()],
        enabled: true,
        ..Default::default()
    };
    for bad in [
        NewRule {
            kind: "deny".into(),
            ..ntp.clone()
        },
        NewRule {
            severity: "loud".into(),
            ..ntp.clone()
        },
        NewRule {
            patterns: vec![],
            ..ntp.clone()
        },
        NewRule {
            name: " ".into(),
            ..ntp.clone()
        },
        NewRule {
            unless: vec!["shutdown".into()],
            ..ntp.clone()
        },
    ] {
        assert!(s.create_rule(&bad).is_err(), "{bad:?}");
    }
    let ntp_id = s.create_rule(&ntp).unwrap();
    let rw = s
        .create_rule(&NewRule {
            name: "No read-write SNMP".into(),
            severity: "critical".into(),
            kind: "forbid".into(),
            patterns: vec!["snmp-server community * RW*".into()],
            scope_tag: "core".into(),
            enabled: true,
            ..Default::default()
        })
        .unwrap();
    // A new rule is checked quietly.
    let sum = s
        .check_compliance(None, None, CheckReason::RuleChanged, 2_000)
        .unwrap();
    assert_eq!(
        sum,
        CheckSummary {
            checked: 3,
            failing: 2,
            newly_failing: 2
        }
    );
    let kinds = |s: &Store| -> Vec<String> {
        s.events(&EventQuery {
            limit: 50,
            ..Default::default()
        })
        .unwrap()
        .into_iter()
        .filter(|e| e.kind.starts_with("compliance"))
        .map(|e| e.kind)
        .collect()
    };
    assert!(kinds(&s).is_empty());
    let rules = s.rules().unwrap();
    let r = |id: i64| rules.iter().find(|r| r.id == id).unwrap();
    assert_eq!((r(ntp_id).passing, r(ntp_id).failing), (1, 1));
    assert_eq!(
        (r(rw).passing, r(rw).failing),
        (0, 1),
        "tag scope: core only"
    );
    let failing = s.compliance_results(None, Some(core), None, true).unwrap();
    assert_eq!(failing.len(), 2);
    assert_eq!(failing[0].severity, "critical", "critical first");
    assert_eq!(failing[0].findings[0].text, secret_line);
    assert_eq!(failing[0].findings[0].line, 2);
    assert_eq!(s.compliance_counts().unwrap(), (2, 2, 1));
    // The core switch is fixed: a new version passes both and says so.
    s.record_backup(
        core,
        Ok("hostname core\nntp server 10.0.0.1\nend\n"),
        3_000,
        10,
    )
    .unwrap();
    s.check_compliance(Some(core), None, CheckReason::NewVersion, 3_000)
        .unwrap();
    assert_eq!(kinds(&s), ["compliance_passed", "compliance_passed"]);
    // The branch breaks NTP after passing: one event, without config text.
    s.record_backup(
        branch,
        Ok(&format!("hostname branch\n{secret_line}\nend\n")),
        4_000,
        10,
    )
    .unwrap();
    let sum = s
        .check_compliance(Some(branch), None, CheckReason::NewVersion, 4_000)
        .unwrap();
    assert_eq!(sum.newly_failing, 1, "RW rule does not cover the branch");
    let ev = s
        .events(&EventQuery {
            limit: 1,
            ..Default::default()
        })
        .unwrap()
        .remove(0);
    assert_eq!(
        (ev.kind.as_str(), ev.severity.as_str()),
        ("compliance_failed", "warning")
    );
    assert!(ev.subject.contains("branch-sw") && ev.subject.contains("NTP configured"));
    assert!(!ev.message.contains("Sup3rS3cret") && !ev.subject.contains("Sup3rS3cret"));
    let res = &s
        .compliance_results(Some(ntp_id), Some(branch), None, false)
        .unwrap()[0];
    assert_eq!((res.ok, res.since_ms), (false, 4_000));
    // Unchanged state keeps its start time.
    s.check_compliance(None, None, CheckReason::RuleChanged, 5_000)
        .unwrap();
    let res = &s
        .compliance_results(Some(ntp_id), Some(branch), None, false)
        .unwrap()[0];
    assert_eq!((res.since_ms, res.checked_ms), (4_000, 5_000));
    // Narrowing a rule's scope removes results it no longer covers;
    // disabling removes all of its results.
    let mut narrowed = r(ntp_id).new_rule();
    narrowed.scope_site = "hq".into();
    s.update_rule(ntp_id, &narrowed).unwrap();
    s.check_compliance(None, Some(ntp_id), CheckReason::RuleChanged, 6_000)
        .unwrap();
    assert!(
        s.compliance_results(Some(ntp_id), Some(branch), None, false)
            .unwrap()
            .is_empty()
    );
    narrowed.enabled = false;
    s.update_rule(ntp_id, &narrowed).unwrap();
    assert!(
        s.compliance_results(Some(ntp_id), None, None, false)
            .unwrap()
            .is_empty()
    );
    // Testing an unsaved rule.
    let o = s
        .test_rule(
            &NewRule {
                kind: "forbid".into(),
                patterns: vec!["snmp-server community *".into()],
                ..ntp.clone()
            },
            branch,
        )
        .unwrap()
        .unwrap();
    assert_eq!((o.ok, o.total), (false, 1));
    // Deleting a job or a rule removes its results.
    s.delete_backup(core).unwrap();
    assert!(
        s.compliance_results(None, Some(core), None, false)
            .unwrap()
            .is_empty()
    );
    assert!(s.delete_rule(rw).unwrap());
    assert!(s.rule(rw).unwrap().is_none());
}

#[test]
fn site_limits_match_sites_case_insensitively_and_exactly() {
    let (_d, s) = open();
    let row = |addr: &str, site: Option<&str>| ImportRow {
        ip: ip(addr),
        label: Some(addr.into()),
        kind: None,
        site: site.map(String::from),
        tags: None,
        notes: None,
        monitored: None,
        mac: None,
        hostname: Some("imported.test".into()),
    };
    s.import_devices(&[
        row("10.0.0.1", Some("Paris, FR")),
        row("10.0.0.2", Some("Paris")),
        row("10.0.0.3", Some("FR")),
        row("10.0.0.4", None),
    ])
    .unwrap();
    let names = |sites: &[&str]| -> Vec<String> {
        let list: Vec<String> = sites.iter().map(|x| x.to_string()).collect();
        let mut v: Vec<String> = s
            .devices_filtered(
                &DeviceFilter {
                    sites: Some(&list),
                    ..Default::default()
                },
                100,
                0,
                3_600_000,
            )
            .unwrap()
            .into_iter()
            .map(|d| d.label.unwrap())
            .collect();
        v.sort();
        v
    };
    // A comma in a site name is part of the name, not a separator.
    assert_eq!(names(&["paris, fr"]), ["10.0.0.1"]);
    assert_eq!(names(&["PARIS"]), ["10.0.0.2"]);
    assert_eq!(names(&["Paris", "fr"]), ["10.0.0.2", "10.0.0.3"]);
    assert!(names(&["nowhere"]).is_empty());
    let scope = s.site_scope(&["paris".into()]).unwrap();
    assert_eq!(scope.devices.len(), 1);
    assert!(scope.ips.contains("10.0.0.2") && !scope.ips.contains("10.0.0.4"));
    // Stored on the user, de-duplicated; an empty or invalid list refused.
    let u = s.create_user("u", "!", "viewer").unwrap();
    assert_eq!(s.user_by_id(u).unwrap().unwrap().sites, None);
    s.set_user_sites(u, Some(&["Paris".into(), "PARIS".into(), "FR".into()]))
        .unwrap();
    assert_eq!(
        s.user_by_id(u).unwrap().unwrap().sites,
        Some(vec!["Paris".into(), "FR".into()])
    );
    assert!(s.set_user_sites(u, Some(&[])).is_err());
    assert!(s.set_user_sites(u, Some(&["a\u{7}b".into()])).is_err());
    s.set_user_sites(u, None).unwrap();
    assert_eq!(s.user_by_id(u).unwrap().unwrap().sites, None);
}

#[test]
fn federation_reports_devices_events_cursor_and_silence() {
    let (_d, s) = open();
    assert!(s.create_collector(" ", "h0").is_err());
    assert!(s.create_collector("a/b", "h0").is_err());
    let id = s.create_collector("branch-1", "hash-1").unwrap();
    assert!(
        s.create_collector("BRANCH-1", "hash-2").is_err(),
        "names are unique, any case"
    );
    assert_eq!(s.collector_by_token("hash-1").unwrap().unwrap().id, id);
    assert!(s.collector_by_token("nope").unwrap().is_none());
    let dev = |id: i64, name: &str, status: &str| RemoteDevice {
        id,
        name: name.into(),
        kind: "switch".into(),
        ip: Some(format!("10.1.0.{id}")),
        status: status.into(),
        last_seen: 5_000,
        ..Default::default()
    };
    let ev = |id: i64, sev: &str| RemoteEvent {
        id,
        ts: 1_000 + id,
        kind: "device_down".into(),
        severity: sev.into(),
        subject: format!("sw{id} down"),
        message: "m\u{7}".into(),
    };
    let out = s
        .record_report(
            id,
            IncomingReport {
                version: "0.1.0",
                source_ip: Some("192.0.2.10"),
                summary: "{\"devices\":2}",
                devices: &[
                    dev(1, "sw1", "up"),
                    dev(2, "sw2", "down"),
                    dev(2, "dup", "up"),
                ],
                events: &[ev(11, "critical"), ev(10, "warning")],
                ..Default::default()
            },
            10_000,
        )
        .unwrap();
    assert_eq!(
        out,
        ReportOutcome {
            ack: 11,
            devices: 2,
            events_added: 2
        }
    );
    let c = s.collector(id).unwrap().unwrap();
    assert_eq!((c.devices, c.down, c.last_event_id), (2, 1, 11));
    assert_eq!(c.last_ip.as_deref(), Some("192.0.2.10"));
    // Forwarded events are tagged, prefixed, ordered and cleaned.
    let central: Vec<_> = s
        .events(&EventQuery {
            limit: 10,
            ..Default::default()
        })
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == "device_down")
        .collect();
    assert_eq!(central.len(), 2);
    assert_eq!(central[0].subject, "[branch-1] sw11 down");
    assert_eq!(central[0].severity, "critical");
    assert_eq!(central[0].message, "m");
    // A retried report adds nothing; the device list is replaced.
    let out = s
        .record_report(
            id,
            IncomingReport {
                version: "0.1.0",
                source_ip: None,
                summary: "{}",
                devices: &[dev(3, "sw3", "up")],
                events: &[ev(10, "warning"), ev(11, "critical")],
                ..Default::default()
            },
            20_000,
        )
        .unwrap();
    assert_eq!((out.ack, out.events_added, out.devices), (11, 0, 1));
    let devices = s.collector_devices(Some(id), "").unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].device.name, "sw3");
    assert_eq!(s.collector_devices(None, "10.1.0.3").unwrap().len(), 1);
    assert!(s.collector_devices(None, "nothing").unwrap().is_empty());
    // Too much in one report is refused.
    let many: Vec<RemoteEvent> = (0..=MAX_REPORT_EVENTS as i64)
        .map(|i| ev(100 + i, "info"))
        .collect();
    assert!(
        s.record_report(
            id,
            IncomingReport {
                version: "",
                source_ip: None,
                summary: "",
                devices: &[],
                events: &many,
                ..Default::default()
            },
            30_000
        )
        .is_err()
    );
    // Silence: once, then resumed when it reports again.
    assert_eq!(s.sweep_collectors(60_000, 50_000).unwrap(), 0);
    assert_eq!(s.sweep_collectors(60_000, 100_000).unwrap(), 1);
    assert_eq!(s.sweep_collectors(60_000, 200_000).unwrap(), 0);
    assert!(s.collector(id).unwrap().unwrap().silent);
    s.record_report(
        id,
        IncomingReport {
            version: "",
            source_ip: None,
            summary: "",
            devices: &[],
            events: &[],
            ..Default::default()
        },
        210_000,
    )
    .unwrap();
    let kinds: Vec<String> = s
        .events(&EventQuery {
            limit: 10,
            ..Default::default()
        })
        .unwrap()
        .into_iter()
        .map(|e| e.kind)
        .collect();
    assert!(
        kinds.contains(&"collector_silent".into()) && kinds.contains(&"collector_resumed".into())
    );
    // A never-reporting collector is not "silent".
    let quiet = s.create_collector("never", "hash-3").unwrap();
    s.sweep_collectors(1, 1_000_000).unwrap();
    assert!(!s.collector(quiet).unwrap().unwrap().silent);
    // Remote side: forwarded events are skipped but scanned past.
    let (list, scanned) = s.events_after(0, 1000).unwrap();
    assert!(list.iter().all(|e| !e.subject.starts_with('[')));
    assert_eq!(scanned, s.last_event_id().unwrap());
    assert_eq!(s.federation_cursor().unwrap(), None);
    s.set_federation_cursor(42).unwrap();
    s.set_federation_cursor(43).unwrap();
    assert_eq!(s.federation_cursor().unwrap(), Some(43));
    // Rotating the token; deleting removes devices, keeps events.
    s.rotate_collector_token(id, "hash-9").unwrap();
    assert!(s.collector_by_token("hash-1").unwrap().is_none());
    assert!(s.delete_collector(id).unwrap());
    assert!(s.collector_devices(Some(id), "").unwrap().is_empty());
    assert!(
        !s.events(&EventQuery {
            limit: 50,
            ..Default::default()
        })
        .unwrap()
        .is_empty()
    );
}

#[test]
fn federation_traffic_links_tags_and_top_lists() {
    let (_d, s) = open();
    let id = s.create_collector("branch-t", "hash-t").unwrap();
    let other = s.create_collector("branch-u", "hash-u").unwrap();
    let dev = |id: i64, tags: &[&str]| RemoteDevice {
        id,
        name: format!("sw{id}"),
        kind: "switch".into(),
        status: "up".into(),
        tags: tags.iter().map(|t| t.to_string()).collect(),
        ..Default::default()
    };
    let link = |from: i64, to: i64| RemoteLink {
        from,
        to,
        kind: "lldp".into(),
        from_port: "Gi0/1".into(),
        to_port: "Gi0/2".into(),
        confidence: "bogus".into(),
        bytes_per_s: -5,
    };
    let now = now_ms();
    let minute = now - now % 60_000;
    let pt = |t: i64, bytes: i64| SeriesPoint {
        t,
        bytes,
        packets: 1,
        flows: 1,
    };
    let report = |traffic: &[SeriesPoint], top: Option<&str>| {
        s.record_report(
            id,
            IncomingReport {
                version: "0.1.0",
                summary: "{}",
                devices: &[dev(1, &["core", "", "b\u{7}"]), dev(2, &[])],
                links: &[link(1, 2), link(1, 99), link(2, 2)],
                traffic,
                top,
                dashboard_url: Some("https://ono.branch.example"),
                ..Default::default()
            },
            now,
        )
        .unwrap();
    };
    report(
        &[
            pt(minute - 60_000, 100),
            pt(minute, 50),
            // Not a whole minute, in the future, too old: dropped.
            pt(minute - 30_000, 7),
            pt(minute + 60_000, 7),
            pt(minute - 40 * 86_400_000, 7),
        ],
        Some("{\"minutes\":60}"),
    );
    let series = s.collector_series(Some(id), 60).unwrap();
    assert_eq!(series.iter().map(|p| p.bytes).sum::<i64>(), 150);
    // The newest minute sent again replaces the stored one.
    report(&[pt(minute, 80)], None);
    assert_eq!(
        s.collector_series(Some(id), 60)
            .unwrap()
            .iter()
            .map(|p| p.bytes)
            .sum::<i64>(),
        180
    );
    assert!(s.collector_series(Some(other), 60).unwrap().is_empty());
    assert_eq!(s.collector_series(None, 60).unwrap().len(), 2);
    let totals = s.collector_traffic(60).unwrap();
    assert_eq!(totals.len(), 2);
    assert_eq!(
        (totals[0].collector.as_str(), totals[0].bytes),
        ("branch-t", 180)
    );
    assert_eq!(totals[1].bytes, 0);
    // A window counts the minutes it covers, both ends included.
    let bytes_between = |from: i64, to: i64| {
        s.collector_traffic_between(from, to)
            .unwrap()
            .into_iter()
            .find(|t| t.collector_id == id)
            .unwrap()
            .bytes
    };
    assert_eq!(bytes_between(minute, minute), 80);
    assert_eq!(bytes_between(minute - 60_000, minute - 1), 100);
    assert_eq!(bytes_between(minute + 1, now + 60_000), 0);
    // Top lists are kept when a report has none.
    assert_eq!(
        s.collector_top(id).unwrap().unwrap(),
        ("{\"minutes\":60}".to_string(), now)
    );
    assert!(s.collector_top(other).unwrap().is_none());
    // Only the link between two reported, different devices; cleaned.
    let links = s.collector_links(None).unwrap();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0].0, id);
    assert_eq!(
        (links[0].1.confidence.as_str(), links[0].1.bytes_per_s),
        ("low", 0)
    );
    let devs = s.collector_devices(Some(id), "").unwrap();
    assert_eq!(devs[0].device.tags, ["core", "b"]);
    assert_eq!(s.collector_devices(None, "core").unwrap().len(), 1);
    assert_eq!(s.collector_devices(None, "branch-t").unwrap().len(), 2);
    assert_eq!(
        s.collector(id).unwrap().unwrap().dashboard_url.as_deref(),
        Some("https://ono.branch.example")
    );
    // Limits.
    let many: Vec<SeriesPoint> = (0..MAX_REPORT_MINUTES as i64 + 1)
        .map(|i| pt(minute - i * 60_000, 1))
        .collect();
    assert!(
        s.record_report(
            id,
            IncomingReport {
                traffic: &many,
                ..Default::default()
            },
            now
        )
        .is_err()
    );
    let big = "x".repeat(MAX_TOP_BYTES + 1);
    assert!(
        s.record_report(
            id,
            IncomingReport {
                top: Some(&big),
                ..Default::default()
            },
            now
        )
        .is_err()
    );
    // Removing a collector removes its traffic and links.
    s.delete_collector(id).unwrap();
    assert!(s.collector_series(None, 60).unwrap().is_empty());
    assert!(s.collector_links(None).unwrap().is_empty());
}

#[test]
fn snmp_ignores_link_local_and_multicast_addresses() {
    let (_d, s) = open();
    let now = now_ms() as u64;
    let mut rtr = HostObservation::new(ip("10.0.0.1"), ObservationSource::Snmp, now);
    rtr.snmp = Some(SnmpFacts {
        sys_name: Some("edge-rtr".into()),
        kind: DeviceKind::Router,
        addresses: vec![ip("fe80::1"), ip("2001:db8::1"), ip("ff02::1")],
        arp: vec![
            (ip("fe80::20"), mac("00:50:56:00:00:20")),
            (ip("2001:db8::20"), mac("00:50:56:00:00:20")),
            (ip("ff02::fb"), mac("00:50:56:00:00:21")),
            (ip("10.0.0.20"), mac("00:50:56:00:00:20")),
        ],
        ..Default::default()
    });
    s.record_discovery(vec![rtr], None);
    s.flush();
    let stored: Vec<String> = s
        .read(|c| {
            c.prepare("SELECT ip FROM addresses ORDER BY ip")?
                .query_map([], |r| r.get(0))?
                .collect()
        })
        .unwrap();
    assert_eq!(
        stored,
        ["10.0.0.1", "10.0.0.20", "2001:db8::1", "2001:db8::20"]
    );
}

#[test]
fn ipv4_becomes_the_primary_address_of_a_dual_stack_device() {
    let (_d, s) = open();
    let m = "00:50:56:00:00:30";
    // Seen first over IPv6, then over IPv4: IPv4 is the main address.
    s.record_discovery(vec![obs("2001:db8::30", Some(m))], None);
    s.record_discovery(vec![obs("10.0.0.30", Some(m))], None);
    // Seen again over IPv6: IPv4 stays.
    s.record_discovery(vec![obs("2001:db8::31", Some(m))], None);
    s.flush();
    let d = s.devices("", 10, 0, 600_000).unwrap();
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].ip.as_deref(), Some("10.0.0.30"));
    // An IPv6-only device keeps its IPv6 address.
    s.record_discovery(vec![obs("2001:db8::40", Some("00:50:56:00:00:40"))], None);
    s.flush();
    let d = s.devices("00:50:56:00:00:40", 10, 0, 600_000).unwrap();
    assert_eq!(d[0].ip.as_deref(), Some("2001:db8::40"));
}

#[test]
fn placeholder_names_are_treated_as_missing() {
    use crate::ingest::real_name;
    for p in [
        "(none)",
        "(NONE)",
        "null",
        "(null)",
        " localhost ",
        "localhost.localdomain",
        "unknown",
        "-",
        "",
    ] {
        assert_eq!(real_name(Some(p)), None, "{p:?}");
    }
    assert_eq!(
        real_name(Some(" nas1.example.net ")),
        Some("nas1.example.net")
    );
    assert_eq!(real_name(Some("nonetheless")), Some("nonetheless"));
    assert_eq!(real_name(None), None);

    let (_d, s) = open();
    let mut a = switch_obs("10.0.0.2", "(none)", true);
    a.mac = Some(mac("00:11:22:33:44:01"));
    a.hostname = Some("(none)".into());
    let mut b = switch_obs("10.0.0.3", "(none)", true);
    b.mac = Some(mac("00:11:22:33:44:02"));
    s.record_discovery(vec![a, b], None);
    s.flush();
    let devices = s.devices("", 100, 0, 3_600_000).unwrap();
    assert_eq!(
        devices.len(),
        2,
        "a shared placeholder sysName must not merge devices: {devices:?}"
    );
    let mut names: Vec<_> = devices.iter().map(|d| d.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, ["10.0.0.2", "10.0.0.3"]);
}

#[test]
fn migration_clears_stored_placeholder_names() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("t.db");
    let s = Store::open(&path, StoreConfig::default()).unwrap();
    s.record_discovery(vec![obs("10.0.0.9", None)], None);
    s.flush();
    s.close();
    let c = Connection::open(&path).unwrap();
    c.execute_batch(
        "UPDATE devices SET hostname = '(none)', sys_name = 'localhost.localdomain', label = 'null';
         UPDATE addresses SET hostname = '(none)';
         DELETE FROM schema_migrations WHERE version IN (12, 13);",
    )
    .unwrap();
    drop(c);
    let s = Store::open(&path, StoreConfig::default()).unwrap();
    let devices = s.devices("", 100, 0, 3_600_000).unwrap();
    assert_eq!(devices[0].name, "10.0.0.9");
    let detail = s.device(devices[0].id, 3_600_000).unwrap().unwrap();
    assert!(
        detail.addresses.iter().all(|a| a.hostname.is_none()),
        "{:?}",
        detail.addresses
    );
}

#[test]
fn access_point_radio_ports_place_every_client() {
    use crate::ingest::is_wireless_ap_port;
    for yes in [
        "phy0-ap0", "phy1-ap1", "wlan0", "WLAN1", "wlan0-1", "ath0", "wl1", "ra0", "rai0",
    ] {
        assert!(is_wireless_ap_port(yes), "{yes}");
    }
    for no in [
        "phy0-sta0",
        "phy0-mesh0",
        "mesh0",
        "apcli0",
        "lan",
        "eth0",
        "br-lan",
        "rack1",
        "wan",
        "Gi1/0/5",
    ] {
        assert!(!is_wireless_ap_port(no), "{no}");
    }

    let (_d, s) = open();
    let now = now_ms() as u64;
    let mut ap = HostObservation::new(ip("10.0.5.2"), ObservationSource::Snmp, now);
    let entry = |m: String, port: &str| FdbFacts {
        mac: mac(&m),
        port: port.into(),
        vlan: None,
    };
    let mut fdb: Vec<FdbFacts> = (1..=5)
        .map(|i| entry(format!("00:50:56:00:05:{i:02x}"), "phy0-ap0"))
        .collect();
    // The wired uplink sees the rest of the LAN: those hosts are only
    // placed on it at low confidence (nothing else sees them).
    fdb.extend((1..=5).map(|i| entry(format!("00:50:56:00:06:{i:02x}"), "lan")));
    ap.snmp = Some(SnmpFacts {
        sys_name: Some("ap-1".into()),
        kind: DeviceKind::AccessPoint,
        fdb,
        ..Default::default()
    });
    s.record_discovery(vec![ap], None);
    s.flush();
    let t = s.topology(3_600_000, 5).unwrap();
    let ap_id = t.nodes.iter().find(|n| n.label == "ap-1").unwrap().id;
    let radio: Vec<_> = t
        .edges
        .iter()
        .filter(|e| e.kind == "fdb" && e.from == ap_id && e.from_port == "phy0-ap0")
        .collect();
    assert_eq!(radio.len(), 5, "{radio:?}");
    assert!(
        radio
            .iter()
            .all(|e| e.from_port == "phy0-ap0" && e.confidence == "medium")
    );

    // The switch port towards the AP sees one client alone: it stays on
    // the radio.
    let mut sw = HostObservation::new(ip("10.0.5.1"), ObservationSource::Snmp, now);
    sw.snmp = Some(SnmpFacts {
        sys_name: Some("core".into()),
        kind: DeviceKind::Switch,
        fdb: vec![entry("00:50:56:00:05:01".into(), "Gi1/0/9")],
        ..Default::default()
    });
    s.record_discovery(vec![sw], None);
    s.flush();
    let t = s.topology(3_600_000, 5).unwrap();
    assert_eq!(
        t.edges
            .iter()
            .filter(|e| e.kind == "fdb" && e.from == ap_id && e.from_port == "phy0-ap0")
            .count(),
        5
    );
    assert!(t.edges.iter().all(|e| e.from_port != "Gi1/0/9"));
}

#[test]
fn hosts_behind_an_unmanaged_switch_hang_off_its_port() {
    let (_d, s) = open();
    let now = now_ms() as u64;
    let entry = |m: &str, port: &str| FdbFacts {
        mac: mac(m),
        port: port.into(),
        vlan: Some(1),
    };
    // Four servers behind an unmanaged switch on Eth1/5, a NAS alone on
    // Eth1/7, Wi-Fi clients behind Eth1/9 (the AP, no LLDP), the core switch
    // on Eth1/49 (LLDP).
    let servers = [
        "00:50:56:00:07:01",
        "00:50:56:00:07:02",
        "00:50:56:00:07:03",
        "00:50:56:00:07:04",
    ];
    let (nas, phone, tablet, laptop) = (
        "00:50:56:00:07:10",
        "00:50:56:00:07:21",
        "00:50:56:00:07:22",
        "00:50:56:00:07:23",
    );
    let mut fdb: Vec<FdbFacts> = servers.iter().map(|m| entry(m, "Eth1/5")).collect();
    fdb.push(entry(nas, "Eth1/7"));
    fdb.extend([phone, tablet, laptop].iter().map(|m| entry(m, "Eth1/9")));
    fdb.extend((1..=5).map(|i| entry(&format!("00:50:56:00:08:{i:02x}"), "Eth1/49")));
    let mut sw = HostObservation::new(ip("10.0.7.2"), ObservationSource::Snmp, now);
    sw.snmp = Some(SnmpFacts {
        sys_name: Some("CORE2".into()),
        kind: DeviceKind::Switch,
        neighbors: vec![NeighborFacts {
            protocol: NeighborProtocol::Lldp,
            local_port: "Eth1/49".into(),
            remote_name: Some("core".into()),
            remote_chassis_mac: Some(mac("00:00:0c:00:07:99")),
            remote_port: Some("Eth1/1".into()),
            remote_mgmt_ip: None,
            remote_descr: None,
            remote_kind: DeviceKind::Switch,
        }],
        fdb,
        ..Default::default()
    });
    // An access point whose wired port sees everyone (more hosts than the
    // unmanaged switch's port), with no bridge table for its radio.
    let mut ap = HostObservation::new(ip("10.0.7.3"), ObservationSource::Snmp, now);
    let mut ap_fdb: Vec<FdbFacts> = servers.iter().map(|m| entry(m, "lan")).collect();
    ap_fdb.extend(
        [nas, "00:50:56:00:07:30", "00:50:56:00:07:31"]
            .iter()
            .map(|m| entry(m, "lan")),
    );
    ap.snmp = Some(SnmpFacts {
        sys_name: Some("ap-1".into()),
        kind: DeviceKind::AccessPoint,
        fdb: ap_fdb,
        ..Default::default()
    });
    s.record_discovery(
        vec![
            sw,
            ap,
            obs("10.0.7.21", Some(phone)),
            obs("10.0.7.1", Some("00:50:56:00:07:01")),
        ],
        None,
    );
    // The AP exports the phone's internet traffic.
    s.submit_packet(
        SystemTime::now(),
        packet_from("10.0.7.3:9995", [10, 0, 7, 21], [8, 8, 8, 8], 10_000),
    );
    s.flush();

    let t = s.topology(3_600_000, 5).unwrap();
    let node = |name: &str| {
        t.nodes
            .iter()
            .find(|n| n.label == name)
            .unwrap_or_else(|| panic!("{name}"))
            .id
    };
    let by_mac = |m: &str| {
        let d = s.devices(m, 10, 0, 3_600_000).unwrap();
        assert_eq!(d.len(), 1, "{m}: {d:?}");
        d[0].id
    };
    let (nexus, ap) = (node("CORE2"), node("ap-1"));
    let line = |host: i64| {
        let l: Vec<_> = t
            .edges
            .iter()
            .filter(|e| e.to == host && e.kind != "flow")
            .collect();
        assert_eq!(l.len(), 1, "one line to {host}: {l:?}");
        (
            l[0].from,
            l[0].from_port.clone(),
            l[0].kind.clone(),
            l[0].confidence.clone(),
        )
    };
    for m in servers {
        assert_eq!(
            line(by_mac(m)),
            (nexus, "Eth1/5".into(), "fdb".into(), "low".into()),
            "{m}: the unmanaged switch's port, not the AP's wired port"
        );
    }
    assert_eq!(
        line(by_mac(nas)),
        (nexus, "Eth1/7".into(), "fdb".into(), "medium".into())
    );
    // Behind the AP's port on the switch, but the AP's export places it.
    assert_eq!(line(by_mac(phone)).0, ap);
    assert_eq!(line(by_mac(phone)).2, "exporter");
    assert_eq!(
        line(by_mac(tablet)),
        (nexus, "Eth1/9".into(), "fdb".into(), "low".into())
    );
    // Seen only on the AP's wired port.
    assert_eq!(
        line(by_mac("00:50:56:00:07:30")),
        (ap, "lan".into(), "fdb".into(), "low".into())
    );
}

#[test]
fn a_port_that_sees_a_switch_is_an_uplink_not_an_unmanaged_switch() {
    let (_d, s) = open();
    let now = now_ms() as u64;
    let entry = |m: &str, port: &str| FdbFacts {
        mac: mac(m),
        port: port.into(),
        vlan: None,
    };
    let core = "00:00:0c:00:09:99";
    let (client, wired) = ("00:50:56:00:09:21", "00:50:56:00:09:30");
    // A switch known by its own MAC (it answers SNMP on 10.0.9.1).
    let mut sw = HostObservation::new(ip("10.0.9.1"), ObservationSource::Snmp, now);
    sw.mac = Some(mac(core));
    sw.snmp = Some(SnmpFacts {
        sys_name: Some("core1".into()),
        kind: DeviceKind::Switch,
        ..Default::default()
    });
    s.record_discovery(vec![sw], None);
    // The AP reports its CDP neighbour on the bridge (br-lan), and its bridge
    // table per member port: the wired port sees the switch and the LAN.
    let mut ap = HostObservation::new(ip("10.0.9.2"), ObservationSource::Snmp, now);
    let mut fdb = vec![
        entry(client, "phy0-ap0"),
        entry(core, "lan"),
        entry(wired, "lan"),
    ];
    fdb.extend((1..=4).map(|i| entry(&format!("00:50:56:00:09:4{i}"), "lan")));
    ap.snmp = Some(SnmpFacts {
        sys_name: Some("Downstairs-AP".into()),
        kind: DeviceKind::AccessPoint,
        neighbors: vec![NeighborFacts {
            protocol: NeighborProtocol::Cdp,
            local_port: "br-lan".into(),
            remote_name: Some("core1".into()),
            remote_chassis_mac: None,
            remote_port: Some("Ethernet1/19".into()),
            remote_mgmt_ip: Some(ip("10.0.9.1")),
            remote_descr: None,
            remote_kind: DeviceKind::Switch,
        }],
        fdb,
        ..Default::default()
    });
    s.record_discovery(vec![ap], None);
    s.flush();

    let t = s.topology(3_600_000, 5).unwrap();
    let ap_id = t
        .nodes
        .iter()
        .find(|n| n.label == "Downstairs-AP")
        .unwrap()
        .id;
    let from_ap: Vec<_> = t
        .edges
        .iter()
        .filter(|e| e.kind == "fdb" && e.from == ap_id)
        .collect();
    // Only the Wi-Fi client hangs off the AP; nothing off its wired port.
    assert_eq!(from_ap.len(), 1, "{from_ap:?}");
    assert_eq!(from_ap[0].from_port, "phy0-ap0");
    assert!(
        t.edges.iter().any(|e| e.kind == "cdp" && e.from == ap_id),
        "the CDP uplink is drawn"
    );
}

#[test]
fn a_radio_found_by_its_interface_type_places_every_client() {
    let (_d, s) = open();
    let now = now_ms() as u64;
    let entry = |m: String, port: &str| FdbFacts {
        mac: mac(&m),
        port: port.into(),
        vlan: None,
    };
    // A MikroTik with renamed RouterOS 7 wifi interfaces (ifType ieee80211)
    // and five cameras on one of them.
    let mut fdb: Vec<FdbFacts> = (1..=5)
        .map(|i| entry(format!("00:50:56:00:0b:{i:02x}"), "nwirelessc5g"))
        .collect();
    fdb.push(entry("00:50:56:00:0b:20".into(), "nwirelessc2g"));
    let mut mt = HostObservation::new(ip("10.0.11.2"), ObservationSource::Snmp, now);
    mt.snmp = Some(SnmpFacts {
        sys_name: Some("camera-ap".into()),
        kind: DeviceKind::Switch,
        fdb,
        radio_ports: vec!["nwirelessc5g".into(), "nwirelessc2g".into()],
        ..Default::default()
    });
    s.record_discovery(vec![mt], None);
    s.flush();
    let t = s.topology(3_600_000, 5).unwrap();
    let id = t.nodes.iter().find(|n| n.label == "camera-ap").unwrap().id;
    let on = |port: &str| {
        t.edges
            .iter()
            .filter(|e| {
                e.kind == "fdb" && e.from == id && e.from_port == port && e.confidence == "medium"
            })
            .count()
    };
    assert_eq!(on("nwirelessc5g"), 5);
    assert_eq!(on("nwirelessc2g"), 1);
}

#[test]
fn a_neighbours_advertised_router_capability_does_not_reclassify_an_snmp_device() {
    let (_d, s) = open();
    let now = now_ms() as u64;
    let switch = || {
        let mut sw = HostObservation::new(ip("10.0.10.1"), ObservationSource::Snmp, now);
        sw.snmp = Some(SnmpFacts {
            sys_name: Some("core1".into()),
            kind: DeviceKind::Switch,
            neighbors: vec![NeighborFacts {
                protocol: NeighborProtocol::Cdp,
                local_port: "Ethernet1/19".into(),
                remote_name: Some("Downstairs-ap".into()),
                remote_chassis_mac: None,
                remote_port: Some("br-lan".into()),
                remote_mgmt_ip: Some(ip("10.0.10.2")),
                remote_descr: Some("Linux".into()),
                // OpenWrt forwards IP, so lldpd advertises Router.
                remote_kind: DeviceKind::Router,
            }],
            ..Default::default()
        });
        sw
    };
    let ap = || {
        let mut ap = HostObservation::new(ip("10.0.10.2"), ObservationSource::Snmp, now);
        ap.snmp = Some(SnmpFacts {
            sys_name: Some("Downstairs-AP".into()),
            kind: DeviceKind::AccessPoint,
            ..Default::default()
        });
        ap
    };
    let kind = |s: &Store| {
        let t = s.topology(3_600_000, 5).unwrap();
        let n: Vec<_> = t.nodes.iter().filter(|n| n.label != "core1").collect();
        assert_eq!(n.len(), 1, "{n:?}");
        n[0].kind.clone()
    };
    // Seen first only as a neighbour: the advertised capability is all
    // there is.
    s.record_discovery(vec![switch()], None);
    s.flush();
    assert_eq!(kind(&s), "router");
    // Its own SNMP answer wins, and the switch's next poll keeps it.
    s.record_discovery(vec![ap()], None);
    s.flush();
    assert_eq!(kind(&s), "access_point");
    s.record_discovery(vec![switch()], None);
    s.flush();
    assert_eq!(kind(&s), "access_point");
}

fn named(addr: &str, m: &str, hostname: Option<&str>) -> HostObservation {
    let mut o = obs(addr, Some(m));
    o.hostname = hostname.map(Into::into);
    o
}

#[test]
fn a_phone_with_randomized_macs_is_one_device() {
    let (_d, s) = open();
    // First seen on one network with one random MAC; the user names it.
    s.record_discovery(
        vec![named(
            "10.0.12.50",
            "02:00:00:00:12:01",
            Some("sam-s25.lan"),
        )],
        None,
    );
    s.flush();
    let first = s.devices("", 100, 0, 3_600_000).unwrap()[0].id;
    assert!(
        s.update_device(first, Some("Sam's phone"), None, None)
            .unwrap()
    );
    // The same phone with another random MAC, on another address (another
    // SSID), then a third MAC on that address before DNS knows the name.
    s.record_discovery(
        vec![named(
            "10.0.12.51",
            "06:00:00:00:12:02",
            Some("Sam-S25.lan"),
        )],
        None,
    );
    s.flush();
    s.record_discovery(vec![named("10.0.12.51", "0a:00:00:00:12:03", None)], None);
    s.flush();

    let devices = s.devices("", 100, 0, 3_600_000).unwrap();
    assert_eq!(devices.len(), 1, "{devices:?}");
    assert_eq!(devices[0].id, first, "the oldest device is kept");
    assert_eq!(devices[0].label.as_deref(), Some("Sam's phone"));
    let detail = s.device(first, 3_600_000).unwrap().unwrap();
    let mut ips: Vec<_> = detail.addresses.iter().map(|a| a.ip.as_str()).collect();
    ips.sort_unstable();
    assert_eq!(ips, ["10.0.12.50", "10.0.12.51"]);
    assert_eq!(detail.macs.len(), 3, "{:?}", detail.macs);
    // No "new device" for a phone that only changed its MAC.
    let (events, _) = s.events_after(0, 100).unwrap();
    assert!(events.iter().all(|e| e.kind != "new_device"), "{events:?}");
}

#[test]
fn factory_macs_and_different_phones_stay_apart() {
    let (_d, s) = open();
    s.record_discovery(
        vec![
            // Two phones with random MACs and their own names.
            named("10.0.13.10", "02:00:00:00:13:10", Some("phone-a.lan")),
            named("10.0.13.11", "02:00:00:00:13:11", Some("phone-b.lan")),
            // A laptop with a factory MAC.
            named("10.0.13.20", "00:11:22:00:13:20", Some("laptop.lan")),
        ],
        None,
    );
    s.flush();
    // The laptop's address goes to another device with a factory MAC: a
    // different device.
    s.record_discovery(vec![named("10.0.13.20", "00:11:22:00:13:21", None)], None);
    s.flush();
    assert_eq!(s.devices("", 100, 0, 3_600_000).unwrap().len(), 4);
}

#[test]
fn a_hosts_own_line_carries_all_of_its_traffic() {
    let (_d, s) = open_clear_of_the_minute_end();
    let now = now_ms() as u64;
    let mut fw = HostObservation::new(ip("10.0.11.1"), ObservationSource::Snmp, now);
    fw.snmp = Some(SnmpFacts {
        sys_name: Some("fw".into()),
        kind: DeviceKind::Firewall,
        arp: vec![(ip("10.0.11.21"), mac("00:50:56:00:11:21"))],
        ..Default::default()
    });
    let mut sw = HostObservation::new(ip("10.0.11.2"), ObservationSource::Snmp, now);
    sw.snmp = Some(SnmpFacts {
        sys_name: Some("sw".into()),
        kind: DeviceKind::Switch,
        fdb: vec![FdbFacts {
            mac: mac("00:50:56:00:11:22"),
            port: "Gi1/0/5".into(),
            vlan: None,
        }],
        ..Default::default()
    });
    s.record_discovery(
        vec![
            fw,
            sw,
            obs("10.0.11.21", Some("00:50:56:00:11:21")),
            obs("10.0.11.22", Some("00:50:56:00:11:22")),
        ],
        None,
    );
    // The host on the firewall's ARP line talks to the outside and to the
    // host on the switch port, which talks to the outside too; none of it
    // is traffic with the firewall or the switch themselves.
    s.submit_packet(
        SystemTime::now(),
        packet([10, 0, 11, 21], [8, 8, 8, 8], 60_000),
    );
    s.submit_packet(
        SystemTime::now(),
        packet([10, 0, 11, 21], [10, 0, 11, 22], 30_000),
    );
    s.submit_packet(
        SystemTime::now(),
        packet([10, 0, 11, 22], [1, 1, 1, 1], 12_000),
    );
    s.flush();

    let t = s.topology_via(3_600_000, 1, &["10.0.11.1".into()]).unwrap();
    let id = |ip: &str| {
        t.nodes
            .iter()
            .find(|n| n.ip.as_deref() == Some(ip))
            .unwrap()
            .id
    };
    let line = |host: &str| {
        let host = id(host);
        let lines: Vec<_> = t
            .edges
            .iter()
            .filter(|e| e.to == host && e.kind != "flow")
            .collect();
        assert_eq!(lines.len(), 1, "{lines:?}");
        (lines[0].kind.clone(), lines[0].bytes_per_s)
    };
    // Over one minute: 90 kB and 42 kB.
    assert_eq!(line("10.0.11.21"), ("arp".to_string(), 1_500));
    assert_eq!(line("10.0.11.22"), ("fdb".to_string(), 700));
}

#[test]
fn a_switch_that_exports_flows_places_no_hosts() {
    let (_d, s) = open_clear_of_the_minute_end();
    let now = now_ms() as u64;
    // The NAS is a VM: its host's port on the core switch sees the host and
    // its VMs (a shared port). A 10G switch on the way to the firewall
    // exports NetFlow and sees the NAS's outside traffic.
    let entry = |m: String| FdbFacts {
        mac: mac(&m),
        port: "Ethernet1/29".into(),
        vlan: Some(1),
    };
    let mut core = HostObservation::new(ip("10.0.14.3"), ObservationSource::Snmp, now);
    core.snmp = Some(SnmpFacts {
        sys_name: Some("core".into()),
        kind: DeviceKind::Switch,
        fdb: (0x70..0x75)
            .map(|i| entry(format!("bc:24:11:00:14:{i:02x}")))
            .collect(),
        ..Default::default()
    });
    let mut ten_g = HostObservation::new(ip("10.0.14.2"), ObservationSource::Snmp, now);
    ten_g.snmp = Some(SnmpFacts {
        sys_name: Some("agg-switch".into()),
        kind: DeviceKind::Switch,
        ..Default::default()
    });
    s.record_discovery(
        vec![
            obs("10.0.14.1", Some("00:50:56:00:14:01")),
            core,
            ten_g,
            obs("10.0.14.70", Some("bc:24:11:00:14:70")),
        ],
        None,
    );
    s.submit_packet(
        SystemTime::now(),
        packet_from("10.0.14.2:2055", [10, 0, 14, 70], [8, 8, 8, 8], 600_000),
    );
    s.flush();

    let t = s.topology_via(3_600_000, 1, &["10.0.14.1".into()]).unwrap();
    let id = |ip: &str| {
        t.nodes
            .iter()
            .find(|n| n.ip.as_deref() == Some(ip))
            .unwrap()
            .id
    };
    let nas = id("10.0.14.70");
    let lines: Vec<_> = t
        .edges
        .iter()
        .filter(|e| e.to == nas && e.kind != "flow")
        .collect();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(
        (
            lines[0].from,
            lines[0].from_port.as_str(),
            lines[0].kind.as_str()
        ),
        (id("10.0.14.3"), "Ethernet1/29", "fdb")
    );
}

#[test]
fn virtual_machines_hang_off_their_host() {
    let (_d, s) = open_clear_of_the_minute_end();
    let now = now_ms() as u64;
    let hypervisor = "0c:c4:7a:00:bd:c8";
    let vms = [
        "bc:24:11:94:7d:e5",
        "bc:24:11:04:82:d7",
        "bc:24:11:67:9a:bf",
        "bc:24:11:9c:87:d6",
    ];
    // The switch port of a Proxmox host sees the host's NIC and its VMs.
    let mut sw = HostObservation::new(ip("10.0.15.2"), ObservationSource::Snmp, now);
    sw.snmp = Some(SnmpFacts {
        sys_name: Some("CORE2".into()),
        kind: DeviceKind::Switch,
        fdb: std::iter::once(hypervisor)
            .chain(vms)
            .map(|m| FdbFacts {
                mac: mac(m),
                port: "Ethernet1/29".into(),
                vlan: Some(1),
            })
            .collect(),
        ..Default::default()
    });
    s.record_discovery(
        vec![
            obs("10.0.15.1", Some("00:00:0c:00:15:01")),
            sw,
            obs("10.0.15.10", Some(hypervisor)),
            obs("10.0.15.70", Some(vms[0])),
        ],
        None,
    );
    s.submit_packet(
        SystemTime::now(),
        packet([10, 0, 15, 70], [8, 8, 8, 8], 120_000),
    );
    s.flush();

    let t = s.topology_via(3_600_000, 1, &["10.0.15.1".into()]).unwrap();
    let id = |ip: &str| {
        t.nodes
            .iter()
            .find(|n| n.ip.as_deref() == Some(ip))
            .unwrap()
            .id
    };
    let (switch, host, nas) = (id("10.0.15.2"), id("10.0.15.10"), id("10.0.15.70"));
    let line = |to: i64| {
        let lines: Vec<_> = t
            .edges
            .iter()
            .filter(|e| e.to == to && e.kind != "flow")
            .collect();
        assert_eq!(lines.len(), 1, "{lines:?}");
        lines[0].clone()
    };
    let h = line(host);
    assert_eq!(
        (
            h.from,
            h.from_port.as_str(),
            h.kind.as_str(),
            h.confidence.as_str()
        ),
        (switch, "Ethernet1/29", "fdb", "medium"),
        "the host is on the port"
    );
    assert_eq!(
        h.bytes_per_s, 2_000,
        "the host's line carries its VMs' traffic"
    );
    let v = line(nas);
    assert_eq!(
        (v.from, v.kind.as_str(), v.confidence.as_str()),
        (host, "vm", "medium"),
        "the VM is on its host"
    );
    assert_eq!(v.bytes_per_s, 2_000, "its line carries its traffic");
    let on_host = t
        .edges
        .iter()
        .filter(|e| e.kind == "vm" && e.from == host)
        .count();
    assert_eq!(on_host, 4);
    assert!(
        t.edges
            .iter()
            .all(|e| !(e.from == switch && e.kind == "fdb" && e.to != host)),
        "no VM on the switch port"
    );
}

#[test]
fn links_between_switches_carry_their_ports_measured_rate() {
    let (_d, s) = open();
    let now = now_ms() as u64;
    // core1's Ethernet1/49 goes to CORE2 (CDP); its other port to a
    // switch whose counters were never polled.
    let mut n1 = HostObservation::new(ip("10.0.16.1"), ObservationSource::Snmp, now);
    n1.snmp = Some(SnmpFacts {
        sys_name: Some("core1".into()),
        kind: DeviceKind::Switch,
        neighbors: vec![
            NeighborFacts {
                protocol: NeighborProtocol::Cdp,
                local_port: "Ethernet1/49".into(),
                remote_name: Some("CORE2".into()),
                remote_chassis_mac: None,
                remote_port: Some("Ethernet1/49".into()),
                remote_mgmt_ip: Some(ip("10.0.16.2")),
                remote_descr: None,
                remote_kind: DeviceKind::Switch,
            },
            NeighborFacts {
                protocol: NeighborProtocol::Lldp,
                local_port: "Ethernet1/1".into(),
                remote_name: Some("media-switch".into()),
                remote_chassis_mac: None,
                remote_port: Some("port 8".into()),
                remote_mgmt_ip: Some(ip("10.0.16.3")),
                remote_descr: None,
                remote_kind: DeviceKind::Switch,
            },
        ],
        ..Default::default()
    });
    s.record_discovery(vec![n1], None);
    s.flush();
    let id = |t: &Topology, label: &str| t.nodes.iter().find(|n| n.label == label).unwrap().id;
    let t = s.topology(3_600_000, 5).unwrap();
    let core1 = id(&t, "core1");
    let sample = |in_octets: u64, out_octets: u64| InterfaceFacts {
        index: 49,
        name: "Ethernet1/49".into(),
        descr: "Ethernet1/49".into(),
        speed_bps: Some(10_000_000_000),
        oper_up: Some(true),
        in_octets: Some(in_octets),
        out_octets: Some(out_octets),
        ..Default::default()
    };
    s.record_interfaces(core1, vec![sample(0, 0)]);
    s.flush();
    let c = Connection::open(s.path()).unwrap();
    c.execute("UPDATE interfaces SET updated_ms = updated_ms - 10000", [])
        .unwrap();
    drop(c);
    // 10 s later: 3 MB in and 1 MB out, 400 kB/s across the link.
    s.record_interfaces(core1, vec![sample(3_000_000, 1_000_000)]);
    s.flush();

    let t = s.topology(3_600_000, 5).unwrap();
    let edge = |to: &str| {
        let to = id(&t, to);
        t.edges
            .iter()
            .find(|e| e.from == core1 && e.to == to)
            .unwrap()
            .bytes_per_s
    };
    // The line shows the rate the counters gave (bits in plus out, as
    // bytes); the elapsed time is 10 s plus however long the write took.
    let stored: i64 = Connection::open(s.path())
        .unwrap()
        .query_row(
            "SELECT in_bps + out_bps FROM interfaces WHERE device_id = ?1",
            [core1],
            |r| r.get(0),
        )
        .unwrap();
    let measured = edge("CORE2");
    assert_eq!(measured, stored / 8);
    assert!((300_000..=400_000).contains(&measured), "{measured}");
    // No counters for the other port: it keeps the traffic between the two.
    assert_eq!(edge("media-switch"), 0);
}

#[test]
fn a_nameless_neighbour_is_not_a_new_device_every_poll() {
    let (_d, s) = open();
    let nexus = |now: u64| {
        let mut sw = HostObservation::new(ip("10.0.17.2"), ObservationSource::Snmp, now);
        let nameless = |port: &str| NeighborFacts {
            protocol: NeighborProtocol::Lldp,
            local_port: port.into(),
            remote_name: Some("null".into()),
            remote_chassis_mac: None,
            remote_port: Some("0c:42:a1:00:b5:2a".into()),
            remote_mgmt_ip: None,
            remote_descr: Some("null".into()),
            remote_kind: DeviceKind::Unknown,
        };
        sw.snmp = Some(SnmpFacts {
            sys_name: Some("CORE2".into()),
            kind: DeviceKind::Switch,
            neighbors: vec![
                // The AP's lldpd: listed by LLDP with nothing to know it by,
                // and by CDP with its name and address.
                nameless("Ethernet1/45"),
                NeighborFacts {
                    protocol: NeighborProtocol::Cdp,
                    local_port: "Ethernet1/45".into(),
                    remote_name: Some("Upstairs-ap".into()),
                    remote_chassis_mac: None,
                    remote_port: Some("br-lan".into()),
                    remote_mgmt_ip: Some(ip("10.0.17.101")),
                    remote_descr: Some("Linux".into()),
                    remote_kind: DeviceKind::AccessPoint,
                },
                // Something with no CDP at all on another port.
                nameless("Ethernet1/7"),
            ],
            ..Default::default()
        });
        sw
    };
    s.record_discovery(vec![nexus(now_ms() as u64)], None);
    s.flush();
    // Copies the old code left on Ethernet1/45, one per earlier poll.
    let switch = s
        .devices("CORE2", 10, 0, 3_600_000)
        .unwrap()
        .iter()
        .find(|d| d.name == "CORE2")
        .unwrap()
        .id;
    {
        let c = Connection::open(s.path()).unwrap();
        let old = now_ms() - 3_600_000;
        for _ in 0..2 {
            c.execute(
                "INSERT INTO devices(sys_descr, first_seen, last_seen) VALUES ('null', ?1, ?1)",
                [old],
            )
            .unwrap();
            let id = c.last_insert_rowid();
            c.execute(
                "INSERT INTO links(a_device, a_port, b_device, b_port, kind, confidence, first_seen, last_seen)
                 VALUES (?1, 'Ethernet1/45', ?2, '0c:42:a1:00:b5:2a', 'lldp', 'high', ?3, ?3)",
                rusqlite::params![switch, id, old],
            )
            .unwrap();
        }
    }
    for _ in 0..3 {
        s.record_discovery(vec![nexus(now_ms() as u64)], None);
        s.flush();
    }

    let t = s.topology(3_600_000, 5).unwrap();
    let labels: Vec<&str> = t.nodes.iter().map(|n| n.label.as_str()).collect();
    // CORE2, the AP, and one device for the nameless neighbour on 1/7.
    assert_eq!(t.nodes.len(), 3, "{labels:?}");
    assert!(labels.contains(&"Upstairs-ap"), "{labels:?}");
    let on = |port: &str| {
        t.edges
            .iter()
            .filter(|e| e.from == switch && e.from_port == port)
            .count()
    };
    assert_eq!(on("Ethernet1/45"), 1, "only the CDP line to the AP");
    assert_eq!(on("Ethernet1/7"), 1);
}

#[test]
fn an_imported_address_nobody_has_seen_needs_a_mac_or_name() {
    let (_d, s) = open();
    s.record_discovery(vec![obs("10.0.19.1", Some("00:11:22:00:19:01"))], None);
    s.flush();
    let row = |a: &str, mac: Option<&str>, hostname: Option<&str>| ImportRow {
        ip: ip(a),
        label: Some(format!("row {a}")),
        kind: Some("server".into()),
        site: None,
        tags: None,
        notes: None,
        monitored: None,
        mac: mac.map(self::mac),
        hostname: hostname.map(Into::into),
    };
    let res = s
        .import_devices(&[
            // Known address: updated.
            row("10.0.19.1", None, None),
            // An address plan's unused entry: skipped.
            row("10.0.19.2", None, None),
            // New address, MAC of a known device: that device gets it.
            row("10.0.19.3", Some("00:11:22:00:19:01"), None),
            // New address with a MAC or a name: a new device.
            row("10.0.19.4", Some("00:11:22:00:19:04"), None),
            row("10.0.19.5", None, Some("nas.example.net")),
        ])
        .unwrap();
    assert_eq!(
        res,
        ImportResult {
            created: 2,
            updated: 2,
            skipped: 1
        }
    );
    let devs = s.devices("", 10, 0, 3_600_000).unwrap();
    assert_eq!(devs.len(), 3, "{devs:?}");
    assert!(devs.iter().all(|d| d.ip.as_deref() != Some("10.0.19.2")));
    let known = devs
        .iter()
        .find(|d| d.mac.as_deref() == Some("00:11:22:00:19:01"))
        .unwrap();
    let detail = s.device(known.id, 3_600_000).unwrap().unwrap();
    let ips: Vec<_> = detail.addresses.iter().map(|a| a.ip.as_str()).collect();
    assert!(ips.contains(&"10.0.19.3"), "{ips:?}");
    let named = devs
        .iter()
        .find(|d| d.ip.as_deref() == Some("10.0.19.5"))
        .unwrap();
    assert_eq!(named.hostname.as_deref(), Some("nas.example.net"));
}

#[test]
fn removed_devices_are_discovered_afresh() {
    let (_d, s) = open();
    let mut named = obs("10.0.20.5", Some("00:11:22:00:20:05"));
    named.hostname = Some("old-name.example.net".into());
    s.record_discovery(
        vec![named, obs("10.0.20.6", Some("00:11:22:00:20:06"))],
        None,
    );
    s.flush();
    let ids: Vec<i64> = s
        .devices("", 10, 0, 3_600_000)
        .unwrap()
        .iter()
        .map(|d| d.id)
        .collect();
    assert_eq!(ids.len(), 2);
    assert_eq!(s.delete_devices(&ids).unwrap(), 2);
    assert!(s.devices("", 10, 0, 3_600_000).unwrap().is_empty());
    assert_eq!(s.delete_devices(&ids).unwrap(), 0, "already gone");
    // Still on the network: found again as a new device, without the old
    // address's name.
    s.record_discovery(vec![obs("10.0.20.5", Some("00:11:22:00:20:05"))], None);
    s.flush();
    let devs = s.devices("", 10, 0, 3_600_000).unwrap();
    assert_eq!(devs.len(), 1);
    assert_eq!(devs[0].hostname, None);
    let detail = s.device(devs[0].id, 3_600_000).unwrap().unwrap();
    assert!(
        detail.addresses.iter().all(|a| a.hostname.is_none()),
        "{:?}",
        detail.addresses
    );
}

#[test]
fn a_hosts_lldp_and_cdp_entries_are_one_named_server() {
    let (_d, s) = open();
    // pve1 is known by its address (no reverse DNS name).
    s.record_discovery(vec![obs("10.0.18.96", Some("0c:c4:7a:00:18:96"))], None);
    s.flush();
    let cdp = || NeighborFacts {
        protocol: NeighborProtocol::Cdp,
        local_port: "Ethernet1/9".into(),
        remote_name: Some("pve1.example.net".into()),
        remote_chassis_mac: None,
        remote_port: Some("enp1s0f0".into()),
        remote_mgmt_ip: None,
        remote_descr: Some("Linux".into()),
        // vmbr0: lldpd advertises Bridge.
        remote_kind: DeviceKind::Switch,
    };
    let lldp = || NeighborFacts {
        protocol: NeighborProtocol::Lldp,
        local_port: "Ethernet1/9".into(),
        remote_name: Some("null".into()),
        remote_chassis_mac: None,
        remote_port: Some("enp1s0f0".into()),
        remote_mgmt_ip: Some(ip("10.0.18.96")),
        remote_descr: Some("null".into()),
        remote_kind: DeviceKind::Switch,
    };
    let nexus = |neighbors: Vec<NeighborFacts>| {
        let mut sw =
            HostObservation::new(ip("10.0.18.2"), ObservationSource::Snmp, now_ms() as u64);
        sw.snmp = Some(SnmpFacts {
            sys_name: Some("CORE2".into()),
            kind: DeviceKind::Switch,
            neighbors,
            ..Default::default()
        });
        sw
    };
    // An earlier poll saw only the CDP entry: a device from the name alone.
    s.record_discovery(vec![nexus(vec![cdp()])], None);
    s.flush();
    assert_eq!(s.topology(3_600_000, 5).unwrap().nodes.len(), 3);
    // Now both: one cable, one device.
    s.record_discovery(vec![nexus(vec![lldp(), cdp()])], None);
    s.flush();

    let t = s.topology(3_600_000, 5).unwrap();
    let names: Vec<_> = t
        .nodes
        .iter()
        .map(|n| (n.label.as_str(), n.kind.as_str(), n.ip.as_deref()))
        .collect();
    assert_eq!(t.nodes.len(), 2, "{names:?}");
    let pve1 = t.nodes.iter().find(|n| n.label != "CORE2").unwrap();
    assert_eq!(pve1.label, "pve1.example.net");
    assert_eq!(pve1.kind, "server", "a Linux bridge is not a switch");
    assert_eq!(pve1.ip.as_deref(), Some("10.0.18.96"));
    let lines: Vec<_> = t
        .edges
        .iter()
        .filter(|e| e.to == pve1.id || e.from == pve1.id)
        .collect();
    assert_eq!(lines.len(), 1, "LLDP and CDP are one line: {lines:?}");
}

fn device_with_mac(s: &Store, m: &str) -> Option<i64> {
    use rusqlite::OptionalExtension;
    s.read(|c| {
        c.query_row("SELECT device_id FROM macs WHERE mac = ?1", [m], |r| {
            r.get(0)
        })
        .optional()
    })
    .unwrap()
}

fn vm_links(s: &Store, guest: i64) -> Vec<(i64, String, String, String, String)> {
    s.read(|c| {
        let mut q = c.prepare(
            "SELECT a_device, a_port, b_port, kind, confidence FROM links
             WHERE b_device = ?1 AND kind IN ('vm', 'fdb') ORDER BY a_port",
        )?;
        let rows = q
            .query_map([guest], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    })
    .unwrap()
}

fn proxmox_host(guests: Vec<ono_core::inventory::Guest>) -> ono_core::inventory::HypervisorHost {
    use ono_core::inventory::{HostBridge, HypervisorHost};
    HypervisorHost {
        platform: "proxmox".into(),
        cluster: Some("lab".into()),
        name: "pve-a".into(),
        addresses: vec![ip("10.0.16.10")],
        macs: vec![mac("0c:c4:7a:00:16:01"), mac("0c:c4:7a:00:16:02")],
        bridges: vec![
            HostBridge {
                name: "vmbr0".into(),
                ports: vec!["enp59s0".into()],
                addresses: vec![ip("10.0.16.10")],
                vlan_aware: true,
            },
            HostBridge {
                name: "vmbr9".into(),
                ports: vec![],
                addresses: vec![],
                vlan_aware: false,
            },
        ],
        guests,
        observed_ms: now_ms() as u64,
    }
}

fn guest(
    id: u32,
    kind: ono_core::inventory::GuestType,
    name: &str,
    running: bool,
    nic: (&str, &str, Option<u16>, Option<&str>),
) -> ono_core::inventory::Guest {
    ono_core::inventory::Guest {
        id,
        guest_type: kind,
        name: Some(name.into()),
        running,
        nics: vec![ono_core::inventory::GuestNic {
            name: "net0".into(),
            mac: mac(nic.0),
            bridge: Some(nic.1.into()),
            vlan: nic.2,
            addresses: nic.3.map(ip).into_iter().collect(),
        }],
    }
}

#[test]
fn proxmox_guests_hang_off_their_host_and_bridge() {
    use ono_core::inventory::GuestType;
    let (_d, s) = open();
    // Discovery found the host twice (one device per NIC) and the VM.
    s.record_discovery(
        vec![
            obs("10.0.16.10", Some("0c:c4:7a:00:16:01")),
            obs("10.0.16.97", Some("0c:c4:7a:00:16:02")),
            obs("10.0.16.70", Some("bc:24:11:00:16:70")),
        ],
        None,
    );
    s.flush();
    let before = s.devices("", 10_000, 0, 3_600_000).unwrap().len();
    s.record_hypervisors(vec![proxmox_host(vec![
        guest(
            101,
            GuestType::Vm,
            "web",
            true,
            ("bc:24:11:00:16:70", "vmbr0", Some(20), Some("10.0.16.70")),
        ),
        guest(
            200,
            GuestType::Container,
            "pihole",
            true,
            ("bc:24:11:00:16:53", "vmbr9", None, Some("10.0.16.53")),
        ),
        guest(
            300,
            GuestType::Vm,
            "old",
            false,
            ("bc:24:11:00:16:99", "vmbr0", None, None),
        ),
    ])]);
    s.flush();

    let host = device_with_mac(&s, "0c:c4:7a:00:16:01").unwrap();
    assert_eq!(
        device_with_mac(&s, "0c:c4:7a:00:16:02"),
        Some(host),
        "the host's NICs are one device"
    );
    let vm = device_with_mac(&s, "bc:24:11:00:16:70").unwrap();
    let ct = device_with_mac(&s, "bc:24:11:00:16:53").unwrap();
    assert_eq!(
        device_with_mac(&s, "bc:24:11:00:16:99"),
        None,
        "a stopped, unknown VM is no device"
    );
    assert_eq!(
        s.devices("", 10_000, 0, 3_600_000).unwrap().len(),
        before - 1 + 1,
        "host copies merged, the container added"
    );

    let h = s.device(host, 3_600_000).unwrap().unwrap();
    assert_eq!(h.summary.kind, "server");
    assert_eq!(h.summary.hostname.as_deref(), Some("pve-a"));
    assert_eq!(h.bridges.len(), 2);
    assert_eq!(h.bridges[0].ports, ["enp59s0"]);
    let names: Vec<_> = h.guests.iter().map(|g| g.name.as_str()).collect();
    assert_eq!(names, ["web", "pihole"]);

    let v = s.device(vm, 3_600_000).unwrap().unwrap();
    let g = v.guest.unwrap();
    assert_eq!(
        (g.node.as_str(), g.guest_id, g.guest_type.as_str()),
        ("pve-a", 101, "vm")
    );
    assert_eq!(g.cluster.as_deref(), Some("lab"));
    assert_eq!(g.host_device_id, Some(host));
    assert_eq!(g.nics[0].bridge.as_deref(), Some("vmbr0"));
    assert_eq!(g.nics[0].uplinks, ["enp59s0"]);
    assert_eq!(g.nics[0].vlan, Some(20));
    assert_eq!(v.summary.hostname.as_deref(), Some("web"));
    assert_eq!(
        vm_links(&s, vm),
        vec![(
            host,
            "vmbr0 (enp59s0) VLAN 20".into(),
            "net0".into(),
            "vm".into(),
            "high".into()
        )]
    );
    assert_eq!(
        vm_links(&s, ct),
        vec![(
            host,
            "vmbr9".into(),
            "net0".into(),
            "vm".into(),
            "high".into()
        )]
    );
    let c = s.device(ct, 3_600_000).unwrap().unwrap();
    assert!(
        c.addresses
            .iter()
            .any(|a| a.ip == "10.0.16.53" && a.source == "hypervisor")
    );
}

#[test]
fn a_guest_the_api_placed_stays_on_its_host() {
    use ono_core::inventory::GuestType;
    let (_d, s) = open();
    s.record_hypervisors(vec![proxmox_host(vec![guest(
        101,
        GuestType::Vm,
        "web",
        true,
        ("bc:24:11:00:16:70", "vmbr0", None, None),
    )])]);
    s.flush();
    let vm = device_with_mac(&s, "bc:24:11:00:16:70").unwrap();
    let host = device_with_mac(&s, "0c:c4:7a:00:16:01").unwrap();

    // A switch then sees the VM on an edge port, and the host with its VM
    // on another (a hypervisor-looking port): neither moves the VM.
    let mut sw = HostObservation::new(ip("10.0.16.2"), ObservationSource::Snmp, now_ms() as u64);
    sw.snmp = Some(SnmpFacts {
        sys_name: Some("sw".into()),
        kind: DeviceKind::Switch,
        fdb: vec![
            FdbFacts {
                mac: mac("bc:24:11:00:16:70"),
                port: "Ethernet1/5".into(),
                vlan: Some(1),
            },
            FdbFacts {
                mac: mac("0c:c4:7a:00:16:01"),
                port: "Ethernet1/29".into(),
                vlan: Some(1),
            },
            FdbFacts {
                mac: mac("bc:24:11:00:16:70"),
                port: "Ethernet1/29".into(),
                vlan: Some(1),
            },
        ],
        ..Default::default()
    });
    s.record_discovery(vec![sw], None);
    s.flush();
    assert_eq!(
        vm_links(&s, vm),
        vec![(
            host,
            "vmbr0 (enp59s0)".into(),
            "net0".into(),
            "vm".into(),
            "high".into()
        )]
    );

    // Moved to a guests-only bridge: the old bridge's line goes.
    s.record_hypervisors(vec![proxmox_host(vec![guest(
        101,
        GuestType::Vm,
        "web",
        true,
        ("bc:24:11:00:16:70", "vmbr9", None, None),
    )])]);
    s.flush();
    assert_eq!(
        vm_links(&s, vm),
        vec![(
            host,
            "vmbr9".into(),
            "net0".into(),
            "vm".into(),
            "high".into()
        )]
    );

    // Deleted from the host: its place there goes, the device stays.
    s.record_hypervisors(vec![proxmox_host(vec![])]);
    s.flush();
    assert!(vm_links(&s, vm).is_empty());
    assert!(s.device(vm, 3_600_000).unwrap().unwrap().guest.is_none());
}

fn primary_ip(s: &Store, id: i64) -> Option<String> {
    s.read(|c| {
        c.query_row("SELECT primary_ip FROM devices WHERE id = ?1", [id], |r| {
            r.get(0)
        })
    })
    .unwrap()
}

#[test]
fn a_device_that_lost_its_address_stops_showing_it() {
    let (_d, s) = open();
    s.record_discovery(vec![obs("10.0.17.132", Some("00:11:22:00:17:01"))], None);
    s.flush();
    let old = device_with_mac(&s, "00:11:22:00:17:01").unwrap();
    // Another machine (another factory MAC) gets the address.
    s.record_discovery(vec![obs("10.0.17.132", Some("00:11:22:00:17:02"))], None);
    s.flush();
    let new = device_with_mac(&s, "00:11:22:00:17:02").unwrap();
    assert_ne!(old, new);
    assert_eq!(primary_ip(&s, new).as_deref(), Some("10.0.17.132"));
    assert_eq!(
        primary_ip(&s, old),
        None,
        "shown by its MAC, not the address it lost"
    );
    let named: Vec<_> = s
        .devices("", 10_000, 0, 3_600_000)
        .unwrap()
        .into_iter()
        .filter(|d| d.ip.as_deref() == Some("10.0.17.132"))
        .collect();
    assert_eq!(named.len(), 1);
}

#[test]
fn an_empty_copy_of_an_address_is_folded_into_its_holder() {
    let (_d, s) = open();
    // A device that is only an address, left from before that address moved
    // (as LLDP neighbours known only by their management address were).
    s.send(Job::Test(Box::new(|c| {
        c.execute(
            "INSERT INTO devices(primary_ip, first_seen, last_seen) VALUES ('10.0.17.133', 1, 1)",
            [],
        )?;
        Ok(())
    })));
    s.record_discovery(vec![obs("10.0.17.133", Some("00:11:22:00:17:03"))], None);
    s.flush();
    let holder = device_with_mac(&s, "00:11:22:00:17:03").unwrap();
    let all = s.devices("", 10_000, 0, 3_600_000).unwrap();
    assert_eq!(all.len(), 1, "{all:?}");
    assert_eq!(all[0].id, holder);
}

#[test]
fn switch_ports_keep_vlan_poe_and_count_errors() {
    let (_d, s) = open();
    let mut sw = switch_obs("10.0.18.2", "sw18", true);
    if let Some(f) = sw.snmp.as_mut() {
        f.model = Some("WS-C2960X-48FPD-L".into());
        f.serial = Some("FOC1111A0A1".into());
        f.os = Some("Cisco IOS 15.2(7)E4".into());
        f.interfaces = vec![InterfaceFacts {
            index: 7,
            name: "Gi1/0/7".into(),
            in_errors: Some(100),
            out_errors: Some(0),
            vlan: Some(20),
            trunk: Some(false),
            poe: Some("on".into()),
            ..Default::default()
        }];
    }
    s.record_discovery(vec![sw], None);
    s.flush();
    let id = s.monitor_targets().unwrap()[0].device_id;
    // A counter poll a minute later: no VLAN/PoE in it, 30 more errors.
    let c = Connection::open(s.path()).unwrap();
    c.execute("UPDATE interfaces SET updated_ms = updated_ms - 60000", [])
        .unwrap();
    drop(c);
    s.record_interfaces(
        id,
        vec![InterfaceFacts {
            index: 7,
            name: "Gi1/0/7".into(),
            in_errors: Some(130),
            out_errors: Some(0),
            ..Default::default()
        }],
    );
    s.flush();
    let d = s.device(id, 3_600_000).unwrap().unwrap();
    assert_eq!(d.model.as_deref(), Some("WS-C2960X-48FPD-L"));
    assert_eq!(d.serial.as_deref(), Some("FOC1111A0A1"));
    assert_eq!(d.os.as_deref(), Some("Cisco IOS 15.2(7)E4"));
    let p = &d.interfaces[0];
    assert_eq!(
        (p.vlan, p.trunk, p.poe.as_deref()),
        (Some(20), Some(false), Some("on")),
        "kept from discovery"
    );
    assert_eq!(p.in_errors, Some(130));
    let rate = p.errors_per_min.unwrap();
    assert!((29.0..=31.0).contains(&rate), "{rate}");
}

#[test]
fn traffic_breakdown_by_port_pair_and_address() {
    let (_d, s) = open();
    // TCP/443 traffic (the helper's port): two conversations.
    s.submit_packet(
        SystemTime::now(),
        packet([10, 0, 19, 1], [8, 8, 8, 8], 5_000),
    );
    s.submit_packet(
        SystemTime::now(),
        packet([10, 0, 19, 2], [1, 1, 1, 1], 2_000),
    );
    s.submit_packet(
        SystemTime::now(),
        packet([10, 0, 19, 1], [8, 8, 8, 8], 1_000),
    );
    s.flush();
    let b = s.traffic_breakdown(60, 15, None).unwrap();
    assert_eq!(b.ports.len(), 1);
    assert_eq!((b.ports[0].protocol, b.ports[0].port), (Some(6), Some(443)));
    assert_eq!((b.ports[0].bytes, b.ports[0].flows), (8_000, 3));
    assert_eq!(b.pairs.len(), 2);
    assert_eq!(
        (
            b.pairs[0].src.as_str(),
            b.pairs[0].dst.as_str(),
            b.pairs[0].bytes
        ),
        ("10.0.19.1", "8.8.8.8", 6_000)
    );
    let addr = |ip: &str| b.addresses.iter().find(|a| a.ip == ip).map(|a| a.bytes);
    assert_eq!(addr("8.8.8.8"), Some(6_000));
    assert_eq!(addr("10.0.19.2"), Some(2_000));
    // A site-limited view: only traffic to or from its addresses.
    let only = vec!["10.0.19.2".to_string()];
    let b = s.traffic_breakdown(60, 15, Some(&only)).unwrap();
    assert_eq!(b.ports[0].bytes, 2_000);
    assert_eq!(b.pairs.len(), 1);
    assert_eq!(b.pairs[0].dst, "1.1.1.1");
    // An address with a quote cannot break out of the filter.
    let odd = vec!["\" OR 1=1 --".to_string()];
    assert!(
        s.traffic_breakdown(60, 15, Some(&odd))
            .unwrap()
            .ports
            .is_empty()
    );
}

#[test]
fn the_service_port_is_the_known_one() {
    use crate::ingest::pick_service_port as pick;
    // A torrent peer connecting from a low port to a server on 51413.
    assert_eq!(pick(Some(6), Some(1919), Some(51413)), 51413);
    assert_eq!(pick(Some(6), Some(51413), Some(1919)), 51413);
    // A browser's ephemeral port to HTTPS.
    assert_eq!(pick(Some(6), Some(52344), Some(443)), 443);
    // Neither known, or both known: the lower port.
    assert_eq!(pick(Some(6), Some(40000), Some(30000)), 30000);
    assert_eq!(pick(Some(17), Some(53), Some(123)), 53);
    assert_eq!(pick(Some(6), None, Some(22)), 22);
    assert_eq!(pick(Some(1), None, None), -1);
}

#[test]
fn guests_on_a_port_whose_neighbour_is_a_server_hang_off_it() {
    let (_d, s) = open();
    let now = now_ms() as u64;
    let mut fw = HostObservation::new(ip("10.0.40.1"), ObservationSource::Snmp, now);
    fw.snmp = Some(SnmpFacts {
        sys_name: Some("opn1".into()),
        kind: DeviceKind::Firewall,
        arp: vec![(ip("10.0.40.99"), mac("bc:24:11:00:00:99"))],
        ..Default::default()
    });
    let nb = |local: &str, name: &str, descr: &str, mgmt: &str, chassis: &str| NeighborFacts {
        protocol: NeighborProtocol::Lldp,
        local_port: local.into(),
        remote_name: Some(name.into()),
        remote_chassis_mac: Some(mac(chassis)),
        remote_port: Some("eth0".into()),
        remote_mgmt_ip: Some(ip(mgmt)),
        remote_descr: Some(descr.into()),
        // lldpd on a Linux bridge advertises Bridge.
        remote_kind: DeviceKind::Switch,
    };
    let fdb = |m: &str, port: &str| FdbFacts {
        mac: mac(m),
        port: port.into(),
        vlan: None,
    };
    let mut sw = HostObservation::new(ip("10.0.40.2"), ObservationSource::Snmp, now);
    sw.snmp = Some(SnmpFacts {
        sys_name: Some("agg-switch".into()),
        kind: DeviceKind::Switch,
        neighbors: vec![
            nb(
                "sfp-sfpplus3",
                "pve3",
                "Linux pve3 6.8.12-pve",
                "10.0.40.4",
                "00:1e:06:00:56:60",
            ),
            nb(
                "sfp-sfpplus1",
                "media-switch",
                "RouterOS CRS305",
                "10.0.40.3",
                "00:1e:06:00:57:01",
            ),
        ],
        fdb: vec![
            // pve3 itself, a VM and a container.
            fdb("00:1e:06:00:56:60", "sfp-sfpplus3"),
            fdb("bc:24:11:00:00:99", "sfp-sfpplus3"),
            fdb("02:42:ac:11:00:02", "sfp-sfpplus3"),
            // Behind media-switch: not media-switch's guests.
            fdb("00:50:56:00:40:31", "sfp-sfpplus1"),
        ],
        ..Default::default()
    });
    s.record_discovery(
        vec![fw, sw, obs("10.0.40.99", Some("bc:24:11:00:00:99"))],
        None,
    );
    s.flush();

    let t = s.topology_via(3_600_000, 5, &["10.0.40.1".into()]).unwrap();
    let by_label = |l: &str| t.nodes.iter().find(|n| n.label == l).unwrap().id;
    let (pve3, opn1, tv) = (by_label("pve3"), by_label("opn1"), by_label("media-switch"));
    let vm = t
        .nodes
        .iter()
        .find(|n| n.ip.as_deref() == Some("10.0.40.99"))
        .unwrap()
        .id;
    let lines_to = |to: i64| -> Vec<(i64, String)> {
        t.edges
            .iter()
            .filter(|e| e.to == to && e.kind != "flow")
            .map(|e| (e.from, e.kind.clone()))
            .collect()
    };
    assert_eq!(lines_to(vm), [(pve3, "vm".to_string())]);
    assert!(lines_to(vm).iter().all(|(from, _)| *from != opn1));
    // The container MAC hangs off pve3 too.
    assert!(
        t.edges
            .iter()
            .any(|e| e.from == pve3 && e.kind == "vm" && e.to != vm)
    );
    // A switch neighbour's port is still an uplink: nothing hangs off media-switch.
    assert!(t.edges.iter().all(|e| !(e.from == tv && e.kind == "vm")));
}

#[test]
fn neighbours_heard_through_a_bridge_are_not_on_the_cable() {
    // core1's Ethernet1/21 is cabled to agg-switch, a MikroTik whose bridge
    // passes LLDP on: the port also hears media-switch and pve3 behind it.
    // NX-OS names the port Ethernet1/21 in CDP and Eth1/21 in LLDP, and may
    // not list agg-switch at all: agg-switch's own CDP entry still puts it on
    // that port.
    // The bridge passes LLDP both ways, so media-switch and pve3 may hear
    // core1 too and report it back: agg-switch is still the cable, being
    // the one that has core1 alone on a port.
    for nexus_lists_10g in [true, false] {
        for behind_report_back in [false, true] {
            check_heard_through(nexus_lists_10g, behind_report_back);
        }
    }
}

fn check_heard_through(nexus_lists_10g: bool, behind_report_back: bool) {
    let (_d, s) = open();
    let now = now_ms() as u64;
    let nb = |protocol, local: &str, name: &str, remote: &str, mgmt: &str| NeighborFacts {
        protocol,
        local_port: local.into(),
        remote_name: Some(name.into()),
        remote_chassis_mac: None,
        remote_port: Some(remote.into()),
        remote_mgmt_ip: Some(ip(mgmt)),
        remote_descr: None,
        remote_kind: DeviceKind::Switch,
    };
    let switch = |addr: &str, name: &str, neighbors| {
        let mut o = HostObservation::new(ip(addr), ObservationSource::Snmp, now);
        o.snmp = Some(SnmpFacts {
            sys_name: Some(name.into()),
            kind: DeviceKind::Switch,
            neighbors,
            ..Default::default()
        });
        o
    };
    let mut seen_by_nexus = vec![
        nb(
            NeighborProtocol::Lldp,
            "Eth1/21",
            "media-switch",
            "sfp-sfpplus1",
            "10.0.30.3",
        ),
        nb(
            NeighborProtocol::Lldp,
            "Eth1/21",
            "pve3",
            "00:1E:06:00:56:64",
            "10.0.30.4",
        ),
        nb(
            NeighborProtocol::Lldp,
            "Eth1/9",
            "spare",
            "port 1",
            "10.0.30.9",
        ),
    ];
    if nexus_lists_10g {
        seen_by_nexus.push(nb(
            NeighborProtocol::Cdp,
            "Ethernet1/21",
            "agg-switch",
            "bridge/sfp-sfpplus2",
            "10.0.30.2",
        ));
    }
    let core1 = switch("10.0.30.1", "core1", seen_by_nexus);
    let ten_g = switch(
        "10.0.30.2",
        "agg-switch",
        vec![
            nb(
                NeighborProtocol::Cdp,
                "bridge/sfp-sfpplus2",
                "core1",
                "Ethernet1/21",
                "10.0.30.1",
            ),
            nb(
                NeighborProtocol::Lldp,
                "sfp-sfpplus1",
                "media-switch",
                "sfp-sfpplus1",
                "10.0.30.3",
            ),
            nb(
                NeighborProtocol::Lldp,
                "sfp-sfpplus3",
                "pve3",
                "00:1E:06:00:56:64",
                "10.0.30.4",
            ),
        ],
    );
    let mut seen = vec![core1, ten_g];
    if behind_report_back {
        for (addr, name, port, bridge_port) in [
            ("10.0.30.3", "media-switch", "sfp-sfpplus1", "sfp-sfpplus1"),
            ("10.0.30.4", "pve3", "eno1", "sfp-sfpplus3"),
        ] {
            seen.push(switch(
                addr,
                name,
                vec![
                    nb(
                        NeighborProtocol::Lldp,
                        port,
                        "agg-switch",
                        bridge_port,
                        "10.0.30.2",
                    ),
                    nb(
                        NeighborProtocol::Lldp,
                        port,
                        "core1",
                        "Eth1/21",
                        "10.0.30.1",
                    ),
                ],
            ));
        }
    }
    s.record_discovery(seen, None);
    s.flush();

    let case = format!(
        "core1 {} agg-switch, those behind {} core1",
        if nexus_lists_10g {
            "lists"
        } else {
            "does not list"
        },
        if behind_report_back {
            "report"
        } else {
            "do not report"
        },
    );
    let t = s.topology(3_600_000, 5).unwrap();
    let id = |label: &str| t.nodes.iter().find(|n| n.label == label).unwrap().id;
    let (n1, tg, tv, pve) = (
        id("core1"),
        id("agg-switch"),
        id("media-switch"),
        id("pve3"),
    );
    let joined = |a: i64, b: i64| {
        t.edges
            .iter()
            .any(|e| (e.from, e.to) == (a, b) || (e.from, e.to) == (b, a))
    };
    assert!(joined(n1, tg), "{case}: the cable itself stays");
    assert!(!joined(n1, tv), "{case}: media-switch is behind agg-switch");
    assert!(!joined(n1, pve), "{case}: pve3 is behind agg-switch");
    assert!(joined(tg, tv) && joined(tg, pve), "{case}");
    // A port whose only neighbour never reports back keeps it.
    assert!(joined(n1, id("spare")), "{case}");

    let names = |dev: i64| -> Vec<String> {
        let mut v: Vec<String> = s
            .device(dev, 3_600_000)
            .unwrap()
            .unwrap()
            .neighbors
            .into_iter()
            .map(|n| n.name)
            .collect();
        v.sort();
        v.dedup();
        v
    };
    assert_eq!(names(n1), ["agg-switch", "spare"], "{case}");
    assert_eq!(names(tv), ["agg-switch"], "{case}");
    assert_eq!(names(pve), ["agg-switch"], "{case}");
}

#[test]
fn neighbours_behind_a_bridge_without_reports_back() {
    // core1 (NX-OS, CDP only) hears four neighbours on Eth1/21 through
    // agg-switch's bridge, which passes CDP on. The MikroTiks export only
    // LLDP, so nobody reports core1 back; their own tables still show that
    // media-switch and pve3 hang off agg-switch's other ports, and camera-ap
    // off media-switch. MikroTik CDP prefixes the bridge to the port name.
    let (_d, s) = open();
    let now = now_ms() as u64;
    let nb = |protocol, local: &str, name: &str, remote: &str, mgmt: &str| NeighborFacts {
        protocol,
        local_port: local.into(),
        remote_name: Some(name.into()),
        remote_chassis_mac: None,
        remote_port: Some(remote.into()),
        remote_mgmt_ip: Some(ip(mgmt)),
        remote_descr: None,
        remote_kind: DeviceKind::Switch,
    };
    let switch = |addr: &str, name: &str, neighbors| {
        let mut o = HostObservation::new(ip(addr), ObservationSource::Snmp, now);
        o.snmp = Some(SnmpFacts {
            sys_name: Some(name.into()),
            kind: DeviceKind::Switch,
            neighbors,
            ..Default::default()
        });
        o
    };
    use NeighborProtocol::{Cdp, Lldp};
    let core1 = switch(
        "10.0.40.1",
        "core1",
        vec![
            nb(Cdp, "Ethernet1/21", "pve3", "nic0", "10.0.40.4"),
            nb(Cdp, "Ethernet1/21", "camera-ap", "main/ether1", "10.0.40.5"),
            nb(
                Cdp,
                "Ethernet1/21",
                "agg-switch",
                "bridge/sfp-sfpplus2",
                "10.0.40.2",
            ),
            nb(
                Cdp,
                "Ethernet1/21",
                "media-switch",
                "local/sfp-sfpplus1",
                "10.0.40.3",
            ),
            nb(Cdp, "Ethernet1/19", "ap-1", "br-lan", "10.0.40.9"),
        ],
    );
    let agg = switch(
        "10.0.40.2",
        "agg-switch",
        vec![
            nb(
                Lldp,
                "sfp-sfpplus1",
                "media-switch",
                "sfp-sfpplus1",
                "10.0.40.3",
            ),
            nb(
                Lldp,
                "sfp-sfpplus3",
                "pve3",
                "00:1E:06:00:56:64",
                "10.0.40.4",
            ),
            nb(
                Lldp,
                "sfp-sfpplus4",
                "pve3",
                "00:1E:06:00:56:63",
                "10.0.40.4",
            ),
        ],
    );
    let media = switch(
        "10.0.40.3",
        "media-switch",
        vec![
            nb(Lldp, "ether1", "camera-ap", "ether1", "10.0.40.5"),
            nb(
                Lldp,
                "sfp-sfpplus1",
                "agg-switch",
                "sfp-sfpplus1",
                "10.0.40.2",
            ),
        ],
    );
    let camera = switch(
        "10.0.40.5",
        "camera-ap",
        vec![nb(Lldp, "ether1", "media-switch", "ether1", "10.0.40.3")],
    );
    s.record_discovery(vec![core1, agg, media, camera], None);
    s.flush();

    let t = s.topology(3_600_000, 5).unwrap();
    let id = |label: &str| t.nodes.iter().find(|n| n.label == label).unwrap().id;
    let joined = |a: &str, b: &str| {
        let (a, b) = (id(a), id(b));
        t.edges
            .iter()
            .any(|e| (e.from, e.to) == (a, b) || (e.from, e.to) == (b, a))
    };
    assert!(joined("core1", "agg-switch"), "the cable");
    for behind in ["media-switch", "pve3", "camera-ap"] {
        assert!(!joined("core1", behind), "{behind} is behind agg-switch");
    }
    assert!(joined("agg-switch", "media-switch"));
    assert!(joined("agg-switch", "pve3"));
    assert!(joined("media-switch", "camera-ap"));
    assert!(
        joined("core1", "ap-1"),
        "a port with one neighbour keeps it"
    );

    let names = |label: &str| -> Vec<String> {
        let mut v: Vec<String> = s
            .device(id(label), 3_600_000)
            .unwrap()
            .unwrap()
            .neighbors
            .into_iter()
            .map(|n| n.name)
            .collect();
        v.sort();
        v.dedup();
        v
    };
    assert_eq!(names("core1"), ["agg-switch", "ap-1"]);
    assert_eq!(names("media-switch"), ["agg-switch", "camera-ap"]);
}

#[test]
fn port_keys_match_short_and_long_names() {
    use crate::query::port_key;
    assert_eq!(port_key("Ethernet1/21"), port_key("Eth1/21"));
    assert_eq!(port_key("GigabitEthernet1/0/1"), port_key("Gi1/0/1"));
    assert_eq!(port_key("TenGigabitEthernet1/1"), port_key("Te1/1"));
    assert_ne!(port_key("Eth1/21"), port_key("Eth1/2"));
    assert_ne!(
        port_key("GigabitEthernet1/0/1"),
        port_key("TenGigabitEthernet1/0/1")
    );
    // Names without a number right after the word are kept whole.
    assert_eq!(port_key("sfp-sfpplus2"), "sfp-sfpplus2");
    // MikroTik CDP names the bridge first; LLDP does not.
    assert_eq!(port_key("bridge/sfp-sfpplus2"), "sfp-sfpplus2");
    assert_eq!(port_key("local/sfp-sfpplus1"), port_key("sfp-sfpplus1"));
    assert_eq!(port_key("main/ether1"), port_key("ether1"));
    assert_eq!(port_key("Gi1/0/1"), "gi1/0/1");
    assert_eq!(port_key(" Port 8 "), "port 8");
}

#[test]
fn a_servers_lldp_port_id_mac_is_its_own() {
    let (_d, s) = open();
    let now = now_ms() as u64;
    // pve3 (lldpd) on two switch ports; lldpd sends each interface's MAC as
    // the port ID. The switch also sees pve3's second NIC and a VM there.
    let poll = |port_ids: [&str; 2]| {
        let nb = |local: &str, port_id: &str| NeighborFacts {
            protocol: NeighborProtocol::Lldp,
            local_port: local.into(),
            remote_name: Some("pve3".into()),
            remote_chassis_mac: Some(mac("00:1e:06:00:56:60")),
            remote_port: Some(port_id.into()),
            remote_mgmt_ip: Some(ip("10.0.50.4")),
            remote_descr: Some("Linux pve3 6.8.12-pve".into()),
            remote_kind: DeviceKind::Switch,
        };
        let fdb = |m: &str, port: &str| FdbFacts {
            mac: mac(m),
            port: port.into(),
            vlan: None,
        };
        let mut sw = HostObservation::new(ip("10.0.50.2"), ObservationSource::Snmp, now);
        sw.snmp = Some(SnmpFacts {
            sys_name: Some("agg-switch".into()),
            kind: DeviceKind::Switch,
            neighbors: vec![
                nb("sfp-sfpplus3", port_ids[0]),
                nb("sfp-sfpplus4", port_ids[1]),
            ],
            fdb: vec![
                fdb("00:1e:06:00:56:64", "sfp-sfpplus4"),
                fdb("bc:24:11:00:00:99", "sfp-sfpplus4"),
            ],
            ..Default::default()
        });
        s.record_discovery(vec![sw], None);
        s.flush();
    };
    let guests = || -> Vec<String> {
        let t = s.topology(3_600_000, 5).unwrap();
        let pve3 = t.nodes.iter().find(|n| n.label == "pve3").unwrap().id;
        let mut v: Vec<String> = t
            .edges
            .iter()
            .filter(|e| e.from == pve3 && e.kind == "vm")
            .map(|e| {
                let n = t.nodes.iter().find(|n| n.id == e.to).unwrap();
                n.label.clone()
            })
            .collect();
        v.sort();
        v
    };
    let owner = |m: &str| {
        let c = Connection::open(s.path()).unwrap();
        c.query_row(
            "SELECT COALESCE(d.sys_name, d.label, d.primary_mac) FROM macs m JOIN devices d ON d.id = m.device_id WHERE m.mac = ?1",
            [m],
            |r| r.get::<_, String>(0),
        )
        .unwrap()
    };

    // An older lldpd sending interface names: the second NIC looks like a
    // guest of pve3, as v0.1.17 drew it.
    poll(["eth0", "eth1"]);
    assert_eq!(guests().len(), 2, "{:?}", guests());

    // Port IDs that are MACs: the second NIC is pve3's own, and the device
    // made from it before is folded into pve3; only the VM hangs off it.
    poll(["00:1E:06:00:56:63", "00:1E:06:00:56:64"]);
    assert_eq!(owner("00:1e:06:00:56:64"), "pve3");
    assert_eq!(owner("00:1e:06:00:56:63"), "pve3");
    let g = guests();
    assert_eq!(g.len(), 1, "{g:?}");
    assert_ne!(g[0], "00:1e:06:00:56:64");
}

#[test]
fn a_guest_heard_through_its_host_hangs_off_the_host() {
    // fw1 is a VM on pve-a, bridged onto vmbr0 (enp59s0). The Linux bridge
    // passes CDP through, so core2 lists fw1 on the port of pve-a's cable;
    // core2 hears pve-a itself on another port. fw1 belongs behind pve-a.
    use ono_core::inventory::GuestType;
    let (_d, s) = open();
    let now = now_ms() as u64;
    let nb = |local: &str, name: &str, remote: &str, mgmt: &str, kind| NeighborFacts {
        protocol: NeighborProtocol::Cdp,
        local_port: local.into(),
        remote_name: Some(name.into()),
        remote_chassis_mac: None,
        remote_port: Some(remote.into()),
        remote_mgmt_ip: Some(ip(mgmt)),
        remote_descr: None,
        remote_kind: kind,
    };
    let mut core2 = HostObservation::new(ip("10.0.16.2"), ObservationSource::Snmp, now);
    core2.snmp = Some(SnmpFacts {
        sys_name: Some("core2".into()),
        kind: DeviceKind::Switch,
        neighbors: vec![
            nb(
                "Ethernet1/47",
                "fw1",
                "lan",
                "10.0.16.1",
                DeviceKind::Firewall,
            ),
            nb(
                "Ethernet1/29",
                "pve-a",
                "enp59s0",
                "10.0.16.10",
                DeviceKind::Server,
            ),
        ],
        ..Default::default()
    });
    s.record_discovery(
        vec![
            obs("10.0.16.10", Some("0c:c4:7a:00:16:01")),
            obs("10.0.16.1", Some("bc:24:11:00:16:01")),
            core2,
        ],
        None,
    );
    s.flush();
    s.record_hypervisors(vec![proxmox_host(vec![guest(
        105,
        GuestType::Vm,
        "fw1",
        true,
        ("bc:24:11:00:16:01", "vmbr0", None, Some("10.0.16.1")),
    )])]);
    s.flush();

    let host = device_with_mac(&s, "0c:c4:7a:00:16:01").unwrap();
    let fw = device_with_mac(&s, "bc:24:11:00:16:01").unwrap();
    let t = s.topology(3_600_000, 5).unwrap();
    let core = t.nodes.iter().find(|n| n.label == "core2").unwrap().id;
    let joined = |a: i64, b: i64, kind: &str| {
        t.edges
            .iter()
            .any(|e| e.kind == kind && ((e.from, e.to) == (a, b) || (e.from, e.to) == (b, a)))
    };
    assert!(joined(core, host, "cdp"), "the host's cable");
    assert!(joined(host, fw, "vm"), "the guest on its host");
    assert!(
        !joined(core, fw, "cdp"),
        "the guest's CDP came through the host's bridge"
    );
}
