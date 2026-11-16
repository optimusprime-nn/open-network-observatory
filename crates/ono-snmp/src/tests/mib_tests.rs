use std::net::IpAddr;
use std::time::Duration;

use super::agent::{Agent, AgentConfig};
use super::fixtures::{self, b, i, put, s};
use crate::mib::{
    self, ArpEntry, CdpNeighbor, ClassifyHints, DeviceKind, FdbEntry, Interface, IpAddressEntry,
    LldpNeighbor, MacAddr,
};
use crate::{Client, ClientConfig, Credentials, SystemInfo, Value};

fn client(agent: &Agent, creds: Credentials) -> Client {
    let cfg = ClientConfig {
        timeout: Duration::from_millis(2000),
        retries: 0,
        max_repetitions: 4,
        max_walk_rows: 10_000,
    };
    Client::new(agent.addr, creds, cfg).unwrap()
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn m(x: [u8; 6]) -> MacAddr {
    MacAddr(x)
}

#[test]
fn system_group() {
    let agent = Agent::start(AgentConfig::new(fixtures::switch()));
    let sys = mib::system(&client(&agent, Credentials::v2c("public"))).unwrap();
    assert_eq!(
        sys,
        SystemInfo {
            descr: Some("Cisco IOS Software, C2960X".into()),
            object_id: Some("1.3.6.1.4.1.9.1.1208".into()),
            enterprise: Some(9),
            uptime: Some(Duration::from_millis(1_234_560)),
            contact: Some("noc@example.net".into()),
            name: Some("core-sw1".into()),
            location: Some("Rack 1".into()),
            services: Some(6),
        }
    );
    assert_eq!(sys.vendor(), Some("Cisco"));
}

#[test]
fn system_tolerates_missing_objects_on_v1_and_v2c() {
    let mut data = fixtures::system_only();
    data.remove(&"1.3.6.1.2.1.1.4.0".parse().unwrap());
    data.remove(&"1.3.6.1.2.1.1.7.0".parse().unwrap());
    let agent = Agent::start(AgentConfig::new(data));
    for creds in [Credentials::v1("public"), Credentials::v2c("public")] {
        let sys = mib::system(&client(&agent, creds)).unwrap();
        assert_eq!(sys.contact, None);
        assert_eq!(sys.services, None);
        assert_eq!(sys.name.as_deref(), Some("core-sw1"));
        assert_eq!(sys.location.as_deref(), Some("Rack 1"));
    }
}

#[test]
fn interfaces_join_if_and_ifx_tables() {
    let agent = Agent::start(AgentConfig::new(fixtures::switch()));
    let ifs = mib::interfaces(&client(&agent, Credentials::v2c("public"))).unwrap();
    assert_eq!(
        ifs,
        vec![
            Interface {
                index: 1,
                name: Some("Gi1/0/1".into()),
                descr: Some("GigabitEthernet1/0/1".into()),
                alias: Some("uplink".into()),
                kind: Some(6),
                mtu: Some(1500),
                speed_bps: Some(1_000_000_000),
                mac: Some(m([0, 0x11, 0x22, 0x33, 0x44, 0x01])),
                admin_up: Some(true),
                oper_up: Some(true),
                in_octets: Some(5_000_000_000),
                out_octets: Some(6_000_000_000),
                in_errors: Some(3),
                out_errors: Some(0),
            },
            Interface {
                index: 2,
                name: Some("Vl1".into()),
                descr: Some("Vlan1".into()),
                alias: None,
                kind: Some(53),
                mtu: Some(1500),
                speed_bps: Some(10_000_000_000),
                mac: None,
                admin_up: Some(true),
                oper_up: Some(false),
                in_octets: Some(5),
                out_octets: None,
                in_errors: None,
                out_errors: None,
            },
        ]
    );
}

#[test]
fn ip_addresses_from_both_tables() {
    let agent = Agent::start(AgentConfig::new(fixtures::switch()));
    let addrs = mib::ip_addresses(&client(&agent, Credentials::v2c("public"))).unwrap();
    assert_eq!(
        addrs,
        vec![
            IpAddressEntry {
                ip: ip("10.0.0.2"),
                if_index: 2,
                prefix_len: Some(24)
            },
            IpAddressEntry {
                ip: ip("192.168.1.1"),
                if_index: 1,
                prefix_len: None // non-contiguous mask
            },
            IpAddressEntry {
                ip: ip("fe80::1"),
                if_index: 2,
                prefix_len: Some(64)
            },
        ]
    );
}

#[test]
fn arp_from_both_tables_deduplicated() {
    let agent = Agent::start(AgentConfig::new(fixtures::switch()));
    let arp = mib::arp_table(&client(&agent, Credentials::v2c("public"))).unwrap();
    assert_eq!(
        arp,
        vec![
            ArpEntry {
                if_index: 2,
                ip: ip("10.0.0.1"),
                mac: m([0xaa, 0xbb, 0xcc, 0, 0, 1])
            },
            ArpEntry {
                if_index: 2,
                ip: ip("fe80::5"),
                mac: m([0xaa, 0xbb, 0xcc, 0, 0, 5])
            },
        ]
    );
}

#[test]
fn lldp_neighbors_with_local_ports_and_mgmt() {
    let agent = Agent::start(AgentConfig::new(fixtures::switch()));
    let n = mib::lldp_neighbors(&client(&agent, Credentials::v2c("public"))).unwrap();
    assert_eq!(
        n,
        vec![
            LldpNeighbor {
                local_port_num: 1,
                local_port_name: Some("Gi1/0/1".into()),
                chassis_id: Some("00:aa:bb:cc:dd:ee".into()),
                port_id: Some("eth0".into()),
                port_descr: Some("uplink to core".into()),
                sys_name: Some("server1".into()),
                sys_descr: Some("Linux".into()),
                mgmt_addr: Some(ip("192.168.1.10")),
                capabilities: vec!["bridge"],
            },
            LldpNeighbor {
                local_port_num: 2,
                local_port_name: Some("GigabitEthernet1/0/2".into()),
                chassis_id: Some("SW-B".into()),
                port_id: Some("02:00:00:00:00:42".into()),
                port_descr: None,
                sys_name: None,
                sys_descr: None,
                mgmt_addr: None,
                capabilities: vec![],
            },
        ]
    );
}

#[test]
fn lldp_v2_fallback() {
    let mut data = fixtures::system_only();
    let rem = "1.3.111.2.802.1.1.13.1.4.1.1";
    put(&mut data, &format!("{rem}.5.0.7.1.4"), i(4));
    put(
        &mut data,
        &format!("{rem}.6.0.7.1.4"),
        b(&[2, 0, 0, 0, 0, 7]),
    );
    put(&mut data, &format!("{rem}.7.0.7.1.4"), i(5));
    put(&mut data, &format!("{rem}.8.0.7.1.4"), s("ge-0/0/1"));
    put(&mut data, &format!("{rem}.10.0.7.1.4"), s("juniper1"));
    put(&mut data, &format!("{rem}.13.0.7.1.4"), b(&[0x08]));
    put(&mut data, "1.3.111.2.802.1.1.13.1.3.7.1.4.7", s("ether7"));
    let agent = Agent::start(AgentConfig::new(data));
    let n = mib::lldp_neighbors(&client(&agent, Credentials::v2c("public"))).unwrap();
    assert_eq!(n.len(), 1);
    assert_eq!(n[0].local_port_num, 7);
    assert_eq!(n[0].local_port_name.as_deref(), Some("ether7"));
    assert_eq!(n[0].chassis_id.as_deref(), Some("02:00:00:00:00:07"));
    assert_eq!(n[0].port_id.as_deref(), Some("ge-0/0/1"));
    assert_eq!(n[0].sys_name.as_deref(), Some("juniper1"));
    assert_eq!(n[0].capabilities, vec!["router"]);
}

#[test]
fn cdp_neighbors() {
    let agent = Agent::start(AgentConfig::new(fixtures::switch()));
    let n = mib::cdp_neighbors(&client(&agent, Credentials::v2c("public"))).unwrap();
    assert_eq!(
        n,
        vec![CdpNeighbor {
            if_index: 3,
            device_id: Some("R1.example".into()),
            address: Some(ip("10.0.0.5")),
            port: Some("GigabitEthernet0/0".into()),
            platform: Some("cisco ISR4331".into()),
            capabilities: vec!["router", "switch", "igmp"],
        }]
    );
}

#[test]
fn fdb_q_bridge_with_vlan_mapping() {
    let agent = Agent::start(AgentConfig::new(fixtures::switch()));
    let f = mib::fdb(&client(&agent, Credentials::v2c("public"))).unwrap();
    assert_eq!(
        f,
        vec![
            FdbEntry {
                mac: m([0, 0x11, 0x22, 0x33, 0x44, 0x55]),
                vlan: Some(1),
                bridge_port: 1,
                if_index: Some(1)
            },
            FdbEntry {
                mac: m([2, 0, 0, 0, 0, 1]),
                vlan: Some(30),
                bridge_port: 2,
                if_index: Some(2)
            },
        ]
    );
}

#[test]
fn fdb_bridge_mib_fallback() {
    let mut data = fixtures::system_only();
    put(&mut data, "1.3.6.1.2.1.17.1.4.1.2.1", i(101));
    put(&mut data, "1.3.6.1.2.1.17.4.3.1.2.0.1.2.3.4.5", i(1));
    put(&mut data, "1.3.6.1.2.1.17.4.3.1.3.0.1.2.3.4.5", i(3));
    put(&mut data, "1.3.6.1.2.1.17.4.3.1.2.0.1.2.3.4.6", i(3));
    put(&mut data, "1.3.6.1.2.1.17.4.3.1.2.0.1.2.3.4.256", i(3)); // bad MAC arc
    let agent = Agent::start(AgentConfig::new(data));
    let f = mib::fdb(&client(&agent, Credentials::v1("public"))).unwrap();
    assert_eq!(
        f,
        vec![
            FdbEntry {
                mac: m([0, 1, 2, 3, 4, 5]),
                vlan: None,
                bridge_port: 1,
                if_index: Some(101)
            },
            FdbEntry {
                mac: m([0, 1, 2, 3, 4, 6]),
                vlan: None,
                bridge_port: 3,
                if_index: None
            },
        ]
    );
}

#[test]
fn walkers_return_empty_for_absent_tables() {
    let agent = Agent::start(AgentConfig::new(fixtures::system_only()));
    for creds in [Credentials::v1("public"), Credentials::v2c("public")] {
        let c = client(&agent, creds);
        assert!(mib::interfaces(&c).unwrap().is_empty());
        assert!(mib::ip_addresses(&c).unwrap().is_empty());
        assert!(mib::arp_table(&c).unwrap().is_empty());
        assert!(mib::lldp_neighbors(&c).unwrap().is_empty());
        assert!(mib::cdp_neighbors(&c).unwrap().is_empty());
        assert!(mib::fdb(&c).unwrap().is_empty());
        assert_eq!(mib::classify_hints(&c).unwrap(), ClassifyHints::default());
    }
}

#[test]
fn malformed_rows_are_skipped_not_fatal() {
    let mut data = fixtures::system_only();
    // Wrong index shapes and value types.
    put(&mut data, "1.3.6.1.2.1.2.2.1.2.1.5", s("two-arc index"));
    put(&mut data, "1.3.6.1.2.1.2.2.1.4.3", s("mtu as string"));
    put(&mut data, "1.3.6.1.2.1.4.20.1.2.10.0.0", i(1)); // 3-arc IP
    put(&mut data, "1.3.6.1.2.1.4.22.1.2.1.10.0.0.1", b(&[1, 2, 3])); // short MAC
    put(
        &mut data,
        "1.3.6.1.2.1.4.35.1.4.1.1.9.1.2.3.4",
        b(&[1, 2, 3, 4, 5, 6]),
    ); // len 9
    put(
        &mut data,
        "1.0.8802.1.1.2.1.4.1.1.9.0.1",
        s("2-arc lldp index"),
    );
    put(
        &mut data,
        "1.3.6.1.4.1.9.9.23.1.2.1.1.6.1",
        s("1-arc cdp index"),
    );
    let agent = Agent::start(AgentConfig::new(data));
    let c = client(&agent, Credentials::v2c("public"));
    let ifs = mib::interfaces(&c).unwrap();
    assert_eq!(ifs.len(), 1);
    assert_eq!(ifs[0].index, 3);
    assert_eq!(ifs[0].mtu, None);
    assert!(mib::ip_addresses(&c).unwrap().is_empty());
    assert!(mib::arp_table(&c).unwrap().is_empty());
    assert!(mib::lldp_neighbors(&c).unwrap().is_empty());
    assert!(mib::cdp_neighbors(&c).unwrap().is_empty());
}

#[test]
fn classify_hints_and_kind_for_switch() {
    let agent = Agent::start(AgentConfig::new(fixtures::switch()));
    let c = client(&agent, Credentials::v2c("public"));
    let hints = mib::classify_hints(&c).unwrap();
    assert_eq!(
        hints,
        ClassifyHints {
            has_fdb: true,
            has_routes: true,
            has_printer_mib: false
        }
    );
    let sys = mib::system(&c).unwrap();
    assert_eq!(mib::classify(&sys, &hints), DeviceKind::Switch);
}

fn sys(descr: &str, enterprise: Option<u32>, services: Option<u8>) -> SystemInfo {
    SystemInfo {
        descr: Some(descr.into()),
        enterprise,
        services,
        ..SystemInfo::default()
    }
}

#[test]
fn classify_heuristics() {
    let none = ClassifyHints::default();
    let fdb = ClassifyHints {
        has_fdb: true,
        ..none
    };
    let routes = ClassifyHints {
        has_routes: true,
        ..none
    };
    let printer = ClassifyHints {
        has_printer_mib: true,
        ..none
    };
    let cases = [
        (
            sys("HP ETHERNET MULTI-ENVIRONMENT", Some(11), Some(72)),
            printer,
            DeviceKind::Printer,
        ),
        (
            sys("Brother NC-8300h", None, None),
            printer,
            DeviceKind::Printer,
        ),
        (
            sys("FortiGate-60F", Some(12356), Some(78)),
            routes,
            DeviceKind::Firewall,
        ),
        (
            sys("Palo Alto Networks PA-220", Some(25461), None),
            none,
            DeviceKind::Firewall,
        ),
        (
            sys(
                "OPNsense fw.example 24.1 FreeBSD 13.2",
                Some(8072),
                Some(76),
            ),
            routes,
            DeviceKind::Firewall,
        ),
        (
            sys("pfSense fw 2.7.2-RELEASE FreeBSD 14.0", Some(12325), None),
            none,
            DeviceKind::Firewall,
        ),
        (
            sys("FreeBSD gw 14.0-RELEASE amd64", Some(8072), Some(76)),
            routes,
            DeviceKind::Firewall,
        ),
        (
            sys("Cisco Adaptive Security Appliance", Some(9), None),
            none,
            DeviceKind::Firewall,
        ),
        (
            sys("UAP-AC-Pro 6.5.62", Some(41112), None),
            none,
            DeviceKind::AccessPoint,
        ),
        (
            sys("Linux DS920 4.4.302+", Some(6574), Some(72)),
            none,
            DeviceKind::Server,
        ),
        (
            sys(
                "Hardware: Intel64 Windows Version 10.0",
                Some(311),
                Some(76),
            ),
            none,
            DeviceKind::Server,
        ),
        (
            sys("Cisco IOS Software, C2960X", Some(9), Some(2)),
            fdb,
            DeviceKind::Switch,
        ),
        (
            sys("Cisco IOS Software, C3850", Some(9), Some(6)),
            ClassifyHints {
                has_fdb: true,
                has_routes: true,
                ..none
            },
            DeviceKind::Switch,
        ),
        (
            sys("Cisco IOS XE, ISR4331", Some(9), Some(78)),
            routes,
            DeviceKind::Router,
        ),
        (
            sys("RouterOS RB4011", Some(14988), Some(78)),
            routes,
            DeviceKind::Router,
        ),
        (
            sys("Juniper MX204", Some(2636), Some(4)),
            none,
            DeviceKind::Router,
        ),
        (
            sys("Linux web1 6.1.0", Some(8072), Some(72)),
            none,
            DeviceKind::Server,
        ),
        (sys("mystery box", None, None), none, DeviceKind::Unknown),
    ];
    for (s, h, want) in cases {
        assert_eq!(mib::classify(&s, &h), want, "{:?}", s.descr);
    }
    assert_eq!(DeviceKind::AccessPoint.as_str(), "access_point");
}

#[test]
fn vendor_table() {
    for (n, v) in [
        (9, "Cisco"),
        (2636, "Juniper"),
        (11, "HP"),
        (14823, "Aruba"),
        (14988, "MikroTik"),
        (41112, "Ubiquiti"),
        (12356, "Fortinet"),
        (25461, "Palo Alto Networks"),
        (8072, "net-snmp"),
        (6574, "Synology"),
        (4526, "Netgear"),
        (11863, "TP-Link"),
        (674, "Dell"),
        (311, "Microsoft"),
    ] {
        assert_eq!(mib::vendor_from_enterprise(n), Some(v));
    }
    assert_eq!(mib::vendor_from_enterprise(999_999), None);
}

#[test]
fn mac_display() {
    assert_eq!(
        m([0, 0x1b, 0x2c, 0xab, 0xcd, 0xef]).to_string(),
        "00:1b:2c:ab:cd:ef"
    );
    let _ = Value::Null;
}

/// A Cisco IOS-style agent: VLAN 1's BRIDGE-MIB table in the default view,
/// VLAN 20's only through `public@20` / context `vlan-20`.
fn cisco_vlan_agent() -> AgentConfig {
    let mut data = fixtures::system_only();
    let vtp = "1.3.6.1.4.1.9.9.46.1.3.1.1";
    for (vlan, state, kind) in [
        (1, 1, 1),
        (20, 1, 1),
        (30, 2, 1),
        (1002, 1, 2),
        (1003, 1, 1),
    ] {
        put(&mut data, &format!("{vtp}.2.1.{vlan}"), i(state));
        put(&mut data, &format!("{vtp}.3.1.{vlan}"), i(kind));
    }
    let fdb = |d: &mut std::collections::BTreeMap<crate::Oid, Value>,
               mac: &str,
               port: u32,
               ifidx: u32| {
        put(
            d,
            &format!("1.3.6.1.2.1.17.1.4.1.2.{port}"),
            i(i64::from(ifidx)),
        );
        put(
            d,
            &format!("1.3.6.1.2.1.17.4.3.1.2.{mac}"),
            i(i64::from(port)),
        );
        put(d, &format!("1.3.6.1.2.1.17.4.3.1.3.{mac}"), i(3));
    };
    fdb(&mut data, "0.17.34.0.0.1", 1, 10101);
    let mut v20 = fixtures::system_only();
    // Bridge port 5 is ifIndex 10105 in VLAN 20's view.
    fdb(&mut v20, "0.17.34.0.0.20", 5, 10105);
    let mut cfg = AgentConfig::new(data);
    cfg.contexts.insert("20".into(), v20);
    cfg
}

#[test]
fn cisco_vlans_and_their_mac_tables() {
    let agent = Agent::start(cisco_vlan_agent());
    let c = client(&agent, Credentials::v2c("public"));
    assert_eq!(
        mib::cisco_vlans(&c).unwrap(),
        vec![1, 20],
        "operational Ethernet VLANs, no 1002-1005"
    );
    // The default view: VLAN 1 only.
    let plain = mib::fdb(&c).unwrap();
    assert_eq!(plain.len(), 1);
    assert_eq!(plain[0].vlan, None);
    let v20 = mib::fdb_per_vlan(&c, &[20, 30]);
    assert_eq!(
        v20,
        vec![FdbEntry {
            mac: m([0, 0x11, 0x22, 0, 0, 20]),
            vlan: Some(20),
            bridge_port: 5,
            if_index: Some(10105),
        }],
        "VLAN 30 has no view and is skipped"
    );
}

#[test]
fn a_vlan_view_over_snmpv3_uses_the_vlan_context() {
    let mut cfg = cisco_vlan_agent();
    cfg.v3 = Some(super::agent::V3User {
        name: "ono".into(),
        auth: Some((crate::AuthProtocol::Sha1, "authpassword".into())),
        privacy: Some((crate::PrivProtocol::Aes128, "privpassword".into())),
    });
    let agent = Agent::start(cfg);
    let c = client(
        &agent,
        Credentials::V3 {
            user: "ono".into(),
            auth: Some((crate::AuthProtocol::Sha1, "authpassword".into())),
            privacy: Some((crate::PrivProtocol::Aes128, "privpassword".into())),
        },
    );
    let v20 = mib::fdb_per_vlan(&c, &[20]);
    assert_eq!(v20.len(), 1);
    assert_eq!(v20[0].if_index, Some(10105));
}

#[test]
fn chassis_and_operating_system() {
    let mut data = fixtures::system_only();
    let ent = "1.3.6.1.2.1.47.1.1.1.1";
    // 1: a stack (class 11); 1001 and 2001: member chassis; 1002: a module.
    for (idx, class, contained, model, serial, sw) in [
        (1, 11, 0, "", "", ""),
        (2001, 3, 1, "WS-C2960X-48FPD-L", "FOC2222B0B2", "15.2(7)E4"),
        (1001, 3, 1, "WS-C2960X-48FPD-L", "FOC1111A0A1", "15.2(7)E4"),
        (1002, 9, 1001, "C2960X-STACK", "FOC0000", ""),
    ] {
        put(
            &mut data,
            &format!("{ent}.2.{idx}"),
            s(&format!("descr {idx}")),
        );
        put(&mut data, &format!("{ent}.4.{idx}"), i(contained));
        put(&mut data, &format!("{ent}.5.{idx}"), i(class));
        put(&mut data, &format!("{ent}.10.{idx}"), s(sw));
        put(&mut data, &format!("{ent}.11.{idx}"), s(serial));
        put(&mut data, &format!("{ent}.12.{idx}"), s("Cisco"));
        put(&mut data, &format!("{ent}.13.{idx}"), s(model));
    }
    let agent = Agent::start(AgentConfig::new(data));
    let ch = mib::chassis(&client(&agent, Credentials::v2c("public")))
        .unwrap()
        .unwrap();
    assert_eq!(ch.model.as_deref(), Some("WS-C2960X-48FPD-L"));
    assert_eq!(
        ch.serial.as_deref(),
        Some("FOC1111A0A1"),
        "the lowest-numbered member"
    );
    assert_eq!(ch.software.as_deref(), Some("15.2(7)E4"));

    let ios = "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E4, RELEASE SOFTWARE (fc2)";
    assert_eq!(
        mib::os_name(Some(ios), None).as_deref(),
        Some("Cisco IOS 15.2(7)E4")
    );
    let xe = "Cisco IOS Software [Bengaluru], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.6.4, RELEASE SOFTWARE (fc1)";
    assert_eq!(
        mib::os_name(Some(xe), None).as_deref(),
        Some("Cisco IOS XE 17.6.4")
    );
    let nx = "Cisco NX-OS(tm) n9000, Software (n9000-dk9), Version 9.3(8), RELEASE SOFTWARE Copyright (c) 2002-2021";
    assert_eq!(
        mib::os_name(Some(nx), None).as_deref(),
        Some("Cisco NX-OS 9.3(8)")
    );
    assert_eq!(
        mib::os_name(Some("RouterOS CRS317-1G-16S+"), Some("7.16")).as_deref(),
        Some("RouterOS 7.16")
    );
    assert_eq!(mib::os_name(Some("Linux nas 6.8.12"), Some("1.0")), None);
    assert_eq!(
        mib::chassis(&client(
            &Agent::start(AgentConfig::new(fixtures::system_only())),
            Credentials::v2c("public")
        ))
        .unwrap(),
        None
    );
}

#[test]
fn port_vlans_trunks_and_poe() {
    let mut data = fixtures::system_only();
    // Access VLANs (vmVlan by ifIndex), a trunk with native VLAN 99.
    put(&mut data, "1.3.6.1.4.1.9.9.68.1.2.2.1.2.10101", i(20));
    put(&mut data, "1.3.6.1.4.1.9.9.68.1.2.2.1.2.10102", i(30));
    let trunk = "1.3.6.1.4.1.9.9.46.1.6.1.1";
    put(&mut data, &format!("{trunk}.5.10148"), i(99));
    put(&mut data, &format!("{trunk}.14.10148"), i(1));
    put(&mut data, &format!("{trunk}.5.10101"), i(1));
    put(&mut data, &format!("{trunk}.14.10101"), i(2));
    // PoE: (1, 1) delivering, (1, 2) searching, (2, 1) on a port we cannot place.
    let peth = "1.3.6.1.2.1.105.1.1.1.6";
    put(&mut data, &format!("{peth}.1.1"), i(3));
    put(&mut data, &format!("{peth}.1.2"), i(2));
    put(&mut data, &format!("{peth}.2.1"), i(4));
    let agent = Agent::start(AgentConfig::new(data));
    let names: std::collections::BTreeMap<u32, String> = [
        (10101, "Gi1/0/1"),
        (10102, "Gi1/0/2"),
        (10148, "Te1/0/48"),
        (1, "Vlan1"),
    ]
    .into_iter()
    .map(|(i, n)| (i, n.to_string()))
    .collect();
    let d = mib::port_details(&client(&agent, Credentials::v2c("public")), &names).unwrap();
    assert_eq!(d[&10101].vlan, Some(20));
    assert_eq!(d[&10101].trunk, Some(false));
    assert_eq!(d[&10101].poe, Some("on"));
    assert_eq!(d[&10102].poe, Some("searching"));
    assert_eq!((d[&10148].trunk, d[&10148].vlan), (Some(true), Some(99)));
    assert!(
        d.values().all(|p| p.poe != Some("fault")),
        "(2, 1) matches no port"
    );
}

#[test]
fn poe_ports_are_placed_by_name() {
    let names: std::collections::BTreeMap<u32, String> =
        [(1, "Gi0/1"), (2, "Gi0/2"), (3, "Gi2/0/1"), (4, "Fa0/1")]
            .into_iter()
            .map(|(i, n)| (i, n.to_string()))
            .collect();
    assert_eq!(mib::poe_port_if(2, 1, &names), Some(3));
    assert_eq!(mib::poe_port_if(1, 2, &names), Some(2));
    assert_eq!(
        mib::poe_port_if(1, 1, &names),
        None,
        "Gi0/1 and Fa0/1 both fit: ambiguous"
    );
}
