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
