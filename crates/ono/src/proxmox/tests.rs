//! Parsers against synthetic API answers shaped like Proxmox VE 8/9.

use super::*;
use serde_json::json;

fn mac(s: &str) -> Mac {
    s.parse().unwrap()
}

#[test]
fn cluster_status_names_the_cluster_and_its_nodes() {
    let v = json!([
        {"type": "cluster", "name": "lab", "nodes": 2, "quorate": 1, "version": 4},
        {"type": "node", "name": "pve-a", "ip": "192.0.2.11", "online": 1, "local": 1, "nodeid": 1},
        {"type": "node", "name": "pve-b", "ip": "192.0.2.12", "online": 0, "nodeid": 2},
        {"type": "node", "name": "bad/name", "ip": "192.0.2.13", "online": 1}
    ]);
    let (cluster, nodes) = parse_cluster_status(&v);
    assert_eq!(cluster.as_deref(), Some("lab"));
    assert_eq!(
        nodes,
        vec![
            NodeEntry {
                name: "pve-a".into(),
                ip: Some("192.0.2.11".parse().unwrap()),
                online: true
            },
            NodeEntry {
                name: "pve-b".into(),
                ip: Some("192.0.2.12".parse().unwrap()),
                online: false
            },
        ]
    );
    // A standalone host: no cluster entry, "online" may be missing.
    let (cluster, nodes) = parse_cluster_status(&json!([
        {"type": "node", "name": "pve", "ip": "192.0.2.20", "local": 1}
    ]));
    assert_eq!(cluster, None);
    assert!(nodes[0].online);
    assert_eq!(
        parse_nodes(
            &json!([{"node": "pve", "status": "online"}, {"node": "old", "status": "offline"}])
        ),
        vec![
            NodeEntry {
                name: "pve".into(),
                ip: None,
                online: true
            },
            NodeEntry {
                name: "old".into(),
                ip: None,
                online: false
            },
        ]
    );
}

#[test]
fn node_network_gives_bridges_addresses_and_nic_macs() {
    let v = json!([
        {"iface": "eno1", "type": "eth", "active": 1, "altnames": ["enp24s0f0", "enx02aa00000001"]},
        {"iface": "eno2", "type": "eth", "active": 1, "altnames": ["enp24s0f1", "enx02aa00000002"]},
        {"iface": "enp59s0", "type": "eth", "active": 1, "altnames": ["enx0caa00000003"]},
        {"iface": "enx0caa00000004", "type": "eth", "active": 0},
        {"iface": "bond0", "type": "bond", "slaves": "eno1 eno2", "bond_mode": "802.3ad"},
        {"iface": "vmbr0", "type": "bridge", "bridge_ports": "enp59s0", "bridge_vlan_aware": 1,
         "cidr": "192.0.2.11/24", "address": "192.0.2.11", "netmask": "24", "gateway": "192.0.2.1",
         "cidr6": "2001:db8::11/64"},
        {"iface": "vmbr1", "type": "bridge", "bridge_ports": "bond0"},
        {"iface": "vmbr9", "type": "bridge", "bridge_ports": ""},
        {"iface": "vmbr0.20", "type": "vlan", "cidr": "198.51.100.11/24"}
    ]);
    let n = parse_network(&v);
    assert_eq!(
        n.macs,
        vec![
            mac("02:aa:00:00:00:01"),
            mac("02:aa:00:00:00:02"),
            mac("0c:aa:00:00:00:03"),
            mac("0c:aa:00:00:00:04"),
        ]
    );
    assert_eq!(
        n.addresses,
        vec![
            "192.0.2.11".parse::<IpAddr>().unwrap(),
            "2001:db8::11".parse().unwrap(),
            "198.51.100.11".parse().unwrap(),
        ]
    );
    let names: Vec<_> = n.bridges.iter().map(|b| b.name.as_str()).collect();
    assert_eq!(names, ["vmbr0", "vmbr1", "vmbr9"]);
    assert_eq!(n.bridges[0].ports, ["enp59s0"]);
    assert!(n.bridges[0].vlan_aware);
    assert_eq!(n.bridges[0].addresses.len(), 2);
    assert_eq!(n.bridges[1].ports, ["bond0"]);
    assert!(n.bridges[2].ports.is_empty(), "guests-only bridge");
}

#[test]
fn guest_lists_skip_templates() {
    let v = json!([
        {"vmid": 101, "name": "web", "status": "running"},
        {"vmid": "100", "name": "dns", "status": "stopped"},
        {"vmid": 9000, "name": "debian-template", "status": "stopped", "template": 1}
    ]);
    assert_eq!(
        parse_guest_list(&v),
        vec![
            GuestEntry {
                id: 100,
                name: Some("dns".into()),
                running: false
            },
            GuestEntry {
                id: 101,
                name: Some("web".into()),
                running: true
            },
        ]
    );
}

#[test]
fn vm_and_container_nics() {
    let vm = json!({
        "name": "web", "agent": "enabled=1,fstrim_cloned_disks=1",
        "net0": "virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall=1,tag=20",
        "net1": "e1000,bridge=vmbr9,macaddr=BC:24:11:00:00:02",
        "net10": "virtio=BC:24:11:00:00:03,bridge=vmbr1,link_down=1",
        "netx": "virtio=BC:24:11:00:00:09,bridge=vmbr0",
        "scsi0": "local-lvm:vm-101-disk-0,size=32G"
    });
    let nics = parse_guest_nics(&vm, GuestType::Vm);
    assert_eq!(nics.len(), 3);
    assert_eq!(nics[0].name, "net0");
    assert_eq!(nics[0].mac, mac("bc:24:11:00:00:01"));
    assert_eq!(nics[0].bridge.as_deref(), Some("vmbr0"));
    assert_eq!(nics[0].vlan, Some(20));
    assert_eq!(nics[1].mac, mac("bc:24:11:00:00:02"));
    assert_eq!(nics[1].vlan, None);
    assert_eq!(nics[2].name, "net10", "sorted by number, not text");
    assert!(agent_enabled(&vm));
    assert!(agent_enabled(&json!({"agent": 1})));
    assert!(agent_enabled(&json!({"agent": "1"})));
    assert!(!agent_enabled(&json!({"agent": "enabled=0"})));
    assert!(!agent_enabled(&json!({})));

    let ct = json!({
        "hostname": "pihole",
        "net0": "name=eth0,bridge=vmbr0,firewall=1,gw=192.0.2.1,hwaddr=BC:24:11:00:00:10,ip=192.0.2.53/24,ip6=dhcp,type=veth",
        "net1": "name=eth1,bridge=vmbr1,hwaddr=BC:24:11:00:00:11,ip=dhcp,tag=4095,type=veth"
    });
    let nics = parse_guest_nics(&ct, GuestType::Container);
    assert_eq!(nics.len(), 2);
    assert_eq!(nics[0].mac, mac("bc:24:11:00:00:10"));
    assert_eq!(nics[0].addresses, ["192.0.2.53".parse::<IpAddr>().unwrap()]);
    assert!(nics[1].addresses.is_empty(), "dhcp is not an address");
    assert_eq!(nics[1].vlan, None, "4095 is not a VLAN");
    // A NIC without a usable MAC is not reported.
    assert!(parse_guest_nics(&json!({"net0": "virtio,bridge=vmbr0"}), GuestType::Vm).is_empty());
}

#[test]
fn guest_reported_addresses_by_mac() {
    let agent = json!({"result": [
        {"name": "lo", "hardware-address": "00:00:00:00:00:00",
         "ip-addresses": [{"ip-address": "127.0.0.1", "ip-address-type": "ipv4", "prefix": 8}]},
        {"name": "ens18", "hardware-address": "bc:24:11:00:00:01",
         "ip-addresses": [
            {"ip-address": "192.0.2.80", "ip-address-type": "ipv4", "prefix": 24},
            {"ip-address": "fe80::be24:11ff:fe00:1", "ip-address-type": "ipv6", "prefix": 64}
         ]}
    ]});
    let a = parse_agent_addresses(&agent);
    assert_eq!(a.len(), 1);
    assert_eq!(a[&mac("bc:24:11:00:00:01")].len(), 2);

    let lxc = json!([
        {"name": "lo", "hwaddr": "00:00:00:00:00:00", "inet": "127.0.0.1/8"},
        {"name": "eth0", "hwaddr": "bc:24:11:00:00:10", "inet": "192.0.2.53/24", "inet6": "2001:db8::53/64 fe80::1/64"}
    ]);
    let a = parse_lxc_addresses(&lxc);
    assert_eq!(
        a[&mac("bc:24:11:00:00:10")],
        vec![
            "192.0.2.53".parse::<IpAddr>().unwrap(),
            "2001:db8::53".parse().unwrap(),
            "fe80::1".parse().unwrap(),
        ]
    );
}

#[test]
fn mac_names() {
    assert_eq!(
        mac_from_name("enxac1f6b00d7fc"),
        Some(mac("ac:1f:6b:00:d7:fc"))
    );
    assert_eq!(mac_from_name("enx01005e000001"), None, "multicast");
    assert_eq!(mac_from_name("enxzz1f6bb9d7fc"), None);
    assert_eq!(mac_from_name("eno1"), None);
}
