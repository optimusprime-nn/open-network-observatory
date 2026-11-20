//! `ono demo`: a synthetic network in a throwaway database, with live
//! generated NetFlow, for trying the dashboard without touching a network.
//! Nothing is probed: discovery is disabled and all data is invented.

use ono_core::inventory::{
    DeviceKind, FdbFacts, Guest, GuestNic, GuestType, HostBridge, HostObservation, HypervisorHost,
    InterfaceFacts, Mac, NeighborFacts, NeighborProtocol, ObservationSource, SnmpFacts,
};
use ono_core::netflow::builder::{PacketBuilder, STANDARD_V4_TEMPLATE, V4Record};
use ono_store::{Store, now_ms};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

fn mac(i: u32) -> Mac {
    let b = i.to_be_bytes();
    Mac([0x02, 0x00, b[0], b[1], b[2], b[3]])
}

fn ip(n: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 20, 0, n))
}

fn snmp(name: &str, kind: DeviceKind, vendor: &str) -> SnmpFacts {
    SnmpFacts {
        sys_name: Some(name.into()),
        sys_descr: Some(format!("{vendor} demo device")),
        kind,
        vendor: Some(vendor.into()),
        uptime_s: Some(86_400 * 12),
        ..Default::default()
    }
}

fn neighbor(
    local: &str,
    name: &str,
    chassis: u32,
    port: &str,
    mgmt: u8,
    kind: DeviceKind,
) -> NeighborFacts {
    NeighborFacts {
        protocol: NeighborProtocol::Lldp,
        local_port: local.into(),
        remote_name: Some(name.into()),
        remote_chassis_mac: Some(mac(chassis)),
        remote_port: Some(port.into()),
        remote_mgmt_ip: Some(ip(mgmt)),
        remote_descr: None,
        remote_kind: kind,
    }
}

fn ifaces(prefix: &str, n: u32, base_mac: u32) -> Vec<InterfaceFacts> {
    (1..=n)
        .map(|i| InterfaceFacts {
            index: i,
            name: format!("{prefix}{i}"),
            descr: format!("{prefix}{i}"),
            mac: Some(mac(base_mac + i)),
            speed_bps: Some(1_000_000_000),
            oper_up: Some(i % 5 != 0),
            in_octets: Some(u64::from(i) * 1_000_000),
            out_octets: Some(u64::from(i) * 2_000_000),
            ..Default::default()
        })
        .collect()
}

/// Seed the inventory: firewall, core switch, two access switches, an AP,
/// servers, workstations, printers and IoT hosts.
pub fn seed(store: &Store) {
    let now = now_ms() as u64;
    let mut obs = Vec::new();
    let host = |n: u8, m: u32, ports: &[u16]| {
        let mut o = HostObservation::new(ip(n), ObservationSource::Probe, now);
        o.mac = Some(mac(m));
        o.open_tcp_ports = ports.to_vec();
        o.hostname = Some(format!("host-{n}.demo.lan"));
        o
    };
    // End hosts first so switch FDB entries resolve to them.
    for n in 10..=14u8 {
        obs.push(host(n, 1000 + u32::from(n), &[22, 443]));
    }
    for n in 30..=45u8 {
        obs.push(host(n, 1000 + u32::from(n), &[135, 445, 3389]));
    }
    obs.push(host(60, 1060, &[9100, 80]));
    obs.push(host(61, 1061, &[9100, 631]));
    for n in 70..=76u8 {
        obs.push(host(n, 1000 + u32::from(n), &[80]));
    }

    let mut fw = HostObservation::new(ip(1), ObservationSource::Snmp, now);
    let mut f = snmp("edge-fw", DeviceKind::Firewall, "OPNsense");
    f.interfaces = ifaces("igb", 4, 100);
    f.neighbors = vec![neighbor(
        "igb1",
        "core-sw",
        200,
        "Te1/0/1",
        2,
        DeviceKind::Switch,
    )];
    f.arp = (10..=76u8)
        .filter(|n| {
            (10..=14).contains(n)
                || (30..=45).contains(n)
                || (60..=61).contains(n)
                || (70..=76).contains(n)
        })
        .map(|n| (ip(n), mac(1000 + u32::from(n))))
        .collect();
    fw.mac = Some(mac(101));
    fw.snmp = Some(f);
    obs.push(fw);

    let mut core = HostObservation::new(ip(2), ObservationSource::Snmp, now);
    let mut c = snmp("core-sw", DeviceKind::Switch, "Cisco");
    c.interfaces = ifaces("Te1/0/", 12, 200);
    c.neighbors = vec![
        neighbor("Te1/0/1", "edge-fw", 100, "igb1", 1, DeviceKind::Firewall),
        neighbor(
            "Te1/0/2",
            "access-sw1",
            300,
            "Gi1/0/49",
            3,
            DeviceKind::Switch,
        ),
        neighbor(
            "Te1/0/3",
            "access-sw2",
            400,
            "Gi1/0/49",
            4,
            DeviceKind::Switch,
        ),
        neighbor(
            "Te1/0/4",
            "wifi-ap1",
            500,
            "eth0",
            5,
            DeviceKind::AccessPoint,
        ),
    ];
    c.fdb = (10..=14u8)
        .map(|n| FdbFacts {
            mac: mac(1000 + u32::from(n)),
            port: format!("Te1/0/{}", n - 4),
            vlan: Some(10),
        })
        .collect();
    core.mac = Some(mac(200));
    core.snmp = Some(c);
    obs.push(core);

    for (sw, mgmt, base, hosts) in [
        ("access-sw1", 3u8, 300u32, 30..=37u8),
        ("access-sw2", 4, 400, 38..=45),
    ] {
        let mut o = HostObservation::new(ip(mgmt), ObservationSource::Snmp, now);
        let mut s = snmp(sw, DeviceKind::Switch, "Aruba");
        s.interfaces = ifaces("Gi1/0/", 48, base);
        s.neighbors = vec![neighbor(
            "Gi1/0/49",
            "core-sw",
            200,
            &format!("Te1/0/{}", mgmt - 1),
            2,
            DeviceKind::Switch,
        )];
        s.fdb = hosts
            .clone()
            .map(|n| FdbFacts {
                mac: mac(1000 + u32::from(n)),
                port: format!("Gi1/0/{}", n - 29),
                vlan: Some(20),
            })
            .collect();
        if sw == "access-sw2" {
            s.fdb.push(FdbFacts {
                mac: mac(1060),
                port: "Gi1/0/20".into(),
                vlan: Some(20),
            });
            s.fdb.push(FdbFacts {
                mac: mac(1061),
                port: "Gi1/0/21".into(),
                vlan: Some(20),
            });
        }
        o.mac = Some(mac(base));
        o.snmp = Some(s);
        obs.push(o);
    }
    let mut ap = HostObservation::new(ip(5), ObservationSource::Snmp, now);
    let mut a = snmp("wifi-ap1", DeviceKind::AccessPoint, "Ubiquiti");
    a.neighbors = vec![neighbor(
        "eth0",
        "core-sw",
        200,
        "Te1/0/4",
        2,
        DeviceKind::Switch,
    )];
    ap.mac = Some(mac(500));
    ap.snmp = Some(a);
    obs.push(ap);
    store.record_discovery(obs, None);
    store.record_hypervisors(vec![demo_esxi(now)]);
    store.flush();
}

/// A VMware ESXi host with port groups and VMs, as the vSphere reader
/// reports one. Two of its VMs are hosts discovery already knows.
fn demo_esxi(now: u64) -> HypervisorHost {
    let pg = |name: &str, ports: &[&str], addresses: Vec<IpAddr>, vlan_aware: bool| HostBridge {
        name: name.into(),
        ports: ports.iter().map(|p| p.to_string()).collect(),
        addresses,
        vlan_aware,
    };
    let vm = |id: u32,
              name: &str,
              m: u32,
              bridge: &str,
              vlan: Option<u16>,
              addr: Option<u8>,
              running: bool| Guest {
        id,
        guest_type: GuestType::Vm,
        name: Some(name.into()),
        running,
        nics: vec![GuestNic {
            name: "Network adapter 1".into(),
            mac: mac(m),
            bridge: Some(bridge.into()),
            vlan,
            addresses: addr.map(ip).into_iter().collect(),
        }],
    };
    HypervisorHost {
        platform: "vmware".into(),
        cluster: Some("Demo".into()),
        name: "esx1.demo.lan".into(),
        addresses: vec![ip(20)],
        macs: vec![mac(1020), mac(1021)],
        bridges: vec![
            pg("Management Network", &["vmnic0"], vec![ip(20)], false),
            pg("VM Network", &["vmnic0"], Vec::new(), false),
            pg("Servers", &["vmnic1", "vmnic2"], Vec::new(), false),
            pg("Trunk", &["vmnic1", "vmnic2"], Vec::new(), true),
        ],
        guests: vec![
            vm(42, "web01", 1012, "VM Network", None, Some(12), true),
            vm(43, "db01", 1013, "Servers", Some(30), Some(13), true),
            vm(44, "build-agent", 1090, "Servers", Some(30), Some(90), true),
            vm(45, "lab-router", 1091, "Trunk", None, None, false),
        ],
        observed_ms: now,
    }
}

/// Send plausible traffic between demo hosts and "the internet" until stopped.
pub fn traffic(target: SocketAddr, stop: Arc<AtomicBool>) {
    thread::spawn(move || {
        let Ok(socket) = UdpSocket::bind("127.0.0.1:0") else {
            return;
        };
        let start = Instant::now();
        let mut x: u32 = 0x9e37_79b9;
        let mut rnd = move || {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x
        };
        let servers = [10u8, 11, 12, 13, 14];
        let clients: Vec<u8> = (30..=45).chain(60..=61).chain(70..=76).collect();
        let mut seq = 0u32;
        while !stop.load(Ordering::Relaxed) {
            seq += 1;
            let mut b = PacketBuilder::new(seq, 1)
                .uptime(start.elapsed().as_millis() as u32 + 3_600_000)
                .unix_secs((now_ms() / 1000) as u32);
            if seq % 20 == 1 {
                b = b.template(256, STANDARD_V4_TEMPLATE);
            }
            let recs: Vec<Vec<u8>> = (0..20)
                .map(|_| {
                    let r = rnd();
                    let client = clients[r as usize % clients.len()];
                    let (dst, port) = if r % 3 == 0 {
                        (
                            Ipv4Addr::new(10, 20, 0, servers[(r >> 8) as usize % servers.len()]),
                            [443u16, 445, 22, 3306][(r >> 12) as usize % 4],
                        )
                    } else {
                        (
                            Ipv4Addr::new(
                                [93, 151, 142, 104][(r >> 4) as usize % 4],
                                (r >> 9) as u8,
                                (r >> 17) as u8,
                                10,
                            ),
                            [443u16, 80, 53][(r >> 6) as usize % 3],
                        )
                    };
                    V4Record {
                        src: Ipv4Addr::new(10, 20, 0, client),
                        dst,
                        src_port: 49152 + (r % 16000) as u16,
                        dst_port: port,
                        protocol: if port == 53 { 17 } else { 6 },
                        tcp_flags: 0x1b,
                        input_if: 2,
                        output_if: 1,
                        bytes: u64::from(r % 900_000 + 500) * if client == 45 { 20 } else { 1 },
                        packets: u64::from(r % 700 + 1),
                        first_ms: 3_590_000,
                        last_ms: 3_600_000,
                    }
                    .encode()
                })
                .collect();
            let _ = socket.send_to(&b.data(256, &recs).build(), target);
            thread::sleep(Duration::from_millis(200));
        }
    });
}

/// Invented availability history and events so the monitoring views have
/// something to show. The live monitor is disabled in demo mode.
pub fn seed_monitoring(store: &Store) {
    use ono_store::{CheckResult, Severity};
    let now = now_ms();
    let targets = store.monitor_targets().unwrap_or_default();
    for hours_ago in (1..=24).rev() {
        let t = now - hours_ago * 3_600_000;
        let checks: Vec<CheckResult> = targets
            .iter()
            .map(|d| {
                // access-sw2 had a short outage four hours ago.
                let ok = !(d.name == "access-sw2" && (4..=4).contains(&hours_ago));
                CheckResult {
                    device_id: d.device_id,
                    ok,
                    rtt_ms: ok.then_some(1 + (d.device_id as u32 * 7 + hours_ago as u32) % 9),
                    checked_ms: t,
                }
            })
            .collect();
        store.record_checks(checks, 1);
    }
    // wifi-ap1 is down right now.
    let now_checks: Vec<CheckResult> = targets
        .iter()
        .map(|d| {
            let ok = d.name != "wifi-ap1";
            CheckResult {
                device_id: d.device_id,
                ok,
                rtt_ms: ok.then_some(2),
                checked_ms: now,
            }
        })
        .collect();
    store.record_checks(now_checks, 1);
    let logs = [
        (
            "10.20.0.1",
            6u8,
            "filterlog",
            "5,,,1000000103,igb0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,203.0.113.7,10.20.0.10,51234,22,0,S",
        ),
        (
            "10.20.0.1",
            5,
            "openvpn",
            "client 'laptop' connected from 198.51.100.4",
        ),
        (
            "10.20.0.2",
            3,
            "%LINK-3-UPDOWN",
            "Interface TenGigabitEthernet1/0/7, changed state to down",
        ),
        (
            "10.20.0.2",
            5,
            "%LINEPROTO-5-UPDOWN",
            "Line protocol on Interface TenGigabitEthernet1/0/7, changed state to down",
        ),
        (
            "10.20.0.3",
            4,
            "STP",
            "Topology change on VLAN 20 from port Gi1/0/12",
        ),
        (
            "10.20.0.10",
            6,
            "sshd",
            "Accepted publickey for admin from 10.20.0.30 port 50522",
        ),
        (
            "10.20.0.11",
            3,
            "kernel",
            "nvme0: I/O 123 QID 4 timeout, aborting",
        ),
    ];
    store.submit_syslog(
        logs.iter()
            .enumerate()
            .map(|(i, (ip, sev, app, msg))| ono_store::SyslogMessage {
                ts: now - (logs.len() - i) as i64 * 95_000,
                source_ip: (*ip).into(),
                facility: Some(16),
                severity: Some(*sev),
                host: None,
                app: Some((*app).into()),
                message: (*msg).into(),
                raise_event: *sev <= 3,
            })
            .collect(),
    );
    store.add_event(
        "new_device",
        Severity::Warning,
        None,
        "New device: host-76.demo.lan",
        "host-76.demo.lan (10.20.0.76) appeared on the network.",
    );
    store.add_event(
        "interface_down",
        Severity::Warning,
        None,
        "Gi1/0/5 on access-sw1 went down",
        "Interface operational status changed to down.",
    );
    store.flush();
}

/// Service checks for the demo: the demo's own dashboard (passes), a DNS
/// name of this machine, and a port nothing listens on (fails), with a day
/// of invented history. Only loopback is contacted.
pub fn seed_services(store: &Store, listen: SocketAddr) {
    use ono_store::{NewService, ServiceResult};
    let server = store
        .devices("", 500, 0, 3_600_000)
        .unwrap_or_default()
        .into_iter()
        .find(|d| d.kind == "server")
        .map(|d| d.id);
    let check = |name: &str, kind: &str, target: String, options: &str, device: Option<i64>| {
        store
            .create_service(&NewService {
                device_id: device,
                name: name.into(),
                kind: kind.into(),
                target,
                options: options.into(),
                interval_s: 60,
                timeout_ms: 3000,
                fail_threshold: 2,
                enabled: true,
            })
            .ok()
    };
    let web = check(
        "Dashboard health",
        "http",
        format!("http://{listen}/api/v1/health"),
        r#"{"keyword":"ok"}"#,
        server,
    );
    let port = check("Dashboard port", "tcp", listen.to_string(), "{}", None);
    let dns = check("Resolve localhost", "dns", "localhost".into(), "{}", None);
    let backup = check("Backup agent", "tcp", "127.0.0.1:9".into(), "{}", server);
    let now = now_ms();
    for hours_ago in (1..=24).rev() {
        let t = now - hours_ago * 3_600_000;
        let ok = |ms| ServiceResult {
            ok: true,
            rtt_ms: Some(ms),
            detail: "demo history".into(),
            cert_expires_ms: None,
        };
        for id in [web, port, dns].into_iter().flatten() {
            let _ = store.record_service(id, &ok(3 + hours_ago % 5), t, None);
        }
        if let Some(id) = backup {
            let r = if hours_ago > 3 {
                ok(2)
            } else {
                ServiceResult {
                    ok: false,
                    rtt_ms: None,
                    detail: "connection refused".into(),
                    cert_expires_ms: None,
                }
            };
            let _ = store.record_service(id, &r, t, None);
        }
    }
}

/// Profile the demo's backup jobs use: loopback only, so "Run now" fails
/// harmlessly instead of reaching a real network.
pub fn demo_backup_profile() -> crate::config::BackupProfile {
    crate::config::BackupProfile {
        name: "demo (loopback only)".into(),
        kind: "http".into(),
        ..Default::default()
    }
}

/// Configuration backups with a few invented versions.
pub fn seed_backups(store: &Store) {
    use ono_store::NewBackup;
    let devices = store.devices("", 500, 0, 3_600_000).unwrap_or_default();
    let of = |kind: &str| devices.iter().find(|d| d.kind == kind).map(|d| d.id);
    let job = |name: &str, device: Option<i64>| {
        store
            .create_backup(&NewBackup {
                device_id: device,
                name: name.into(),
                profile: demo_backup_profile().name,
                target: "http://127.0.0.1:9/config".into(),
                interval_hours: 24,
                enabled: true,
            })
            .ok()
    };
    let base = "hostname core-sw\n!\nvlan 10\n name users\nvlan 20\n name servers\n!\n\
interface Te1/0/1\n description uplink edge-fw\n switchport mode trunk\n!\n\
interface Te1/0/2\n description access-sw1\n switchport mode trunk\n!\n\
interface Gi1/0/10\n switchport access vlan 10\n shutdown\n!\n\
snmp-server community ******** RO\nntp server 10.20.0.1\nlogging host 10.20.0.10\nend\n";
    let v2 = base.replace(
        "interface Gi1/0/10\n switchport access vlan 10\n shutdown\n",
        "interface Gi1/0/10\n description printer-2\n switchport access vlan 10\n",
    );
    let v3 = v2.replace(
        "vlan 20\n name servers\n",
        "vlan 20\n name servers\nvlan 30\n name cameras\n",
    );
    let now = now_ms();
    if let Some(id) = job("core-sw running-config", of("switch")) {
        for (days, text) in [(9, base.to_string()), (4, v2), (0, v3)] {
            let t = now - days * 86_400_000 - 5 * 3_600_000;
            let _ = store.record_backup(id, Ok(&text), t, 100);
        }
    }
    if let Some(id) = job("edge-fw config.xml", of("firewall")) {
        let xml = "<?xml version=\"1.0\"?>\n<opnsense>\n  <system>\n    <hostname>edge-fw</hostname>\n    <domain>demo.lan</domain>\n  </system>\n  <interfaces>\n    <lan><if>igb1</if><ipaddr>10.20.0.1</ipaddr><subnet>24</subnet></lan>\n  </interfaces>\n</opnsense>\n";
        let _ = store.record_backup(id, Ok(xml), now - 2 * 86_400_000, 100);
    }
    seed_compliance(store);
    seed_collector(store);
}

/// A remote collector at a branch office, as if it had just reported.
fn seed_collector(store: &Store) {
    use ono_store::{RemoteDevice, RemoteEvent};
    // A token nobody knows: the demo collector cannot really report.
    let Ok(id) = store.create_collector("branch-office", "demo-not-a-token") else {
        return;
    };
    let now = now_ms();
    let dev = |id: i64, name: &str, kind: &str, ip: &str, status: &str| RemoteDevice {
        id,
        name: name.into(),
        kind: kind.into(),
        ip: Some(ip.into()),
        site: Some("Branch office".into()),
        status: status.into(),
        last_seen: now - 30_000,
        snmp: kind != "printer",
        ..Default::default()
    };
    let devices = [
        dev(1, "branch-fw", "firewall", "10.50.0.1", "up"),
        dev(2, "branch-sw", "switch", "10.50.0.2", "up"),
        dev(3, "branch-ap", "access_point", "10.50.0.3", "up"),
        dev(4, "branch-printer", "printer", "10.50.0.20", "down"),
    ];
    let events = [RemoteEvent {
        id: 1,
        ts: now - 600_000,
        kind: "device_down".into(),
        severity: "warning".into(),
        subject: "branch-printer (10.50.0.20) is down".into(),
        message: "No answer for 3 checks.".into(),
    }];
    let summary = r#"{"devices":4,"devices_up":3,"open_alerts":1,"flows_last_hour":1200,"bytes_last_hour":48000000}"#;
    let mut devices = devices;
    devices[0].tags = vec!["edge".into()];
    devices[1].tags = vec!["core".into()];
    let link = |from: i64, to: i64, a: &str, b: &str| ono_store::RemoteLink {
        from,
        to,
        kind: "lldp".into(),
        from_port: a.into(),
        to_port: b.into(),
        confidence: "high".into(),
        bytes_per_s: 0,
    };
    let links = [
        link(1, 2, "port2", "Gi0/1"),
        link(2, 3, "Gi0/8", "eth0"),
        link(2, 4, "Gi0/12", "eth0"),
    ];
    // A day of branch traffic: busier in the day, quiet at night.
    let minute = now - now % 60_000;
    let traffic: Vec<ono_store::SeriesPoint> = (0..1440)
        .map(|i| {
            let t = minute - i * 60_000;
            let hour = (t / 3_600_000) % 24;
            let base = if (7..19).contains(&hour) {
                900_000
            } else {
                120_000
            };
            let wobble = ((i as f64 / 9.0).sin() * 60_000.0 + (i as f64 / 2.3).sin() * 25_000.0)
                as i64
                + 90_000;
            ono_store::SeriesPoint {
                t,
                bytes: base + wobble,
                packets: (base + wobble) / 700,
                flows: 15 + i % 11,
            }
        })
        .collect();
    use crate::federation::{TopEntry, TopLists};
    let entry = |key: &str,
                 label: Option<&str>,
                 peer: Option<(&str, Option<&str>)>,
                 port: Option<i64>,
                 bytes: i64| TopEntry {
        key: key.into(),
        label: label.map(String::from),
        peer: peer.map(|p| p.0.into()),
        peer_label: peer.and_then(|p| p.1.map(String::from)),
        protocol: Some(if port == Some(4500) { 17 } else { 6 }),
        port,
        bytes,
        packets: bytes / 900,
        flows: bytes / 40_000 + 1,
    };
    let top = TopLists {
        minutes: 60,
        talkers: vec![
            entry("10.50.0.1", Some("branch-fw"), None, None, 31_000_000),
            entry("10.50.0.31", None, None, None, 12_500_000),
            entry("10.50.0.3", Some("branch-ap"), None, None, 4_200_000),
        ],
        conversations: vec![
            entry(
                "10.50.0.31",
                None,
                Some(("203.0.113.80", None)),
                Some(443),
                12_000_000,
            ),
            entry(
                "10.50.0.1",
                Some("branch-fw"),
                Some(("198.51.100.7", None)),
                Some(4500),
                9_800_000,
            ),
        ],
        ports: vec![
            entry("6/443", None, None, Some(443), 28_000_000),
            entry("17/4500", None, None, Some(4500), 9_800_000),
        ],
        protocols: vec![entry("6", None, None, None, 36_000_000)],
    };
    let top = serde_json::to_string(&top).unwrap_or_default();
    let _ = store.record_report(
        id,
        ono_store::IncomingReport {
            version: env!("CARGO_PKG_VERSION"),
            source_ip: Some("192.0.2.50"),
            summary,
            devices: &devices,
            events: &events,
            traffic: &traffic,
            top: Some(&top),
            links: &links,
            dashboard_url: Some("https://branch-office.example:8787"),
        },
        now,
    );
}

/// A few rules from the templates, checked against the demo backups: the
/// core switch passes NTP and syslog and breaks the Telnet-free rule.
fn seed_compliance(store: &Store) {
    use ono_store::{CheckReason, NewRule};
    for id in [
        "ios-ntp",
        "ios-syslog",
        "snmp-no-rw",
        "ios-interface-descriptions",
        "ios-ssh-v2",
    ] {
        let Some(t) = crate::web_compliance::TEMPLATES.iter().find(|t| t.id == id) else {
            continue;
        };
        let _ = store.create_rule(&NewRule {
            name: t.name.into(),
            description: t.description.into(),
            severity: t.severity.into(),
            kind: t.kind.into(),
            patterns: t.patterns.iter().map(|p| p.to_string()).collect(),
            block: t.block.map(String::from),
            unless: t.unless.iter().map(|p| p.to_string()).collect(),
            ignore_case: t.ignore_case,
            scope_name: "*running-config*".into(),
            enabled: true,
            ..Default::default()
        });
    }
    let _ = store.check_compliance(None, None, CheckReason::RuleChanged, now_ms());
}
