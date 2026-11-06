//! Synthetic inventory: a firewall, a core switch, access switches with
//! LLDP uplinks and FDB tables, and end hosts, written through
//! `Store::record_discovery` exactly as a discovery pass would.
//!
//! End host `h` has address `synth::host_ip(h)`, so generated flows from
//! `pipeline` resolve to inventory devices.

use crate::report::{Table, Timing, bytes, int, ms, timing_table};
use crate::synth::host_ip;
use ono_core::inventory::{
    DeviceKind, FdbFacts, HostObservation, InterfaceFacts, Mac, NeighborFacts, NeighborProtocol,
    ObservationSource, SnmpFacts,
};
use ono_store::{DiscoveryRun, Store, StoreConfig, now_ms};
use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

const HOSTS_PER_SWITCH: u64 = 46;
const UPLINK: &str = "Gi1/0/48";

/// Shape of a synthetic network of `devices` devices.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Shape {
    pub devices: u64,
    pub access_switches: u64,
    pub hosts: u64,
    pub interfaces: u64,
    pub lldp_neighbors: u64,
    pub fdb_entries: u64,
    pub arp_entries: u64,
}

impl Shape {
    pub fn new(devices: u64) -> Self {
        let devices = devices.max(3);
        // Each access switch carries up to HOSTS_PER_SWITCH hosts.
        let access = (devices - 2).div_ceil(HOSTS_PER_SWITCH + 1).max(1);
        let hosts = devices - 2 - access;
        Self {
            devices,
            access_switches: access,
            hosts,
            interfaces: 4 + (access + 2) + access * 48,
            lldp_neighbors: 1 + (access + 1) + access,
            fdb_entries: hosts,
            arp_entries: hosts,
        }
    }
}

fn mac(kind: u8, i: u64) -> Mac {
    let b = (i as u32).to_be_bytes();
    Mac([0x02, kind, b[0], b[1], b[2], b[3]])
}

fn infra_ip(i: u64) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, (i >> 8) as u8, i as u8))
}

fn ifaces(prefix: &str, n: u64, kind: u8, base: u64) -> Vec<InterfaceFacts> {
    (1..=n)
        .map(|i| InterfaceFacts {
            index: i as u32,
            name: format!("{prefix}{i}"),
            descr: format!("{prefix}{i}"),
            mac: Some(mac(kind, base * 1000 + i)),
            speed_bps: Some(1_000_000_000),
            oper_up: Some(true),
            in_octets: Some(i * 1_000_000),
            out_octets: Some(i * 2_000_000),
            ..Default::default()
        })
        .collect()
}

fn lldp(local: &str, name: &str, chassis: Mac, port: &str, ip: IpAddr) -> NeighborFacts {
    NeighborFacts {
        protocol: NeighborProtocol::Lldp,
        local_port: local.into(),
        remote_name: Some(name.into()),
        remote_chassis_mac: Some(chassis),
        remote_port: Some(port.into()),
        remote_mgmt_ip: Some(ip),
        remote_descr: None,
        remote_kind: DeviceKind::Switch,
    }
}

fn snmp(name: String, kind: DeviceKind, vendor: &str) -> SnmpFacts {
    SnmpFacts {
        sys_name: Some(name),
        sys_descr: Some(format!("{vendor} synthetic benchmark device")),
        vendor: Some(vendor.into()),
        kind,
        uptime_s: Some(86_400),
        ..Default::default()
    }
}

/// One discovery pass worth of observations for `shape`.
pub fn observations(shape: &Shape, observed_ms: u64) -> Vec<HostObservation> {
    let mut obs = Vec::with_capacity(shape.devices as usize);
    const PORTS: [&[u16]; 4] = [&[22, 443], &[135, 445, 3389], &[9100, 80], &[80]];
    for h in 0..shape.hosts {
        let mut o = HostObservation::new(
            IpAddr::V4(host_ip(h)),
            ObservationSource::Probe,
            observed_ms,
        );
        o.mac = Some(mac(0x10, h));
        o.hostname = Some(format!("host-{h}.bench.lan"));
        o.open_tcp_ports = PORTS[(h % 4) as usize].to_vec();
        o.rtt_ms = Some(1);
        obs.push(o);
    }
    let fw_ip = infra_ip(1);
    let core_ip = infra_ip(2);
    let fw_mac = mac(0x01, 1);
    let core_mac = mac(0x01, 2);
    let access_name = |a: u64| format!("access-sw{a}");
    let access_ip = |a: u64| infra_ip(3 + a);
    let access_mac = |a: u64| mac(0x01, 3 + a);

    let mut fw = HostObservation::new(fw_ip, ObservationSource::Snmp, observed_ms);
    let mut f = snmp("edge-fw".into(), DeviceKind::Firewall, "OPNsense");
    f.interfaces = ifaces("igb", 4, 1, 1);
    f.neighbors = vec![lldp("igb1", "core-sw", core_mac, "Te1/0/1", core_ip)];
    f.arp = (0..shape.hosts)
        .map(|h| (IpAddr::V4(host_ip(h)), mac(0x10, h)))
        .collect();
    fw.mac = Some(fw_mac);
    fw.snmp = Some(f);
    obs.push(fw);

    let mut core = HostObservation::new(core_ip, ObservationSource::Snmp, observed_ms);
    let mut c = snmp("core-sw".into(), DeviceKind::Switch, "Cisco");
    c.interfaces = ifaces("Te1/0/", shape.access_switches + 2, 1, 2);
    c.neighbors = std::iter::once(lldp("Te1/0/1", "edge-fw", fw_mac, "igb1", fw_ip))
        .chain((0..shape.access_switches).map(|a| {
            lldp(
                &format!("Te1/0/{}", a + 2),
                &access_name(a),
                access_mac(a),
                UPLINK,
                access_ip(a),
            )
        }))
        .collect();
    core.mac = Some(core_mac);
    core.snmp = Some(c);
    obs.push(core);

    for a in 0..shape.access_switches {
        let mut o = HostObservation::new(access_ip(a), ObservationSource::Snmp, observed_ms);
        let mut s = snmp(access_name(a), DeviceKind::Switch, "Aruba");
        s.interfaces = ifaces("Gi1/0/", 48, 1, 3 + a);
        s.neighbors = vec![lldp(
            UPLINK,
            "core-sw",
            core_mac,
            &format!("Te1/0/{}", a + 2),
            core_ip,
        )];
        let first = a * HOSTS_PER_SWITCH;
        let last = (first + HOSTS_PER_SWITCH).min(shape.hosts);
        s.fdb = (first..last)
            .map(|h| FdbFacts {
                mac: mac(0x10, h),
                port: format!("Gi1/0/{}", h - first + 1),
                vlan: Some(10),
            })
            .collect();
        o.mac = Some(access_mac(a));
        o.snmp = Some(s);
        obs.push(o);
    }
    obs
}

/// Write one discovery pass and wait until it is committed.
pub fn seed(store: &Store, shape: &Shape) -> std::time::Duration {
    let started = now_ms();
    let obs = observations(shape, started as u64);
    let n = obs.len() as u64;
    let t = Instant::now();
    store.record_discovery(
        obs,
        Some(DiscoveryRun {
            started_ms: started,
            finished_ms: now_ms(),
            networks: "10.0.0.0/16, 10.1.0.0/16 (synthetic)".into(),
            hosts_probed: n,
            error: None,
        }),
    );
    store.flush();
    t.elapsed()
}

#[derive(Debug, Clone)]
pub struct InventoryOptions {
    pub devices: Vec<u64>,
    pub runs: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct InventoryResult {
    pub shape: Shape,
    pub devices_stored: i64,
    pub links_stored: i64,
    pub first_pass_ms: f64,
    pub repeat_pass_ms: f64,
    pub db_bytes: u64,
    pub db_bytes_after_close: u64,
    pub queries: Vec<Timing>,
}

const ONLINE_MS: i64 = 15 * 60_000;

/// Time the inventory-facing queries the dashboard issues.
pub fn query_timings(store: &Store, runs: usize) -> Result<Vec<Timing>, String> {
    let all = store
        .devices("", 5000, 0, ONLINE_MS)
        .map_err(|x| x.to_string())?;
    let switch = all.iter().find(|d| d.kind == "switch").map(|d| d.id);
    let host = all
        .iter()
        .find(|d| d.kind != "switch" && !d.snmp)
        .map(|d| d.id);
    let mut out = vec![
        Timing::measure("devices (list, limit 5000)", runs, || {
            store
                .devices("", 5000, 0, ONLINE_MS)
                .map(|v| v.len())
                .map_err(|x| x.to_string())
        })?,
        Timing::measure("devices (search \"host-12\")", runs, || {
            store
                .devices("host-12", 100, 0, ONLINE_MS)
                .map(|v| v.len())
                .map_err(|x| x.to_string())
        })?,
    ];
    if let Some(id) = switch {
        out.push(Timing::measure(
            "device detail (access switch)",
            runs,
            || {
                store
                    .device(id, ONLINE_MS)
                    .map(|d| d.map_or(0, |d| d.interfaces.len() + d.neighbors.len()))
                    .map_err(|x| x.to_string())
            },
        )?);
    }
    if let Some(id) = host {
        out.push(Timing::measure("device detail (end host)", runs, || {
            store
                .device(id, ONLINE_MS)
                .map(|d| d.map_or(0, |d| d.addresses.len() + d.top_peers.len()))
                .map_err(|x| x.to_string())
        })?);
    }
    out.push(Timing::measure("topology (15 min traffic)", runs, || {
        store
            .topology(ONLINE_MS, 15)
            .map(|t| t.nodes.len() + t.edges.len())
            .map_err(|x| x.to_string())
    })?);
    out.push(Timing::measure("overview", runs, || {
        store
            .overview(ONLINE_MS)
            .map(|o| o.kinds.len())
            .map_err(|x| x.to_string())
    })?);
    Ok(out)
}

pub fn run(opts: &InventoryOptions) -> Result<Vec<InventoryResult>, String> {
    let mut results = Vec::new();
    for &n in &opts.devices {
        let dir = tempfile::Builder::new()
            .prefix("ono-bench-inv-")
            .tempdir()
            .map_err(|e| e.to_string())?;
        let path = dir.path().join("bench.db");
        let store = Store::open(&path, StoreConfig::default()).map_err(|e| e.to_string())?;
        let shape = Shape::new(n);
        let first = seed(&store, &shape);
        let repeat = seed(&store, &shape);
        let overview = store.overview(ONLINE_MS).map_err(|e| e.to_string())?;
        let queries = query_timings(&store, opts.runs)?;
        let stats = store.stats();
        if stats.write_errors > 0 {
            return Err(format!(
                "store write errors: {} ({:?})",
                stats.write_errors, stats.last_error
            ));
        }
        store.close();
        let after = std::fs::metadata(&path).map_or(0, |m| m.len());
        results.push(InventoryResult {
            shape,
            devices_stored: overview.devices,
            links_stored: overview.links,
            first_pass_ms: ms(first),
            repeat_pass_ms: ms(repeat),
            db_bytes: stats.db_bytes,
            db_bytes_after_close: after,
            queries,
        });
    }
    Ok(results)
}

pub fn print(results: &[InventoryResult]) {
    for r in results {
        println!(
            "Inventory: {} devices requested ({} access switches, {} hosts, {} interfaces, {} LLDP, {} FDB, {} ARP entries)",
            int(r.shape.devices),
            int(r.shape.access_switches),
            int(r.shape.hosts),
            int(r.shape.interfaces),
            int(r.shape.lldp_neighbors),
            int(r.shape.fdb_entries),
            int(r.shape.arp_entries)
        );
        let mut t = Table::new(&["measure", "value"]);
        t.row(vec!["devices stored".into(), int(r.devices_stored as u64)]);
        t.row(vec![
            "links stored (non-ARP)".into(),
            int(r.links_stored as u64),
        ]);
        t.row(vec![
            "first discovery pass commit".into(),
            format!("{:.1} ms", r.first_pass_ms),
        ]);
        t.row(vec![
            "repeat discovery pass commit".into(),
            format!("{:.1} ms", r.repeat_pass_ms),
        ]);
        t.row(vec!["database (main + WAL)".into(), bytes(r.db_bytes)]);
        t.row(vec![
            "database after close".into(),
            bytes(r.db_bytes_after_close),
        ]);
        t.print();
        println!();
        timing_table(&r.queries).print();
        println!();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shape_counts_add_up() {
        for n in [3, 10, 100, 1000, 5000] {
            let s = Shape::new(n);
            assert_eq!(2 + s.access_switches + s.hosts, s.devices, "{s:?}");
            assert!(s.hosts <= s.access_switches * HOSTS_PER_SWITCH, "{s:?}");
            assert_eq!(observations(&s, 1).len() as u64, s.devices);
        }
    }

    #[test]
    fn seeded_inventory_is_stored_with_links() {
        let r = run(&InventoryOptions {
            devices: vec![100],
            runs: 1,
        })
        .unwrap();
        let r = &r[0];
        assert_eq!(r.devices_stored as u64, r.shape.devices);
        // LLDP links: firewall-core plus core-access; FDB edges per host.
        assert!(
            r.links_stored as u64 >= 1 + r.shape.access_switches + r.shape.hosts,
            "{r:?}"
        );
    }
}
