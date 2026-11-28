//! Scheduled and on-demand discovery: ICMP/TCP sweep, ARP, reverse DNS and
//! SNMP (system, interfaces, LLDP/CDP, bridge FDB, ARP of routers/switches).

use crate::{config::Config, net, snmp};
use ono_core::inventory::{HostObservation, ObservationSource};
use ono_store::{DiscoveryRun, Store, now_ms};
use serde::Serialize;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr, TcpStream},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{self, RecvTimeoutError, SyncSender},
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Default, Serialize)]
pub struct Status {
    pub running: bool,
    pub phase: String,
    pub networks: Vec<String>,
    pub probed: usize,
    pub total: usize,
    pub found: usize,
    pub started_ms: Option<i64>,
    pub last_finished_ms: Option<i64>,
    pub last_error: Option<String>,
    pub icmp: bool,
    pub next_run_ms: Option<i64>,
}

pub struct Engine {
    pub status: Arc<Mutex<Status>>,
    trigger: SyncSender<Option<Vec<String>>>,
}

impl Engine {
    /// Start the scheduler thread (and the SNMP interface poller).
    pub fn spawn(
        config: Arc<RwLock<Config>>,
        store: Arc<Store>,
        shutdown: Arc<AtomicBool>,
    ) -> Self {
        let status = Arc::new(Mutex::new(Status::default()));
        let (trigger, rx) = mpsc::sync_channel::<Option<Vec<String>>>(4);
        {
            let status = status.clone();
            let config = config.clone();
            let store = store.clone();
            let shutdown = shutdown.clone();
            thread::Builder::new()
                .name("ono-discovery".into())
                .spawn(move || {
                    // First pass shortly after start so the map fills quickly.
                    let mut next = Instant::now() + Duration::from_secs(3);
                    loop {
                        if shutdown.load(Ordering::Relaxed) {
                            break;
                        }
                        let cfg = config.read().map(|c| c.clone()).unwrap_or_default();
                        let interval = Duration::from_secs(cfg.discovery.interval_minutes * 60);
                        let scheduled = cfg.discovery.enabled && cfg.discovery.interval_minutes > 0;
                        if let Ok(mut s) = status.lock() {
                            s.next_run_ms = scheduled.then(|| {
                                now_ms()
                                    + next.saturating_duration_since(Instant::now()).as_millis()
                                        as i64
                            });
                        }
                        let wait = if scheduled {
                            next.saturating_duration_since(Instant::now())
                                .min(Duration::from_secs(1))
                        } else {
                            Duration::from_secs(1)
                        };
                        let requested = match rx.recv_timeout(wait) {
                            Ok(nets) => Some(nets),
                            Err(RecvTimeoutError::Timeout) => None,
                            Err(RecvTimeoutError::Disconnected) => break,
                        };
                        let due = scheduled && Instant::now() >= next;
                        if requested.is_none() && !due {
                            continue;
                        }
                        let networks = requested.flatten().unwrap_or_default();
                        run_pass(&cfg, &store, &status, &shutdown, networks);
                        next = Instant::now() + interval.max(Duration::from_secs(60));
                    }
                })
                .expect("spawn discovery thread");
        }
        thread::Builder::new()
            .name("ono-snmp-poll".into())
            .spawn(move || {
                let mut last = Instant::now();
                while !shutdown.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_secs(1));
                    let cfg = config.read().map(|c| c.snmp.clone()).unwrap_or_default();
                    if !cfg.enabled
                        || cfg.poll_minutes == 0
                        || last.elapsed() < Duration::from_secs(cfg.poll_minutes * 60)
                    {
                        continue;
                    }
                    last = Instant::now();
                    for (id, ip) in store.snmp_targets().unwrap_or_default() {
                        if shutdown.load(Ordering::Relaxed) {
                            break;
                        }
                        if let Ok(ip) = ip.parse()
                            && let Some(ifaces) = snmp::poll_interfaces(ip, &cfg)
                        {
                            store.record_interfaces(id, ifaces);
                        }
                    }
                }
            })
            .expect("spawn snmp poll thread");
        Self { status, trigger }
    }

    /// Request a pass now. Returns false if one is already queued.
    pub fn run_now(&self, networks: Option<Vec<String>>) -> bool {
        self.trigger.try_send(networks).is_ok()
    }

    pub fn status(&self) -> Status {
        self.status.lock().map(|s| s.clone()).unwrap_or_default()
    }
}

fn set(status: &Mutex<Status>, f: impl FnOnce(&mut Status)) {
    if let Ok(mut s) = status.lock() {
        f(&mut s);
    }
}

/// One discovery pass. Public for the `ono discover` CLI.
pub fn run_pass(
    cfg: &Config,
    store: &Store,
    status: &Mutex<Status>,
    cancel: &AtomicBool,
    networks: Vec<String>,
) -> Vec<HostObservation> {
    let d = &cfg.discovery;
    let started = now_ms();
    let networks = if !networks.is_empty() {
        networks
    } else if !d.networks.is_empty() {
        d.networks.clone()
    } else {
        net::local_subnets()
    };
    let icmp = d.icmp && net::icmp_available();
    set(status, |s| {
        *s = Status {
            running: true,
            phase: "sweep".into(),
            networks: networks.clone(),
            started_ms: Some(started),
            last_finished_ms: s.last_finished_ms,
            icmp,
            ..Default::default()
        }
    });
    let hosts = match net::expand(&networks, &d.exclude, d.max_hosts) {
        Ok(h) => h,
        Err(e) => {
            set(status, |s| {
                s.running = false;
                s.last_error = Some(e.clone());
                s.last_finished_ms = Some(now_ms());
            });
            store.record_discovery(
                Vec::new(),
                Some(DiscoveryRun {
                    started_ms: started,
                    finished_ms: now_ms(),
                    networks: networks.join(", "),
                    hosts_probed: 0,
                    error: Some(e),
                }),
            );
            return Vec::new();
        }
    };
    set(status, |s| s.total = hosts.len());
    let timeout = Duration::from_millis(d.timeout_ms.max(50));
    let local: Vec<IpAddr> = net::local_addresses();
    let scope = net::Scope::new(&networks, &d.exclude);
    let probe = |ip: IpAddr| -> (Option<Duration>, Vec<u16>) {
        let rtt = if icmp { net::ping(ip, timeout) } else { None };
        let ports = d
            .tcp_ports
            .iter()
            .copied()
            .filter(|&p| TcpStream::connect_timeout(&SocketAddr::new(ip, p), timeout).is_ok())
            .collect();
        (rtt, ports)
    };
    let next = AtomicUsize::new(0);
    let probed = AtomicUsize::new(0);
    let found: Mutex<Vec<HostObservation>> = Mutex::new(Vec::new());

    thread::scope(|s| {
        for _ in 0..d.workers.clamp(1, 1024).min(hosts.len().max(1)) {
            s.spawn(|| {
                while !cancel.load(Ordering::Relaxed) {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&ip) = hosts.get(i) else { break };
                    let (rtt, ports) = probe(ip);
                    let n = probed.fetch_add(1, Ordering::Relaxed) + 1;
                    set(status, |s| s.probed = n);
                    if rtt.is_none() && ports.is_empty() {
                        continue;
                    }
                    let mut o = HostObservation::new(ip, ObservationSource::Probe, now_ms() as u64);
                    o.rtt_ms = rtt.map(|r| r.as_millis() as u32);
                    o.open_tcp_ports = ports;
                    if let Ok(mut f) = found.lock() {
                        f.push(o);
                        let len = f.len();
                        set(status, |s| s.found = len);
                    }
                }
            });
        }
    });
    let mut found = found.into_inner().unwrap_or_default();
    let mut index: HashMap<IpAddr, usize> =
        found.iter().enumerate().map(|(i, o)| (o.ip, i)).collect();

    // Layer 2: the neighbor cache now holds MACs for everything that answered,
    // plus hosts that ignore ICMP/TCP but still answered ARP.
    if d.arp {
        set(status, |s| s.phase = "arp".into());
        for (ip, mac) in net::arp_table() {
            if !scope.contains(ip) {
                continue;
            }
            match index.get(&ip) {
                Some(&i) => found[i].mac = Some(mac),
                None => {
                    let mut o =
                        HostObservation::new(ip, ObservationSource::LocalArp, now_ms() as u64);
                    o.mac = Some(mac);
                    index.insert(ip, found.len());
                    found.push(o);
                }
            }
        }
    }

    // IPv6 neighbors (global and unique-local): those inside an IPv6 network
    // of the scope, and those whose MAC belongs to a host found above (a
    // dual-stack device found over IPv4). Excluded addresses stay out. New
    // ones are probed like swept hosts.
    if d.ipv6 {
        set(status, |s| s.phase = "ipv6".into());
        let macs: std::collections::HashSet<_> = found.iter().filter_map(|o| o.mac).collect();
        let mut fresh = Vec::new();
        for (ip, mac) in net::ipv6_neighbors() {
            if scope.excludes(ip) || !(scope.contains(ip) || macs.contains(&mac)) {
                continue;
            }
            match index.get(&ip) {
                Some(&i) => found[i].mac = Some(mac),
                None => {
                    let mut o =
                        HostObservation::new(ip, ObservationSource::LocalArp, now_ms() as u64);
                    o.mac = Some(mac);
                    index.insert(ip, found.len());
                    fresh.push(found.len());
                    found.push(o);
                }
            }
        }
        let next = AtomicUsize::new(0);
        // (index into found, round trip, open ports)
        type Probed = (usize, Option<Duration>, Vec<u16>);
        let results: Mutex<Vec<Probed>> = Mutex::new(Vec::new());
        thread::scope(|s| {
            for _ in 0..d.workers.clamp(1, 256).min(fresh.len()) {
                s.spawn(|| {
                    while !cancel.load(Ordering::Relaxed) {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(&f) = fresh.get(i) else { break };
                        let (rtt, ports) = probe(found[f].ip);
                        if let Ok(mut r) = results.lock() {
                            r.push((f, rtt, ports));
                        }
                    }
                });
            }
        });
        for (f, rtt, ports) in results.into_inner().unwrap_or_default() {
            found[f].rtt_ms = rtt.map(|r| r.as_millis() as u32);
            found[f].open_tcp_ports = ports;
        }
    }

    // Multicast fingerprinting (mDNS, SSDP) also reveals hosts that ignore
    // ICMP and TCP probes; add in-scope responders.
    let (oui, mc) = if d.identify {
        set(status, |s| s.phase = "fingerprint".into());
        let dir = store
            .path()
            .parent()
            .map(std::path::Path::to_path_buf)
            .unwrap_or_default();
        let oui = d.mac_vendor.then(|| crate::identify::load_oui(&dir));
        let mc = crate::identify::multicast_sweep(Duration::from_millis(1500), d.mdns, d.ssdp);
        let mut extra: Vec<IpAddr> = mc.mdns.keys().chain(mc.ssdp.keys()).copied().collect();
        extra.sort();
        extra.dedup();
        for ip in extra {
            if scope.contains(ip) && !index.contains_key(&ip) {
                index.insert(ip, found.len());
                found.push(HostObservation::new(
                    ip,
                    ObservationSource::Probe,
                    now_ms() as u64,
                ));
            }
        }
        (Some(oui), mc)
    } else {
        (None, crate::identify::Multicast::default())
    };

    // Names, fingerprints and SNMP, in parallel over what was found.
    set(status, |s| {
        s.phase = if cfg.snmp.enabled { "snmp" } else { "names" }.into();
        s.found = found.len();
    });
    let next = AtomicUsize::new(0);
    // A dual-stack device is asked over SNMP once, at its IPv4 address.
    let ipv4_macs: std::collections::HashSet<_> = found
        .iter()
        .filter(|o| o.ip.is_ipv4())
        .filter_map(|o| o.mac)
        .collect();
    let cells: Vec<Mutex<&mut HostObservation>> = found.iter_mut().map(Mutex::new).collect();
    thread::scope(|scope| {
        for _ in 0..d.workers.clamp(1, 64).min(cells.len().max(1)) {
            scope.spawn(|| {
                while !cancel.load(Ordering::Relaxed) {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(cell) = cells.get(i) else { break };
                    let Ok(mut o) = cell.lock() else { continue };
                    if d.reverse_dns {
                        o.hostname = net::reverse_dns(o.ip);
                    }
                    if let Some(oui) = &oui {
                        crate::identify::enrich(
                            &mut o,
                            d,
                            oui.as_ref(),
                            &mc,
                            Duration::from_millis(400),
                        );
                    }
                    if cfg.snmp.enabled
                        && !local.contains(&o.ip)
                        && !(o.ip.is_ipv6() && o.mac.is_some_and(|m| ipv4_macs.contains(&m)))
                        && let Some(facts) = snmp::probe(o.ip, &cfg.snmp)
                    {
                        o.vendor = o.vendor.take().or_else(|| facts.vendor.clone());
                        o.snmp = Some(facts);
                    }
                }
            });
        }
    });
    drop(cells);

    set(status, |s| s.phase = "saving".into());
    store.record_discovery(
        found.clone(),
        Some(DiscoveryRun {
            started_ms: started,
            finished_ms: now_ms(),
            networks: networks.join(", "),
            hosts_probed: probed.load(Ordering::Relaxed) as u64,
            error: cancel
                .load(Ordering::Relaxed)
                .then(|| "cancelled".to_string()),
        }),
    );
    set(status, |s| {
        s.running = false;
        s.phase = "idle".into();
        s.last_finished_ms = Some(now_ms());
        s.last_error = None;
    });
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pass over an IPv6 target: ::1 with a listening TCP port is found,
    /// with the port; excluded addresses and unlisted ports are not.
    #[test]
    fn sweeps_an_ipv6_target_on_loopback() {
        let listener = std::net::TcpListener::bind("[::1]:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("d.db"), Default::default()).unwrap();
        let mut cfg = Config::default();
        let d = &mut cfg.discovery;
        d.networks = vec!["::1/128".into(), "::2/127".into()];
        d.exclude = vec!["::2/128".into()];
        d.tcp_ports = vec![port];
        d.icmp = false;
        d.arp = false;
        d.ipv6 = false;
        d.identify = false;
        d.reverse_dns = false;
        d.timeout_ms = 300;
        cfg.snmp.enabled = false;
        let status = Mutex::new(Status::default());
        let found = run_pass(&cfg, &store, &status, &AtomicBool::new(false), Vec::new());
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].ip, "::1".parse::<IpAddr>().unwrap());
        assert_eq!(found[0].open_tcp_ports, vec![port]);
        let st = status.lock().unwrap().clone();
        // ::1, and ::3 of ::2/127 (::2 excluded).
        assert_eq!((st.total, st.probed, st.found), (2, 2, 1));
        store.flush();
        let devices = store.devices("", 10, 0, 600_000).unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].ip.as_deref(), Some("::1"));
    }
}
