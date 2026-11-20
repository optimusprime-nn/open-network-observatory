//! Proxmox VE: hosts, bridges and guests read from the API with a read-only
//! token, so guests hang off the right host and bridge on the map and the
//! hosts' NICs count as one device.
//!
//! Requests, all GET (the PVEAuditor role is enough; the guest agent needs
//! VM.GuestAgent.Audit on Proxmox VE 9, VM.Monitor on 8):
//!
//! - `/cluster/status` (or `/nodes` on a host that refuses it): the nodes
//! - `/nodes/{node}/network`: bridges, their ports, the host's addresses and,
//!   from systemd's `enx…` alternative names, its NIC MACs
//! - `/nodes/{node}/qemu`, `/nodes/{node}/lxc` and each guest's `config`:
//!   the virtual NICs (`net0: virtio=BC:24:11:…,bridge=vmbr0,tag=20`)
//! - for running guests, their addresses: the QEMU guest agent's
//!   `network-get-interfaces`, a container's `interfaces`
//!
//! Parsing works on `serde_json::Value` and is independent of the network.

use crate::config::{Proxmox, ProxmoxServer};
use ono_core::inventory::{Guest, GuestNic, GuestType, HostBridge, HypervisorHost, Mac};
use ono_store::{Store, now_ms};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::HashMap,
    io::Read,
    net::IpAddr,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, RecvTimeoutError, SyncSender},
    },
    thread,
    time::{Duration, Instant},
};

/// Largest API answer read (a node with thousands of guests is well below).
const MAX_BODY: u64 = 8 << 20;
const MAX_NODES: usize = 128;
const MAX_GUESTS_PER_NODE: usize = 4096;
const MAX_NICS_PER_GUEST: usize = 32;

/// What the last read of each server found, for the settings page.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ServerStatus {
    pub url: String,
    pub ok: bool,
    pub error: Option<String>,
    /// Nodes that could not be read (offline, or refused).
    pub warnings: Vec<String>,
    pub cluster: Option<String>,
    pub nodes: usize,
    pub guests: usize,
    pub last_poll_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Status {
    pub enabled: bool,
    pub running: bool,
    pub next_poll_ms: Option<i64>,
    pub servers: Vec<ServerStatus>,
}

pub type SharedStatus = Arc<Mutex<Status>>;

/// Requests a read now; false if one is already queued.
#[derive(Clone)]
pub struct Trigger(SyncSender<()>);

impl Trigger {
    /// A trigger nothing listens to (tests).
    #[cfg(test)]
    pub fn detached() -> Self {
        Self(mpsc::sync_channel(1).0)
    }

    pub fn poll_now(&self) -> bool {
        self.0.try_send(()).is_ok()
    }
}

/// Start the poller thread: a first read shortly after start, then every
/// `poll_minutes`, and whenever triggered.
pub fn spawn(
    config: Arc<RwLock<crate::config::Config>>,
    store: Arc<Store>,
    shutdown: Arc<AtomicBool>,
) -> (SharedStatus, Trigger) {
    let status: SharedStatus = Arc::default();
    let (tx, rx) = mpsc::sync_channel::<()>(1);
    let st = status.clone();
    thread::Builder::new()
        .name("ono-proxmox".into())
        .spawn(move || {
            let mut next = Instant::now() + Duration::from_secs(10);
            while !shutdown.load(Ordering::Relaxed) {
                let cfg = config.read().map(|c| c.proxmox.clone()).unwrap_or_default();
                let scheduled = cfg.enabled && !cfg.servers.is_empty();
                if let Ok(mut s) = st.lock() {
                    s.enabled = scheduled;
                    s.next_poll_ms = scheduled.then(|| {
                        now_ms() + next.saturating_duration_since(Instant::now()).as_millis() as i64
                    });
                }
                let requested = match rx.recv_timeout(Duration::from_secs(1)) {
                    Ok(()) => true,
                    Err(RecvTimeoutError::Timeout) => false,
                    Err(RecvTimeoutError::Disconnected) => break,
                };
                if !scheduled || (!requested && Instant::now() < next) {
                    continue;
                }
                if let Ok(mut s) = st.lock() {
                    s.running = true;
                }
                let (hosts, servers) = poll(&cfg);
                if !hosts.is_empty() {
                    store.record_hypervisors(hosts);
                }
                if let Ok(mut s) = st.lock() {
                    s.running = false;
                    s.servers = servers;
                }
                next = Instant::now() + Duration::from_secs(cfg.poll_minutes.max(1) * 60);
            }
        })
        .expect("spawn proxmox thread");
    (status, Trigger(tx))
}

/// Read every configured server.
pub fn poll(cfg: &Proxmox) -> (Vec<HypervisorHost>, Vec<ServerStatus>) {
    let timeout = Duration::from_millis(cfg.timeout_ms.clamp(1000, 120_000));
    let mut hosts = Vec::new();
    let mut statuses = Vec::new();
    for s in &cfg.servers {
        let mut st = ServerStatus {
            url: s.url.clone(),
            last_poll_ms: now_ms(),
            ..Default::default()
        };
        match read_server(s, timeout) {
            Ok((found, warnings)) => {
                st.ok = true;
                st.cluster = found.iter().find_map(|h| h.cluster.clone());
                st.nodes = found.len();
                st.guests = found.iter().map(|h| h.guests.len()).sum();
                st.warnings = warnings;
                hosts.extend(found);
            }
            Err(e) => {
                crate::log::warn(format!("Proxmox {}: {e}", s.url));
                st.error = Some(e);
            }
        }
        statuses.push(st);
    }
    (hosts, statuses)
}

/// An HTTPS client for a management API: no redirects, HTTP errors as
/// answers, and either the authority in `ca_file`, the system's, or (lab
/// only) no certificate check.
pub(crate) fn http_agent(
    verify_tls: bool,
    ca_file: &str,
    timeout: Duration,
) -> Result<ureq::Agent, String> {
    let mut b = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .max_redirects(0)
        .http_status_as_error(false)
        .user_agent(concat!(
            "open-network-observatory/",
            env!("CARGO_PKG_VERSION")
        ));
    if !verify_tls {
        b = b.tls_config(
            ureq::tls::TlsConfig::builder()
                .disable_verification(true)
                .build(),
        );
    } else if !ca_file.is_empty() {
        let pem = std::fs::read(ca_file).map_err(|e| format!("{ca_file}: {e}"))?;
        let certs: Vec<_> = ureq::tls::parse_pem(&pem)
            .filter_map(|i| match i {
                Ok(ureq::tls::PemItem::Certificate(c)) => Some(c),
                _ => None,
            })
            .collect();
        if certs.is_empty() {
            return Err(format!("{ca_file}: no certificate in the file"));
        }
        b = b.tls_config(
            ureq::tls::TlsConfig::builder()
                .root_certs(ureq::tls::RootCerts::new_with_certs(&certs))
                .build(),
        );
    }
    Ok(b.build().into())
}

struct Client {
    agent: ureq::Agent,
    base: String,
    auth: String,
}

impl Client {
    fn new(s: &ProxmoxServer, timeout: Duration) -> Result<Self, String> {
        if s.token_id.trim().is_empty() {
            return Err("no token ID: enter it as user@realm!tokenname".into());
        }
        let secret = s.token_secret()?;
        if secret.is_empty() {
            return Err(
                "no token secret: enter the secret Proxmox showed when the token was created"
                    .into(),
            );
        }
        Ok(Self {
            agent: http_agent(s.verify_tls, &s.ca_file, timeout)?,
            base: s.url.trim().trim_end_matches('/').to_string(),
            auth: format!("PVEAPIToken={}={}", s.token_id.trim(), secret),
        })
    }

    /// GET an API path and return its `data`.
    fn get(&self, path: &str) -> Result<Value, String> {
        let url = format!("{}/api2/json{path}", self.base);
        let mut res = self
            .agent
            .get(&url)
            .header("Authorization", &self.auth)
            .call()
            .map_err(|e| crate::checks::http_error(&e))?;
        let status = res.status().as_u16();
        match status {
            200..=299 => {}
            401 => return Err("the token was refused (check the token id and secret)".into()),
            403 => {
                return Err(format!(
                    "permission denied for {path} (give the token the PVEAuditor role on /)"
                ));
            }
            _ => return Err(format!("{path}: HTTP {status}")),
        }
        let mut body = Vec::new();
        res.body_mut()
            .as_reader()
            .take(MAX_BODY + 1)
            .read_to_end(&mut body)
            .map_err(|e| format!("{path}: {e}"))?;
        if body.len() as u64 > MAX_BODY {
            return Err(format!("{path}: answer larger than 8 MiB"));
        }
        let v: Value = serde_json::from_slice(&body).map_err(|e| format!("{path}: {e}"))?;
        Ok(v.get("data").cloned().unwrap_or(Value::Null))
    }
}

/// Read one server: every online node with its guests. Nodes that fail are
/// reported as warnings; the server fails only when no node can be listed.
pub fn read_server(
    s: &ProxmoxServer,
    timeout: Duration,
) -> Result<(Vec<HypervisorHost>, Vec<String>), String> {
    let c = Client::new(s, timeout)?;
    let (cluster, nodes) = match c.get("/cluster/status") {
        Ok(v) => parse_cluster_status(&v),
        Err(e) if e.contains("refused") => return Err(e),
        Err(_) => (None, parse_nodes(&c.get("/nodes")?)),
    };
    if nodes.is_empty() {
        return Err("the API listed no nodes".into());
    }
    let mut hosts = Vec::new();
    let mut warnings = Vec::new();
    for n in nodes.into_iter().take(MAX_NODES) {
        if !n.online {
            warnings.push(format!("{}: offline", n.name));
            continue;
        }
        match read_node(&c, s, &n) {
            Ok(mut h) => {
                h.cluster = cluster.clone();
                hosts.push(h);
            }
            Err(e) => warnings.push(format!("{}: {e}", n.name)),
        }
    }
    if hosts.is_empty() && !warnings.is_empty() {
        return Err(warnings.join("; "));
    }
    Ok((hosts, warnings))
}

fn read_node(c: &Client, s: &ProxmoxServer, n: &NodeEntry) -> Result<HypervisorHost, String> {
    let node = &n.name;
    let net = parse_network(&c.get(&format!("/nodes/{node}/network"))?);
    let mut addresses = net.addresses;
    if let Some(ip) = n.ip
        && !addresses.contains(&ip)
    {
        addresses.insert(0, ip);
    }
    let mut guests = Vec::new();
    for (kind, list) in [
        (GuestType::Vm, c.get(&format!("/nodes/{node}/qemu"))),
        (GuestType::Container, c.get(&format!("/nodes/{node}/lxc"))),
    ] {
        // A token without VM.Audit sees no guests rather than failing.
        let Ok(list) = list else { continue };
        for entry in parse_guest_list(&list)
            .into_iter()
            .take(MAX_GUESTS_PER_NODE)
        {
            let path = match kind {
                GuestType::Vm => format!("/nodes/{node}/qemu/{}", entry.id),
                GuestType::Container => format!("/nodes/{node}/lxc/{}", entry.id),
            };
            let Ok(config) = c.get(&format!("{path}/config")) else {
                continue;
            };
            let mut nics = parse_guest_nics(&config, kind);
            if entry.running && !nics.is_empty() {
                let reported = match kind {
                    GuestType::Vm if s.guest_agent && agent_enabled(&config) => c
                        .get(&format!("{path}/agent/network-get-interfaces"))
                        .map(|v| parse_agent_addresses(&v))
                        .unwrap_or_default(),
                    GuestType::Container => c
                        .get(&format!("{path}/interfaces"))
                        .map(|v| parse_lxc_addresses(&v))
                        .unwrap_or_default(),
                    GuestType::Vm => HashMap::new(),
                };
                for nic in &mut nics {
                    for a in reported.get(&nic.mac).into_iter().flatten() {
                        if !nic.addresses.contains(a) {
                            nic.addresses.push(*a);
                        }
                    }
                }
            }
            guests.push(Guest {
                id: entry.id,
                guest_type: kind,
                name: entry.name,
                running: entry.running,
                nics,
            });
        }
    }
    Ok(HypervisorHost {
        platform: "proxmox".into(),
        cluster: None,
        name: node.clone(),
        addresses,
        macs: net.macs,
        bridges: net.bridges,
        guests,
        observed_ms: now_ms() as u64,
    })
}

// ---------- parsing ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NodeEntry {
    pub name: String,
    pub ip: Option<IpAddr>,
    pub online: bool,
}

/// A node name usable in an API path: Proxmox allows letters, digits, `-`
/// and `.`.
fn node_name(v: &Value) -> Option<String> {
    let n = v.as_str()?.trim();
    (!n.is_empty()
        && n.len() <= 64
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.'))
    .then(|| n.to_string())
}

fn as_u64(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| v.as_str()?.trim().parse().ok())
}

fn as_bool(v: Option<&Value>) -> Option<bool> {
    let v = v?;
    v.as_bool().or_else(|| as_u64(v).map(|n| n != 0))
}

/// `/cluster/status`: the cluster's name (none on a standalone host) and
/// its nodes.
pub(crate) fn parse_cluster_status(v: &Value) -> (Option<String>, Vec<NodeEntry>) {
    let mut cluster = None;
    let mut nodes = Vec::new();
    for e in v.as_array().into_iter().flatten() {
        match e.get("type").and_then(Value::as_str) {
            Some("cluster") => {
                cluster = e
                    .get("name")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
            }
            Some("node") => {
                if let Some(name) = e.get("name").and_then(node_name) {
                    nodes.push(NodeEntry {
                        name,
                        ip: e
                            .get("ip")
                            .and_then(Value::as_str)
                            .and_then(|s| s.parse().ok()),
                        online: as_bool(e.get("online")).unwrap_or(true),
                    });
                }
            }
            _ => {}
        }
    }
    (cluster, nodes)
}

/// `/nodes`: the nodes, for hosts that refuse `/cluster/status`.
pub(crate) fn parse_nodes(v: &Value) -> Vec<NodeEntry> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| {
            Some(NodeEntry {
                name: e.get("node").and_then(node_name)?,
                ip: None,
                online: e
                    .get("status")
                    .and_then(Value::as_str)
                    .is_none_or(|s| s == "online"),
            })
        })
        .collect()
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct NodeNetwork {
    pub bridges: Vec<HostBridge>,
    pub addresses: Vec<IpAddr>,
    pub macs: Vec<Mac>,
}

/// The MAC in a systemd MAC-based interface name: `enxac1f6bb9d7fc`.
fn mac_from_name(name: &str) -> Option<Mac> {
    let hex = name.strip_prefix("enx")?;
    if hex.len() != 12 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut m = [0u8; 6];
    for (i, b) in m.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(Mac(m)).filter(Mac::is_unicast)
}

/// An address with or without a prefix length: `192.168.2.96/24`.
fn address(v: Option<&Value>) -> Option<IpAddr> {
    let s = v?.as_str()?.trim();
    s.split('/').next()?.parse().ok()
}

/// `/nodes/{node}/network`.
pub(crate) fn parse_network(v: &Value) -> NodeNetwork {
    let mut out = NodeNetwork::default();
    for e in v.as_array().into_iter().flatten() {
        let Some(iface) = e.get("iface").and_then(Value::as_str) else {
            continue;
        };
        let kind = e.get("type").and_then(Value::as_str).unwrap_or("");
        let mut addrs = Vec::new();
        for key in ["cidr", "address", "cidr6", "address6"] {
            if let Some(a) = address(e.get(key))
                && !addrs.contains(&a)
            {
                addrs.push(a);
            }
        }
        for a in &addrs {
            if !out.addresses.contains(a) {
                out.addresses.push(*a);
            }
        }
        if kind == "eth" {
            let names = std::iter::once(iface).chain(
                e.get("altnames")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str),
            );
            let hw = ["hwaddr", "mac"]
                .iter()
                .filter_map(|k| e.get(*k).and_then(Value::as_str)?.parse::<Mac>().ok());
            for m in names.filter_map(mac_from_name).chain(hw) {
                if m.is_unicast() && !out.macs.contains(&m) {
                    out.macs.push(m);
                }
            }
        }
        if kind == "bridge" || kind == "OVSBridge" {
            let ports = e
                .get("bridge_ports")
                .or_else(|| e.get("ovs_ports"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .split_whitespace()
                .filter(|p| *p != "none")
                .map(str::to_string)
                .collect();
            out.bridges.push(HostBridge {
                name: iface.to_string(),
                ports,
                addresses: addrs,
                vlan_aware: as_bool(e.get("bridge_vlan_aware")).unwrap_or(false),
            });
        }
    }
    out.bridges.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct GuestEntry {
    pub id: u32,
    pub name: Option<String>,
    pub running: bool,
}

/// `/nodes/{node}/qemu` or `/lxc`, without templates.
pub(crate) fn parse_guest_list(v: &Value) -> Vec<GuestEntry> {
    let mut out: Vec<GuestEntry> = v
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| !as_bool(e.get("template")).unwrap_or(false))
        .filter_map(|e| {
            let id = u32::try_from(as_u64(e.get("vmid")?)?).ok()?;
            Some(GuestEntry {
                id,
                name: e
                    .get("name")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().chars().take(128).collect::<String>())
                    .filter(|s| !s.is_empty()),
                running: e.get("status").and_then(Value::as_str) == Some("running"),
            })
        })
        .collect();
    out.sort_by_key(|g| g.id);
    out
}

/// Whether a VM's config turns the QEMU guest agent on (`agent: 1` or
/// `agent: enabled=1,fstrim_cloned_disks=1`).
fn agent_enabled(config: &Value) -> bool {
    let Some(a) = config.get("agent") else {
        return false;
    };
    if let Some(n) = as_u64(a) {
        return n != 0;
    }
    a.as_str().is_some_and(|s| {
        s.split(',').any(|kv| {
            let kv = kv.trim();
            kv == "1" || kv == "enabled=1"
        })
    })
}

/// The `netN` entries of a guest's config.
pub(crate) fn parse_guest_nics(config: &Value, kind: GuestType) -> Vec<GuestNic> {
    let Some(obj) = config.as_object() else {
        return Vec::new();
    };
    let mut keys: Vec<(u32, &String)> = obj
        .keys()
        .filter_map(|k| Some((k.strip_prefix("net")?.parse::<u32>().ok()?, k)))
        .collect();
    keys.sort();
    keys.into_iter()
        .take(MAX_NICS_PER_GUEST)
        .filter_map(|(_, k)| parse_nic(k, obj.get(k)?.as_str()?, kind))
        .collect()
}

/// One `netN` value. QEMU: `virtio=BC:24:11:…,bridge=vmbr0,firewall=1,tag=20`
/// (the model's value is the MAC, or `macaddr=`). LXC:
/// `name=eth0,bridge=vmbr0,hwaddr=BC:24:11:…,ip=192.168.2.5/24,tag=20`.
fn parse_nic(key: &str, value: &str, kind: GuestType) -> Option<GuestNic> {
    let mut mac = None;
    let mut bridge = None;
    let mut vlan = None;
    let mut addresses = Vec::new();
    for part in value.split(',') {
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        let (k, v) = (k.trim(), v.trim());
        match k {
            "bridge" if !v.is_empty() => bridge = Some(v.to_string()),
            "tag" => vlan = v.parse::<u16>().ok().filter(|t| (1..=4094).contains(t)),
            "hwaddr" | "macaddr" => mac = v.parse::<Mac>().ok(),
            "ip" | "ip6" if kind == GuestType::Container => {
                if let Some(a) = v.split('/').next().and_then(|a| a.parse::<IpAddr>().ok()) {
                    addresses.push(a);
                }
            }
            _ if kind == GuestType::Vm && mac.is_none() => mac = v.parse::<Mac>().ok(),
            _ => {}
        }
    }
    Some(GuestNic {
        name: key.to_string(),
        mac: mac.filter(Mac::is_unicast)?,
        bridge,
        vlan,
        addresses,
    })
}

/// The QEMU guest agent's `network-get-interfaces`: addresses by MAC.
pub(crate) fn parse_agent_addresses(v: &Value) -> HashMap<Mac, Vec<IpAddr>> {
    let mut out: HashMap<Mac, Vec<IpAddr>> = HashMap::new();
    let list = v.get("result").unwrap_or(v);
    for i in list.as_array().into_iter().flatten() {
        let Some(mac) = i
            .get("hardware-address")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<Mac>().ok())
            .filter(Mac::is_unicast)
        else {
            continue;
        };
        for a in i
            .get("ip-addresses")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|a| address(a.get("ip-address")))
        {
            let e = out.entry(mac).or_default();
            if !e.contains(&a) && e.len() < 64 {
                e.push(a);
            }
        }
    }
    out
}

/// A container's `interfaces`: addresses by MAC.
pub(crate) fn parse_lxc_addresses(v: &Value) -> HashMap<Mac, Vec<IpAddr>> {
    let mut out: HashMap<Mac, Vec<IpAddr>> = HashMap::new();
    for i in v.as_array().into_iter().flatten() {
        let Some(mac) = i
            .get("hwaddr")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<Mac>().ok())
            .filter(Mac::is_unicast)
        else {
            continue;
        };
        for key in ["inet", "inet6"] {
            for a in i
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or("")
                .split_whitespace()
                .filter_map(|s| s.split('/').next()?.parse::<IpAddr>().ok())
            {
                let e = out.entry(mac).or_default();
                if !e.contains(&a) && e.len() < 64 {
                    e.push(a);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests;
