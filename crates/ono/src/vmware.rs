//! VMware vSphere: ESXi hosts, their port groups and VMs read through the
//! vSphere API (the SOAP API at `/sdk`, which a vCenter Server and a
//! standalone ESXi host both answer), so VMs hang off the right host and
//! port group on the map and a host's NICs count as one device.
//!
//! One session per read, all reads (the Read-only role is enough):
//!
//! - `RetrieveServiceContent`, `Login`, then `CreateContainerView` over the
//!   inventory root for hosts, VMs, distributed port groups and clusters
//! - `RetrievePropertiesEx` (and `ContinueRetrievePropertiesEx` for further
//!   pages) for
//!   - a host's `name`, `parent` (its cluster), `runtime.connectionState`
//!     and `config.network`: physical NICs with their MACs, standard
//!     switches and port groups with VLAN IDs, VMkernel NICs with the
//!     host's addresses, and distributed switches with the NICs behind them
//!   - a VM's `name`, `config.template`, `runtime.host`,
//!     `runtime.powerState`, `config.hardware.device` (virtual NICs: MAC
//!     and port group) and `guest.net` (addresses VMware Tools reports)
//!   - a distributed port group's `name`, `key` and VLAN
//! - `Logout`
//!
//! Parsing works on the XML text and is independent of the network.

use crate::config::{Vmware, VmwareServer};
use ono_core::inventory::{Guest, GuestNic, GuestType, HostBridge, HypervisorHost, Mac};
use ono_store::{Store, now_ms};
use roxmltree::{Document, Node};
use serde::Serialize;
use std::{
    collections::{BTreeMap, HashMap},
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

/// Largest answer read: one page of objects, including every VM's devices.
const MAX_BODY: u64 = 32 << 20;
/// Most XML nodes parsed from one answer.
const MAX_XML_NODES: u32 = 4_000_000;
/// Objects asked for per page.
const PAGE: usize = 200;
/// Most objects read in all (hosts, VMs, port groups, clusters).
const MAX_OBJECTS: usize = 50_000;
const MAX_NICS_PER_VM: usize = 32;
const XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";
/// API version used when the server does not list its versions.
const FALLBACK_VERSION: &str = "6.7";

/// What the last read of each server found, for the settings page.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ServerStatus {
    pub url: String,
    pub ok: bool,
    pub error: Option<String>,
    /// Hosts that could not be read (disconnected, not responding).
    pub warnings: Vec<String>,
    /// "VMware vCenter Server 8.0.2 build-…" or "VMware ESXi 8.0.2 …".
    pub product: Option<String>,
    pub clusters: usize,
    pub hosts: usize,
    pub vms: usize,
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
        .name("ono-vmware".into())
        .spawn(move || {
            let mut next = Instant::now() + Duration::from_secs(15);
            while !shutdown.load(Ordering::Relaxed) {
                let cfg = config.read().map(|c| c.vmware.clone()).unwrap_or_default();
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
        .expect("spawn vmware thread");
    (status, Trigger(tx))
}

/// Read every configured server.
pub fn poll(cfg: &Vmware) -> (Vec<HypervisorHost>, Vec<ServerStatus>) {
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
            Ok(found) => {
                st.ok = true;
                st.product = found.product;
                st.clusters = {
                    let mut c: Vec<&String> = found
                        .hosts
                        .iter()
                        .filter_map(|h| h.cluster.as_ref())
                        .collect();
                    c.sort();
                    c.dedup();
                    c.len()
                };
                st.hosts = found.hosts.len();
                st.vms = found.hosts.iter().map(|h| h.guests.len()).sum();
                st.warnings = found.warnings;
                hosts.extend(found.hosts);
            }
            Err(e) => {
                crate::log::warn(format!("VMware {}: {e}", s.url));
                st.error = Some(e);
            }
        }
        statuses.push(st);
    }
    (hosts, statuses)
}

/// What one server reported.
#[derive(Debug, Default)]
pub struct Found {
    pub product: Option<String>,
    pub hosts: Vec<HypervisorHost>,
    pub warnings: Vec<String>,
}

// ---------- the SOAP client ----------

struct Client {
    agent: ureq::Agent,
    base: String,
    /// `urn:vim25/8.0.2.0`.
    action: String,
    cookie: Option<String>,
}

/// Escape text for an XML element.
fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&apos;"),
            c => o.push(c),
        }
    }
    o
}

fn envelope(body: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <soapenv:Envelope xmlns:soapenv=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         xmlns:xsi=\"{XSI}\" xmlns=\"urn:vim25\"><soapenv:Body>{body}</soapenv:Body></soapenv:Envelope>"
    )
}

/// A managed object reference: `<obj type="HostSystem">host-12</obj>`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct MoRef {
    pub ty: String,
    pub value: String,
}

impl MoRef {
    fn xml(&self, tag: &str) -> String {
        format!(
            "<{tag} type=\"{}\">{}</{tag}>",
            esc(&self.ty),
            esc(&self.value)
        )
    }
}

impl Client {
    fn new(s: &VmwareServer, timeout: Duration) -> Result<Self, String> {
        Ok(Self {
            agent: crate::proxmox::http_agent(s.verify_tls, &s.ca_file, timeout)?,
            base: s.url.trim().trim_end_matches('/').to_string(),
            action: format!("urn:vim25/{FALLBACK_VERSION}"),
            cookie: None,
        })
    }

    fn read_body(res: &mut ureq::http::Response<ureq::Body>, what: &str) -> Result<String, String> {
        let mut body = Vec::new();
        res.body_mut()
            .as_reader()
            .take(MAX_BODY + 1)
            .read_to_end(&mut body)
            .map_err(|e| format!("{what}: {e}"))?;
        if body.len() as u64 > MAX_BODY {
            return Err(format!("{what}: answer larger than 32 MiB"));
        }
        String::from_utf8(body).map_err(|_| format!("{what}: the answer is not UTF-8"))
    }

    /// The newest API version the server lists; the fallback when it lists
    /// none (the file is missing on very old hosts).
    fn negotiate(&mut self) {
        let url = format!("{}/sdk/vimServiceVersions.xml", self.base);
        let Ok(mut res) = self.agent.get(&url).call() else {
            return;
        };
        if !res.status().is_success() {
            return;
        }
        if let Ok(text) = Self::read_body(&mut res, "vimServiceVersions.xml")
            && let Some(v) = parse_versions(&text)
        {
            self.action = format!("urn:vim25/{v}");
        }
    }

    /// Send one SOAP call; the answer's XML, or the fault as an error.
    fn call(&mut self, op: &str, body: &str) -> Result<String, String> {
        let url = format!("{}/sdk", self.base);
        let mut req = self
            .agent
            .post(&url)
            .header("Content-Type", "text/xml; charset=utf-8")
            .header("SOAPAction", &format!("\"{}\"", self.action));
        if let Some(c) = &self.cookie {
            req = req.header("Cookie", c);
        }
        let mut res = req
            .send(envelope(body))
            .map_err(|e| crate::checks::http_error(&e))?;
        for v in res.headers().get_all("set-cookie") {
            if let Ok(v) = v.to_str()
                && let Some(c) = session_cookie(v)
            {
                self.cookie = Some(c);
            }
        }
        let status = res.status().as_u16();
        let text = Self::read_body(&mut res, op)?;
        match status {
            200..=299 => Ok(text),
            500 => Err(fault_message(&text).unwrap_or_else(|| format!("{op}: HTTP 500"))),
            404 => Err(format!(
                "{op}: no vSphere API at {url} (enter the vCenter or ESXi address)"
            )),
            _ => Err(format!("{op}: HTTP {status}")),
        }
    }
}

/// `vmware_soap_session="…"` from a Set-Cookie header.
fn session_cookie(header: &str) -> Option<String> {
    let first = header.split(';').next()?.trim();
    (first.starts_with("vmware_soap_session=") && first.len() < 1024).then(|| first.to_string())
}

/// Read one server: every connected host with its port groups and VMs.
/// Hosts that cannot be read are warnings; the server fails only when the
/// session or the inventory cannot be read at all.
pub fn read_server(s: &VmwareServer, timeout: Duration) -> Result<Found, String> {
    if s.username.trim().is_empty() {
        return Err("no user name: enter an account with the Read-only role".into());
    }
    let password = s.password()?;
    if password.is_empty() {
        return Err("no password: enter the account's password".into());
    }
    let mut c = Client::new(s, timeout)?;
    c.negotiate();
    let sc = parse_service_content(&c.call(
        "RetrieveServiceContent",
        "<RetrieveServiceContent><_this type=\"ServiceInstance\">ServiceInstance</_this></RetrieveServiceContent>",
    )?)?;
    c.call(
        "Login",
        &format!(
            "<Login>{}<userName>{}</userName><password>{}</password></Login>",
            sc.session_manager.xml("_this"),
            esc(s.username.trim()),
            esc(&password)
        ),
    )?;
    let raw = read_inventory(&mut c, &sc);
    // Sessions are limited on a vCenter: always end ours.
    let _ = c.call(
        "Logout",
        &format!("<Logout>{}</Logout>", sc.session_manager.xml("_this")),
    );
    let (hosts, warnings) = assemble(&raw?);
    Ok(Found {
        product: sc.product,
        hosts,
        warnings,
    })
}

fn read_inventory(c: &mut Client, sc: &ServiceContent) -> Result<Raw, String> {
    let view = parse_returnval_moref(&c.call(
        "CreateContainerView",
        &format!(
            "<CreateContainerView>{}{}<type>HostSystem</type><type>VirtualMachine</type>\
             <type>DistributedVirtualPortgroup</type><type>ClusterComputeResource</type>\
             <recursive>true</recursive></CreateContainerView>",
            sc.view_manager.xml("_this"),
            sc.root_folder.xml("container")
        ),
    )?)?
    .ok_or("CreateContainerView: no view in the answer")?;
    let mut raw = Raw::default();
    let mut token = parse_page(
        &c.call(
            "RetrievePropertiesEx",
            &retrieve_spec(&sc.property_collector, &view),
        )?,
        &mut raw,
    )?;
    while let Some(t) = token {
        if raw.objects >= MAX_OBJECTS {
            return Err(format!("more than {MAX_OBJECTS} objects in the inventory"));
        }
        token = parse_page(
            &c.call(
                "ContinueRetrievePropertiesEx",
                &format!(
                    "<ContinueRetrievePropertiesEx>{}<token>{}</token></ContinueRetrievePropertiesEx>",
                    sc.property_collector.xml("_this"),
                    esc(&t)
                ),
            )?,
            &mut raw,
        )?;
    }
    Ok(raw)
}

/// The properties read, from every object in the view.
fn retrieve_spec(pc: &MoRef, view: &MoRef) -> String {
    let props = |ty: &str, paths: &[&str]| {
        let p: String = paths
            .iter()
            .map(|p| format!("<pathSet>{p}</pathSet>"))
            .collect();
        format!("<propSet><type>{ty}</type><all>false</all>{p}</propSet>")
    };
    format!(
        "<RetrievePropertiesEx>{}<specSet>{}{}{}{}<objectSet>{}<skip>true</skip>\
         <selectSet xsi:type=\"TraversalSpec\"><name>view</name><type>ContainerView</type>\
         <path>view</path><skip>false</skip></selectSet></objectSet></specSet>\
         <options><maxObjects>{PAGE}</maxObjects></options></RetrievePropertiesEx>",
        pc.xml("_this"),
        props(
            "HostSystem",
            &[
                "name",
                "parent",
                "runtime.connectionState",
                "config.network"
            ]
        ),
        props(
            "VirtualMachine",
            &[
                "name",
                "config.template",
                "config.hardware.device",
                "runtime.host",
                "runtime.powerState",
                "guest.net",
            ]
        ),
        props(
            "DistributedVirtualPortgroup",
            &["name", "key", "config.defaultPortConfig"]
        ),
        props("ClusterComputeResource", &["name"]),
        view.xml("obj"),
    )
}

// ---------- XML helpers ----------

fn parse_xml(text: &str) -> Result<Document<'_>, String> {
    Document::parse_with_options(
        text,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_XML_NODES,
            ..Default::default()
        },
    )
    .map_err(|e| format!("the answer is not XML: {e}"))
}

fn is(n: &Node, name: &str) -> bool {
    n.is_element() && n.tag_name().name() == name
}

fn child<'a, 'i>(n: Node<'a, 'i>, name: &str) -> Option<Node<'a, 'i>> {
    n.children().find(|c| is(c, name))
}

fn kids<'a, 'i: 'a>(n: Node<'a, 'i>, name: &'a str) -> impl Iterator<Item = Node<'a, 'i>> + 'a {
    n.children().filter(move |c| is(c, name))
}

fn txt(n: Node, name: &str) -> Option<String> {
    let t = child(n, name)?.text()?.trim();
    (!t.is_empty()).then(|| t.to_string())
}

fn path_txt(n: Node, path: &[&str]) -> Option<String> {
    let mut cur = n;
    for p in &path[..path.len() - 1] {
        cur = child(cur, p)?;
    }
    txt(cur, path[path.len() - 1])
}

fn xsi_type<'a>(n: Node<'a, '_>) -> &'a str {
    n.attribute((XSI, "type")).unwrap_or("")
}

fn moref(n: Node) -> Option<MoRef> {
    let value = n.text()?.trim();
    (!value.is_empty()).then(|| MoRef {
        ty: n.attribute("type").unwrap_or("").to_string(),
        value: value.to_string(),
    })
}

fn ip(s: &str) -> Option<IpAddr> {
    s.trim().split('/').next()?.parse().ok()
}

// ---------- parsing ----------

/// The newest `urn:vim25` version in `/sdk/vimServiceVersions.xml`.
pub(crate) fn parse_versions(text: &str) -> Option<String> {
    let doc = parse_xml(text).ok()?;
    let ns = doc
        .descendants()
        .filter(|n| is(n, "namespace"))
        .find(|n| txt(*n, "name").as_deref() == Some("urn:vim25"))?;
    let v = txt(ns, "version")?;
    (v.len() <= 16 && v.chars().all(|c| c.is_ascii_digit() || c == '.')).then_some(v)
}

/// A SOAP fault as a sentence.
pub(crate) fn fault_message(text: &str) -> Option<String> {
    let doc = parse_xml(text).ok()?;
    let fault = doc.descendants().find(|n| is(n, "Fault"))?;
    let detail = child(fault, "detail")
        .and_then(|d| d.children().find(Node::is_element))
        .map(|d| {
            let t = xsi_type(d);
            if t.is_empty() {
                d.tag_name().name().to_string()
            } else {
                t.to_string()
            }
        })
        .unwrap_or_default();
    let said = txt(fault, "faultstring").unwrap_or_default();
    Some(if detail.contains("InvalidLogin") {
        "the user name or password was refused".into()
    } else if detail.contains("NoPermission") {
        "permission denied: give the account the Read-only role on the vCenter (or host) root, \
         with Propagate to children"
            .into()
    } else if detail.contains("NotAuthenticated") {
        "the session was not accepted".into()
    } else if said.is_empty() {
        format!("the server refused the request ({detail})")
    } else {
        said.chars().take(300).collect()
    })
}

#[derive(Debug, Default)]
pub(crate) struct ServiceContent {
    pub root_folder: MoRef,
    pub property_collector: MoRef,
    pub view_manager: MoRef,
    pub session_manager: MoRef,
    pub product: Option<String>,
}

pub(crate) fn parse_service_content(text: &str) -> Result<ServiceContent, String> {
    let doc = parse_xml(text)?;
    let rv = doc
        .descendants()
        .find(|n| is(n, "returnval"))
        .ok_or("RetrieveServiceContent: no answer")?;
    let get = |name: &str| {
        child(rv, name)
            .and_then(moref)
            .ok_or_else(|| format!("RetrieveServiceContent: no {name}"))
    };
    Ok(ServiceContent {
        root_folder: get("rootFolder")?,
        property_collector: get("propertyCollector")?,
        view_manager: get("viewManager")?,
        session_manager: get("sessionManager")?,
        product: child(rv, "about").and_then(|a| txt(a, "fullName")),
    })
}

fn parse_returnval_moref(text: &str) -> Result<Option<MoRef>, String> {
    let doc = parse_xml(text)?;
    Ok(doc
        .descendants()
        .find(|n| is(n, "returnval"))
        .and_then(moref))
}

#[derive(Debug, Default)]
pub(crate) struct Raw {
    pub hosts: Vec<HostRaw>,
    pub vms: Vec<VmRaw>,
    /// Distributed port groups by key.
    pub dvpgs: HashMap<String, Dvpg>,
    /// Cluster names by managed object id.
    pub clusters: HashMap<String, String>,
    pub objects: usize,
}

#[derive(Debug, Default)]
pub(crate) struct HostRaw {
    pub id: String,
    pub name: String,
    pub parent: Option<MoRef>,
    pub connection: Option<String>,
    pub net: HostNet,
}

#[derive(Debug, Default)]
pub(crate) struct HostNet {
    /// Physical NICs: key, device (`vmnic0`), MAC.
    pub pnics: Vec<(String, String, Option<Mac>)>,
    /// Standard switches: name and the keys of their NICs.
    pub vswitches: Vec<(String, Vec<String>)>,
    pub portgroups: Vec<PortGroup>,
    pub vnics: Vec<Vnic>,
    /// Distributed switches on this host: uuid, name, keys of their NICs.
    pub proxies: Vec<(String, String, Vec<String>)>,
}

#[derive(Debug, Default)]
pub(crate) struct PortGroup {
    pub name: String,
    pub vlan: u32,
    pub vswitch: String,
}

/// A VMkernel NIC (`vmk0`): the host's own addresses.
#[derive(Debug, Default)]
pub(crate) struct Vnic {
    /// Standard port group name ("" on a distributed switch).
    pub portgroup: String,
    /// Distributed switch uuid and port group key.
    pub dv: Option<(String, String)>,
    pub mac: Option<Mac>,
    pub addresses: Vec<IpAddr>,
}

#[derive(Debug, Default)]
pub(crate) struct VmRaw {
    pub id: String,
    pub name: Option<String>,
    pub template: bool,
    pub running: bool,
    pub host: Option<String>,
    pub nics: Vec<VmNic>,
    pub guest_net: Vec<(Mac, Vec<IpAddr>)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Backing {
    /// A standard port group, by name.
    Network(String),
    /// A distributed port group: switch uuid, port group key.
    Distributed(String, String),
    /// An NSX segment, by id.
    Opaque(String),
    None,
}

#[derive(Debug)]
pub(crate) struct VmNic {
    pub label: String,
    pub mac: Mac,
    pub backing: Backing,
}

#[derive(Debug, Default)]
pub(crate) struct Dvpg {
    pub name: String,
    pub vlan: Option<u16>,
    pub trunk: bool,
}

/// One page of `RetrievePropertiesEx` or `ContinueRetrievePropertiesEx`:
/// adds its objects to `raw` and returns the token of the next page.
pub(crate) fn parse_page(text: &str, raw: &mut Raw) -> Result<Option<String>, String> {
    let doc = parse_xml(text)?;
    let Some(rv) = doc.descendants().find(|n| is(n, "returnval")) else {
        // An empty inventory answers with no returnval at all.
        return Ok(None);
    };
    for o in kids(rv, "objects") {
        raw.objects += 1;
        let Some(obj) = child(o, "obj").and_then(moref) else {
            continue;
        };
        let props: Vec<(String, Node)> = kids(o, "propSet")
            .filter_map(|p| Some((txt(p, "name")?, child(p, "val")?)))
            .collect();
        let prop = |name: &str| props.iter().find(|(n, _)| n == name).map(|(_, v)| *v);
        let text = |name: &str| {
            prop(name)
                .and_then(|v| v.text())
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
        };
        match obj.ty.as_str() {
            "HostSystem" => raw.hosts.push(HostRaw {
                name: text("name").unwrap_or_else(|| obj.value.clone()),
                parent: prop("parent").and_then(moref),
                connection: text("runtime.connectionState"),
                net: prop("config.network")
                    .map(parse_host_network)
                    .unwrap_or_default(),
                id: obj.value,
            }),
            "VirtualMachine" => raw.vms.push(VmRaw {
                name: text("name").map(|n| n.chars().take(128).collect()),
                template: text("config.template").as_deref() == Some("true"),
                running: text("runtime.powerState").as_deref() == Some("poweredOn"),
                host: prop("runtime.host").and_then(moref).map(|m| m.value),
                nics: prop("config.hardware.device")
                    .map(parse_devices)
                    .unwrap_or_default(),
                guest_net: prop("guest.net").map(parse_guest_net).unwrap_or_default(),
                id: obj.value,
            }),
            "DistributedVirtualPortgroup" => {
                let key = text("key").unwrap_or_else(|| obj.value.clone());
                let (vlan, trunk) = prop("config.defaultPortConfig")
                    .and_then(|c| child(c, "vlan"))
                    .map(parse_dv_vlan)
                    .unwrap_or((None, false));
                raw.dvpgs.insert(
                    key.clone(),
                    Dvpg {
                        name: text("name").unwrap_or(key),
                        vlan,
                        trunk,
                    },
                );
            }
            "ClusterComputeResource" => {
                if let Some(n) = text("name") {
                    raw.clusters.insert(obj.value, n);
                }
            }
            _ => {}
        }
    }
    Ok(txt(rv, "token"))
}

/// A host's `config.network` (HostNetworkInfo).
pub(crate) fn parse_host_network(v: Node) -> HostNet {
    let mut out = HostNet::default();
    for p in kids(v, "pnic") {
        if let (Some(key), Some(dev)) = (txt(p, "key"), txt(p, "device")) {
            let mac = txt(p, "mac")
                .and_then(|m| m.parse::<Mac>().ok())
                .filter(Mac::is_unicast);
            out.pnics.push((key, dev, mac));
        }
    }
    for s in kids(v, "vswitch") {
        if let Some(name) = txt(s, "name") {
            let nics = kids(s, "pnic")
                .filter_map(|n| n.text().map(|t| t.trim().to_string()))
                .collect();
            out.vswitches.push((name, nics));
        }
    }
    for pg in kids(v, "portgroup") {
        let Some(spec) = child(pg, "spec") else {
            continue;
        };
        if let Some(name) = txt(spec, "name") {
            out.portgroups.push(PortGroup {
                name,
                vlan: txt(spec, "vlanId")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0),
                vswitch: txt(spec, "vswitchName").unwrap_or_default(),
            });
        }
    }
    for n in kids(v, "vnic") {
        let Some(spec) = child(n, "spec") else {
            continue;
        };
        let mut addresses = Vec::new();
        if let Some(ipc) = child(spec, "ip") {
            if let Some(a) = txt(ipc, "ipAddress").and_then(|s| ip(&s)) {
                addresses.push(a);
            }
            if let Some(v6) = child(ipc, "ipV6Config") {
                for a in kids(v6, "ipV6Address").filter_map(|x| ip(&txt(x, "ipAddress")?)) {
                    if !addresses.contains(&a) {
                        addresses.push(a);
                    }
                }
            }
        }
        out.vnics.push(Vnic {
            portgroup: txt(n, "portgroup").unwrap_or_default(),
            dv: child(spec, "distributedVirtualPort")
                .and_then(|d| Some((txt(d, "switchUuid")?, txt(d, "portgroupKey")?))),
            mac: txt(spec, "mac")
                .and_then(|m| m.parse::<Mac>().ok())
                .filter(Mac::is_unicast),
            addresses,
        });
    }
    for p in kids(v, "proxySwitch") {
        if let Some(uuid) = txt(p, "dvsUuid") {
            let nics = kids(p, "pnic")
                .filter_map(|n| n.text().map(|t| t.trim().to_string()))
                .collect();
            out.proxies
                .push((uuid, txt(p, "dvsName").unwrap_or_default(), nics));
        }
    }
    out
}

/// The virtual NICs among a VM's `config.hardware.device`: every device
/// with a MAC address (VirtualVmxnet3, VirtualE1000e, …).
pub(crate) fn parse_devices(v: Node) -> Vec<VmNic> {
    let mut out = Vec::new();
    for d in v.children().filter(Node::is_element) {
        let Some(mac) = txt(d, "macAddress")
            .and_then(|m| m.parse::<Mac>().ok())
            .filter(Mac::is_unicast)
        else {
            continue;
        };
        let backing = match child(d, "backing") {
            Some(b) => {
                let t = xsi_type(b);
                if let Some(port) = child(b, "port")
                    && (t.contains("DistributedVirtualPort") || t.is_empty())
                {
                    match (txt(port, "switchUuid"), txt(port, "portgroupKey")) {
                        (Some(u), Some(k)) => Backing::Distributed(u, k),
                        _ => Backing::None,
                    }
                } else if t.contains("OpaqueNetwork") {
                    txt(b, "opaqueNetworkId").map_or(Backing::None, Backing::Opaque)
                } else {
                    txt(b, "deviceName").map_or(Backing::None, Backing::Network)
                }
            }
            None => Backing::None,
        };
        let label = path_txt(d, &["deviceInfo", "label"])
            .unwrap_or_else(|| format!("nic {}", out.len() + 1));
        out.push(VmNic {
            label: label.chars().take(64).collect(),
            mac,
            backing,
        });
        if out.len() >= MAX_NICS_PER_VM {
            break;
        }
    }
    out
}

/// `guest.net`: the addresses VMware Tools reports, by MAC.
pub(crate) fn parse_guest_net(v: Node) -> Vec<(Mac, Vec<IpAddr>)> {
    let mut out: Vec<(Mac, Vec<IpAddr>)> = Vec::new();
    for g in v.children().filter(Node::is_element) {
        let Some(mac) = txt(g, "macAddress")
            .and_then(|m| m.parse::<Mac>().ok())
            .filter(Mac::is_unicast)
        else {
            continue;
        };
        let mut addrs: Vec<IpAddr> = kids(g, "ipAddress").filter_map(|a| ip(a.text()?)).collect();
        if let Some(c) = child(g, "ipConfig") {
            addrs.extend(kids(c, "ipAddress").filter_map(|a| ip(&txt(a, "ipAddress")?)));
        }
        let mut uniq = Vec::new();
        for a in addrs {
            if !uniq.contains(&a) && uniq.len() < 64 {
                uniq.push(a);
            }
        }
        match out.iter_mut().find(|(m, _)| *m == mac) {
            Some((_, e)) => {
                for a in uniq {
                    if !e.contains(&a) {
                        e.push(a);
                    }
                }
            }
            None => out.push((mac, uniq)),
        }
    }
    out
}

/// A distributed port group's VLAN setting: an ID, a private VLAN, or a
/// trunk (guests tag their own traffic).
pub(crate) fn parse_dv_vlan(v: Node) -> (Option<u16>, bool) {
    let t = xsi_type(v);
    if t.contains("Trunk") {
        return (None, true);
    }
    let id = txt(v, "vlanId")
        .or_else(|| txt(v, "pvlanId"))
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|v| (1..=4094).contains(v));
    (id, false)
}

/// The number in a VM's managed object id (`vm-123`, or `123` on ESXi).
fn guest_number(id: &str) -> u32 {
    id.rsplit('-')
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| {
            // Not numbered: a stable number from the id.
            id.bytes().fold(2_166_136_261u32, |h, b| {
                (h ^ u32::from(b)).wrapping_mul(16_777_619)
            }) & 0x7fff_ffff
        })
}

/// Turn what was read into hosts with their port groups and VMs. Hosts
/// that are not connected are left out with a warning.
pub(crate) fn assemble(raw: &Raw) -> (Vec<HypervisorHost>, Vec<String>) {
    let mut hosts = Vec::new();
    let mut warnings = Vec::new();
    let mut vms_by_host: HashMap<&str, Vec<&VmRaw>> = HashMap::new();
    for vm in raw.vms.iter().filter(|v| !v.template) {
        if let Some(h) = &vm.host {
            vms_by_host.entry(h.as_str()).or_default().push(vm);
        }
    }
    let mut order: Vec<&HostRaw> = raw.hosts.iter().collect();
    order.sort_by(|a, b| a.name.cmp(&b.name));
    for h in order {
        if let Some(state) = &h.connection
            && state != "connected"
        {
            warnings.push(format!("{}: {state}", h.name));
            continue;
        }
        let net = &h.net;
        let device_of = |key: &String| {
            net.pnics
                .iter()
                .find(|(k, _, _)| k == key)
                .map(|(_, d, _)| d.clone())
                .unwrap_or_else(|| key.rsplit('-').next().unwrap_or(key).to_string())
        };

        let mut addresses: Vec<IpAddr> = Vec::new();
        if let Ok(a) = h.name.parse::<IpAddr>() {
            addresses.push(a);
        }
        for a in net.vnics.iter().flat_map(|v| v.addresses.iter()) {
            if !addresses.contains(a) {
                addresses.push(*a);
            }
        }
        let mut macs: Vec<Mac> = Vec::new();
        for m in net
            .pnics
            .iter()
            .filter_map(|(_, _, m)| *m)
            .chain(net.vnics.iter().filter_map(|v| v.mac))
        {
            if !macs.contains(&m) {
                macs.push(m);
            }
        }

        // Standard port groups, with the NICs of their switch.
        let mut bridges: BTreeMap<String, HostBridge> = BTreeMap::new();
        for pg in &net.portgroups {
            let ports = net
                .vswitches
                .iter()
                .find(|(n, _)| *n == pg.vswitch)
                .map(|(_, nics)| nics.iter().map(device_of).collect())
                .unwrap_or_default();
            bridges.insert(
                pg.name.clone(),
                HostBridge {
                    name: pg.name.clone(),
                    ports,
                    addresses: net
                        .vnics
                        .iter()
                        .filter(|v| v.portgroup == pg.name)
                        .flat_map(|v| v.addresses.iter().copied())
                        .collect(),
                    vlan_aware: pg.vlan == 4095,
                },
            );
        }
        // A distributed port group becomes a bridge on each host that uses it.
        let mut dv_bridge = |uuid: &str, key: &str| -> (String, Option<u16>) {
            let pg = raw.dvpgs.get(key);
            let name = pg.map_or_else(|| key.to_string(), |p| p.name.clone());
            let b = bridges.entry(name.clone()).or_insert_with(|| HostBridge {
                name: name.clone(),
                ports: net
                    .proxies
                    .iter()
                    .find(|(u, _, _)| u == uuid)
                    .map(|(_, _, nics)| nics.iter().map(device_of).collect())
                    .unwrap_or_default(),
                addresses: Vec::new(),
                vlan_aware: pg.is_some_and(|p| p.trunk),
            });
            for v in &net.vnics {
                if v.dv.as_ref().is_some_and(|(_, k)| k == key) {
                    for a in &v.addresses {
                        if !b.addresses.contains(a) {
                            b.addresses.push(*a);
                        }
                    }
                }
            }
            (name, pg.and_then(|p| p.vlan))
        };
        for v in &net.vnics {
            if let Some((u, k)) = &v.dv {
                dv_bridge(u, k);
            }
        }

        let mut guests = Vec::new();
        for vm in vms_by_host.get(h.id.as_str()).into_iter().flatten() {
            let nics = vm
                .nics
                .iter()
                .map(|n| {
                    let (bridge, vlan) = match &n.backing {
                        Backing::Network(pg) => (
                            Some(pg.clone()),
                            net.portgroups
                                .iter()
                                .find(|p| p.name == *pg)
                                .and_then(|p| u16::try_from(p.vlan).ok())
                                .filter(|v| (1..=4094).contains(v)),
                        ),
                        Backing::Distributed(u, k) => {
                            let (name, vlan) = dv_bridge(u, k);
                            (Some(name), vlan)
                        }
                        Backing::Opaque(id) => (Some(id.clone()), None),
                        Backing::None => (None, None),
                    };
                    GuestNic {
                        name: n.label.clone(),
                        mac: n.mac,
                        bridge,
                        vlan,
                        addresses: vm
                            .guest_net
                            .iter()
                            .find(|(m, _)| *m == n.mac)
                            .map(|(_, a)| a.clone())
                            .unwrap_or_default(),
                    }
                })
                .collect();
            guests.push(Guest {
                id: guest_number(&vm.id),
                guest_type: GuestType::Vm,
                name: vm.name.clone(),
                running: vm.running,
                nics,
            });
        }
        guests.sort_by_key(|g| g.id);

        hosts.push(HypervisorHost {
            platform: "vmware".into(),
            cluster: h
                .parent
                .as_ref()
                .filter(|p| p.ty == "ClusterComputeResource")
                .and_then(|p| raw.clusters.get(&p.value).cloned()),
            name: h.name.clone(),
            addresses,
            macs,
            bridges: bridges.into_values().collect(),
            guests,
            observed_ms: now_ms() as u64,
        });
    }
    (hosts, warnings)
}

#[cfg(test)]
mod tests;
