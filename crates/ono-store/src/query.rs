//! Read-side queries for the API and dashboard.

use crate::{Result, Store, now_ms};
use ono_core::inventory::DeviceKind;
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

#[derive(Debug, Clone, Copy, Default)]
pub struct DeviceFilter<'a> {
    pub q: &'a str,
    pub site: Option<&'a str>,
    pub tag: Option<&'a str>,
    /// Only devices at one of these sites (a site-limited user).
    pub sites: Option<&'a [String]>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct DeviceSummary {
    pub id: i64,
    pub name: String,
    pub label: Option<String>,
    pub kind: String,
    pub vendor: Option<String>,
    pub ip: Option<String>,
    pub mac: Option<String>,
    pub hostname: Option<String>,
    pub sys_name: Option<String>,
    pub snmp: bool,
    pub first_seen: i64,
    pub last_seen: i64,
    pub status: String,
    pub open_ports: Vec<u16>,
    pub site: Option<String>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AddressRow {
    pub ip: String,
    pub mac: Option<String>,
    pub hostname: Option<String>,
    pub source: String,
    pub first_seen: i64,
    pub last_seen: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct InterfaceRow {
    pub index: i64,
    pub name: String,
    pub descr: String,
    pub alias: String,
    pub mac: Option<String>,
    pub speed_bps: Option<i64>,
    pub oper_up: Option<bool>,
    pub in_bps: Option<i64>,
    pub out_bps: Option<i64>,
    pub updated_ms: i64,
    pub admin_up: Option<bool>,
    pub in_errors: Option<i64>,
    pub out_errors: Option<i64>,
    /// In + out errors per minute over the last poll interval.
    pub errors_per_min: Option<f64>,
    /// Access VLAN, or a trunk's native VLAN.
    pub vlan: Option<i64>,
    pub trunk: Option<bool>,
    /// PoE: on, off, searching, fault, test, other.
    pub poe: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NeighborRow {
    pub device_id: i64,
    pub name: String,
    pub kind: String,
    pub local_port: String,
    pub remote_port: String,
    pub link: String,
    pub confidence: String,
    pub last_seen: i64,
}

/// A virtual machine or container, as its hypervisor's API reports it.
#[derive(Debug, Clone, Serialize)]
pub struct GuestInfo {
    pub platform: String,
    pub cluster: Option<String>,
    pub node: String,
    pub host_device_id: Option<i64>,
    pub host_name: Option<String>,
    pub guest_id: i64,
    pub guest_type: String,
    pub name: Option<String>,
    pub running: bool,
    pub last_seen: i64,
    pub nics: Vec<GuestNicRow>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GuestNicRow {
    pub nic: String,
    pub mac: String,
    pub bridge: Option<String>,
    /// The host NICs or bonds behind the bridge (empty: guests only).
    pub uplinks: Vec<String>,
    pub vlan: Option<i64>,
}

/// A bridge on a hypervisor host.
#[derive(Debug, Clone, Serialize)]
pub struct BridgeRow {
    pub bridge: String,
    pub ports: Vec<String>,
    pub addresses: Vec<String>,
    pub vlan_aware: bool,
    pub last_seen: i64,
}

/// A guest on a hypervisor host, for the host's page.
#[derive(Debug, Clone, Serialize)]
pub struct HostedGuest {
    pub device_id: i64,
    pub platform: String,
    pub name: String,
    pub guest_id: i64,
    pub guest_type: String,
    pub running: bool,
    pub bridges: Vec<String>,
    pub last_seen: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceDetail {
    #[serde(flatten)]
    pub summary: DeviceSummary,
    pub sys_descr: Option<String>,
    pub sys_object_id: Option<String>,
    pub location: Option<String>,
    pub contact: Option<String>,
    pub uptime_s: Option<i64>,
    pub notes: Option<String>,
    pub kind_locked: bool,
    pub os: Option<String>,
    pub model: Option<String>,
    /// Chassis serial number (ENTITY-MIB).
    pub serial: Option<String>,
    pub addresses: Vec<AddressRow>,
    pub macs: Vec<String>,
    pub interfaces: Vec<InterfaceRow>,
    pub neighbors: Vec<NeighborRow>,
    pub traffic_last_hour: TrafficTotals,
    pub top_peers: Vec<TopRow>,
    /// Set when the device is a guest of a hypervisor ONO reads (Proxmox VE).
    pub guest: Option<GuestInfo>,
    /// A hypervisor host's bridges and guests.
    pub bridges: Vec<BridgeRow>,
    pub guests: Vec<HostedGuest>,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct TrafficTotals {
    pub bytes: i64,
    pub packets: i64,
    pub flows: i64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TopRow {
    pub key: String,
    pub label: Option<String>,
    pub device_id: Option<i64>,
    pub peer: Option<String>,
    pub peer_label: Option<String>,
    pub protocol: Option<i64>,
    pub port: Option<i64>,
    pub bytes: i64,
    pub packets: i64,
    pub flows: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TopBy {
    Talkers,
    Conversations,
    Ports,
    Protocols,
    Exporters,
}

impl TopBy {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "talkers" => Self::Talkers,
            "conversations" => Self::Conversations,
            "ports" => Self::Ports,
            "protocols" => Self::Protocols,
            "exporters" => Self::Exporters,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct SeriesPoint {
    pub t: i64,
    pub bytes: i64,
    pub packets: i64,
    pub flows: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
pub struct FlowRow {
    pub received_ms: i64,
    pub exporter: String,
    pub src: Option<String>,
    pub dst: Option<String>,
    pub src_port: Option<i64>,
    pub dst_port: Option<i64>,
    pub protocol: Option<i64>,
    pub bytes: Option<i64>,
    pub packets: Option<i64>,
    pub tcp_flags: Option<i64>,
    pub start_ms: Option<i64>,
    pub end_ms: Option<i64>,
    pub sampling_interval: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExporterRow {
    pub id: i64,
    pub ip: String,
    pub source_id: i64,
    pub label: Option<String>,
    pub first_seen: i64,
    pub last_seen: i64,
    pub packets: i64,
    pub flows: i64,
    pub rejected: i64,
    pub seq_gaps: i64,
    pub seq_missing: i64,
    pub restarts: i64,
    pub unknown_template_flowsets: i64,
    pub sampling_interval: Option<i64>,
    pub protocol: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TopoNode {
    pub id: i64,
    pub label: String,
    pub kind: String,
    pub ip: Option<String>,
    pub vendor: Option<String>,
    pub status: String,
    pub last_seen: i64,
    pub bytes_per_s: i64,
    pub site: Option<String>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TopoEdge {
    pub from: i64,
    pub to: i64,
    pub kind: String,
    pub from_port: String,
    pub to_port: String,
    pub confidence: String,
    pub bytes_per_s: i64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Topology {
    pub nodes: Vec<TopoNode>,
    pub edges: Vec<TopoEdge>,
    /// The device the map treats as the way out (see [`Store::topology_via`]):
    /// devices without a link hang off it and traffic to addresses outside the
    /// inventory is drawn from it. `None`: no gateway could be told apart.
    pub gateway: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoveryRunRow {
    pub started_ms: i64,
    pub finished_ms: Option<i64>,
    pub networks: String,
    pub hosts_probed: i64,
    pub hosts_found: i64,
    pub snmp_devices: i64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Overview {
    pub devices: i64,
    pub devices_up: i64,
    pub snmp_devices: i64,
    pub links: i64,
    pub exporters: i64,
    pub flows_last_hour: i64,
    pub bytes_last_hour: i64,
    pub kinds: Vec<(String, i64)>,
}

/// Virtual node standing for addresses outside the inventory.
pub const EXTERNAL_NODE: i64 = -1;

/// Edge kinds that join a host to the device it hangs off (its switch port,
/// radio, exporting AP, router or virtualisation host), the host always at
/// the `to` end.
fn is_host_line(kind: &str) -> bool {
    matches!(kind, "fdb" | "arp" | "exporter" | "gateway" | "vm")
}

/// A port name for comparing two spellings of one port: lowercase, with a
/// leading word that is followed by a number cut to its first two letters.
/// NX-OS names a port `Ethernet1/21` in CDP and `Eth1/21` in LLDP; IOS uses
/// `GigabitEthernet1/0/1` and `Gi1/0/1`. Names without a number right after
/// the word (`sfp-sfpplus2`, `bridge/ether1`) stay as they are.
pub(crate) fn port_key(port: &str) -> String {
    let mut lower = port.trim().to_ascii_lowercase();
    // MikroTik's CDP names a bridged port "<bridge>/<interface>"
    // ("bridge/sfp-sfpplus2", "local/sfp-sfpplus1"), its LLDP just the
    // interface. A prefix without digits before a name is the bridge;
    // "Ethernet1/21" and "Gi1/0/1" keep their slashes.
    if let Some((head, tail)) = lower.split_once('/')
        && !head.is_empty()
        && !head.bytes().any(|b| b.is_ascii_digit())
        && tail.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
    {
        lower = tail.to_string();
    }
    let word = lower.bytes().take_while(u8::is_ascii_alphabetic).count();
    if word > 2 && lower.as_bytes().get(word).is_some_and(u8::is_ascii_digit) {
        format!("{}{}", &lower[..2], &lower[word..])
    } else {
        lower
    }
}

/// LLDP/CDP entries a port heard through the device on the other end of its
/// cable, as `(device, port_key(port), neighbour)`. Some bridges (MikroTik
/// RouterOS among them) pass LLDP on, so a switch port lists the switch on
/// the cable and also the devices behind it. A neighbour is on a port when
/// the port's device lists it there, or when the neighbour itself reports
/// that port as the far end of its own cable (also when the port's device
/// does not list it: NX-OS may not). When one of a port's neighbours reports
/// this device back, that one is the cable; the rest were heard through it.
/// When several report it back (the bridge passes LLDP both ways, so those
/// behind it hear this device too), the cable is the one that lists this
/// device alone on one of its ports.
/// A port with no confirmed neighbour keeps all of them (an IP phone and the
/// PC behind it, neither speaking SNMP).
fn heard_through(c: &Connection) -> Result<HashSet<(i64, String, i64)>> {
    let rows: Vec<(i64, String, i64, String)> = c
        .prepare_cached(
            "SELECT a_device, a_port, b_device, b_port FROM links
             WHERE kind IN ('lldp', 'cdp')",
        )?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
        .collect::<rusqlite::Result<_>>()?;
    // (reporter, neighbour it reported)
    let reports: HashSet<(i64, i64)> = rows.iter().map(|(a, _, b, _)| (*a, *b)).collect();
    let mut on_port: BTreeMap<(i64, String), BTreeSet<i64>> = BTreeMap::new();
    // (device, neighbour) -> the device's ports that face that neighbour.
    let mut facing: HashMap<(i64, i64), BTreeSet<String>> = HashMap::new();
    // (device, neighbour) -> the ports the device's own table lists that
    // neighbour on. Only its own table: others may name its ports another
    // way (lldpd announces a MAC where CDP says nic0).
    let mut listed: HashMap<(i64, i64), BTreeSet<String>> = HashMap::new();
    for (a, a_port, b, b_port) in rows {
        if !a_port.trim().is_empty() {
            on_port.entry((a, port_key(&a_port))).or_default().insert(b);
            facing.entry((a, b)).or_default().insert(port_key(&a_port));
            listed.entry((a, b)).or_default().insert(port_key(&a_port));
        }
        // a says its cable ends on b's b_port: a is on that port of b.
        if !b_port.trim().is_empty() {
            on_port.entry((b, port_key(&b_port))).or_default().insert(a);
            facing.entry((b, a)).or_default().insert(port_key(&b_port));
        }
    }
    // Of a port's neighbours, r is behind b when b, facing this device on
    // one port, has r on another: the bridge's port to this switch is not
    // its port to r. This needs no report back (NX-OS speaks CDP, RouterOS
    // exports only LLDP, so neither may list the other).
    let behind_another = |dev: i64, remotes: &BTreeSet<i64>, r: i64| {
        remotes.iter().any(|&b| {
            b != r
                && facing.get(&(b, dev)).is_some_and(|towards| {
                    listed
                        .get(&(b, r))
                        .is_some_and(|ports| ports.iter().any(|p| !towards.contains(p)))
                })
        })
    };
    // (device, the only neighbour on one of its ports). The bridge itself
    // hears each neighbour alone on its own port; a device heard through
    // the bridge shares its port with the bridge and the rest.
    let alone: HashSet<(i64, i64)> = on_port
        .iter()
        .filter(|(_, remotes)| remotes.len() == 1)
        .filter_map(|((dev, _), remotes)| remotes.first().map(|r| (*dev, *r)))
        .collect();
    let mut out = HashSet::new();
    for ((dev, port), remotes) in &on_port {
        let dev = *dev;
        if remotes.len() < 2 {
            continue;
        }
        let reports_back = |r: &i64| reports.contains(&(*r, dev));
        // A bridge that passes LLDP on passes it both ways, so the devices
        // behind it may report this device back as well. The cable is then
        // the neighbour that has this device alone on one of its ports.
        let mut confirmed: Vec<i64> = remotes
            .iter()
            .copied()
            .filter(|r| reports_back(r) && alone.contains(&(*r, dev)))
            .collect();
        if confirmed.is_empty() {
            confirmed = remotes.iter().copied().filter(reports_back).collect();
        }
        let mut heard: Vec<i64> = remotes
            .iter()
            .copied()
            .filter(|&r| behind_another(dev, remotes, r))
            .collect();
        if !confirmed.is_empty() && confirmed.len() < remotes.len() {
            heard.extend(remotes.iter().copied().filter(|r| !confirmed.contains(r)));
        }
        heard.sort_unstable();
        heard.dedup();
        // Something is on the other end of the cable: never drop them all.
        if heard.len() >= remotes.len() {
            continue;
        }
        for r in heard {
            out.insert((dev, port.clone(), r));
        }
    }
    Ok(out)
}

/// Most devices drawn with a traffic line to [`EXTERNAL_NODE`] (the busiest).
pub const MAX_EXTERNAL_EDGES: usize = 30;

/// A host's place behind an unmanaged switch (low-confidence FDB) is drawn
/// while a discovery run has confirmed it within this long.
const SHARED_PORT_FRESH_MS: i64 = 3 * 3_600_000;

/// Interface rates older than this (a few default 5-minute counter polls)
/// are not drawn on links.
const PORT_RATE_FRESH_MS: i64 = 30 * 60_000;

const DEVICE_COLUMNS: &str =
    "d.id, d.label, d.kind, d.vendor, d.primary_ip, d.primary_mac, d.hostname,
    d.sys_name, d.snmp, d.first_seen, d.last_seen,
    (SELECT group_concat(port) FROM services s WHERE s.device_id = d.id), d.state, d.site, d.tags";

fn display_name(
    label: &Option<String>,
    sys_name: &Option<String>,
    hostname: &Option<String>,
    ip: &Option<String>,
    mac: &Option<String>,
    id: i64,
) -> String {
    [label, sys_name, hostname, ip, mac]
        .into_iter()
        .flatten()
        .find(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| format!("device {id}"))
}

/// Monitored devices report their checked state; others are "up" when
/// seen within the online window.
fn status(state: &str, last_seen: i64, online_after: i64) -> String {
    match state {
        "up" | "down" => state.to_string(),
        _ if last_seen >= online_after => "up".into(),
        _ => "down".into(),
    }
}

fn summary(r: &Row, online_after: i64) -> rusqlite::Result<DeviceSummary> {
    let id: i64 = r.get(0)?;
    let label: Option<String> = r.get(1)?;
    let ip: Option<String> = r.get(4)?;
    let mac: Option<String> = r.get(5)?;
    let hostname: Option<String> = r.get(6)?;
    let sys_name: Option<String> = r.get(7)?;
    let last_seen: i64 = r.get(10)?;
    let ports: Option<String> = r.get(11)?;
    let mut open_ports: Vec<u16> = ports
        .unwrap_or_default()
        .split(',')
        .filter_map(|p| p.parse().ok())
        .collect();
    open_ports.sort_unstable();
    Ok(DeviceSummary {
        id,
        name: display_name(&label, &sys_name, &hostname, &ip, &mac, id),
        label,
        kind: r.get(2)?,
        vendor: r.get(3)?,
        ip,
        mac,
        hostname,
        sys_name,
        snmp: r.get(8)?,
        first_seen: r.get(9)?,
        last_seen,
        status: status(&r.get::<_, String>(12)?, last_seen, online_after),
        open_ports,
        site: r.get(13)?,
        tags: crate::groups::decode_tags(r.get(14)?),
    })
}

impl Store {
    /// Devices seen within `online_window_ms` are reported as up.
    pub fn devices(
        &self,
        q: &str,
        limit: i64,
        offset: i64,
        online_window_ms: i64,
    ) -> Result<Vec<DeviceSummary>> {
        self.devices_filtered(
            &DeviceFilter {
                q,
                ..Default::default()
            },
            limit,
            offset,
            online_window_ms,
        )
    }

    /// The device list narrowed by search text, site and tag. `site` of
    /// `Some("")` selects devices without a site.
    pub fn devices_filtered(
        &self,
        f: &DeviceFilter,
        limit: i64,
        offset: i64,
        online_window_ms: i64,
    ) -> Result<Vec<DeviceSummary>> {
        let online_after = now_ms() - online_window_ms;
        let pattern = format!("%{}%", f.q.trim());
        let site = f.site.map(str::trim);
        let tag = f
            .tag
            .map(|t| format!("%,{},%", t.trim().to_ascii_lowercase()));
        self.read(|c| {
            let mut st = c.prepare_cached(&format!(
                "SELECT {DEVICE_COLUMNS} FROM devices d
                 WHERE (?1 = '%%' OR d.label LIKE ?1 OR d.hostname LIKE ?1 OR d.sys_name LIKE ?1
                    OR d.vendor LIKE ?1 OR d.kind LIKE ?1 OR d.primary_mac LIKE ?1
                    OR d.site LIKE ?1 OR d.tags LIKE ?1
                    OR EXISTS (SELECT 1 FROM addresses a WHERE a.device_id = d.id AND a.ip LIKE ?1))
                 AND (?4 IS NULL OR (?4 = '' AND d.site IS NULL) OR d.site = ?4 COLLATE NOCASE)
                 AND (?5 IS NULL OR d.tags LIKE ?5)
                 AND {}
                 ORDER BY CASE d.kind WHEN 'router' THEN 0 WHEN 'firewall' THEN 0 WHEN 'switch' THEN 1
                    WHEN 'access_point' THEN 2 WHEN 'server' THEN 3 ELSE 4 END, d.primary_ip, d.id
                 LIMIT ?2 OFFSET ?3",
                crate::groups::site_in("?6", "d.site")
            ))?;
            let sites = crate::site_param(f.sites);
            st.query_map(params![pattern, limit.clamp(1, 5000), offset.max(0), site, tag, sites], |r| summary(r, online_after))?
                .collect()
        })
    }

    pub fn device(&self, id: i64, online_window_ms: i64) -> Result<Option<DeviceDetail>> {
        let online_after = now_ms() - online_window_ms;
        let hour_ago = now_ms() - 3_600_000;
        let found = self.read(|c| {
            c.query_row(
                &format!(
                    "SELECT {DEVICE_COLUMNS}, d.sys_descr, d.sys_object_id, d.location, d.contact,
                        d.uptime_s, d.notes, d.kind_locked FROM devices d WHERE d.id = ?1"
                ),
                [id],
                |r| {
                    Ok((
                        summary(r, online_after)?,
                        r.get::<_, Option<String>>(15)?,
                        r.get::<_, Option<String>>(16)?,
                        r.get::<_, Option<String>>(17)?,
                        r.get::<_, Option<String>>(18)?,
                        r.get::<_, Option<i64>>(19)?,
                        r.get::<_, Option<String>>(20)?,
                        r.get::<_, bool>(21)?,
                    ))
                },
            )
            .optional()
        })?;
        let Some((
            summary,
            sys_descr,
            sys_object_id,
            location,
            contact,
            uptime_s,
            notes,
            kind_locked,
        )) = found
        else {
            return Ok(None);
        };
        self.read(|c| {
            let (os, model, serial): (Option<String>, Option<String>, Option<String>) = c.query_row(
                "SELECT os, model, serial FROM devices WHERE id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            let addresses = c
                .prepare_cached(
                    "SELECT ip, mac, hostname, source, first_seen, last_seen FROM addresses
                     WHERE device_id = ?1 ORDER BY last_seen DESC",
                )?
                .query_map([id], |r| {
                    Ok(AddressRow {
                        ip: r.get(0)?,
                        mac: r.get(1)?,
                        hostname: r.get(2)?,
                        source: r.get(3)?,
                        first_seen: r.get(4)?,
                        last_seen: r.get(5)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let macs = c
                .prepare_cached("SELECT mac FROM macs WHERE device_id = ?1 ORDER BY last_seen DESC")?
                .query_map([id], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?;
            let interfaces = c
                .prepare_cached(
                    "SELECT if_index, name, descr, alias, mac, speed_bps, oper_up, in_bps, out_bps, updated_ms,
                        admin_up, in_errors, out_errors, errors_per_min, vlan, trunk, poe
                     FROM interfaces WHERE device_id = ?1 ORDER BY if_index",
                )?
                .query_map([id], |r| {
                    Ok(InterfaceRow {
                        index: r.get(0)?,
                        name: r.get(1)?,
                        descr: r.get(2)?,
                        alias: r.get(3)?,
                        mac: r.get(4)?,
                        speed_bps: r.get(5)?,
                        oper_up: r.get(6)?,
                        in_bps: r.get(7)?,
                        out_bps: r.get(8)?,
                        updated_ms: r.get(9)?,
                        admin_up: r.get(10)?,
                        in_errors: r.get(11)?,
                        out_errors: r.get(12)?,
                        errors_per_min: r.get(13)?,
                        vlan: r.get(14)?,
                        trunk: r.get(15)?,
                        poe: r.get(16)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let neighbors = c
                .prepare_cached(
                    "SELECT CASE WHEN l.a_device = ?1 THEN l.b_device ELSE l.a_device END AS other,
                        CASE WHEN l.a_device = ?1 THEN l.a_port ELSE l.b_port END,
                        CASE WHEN l.a_device = ?1 THEN l.b_port ELSE l.a_port END,
                        l.kind, l.confidence, l.last_seen,
                        COALESCE(o.label, o.sys_name, o.hostname, o.primary_ip, o.primary_mac, 'device ' || o.id), o.kind
                     FROM links l JOIN devices o ON o.id = CASE WHEN l.a_device = ?1 THEN l.b_device ELSE l.a_device END
                     WHERE l.a_device = ?1 OR l.b_device = ?1
                     ORDER BY CASE l.confidence WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, l.last_seen DESC
                     LIMIT 500",
                )?
                .query_map([id], |r| {
                    Ok(NeighborRow {
                        device_id: r.get(0)?,
                        local_port: r.get(1)?,
                        remote_port: r.get(2)?,
                        link: r.get(3)?,
                        confidence: r.get(4)?,
                        last_seen: r.get(5)?,
                        name: r.get(6)?,
                        kind: r.get(7)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            // Both ends report the same physical link; keep one row per neighbor/port.
            // Neighbours a port heard through a bridge are not on its cable.
            let passed_on = heard_through(c)?;
            let heard = |n: &NeighborRow| {
                matches!(n.link.as_str(), "lldp" | "cdp")
                    && (passed_on.contains(&(id, port_key(&n.local_port), n.device_id))
                        || passed_on.contains(&(n.device_id, port_key(&n.remote_port), id)))
            };
            let mut seen = HashSet::new();
            let neighbors: Vec<NeighborRow> = neighbors
                .into_iter()
                .filter(|n| !heard(n))
                .filter(|n| seen.insert((n.device_id, n.link.clone(), n.local_port.clone())))
                .collect();
            let traffic_last_hour = c.query_row(
                "SELECT COALESCE(SUM(bytes),0), COALESCE(SUM(packets),0), COALESCE(SUM(flows),0)
                 FROM traffic_minutes t WHERE t.bucket_ms >= ?2 AND (
                    t.src IN (SELECT ip FROM addresses WHERE device_id = ?1) OR
                    t.dst IN (SELECT ip FROM addresses WHERE device_id = ?1))",
                params![id, hour_ago],
                |r| {
                    Ok(TrafficTotals {
                        bytes: r.get(0)?,
                        packets: r.get(1)?,
                        flows: r.get(2)?,
                    })
                },
            )?;
            let top_peers = c
                .prepare_cached(
                    "WITH mine AS (SELECT ip FROM addresses WHERE device_id = ?1),
                     t AS (SELECT CASE WHEN src IN mine THEN dst ELSE src END AS peer, bytes, packets, flows
                           FROM traffic_minutes WHERE bucket_ms >= ?2 AND (src IN mine OR dst IN mine))
                     SELECT t.peer, SUM(t.bytes) b, SUM(t.packets), SUM(t.flows), a.device_id,
                        COALESCE(d.label, d.sys_name, d.hostname)
                     FROM t LEFT JOIN addresses a ON a.ip = t.peer LEFT JOIN devices d ON d.id = a.device_id
                     GROUP BY t.peer ORDER BY b DESC LIMIT 10",
                )?
                .query_map(params![id, hour_ago], |r| {
                    Ok(TopRow {
                        key: r.get(0)?,
                        bytes: r.get(1)?,
                        packets: r.get(2)?,
                        flows: r.get(3)?,
                        device_id: r.get(4)?,
                        label: r.get(5)?,
                        peer: None,
                        peer_label: None,
                        protocol: None,
                        port: None,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let split = |s: String| -> Vec<String> {
                s.split_whitespace().map(str::to_string).collect()
            };
            let guest = c
                .query_row(
                    "SELECT g.platform, g.cluster, g.node, g.host_device_id,
                        COALESCE(h.label, h.sys_name, h.hostname, h.primary_ip), g.guest_id, g.guest_type,
                        g.name, g.running, g.last_seen
                     FROM guests g LEFT JOIN devices h ON h.id = g.host_device_id WHERE g.device_id = ?1",
                    [id],
                    |r| {
                        Ok(GuestInfo {
                            platform: r.get(0)?,
                            cluster: r.get(1)?,
                            node: r.get(2)?,
                            host_device_id: r.get(3)?,
                            host_name: r.get(4)?,
                            guest_id: r.get(5)?,
                            guest_type: r.get(6)?,
                            name: r.get(7)?,
                            running: r.get(8)?,
                            last_seen: r.get(9)?,
                            nics: Vec::new(),
                        })
                    },
                )
                .optional()?;
            let guest = match guest {
                Some(mut g) => {
                    g.nics = c
                        .prepare_cached(
                            "SELECT nic, mac, bridge, uplinks, vlan FROM guest_nics WHERE device_id = ?1 ORDER BY nic",
                        )?
                        .query_map([id], |r| {
                            Ok(GuestNicRow {
                                nic: r.get(0)?,
                                mac: r.get(1)?,
                                bridge: r.get(2)?,
                                uplinks: split(r.get(3)?),
                                vlan: r.get(4)?,
                            })
                        })?
                        .collect::<rusqlite::Result<_>>()?;
                    Some(g)
                }
                None => None,
            };
            let bridges = c
                .prepare_cached(
                    "SELECT bridge, ports, addresses, vlan_aware, last_seen FROM host_bridges
                     WHERE device_id = ?1 ORDER BY bridge",
                )?
                .query_map([id], |r| {
                    Ok(BridgeRow {
                        bridge: r.get(0)?,
                        ports: split(r.get(1)?),
                        addresses: split(r.get(2)?),
                        vlan_aware: r.get(3)?,
                        last_seen: r.get(4)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let guests = c
                .prepare_cached(
                    "SELECT g.device_id, COALESCE(d.label, g.name, d.sys_name, d.hostname, d.primary_ip, 'device ' || d.id),
                        g.guest_id, g.guest_type, g.running, g.last_seen,
                        (SELECT group_concat(DISTINCT n.bridge) FROM guest_nics n WHERE n.device_id = g.device_id),
                        g.platform
                     FROM guests g JOIN devices d ON d.id = g.device_id
                     WHERE g.host_device_id = ?1 ORDER BY g.guest_id",
                )?
                .query_map([id], |r| {
                    Ok(HostedGuest {
                        device_id: r.get(0)?,
                        name: r.get(1)?,
                        guest_id: r.get(2)?,
                        guest_type: r.get(3)?,
                        running: r.get(4)?,
                        last_seen: r.get(5)?,
                        bridges: r
                            .get::<_, Option<String>>(6)?
                            .map(|s| s.split(',').map(str::to_string).collect())
                            .unwrap_or_default(),
                        platform: r.get(7)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(Some(DeviceDetail {
                guest,
                bridges,
                guests,
                os,
                model,
                serial,
                summary,
                sys_descr,
                sys_object_id,
                location,
                contact,
                uptime_s,
                notes,
                kind_locked,
                addresses,
                macs,
                interfaces,
                neighbors,
                traffic_last_hour,
                top_peers,
            }))
        })
    }

    /// Update user-editable device fields. Setting `kind` locks it against
    /// automatic reclassification. Returns false if the device is unknown.
    pub fn update_device(
        &self,
        id: i64,
        label: Option<&str>,
        kind: Option<&str>,
        notes: Option<&str>,
    ) -> Result<bool> {
        if let Some(k) = kind
            && DeviceKind::parse(k).is_none()
        {
            return Err(crate::err(format!("unknown device kind {k}")));
        }
        self.write_now(|c| {
            let n = c.execute(
                "UPDATE devices SET
                    label = CASE WHEN ?2 IS NULL THEN label WHEN ?2 = '' THEN NULL ELSE ?2 END,
                    kind = COALESCE(?3, kind),
                    kind_locked = CASE WHEN ?3 IS NULL THEN kind_locked ELSE 1 END,
                    notes = CASE WHEN ?4 IS NULL THEN notes WHEN ?4 = '' THEN NULL ELSE ?4 END
                 WHERE id = ?1",
                params![id, label, kind, notes],
            )?;
            Ok(n > 0)
        })
    }

    pub fn delete_device(&self, id: i64) -> Result<bool> {
        Ok(self.delete_devices(&[id])? == 1)
    }

    /// Remove devices with their addresses, MACs, links, services and
    /// interfaces, in one transaction, so a device still on the network is
    /// discovered afresh. Events, logs, checks and backups stay, without the
    /// device. Returns how many of `ids` existed.
    pub fn delete_devices(&self, ids: &[i64]) -> Result<usize> {
        if ids.len() > 5000 {
            return Err(crate::err("at most 5000 devices at once".into()));
        }
        self.write_now(|c| {
            c.execute_batch("BEGIN IMMEDIATE")?;
            let run = || -> rusqlite::Result<usize> {
                let mut n = 0;
                for &id in ids {
                    c.execute("DELETE FROM addresses WHERE device_id = ?1", [id])?;
                    n += c.execute("DELETE FROM devices WHERE id = ?1", [id])?;
                }
                Ok(n)
            };
            match run() {
                Ok(n) => {
                    c.execute_batch("COMMIT")?;
                    Ok(n)
                }
                Err(e) => {
                    let _ = c.execute_batch("ROLLBACK");
                    Err(e)
                }
            }
        })
    }

    pub fn top(&self, by: TopBy, minutes: i64, limit: i64) -> Result<Vec<TopRow>> {
        let since = now_ms() - minutes.clamp(1, 60 * 24 * 31) * 60_000;
        let limit = limit.clamp(1, 1000);
        let sql = match by {
            TopBy::Talkers => {
                "WITH t AS (SELECT src AS ip, bytes, packets, flows FROM traffic_minutes WHERE bucket_ms >= ?1 AND src <> ''
                            UNION ALL
                            SELECT dst, bytes, packets, flows FROM traffic_minutes WHERE bucket_ms >= ?1 AND dst <> '')
                 SELECT t.ip, SUM(bytes) b, SUM(packets), SUM(flows), a.device_id,
                    COALESCE(d.label, d.sys_name, d.hostname), NULL, NULL, NULL, NULL
                 FROM t LEFT JOIN addresses a ON a.ip = t.ip LEFT JOIN devices d ON d.id = a.device_id
                 GROUP BY t.ip ORDER BY b DESC LIMIT ?2"
            }
            TopBy::Conversations => {
                "SELECT t.src, SUM(bytes) b, SUM(packets), SUM(flows), a.device_id,
                    COALESCE(d.label, d.sys_name, d.hostname), t.dst,
                    COALESCE(d2.label, d2.sys_name, d2.hostname), t.protocol, t.service_port
                 FROM traffic_minutes t
                    LEFT JOIN addresses a ON a.ip = t.src LEFT JOIN devices d ON d.id = a.device_id
                    LEFT JOIN addresses a2 ON a2.ip = t.dst LEFT JOIN devices d2 ON d2.id = a2.device_id
                 WHERE bucket_ms >= ?1 GROUP BY t.src, t.dst, t.protocol, t.service_port ORDER BY b DESC LIMIT ?2"
            }
            TopBy::Ports => {
                "SELECT protocol || '/' || service_port, SUM(bytes) b, SUM(packets), SUM(flows), NULL, NULL,
                    NULL, NULL, protocol, service_port
                 FROM traffic_minutes WHERE bucket_ms >= ?1 GROUP BY protocol, service_port ORDER BY b DESC LIMIT ?2"
            }
            TopBy::Protocols => {
                "SELECT CAST(protocol AS TEXT), SUM(bytes) b, SUM(packets), SUM(flows), NULL, NULL,
                    NULL, NULL, protocol, NULL
                 FROM traffic_minutes WHERE bucket_ms >= ?1 GROUP BY protocol ORDER BY b DESC LIMIT ?2"
            }
            TopBy::Exporters => {
                "SELECT e.ip || ' #' || e.source_id, SUM(t.bytes) b, SUM(t.packets), SUM(t.flows), a.device_id,
                    COALESCE(d.label, d.sys_name, d.hostname), NULL, NULL, NULL, NULL
                 FROM traffic_minutes t JOIN exporters e ON e.id = t.exporter_id
                    LEFT JOIN addresses a ON a.ip = e.ip LEFT JOIN devices d ON d.id = a.device_id
                 WHERE bucket_ms >= ?1 GROUP BY t.exporter_id ORDER BY b DESC LIMIT ?2"
            }
        };
        self.read(|c| {
            c.prepare_cached(sql)?
                .query_map(params![since, limit], |r| {
                    Ok(TopRow {
                        key: r.get(0)?,
                        bytes: r.get(1)?,
                        packets: r.get(2)?,
                        flows: r.get(3)?,
                        device_id: r.get(4)?,
                        label: r.get(5)?,
                        peer: r.get(6)?,
                        peer_label: r.get(7)?,
                        protocol: r.get(8)?,
                        port: r.get(9)?,
                    })
                })?
                .collect()
        })
    }

    /// Per-minute totals, optionally restricted to one device's addresses.
    pub fn series(&self, minutes: i64, device: Option<i64>) -> Result<Vec<SeriesPoint>> {
        let since = now_ms() - minutes.clamp(1, 60 * 24 * 31) * 60_000;
        self.read(|c| {
            let map = |r: &Row| {
                Ok(SeriesPoint {
                    t: r.get(0)?,
                    bytes: r.get(1)?,
                    packets: r.get(2)?,
                    flows: r.get(3)?,
                })
            };
            match device {
                None => c
                    .prepare_cached(
                        "SELECT bucket_ms, SUM(bytes), SUM(packets), SUM(flows) FROM traffic_minutes
                         WHERE bucket_ms >= ?1 GROUP BY bucket_ms ORDER BY bucket_ms",
                    )?
                    .query_map([since], map)?
                    .collect(),
                Some(id) => c
                    .prepare_cached(
                        "WITH mine AS (SELECT ip FROM addresses WHERE device_id = ?2)
                         SELECT bucket_ms, SUM(bytes), SUM(packets), SUM(flows) FROM traffic_minutes
                         WHERE bucket_ms >= ?1 AND (src IN mine OR dst IN mine)
                         GROUP BY bucket_ms ORDER BY bucket_ms",
                    )?
                    .query_map(params![since, id], map)?
                    .collect(),
            }
        })
    }

    pub fn flows(
        &self,
        minutes: i64,
        ip: Option<&str>,
        port: Option<u16>,
        limit: i64,
    ) -> Result<Vec<FlowRow>> {
        let since = now_ms() - minutes.clamp(1, 60 * 24 * 31) * 60_000;
        self.read(|c| {
            c.prepare_cached(
                "SELECT f.received_ms, e.ip, f.src, f.dst, f.src_port, f.dst_port, f.protocol, f.bytes,
                    f.packets, f.tcp_flags, f.start_ms, f.end_ms, f.sampling_interval
                 FROM flows f JOIN exporters e ON e.id = f.exporter_id
                 WHERE f.received_ms >= ?1 AND (?2 IS NULL OR f.src = ?2 OR f.dst = ?2)
                    AND (?3 IS NULL OR f.src_port = ?3 OR f.dst_port = ?3)
                 ORDER BY f.id DESC LIMIT ?4",
            )?
            .query_map(params![since, ip, port, limit.clamp(1, 5000)], |r| {
                Ok(FlowRow {
                    received_ms: r.get(0)?,
                    exporter: r.get(1)?,
                    src: r.get(2)?,
                    dst: r.get(3)?,
                    src_port: r.get(4)?,
                    dst_port: r.get(5)?,
                    protocol: r.get(6)?,
                    bytes: r.get(7)?,
                    packets: r.get(8)?,
                    tcp_flags: r.get(9)?,
                    start_ms: r.get(10)?,
                    end_ms: r.get(11)?,
                    sampling_interval: r.get(12)?,
                })
            })?
            .collect()
        })
    }

    pub fn exporters(&self) -> Result<Vec<ExporterRow>> {
        self.read(|c| {
            c.prepare_cached(
                "SELECT e.id, e.ip, e.source_id, COALESCE(d.label, d.sys_name, d.hostname), e.first_seen, e.last_seen,
                    e.packets, e.flows, e.rejected, e.seq_gaps, e.seq_missing, e.restarts,
                    e.unknown_template_flowsets, e.sampling_interval, e.protocol
                 FROM exporters e LEFT JOIN addresses a ON a.ip = e.ip LEFT JOIN devices d ON d.id = a.device_id
                 ORDER BY e.last_seen DESC",
            )?
            .query_map([], |r| {
                Ok(ExporterRow {
                    id: r.get(0)?,
                    ip: r.get(1)?,
                    source_id: r.get(2)?,
                    label: r.get(3)?,
                    first_seen: r.get(4)?,
                    last_seen: r.get(5)?,
                    packets: r.get(6)?,
                    flows: r.get(7)?,
                    rejected: r.get(8)?,
                    seq_gaps: r.get(9)?,
                    seq_missing: r.get(10)?,
                    restarts: r.get(11)?,
                    unknown_template_flowsets: r.get(12)?,
                    sampling_interval: r.get(13)?,
                    protocol: r.get(14)?,
                })
            })?
            .collect()
        })
    }

    pub fn discovery_runs(&self, limit: i64) -> Result<Vec<DiscoveryRunRow>> {
        self.read(|c| {
            c.prepare_cached(
                "SELECT started_ms, finished_ms, networks, hosts_probed, hosts_found, snmp_devices, error
                 FROM discovery_runs ORDER BY id DESC LIMIT ?1",
            )?
            .query_map([limit.clamp(1, 100)], |r| {
                Ok(DiscoveryRunRow {
                    started_ms: r.get(0)?,
                    finished_ms: r.get(1)?,
                    networks: r.get(2)?,
                    hosts_probed: r.get(3)?,
                    hosts_found: r.get(4)?,
                    snmp_devices: r.get(5)?,
                    error: r.get(6)?,
                })
            })?
            .collect()
        })
    }

    /// SNMP-capable devices to poll: (id, address).
    pub fn snmp_targets(&self) -> Result<Vec<(i64, String)>> {
        self.read(|c| {
            c.prepare_cached(
                "SELECT id, primary_ip FROM devices WHERE snmp = 1 AND primary_ip IS NOT NULL",
            )?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect()
        })
    }

    pub fn overview(&self, online_window_ms: i64) -> Result<Overview> {
        let online_after = now_ms() - online_window_ms;
        let hour_ago = now_ms() - 3_600_000;
        self.read(|c| {
            let one = |sql: &str, p: &[&dyn rusqlite::ToSql]| -> rusqlite::Result<i64> {
                c.query_row(sql, p, |r| r.get(0))
            };
            let kinds = c
                .prepare_cached("SELECT kind, COUNT(*) FROM devices GROUP BY kind ORDER BY 2 DESC")?
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(Overview {
                devices: one("SELECT COUNT(*) FROM devices", &[])?,
                devices_up: one(
                    "SELECT COUNT(*) FROM devices WHERE last_seen >= ?1",
                    &[&online_after],
                )?,
                snmp_devices: one("SELECT COUNT(*) FROM devices WHERE snmp = 1", &[])?,
                links: one("SELECT COUNT(*) FROM links WHERE kind <> 'arp'", &[])?,
                exporters: one("SELECT COUNT(*) FROM exporters", &[])?,
                flows_last_hour: one(
                    "SELECT COALESCE(SUM(flows),0) FROM traffic_minutes WHERE bucket_ms >= ?1",
                    &[&hour_ago],
                )?,
                bytes_last_hour: one(
                    "SELECT COALESCE(SUM(bytes),0) FROM traffic_minutes WHERE bucket_ms >= ?1",
                    &[&hour_ago],
                )?,
                kinds,
            })
        })
    }

    /// Network map: devices, physical/inferred links, and recent traffic.
    ///
    /// ARP adjacency is shown only for devices with no LLDP/CDP/FDB link, so
    /// well-instrumented networks are drawn from real wiring. Traffic rates
    /// are averaged over `traffic_minutes`. Addresses outside the inventory
    /// are folded into one [`EXTERNAL_NODE`].
    pub fn topology(&self, online_window_ms: i64, traffic_minutes: i64) -> Result<Topology> {
        self.topology_via(online_window_ms, traffic_minutes, &[])
    }

    /// [`Store::topology`] with hints for the gateway: addresses (in order of
    /// preference) of the way out of this network, such as the host's default
    /// gateway, or its own addresses when ONO runs on the router. The first
    /// hint owned by an inventory device wins; without one, the only router
    /// or firewall in the inventory (if there is exactly one).
    ///
    /// With a gateway, every device that has no link and shares its site is
    /// drawn hanging off it (kind `gateway`, low confidence: inferred, not
    /// wiring), and traffic to addresses outside the inventory is one line
    /// from the gateway to [`EXTERNAL_NODE`]; a device's own outside traffic
    /// is added to its gateway line. Without a gateway the
    /// [`MAX_EXTERNAL_EDGES`] busiest devices get their own line to it.
    pub fn topology_via(
        &self,
        online_window_ms: i64,
        traffic_minutes: i64,
        gateway_hints: &[String],
    ) -> Result<Topology> {
        let online_after = now_ms() - online_window_ms;
        let since = now_ms() - traffic_minutes.clamp(1, 1440) * 60_000;
        let secs = (traffic_minutes.clamp(1, 1440) * 60) as f64;
        self.read(|c| {
            let mut nodes: Vec<TopoNode> = c
                .prepare_cached(
                    "SELECT id, COALESCE(label, sys_name, hostname, primary_ip, primary_mac, 'device ' || id),
                        kind, primary_ip, vendor, last_seen, state, site, tags FROM devices",
                )?
                .query_map([], |r| {
                    let last_seen: i64 = r.get(5)?;
                    Ok(TopoNode {
                        id: r.get(0)?,
                        label: r.get(1)?,
                        kind: r.get(2)?,
                        ip: r.get(3)?,
                        vendor: r.get(4)?,
                        status: status(&r.get::<_, String>(6)?, last_seen, online_after),
                        last_seen,
                        bytes_per_s: 0,
                        site: r.get(7)?,
                        tags: crate::groups::decode_tags(r.get(8)?),
                    })
                })?
                .collect::<rusqlite::Result<_>>()?;
            let raw: Vec<TopoEdge> = c
                .prepare_cached("SELECT a_device, a_port, b_device, b_port, kind, confidence FROM links")?
                .query_map([], |r| {
                    Ok(TopoEdge {
                        from: r.get(0)?,
                        from_port: r.get(1)?,
                        to: r.get(2)?,
                        to_port: r.get(3)?,
                        kind: r.get(4)?,
                        confidence: r.get(5)?,
                        bytes_per_s: 0,
                    })
                })?
                .collect::<rusqlite::Result<_>>()?;
            // Merge both directions of the same physical link.
            let mut physical: HashSet<i64> = HashSet::new();
            let mut seen: HashSet<(i64, i64, String)> = HashSet::new();
            let mut edges = Vec::new();
            // A host behind an unmanaged switch (low-confidence FDB) is
            // drawn there only if nothing more specific places it: the AP
            // whose export carries its traffic, below, comes first.
            let shared_port = |e: &TopoEdge| e.kind == "fdb" && e.confidence == "low";
            let passed_on = heard_through(c)?;
            let heard = |e: &TopoEdge| {
                matches!(e.kind.as_str(), "lldp" | "cdp")
                    && passed_on.contains(&(e.from, port_key(&e.from_port), e.to))
            };
            // A VM's NICs sit on its host's bridges, and a Linux bridge
            // passes CDP (and LLDP, when allowed) through, so the switch on
            // the host's cable hears the guest as its own neighbour. When the
            // host is linked to that switch too, the guest hangs off the host.
            let mut hosts_of: HashMap<i64, Vec<i64>> = HashMap::new();
            for e in raw.iter().filter(|e| e.kind == "vm") {
                hosts_of.entry(e.to).or_default().push(e.from);
            }
            let wired: HashSet<(i64, i64)> = raw
                .iter()
                .filter(|e| matches!(e.kind.as_str(), "lldp" | "cdp" | "fdb"))
                .map(|e| (e.from.min(e.to), e.from.max(e.to)))
                .collect();
            let through_host = |e: &TopoEdge| {
                let via = |guest: i64, other: i64| {
                    hosts_of.get(&guest).is_some_and(|hosts| {
                        hosts
                            .iter()
                            .any(|&h| h != other && wired.contains(&(h.min(other), h.max(other))))
                    })
                };
                matches!(e.kind.as_str(), "lldp" | "cdp") && (via(e.to, e.from) || via(e.from, e.to))
            };
            for e in raw
                .iter()
                .filter(|e| e.kind != "arp" && !shared_port(e) && !heard(e) && !through_host(e))
            {
                physical.insert(e.from);
                physical.insert(e.to);
                // LLDP and CDP for the same cable are one line.
                let kind = if matches!(e.kind.as_str(), "lldp" | "cdp") {
                    "lldp/cdp".to_string()
                } else {
                    e.kind.clone()
                };
                let key = (e.from.min(e.to), e.from.max(e.to), kind);
                if seen.insert(key) {
                    edges.push(e.clone());
                }
            }
            // Traffic: map addresses to devices, then sum per node and per edge.
            let owner: HashMap<String, i64> = c
                .prepare_cached("SELECT ip, device_id FROM addresses WHERE device_id IS NOT NULL")?
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            let pairs: Vec<(i64, String, String, i64)> = c
                .prepare_cached(
                    "SELECT exporter_id, src, dst, SUM(bytes) FROM traffic_minutes WHERE bucket_ms >= ?1
                     GROUP BY exporter_id, src, dst",
                )?
                .query_map([since], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
                .collect::<rusqlite::Result<_>>()?;
            // The way out: the first hint an inventory device owns, else the
            // only router/firewall.
            let gateway = gateway_hints
                .iter()
                .filter_map(|ip| owner.get(ip).copied())
                .find(|g| nodes.iter().any(|n| n.id == *g))
                .or_else(|| {
                    let mut routers = nodes
                        .iter()
                        .filter(|n| n.kind == "router" || n.kind == "firewall");
                    match (routers.next(), routers.next()) {
                        (Some(only), None) => Some(only.id),
                        _ => None,
                    }
                });

            // Exporters in the inventory, such as access points running
            // softflowd: a device whose traffic to the outside an exporter
            // sees sits behind that exporter (a Wi-Fi client of that AP).
            // Traffic between two inventory devices says nothing about where
            // either one is, and the gateway sees everyone's outside traffic.
            // So does any switch, router or firewall that exports: it carries
            // the outside traffic of every host behind it, wherever they are,
            // so only other exporters (APs, or unknown) place hosts.
            let exporter_device: HashMap<i64, i64> = c
                .prepare_cached(
                    "SELECT e.id, a.device_id FROM exporters e JOIN addresses a ON a.ip = e.ip
                     JOIN devices d ON d.id = a.device_id
                     WHERE d.kind NOT IN ('switch', 'router', 'firewall')",
                )?
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            let exporter_devices: HashSet<i64> = exporter_device.values().copied().collect();
            let mut behind: HashMap<i64, HashMap<i64, i64>> = HashMap::new();
            let mut per_node: HashMap<i64, i64> = HashMap::new();
            let mut per_pair: HashMap<(i64, i64), i64> = HashMap::new();
            for (exporter, src, dst, bytes) in &pairs {
                let a = owner.get(src).copied().unwrap_or(EXTERNAL_NODE);
                let b = owner.get(dst).copied().unwrap_or(EXTERNAL_NODE);
                *per_node.entry(a).or_default() += bytes;
                if b != a {
                    *per_node.entry(b).or_default() += bytes;
                }
                *per_pair.entry((a.min(b), a.max(b))).or_default() += bytes;
                if let Some(&via) = exporter_device.get(exporter)
                    && Some(via) != gateway
                    && (a == EXTERNAL_NODE) != (b == EXTERNAL_NODE)
                {
                    let host = if a == EXTERNAL_NODE { b } else { a };
                    if !exporter_devices.contains(&host) {
                        *behind.entry(host).or_default().entry(via).or_default() += bytes;
                    }
                }
            }
            // Each unplaced host goes behind the exporter that carried most
            // of its outside traffic in the window (a roaming client follows
            // its current AP); ties go to the lower device id.
            let mut placed: Vec<(i64, i64)> = behind
                .into_iter()
                .filter(|(host, _)| !physical.contains(host))
                .filter_map(|(host, vias)| {
                    vias.into_iter()
                        .filter(|(_, bytes)| *bytes > 0)
                        .max_by_key(|(via, bytes)| (*bytes, -via))
                        .map(|(via, _)| (via, host))
                })
                .collect();
            placed.sort_unstable();
            for (via, host) in placed {
                physical.insert(host);
                seen.insert((via.min(host), via.max(host), "exporter".into()));
                edges.push(TopoEdge {
                    from: via,
                    from_port: String::new(),
                    to: host,
                    to_port: String::new(),
                    kind: "exporter".into(),
                    confidence: "low".into(),
                    bytes_per_s: 0,
                });
            }
            // A host several shared ports see (the unmanaged switch's port,
            // and an AP's or a switch's port towards the rest of the LAN) is
            // on the one with the fewest hosts: the closest to it. Placements
            // not refreshed by the last few discovery runs are left out.
            let fresh_after = now_ms() - SHARED_PORT_FRESH_MS;
            let shared: Vec<(i64, String, i64)> = c
                .prepare_cached(
                    "SELECT a_device, a_port, b_device FROM links
                     WHERE kind = 'fdb' AND confidence = 'low' AND last_seen >= ?1",
                )?
                .query_map([fresh_after], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<_>>()?;
            let mut port_hosts: HashMap<(i64, &str), usize> = HashMap::new();
            for (dev, port, _) in &shared {
                *port_hosts.entry((*dev, port.as_str())).or_default() += 1;
            }
            let mut closest: BTreeMap<i64, (usize, i64, &str)> = BTreeMap::new();
            for (dev, port, host) in &shared {
                if physical.contains(host) {
                    continue;
                }
                let candidate = (port_hosts[&(*dev, port.as_str())], *dev, port.as_str());
                closest
                    .entry(*host)
                    .and_modify(|best| *best = (*best).min(candidate))
                    .or_insert(candidate);
            }
            for (host, (_, dev, port)) in closest {
                physical.insert(host);
                seen.insert((dev.min(host), dev.max(host), "fdb".into()));
                edges.push(TopoEdge {
                    from: dev,
                    from_port: port.to_string(),
                    to: host,
                    to_port: String::new(),
                    kind: "fdb".into(),
                    confidence: "low".into(),
                    bytes_per_s: 0,
                });
            }
            // An ARP entry says where a host is only when it is in a router's
            // table (the host's way out): switches, access points and servers
            // with a management address pick up ARP entries from all over the
            // LAN, so a host would hang off whichever of them listed it.
            let routers: HashSet<i64> = nodes
                .iter()
                .filter(|n| n.kind == "router" || n.kind == "firewall")
                .map(|n| n.id)
                .collect();
            for e in raw.iter().filter(|e| e.kind == "arp" && routers.contains(&e.from)) {
                if physical.contains(&e.to) {
                    continue;
                }
                if seen.insert((e.from.min(e.to), e.from.max(e.to), "arp".into())) {
                    physical.insert(e.to);
                    edges.push(e.clone());
                }
            }
            for n in &mut nodes {
                n.bytes_per_s = (*per_node.get(&n.id).unwrap_or(&0) as f64 / secs) as i64;
            }
            let pair_bytes =
                |a: i64, b: i64| per_pair.get(&(a.min(b), a.max(b))).copied().unwrap_or(0);
            let host_bytes = |host: i64| per_node.get(&host).copied().unwrap_or(0);
            // Measured port rates (SNMP interface counters, bytes/s in plus
            // out), by device and any of the port's names, from recent polls.
            let mut port_rate: HashMap<(i64, String), i64> = HashMap::new();
            {
                let mut q = c.prepare_cached(
                    "SELECT device_id, name, descr, alias, in_bps, out_bps FROM interfaces
                     WHERE updated_ms >= ?1 AND (in_bps IS NOT NULL OR out_bps IS NOT NULL)",
                )?;
                let rows = q.query_map([now_ms() - PORT_RATE_FRESH_MS], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        [r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?],
                        r.get::<_, Option<i64>>(4)?.unwrap_or(0)
                            + r.get::<_, Option<i64>>(5)?.unwrap_or(0),
                    ))
                })?;
                for row in rows {
                    let (device, names, bps) = row?;
                    for name in names.into_iter().filter(|n| !n.is_empty()) {
                        port_rate.entry((device, name.to_ascii_lowercase())).or_insert(bps / 8);
                    }
                }
            }
            let rate_at = |device: i64, port: &str| {
                (!port.is_empty())
                    .then(|| port_rate.get(&(device, port.to_ascii_lowercase())).copied())
                    .flatten()
            };
            let infrastructure: HashSet<i64> = nodes
                .iter()
                .filter(|n| matches!(n.kind.as_str(), "router" | "firewall" | "switch" | "access_point"))
                .map(|n| n.id)
                .collect();
            // A virtualisation host's line also carries its VMs' traffic.
            let mut vm_bytes: HashMap<i64, i64> = HashMap::new();
            for e in edges.iter().filter(|e| e.kind == "vm") {
                *vm_bytes.entry(e.from).or_default() += host_bytes(e.to);
            }
            for e in &mut edges {
                // A link between infrastructure devices (LLDP/CDP, or a
                // switch port towards an AP or switch) carries what its port
                // measures: all the traffic crossing it, NetFlow or not.
                let link = matches!(e.kind.as_str(), "lldp" | "cdp")
                    || (e.kind == "fdb" && infrastructure.contains(&e.to));
                if link
                    && let Some(rate) = rate_at(e.from, &e.from_port).or_else(|| rate_at(e.to, &e.to_port))
                {
                    e.bytes_per_s = rate;
                    continue;
                }
                // A host's own line (from its switch port, radio, AP, router
                // or virtualisation host) carries all of the host's traffic,
                // which all crosses it: to the outside and to other devices
                // alike. Other lines carry the traffic between their two ends.
                let bytes = if is_host_line(&e.kind) {
                    host_bytes(e.to) + vm_bytes.get(&e.to).copied().unwrap_or(0)
                } else {
                    pair_bytes(e.from, e.to)
                };
                e.bytes_per_s = (bytes as f64 / secs) as i64;
            }
            if let Some(g) = gateway {
                let g_site = nodes.iter().find(|n| n.id == g).and_then(|n| n.site.clone());
                // An exporting AP's lines to its clients do not connect the
                // AP itself: without an LLDP/FDB line it hangs off the gateway.
                let linked: HashSet<i64> = edges
                    .iter()
                    .flat_map(|e| {
                        if e.kind == "exporter" {
                            vec![e.to]
                        } else {
                            vec![e.from, e.to]
                        }
                    })
                    .collect();
                for n in &nodes {
                    if n.id == g || linked.contains(&n.id) || n.site != g_site {
                        continue;
                    }
                    let bytes = host_bytes(n.id);
                    edges.push(TopoEdge {
                        from: g,
                        to: n.id,
                        kind: "gateway".into(),
                        from_port: String::new(),
                        to_port: String::new(),
                        confidence: "low".into(),
                        bytes_per_s: (bytes as f64 / secs) as i64,
                    });
                }
            }
            // External traffic: one line from the gateway, or lines from the
            // busiest inventory devices talking to unknown addresses.
            let mut external: Vec<(i64, i64)> = per_pair
                .iter()
                .filter(|((a, b), _)| (*a == EXTERNAL_NODE) != (*b == EXTERNAL_NODE))
                .map(|((a, b), bytes)| (if *a == EXTERNAL_NODE { *b } else { *a }, *bytes))
                .collect();
            if !external.is_empty() {
                external.sort_by_key(|(_, b)| -b);
                let total: i64 = per_node.get(&EXTERNAL_NODE).copied().unwrap_or(0);
                nodes.push(TopoNode {
                    id: EXTERNAL_NODE,
                    label: "External / unknown".into(),
                    kind: "external".into(),
                    ip: None,
                    vendor: None,
                    status: "up".into(),
                    last_seen: now_ms(),
                    bytes_per_s: (total as f64 / secs) as i64,
                    site: None,
                    tags: Vec::new(),
                });
                let lines: Vec<(i64, i64)> = match gateway {
                    Some(g) => vec![(g, total)],
                    None => external.into_iter().take(MAX_EXTERNAL_EDGES).collect(),
                };
                for (dev, bytes) in lines {
                    edges.push(TopoEdge {
                        from: dev,
                        to: EXTERNAL_NODE,
                        kind: "flow".into(),
                        from_port: String::new(),
                        to_port: String::new(),
                        confidence: "low".into(),
                        bytes_per_s: (bytes as f64 / secs) as i64,
                    });
                }
            }
            Ok(Topology {
                nodes,
                edges,
                gateway,
            })
        })
    }
}

/// Traffic by (protocol, service port) over a window.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PortTotal {
    pub protocol: Option<u8>,
    pub port: Option<u16>,
    pub bytes: i64,
    pub packets: i64,
    pub flows: i64,
}

/// One source-to-destination pair with its traffic.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct PairTotal {
    pub src: String,
    pub src_device: Option<i64>,
    pub src_label: Option<String>,
    pub dst: String,
    pub dst_device: Option<i64>,
    pub dst_label: Option<String>,
    pub bytes: i64,
    pub flows: i64,
}

/// Traffic to and from one address.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AddressTotal {
    pub ip: String,
    pub bytes: i64,
    pub flows: i64,
}

/// The raw figures of the traffic analysis page.
#[derive(Debug, Clone, Default, Serialize)]
pub struct TrafficBreakdown {
    pub ports: Vec<PortTotal>,
    pub pairs: Vec<PairTotal>,
    pub addresses: Vec<AddressTotal>,
}

/// Most distinct addresses the breakdown returns (for country lookups).
const BREAKDOWN_ADDRESSES: i64 = 5000;

impl Store {
    /// Traffic of the last `minutes` by protocol and port, the top `pairs`
    /// source/destination pairs, and the busiest addresses. With `only`,
    /// just rows whose source or destination is one of those addresses (a
    /// site-limited user's devices).
    pub fn traffic_breakdown(
        &self,
        minutes: i64,
        pairs: i64,
        only: Option<&[String]>,
    ) -> Result<TrafficBreakdown> {
        let since = now_ms() - minutes.clamp(1, 60 * 24 * 31) * 60_000;
        let pairs = pairs.clamp(1, 100);
        let only_json = only.map(|ips| {
            let quoted: Vec<String> = ips
                .iter()
                .map(|s| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")))
                .collect();
            format!("[{}]", quoted.join(","))
        });
        // ?2 is NULL (everything) or a JSON array of addresses.
        let rows = "SELECT * FROM traffic_minutes WHERE bucket_ms >= ?1 AND (?2 IS NULL
                OR src IN (SELECT value FROM json_each(?2)) OR dst IN (SELECT value FROM json_each(?2)))";
        self.read(|c| {
            let ports = c
                .prepare_cached(&format!(
                    "SELECT protocol, service_port, SUM(bytes), SUM(packets), SUM(flows) FROM ({rows})
                     GROUP BY protocol, service_port ORDER BY SUM(bytes) DESC LIMIT 2000"
                ))?
                .query_map(params![since, only_json], |r| {
                    let proto: i64 = r.get(0)?;
                    let port: i64 = r.get(1)?;
                    Ok(PortTotal {
                        protocol: u8::try_from(proto).ok(),
                        port: u16::try_from(port).ok(),
                        bytes: r.get(2)?,
                        packets: r.get(3)?,
                        flows: r.get(4)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let pairs = c
                .prepare_cached(&format!(
                    "WITH t AS (SELECT src, dst, SUM(bytes) b, SUM(flows) f FROM ({rows})
                        WHERE src <> '' AND dst <> '' GROUP BY src, dst ORDER BY b DESC LIMIT ?3)
                     SELECT t.src, a.device_id, COALESCE(d.label, d.sys_name, d.hostname),
                        t.dst, a2.device_id, COALESCE(d2.label, d2.sys_name, d2.hostname), t.b, t.f
                     FROM t LEFT JOIN addresses a ON a.ip = t.src LEFT JOIN devices d ON d.id = a.device_id
                        LEFT JOIN addresses a2 ON a2.ip = t.dst LEFT JOIN devices d2 ON d2.id = a2.device_id
                     ORDER BY t.b DESC"
                ))?
                .query_map(params![since, only_json, pairs], |r| {
                    Ok(PairTotal {
                        src: r.get(0)?,
                        src_device: r.get(1)?,
                        src_label: r.get(2)?,
                        dst: r.get(3)?,
                        dst_device: r.get(4)?,
                        dst_label: r.get(5)?,
                        bytes: r.get(6)?,
                        flows: r.get(7)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let addresses = c
                .prepare_cached(&format!(
                    "WITH f AS ({rows}),
                     t AS (SELECT src AS ip, bytes, flows FROM f WHERE src <> ''
                           UNION ALL SELECT dst, bytes, flows FROM f WHERE dst <> '')
                     SELECT ip, SUM(bytes) b, SUM(flows) FROM t GROUP BY ip ORDER BY b DESC LIMIT ?3"
                ))?
                .query_map(params![since, only_json, BREAKDOWN_ADDRESSES], |r| {
                    Ok(AddressTotal {
                        ip: r.get(0)?,
                        bytes: r.get(1)?,
                        flows: r.get(2)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(TrafficBreakdown {
                ports,
                pairs,
                addresses,
            })
        })
    }
}
