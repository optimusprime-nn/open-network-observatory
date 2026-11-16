//! Typed walkers for the MIBs discovery needs. Every walker returns plain
//! structs, treats an absent table as empty, and reports absent columns as
//! `None` rather than zero. Empty strings are reported as `None`.
//!
//! Errors are returned only for transport/security failures (timeout,
//! SNMPv3 reports, looping agents); an agent error-status on a single column
//! walk is treated as "column not available".

mod classify;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use crate::ber::{Oid, Value};
use crate::client::Client;
use crate::error::{Error, Result};

pub use classify::{ClassifyHints, DeviceKind, classify, classify_hints, vendor_from_enterprise};

/// A 48-bit MAC address. Displays as `aa:bb:cc:dd:ee:ff`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    /// From exactly 6 bytes.
    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        <[u8; 6]>::try_from(b).ok().map(Self)
    }

    fn from_arcs(a: &[u32]) -> Option<Self> {
        if a.len() != 6 {
            return None;
        }
        let mut m = [0u8; 6];
        for (d, &s) in m.iter_mut().zip(a) {
            *d = u8::try_from(s).ok()?;
        }
        Some(Self(m))
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

impl fmt::Debug for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MacAddr({self})")
    }
}

// ------------------------------------------------------------------ helpers

fn oid(arcs: &[u32]) -> Result<Oid> {
    Ok(Oid::new(arcs)?)
}

/// index arcs -> column -> value
type Rows = BTreeMap<Vec<u32>, BTreeMap<u32, Value>>;

/// Walk the given columns of a conceptual table rooted at `entry`.
fn table(c: &Client, entry: &[u32], cols: &[u32]) -> Result<Rows> {
    let mut rows = Rows::new();
    let base = oid(entry)?;
    for &col in cols {
        let col_oid = base.extend(&[col])?;
        let vbs = match c.walk(&col_oid) {
            Ok(v) => v,
            Err(Error::Snmp { .. }) => continue,
            Err(e) => return Err(e),
        };
        for (o, v) in vbs {
            if let Some(idx) = o.suffix(&col_oid)
                && !idx.is_empty()
                && !v.is_exception()
            {
                rows.entry(idx.to_vec()).or_default().insert(col, v);
            }
        }
    }
    Ok(rows)
}

/// GET that tolerates missing objects on every version: returns one entry per
/// requested OID, `None` where the agent has no value.
fn get_tolerant(c: &Client, oids: &[Oid]) -> Result<Vec<Option<Value>>> {
    let mut out: Vec<Option<Value>> = vec![None; oids.len()];
    let mut pending: Vec<usize> = (0..oids.len()).collect();
    while !pending.is_empty() {
        let req: Vec<Oid> = pending
            .iter()
            .filter_map(|&i| oids.get(i).cloned())
            .collect();
        match c.get(&req) {
            Ok(vbs) => {
                for (k, (o, v)) in vbs.into_iter().enumerate() {
                    if let Some(&i) = pending.get(k)
                        && oids.get(i) == Some(&o)
                        && !v.is_exception()
                        && let Some(slot) = out.get_mut(i)
                    {
                        *slot = Some(v);
                    }
                }
                break;
            }
            // v1 noSuchName (or similar) naming one varbind: drop it, retry.
            Err(Error::Snmp { index, .. })
                if index >= 1 && (index as usize) <= pending.len() && pending.len() > 1 =>
            {
                pending.remove(index as usize - 1);
            }
            Err(Error::Snmp { .. }) if pending.len() > 1 => {
                // Unattributed error: fall back to one OID per request.
                for &i in &pending {
                    if let Some(o) = oids.get(i)
                        && let Some(v) = get_tolerant(c, std::slice::from_ref(o))?.pop().flatten()
                        && let Some(slot) = out.get_mut(i)
                    {
                        *slot = Some(v);
                    }
                }
                break;
            }
            Err(Error::Snmp { .. }) => break,
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

/// True if the agent has at least one object under `root`.
fn subtree_present(c: &Client, root: &[u32]) -> Result<bool> {
    let r = oid(root)?;
    match c.get_next(std::slice::from_ref(&r)) {
        Ok(vbs) => Ok(vbs
            .first()
            .is_some_and(|(o, v)| !v.is_exception() && o.starts_with(&r) && o.len() > r.len())),
        Err(Error::Snmp { .. }) => Ok(false),
        Err(e) => Err(e),
    }
}

fn text(v: Option<&Value>) -> Option<String> {
    let b = v?.as_bytes()?;
    let s = String::from_utf8_lossy(b);
    let s = s.trim_end_matches(['\0', ' ', '\r', '\n', '\t']);
    (!s.is_empty()).then(|| s.to_string())
}

fn uint(v: Option<&Value>) -> Option<u64> {
    v?.as_u64()
}

fn u32v(v: Option<&Value>) -> Option<u32> {
    uint(v).and_then(|x| u32::try_from(x).ok())
}

fn int(v: Option<&Value>) -> Option<i64> {
    v?.as_i64()
}

fn mac(v: Option<&Value>) -> Option<MacAddr> {
    MacAddr::from_bytes(v?.as_bytes()?)
}

fn single_index(idx: &[u32]) -> Option<u32> {
    match idx {
        [i] => Some(*i),
        _ => None,
    }
}

fn ipv4_from_arcs(a: &[u32]) -> Option<Ipv4Addr> {
    match a {
        [x, y, z, w] => Some(Ipv4Addr::new(
            u8::try_from(*x).ok()?,
            u8::try_from(*y).ok()?,
            u8::try_from(*z).ok()?,
            u8::try_from(*w).ok()?,
        )),
        _ => None,
    }
}

fn ip_from_bytes(b: &[u8]) -> Option<IpAddr> {
    match b.len() {
        4 => <[u8; 4]>::try_from(b)
            .ok()
            .map(|a| IpAddr::V4(Ipv4Addr::from(a))),
        16 => <[u8; 16]>::try_from(b)
            .ok()
            .map(|a| IpAddr::V6(Ipv6Addr::from(a))),
        _ => None,
    }
}

/// Parse an `InetAddressType, InetAddress` index pair (length-prefixed
/// InetAddress). Zoned types (ipv4z/ipv6z) drop the zone index. Returns the
/// address and the remaining arcs.
fn inet_from_index(a: &[u32]) -> Option<(IpAddr, &[u32])> {
    let (&kind, rest) = a.split_first()?;
    let (&len, rest) = rest.split_first()?;
    let len = usize::try_from(len).ok()?;
    if rest.len() < len {
        return None;
    }
    let (addr, tail) = rest.split_at(len);
    let bytes: Vec<u8> = addr
        .iter()
        .map(|&x| u8::try_from(x).ok())
        .collect::<Option<_>>()?;
    let ip = match (kind, len) {
        (1, 4) | (3, 8) => ip_from_bytes(bytes.get(..4)?)?,
        (2, 16) | (4, 20) => ip_from_bytes(bytes.get(..16)?)?,
        _ => return None,
    };
    Some((ip, tail))
}

fn printable(b: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(b).ok()?;
    let s = s.trim_end_matches('\0');
    (!s.is_empty() && !s.chars().any(char::is_control)).then(|| s.to_string())
}

fn hex(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Format an LLDP chassis/port ID. `mac_subtype` is the subtype meaning
/// macAddress (4 for chassis, 3 for port); `net_subtype` networkAddress.
fn lldp_id(
    subtype: Option<i64>,
    v: Option<&Value>,
    mac_subtype: i64,
    net_subtype: i64,
) -> Option<String> {
    let b = v?.as_bytes()?;
    if b.is_empty() {
        return None;
    }
    if subtype == Some(mac_subtype)
        && let Some(m) = MacAddr::from_bytes(b)
    {
        return Some(m.to_string());
    }
    if subtype == Some(net_subtype)
        && let Some((&family, addr)) = b.split_first()
        && matches!(family, 1 | 2)
        && let Some(ip) = ip_from_bytes(addr)
    {
        return Some(ip.to_string());
    }
    Some(printable(b).unwrap_or_else(|| hex(b)))
}

fn bits(v: Option<&Value>, names: &[&'static str]) -> Vec<&'static str> {
    let Some(b) = v.and_then(Value::as_bytes) else {
        return Vec::new();
    };
    names
        .iter()
        .enumerate()
        .filter(|(i, _)| {
            b.get(i / 8)
                .is_some_and(|byte| byte & (0x80 >> (i % 8)) != 0)
        })
        .map(|(_, n)| *n)
        .collect()
}

// ------------------------------------------------------------------- system

/// SNMPv2-MIB `system` group.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SystemInfo {
    /// sysDescr
    pub descr: Option<String>,
    /// sysObjectID in dotted notation.
    pub object_id: Option<String>,
    /// Private enterprise number from sysObjectID (1.3.6.1.4.1.N...).
    pub enterprise: Option<u32>,
    /// sysUpTime
    pub uptime: Option<Duration>,
    /// sysContact
    pub contact: Option<String>,
    /// sysName
    pub name: Option<String>,
    /// sysLocation
    pub location: Option<String>,
    /// sysServices (OSI layer bitmap, 0..=127)
    pub services: Option<u8>,
}

impl SystemInfo {
    /// Vendor name from the enterprise number, if known.
    pub fn vendor(&self) -> Option<&'static str> {
        self.enterprise.and_then(vendor_from_enterprise)
    }

    /// True if the agent returned none of the system objects.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

const SYSTEM: [u32; 7] = [1, 3, 6, 1, 2, 1, 1];
const ENTERPRISES: [u32; 6] = [1, 3, 6, 1, 4, 1];

/// Read the system group (sysDescr.0 .. sysServices.0).
pub fn system(c: &Client) -> Result<SystemInfo> {
    let oids: Vec<Oid> = [1u32, 2, 3, 4, 5, 6, 7]
        .iter()
        .map(|&n| oid(&SYSTEM)?.extend(&[n, 0]).map_err(Error::from))
        .collect::<Result<_>>()?;
    let v = get_tolerant(c, &oids)?;
    let at = |i: usize| v.get(i).and_then(Option::as_ref);
    let object = at(1).and_then(Value::as_oid);
    let enterprise = object.and_then(|o| {
        o.arcs()
            .strip_prefix(&ENTERPRISES[..])
            .and_then(|r| r.first().copied())
    });
    Ok(SystemInfo {
        descr: text(at(0)),
        object_id: object.map(Oid::to_string),
        enterprise,
        uptime: match at(2) {
            Some(Value::TimeTicks(t)) => Some(Duration::from_millis(u64::from(*t) * 10)),
            _ => None,
        },
        contact: text(at(3)),
        name: text(at(4)),
        location: text(at(5)),
        services: int(at(6))
            .and_then(|s| u8::try_from(s).ok())
            .filter(|s| *s < 128),
    })
}

// --------------------------------------------------------------- interfaces

/// One interface from IF-MIB ifTable joined with ifXTable.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Interface {
    /// ifIndex
    pub index: u32,
    /// ifName (ifXTable)
    pub name: Option<String>,
    /// ifDescr
    pub descr: Option<String>,
    /// ifAlias (ifXTable)
    pub alias: Option<String>,
    /// ifType (IANAifType, e.g. 6 = ethernetCsmacd)
    pub kind: Option<u32>,
    /// ifMtu
    pub mtu: Option<u32>,
    /// ifHighSpeed * 10^6 when non-zero, else ifSpeed.
    pub speed_bps: Option<u64>,
    /// ifPhysAddress when it is 6 octets.
    pub mac: Option<MacAddr>,
    /// ifAdminStatus == up(1)
    pub admin_up: Option<bool>,
    /// ifOperStatus == up(1)
    pub oper_up: Option<bool>,
    /// ifHCInOctets, else ifInOctets.
    pub in_octets: Option<u64>,
    /// ifHCOutOctets, else ifOutOctets.
    pub out_octets: Option<u64>,
    /// ifInErrors
    pub in_errors: Option<u32>,
    /// ifOutErrors
    pub out_errors: Option<u32>,
}

const IF_ENTRY: [u32; 9] = [1, 3, 6, 1, 2, 1, 2, 2, 1];
const IFX_ENTRY: [u32; 10] = [1, 3, 6, 1, 2, 1, 31, 1, 1, 1];

/// Walk ifTable and ifXTable.
pub fn interfaces(c: &Client) -> Result<Vec<Interface>> {
    let base = table(c, &IF_ENTRY, &[2, 3, 4, 5, 6, 7, 8, 10, 14, 16, 20])?;
    let ext = table(c, &IFX_ENTRY, &[1, 6, 10, 15, 18])?;
    let mut indexes: BTreeSet<u32> = BTreeSet::new();
    indexes.extend(base.keys().filter_map(|k| single_index(k)));
    indexes.extend(ext.keys().filter_map(|k| single_index(k)));
    let empty = BTreeMap::new();
    Ok(indexes
        .into_iter()
        .map(|index| {
            let b = base.get(&vec![index]).unwrap_or(&empty);
            let x = ext.get(&vec![index]).unwrap_or(&empty);
            let high = uint(x.get(&15)).filter(|&h| h > 0);
            Interface {
                index,
                name: text(x.get(&1)),
                descr: text(b.get(&2)),
                alias: text(x.get(&18)),
                kind: u32v(b.get(&3)),
                mtu: u32v(b.get(&4)),
                speed_bps: high
                    .map(|h| h.saturating_mul(1_000_000))
                    .or_else(|| uint(b.get(&5))),
                mac: mac(b.get(&6)),
                admin_up: int(b.get(&7)).map(|s| s == 1),
                oper_up: int(b.get(&8)).map(|s| s == 1),
                in_octets: uint(x.get(&6)).or_else(|| uint(b.get(&10))),
                out_octets: uint(x.get(&10)).or_else(|| uint(b.get(&16))),
                in_errors: u32v(b.get(&14)),
                out_errors: u32v(b.get(&20)),
            }
        })
        .collect())
}

// ------------------------------------------------------------ IP addresses

/// An address assigned to one of the agent's interfaces.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpAddressEntry {
    /// The address.
    pub ip: IpAddr,
    /// ifIndex it is assigned to.
    pub if_index: u32,
    /// Prefix length, when the agent reports a contiguous mask or prefix.
    pub prefix_len: Option<u8>,
}

const IP_ADDR_ENTRY: [u32; 9] = [1, 3, 6, 1, 2, 1, 4, 20, 1];
const IP_ADDRESS_ENTRY: [u32; 9] = [1, 3, 6, 1, 2, 1, 4, 34, 1];
const IP_ADDRESS_PREFIX_ENTRY: [u32; 9] = [1, 3, 6, 1, 2, 1, 4, 32, 1];

fn mask_to_prefix(m: [u8; 4]) -> Option<u8> {
    let v = u32::from_be_bytes(m);
    let ones = v.leading_ones();
    (v.checked_shl(ones).unwrap_or(0) == 0).then_some(ones as u8)
}

/// Addresses from ipAddrTable (IPv4) and IP-MIB ipAddressTable (v4 + v6).
pub fn ip_addresses(c: &Client) -> Result<Vec<IpAddressEntry>> {
    let mut found: BTreeMap<(IpAddr, u32), Option<u8>> = BTreeMap::new();
    for (idx, cols) in table(c, &IP_ADDR_ENTRY, &[2, 3])? {
        let (Some(ip), Some(ifi)) = (ipv4_from_arcs(&idx), u32v(cols.get(&2))) else {
            continue;
        };
        let prefix = match cols.get(&3) {
            Some(Value::IpAddress(m)) => mask_to_prefix(*m),
            _ => None,
        };
        found.insert((IpAddr::V4(ip), ifi), prefix);
    }
    let prefix_root = oid(&IP_ADDRESS_PREFIX_ENTRY)?;
    for (idx, cols) in table(c, &IP_ADDRESS_ENTRY, &[3, 4, 5])? {
        let Some((ip, [])) = inet_from_index(&idx) else {
            continue;
        };
        let Some(ifi) = u32v(cols.get(&3)) else {
            continue;
        };
        // ipAddressType: unicast(1), anycast(2), broadcast(3)
        if int(cols.get(&4)) == Some(3) {
            continue;
        }
        // ipAddressPrefix is a RowPointer whose last index arc is the length.
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let prefix = cols
            .get(&5)
            .and_then(Value::as_oid)
            .filter(|o| o.starts_with(&prefix_root))
            .and_then(|o| o.arcs().last().copied())
            .and_then(|p| u8::try_from(p).ok())
            .filter(|&p| p <= max);
        let slot = found.entry((ip, ifi)).or_insert(None);
        if slot.is_none() {
            *slot = prefix;
        }
    }
    Ok(found
        .into_iter()
        .map(|((ip, if_index), prefix_len)| IpAddressEntry {
            ip,
            if_index,
            prefix_len,
        })
        .collect())
}

// ---------------------------------------------------------------------- ARP

/// An IP-to-MAC mapping from the agent's neighbour cache.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArpEntry {
    /// ifIndex the neighbour was seen on.
    pub if_index: u32,
    /// Neighbour IP.
    pub ip: IpAddr,
    /// Neighbour MAC.
    pub mac: MacAddr,
}

const NET_TO_MEDIA_ENTRY: [u32; 9] = [1, 3, 6, 1, 2, 1, 4, 22, 1];
const NET_TO_PHYSICAL_ENTRY: [u32; 9] = [1, 3, 6, 1, 2, 1, 4, 35, 1];

/// ipNetToMediaTable plus ipNetToPhysicalTable, de-duplicated; entries of
/// type invalid(2) are skipped.
pub fn arp_table(c: &Client) -> Result<Vec<ArpEntry>> {
    let mut out: BTreeSet<ArpEntry> = BTreeSet::new();
    for (idx, cols) in table(c, &NET_TO_MEDIA_ENTRY, &[2, 4])? {
        let Some((&if_index, rest)) = idx.split_first() else {
            continue;
        };
        let (Some(ip), Some(m)) = (ipv4_from_arcs(rest), mac(cols.get(&2))) else {
            continue;
        };
        if int(cols.get(&4)) == Some(2) {
            continue;
        }
        out.insert(ArpEntry {
            if_index,
            ip: IpAddr::V4(ip),
            mac: m,
        });
    }
    for (idx, cols) in table(c, &NET_TO_PHYSICAL_ENTRY, &[4, 6])? {
        let Some((&if_index, rest)) = idx.split_first() else {
            continue;
        };
        let (Some((ip, [])), Some(m)) = (inet_from_index(rest), mac(cols.get(&4))) else {
            continue;
        };
        if int(cols.get(&6)) == Some(2) {
            continue;
        }
        out.insert(ArpEntry {
            if_index,
            ip,
            mac: m,
        });
    }
    Ok(out.into_iter().collect())
}

// --------------------------------------------------------------------- LLDP

/// An LLDP neighbour.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LldpNeighbor {
    /// lldpRemLocalPortNum (LLDP-MIB) or the local ifIndex (LLDP-V2-MIB).
    pub local_port_num: u32,
    /// Local port name from lldpLocPortTable (port ID when it is a name,
    /// else port description).
    pub local_port_name: Option<String>,
    /// Remote chassis ID; formatted as a MAC when subtype is macAddress(4).
    pub chassis_id: Option<String>,
    /// Remote port ID; formatted as a MAC when subtype is macAddress(3).
    pub port_id: Option<String>,
    /// lldpRemPortDesc
    pub port_descr: Option<String>,
    /// lldpRemSysName
    pub sys_name: Option<String>,
    /// lldpRemSysDesc
    pub sys_descr: Option<String>,
    /// First management address (IPv4 preferred).
    pub mgmt_addr: Option<IpAddr>,
    /// Enabled system capabilities (falls back to supported if enabled is
    /// absent): "other", "repeater", "bridge", "wlan_access_point", "router",
    /// "telephone", "docsis_cable_device", "station_only", ...
    pub capabilities: Vec<&'static str>,
}

const LLDP_CAPS: [&str; 11] = [
    "other",
    "repeater",
    "bridge",
    "wlan_access_point",
    "router",
    "telephone",
    "docsis_cable_device",
    "station_only",
    "c_vlan",
    "s_vlan",
    "two_port_mac_relay",
];

const LLDP_LOC_PORT_ENTRY: [u32; 10] = [1, 0, 8802, 1, 1, 2, 1, 3, 7, 1];
const LLDP_REM_ENTRY: [u32; 10] = [1, 0, 8802, 1, 1, 2, 1, 4, 1, 1];
const LLDP_REM_MAN_ADDR_ENTRY: [u32; 10] = [1, 0, 8802, 1, 1, 2, 1, 4, 2, 1];
const LLDP_V2_LOC_PORT_ENTRY: [u32; 12] = [1, 3, 111, 2, 802, 1, 1, 13, 1, 3, 7, 1];
const LLDP_V2_REM_ENTRY: [u32; 12] = [1, 3, 111, 2, 802, 1, 1, 13, 1, 4, 1, 1];

/// Local port names keyed by port number / ifIndex. Columns: subtype, id, desc.
fn lldp_local_ports(c: &Client, entry: &[u32], cols: [u32; 3]) -> Result<BTreeMap<u32, String>> {
    let [c_sub, c_id, c_desc] = cols;
    let mut out = BTreeMap::new();
    for (idx, row) in table(c, entry, &cols)? {
        let Some(port) = single_index(&idx) else {
            continue;
        };
        // Port ID subtypes interfaceAlias(1), interfaceName(5), local(7) are names.
        let id_is_name = matches!(int(row.get(&c_sub)), Some(1 | 5 | 7));
        let id = row.get(&c_id).and_then(Value::as_bytes).and_then(printable);
        let name = if id_is_name { id.clone() } else { None }
            .or_else(|| text(row.get(&c_desc)))
            .or(id);
        if let Some(n) = name {
            out.insert(port, n);
        }
    }
    Ok(out)
}

/// LLDP neighbours from LLDP-MIB (IEEE 802.1AB-2005), falling back to
/// LLDP-V2-MIB (802.1AB-2009) when the former is empty.
pub fn lldp_neighbors(c: &Client) -> Result<Vec<LldpNeighbor>> {
    let rem = table(c, &LLDP_REM_ENTRY, &[4, 5, 6, 7, 8, 9, 10, 11, 12])?;
    if rem.is_empty() {
        return lldp_v2_neighbors(c);
    }
    let local = lldp_local_ports(c, &LLDP_LOC_PORT_ENTRY, [2, 3, 4])?;
    // Management addresses: index timeMark.localPort.remIndex.subtype.len.addr
    let mut mgmt: BTreeMap<(u32, u32), IpAddr> = BTreeMap::new();
    for (idx, _) in table(c, &LLDP_REM_MAN_ADDR_ENTRY, &[3])? {
        let [_, port, rem_idx, family, rest @ ..] = idx.as_slice() else {
            continue;
        };
        let Some((&len, addr)) = rest.split_first() else {
            continue;
        };
        if usize::try_from(len).ok() != Some(addr.len()) {
            continue;
        }
        let bytes: Option<Vec<u8>> = addr.iter().map(|&x| u8::try_from(x).ok()).collect();
        let ip = match (family, bytes.as_deref().and_then(ip_from_bytes)) {
            (1, Some(ip @ IpAddr::V4(_))) | (2, Some(ip @ IpAddr::V6(_))) => ip,
            _ => continue,
        };
        let slot = mgmt.entry((*port, *rem_idx)).or_insert(ip);
        if slot.is_ipv6() && ip.is_ipv4() {
            *slot = ip;
        }
    }
    let mut out = Vec::new();
    for (idx, row) in rem {
        let [_, port, rem_idx] = idx.as_slice() else {
            continue;
        };
        out.push(LldpNeighbor {
            local_port_num: *port,
            local_port_name: local.get(port).cloned(),
            chassis_id: lldp_id(int(row.get(&4)), row.get(&5), 4, 5),
            port_id: lldp_id(int(row.get(&6)), row.get(&7), 3, 4),
            port_descr: text(row.get(&8)),
            sys_name: text(row.get(&9)),
            sys_descr: text(row.get(&10)),
            mgmt_addr: mgmt.get(&(*port, *rem_idx)).copied(),
            capabilities: {
                let enabled = bits(row.get(&12), &LLDP_CAPS);
                if row.contains_key(&12) {
                    enabled
                } else {
                    bits(row.get(&11), &LLDP_CAPS)
                }
            },
        });
    }
    Ok(out)
}

/// LLDP-V2-MIB: index timeMark.localIfIndex.destMacAddrIndex.remIndex.
/// Column numbers follow IEEE 802.1AB-2009; not yet exercised against a
/// real agent. Management addresses are not read from the v2 tables.
fn lldp_v2_neighbors(c: &Client) -> Result<Vec<LldpNeighbor>> {
    let rem = table(c, &LLDP_V2_REM_ENTRY, &[5, 6, 7, 8, 9, 10, 11, 12, 13])?;
    if rem.is_empty() {
        return Ok(Vec::new());
    }
    let local = lldp_local_ports(c, &LLDP_V2_LOC_PORT_ENTRY, [2, 3, 4])?;
    let mut out = Vec::new();
    for (idx, row) in rem {
        let [_, if_index, _, _] = idx.as_slice() else {
            continue;
        };
        out.push(LldpNeighbor {
            local_port_num: *if_index,
            local_port_name: local.get(if_index).cloned(),
            chassis_id: lldp_id(int(row.get(&5)), row.get(&6), 4, 5),
            port_id: lldp_id(int(row.get(&7)), row.get(&8), 3, 4),
            port_descr: text(row.get(&9)),
            sys_name: text(row.get(&10)),
            sys_descr: text(row.get(&11)),
            mgmt_addr: None,
            capabilities: if row.contains_key(&13) {
                bits(row.get(&13), &LLDP_CAPS)
            } else {
                bits(row.get(&12), &LLDP_CAPS)
            },
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------- CDP

/// A CDP neighbour (CISCO-CDP-MIB cdpCacheTable).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CdpNeighbor {
    /// Local ifIndex the neighbour was heard on.
    pub if_index: u32,
    /// cdpCacheDeviceId
    pub device_id: Option<String>,
    /// cdpCacheAddress when its type is ip(1) or ipv6(20).
    pub address: Option<IpAddr>,
    /// cdpCacheDevicePort (remote port name)
    pub port: Option<String>,
    /// cdpCachePlatform
    pub platform: Option<String>,
    /// Decoded cdpCacheCapabilities: "router", "trans_bridge",
    /// "source_route_bridge", "switch", "host", "igmp", "repeater", "phone",
    /// "remote_managed", "cvta", "two_port_mac_relay".
    pub capabilities: Vec<&'static str>,
}

const CDP_CACHE_ENTRY: [u32; 13] = [1, 3, 6, 1, 4, 1, 9, 9, 23, 1, 2, 1, 1];
const CDP_CAPS: [(u32, &str); 11] = [
    (0x001, "router"),
    (0x002, "trans_bridge"),
    (0x004, "source_route_bridge"),
    (0x008, "switch"),
    (0x010, "host"),
    (0x020, "igmp"),
    (0x040, "repeater"),
    (0x080, "phone"),
    (0x100, "remote_managed"),
    (0x200, "cvta"),
    (0x400, "two_port_mac_relay"),
];

/// Walk cdpCacheTable.
pub fn cdp_neighbors(c: &Client) -> Result<Vec<CdpNeighbor>> {
    let mut out = Vec::new();
    for (idx, row) in table(c, &CDP_CACHE_ENTRY, &[3, 4, 6, 7, 8, 9])? {
        let [if_index, _device] = idx.as_slice() else {
            continue;
        };
        let addr_bytes = row.get(&4).and_then(Value::as_bytes);
        let address = match (int(row.get(&3)), addr_bytes) {
            (Some(1), Some(b)) if b.len() == 4 => ip_from_bytes(b),
            (Some(20), Some(b)) if b.len() == 16 => ip_from_bytes(b),
            _ => None,
        };
        let caps = row
            .get(&9)
            .and_then(Value::as_bytes)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map(u32::from_be_bytes);
        out.push(CdpNeighbor {
            if_index: *if_index,
            device_id: text(row.get(&6)),
            address,
            port: text(row.get(&7)),
            platform: text(row.get(&8)),
            capabilities: caps
                .map(|m| {
                    CDP_CAPS
                        .iter()
                        .filter(|(bit, _)| m & bit != 0)
                        .map(|(_, n)| *n)
                        .collect()
                })
                .unwrap_or_default(),
        });
    }
    Ok(out)
}

// ---------------------------------------------------------------------- FDB

/// A MAC address learned on a bridge port.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FdbEntry {
    /// Learned MAC.
    pub mac: MacAddr,
    /// VLAN from Q-BRIDGE: the VLAN mapped to the filtering database via
    /// dot1qVlanFdbId when unambiguous, otherwise the dot1qFdbId itself
    /// (equal to the VLAN ID on most switches). `None` for BRIDGE-MIB.
    pub vlan: Option<u16>,
    /// dot1dBasePort
    pub bridge_port: u32,
    /// ifIndex from dot1dBasePortIfIndex, when the agent maps it.
    pub if_index: Option<u32>,
}

const DOT1Q_TP_FDB_ENTRY: [u32; 12] = [1, 3, 6, 1, 2, 1, 17, 7, 1, 2, 2, 1];
const DOT1Q_VLAN_CURRENT_ENTRY: [u32; 12] = [1, 3, 6, 1, 2, 1, 17, 7, 1, 4, 2, 1];
const DOT1D_TP_FDB_ENTRY: [u32; 10] = [1, 3, 6, 1, 2, 1, 17, 4, 3, 1];
const DOT1D_BASE_PORT_ENTRY: [u32; 10] = [1, 3, 6, 1, 2, 1, 17, 1, 4, 1];

/// Forwarding database: Q-BRIDGE dot1qTpFdbTable preferred, BRIDGE-MIB
/// dot1dTpFdbTable fallback. Entries with status invalid(2) or self(4), and
/// entries with port 0 (port unknown), are skipped. Cisco IOS answers with VLAN
/// 1 only; [`fdb_per_vlan`] reads the other VLANs.
pub fn fdb(c: &Client) -> Result<Vec<FdbEntry>> {
    let port_if: BTreeMap<u32, u32> = table(c, &DOT1D_BASE_PORT_ENTRY, &[2])?
        .into_iter()
        .filter_map(|(idx, row)| Some((single_index(&idx)?, u32v(row.get(&2))?)))
        .collect();
    let keep = |row: &BTreeMap<u32, Value>| !matches!(int(row.get(&3)), Some(2 | 4));
    let mut out: BTreeSet<FdbEntry> = BTreeSet::new();
    let q = table(c, &DOT1Q_TP_FDB_ENTRY, &[2, 3])?;
    if !q.is_empty() {
        let mut fdb_vlans: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
        for (idx, row) in table(c, &DOT1Q_VLAN_CURRENT_ENTRY, &[3])? {
            if let [_, vlan] = idx.as_slice()
                && let Some(f) = u32v(row.get(&3))
            {
                fdb_vlans.entry(f).or_default().insert(*vlan);
            }
        }
        for (idx, row) in q {
            let Some((&fdb_id, mac_arcs)) = idx.split_first() else {
                continue;
            };
            let (Some(m), Some(port)) = (MacAddr::from_arcs(mac_arcs), u32v(row.get(&2))) else {
                continue;
            };
            if port == 0 || !keep(&row) {
                continue;
            }
            let vlan = match fdb_vlans.get(&fdb_id) {
                Some(set) if set.len() == 1 => set.first().copied(),
                Some(_) => None,
                None => Some(fdb_id),
            }
            .and_then(|v| u16::try_from(v).ok())
            .filter(|v| (1..=4094).contains(v));
            out.insert(FdbEntry {
                mac: m,
                vlan,
                bridge_port: port,
                if_index: port_if.get(&port).copied(),
            });
        }
        return Ok(out.into_iter().collect());
    }
    for (idx, row) in table(c, &DOT1D_TP_FDB_ENTRY, &[2, 3])? {
        let (Some(m), Some(port)) = (MacAddr::from_arcs(&idx), u32v(row.get(&2))) else {
            continue;
        };
        if port == 0 || !keep(&row) {
            continue;
        }
        out.insert(FdbEntry {
            mac: m,
            vlan: None,
            bridge_port: port,
            if_index: port_if.get(&port).copied(),
        });
    }
    Ok(out.into_iter().collect())
}

// ------------------------------------------------------ Cisco per-VLAN FDB

const VTP_VLAN_ENTRY: [u32; 13] = [1, 3, 6, 1, 4, 1, 9, 9, 46, 1, 3, 1, 1];
/// Most VLANs a per-VLAN FDB read visits (each is a separate walk).
const MAX_FDB_VLANS: usize = 256;

/// The operational Ethernet VLANs of a Cisco switch (CISCO-VTP-MIB
/// vtpVlanState = operational(1), vtpVlanType = ethernet(1)), without the
/// FDDI/Token Ring defaults 1002-1005. Empty when the agent has no VTP MIB.
pub fn cisco_vlans(c: &Client) -> Result<Vec<u16>> {
    let mut out: BTreeSet<u16> = BTreeSet::new();
    for (idx, row) in table(c, &VTP_VLAN_ENTRY, &[2, 3])? {
        let [_, vlan] = idx.as_slice() else { continue };
        let operational = int(row.get(&2)) == Some(1);
        let ethernet = int(row.get(&3)).is_none_or(|t| t == 1);
        if let Ok(v) = u16::try_from(*vlan)
            && operational
            && ethernet
            && (1..=4094).contains(&v)
            && !(1002..=1005).contains(&v)
        {
            out.insert(v);
        }
    }
    Ok(out.into_iter().take(MAX_FDB_VLANS).collect())
}

/// BRIDGE-MIB forwarding entries of each VLAN, read through Cisco's per-VLAN
/// views ([`Client::for_vlan`]): IOS answers the plain community with VLAN
/// 1's table only. Bridge port numbers are mapped to ifIndex within each
/// VLAN's own view. A VLAN that does not answer (no such instance, or a v3
/// group without the `vlan-` context) is skipped.
pub fn fdb_per_vlan(c: &Client, vlans: &[u16]) -> Vec<FdbEntry> {
    let keep = |row: &BTreeMap<u32, Value>| !matches!(int(row.get(&3)), Some(2 | 4));
    let mut out: BTreeSet<FdbEntry> = BTreeSet::new();
    for &vlan in vlans.iter().take(MAX_FDB_VLANS) {
        let Ok(vc) = c.for_vlan(vlan) else { continue };
        let Ok(ports) = table(&vc, &DOT1D_BASE_PORT_ENTRY, &[2]) else {
            continue;
        };
        let port_if: BTreeMap<u32, u32> = ports
            .into_iter()
            .filter_map(|(idx, row)| Some((single_index(&idx)?, u32v(row.get(&2))?)))
            .collect();
        let Ok(rows) = table(&vc, &DOT1D_TP_FDB_ENTRY, &[2, 3]) else {
            continue;
        };
        for (idx, row) in rows {
            let (Some(m), Some(port)) = (MacAddr::from_arcs(&idx), u32v(row.get(&2))) else {
                continue;
            };
            if port == 0 || !keep(&row) {
                continue;
            }
            out.insert(FdbEntry {
                mac: m,
                vlan: Some(vlan),
                bridge_port: port,
                if_index: port_if.get(&port).copied(),
            });
        }
    }
    out.into_iter().collect()
}

// --------------------------------------------------------- chassis (ENTITY)

/// The device's chassis from ENTITY-MIB entPhysicalTable.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Chassis {
    /// entPhysicalModelName, else entPhysicalDescr.
    pub model: Option<String>,
    /// entPhysicalSerialNum
    pub serial: Option<String>,
    /// entPhysicalSoftwareRev
    pub software: Option<String>,
    /// entPhysicalMfgName
    pub manufacturer: Option<String>,
}

const ENT_PHYSICAL_ENTRY: [u32; 11] = [1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1];

/// The first chassis (entPhysicalClass chassis(3)) the agent lists, a
/// top-level one (contained in nothing) first; a stack lists its members as
/// chassis and the lowest-numbered one is used. `None` without ENTITY-MIB.
pub fn chassis(c: &Client) -> Result<Option<Chassis>> {
    let rows = table(c, &ENT_PHYSICAL_ENTRY, &[2, 4, 5, 10, 11, 12, 13])?;
    let mut found: Vec<(&Vec<u32>, &BTreeMap<u32, Value>)> = rows
        .iter()
        .filter(|(_, r)| int(r.get(&5)) == Some(3))
        .collect();
    found.sort_by_key(|(idx, r)| (int(r.get(&4)).unwrap_or(1) != 0, idx.to_vec()));
    let Some((_, r)) = found.first() else {
        return Ok(None);
    };
    let clean = |v: Option<&Value>| {
        text(v)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    Ok(Some(Chassis {
        model: clean(r.get(&13)).or_else(|| clean(r.get(&2))),
        serial: clean(r.get(&11)),
        software: clean(r.get(&10)),
        manufacturer: clean(r.get(&12)),
    }))
}

/// Operating system and version from sysDescr (Cisco IOS, IOS XE, NX-OS,
/// MikroTik RouterOS; the version from "Version x" or else the chassis
/// software revision). "Cisco IOS 15.2(7)E4", "Cisco NX-OS 9.3(8)". `None`
/// for other systems.
pub fn os_name(sys_descr: Option<&str>, software: Option<&str>) -> Option<String> {
    let d = sys_descr.unwrap_or("");
    let upper = d.to_ascii_uppercase();
    let family = if upper.contains("NX-OS") {
        "Cisco NX-OS"
    } else if upper.contains("IOSXE") || upper.contains("IOS-XE") || upper.contains("IOS XE") {
        "Cisco IOS XE"
    } else if upper.contains("CISCO IOS") {
        "Cisco IOS"
    } else if upper.starts_with("ROUTEROS") {
        "RouterOS"
    } else {
        return None;
    };
    let version = d
        .find("Version ")
        .map(|i| {
            d[i + "Version ".len()..]
                .chars()
                .take_while(|c| !c.is_whitespace() && *c != ',')
                .collect::<String>()
        })
        .filter(|v| !v.is_empty())
        .or_else(|| software.map(str::to_string));
    Some(match version {
        Some(v) => format!("{family} {v}"),
        None => family.to_string(),
    })
}

// -------------------------------------------------------- port VLAN and PoE

/// Per-port details a switch reports outside IF-MIB.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PortDetail {
    /// Untagged VLAN: the access VLAN (Cisco vmVlan, else Q-BRIDGE
    /// dot1qPvid), or a trunk's native VLAN.
    pub vlan: Option<u16>,
    /// Whether the port is trunking (Cisco vlanTrunkPortDynamicStatus).
    pub trunk: Option<bool>,
    /// POWER-ETHERNET-MIB detection status: "on" (delivering power), "off"
    /// (disabled), "searching", "fault", "test" or "other".
    pub poe: Option<&'static str>,
}

const CISCO_VM_MEMBERSHIP_ENTRY: [u32; 13] = [1, 3, 6, 1, 4, 1, 9, 9, 68, 1, 2, 2, 1];
const CISCO_TRUNK_ENTRY: [u32; 13] = [1, 3, 6, 1, 4, 1, 9, 9, 46, 1, 6, 1, 1];
const DOT1Q_PORT_VLAN_ENTRY: [u32; 12] = [1, 3, 6, 1, 2, 1, 17, 7, 1, 4, 5, 1];
const PETH_PSE_PORT_ENTRY: [u32; 10] = [1, 3, 6, 1, 2, 1, 105, 1, 1, 1];

fn vlan_id(v: Option<&Value>) -> Option<u16> {
    u32v(v)
        .and_then(|v| u16::try_from(v).ok())
        .filter(|v| (1..=4094).contains(v))
}

/// The numbers in an interface name: "Gi1/0/5" -> [1, 0, 5].
fn name_numbers(name: &str) -> Vec<u32> {
    name.split(|c: char| !c.is_ascii_digit())
        .filter_map(|s| s.parse().ok())
        .collect()
}

/// The interface a POWER-ETHERNET-MIB (group, port) is: the one whose name
/// ends in that port number and starts with the group (stack member or
/// module), "Gi2/0/5" for (2, 5), or "Gi0/5" / "Fa0/5" for (1, 5) on a
/// non-modular switch. Only an unambiguous match counts.
pub fn poe_port_if(group: u32, port: u32, names: &BTreeMap<u32, String>) -> Option<u32> {
    let matches: Vec<u32> = names
        .iter()
        .filter(|(_, n)| {
            let nums = name_numbers(n);
            match nums.as_slice() {
                [first, .., last] if *last == port => {
                    *first == group || (group == 1 && *first == 0 && nums.len() == 2)
                }
                _ => false,
            }
        })
        .map(|(i, _)| *i)
        .collect();
    match matches.as_slice() {
        [one] => Some(*one),
        _ => None,
    }
}

/// VLAN, trunk and PoE details by ifIndex. `names` are the interface names
/// (ifName) by ifIndex, used to place PoE ports.
pub fn port_details(
    c: &Client,
    names: &BTreeMap<u32, String>,
) -> Result<BTreeMap<u32, PortDetail>> {
    let mut out: BTreeMap<u32, PortDetail> = BTreeMap::new();
    // Cisco access VLAN (vmVlan) by ifIndex.
    for (idx, row) in table(c, &CISCO_VM_MEMBERSHIP_ENTRY, &[2])? {
        if let (Some(i), Some(v)) = (single_index(&idx), vlan_id(row.get(&2))) {
            out.entry(i).or_default().vlan = Some(v);
        }
    }
    // Cisco trunks: native VLAN (5) and dynamic status (14).
    for (idx, row) in table(c, &CISCO_TRUNK_ENTRY, &[5, 14])? {
        let Some(i) = single_index(&idx) else {
            continue;
        };
        match int(row.get(&14)) {
            Some(1) => {
                let e = out.entry(i).or_default();
                e.trunk = Some(true);
                e.vlan = vlan_id(row.get(&5)).or(e.vlan);
            }
            Some(2) => out.entry(i).or_default().trunk = Some(false),
            _ => {}
        }
    }
    // Q-BRIDGE PVID by bridge port, for switches without the Cisco MIBs.
    if out.is_empty() {
        let port_if: BTreeMap<u32, u32> = table(c, &DOT1D_BASE_PORT_ENTRY, &[2])?
            .into_iter()
            .filter_map(|(idx, row)| Some((single_index(&idx)?, u32v(row.get(&2))?)))
            .collect();
        for (idx, row) in table(c, &DOT1Q_PORT_VLAN_ENTRY, &[1])? {
            if let Some(port) = single_index(&idx)
                && let Some(&i) = port_if.get(&port)
                && let Some(v) = vlan_id(row.get(&1))
            {
                out.entry(i).or_default().vlan = Some(v);
            }
        }
    }
    // PoE detection status by (group, port).
    for (idx, row) in table(c, &PETH_PSE_PORT_ENTRY, &[6])? {
        let [group, port] = idx.as_slice() else {
            continue;
        };
        let status = match int(row.get(&6)) {
            Some(1) => "off",
            Some(2) => "searching",
            Some(3) => "on",
            Some(4) => "fault",
            Some(5) => "test",
            Some(_) => "other",
            None => continue,
        };
        if let Some(i) = poe_port_if(*group, *port, names) {
            out.entry(i).or_default().poe = Some(status);
        }
    }
    Ok(out)
}
