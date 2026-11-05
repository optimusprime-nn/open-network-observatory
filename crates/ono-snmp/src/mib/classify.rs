//! Device-kind heuristics. These are guesses from sysObjectID, sysDescr,
//! sysServices and a few MIB-presence probes; they have not been validated
//! against a corpus of real devices.

use super::{SystemInfo, oid, subtree_present};
use crate::ber::Value;
use crate::client::Client;
use crate::error::{Error, Result};

/// Coarse device category, spelled like the API's node `kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceKind {
    /// Layer-3 forwarder.
    Router,
    /// Layer-2 bridge (including layer-3 switches with a bridge FDB).
    Switch,
    /// Firewall appliance.
    Firewall,
    /// Wireless access point.
    AccessPoint,
    /// Host / server / NAS.
    Server,
    /// Printer.
    Printer,
    /// Not enough evidence.
    Unknown,
}

impl DeviceKind {
    /// API spelling: `router`, `switch`, `firewall`, `access_point`,
    /// `server`, `printer`, `unknown`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Router => "router",
            Self::Switch => "switch",
            Self::Firewall => "firewall",
            Self::AccessPoint => "access_point",
            Self::Server => "server",
            Self::Printer => "printer",
            Self::Unknown => "unknown",
        }
    }
}

/// Extra evidence for [`classify`], gathered by [`classify_hints`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClassifyHints {
    /// The agent has a bridge forwarding database (BRIDGE-MIB or Q-BRIDGE).
    pub has_fdb: bool,
    /// ipForwarding.0 == forwarding(1), i.e. the device routes.
    pub has_routes: bool,
    /// Printer-MIB (1.3.6.1.2.1.43) is populated.
    pub has_printer_mib: bool,
}

const DOT1D_TP_FDB: [u32; 9] = [1, 3, 6, 1, 2, 1, 17, 4, 3];
const DOT1Q_TP_FDB: [u32; 11] = [1, 3, 6, 1, 2, 1, 17, 7, 1, 2, 2];
const IP_FORWARDING_0: [u32; 9] = [1, 3, 6, 1, 2, 1, 4, 1, 0];
const PRINTER_MIB: [u32; 7] = [1, 3, 6, 1, 2, 1, 43];

/// Probe the agent for [`ClassifyHints`] (four small requests).
pub fn classify_hints(c: &Client) -> Result<ClassifyHints> {
    let has_fdb = subtree_present(c, &DOT1Q_TP_FDB)? || subtree_present(c, &DOT1D_TP_FDB)?;
    let has_routes = match c.get(&[oid(&IP_FORWARDING_0)?]) {
        Ok(v) => matches!(v.first(), Some((_, Value::Integer(1)))),
        Err(Error::Snmp { .. }) => false,
        Err(e) => return Err(e),
    };
    let has_printer_mib = subtree_present(c, &PRINTER_MIB)?;
    Ok(ClassifyHints {
        has_fdb,
        has_routes,
        has_printer_mib,
    })
}

/// Vendor name for an IANA private enterprise number.
pub fn vendor_from_enterprise(n: u32) -> Option<&'static str> {
    Some(match n {
        9 => "Cisco",
        11 => "HP",
        43 => "3Com",
        171 => "D-Link",
        207 => "Allied Telesis",
        311 => "Microsoft",
        674 => "Dell",
        1916 => "Extreme Networks",
        2011 => "Huawei",
        2636 => "Juniper",
        3375 => "F5",
        4526 => "Netgear",
        6527 => "Nokia",
        6574 => "Synology",
        6876 => "VMware",
        8072 => "net-snmp",
        8741 => "SonicWall",
        11863 => "TP-Link",
        12325 => "FreeBSD bsnmpd",
        12356 => "Fortinet",
        14823 => "Aruba",
        14988 => "MikroTik",
        25461 => "Palo Alto Networks",
        30065 => "Arista",
        41112 => "Ubiquiti",
        _ => return None,
    })
}

/// Classify a device. Order of evidence: printer, firewall vendors/products,
/// access points, servers/NAS, then bridge/routing behaviour and sysServices.
pub fn classify(sys: &SystemInfo, hints: &ClassifyHints) -> DeviceKind {
    let descr = sys.descr.as_deref().unwrap_or("").to_ascii_lowercase();
    let has = |s: &str| descr.contains(s);
    let ent = sys.enterprise;
    let services = sys.services.unwrap_or(0);
    let l2 = services & 0x02 != 0;
    let l3 = services & 0x04 != 0;

    if hints.has_printer_mib
        || ["printer", "laserjet", "officejet", "deskjet"]
            .iter()
            .any(|k| has(k))
    {
        return DeviceKind::Printer;
    }
    if matches!(ent, Some(12356 | 25461 | 8741))
        || has("opnsense")
        || has("pfsense")
        || has("adaptive security appliance")
        || has("fortigate")
        || (ent == Some(2636) && has("srx"))
    {
        return DeviceKind::Firewall;
    }
    // FreeBSD under net-snmp/bsnmpd that forwards packets: most likely a
    // pfSense/OPNsense box with a customised sysDescr.
    if matches!(ent, Some(8072 | 12325)) && has("freebsd") && hints.has_routes {
        return DeviceKind::Firewall;
    }
    if has("access point")
        || (ent == Some(41112) && (has("uap") || has("u6-") || has("u7-")))
        || (ent == Some(14823) && (has("instant") || has(" ap ") || has("arubaos-ap")))
    {
        return DeviceKind::AccessPoint;
    }
    if matches!(ent, Some(6574 | 311 | 6876)) {
        return DeviceKind::Server;
    }
    let network_vendor = matches!(
        ent,
        Some(
            9 | 11
                | 14823
                | 2636
                | 14988
                | 41112
                | 4526
                | 11863
                | 674
                | 2011
                | 30065
                | 1916
                | 171
                | 207
        )
    );
    if hints.has_fdb && (l2 || network_vendor) && !(l3 && !l2 && hints.has_routes) {
        return DeviceKind::Switch;
    }
    if hints.has_routes && (l3 || network_vendor) {
        return DeviceKind::Router;
    }
    if l3 && !l2 && services & 0x48 == 0 {
        return DeviceKind::Router;
    }
    if l2 && !l3 {
        return DeviceKind::Switch;
    }
    // end-to-end (0x08) + applications (0x40) with no forwarding: a host.
    if services & 0x48 != 0 && !l2 && !l3 {
        return DeviceKind::Server;
    }
    DeviceKind::Unknown
}
