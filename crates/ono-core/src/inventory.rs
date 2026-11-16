//! Discovery observations: what a probe saw, before identity resolution.
//!
//! Observations are evidence, not identity. Storage decides which device an
//! observation belongs to (by MAC, then address, then SNMP system name) and
//! records addresses with first/last-seen times so reuse stays visible.

use std::{fmt, net::IpAddr, str::FromStr};

/// A 48-bit MAC address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    pub fn is_unicast(&self) -> bool {
        self.0[0] & 1 == 0 && self.0 != [0; 6]
    }

    /// Locally administered (often randomized) addresses are weak identity.
    pub fn is_local(&self) -> bool {
        self.0[0] & 2 != 0
    }

    pub fn oui(&self) -> [u8; 3] {
        [self.0[0], self.0[1], self.0[2]]
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

impl FromStr for Mac {
    type Err = &'static str;
    /// Accepts `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff` and `aabb.ccdd.eeff`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        let separators = s
            .chars()
            .filter(|c| !c.is_ascii_hexdigit())
            .all(|c| ":-.".contains(c));
        if hex.len() != 12 || !separators {
            return Err("invalid MAC address");
        }
        let mut out = [0u8; 6];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
                .map_err(|_| "invalid MAC address")?;
        }
        Ok(Mac(out))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DeviceKind {
    Router,
    Switch,
    Firewall,
    AccessPoint,
    Server,
    Workstation,
    Printer,
    Phone,
    Iot,
    #[default]
    Unknown,
}

impl DeviceKind {
    pub const ALL: [DeviceKind; 10] = [
        Self::Router,
        Self::Switch,
        Self::Firewall,
        Self::AccessPoint,
        Self::Server,
        Self::Workstation,
        Self::Printer,
        Self::Phone,
        Self::Iot,
        Self::Unknown,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Router => "router",
            Self::Switch => "switch",
            Self::Firewall => "firewall",
            Self::AccessPoint => "access_point",
            Self::Server => "server",
            Self::Workstation => "workstation",
            Self::Printer => "printer",
            Self::Phone => "phone",
            Self::Iot => "iot",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }

    /// Infrastructure kinds win over end-host guesses when merging evidence.
    pub fn rank(&self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Workstation | Self::Iot | Self::Phone => 1,
            Self::Server | Self::Printer => 2,
            Self::AccessPoint => 3,
            Self::Switch => 4,
            Self::Router | Self::Firewall => 5,
        }
    }

    /// Guess from open TCP ports alone (weak evidence).
    pub fn from_ports(ports: &[u16]) -> Self {
        let has = |p| ports.contains(&p);
        if has(9100) || has(631) || has(515) {
            Self::Printer
        } else if has(3389) || has(135) && has(445) && !has(22) {
            Self::Workstation
        } else if has(8006) || has(22) && (has(80) || has(443) || has(3306) || has(5432)) {
            Self::Server
        } else if has(5060) {
            Self::Phone
        } else {
            Self::Unknown
        }
    }
}

/// SNMP-learned interface.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InterfaceFacts {
    pub index: u32,
    pub name: String,
    pub descr: String,
    pub alias: String,
    pub mac: Option<Mac>,
    pub speed_bps: Option<u64>,
    pub oper_up: Option<bool>,
    pub in_octets: Option<u64>,
    pub out_octets: Option<u64>,
    pub admin_up: Option<bool>,
    /// ifInErrors / ifOutErrors (counters).
    pub in_errors: Option<u64>,
    pub out_errors: Option<u64>,
    /// The port's untagged VLAN: the access VLAN, or a trunk's native VLAN.
    pub vlan: Option<u16>,
    /// Whether the port is a trunk (carries tagged VLANs).
    pub trunk: Option<bool>,
    /// Power over Ethernet: "on" (delivering), "off", "searching", "fault",
    /// "test" or "other"; `None` when the port has no PoE.
    pub poe: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NeighborProtocol {
    Lldp,
    Cdp,
}

/// An LLDP/CDP neighbor as reported by the local device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighborFacts {
    pub protocol: NeighborProtocol,
    pub local_port: String,
    pub remote_name: Option<String>,
    pub remote_chassis_mac: Option<Mac>,
    pub remote_port: Option<String>,
    pub remote_mgmt_ip: Option<IpAddr>,
    pub remote_descr: Option<String>,
    pub remote_kind: DeviceKind,
}

/// A MAC learned on a switch port (bridge forwarding database).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdbFacts {
    pub mac: Mac,
    pub port: String,
    pub vlan: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SnmpFacts {
    pub sys_name: Option<String>,
    pub sys_descr: Option<String>,
    pub sys_object_id: Option<String>,
    pub sys_location: Option<String>,
    pub sys_contact: Option<String>,
    pub uptime_s: Option<u64>,
    pub vendor: Option<String>,
    pub kind: DeviceKind,
    pub interfaces: Vec<InterfaceFacts>,
    pub neighbors: Vec<NeighborFacts>,
    pub fdb: Vec<FdbFacts>,
    /// Address-to-MAC entries the device's ARP/neighbor table holds.
    pub arp: Vec<(IpAddr, Mac)>,
    /// Addresses configured on the device itself.
    pub addresses: Vec<IpAddr>,
    /// Interfaces (by the name FDB entries use) whose ifType is ieee80211:
    /// Wi-Fi radios, whatever they are called (RouterOS lets users rename
    /// them; Linux reports its radios as Ethernet, so names still count).
    pub radio_ports: Vec<String>,
    /// From ENTITY-MIB (the chassis) and sysDescr: model, serial number and
    /// operating system with version ("Cisco IOS 15.2(7)E4").
    pub model: Option<String>,
    pub serial: Option<String>,
    pub os: Option<String>,
}

/// How an observation was obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservationSource {
    /// Answered an ICMP or TCP probe.
    Probe,
    /// Present in the collector host's own ARP/neighbor table.
    LocalArp,
    /// Present in another device's ARP table (learned over SNMP).
    RemoteArp,
    Snmp,
    /// Reported by a hypervisor's management API (Proxmox VE).
    Hypervisor,
}

/// Everything learned about one address in one discovery pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostObservation {
    pub ip: IpAddr,
    pub source: ObservationSource,
    pub observed_ms: u64,
    pub mac: Option<Mac>,
    pub hostname: Option<String>,
    pub vendor: Option<String>,
    pub rtt_ms: Option<u32>,
    pub open_tcp_ports: Vec<u16>,
    pub snmp: Option<SnmpFacts>,
    /// Device type suggested by service fingerprints (NetBIOS, mDNS, UPnP,
    /// SSH/HTTP banners); weaker than SNMP.
    pub kind_hint: Option<DeviceKind>,
    pub os: Option<String>,
    pub model: Option<String>,
}

impl HostObservation {
    pub fn new(ip: IpAddr, source: ObservationSource, observed_ms: u64) -> Self {
        Self {
            ip,
            source,
            observed_ms,
            mac: None,
            hostname: None,
            vendor: None,
            rtt_ms: None,
            open_tcp_ports: Vec::new(),
            snmp: None,
            kind_hint: None,
            os: None,
            model: None,
        }
    }

    /// Best kind evidence in this observation.
    pub fn kind(&self) -> DeviceKind {
        let from_ports = DeviceKind::from_ports(&self.open_tcp_ports);
        let evidence = match self.kind_hint {
            Some(k) if k != DeviceKind::Unknown => k,
            _ => from_ports,
        };
        match &self.snmp {
            Some(s) if s.kind != DeviceKind::Unknown => s.kind,
            _ => evidence,
        }
    }
}

/// What a hypervisor's management API (Proxmox VE) says about one host
/// ("node"): its own NICs and addresses, its bridges and the guests on it.
/// Unlike discovery evidence this is authoritative: a guest's MAC is on that
/// host, attached to that bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HypervisorHost {
    /// "proxmox".
    pub platform: String,
    /// Cluster name, when the host is in one.
    pub cluster: Option<String>,
    /// The host's own name (the Proxmox node name).
    pub name: String,
    /// Addresses configured on the host (its bridges and NICs).
    pub addresses: Vec<IpAddr>,
    /// Factory MACs of the host's physical NICs, where the API shows them.
    pub macs: Vec<Mac>,
    pub bridges: Vec<HostBridge>,
    pub guests: Vec<Guest>,
    pub observed_ms: u64,
}

/// A bridge on a hypervisor host (`vmbr0`) and the NICs or bonds it uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostBridge {
    pub name: String,
    /// Member ports: physical NICs, bonds or VLAN interfaces. Empty for a
    /// bridge that only connects guests to each other.
    pub ports: Vec<String>,
    pub addresses: Vec<IpAddr>,
    /// Whether the bridge passes VLAN tags (guests may set a tag).
    pub vlan_aware: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestType {
    /// A full virtual machine (Proxmox "qemu").
    Vm,
    /// A container (Proxmox "lxc").
    Container,
}

impl GuestType {
    pub fn as_str(&self) -> &'static str {
        match self {
            GuestType::Vm => "vm",
            GuestType::Container => "container",
        }
    }
}

/// A virtual machine or container on a hypervisor host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guest {
    /// The hypervisor's id for it (Proxmox VMID).
    pub id: u32,
    pub guest_type: GuestType,
    pub name: Option<String>,
    pub running: bool,
    pub nics: Vec<GuestNic>,
}

/// One virtual NIC of a guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestNic {
    /// The guest's name for the NIC in its config (`net0`).
    pub name: String,
    pub mac: Mac,
    pub bridge: Option<String>,
    /// VLAN tag the host puts the NIC's traffic on.
    pub vlan: Option<u16>,
    /// Addresses the guest reports (guest agent) or has configured.
    pub addresses: Vec<IpAddr>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_formats() {
        let m: Mac = "AA-bb-cc-01-02-03".parse().unwrap();
        assert_eq!(m.to_string(), "aa:bb:cc:01:02:03");
        assert_eq!("aabb.cc01.0203".parse::<Mac>().unwrap(), m);
        assert!("aa:bb:cc:01:02".parse::<Mac>().is_err());
        assert!("aa:bb:cc:01:02:zz".parse::<Mac>().is_err());
        assert!(m.is_local());
        assert!(!"01:00:5e:00:00:01".parse::<Mac>().unwrap().is_unicast());
    }

    #[test]
    fn kind_from_ports() {
        assert_eq!(DeviceKind::from_ports(&[9100, 80]), DeviceKind::Printer);
        assert_eq!(
            DeviceKind::from_ports(&[3389, 445]),
            DeviceKind::Workstation
        );
        assert_eq!(DeviceKind::from_ports(&[22, 443]), DeviceKind::Server);
        assert_eq!(DeviceKind::from_ports(&[]), DeviceKind::Unknown);
        for k in DeviceKind::ALL {
            assert_eq!(DeviceKind::parse(k.as_str()), Some(k));
        }
    }
}
