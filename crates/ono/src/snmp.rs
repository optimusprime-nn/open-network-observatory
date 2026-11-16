//! Discovery's SNMP step: probe credentials, then walk system, interfaces,
//! addresses, ARP, LLDP/CDP and bridge tables into [`SnmpFacts`].

use crate::config::Snmp;
use ono_core::inventory::{
    DeviceKind, FdbFacts, InterfaceFacts, Mac, NeighborFacts, NeighborProtocol, SnmpFacts,
};
use ono_snmp::{AuthProtocol, Client, ClientConfig, Credentials, PrivProtocol, mib};
use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, SocketAddr},
    time::Duration,
};

fn client_config(cfg: &Snmp) -> ClientConfig {
    ClientConfig {
        timeout: Duration::from_millis(cfg.timeout_ms.max(100)),
        retries: cfg.retries.min(5),
        max_repetitions: cfg.max_repetitions.clamp(1, 100),
        ..ClientConfig::default()
    }
}

/// Configured credentials, in the order they are tried: each community as
/// v2c, then v3 users.
pub fn credentials(cfg: &Snmp) -> Vec<Credentials> {
    let mut out: Vec<Credentials> = cfg
        .communities
        .iter()
        .filter(|c| !c.is_empty())
        .map(|c| Credentials::v2c(c.clone()))
        .collect();
    for u in &cfg.v3 {
        let auth = match u.auth_protocol.as_str() {
            "md5" => Some(AuthProtocol::Md5),
            "sha" => Some(AuthProtocol::Sha1),
            "sha256" => Some(AuthProtocol::Sha256),
            _ => None,
        }
        .map(|p| (p, u.auth_password.clone()));
        let privacy = match u.priv_protocol.as_str() {
            "des" => Some(PrivProtocol::Des),
            "aes" => Some(PrivProtocol::Aes128),
            _ => None,
        }
        .map(|p| (p, u.priv_password.clone()));
        out.push(Credentials::V3 {
            user: u.user.clone(),
            auth,
            privacy: if auth_present(&u.auth_protocol) {
                privacy
            } else {
                None
            },
        });
    }
    out
}

fn auth_present(p: &str) -> bool {
    !p.is_empty()
}

fn kind(k: mib::DeviceKind) -> DeviceKind {
    match k {
        mib::DeviceKind::Router => DeviceKind::Router,
        mib::DeviceKind::Switch => DeviceKind::Switch,
        mib::DeviceKind::Firewall => DeviceKind::Firewall,
        mib::DeviceKind::AccessPoint => DeviceKind::AccessPoint,
        mib::DeviceKind::Server => DeviceKind::Server,
        mib::DeviceKind::Printer => DeviceKind::Printer,
        mib::DeviceKind::Unknown => DeviceKind::Unknown,
    }
}

/// Neighbor kind from advertised LLDP/CDP capabilities.
fn kind_from_caps(caps: &[&str]) -> DeviceKind {
    let has = |c: &str| caps.contains(&c);
    if has("router") {
        DeviceKind::Router
    } else if has("wlan_access_point") {
        DeviceKind::AccessPoint
    } else if has("bridge") || has("switch") || has("trans_bridge") {
        DeviceKind::Switch
    } else if has("telephone") || has("phone") {
        DeviceKind::Phone
    } else if has("station_only") || has("host") {
        DeviceKind::Workstation
    } else {
        DeviceKind::Unknown
    }
}

/// IANAifType ieee80211: a Wi-Fi radio.
const IF_TYPE_IEEE80211: u32 = 71;

fn interfaces(client: &Client) -> Vec<InterfaceFacts> {
    interface_facts(mib::interfaces(client).unwrap_or_default())
}

fn if_name(i: &mib::Interface) -> String {
    i.name
        .clone()
        .or_else(|| i.descr.clone())
        .unwrap_or_else(|| format!("if{}", i.index))
}

/// Names of the interfaces whose ifType says they are Wi-Fi radios.
fn radio_ports(raw: &[mib::Interface]) -> Vec<String> {
    raw.iter()
        .filter(|i| i.kind == Some(IF_TYPE_IEEE80211))
        .map(if_name)
        .collect()
}

fn interface_facts(raw: Vec<mib::Interface>) -> Vec<InterfaceFacts> {
    raw.into_iter()
        .map(|i| InterfaceFacts {
            index: i.index,
            name: if_name(&i),
            descr: i.descr.unwrap_or_default(),
            alias: i.alias.unwrap_or_default(),
            mac: i.mac.map(|m| Mac(m.0)).filter(Mac::is_unicast),
            speed_bps: i.speed_bps,
            oper_up: i.oper_up,
            in_octets: i.in_octets,
            out_octets: i.out_octets,
            admin_up: i.admin_up,
            in_errors: i.in_errors.map(u64::from),
            out_errors: i.out_errors.map(u64::from),
            ..Default::default()
        })
        .collect()
}

pub fn probe(ip: IpAddr, cfg: &Snmp) -> Option<SnmpFacts> {
    probe_at(SocketAddr::new(ip, 161), cfg)
}

/// [`probe`] against an explicit agent address (tests use a loopback port).
pub fn probe_at(agent: SocketAddr, cfg: &Snmp) -> Option<SnmpFacts> {
    let creds = credentials(cfg);
    if creds.is_empty() {
        return None;
    }
    let (client, sys) = ono_snmp::probe(agent, &creds, client_config(cfg))?;
    let raw_ifaces = mib::interfaces(&client).unwrap_or_default();
    let radio_ports = radio_ports(&raw_ifaces);
    let mut ifaces = interface_facts(raw_ifaces);
    // Access/trunk VLAN and PoE per port (Cisco MIBs, Q-BRIDGE, POWER-ETHERNET).
    let names: BTreeMap<u32, String> = ifaces.iter().map(|i| (i.index, i.name.clone())).collect();
    let details = mib::port_details(&client, &names).unwrap_or_default();
    for i in &mut ifaces {
        if let Some(d) = details.get(&i.index) {
            i.vlan = d.vlan;
            i.trunk = d.trunk;
            i.poe = d.poe.map(str::to_string);
        }
    }
    let if_name: HashMap<u32, String> = ifaces.iter().map(|i| (i.index, i.name.clone())).collect();
    let port_name = |idx: Option<u32>, fallback: String| {
        idx.and_then(|i| if_name.get(&i).cloned())
            .unwrap_or(fallback)
    };

    let addresses = mib::ip_addresses(&client)
        .unwrap_or_default()
        .into_iter()
        .map(|a| a.ip)
        .collect();
    let arp = mib::arp_table(&client)
        .unwrap_or_default()
        .into_iter()
        .map(|e| (e.ip, Mac(e.mac.0)))
        .collect();
    let mut neighbors: Vec<NeighborFacts> = mib::lldp_neighbors(&client)
        .unwrap_or_default()
        .into_iter()
        .map(|n| NeighborFacts {
            protocol: NeighborProtocol::Lldp,
            local_port: n
                .local_port_name
                .clone()
                .unwrap_or_else(|| port_name(Some(n.local_port_num), n.local_port_num.to_string())),
            remote_chassis_mac: n.chassis_id.as_deref().and_then(|c| c.parse().ok()),
            remote_name: n.sys_name,
            remote_port: n.port_id.or(n.port_descr),
            remote_mgmt_ip: n.mgmt_addr,
            remote_descr: n.sys_descr,
            remote_kind: kind_from_caps(&n.capabilities),
        })
        .collect();
    neighbors.extend(
        mib::cdp_neighbors(&client)
            .unwrap_or_default()
            .into_iter()
            .map(|n| NeighborFacts {
                protocol: NeighborProtocol::Cdp,
                local_port: port_name(Some(n.if_index), n.if_index.to_string()),
                remote_name: n.device_id,
                remote_chassis_mac: None,
                remote_port: n.port,
                remote_mgmt_ip: n.address,
                remote_descr: n.platform,
                remote_kind: kind_from_caps(&n.capabilities),
            }),
    );
    let mut raw_fdb = mib::fdb(&client).unwrap_or_default();
    // Cisco IOS shows only VLAN 1's BRIDGE-MIB table to the plain community:
    // read every other VLAN through its own view (community@vlan, or the v3
    // vlan-N context). Q-BRIDGE agents already list every VLAN.
    if raw_fdb.iter().all(|e| e.vlan.is_none()) {
        let vlans: Vec<u16> = mib::cisco_vlans(&client)
            .unwrap_or_default()
            .into_iter()
            .filter(|&v| v != 1)
            .collect();
        if !vlans.is_empty() {
            for e in &mut raw_fdb {
                e.vlan = Some(1);
            }
            raw_fdb.extend(mib::fdb_per_vlan(&client, &vlans));
        }
    }
    let fdb: Vec<FdbFacts> = raw_fdb
        .into_iter()
        .map(|e| FdbFacts {
            mac: Mac(e.mac.0),
            port: port_name(e.if_index, format!("port {}", e.bridge_port)),
            vlan: e.vlan,
        })
        .collect();
    let chassis = mib::chassis(&client).ok().flatten().unwrap_or_default();
    let os = mib::os_name(sys.descr.as_deref(), chassis.software.as_deref());
    let hints = mib::classify_hints(&client).unwrap_or_default();
    Some(SnmpFacts {
        vendor: sys.vendor().map(str::to_string),
        kind: kind(mib::classify(&sys, &hints)),
        sys_name: sys.name,
        sys_descr: sys.descr,
        sys_object_id: sys.object_id,
        sys_location: sys.location,
        sys_contact: sys.contact,
        uptime_s: sys.uptime.map(|d| d.as_secs()),
        interfaces: ifaces,
        neighbors,
        fdb,
        arp,
        addresses,
        radio_ports,
        model: chassis.model,
        serial: chassis.serial,
        os,
    })
}

/// Refresh interface counters for an already-known SNMP device.
pub fn poll_interfaces(ip: IpAddr, cfg: &Snmp) -> Option<Vec<InterfaceFacts>> {
    let (client, _) = ono_snmp::probe(
        SocketAddr::new(ip, 161),
        &credentials(cfg),
        client_config(cfg),
    )?;
    let i = interfaces(&client);
    (!i.is_empty()).then_some(i)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ono_core::inventory::{HostObservation, ObservationSource};
    use ono_snmp::{
        test_agent::{Agent, AgentConfig},
        test_fixtures as fixtures,
    };

    #[test]
    fn loopback_agent_to_facts_to_topology() {
        let agent = Agent::start(AgentConfig::new(fixtures::switch()));
        let cfg = Snmp {
            timeout_ms: 500,
            ..Snmp::default()
        };
        let facts = probe_at(agent.addr, &cfg).expect("fake agent answers public/v2c");
        assert_eq!(facts.sys_name.as_deref(), Some("core-sw1"));
        assert_eq!(facts.vendor.as_deref(), Some("Cisco"));
        assert_ne!(facts.kind, DeviceKind::Unknown);
        assert!(!facts.interfaces.is_empty());
        assert!(!facts.neighbors.is_empty(), "LLDP neighbors");
        assert!(!facts.arp.is_empty(), "ARP table");
        assert!(!facts.fdb.is_empty(), "bridge FDB");
        // A wrong community finds nothing.
        let wrong = Snmp {
            communities: vec!["nope".into()],
            timeout_ms: 200,
            retries: 0,
            ..Snmp::default()
        };
        assert!(probe_at(agent.addr, &wrong).is_none());

        let dir = tempfile::tempdir().unwrap();
        let store = ono_store::Store::open(dir.path().join("t.db"), Default::default()).unwrap();
        let mut o = HostObservation::new(
            "10.0.0.2".parse().unwrap(),
            ObservationSource::Snmp,
            ono_store::now_ms() as u64,
        );
        o.snmp = Some(facts);
        store.record_discovery(vec![o], None);
        store.flush();
        let topo = store.topology(3_600_000, 5).unwrap();
        assert!(topo.nodes.iter().any(|n| n.label == "core-sw1"));
        assert!(
            topo.edges.iter().any(|e| e.kind == "lldp"),
            "{:?}",
            topo.edges
        );
    }
}
