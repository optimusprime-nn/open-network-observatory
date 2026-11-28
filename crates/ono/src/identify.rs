//! Discovery's fingerprinting step: MAC vendor, NetBIOS, NTP, mDNS,
//! UPnP/SSDP, SSH and HTTP banners, combined into a type/OS/model guess.

use ono_core::inventory::HostObservation;
use ono_identify::{
    Evidence, MdnsHost, Oui, SsdpResponse, fetch_description, guess, http_title, mdns_browse,
    mdns_query_host, netbios_names, ntp_query, ssdp_search, ssh_banner,
};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
    path::Path,
    time::Duration,
};

/// Results of the per-interface multicast sweeps, keyed by responder.
#[derive(Default)]
pub struct Multicast {
    pub mdns: HashMap<IpAddr, MdnsHost>,
    pub ssdp: HashMap<IpAddr, Vec<SsdpResponse>>,
}

pub fn load_oui(state_dir: &Path) -> Oui {
    let (oui, notes) = Oui::load_state_dir(state_dir);
    for n in notes {
        crate::log::info(format!("vendor database: {n}"));
    }
    oui
}

/// One mDNS browse and one SSDP search per local IPv4 interface.
pub fn multicast_sweep(window: Duration) -> Multicast {
    let locals: Vec<Ipv4Addr> = crate::net::local_addresses()
        .into_iter()
        .filter_map(|a| match a {
            IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_link_local() => Some(v4),
            _ => None,
        })
        .collect();
    let mut out = Multicast::default();
    std::thread::scope(|s| {
        let handles: Vec<_> = locals
            .iter()
            .map(|&local| {
                s.spawn(move || {
                    (
                        mdns_browse(local, window).unwrap_or_default(),
                        ssdp_search(local, window).unwrap_or_default(),
                    )
                })
            })
            .collect();
        for h in handles {
            if let Ok((mdns, ssdp)) = h.join() {
                for m in mdns {
                    out.mdns.entry(m.ip).or_insert(m);
                }
                for r in ssdp {
                    out.ssdp.entry(r.from.ip()).or_default().push(r);
                }
            }
        }
    });
    out
}

/// Gather evidence for one host and fold the result into the observation.
pub fn enrich(o: &mut HostObservation, oui: &Oui, mc: &Multicast, timeout: Duration) {
    let mut ev = Evidence {
        open_tcp_ports: o.open_tcp_ports.clone(),
        ..Evidence::default()
    };
    if let Some(mac) = &o.mac {
        let m = oui.identify(mac);
        ev.randomized_mac = m.randomized;
        ev.mac_local_hint = m.local_hint.map(str::to_string);
        ev.vendor = oui.vendor_short(mac);
    }
    // NTP (is it a time server?) runs beside NetBIOS, so a host answering
    // neither costs one timeout, not two.
    let ip = o.ip;
    std::thread::scope(|s| {
        let ntp = s.spawn(move || ntp_query(ip, timeout));
        if let IpAddr::V4(v4) = ip {
            ev.netbios = netbios_names(v4, timeout);
        }
        ev.ntp = ntp.join().ok().flatten();
    });
    if let IpAddr::V4(v4) = o.ip {
        ev.mdns = mc
            .mdns
            .get(&o.ip)
            .cloned()
            .or_else(|| mdns_query_host(v4, timeout));
    }
    ev.ssdp = mc.ssdp.get(&o.ip).cloned().unwrap_or_default();
    ev.upnp = ev
        .ssdp
        .iter()
        .filter(|r| r.location.is_some())
        .take(2)
        .filter_map(|r| fetch_description(r, timeout * 3))
        .collect();
    if o.open_tcp_ports.contains(&22) {
        ev.ssh = ssh_banner(o.ip, timeout * 2);
    }
    ev.http = [80u16, 8080, 8000, 8006, 5000]
        .into_iter()
        .filter(|p| o.open_tcp_ports.contains(p))
        .take(2)
        .filter_map(|p| http_title(o.ip, p, timeout * 3))
        .collect();

    let g = guess(&ev);
    if o.vendor.is_none() {
        o.vendor = ev.vendor.clone();
    }
    if o.hostname.is_none() {
        o.hostname = ev
            .netbios
            .as_ref()
            .and_then(|n| n.computer_name.clone())
            .or_else(|| ev.mdns.as_ref().and_then(|m| m.hostname.clone()));
    }
    if g.kind.is_some() {
        o.kind_hint = g.kind;
    }
    o.os = g.os;
    o.model = g.model.or_else(|| {
        ev.upnp
            .first()
            .and_then(|d| match (&d.manufacturer, &d.model_name) {
                (Some(m), Some(n)) => Some(format!("{m} {n}")),
                (None, Some(n)) => Some(n.clone()),
                _ => None,
            })
    });
}
