//! Rule-based device classification from identification evidence.
//!
//! Every rule produces a *candidate* `(kind, score, reason)`; the highest
//! score wins, ties going to the higher [`DeviceKind::rank`]. Model and OS
//! strings are chosen the same way from their own candidates. Scores are
//! hand-assigned weights (0-100), not probabilities. The rules are
//! heuristics written from public documentation of these products, **not**
//! validated against a corpus of real devices.
//!
//! # Rules
//!
//! **HTTP** (`<title>`, `Server`, auth realm; case-insensitive substring):
//!
//! | Match | Kind | Score | OS / model |
//! |---|---|---|---|
//! | `opnsense` | firewall | 95 | OS OPNsense |
//! | `pfsense` | firewall | 95 | OS pfSense |
//! | `fortigate`, `fortinet` | firewall | 90 | OS FortiOS |
//! | `sonicwall` | firewall | 85 | |
//! | `proxmox` | server | 90 | OS Proxmox VE |
//! | `vmware esxi` | server | 90 | OS VMware ESXi |
//! | `truenas`, `freenas` | server | 85 | OS TrueNAS |
//! | `synology`, `diskstation` | server | 85 | OS Synology DSM |
//! | `qnap` | server | 80 | OS QNAP QTS |
//! | `idrac`, `integrated lights-out`, `ilo ` | server | 80 | (BMC of a server) |
//! | `home assistant` | server | 70 | OS Home Assistant |
//! | `fritz!box` | router | 90 | model FRITZ!Box |
//! | `routeros`, `mikrotik` | router | 85 | OS RouterOS |
//! | `openwrt`, `luci` | router | 80 | OS OpenWrt |
//! | `dd-wrt` | router | 80 | OS DD-WRT |
//! | `edgeos`, `edgerouter` | router | 80 | OS EdgeOS |
//! | `unifi` | router | 55 | OS UniFi OS (console; may be a self-hosted controller) |
//! | `laserjet`, `officejet`, `deskjet`, `pagewide`, `imagerunner`, `imageclass`, `workcentre`, `versalink`, `ecosys`, `web image monitor` | printer | 85 | model = title |
//! | `printer` | printer | 70 | |
//! | `access point` | access_point | 65 | |
//! | `switch` (title only) | switch | 60 | |
//! | `camera`, `nvr`, `hikvision`, `dahua` | iot | 60 | |
//! | `Microsoft-IIS` (Server) | server | 50 | OS Windows |
//!
//! **mDNS** service types and TXT hints:
//!
//! | Match | Kind | Score |
//! |---|---|---|
//! | `_pdl-datastream._tcp`, `_printer._tcp` | printer | 80 |
//! | `_ipp._tcp`/`_ipps._tcp` with a `ty=` hint | printer | 80 |
//! | `_ipp._tcp`/`_ipps._tcp` alone (macOS shares printers too) | printer | 65 |
//! | `_scanner._tcp`, `_uscan._tcp` | printer | 70 |
//! | `_esphomelib._tcp` | iot | 80 |
//! | `_googlecast._tcp` | iot | 75 |
//! | `_hap._tcp`, `_matter._tcp`, `_matterc._udp` | iot | 70 |
//! | `_androidtvremote2._tcp`, `_amzn-wplay._tcp`, `_spotify-connect._tcp`, `_sonos._tcp` | iot | 65 |
//! | `_airplay._tcp`, `_raop._tcp` | iot | 50 |
//! | `_adisk._tcp` (Time Machine target) | server | 55 |
//! | `_afpovertcp._tcp` | server | 40 |
//! | `_workstation._tcp` | workstation | 40 |
//! | `_smb._tcp` | workstation | 35 |
//! | `_rfb._tcp` | workstation | 30 |
//! | `_ssh._tcp`, `_sftp-ssh._tcp` | server | 30 |
//! | `_ntp._udp`, `_ptp._udp` (a time server announcing itself) | server | 55 |
//! | Apple `model`/`am` = `MacBook*`, `iMac*`, `Macmini*`, `MacPro*`, `Mac1*` | workstation | 75 (OS macOS) |
//! | Apple `model`/`am` = `iPhone*`, `iPad*`, `iPod*` | phone | 75 (OS iOS/iPadOS) |
//! | Apple `model`/`am` = `AppleTV*`, `AudioAccessory*` (HomePod) | iot | 75 (OS tvOS / audioOS) |
//!
//! Model hints, in order: `ty`, `usb_mdl` (with `usb_mfg`), `md`, `am`, `model`.
//!
//! **SSDP / UPnP** (device type from the description or the `ST` header):
//!
//! | Match | Kind | Score |
//! |---|---|---|
//! | `device:Printer` | printer | 80 |
//! | `InternetGatewayDevice`, `WANDevice`, `WANConnectionDevice` | router | 75 |
//! | `ZonePlayer` (Sonos) | iot | 75 |
//! | `WLANAccessPointDevice` | access_point | 70 |
//! | `dial-multiscreen-org` (DIAL: TVs, streaming sticks) | iot | 65 |
//! | `MediaRenderer` | iot | 60 |
//! | `wifialliance-org:device:WFADevice` (WPS) | router | 45 |
//! | `MediaServer` | server | 35 |
//! | `hue` in model name | iot | 70 |
//! | `Windows` in SSDP `SERVER` | workstation | 40 (OS Windows) |
//!
//! Model: `manufacturer modelName modelNumber` from the description.
//!
//! **NetBIOS**: group suffix 0x1C (domain controllers) or unique 0x1B (domain
//! master browser) -> server 70, OS "Windows Server (domain controller)" or
//! Samba. Otherwise any node status answer -> workstation 45 with OS
//! "Windows" when a real MAC is reported, or server 45 with OS "Samba" when
//! the unit ID is all zeros (nmbd's behavior).
//!
//! **SSH**: `ROSSSH` -> router 80; `Comware` -> switch 60; `Cisco-` -> switch
//! 45; any banner -> server 25. OS from [`SshBanner::os_hint`] (score 60;
//! Windows 50).
//!
//! **NTP** (a client query to UDP 123): a synchronised stratum 1 answer (its
//! own reference clock, leap indicator not 3) -> server 60, model "Stratum 1
//! time server (GPS)" with the reference ID. Stratum 2 and up give nothing:
//! routers, firewalls and servers running ntpd or chrony answer that way.
//!
//! **OUI vendor** (weak priors): Fortinet, Palo Alto Networks, SonicWall,
//! WatchGuard, Check Point -> firewall 40; Arista -> switch 40; Extreme
//! Networks -> switch 35; Cisco -> switch 25; Juniper -> router 30; MikroTik
//! -> router 35; AVM -> router 40; Netgear, TP-Link, D-Link, ASUS, Linksys,
//! Zyxel -> router 15; Meraki, Aruba, Ruckus -> access point 30; Ubiquiti
//! -> access point 25; Brother, Canon, Epson, Lexmark, Kyocera, Ricoh, Xerox,
//! Konica Minolta, Zebra -> printer 45; Polycom, Yealink, Grandstream, snom
//! -> phone 60; Hikvision, Dahua, Axis -> iot 55; Espressif -> iot 50;
//! Philips, LIFX, Sonos, Nest, ecobee, Roku -> iot 40; Google, Amazon,
//! Nintendo, Belkin, APC -> iot 30; Raspberry Pi -> iot 20; Synology,
//! Western Digital -> server 45; Supermicro -> server 40. Virtualization
//! vendors (VMware, VirtualBox, Xen, Parallels, Proxmox, QEMU/KVM local
//! prefix) give no kind, only the model "virtual machine (<vendor>)".
//!
//! **Ports** (from discovery): [`DeviceKind::from_ports`] at score 20.

use ono_core::inventory::DeviceKind;

use crate::{
    http::HttpInfo, mdns::MdnsHost, netbios::NetbiosInfo, ntp::NtpInfo, ssdp::DeviceDescription,
    ssdp::SsdpResponse, ssh::SshBanner,
};

/// Everything known about one host. All fields are optional evidence.
#[derive(Debug, Clone, Default)]
pub struct Evidence {
    /// Short vendor name (see [`crate::normalize_org`]).
    pub vendor: Option<String>,
    /// Locally administered MAC.
    pub randomized_mac: bool,
    /// [`crate::OuiMatch::local_hint`], e.g. QEMU/KVM.
    pub mac_local_hint: Option<String>,
    pub netbios: Option<NetbiosInfo>,
    pub mdns: Option<MdnsHost>,
    pub ssdp: Vec<SsdpResponse>,
    pub upnp: Vec<DeviceDescription>,
    pub ssh: Option<SshBanner>,
    pub ntp: Option<NtpInfo>,
    pub http: Vec<HttpInfo>,
    pub open_tcp_ports: Vec<u16>,
}

/// Classification result.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Guess {
    pub kind: Option<DeviceKind>,
    /// Score (0-100) of the winning kind rule.
    pub score: u8,
    pub model: Option<String>,
    pub os: Option<String>,
    /// Human-readable reasons for every rule that fired, strongest first.
    pub reasons: Vec<String>,
}

#[derive(Default)]
struct Scored {
    kinds: Vec<(DeviceKind, u8, String)>,
    models: Vec<(u8, String)>,
    oses: Vec<(u8, String)>,
}

impl Scored {
    fn kind(&mut self, k: DeviceKind, score: u8, reason: impl Into<String>) {
        self.kinds.push((k, score, reason.into()));
    }
    fn model(&mut self, score: u8, m: impl Into<String>) {
        let m = m.into();
        if !m.trim().is_empty() {
            self.models.push((score, m.trim().to_string()));
        }
    }
    fn os(&mut self, score: u8, os: impl Into<String>) {
        self.oses.push((score, os.into()));
    }
}

fn has(hay: &str, needles: &[&str]) -> bool {
    let lower = hay.to_ascii_lowercase();
    needles.iter().any(|n| lower.contains(n))
}

/// Combine all evidence into a kind / model / OS guess. Deterministic and
/// pure; documented rule by rule in the module docs.
pub fn guess(e: &Evidence) -> Guess {
    use DeviceKind::*;
    let mut s = Scored::default();

    // HTTP
    for h in &e.http {
        let title = h.title.as_deref().unwrap_or("");
        let all = format!(
            "{} {} {}",
            title,
            h.server.as_deref().unwrap_or(""),
            h.realm.as_deref().unwrap_or("")
        );
        let port = h.port;
        let rules: &[(&[&str], DeviceKind, u8, Option<&str>)] = &[
            (&["opnsense"], Firewall, 95, Some("OPNsense")),
            (&["pfsense"], Firewall, 95, Some("pfSense")),
            (&["fortigate", "fortinet"], Firewall, 90, Some("FortiOS")),
            (&["sonicwall"], Firewall, 85, None),
            (&["proxmox"], Server, 90, Some("Proxmox VE")),
            (&["vmware esxi"], Server, 90, Some("VMware ESXi")),
            (&["truenas", "freenas"], Server, 85, Some("TrueNAS")),
            (
                &["synology", "diskstation"],
                Server,
                85,
                Some("Synology DSM"),
            ),
            (&["qnap"], Server, 80, Some("QNAP QTS")),
            (
                &["idrac", "integrated lights-out", "ilo "],
                Server,
                80,
                None,
            ),
            (&["home assistant"], Server, 70, Some("Home Assistant")),
            (&["fritz!box"], Router, 90, None),
            (&["routeros", "mikrotik"], Router, 85, Some("RouterOS")),
            (&["openwrt", "luci"], Router, 80, Some("OpenWrt")),
            (&["dd-wrt"], Router, 80, Some("DD-WRT")),
            (&["edgeos", "edgerouter"], Router, 80, Some("EdgeOS")),
            (&["unifi"], Router, 55, Some("UniFi OS")),
            (
                &[
                    "laserjet",
                    "officejet",
                    "deskjet",
                    "pagewide",
                    "imagerunner",
                    "imageclass",
                    "workcentre",
                    "versalink",
                    "ecosys",
                    "web image monitor",
                ],
                Printer,
                85,
                None,
            ),
            (&["printer"], Printer, 70, None),
            (&["access point"], AccessPoint, 65, None),
            (&["camera", "nvr", "hikvision", "dahua"], Iot, 60, None),
        ];
        for (needles, kind, score, os) in rules {
            if has(&all, needles) {
                s.kind(
                    *kind,
                    *score,
                    format!("HTTP :{port} mentions {:?}", needles[0]),
                );
                if let Some(os) = os {
                    s.os(*score, *os);
                }
                if *kind == Printer && *score == 85 {
                    s.model(70, title);
                }
            }
        }
        if has(&all, &["fritz!box"]) {
            s.model(70, "FRITZ!Box");
        }
        if has(title, &["switch"]) {
            s.kind(
                Switch,
                60,
                format!("HTTP :{port} title mentions \"switch\""),
            );
        }
        if h.server
            .as_deref()
            .is_some_and(|v| v.starts_with("Microsoft-IIS"))
        {
            s.kind(Server, 50, format!("HTTP :{port} Server is Microsoft-IIS"));
            s.os(40, "Windows");
        }
    }

    // mDNS
    if let Some(m) = &e.mdns {
        let svc = |t: &str| m.has_service(t);
        let svc_rules: &[(&[&str], DeviceKind, u8)] = &[
            (&["_pdl-datastream._tcp", "_printer._tcp"], Printer, 80),
            (&["_scanner._tcp", "_uscan._tcp"], Printer, 70),
            (&["_esphomelib._tcp"], Iot, 80),
            (&["_googlecast._tcp"], Iot, 75),
            (&["_hap._tcp", "_matter._tcp", "_matterc._udp"], Iot, 70),
            (
                &[
                    "_androidtvremote2._tcp",
                    "_amzn-wplay._tcp",
                    "_spotify-connect._tcp",
                    "_sonos._tcp",
                ],
                Iot,
                65,
            ),
            (&["_airplay._tcp", "_raop._tcp"], Iot, 50),
            (&["_adisk._tcp"], Server, 55),
            (&["_afpovertcp._tcp"], Server, 40),
            (&["_workstation._tcp"], Workstation, 40),
            (&["_smb._tcp"], Workstation, 35),
            (&["_rfb._tcp"], Workstation, 30),
            (&["_ntp._udp", "_ptp._udp"], Server, 55),
            (&["_ssh._tcp", "_sftp-ssh._tcp"], Server, 30),
        ];
        for (types, kind, score) in svc_rules {
            if let Some(t) = types.iter().find(|t| svc(t)) {
                s.kind(*kind, *score, format!("mDNS service {t}"));
            }
        }
        if svc("_ipp._tcp") || svc("_ipps._tcp") {
            let score = if m.hint("ty").is_some() { 80 } else { 65 };
            s.kind(Printer, score, "mDNS service _ipp._tcp");
        }
        for key in ["model", "am"] {
            if let Some(v) = m.hint(key) {
                let apple: &[(&[&str], DeviceKind, &str)] = &[
                    (
                        &["MacBook", "iMac", "Macmini", "MacPro", "Mac1"],
                        Workstation,
                        "macOS",
                    ),
                    (&["iPhone"], Phone, "iOS"),
                    (&["iPad", "iPod"], Phone, "iPadOS"),
                    (&["AppleTV"], Iot, "tvOS"),
                    (&["AudioAccessory"], Iot, "audioOS"),
                ];
                for (prefixes, kind, os) in apple {
                    if prefixes.iter().any(|p| v.starts_with(p)) {
                        s.kind(*kind, 75, format!("mDNS {key}={v}"));
                        s.os(75, *os);
                    }
                }
            }
        }
        if let Some(ty) = m.hint("ty") {
            s.model(80, ty);
        }
        if let Some(mdl) = m.hint("usb_mdl") {
            let mfg = m
                .hint("usb_mfg")
                .map(|f| format!("{f} "))
                .unwrap_or_default();
            s.model(75, format!("{mfg}{mdl}"));
        }
        if let Some(md) = m.hint("md") {
            s.model(70, md);
        }
        for key in ["am", "model"] {
            if let Some(v) = m.hint(key) {
                s.model(60, v);
            }
        }
    }

    // SSDP / UPnP
    let types = e
        .upnp
        .iter()
        .filter_map(|d| d.device_type.as_deref())
        .chain(e.ssdp.iter().filter_map(|r| r.st.as_deref()));
    let upnp_rules: &[(&str, DeviceKind, u8)] = &[
        ("device:printer", Printer, 80),
        ("internetgatewaydevice", Router, 75),
        ("wandevice", Router, 75),
        ("wanconnectiondevice", Router, 75),
        ("zoneplayer", Iot, 75),
        ("wlanaccesspointdevice", AccessPoint, 70),
        ("dial-multiscreen-org", Iot, 65),
        ("mediarenderer", Iot, 60),
        ("wifialliance-org:device:wfadevice", Router, 45),
        ("mediaserver", Server, 35),
    ];
    for t in types {
        let lower = t.to_ascii_lowercase();
        for (needle, kind, score) in upnp_rules {
            if lower.contains(needle) {
                s.kind(*kind, *score, format!("UPnP type {t}"));
            }
        }
    }
    for d in &e.upnp {
        if d.model_name
            .as_deref()
            .is_some_and(|m| m.to_ascii_lowercase().contains("hue"))
        {
            s.kind(Iot, 70, "UPnP model name mentions hue");
        }
        let model = [
            d.manufacturer.as_deref(),
            d.model_name.as_deref(),
            d.model_number.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ");
        s.model(85, model);
    }
    if e.ssdp
        .iter()
        .any(|r| r.server.as_deref().is_some_and(|v| v.contains("Windows")))
    {
        s.kind(Workstation, 40, "SSDP SERVER mentions Windows");
        s.os(45, "Windows");
    }

    // NetBIOS
    if let Some(nb) = &e.netbios {
        let dc = nb.has(0x1c, true) || nb.has(0x1b, false);
        if dc {
            s.kind(
                Server,
                70,
                "NetBIOS domain controller / master browser name",
            );
            s.os(
                65,
                if nb.zero_unit_id {
                    "Samba"
                } else {
                    "Windows Server (domain controller)"
                },
            );
        } else if nb.zero_unit_id {
            s.kind(Server, 45, "NetBIOS answer with zero unit ID (Samba)");
            s.os(50, "Samba");
        } else {
            s.kind(Workstation, 45, "NetBIOS node status answered");
            s.os(50, "Windows");
        }
    }

    // SSH
    if let Some(b) = &e.ssh {
        let sw = b.software.to_ascii_lowercase();
        if sw.contains("rosssh") {
            s.kind(Router, 80, "SSH banner ROSSSH (MikroTik)");
        } else if sw.contains("comware") {
            s.kind(Switch, 60, "SSH banner Comware");
        } else if sw.starts_with("cisco-") {
            s.kind(Switch, 45, "SSH banner Cisco");
        } else {
            s.kind(Server, 25, format!("SSH banner {}", b.software));
        }
        if let Some(os) = b.os_hint() {
            s.os(if os == "Windows" { 50 } else { 60 }, os);
        }
    }

    // NTP: a primary server has its own reference clock (a GPS or PPS
    // time server). Routers, firewalls and servers running ntpd or chrony
    // answer at stratum 2 or more, which says nothing about what they are.
    if let Some(n) = &e.ntp
        && n.primary()
    {
        let reference = n.reference.as_deref().unwrap_or("reference clock");
        s.kind(Server, 60, format!("NTP stratum 1 server ({reference})"));
        s.model(60, format!("Stratum 1 time server ({reference})"));
    }

    // OUI
    if let Some(v) = e.vendor.as_deref() {
        let vendor_rules: &[(&[&str], DeviceKind, u8)] = &[
            (
                &[
                    "Fortinet",
                    "Palo Alto Networks",
                    "SonicWall",
                    "WatchGuard",
                    "Check Point",
                ],
                Firewall,
                40,
            ),
            (&["Arista"], Switch, 40),
            (&["Extreme Networks"], Switch, 35),
            (&["Cisco"], Switch, 25),
            (&["Juniper"], Router, 30),
            (&["MikroTik"], Router, 35),
            (&["AVM"], Router, 40),
            (
                &["Netgear", "TP-Link", "D-Link", "ASUS", "Linksys", "Zyxel"],
                Router,
                15,
            ),
            (&["Meraki", "Aruba", "Ruckus"], AccessPoint, 30),
            (&["Ubiquiti"], AccessPoint, 25),
            (
                &[
                    "Brother",
                    "Canon",
                    "Epson",
                    "Lexmark",
                    "Kyocera",
                    "Ricoh",
                    "Xerox",
                    "Konica Minolta",
                    "Zebra",
                ],
                Printer,
                45,
            ),
            (&["Polycom", "Yealink", "Grandstream", "snom"], Phone, 60),
            (&["Hikvision", "Dahua", "Axis"], Iot, 55),
            (&["Espressif"], Iot, 50),
            (
                &["Philips", "LIFX", "Sonos", "Nest", "ecobee", "Roku"],
                Iot,
                40,
            ),
            (&["Google", "Amazon", "Nintendo", "Belkin", "APC"], Iot, 30),
            (&["Raspberry Pi"], Iot, 20),
            (&["Synology", "Western Digital"], Server, 45),
            (&["Supermicro"], Server, 40),
        ];
        for (names, kind, score) in vendor_rules {
            if names.iter().any(|n| n.eq_ignore_ascii_case(v)) {
                s.kind(*kind, *score, format!("MAC vendor {v}"));
            }
        }
        if ["VMware", "VirtualBox", "Xen", "Parallels", "Proxmox"]
            .iter()
            .any(|n| n.eq_ignore_ascii_case(v))
        {
            s.model(30, format!("virtual machine ({v})"));
        }
    }
    if let Some(hint) = &e.mac_local_hint
        && hint.starts_with("QEMU")
    {
        s.model(30, "virtual machine (QEMU/KVM)");
    }

    // Ports
    let from_ports = DeviceKind::from_ports(&e.open_tcp_ports);
    if from_ports != Unknown {
        s.kind(from_ports, 20, "open TCP ports");
    }

    finish(s)
}

fn finish(mut s: Scored) -> Guess {
    // Strongest first; ties: higher rank, then stable insertion order.
    s.kinds
        .sort_by(|a, b| b.1.cmp(&a.1).then(b.0.rank().cmp(&a.0.rank())));
    s.models.sort_by_key(|m| std::cmp::Reverse(m.0));
    s.oses.sort_by_key(|o| std::cmp::Reverse(o.0));
    let (kind, score) = s
        .kinds
        .first()
        .map(|k| (Some(k.0), k.1))
        .unwrap_or((None, 0));
    let mut reasons: Vec<String> = Vec::new();
    for (k, sc, r) in &s.kinds {
        let line = format!("{r} -> {} ({sc})", k.as_str());
        if !reasons.contains(&line) {
            reasons.push(line);
        }
    }
    Guess {
        kind,
        score,
        model: s
            .models
            .into_iter()
            .next()
            .map(|m| m.1.chars().take(128).collect()),
        os: s.oses.into_iter().next().map(|o| o.1),
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn http(title: &str) -> HttpInfo {
        HttpInfo {
            port: 443,
            status: 200,
            server: None,
            title: Some(title.into()),
            realm: None,
            location: None,
        }
    }

    fn mdns(services: &[&str], hints: &[(&str, &str)]) -> MdnsHost {
        let mut h = MdnsHost::new(Ipv4Addr::new(10, 0, 0, 2).into());
        h.services = services.iter().map(|s| s.to_string()).collect();
        h.txt_hints = hints
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        h
    }

    #[test]
    fn empty_evidence() {
        assert_eq!(guess(&Evidence::default()), Guess::default());
    }

    #[test]
    fn opnsense_beats_vendor() {
        let e = Evidence {
            vendor: Some("Intel".into()),
            http: vec![http("Login | OPNsense")],
            ..Default::default()
        };
        let g = guess(&e);
        assert_eq!(g.kind, Some(DeviceKind::Firewall));
        assert_eq!(g.os.as_deref(), Some("OPNsense"));
        assert_eq!(g.score, 95);
    }

    #[test]
    fn printer_from_mdns_and_vendor() {
        let e = Evidence {
            vendor: Some("Brother".into()),
            mdns: Some(mdns(
                &["_ipp._tcp", "_uscan._tcp"],
                &[("ty", "Brother HL-L2350DW series")],
            )),
            ..Default::default()
        };
        let g = guess(&e);
        assert_eq!(g.kind, Some(DeviceKind::Printer));
        assert_eq!(g.model.as_deref(), Some("Brother HL-L2350DW series"));
        assert!(g.reasons.iter().any(|r| r.contains("MAC vendor Brother")));
    }

    #[test]
    fn apple_models() {
        let mac = Evidence {
            mdns: Some(mdns(
                &["_airplay._tcp", "_smb._tcp"],
                &[("model", "MacBookPro18,3")],
            )),
            ..Default::default()
        };
        let g = guess(&mac);
        assert_eq!(g.kind, Some(DeviceKind::Workstation));
        assert_eq!(g.os.as_deref(), Some("macOS"));
        let tv = Evidence {
            mdns: Some(mdns(&["_airplay._tcp"], &[("am", "AppleTV6,2")])),
            ..Default::default()
        };
        assert_eq!(guess(&tv).kind, Some(DeviceKind::Iot));
        let phone = Evidence {
            mdns: Some(mdns(&[], &[("model", "iPhone15,2")])),
            ..Default::default()
        };
        assert_eq!(guess(&phone).kind, Some(DeviceKind::Phone));
    }

    #[test]
    fn upnp_router_with_model() {
        let e = Evidence {
            upnp: vec![DeviceDescription {
                device_type: Some("urn:schemas-upnp-org:device:InternetGatewayDevice:1".into()),
                manufacturer: Some("ExampleCo".into()),
                model_name: Some("XR-500".into()),
                model_number: Some("v2".into()),
                ..Default::default()
            }],
            vendor: Some("Netgear".into()),
            ..Default::default()
        };
        let g = guess(&e);
        assert_eq!(g.kind, Some(DeviceKind::Router));
        assert_eq!(g.model.as_deref(), Some("ExampleCo XR-500 v2"));
    }

    #[test]
    fn netbios_variants() {
        let mut nb = NetbiosInfo {
            mac: Some(ono_core::inventory::Mac([0, 1, 2, 3, 4, 5])),
            ..Default::default()
        };
        let g = guess(&Evidence {
            netbios: Some(nb.clone()),
            ..Default::default()
        });
        assert_eq!(
            (g.kind, g.os.as_deref()),
            (Some(DeviceKind::Workstation), Some("Windows"))
        );
        nb.names.push(crate::NetbiosName {
            name: "CORP".into(),
            suffix: 0x1c,
            group: true,
        });
        let g = guess(&Evidence {
            netbios: Some(nb),
            ..Default::default()
        });
        assert_eq!(g.kind, Some(DeviceKind::Server));
        let samba = NetbiosInfo {
            zero_unit_id: true,
            ..Default::default()
        };
        assert_eq!(
            guess(&Evidence {
                netbios: Some(samba),
                ..Default::default()
            })
            .os
            .as_deref(),
            Some("Samba")
        );
    }

    #[test]
    fn ssh_and_ports() {
        let b = crate::ssh::parse_banner("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5").unwrap();
        let g = guess(&Evidence {
            ssh: Some(b),
            open_tcp_ports: vec![22, 80],
            ..Default::default()
        });
        assert_eq!(g.kind, Some(DeviceKind::Server));
        assert_eq!(g.os.as_deref(), Some("Ubuntu"));
        let r = crate::ssh::parse_banner("SSH-2.0-ROSSSH").unwrap();
        assert_eq!(
            guess(&Evidence {
                ssh: Some(r),
                ..Default::default()
            })
            .kind,
            Some(DeviceKind::Router)
        );
    }

    #[test]
    fn tie_goes_to_infrastructure() {
        // Score 60 switch (title) vs 60 iot (camera): switch ranks higher.
        let e = Evidence {
            http: vec![http("Camera switch")],
            ..Default::default()
        };
        assert_eq!(guess(&e).kind, Some(DeviceKind::Switch));
    }

    #[test]
    fn virtual_machine_model() {
        let g = guess(&Evidence {
            vendor: Some("VMware".into()),
            ..Default::default()
        });
        assert_eq!(g.kind, None);
        assert_eq!(g.model.as_deref(), Some("virtual machine (VMware)"));
        let g = guess(&Evidence {
            mac_local_hint: Some("QEMU/KVM (conventional prefix)".into()),
            ..Default::default()
        });
        assert_eq!(g.model.as_deref(), Some("virtual machine (QEMU/KVM)"));
    }

    #[test]
    fn stratum_one_ntp_is_a_time_server() {
        let ntp = |stratum, leap, reference: Option<&str>| NtpInfo {
            stratum,
            leap,
            version: 4,
            reference: reference.map(str::to_string),
        };
        let esp = |n| Evidence {
            vendor: Some("Espressif".into()),
            ntp: n,
            ..Default::default()
        };
        // An ESP32 alone is IoT; one answering NTP from its own GPS is a
        // time server.
        assert_eq!(guess(&esp(None)).kind, Some(DeviceKind::Iot));
        let g = guess(&esp(Some(ntp(1, 0, Some("GPS")))));
        assert_eq!(g.kind, Some(DeviceKind::Server));
        assert_eq!(g.model.as_deref(), Some("Stratum 1 time server (GPS)"));
        // Waiting for a fix, or synchronised from elsewhere: no change.
        assert_eq!(
            guess(&esp(Some(ntp(1, 3, Some("GPS"))))).kind,
            Some(DeviceKind::Iot)
        );
        assert_eq!(
            guess(&esp(Some(ntp(2, 0, None)))).kind,
            Some(DeviceKind::Iot)
        );
        // A firewall answering NTP is still a firewall.
        let fw = Evidence {
            http: vec![http("OPNsense")],
            ntp: Some(ntp(1, 0, Some("PPS"))),
            ..Default::default()
        };
        assert_eq!(guess(&fw).kind, Some(DeviceKind::Firewall));
        // A time server announcing itself over mDNS.
        let announced = Evidence {
            mdns: Some(mdns(&["_ntp._udp"], &[])),
            ..Default::default()
        };
        assert_eq!(guess(&announced).kind, Some(DeviceKind::Server));
    }
}
