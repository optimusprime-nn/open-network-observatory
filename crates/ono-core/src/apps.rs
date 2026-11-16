//! Application names and categories for traffic, from the IP protocol and
//! the service port of a flow (the known service among its two ports, else the lower one).
//!
//! This is port-based: flow records carry no payload, so encrypted traffic
//! shows as what its port says (TLS, QUIC), not the service inside it, and a
//! service on a non-standard port is not recognised. The table covers the
//! common ports of home and small-office networks.

/// What a (protocol, port) pair is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct App {
    pub name: &'static str,
    pub category: &'static str,
}

/// IANA protocol numbers ONO names.
pub fn protocol_name(protocol: Option<u8>) -> String {
    match protocol {
        Some(1) => "ICMP".into(),
        Some(2) => "IGMP".into(),
        Some(6) => "TCP".into(),
        Some(17) => "UDP".into(),
        Some(41) => "IPv6-in-IPv4".into(),
        Some(47) => "GRE".into(),
        Some(50) => "ESP".into(),
        Some(51) => "AH".into(),
        Some(58) => "ICMPv6".into(),
        Some(89) => "OSPF".into(),
        Some(103) => "PIM".into(),
        Some(112) => "VRRP".into(),
        Some(132) => "SCTP".into(),
        // 0 is IPv6 Hop-by-Hop in IANA's list, but in flow records it means the
        // exporter did not fill the field in.
        Some(0) => "Unknown (0)".into(),
        Some(p) => format!("IP {p}"),
        None => "Unknown".into(),
    }
}

const TCP: u8 = 6;
const UDP: u8 = 17;
/// Either TCP or UDP.
const ANY: u8 = 0;

const WEB: &str = "Web";
const MAIL: &str = "Email";
const DB: &str = "Database";
const REMOTE: &str = "Remote access";
const VPN: &str = "VPN";
const NET: &str = "Network services";
const FILES: &str = "File sharing";
const MEDIA: &str = "Streaming";
const GAMES: &str = "Gaming";
const IOT: &str = "IoT";
const MON: &str = "Monitoring";
const CHAT: &str = "Voice and chat";
const INFRA: &str = "Infrastructure";
const P2P: &str = "Peer-to-peer";

/// (protocol, first port, last port, name, category). Searched in order.
const PORTS: &[(u8, u16, u16, &str, &str)] = &[
    (TCP, 80, 80, "HTTP", WEB),
    (TCP, 443, 443, "TLS", WEB),
    (UDP, 443, 443, "QUIC", WEB),
    (TCP, 8080, 8080, "HTTP", WEB),
    (TCP, 8000, 8000, "HTTP", WEB),
    (TCP, 8443, 8443, "TLS", WEB),
    (TCP, 3128, 3128, "HTTP proxy", WEB),
    (ANY, 53, 53, "DNS", NET),
    (TCP, 853, 853, "DNS over TLS", NET),
    (UDP, 853, 853, "DNS over QUIC", NET),
    (UDP, 5353, 5353, "mDNS", NET),
    (UDP, 5355, 5355, "LLMNR", NET),
    (UDP, 123, 123, "NTP", NET),
    (TCP, 4460, 4460, "NTS-KE", NET),
    (UDP, 67, 68, "DHCP", NET),
    (UDP, 546, 547, "DHCPv6", NET),
    (UDP, 1900, 1900, "SSDP", NET),
    (UDP, 137, 138, "NetBIOS", NET),
    (TCP, 139, 139, "NetBIOS", FILES),
    (TCP, 445, 445, "SMB", FILES),
    (ANY, 2049, 2049, "NFS", FILES),
    (ANY, 111, 111, "RPC", NET),
    (TCP, 548, 548, "AFP", FILES),
    (TCP, 21, 21, "FTP", FILES),
    (TCP, 873, 873, "rsync", FILES),
    (TCP, 3260, 3260, "iSCSI", FILES),
    (UDP, 69, 69, "TFTP", FILES),
    (TCP, 22, 22, "SSH", REMOTE),
    (TCP, 23, 23, "Telnet", REMOTE),
    (TCP, 3389, 3389, "RDP", REMOTE),
    (UDP, 3389, 3389, "RDP", REMOTE),
    (TCP, 5900, 5903, "VNC", REMOTE),
    (TCP, 5938, 5938, "TeamViewer", REMOTE),
    (UDP, 5938, 5938, "TeamViewer", REMOTE),
    (TCP, 7070, 7070, "AnyDesk", REMOTE),
    (TCP, 8006, 8006, "Proxmox VE", REMOTE),
    (TCP, 5985, 5986, "WinRM", REMOTE),
    (TCP, 25, 25, "SMTP", MAIL),
    (TCP, 465, 465, "SMTPS", MAIL),
    (TCP, 587, 587, "SMTP submission", MAIL),
    (TCP, 110, 110, "POP3", MAIL),
    (TCP, 995, 995, "POP3S", MAIL),
    (TCP, 143, 143, "IMAP", MAIL),
    (TCP, 993, 993, "IMAPS", MAIL),
    (TCP, 3306, 3306, "MySQL", DB),
    (TCP, 5432, 5432, "PostgreSQL", DB),
    (TCP, 1433, 1433, "SQL Server", DB),
    (TCP, 1521, 1521, "Oracle", DB),
    (TCP, 6379, 6379, "Redis", DB),
    (TCP, 27017, 27017, "MongoDB", DB),
    (TCP, 9200, 9200, "Elasticsearch", DB),
    (TCP, 8086, 8086, "InfluxDB", DB),
    (UDP, 51820, 51820, "WireGuard", VPN),
    (UDP, 41641, 41641, "Tailscale", VPN),
    (ANY, 1194, 1194, "OpenVPN", VPN),
    (UDP, 500, 500, "IPsec IKE", VPN),
    (UDP, 4500, 4500, "IPsec NAT-T", VPN),
    (TCP, 1723, 1723, "PPTP", VPN),
    (UDP, 1701, 1701, "L2TP", VPN),
    (ANY, 161, 162, "SNMP", MON),
    (UDP, 514, 514, "Syslog", MON),
    (TCP, 6514, 6514, "Syslog over TLS", MON),
    (UDP, 2055, 2056, "NetFlow", MON),
    (UDP, 4739, 4739, "IPFIX", MON),
    (UDP, 6343, 6343, "sFlow", MON),
    (TCP, 9100, 9100, "Prometheus node / printing", MON),
    (TCP, 9090, 9090, "Prometheus", MON),
    (TCP, 3000, 3000, "Grafana", MON),
    (TCP, 10050, 10051, "Zabbix", MON),
    (TCP, 8787, 8787, "ONO", MON),
    (UDP, 319, 320, "PTP", INFRA),
    (TCP, 179, 179, "BGP", INFRA),
    (UDP, 520, 521, "RIP", INFRA),
    (UDP, 3784, 3785, "BFD", INFRA),
    (TCP, 389, 389, "LDAP", INFRA),
    (TCP, 636, 636, "LDAPS", INFRA),
    (ANY, 88, 88, "Kerberos", INFRA),
    (UDP, 1812, 1813, "RADIUS", INFRA),
    (TCP, 49, 49, "TACACS+", INFRA),
    (TCP, 135, 135, "MS RPC", INFRA),
    (TCP, 631, 631, "IPP printing", INFRA),
    (TCP, 515, 515, "LPD printing", INFRA),
    (TCP, 1883, 1883, "MQTT", IOT),
    (TCP, 8883, 8883, "MQTT over TLS", IOT),
    (UDP, 5683, 5683, "CoAP", IOT),
    (TCP, 8123, 8123, "Home Assistant", IOT),
    (TCP, 554, 554, "RTSP", MEDIA),
    (UDP, 554, 554, "RTSP", MEDIA),
    (TCP, 1935, 1935, "RTMP", MEDIA),
    (TCP, 8554, 8555, "RTSP (go2rtc)", MEDIA),
    (TCP, 32400, 32400, "Plex", MEDIA),
    (TCP, 8096, 8096, "Jellyfin", MEDIA),
    (TCP, 8009, 8009, "Chromecast", MEDIA),
    (ANY, 5060, 5061, "SIP", CHAT),
    (UDP, 3478, 3481, "STUN / TURN", CHAT),
    (TCP, 5222, 5223, "XMPP / push", CHAT),
    (UDP, 8801, 8810, "Zoom", CHAT),
    (TCP, 27015, 27030, "Steam", GAMES),
    (UDP, 27000, 27100, "Steam", GAMES),
    (TCP, 25565, 25565, "Minecraft", GAMES),
    (UDP, 3074, 3074, "Xbox Live", GAMES),
    (UDP, 3658, 3659, "PlayStation", GAMES),
    (ANY, 6881, 6889, "BitTorrent", P2P),
    (ANY, 51413, 51413, "BitTorrent", P2P),
    (UDP, 6771, 6771, "BitTorrent discovery", P2P),
    (TCP, 8384, 8384, "Syncthing GUI", P2P),
    (ANY, 22000, 22000, "Syncthing", P2P),
    (UDP, 21027, 21027, "Syncthing discovery", P2P),
    (TCP, 8291, 8291, "MikroTik Winbox", REMOTE),
    (TCP, 8728, 8729, "RouterOS API", REMOTE),
    (UDP, 20561, 20561, "MikroTik MAC-Telnet", REMOTE),
    (UDP, 5678, 5678, "MikroTik discovery", NET),
    (UDP, 10001, 10001, "Ubiquiti discovery", NET),
    (UDP, 3702, 3702, "WS-Discovery", NET),
    (TCP, 8007, 8007, "Proxmox Backup Server", FILES),
    (TCP, 2375, 2376, "Docker API", REMOTE),
    (TCP, 6443, 6443, "Kubernetes API", INFRA),
    (TCP, 10250, 10250, "Kubelet", INFRA),
    (UDP, 4789, 4789, "VXLAN", INFRA),
    (ANY, 9993, 9993, "ZeroTier", VPN),
    (TCP, 9418, 9418, "Git", FILES),
    (TCP, 5201, 5201, "iperf3", MON),
    (UDP, 10162, 10162, "SNMP traps", MON),
    (UDP, 5514, 5514, "Syslog", MON),
    (UDP, 2057, 2057, "NetFlow", MON),
    (TCP, 1880, 1880, "Node-RED", IOT),
    (TCP, 32469, 32469, "Plex DLNA", MEDIA),
    (UDP, 32410, 32414, "Plex discovery", MEDIA),
    (TCP, 7547, 7547, "TR-069", INFRA),
];

/// The application of a flow: by protocol number for protocols without
/// ports, else by (protocol, service port). `None` when unknown.
pub fn classify(protocol: Option<u8>, port: Option<u16>) -> Option<App> {
    let app = |name, category| Some(App { name, category });
    match protocol {
        Some(1) | Some(58) => return app("ICMP", NET),
        Some(2) => return app("IGMP", NET),
        Some(47) => return app("GRE", VPN),
        Some(50) | Some(51) => return app("IPsec", VPN),
        Some(89) | Some(103) | Some(112) => return app("Routing", INFRA),
        _ => {}
    }
    let (p, port) = (protocol?, port?);
    PORTS
        .iter()
        .find(|(proto, lo, hi, _, _)| {
            (*proto == ANY && (p == TCP || p == UDP) || *proto == p) && (*lo..=*hi).contains(&port)
        })
        .map(|&(_, _, _, name, category)| App { name, category })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_services() {
        let name = |p, port| classify(Some(p), Some(port)).map(|a| a.name);
        assert_eq!(name(6, 443), Some("TLS"));
        assert_eq!(name(17, 443), Some("QUIC"));
        assert_eq!(name(17, 53), Some("DNS"));
        assert_eq!(name(6, 53), Some("DNS"), "DNS over TCP");
        assert_eq!(name(6, 993), Some("IMAPS"));
        assert_eq!(name(17, 51820), Some("WireGuard"));
        assert_eq!(name(17, 27050), Some("Steam"));
        assert_eq!(name(6, 49999), None);
        assert_eq!(name(6, 51413), Some("BitTorrent"));
        assert_eq!(name(17, 6881), Some("BitTorrent"));
        assert_eq!(name(6, 8291), Some("MikroTik Winbox"));
        assert_eq!(
            classify(Some(6), Some(51413)).map(|a| a.category),
            Some("Peer-to-peer")
        );
        assert_eq!(classify(Some(50), None).map(|a| a.name), Some("IPsec"));
        assert_eq!(
            classify(Some(1), None).map(|a| a.category),
            Some("Network services")
        );
        assert_eq!(classify(None, Some(443)), None);
    }

    #[test]
    fn protocol_names() {
        assert_eq!(protocol_name(Some(6)), "TCP");
        assert_eq!(protocol_name(Some(58)), "ICMPv6");
        assert_eq!(protocol_name(Some(200)), "IP 200");
        assert_eq!(protocol_name(Some(0)), "Unknown (0)");
        assert_eq!(protocol_name(None), "Unknown");
    }
}
