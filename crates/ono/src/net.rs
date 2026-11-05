//! Host networking helpers: target parsing, local subnets, ARP table, ICMP.

use ono_core::inventory::Mac;
use std::{
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};

/// An IPv4 address or CIDR as an inclusive (first, last) range of u32.
pub fn parse_target(s: &str) -> Result<(u32, u32), String> {
    let (first, last, prefix) = parse_block(s)?;
    // Skip network and broadcast addresses for ordinary subnets.
    if prefix <= 30 {
        Ok((first + 1, last - 1))
    } else {
        Ok((first, last))
    }
}

/// The whole address block of a CIDR (used for exclusions).
fn parse_block(s: &str) -> Result<(u32, u32, u32), String> {
    let s = s.trim();
    let (addr, prefix) = match s.split_once('/') {
        Some((a, p)) => (
            a,
            p.parse::<u32>().map_err(|_| format!("bad prefix in {s}"))?,
        ),
        None => (s, 32),
    };
    let ip: Ipv4Addr = addr
        .parse()
        .map_err(|_| format!("bad IPv4 address in {s}"))?;
    if prefix > 32 {
        return Err(format!("prefix out of range in {s}"));
    }
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    let network = u32::from(ip) & mask;
    Ok((network, network | !mask, prefix))
}

/// Expand targets minus exclusions, refusing more than `max` hosts.
pub fn expand(targets: &[String], exclude: &[String], max: usize) -> Result<Vec<IpAddr>, String> {
    let excluded: Vec<(u32, u32)> = exclude
        .iter()
        .map(|e| parse_block(e).map(|(a, b, _)| (a, b)))
        .collect::<Result<_, _>>()?;
    let mut total: u64 = 0;
    let ranges: Vec<(u32, u32)> = targets
        .iter()
        .map(|t| parse_target(t))
        .collect::<Result<_, _>>()?;
    for &(a, b) in &ranges {
        total += u64::from(b - a) + 1;
    }
    if total > max as u64 {
        return Err(format!(
            "{total} addresses requested; the limit is {max} (discovery.max_hosts)"
        ));
    }
    let mut out: Vec<u32> = ranges
        .into_iter()
        .flat_map(|(a, b)| a..=b)
        .filter(|ip| !excluded.iter().any(|&(a, b)| (a..=b).contains(ip)))
        .collect();
    out.sort_unstable();
    out.dedup();
    Ok(out
        .into_iter()
        .map(|i| IpAddr::V4(Ipv4Addr::from(i)))
        .collect())
}

/// IPv4 subnets of this host's active, non-loopback interfaces. Very large
/// subnets are narrowed to the /24 around the host address.
pub fn local_subnets() -> Vec<String> {
    let mut out = Vec::new();
    for iface in if_addrs::get_if_addrs().unwrap_or_default() {
        if iface.is_loopback() {
            continue;
        }
        if let if_addrs::IfAddr::V4(v4) = &iface.addr {
            if v4.ip.is_link_local() {
                continue;
            }
            let prefix = u32::from(v4.netmask).count_ones().max(24);
            let mask = u32::MAX << (32 - prefix);
            let net = Ipv4Addr::from(u32::from(v4.ip) & mask);
            let cidr = format!("{net}/{prefix}");
            if !out.contains(&cidr) {
                out.push(cidr);
            }
        }
    }
    out
}

/// This host's own addresses (excluded from "remote device" logic).
pub fn local_addresses() -> Vec<IpAddr> {
    if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .map(|i| i.ip())
        .collect()
}

/// Read the OS neighbor cache: (IP, MAC) pairs.
pub fn arp_table() -> Vec<(IpAddr, Mac)> {
    #[cfg(target_os = "linux")]
    if let Ok(text) = std::fs::read_to_string("/proc/net/arp") {
        return parse_proc_arp(&text);
    }
    let output = std::process::Command::new("arp").arg("-a").output();
    match output {
        Ok(o) if o.status.success() => parse_arp_a(&String::from_utf8_lossy(&o.stdout)),
        _ => Vec::new(),
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_arp(text: &str) -> Vec<(IpAddr, Mac)> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let ip = f.next()?.parse().ok()?;
            let mac: Mac = f.nth(2)?.parse().ok()?;
            mac.is_unicast().then_some((ip, mac))
        })
        .collect()
}

/// Parses Windows (`10.0.0.1   aa-bb-..   dynamic`) and BSD/macOS
/// (`? (10.0.0.1) at aa:bb:.. on em0`) `arp -a` output.
pub fn parse_arp_a(text: &str) -> Vec<(IpAddr, Mac)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let ip = tokens.iter().find_map(|t| {
            t.trim_matches(|c| c == '(' || c == ')')
                .parse::<Ipv4Addr>()
                .ok()
        });
        let mac = tokens.iter().find_map(|t| t.parse::<Mac>().ok());
        if let (Some(ip), Some(mac)) = (ip, mac)
            && mac.is_unicast()
            && !ip.is_multicast()
            && ip != Ipv4Addr::BROADCAST
        {
            out.push((IpAddr::V4(ip), mac));
        }
    }
    out
}

/// IPv6 neighbor cache: (address, MAC) for global and unique-local
/// addresses (link-local and multicast entries are skipped).
pub fn ipv6_neighbors() -> Vec<(IpAddr, Mac)> {
    let (program, args): (&str, &[&str]) = if cfg!(windows) {
        ("netsh", &["interface", "ipv6", "show", "neighbors"])
    } else if cfg!(target_os = "linux") {
        ("ip", &["-6", "neigh", "show"])
    } else {
        ("ndp", &["-an"])
    };
    match std::process::Command::new(program).args(args).output() {
        Ok(o) if o.status.success() => parse_ipv6_neighbors(&String::from_utf8_lossy(&o.stdout)),
        _ => Vec::new(),
    }
}

/// Parses netsh, `ip -6 neigh` and `ndp -an` output: any line with an IPv6
/// address (zone suffix allowed) and a MAC address.
pub fn parse_ipv6_neighbors(text: &str) -> Vec<(IpAddr, Mac)> {
    let mut out = Vec::new();
    for line in text.lines() {
        if line.contains("INCOMPLETE") || line.contains("FAILED") || line.contains("Unreachable") {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let ip = tokens
            .iter()
            .find_map(|t| t.split('%').next()?.parse::<std::net::Ipv6Addr>().ok());
        let mac = tokens.iter().find_map(|t| t.parse::<Mac>().ok());
        if let (Some(ip), Some(mac)) = (ip, mac) {
            let seg = ip.segments()[0];
            let link_local = seg & 0xffc0 == 0xfe80;
            if !link_local
                && !ip.is_multicast()
                && !ip.is_loopback()
                && !ip.is_unspecified()
                && mac.is_unicast()
            {
                out.push((IpAddr::V6(ip), mac));
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

pub fn reverse_dns(ip: IpAddr) -> Option<String> {
    let name = dns_lookup::lookup_addr(&ip).ok()?;
    (name != ip.to_string()).then_some(name)
}

/// One ICMP echo. `None` means no reply *or* ICMP unavailable here.
pub fn ping(ip: IpAddr, timeout: Duration) -> Option<Duration> {
    imp::ping(ip, timeout)
}

/// One traceroute hop: who answered an echo sent with `ttl`, and whether it
/// was the destination. `None` = no answer (or ICMP unavailable).
pub fn icmp_hop(ip: IpAddr, ttl: u8, timeout: Duration) -> Option<(IpAddr, Duration, bool)> {
    imp::hop(ip, ttl, timeout)
}

/// Whether ICMP probing works without extra privileges on this host.
pub fn icmp_available() -> bool {
    imp::available()
}

#[cfg(windows)]
mod imp {
    use std::{net::IpAddr, time::Duration};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ICMP_ECHO_REPLY, IP_OPTION_INFORMATION, IP_TTL_EXPIRED_TRANSIT, IcmpCloseHandle,
        IcmpCreateFile, IcmpSendEcho,
    };

    pub fn hop(ip: IpAddr, ttl: u8, timeout: Duration) -> Option<(IpAddr, Duration, bool)> {
        let IpAddr::V4(v4) = ip else { return None };
        // SAFETY: as in `ping`; the options struct outlives the call.
        unsafe {
            let handle = IcmpCreateFile();
            if handle.is_null() || handle as isize == -1 {
                return None;
            }
            let payload = *b"ono-traceroute-1";
            let options = IP_OPTION_INFORMATION {
                Ttl: ttl.max(1),
                Tos: 0,
                Flags: 0,
                OptionsSize: 0,
                OptionsData: std::ptr::null_mut(),
            };
            let mut reply = vec![0u8; std::mem::size_of::<ICMP_ECHO_REPLY>() + payload.len() + 64];
            let n = IcmpSendEcho(
                handle,
                u32::from_ne_bytes(v4.octets()),
                payload.as_ptr().cast(),
                payload.len() as u16,
                &options,
                reply.as_mut_ptr().cast(),
                reply.len() as u32,
                timeout.as_millis().clamp(1, u32::MAX as u128) as u32,
            );
            IcmpCloseHandle(handle);
            if n == 0 {
                return None;
            }
            let r = &*(reply.as_ptr() as *const ICMP_ECHO_REPLY);
            let from = IpAddr::V4(std::net::Ipv4Addr::from(r.Address.to_ne_bytes()));
            let rtt = Duration::from_millis(u64::from(r.RoundTripTime));
            match r.Status {
                0 => Some((from, rtt, true)),
                IP_TTL_EXPIRED_TRANSIT => Some((from, rtt, false)),
                _ => None,
            }
        }
    }

    pub fn available() -> bool {
        true
    }

    pub fn ping(ip: IpAddr, timeout: Duration) -> Option<Duration> {
        let IpAddr::V4(v4) = ip else { return None };
        // SAFETY: plain Win32 calls with a correctly sized reply buffer; the
        // handle is closed on every path.
        unsafe {
            let handle = IcmpCreateFile();
            if handle.is_null() || handle as isize == -1 {
                return None;
            }
            let payload = *b"ono-discovery-01";
            let mut reply = vec![0u8; std::mem::size_of::<ICMP_ECHO_REPLY>() + payload.len() + 8];
            let n = IcmpSendEcho(
                handle,
                u32::from_ne_bytes(v4.octets()),
                payload.as_ptr().cast(),
                payload.len() as u16,
                std::ptr::null(),
                reply.as_mut_ptr().cast(),
                reply.len() as u32,
                timeout.as_millis().clamp(1, u32::MAX as u128) as u32,
            );
            IcmpCloseHandle(handle);
            if n == 0 {
                return None;
            }
            let r = &*(reply.as_ptr() as *const ICMP_ECHO_REPLY);
            (r.Status == 0).then(|| Duration::from_millis(u64::from(r.RoundTripTime)))
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::{
        net::{IpAddr, SocketAddr},
        time::{Duration, Instant},
    };

    fn socket() -> Option<Socket> {
        Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4)).ok()
    }

    pub fn available() -> bool {
        socket().is_some()
    }

    /// TTL-limited probes need raw sockets here; tools fall back to the
    /// system traceroute instead.
    pub fn hop(_ip: IpAddr, _ttl: u8, _timeout: Duration) -> Option<(IpAddr, Duration, bool)> {
        None
    }

    fn checksum(b: &[u8]) -> u16 {
        let mut sum = 0u32;
        for c in b.chunks(2) {
            sum += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
        }
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// Unprivileged ICMP datagram socket (Linux with ping_group_range,
    /// macOS). Not available on FreeBSD without privileges.
    pub fn ping(ip: IpAddr, timeout: Duration) -> Option<Duration> {
        let IpAddr::V4(_) = ip else { return None };
        let s = socket()?;
        s.set_read_timeout(Some(timeout)).ok()?;
        let mut pkt = vec![8u8, 0, 0, 0, 0x4f, 0x4e, 0, 1];
        pkt.extend_from_slice(b"ono-discovery-01");
        let c = checksum(&pkt);
        pkt[2..4].copy_from_slice(&c.to_be_bytes());
        let start = Instant::now();
        s.send_to(&pkt, &SocketAddr::new(ip, 0).into()).ok()?;
        let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); 1500];
        while start.elapsed() < timeout {
            let (n, from) = s.recv_from(&mut buf).ok()?;
            let from = from.as_socket()?.ip();
            // SAFETY: recv_from initialized the first n bytes.
            let data: Vec<u8> = buf[..n]
                .iter()
                .map(|b| unsafe { b.assume_init() })
                .collect();
            // Some kernels include the IP header on datagram ICMP sockets.
            let icmp = if data.first().is_some_and(|b| b >> 4 == 4) {
                &data[usize::from(data[0] & 0x0f) * 4..]
            } else {
                &data[..]
            };
            if from == ip && icmp.first() == Some(&0) {
                return Some(start.elapsed());
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets() {
        assert_eq!(expand(&["10.0.0.0/30".into()], &[], 10).unwrap().len(), 2);
        assert_eq!(
            expand(&["10.0.0.5".into()], &[], 10).unwrap(),
            vec![IpAddr::from([10, 0, 0, 5])]
        );
        let hosts = expand(&["10.0.0.0/24".into()], &["10.0.0.0/25".into()], 300).unwrap();
        assert_eq!(hosts.len(), 127);
        assert_eq!(hosts[0], IpAddr::from([10, 0, 0, 128]));
        assert!(expand(&["10.0.0.0/16".into()], &[], 4096).is_err());
        assert!(parse_target("10.0.0.0/33").is_err());
        assert!(parse_target("nope").is_err());
    }

    #[test]
    fn arp_parsing() {
        let win = "Interface: 192.168.1.10 --- 0x7\n  Internet Address      Physical Address      Type\n  192.168.1.1           a4-2b-b0-11-22-33     dynamic\n  192.168.1.255         ff-ff-ff-ff-ff-ff     static\n  224.0.0.22            01-00-5e-00-00-16     static\n";
        let got = parse_arp_a(win);
        assert_eq!(
            got,
            vec![(
                IpAddr::from([192, 168, 1, 1]),
                "a4:2b:b0:11:22:33".parse().unwrap()
            )]
        );
        let bsd = "? (10.0.0.1) at 00:0d:b9:aa:bb:cc on igb0 expires in 1170 seconds [ethernet]\n? (10.0.0.9) at (incomplete) on igb0 expired [ethernet]\n";
        assert_eq!(parse_arp_a(bsd).len(), 1);
        let proc = "IP address       HW type     Flags       HW address            Mask     Device\n10.0.0.1         0x1         0x2         00:0d:b9:aa:bb:cc     *        eth0\n";
        assert_eq!(parse_proc_arp(proc).len(), 1);
    }

    #[test]
    fn ipv6_neighbor_parsing() {
        let netsh = "Interface 7: Ethernet

Internet Address                              Physical Address   Type
--------------------------------------------  -----------------  -----------
2001:db8::10                                  a4-2b-b0-11-22-33  Reachable
fe80::1                                       a4-2b-b0-11-22-34  Stale
ff02::1                                       33-33-00-00-00-01  Permanent
";
        let got = parse_ipv6_neighbors(netsh);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0.to_string(), "2001:db8::10");
        let linux = "2001:db8::20 dev eth0 lladdr 00:11:22:33:44:55 REACHABLE
fd00::5 dev eth0  INCOMPLETE
fd00::6 dev eth0 lladdr 00:11:22:33:44:66 STALE
";
        assert_eq!(parse_ipv6_neighbors(linux).len(), 2);
        let bsd = "Neighbor                             Linklayer Address  Netif Expire    S Flags
2001:db8::30                         00:0d:b9:aa:bb:cc     igb0 23h59m58s S R
fe80::1%igb0                         00:0d:b9:aa:bb:cc     igb0 permanent R
";
        assert_eq!(parse_ipv6_neighbors(bsd).len(), 1);
    }

    #[test]
    fn ping_loopback_does_not_panic() {
        let _ = ping(IpAddr::from([127, 0, 0, 1]), Duration::from_millis(500));
    }
}
