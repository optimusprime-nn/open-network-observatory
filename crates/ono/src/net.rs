//! Host networking helpers: target parsing, local subnets, ARP table, ICMP.

use ono_core::inventory::Mac;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

/// IPv6 prefixes at least this long (/112 = 65,536 addresses) are swept
/// address by address; shorter ones (a /64 has 2^64 addresses) only set the
/// scope for addresses learned from neighbor tables, SNMP and multicast.
pub const MIN_SWEEP_PREFIX_V6: u8 = 112;

/// An inclusive range of addresses of one family, as numbers (IPv4 in the
/// low 32 bits).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    pub v6: bool,
    pub first: u128,
    pub last: u128,
    pub prefix: u8,
}

fn ip_num(ip: IpAddr) -> (bool, u128) {
    match ip {
        IpAddr::V4(v4) => (false, u128::from(u32::from(v4))),
        // An IPv4-mapped address is the IPv4 host.
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => (false, u128::from(u32::from(v4))),
            None => (true, u128::from(v6)),
        },
    }
}

fn num_ip(v6: bool, n: u128) -> IpAddr {
    if v6 {
        IpAddr::V6(Ipv6Addr::from(n))
    } else {
        IpAddr::V4(Ipv4Addr::from(n as u32))
    }
}

impl Range {
    pub fn contains(&self, ip: IpAddr) -> bool {
        let (v6, n) = ip_num(ip);
        v6 == self.v6 && (self.first..=self.last).contains(&n)
    }

    /// Whether `other` lies entirely inside this range.
    pub fn covers(&self, other: &Range) -> bool {
        self.v6 == other.v6 && self.first <= other.first && other.last <= self.last
    }

    /// Number of addresses (saturating for a whole IPv6 /0).
    pub fn len(&self) -> u128 {
        (self.last - self.first).saturating_add(1)
    }

    /// Whether a discovery pass probes every address of this range: always
    /// for IPv4, for IPv6 only from /`MIN_SWEEP_PREFIX_V6`.
    pub fn sweepable(&self) -> bool {
        !self.v6 || self.prefix >= MIN_SWEEP_PREFIX_V6
    }
}

/// An IPv4 or IPv6 address or CIDR as the hosts it covers. IPv4 subnets up
/// to /30 leave out the network and broadcast addresses, IPv6 prefixes up
/// to /126 the subnet-router anycast address (the all-zero host).
pub fn parse_target(s: &str) -> Result<Range, String> {
    let mut r = parse_block(s)?;
    let bits = if r.v6 { 128 } else { 32 };
    if r.prefix <= bits - 2 {
        r.first += 1;
        if !r.v6 {
            r.last -= 1;
        }
    }
    Ok(r)
}

/// The whole address block of a CIDR (used for exclusions).
fn parse_block(s: &str) -> Result<Range, String> {
    let s = s.trim();
    let (addr, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s, None),
    };
    let ip: IpAddr = addr
        .parse()
        .map_err(|_| format!("bad IPv4 or IPv6 address in {s}"))?;
    let (v6, n) = match ip {
        IpAddr::V4(v4) => (false, u128::from(u32::from(v4))),
        IpAddr::V6(v6) => (true, u128::from(v6)),
    };
    let bits: u8 = if v6 { 128 } else { 32 };
    let prefix = match prefix {
        Some(p) => p.parse::<u8>().map_err(|_| format!("bad prefix in {s}"))?,
        None => bits,
    };
    if prefix > bits {
        return Err(format!("prefix out of range in {s}"));
    }
    let host_bits = u32::from(bits - prefix);
    let host_mask: u128 = if host_bits == 128 {
        u128::MAX
    } else {
        (1u128 << host_bits) - 1
    };
    let first = n & !host_mask;
    Ok(Range {
        v6,
        first,
        last: first | host_mask,
        prefix,
    })
}

/// Addresses a pass may report: inside an included range and in no
/// excluded block.
#[derive(Debug, Clone, Default)]
pub struct Scope {
    include: Vec<Range>,
    exclude: Vec<Range>,
}

impl Scope {
    /// Unparseable entries are skipped (the config is validated on load).
    pub fn new(targets: &[String], exclude: &[String]) -> Self {
        Self {
            include: targets
                .iter()
                .filter_map(|t| parse_target(t).ok())
                .collect(),
            exclude: exclude.iter().filter_map(|e| parse_block(e).ok()).collect(),
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.include.iter().any(|r| r.contains(ip)) && !self.excludes(ip)
    }

    /// Whether an exclusion covers `ip`.
    pub fn excludes(&self, ip: IpAddr) -> bool {
        self.exclude.iter().any(|r| r.contains(ip))
    }
}

/// Expand targets minus exclusions, refusing more than `max` hosts. IPv6
/// prefixes shorter than /`MIN_SWEEP_PREFIX_V6` are not expanded (they only
/// set the scope; see [`Scope`]).
pub fn expand(targets: &[String], exclude: &[String], max: usize) -> Result<Vec<IpAddr>, String> {
    let excluded: Vec<Range> = exclude
        .iter()
        .map(|e| parse_block(e))
        .collect::<Result<_, _>>()?;
    let ranges: Vec<Range> = targets
        .iter()
        .map(|t| parse_target(t))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(Range::sweepable)
        .collect();
    let total: u128 = ranges.iter().map(Range::len).fold(0, u128::saturating_add);
    if total > max as u128 {
        return Err(format!(
            "{total} addresses requested; the limit is {max} (discovery.max_hosts)"
        ));
    }
    let mut out: Vec<(bool, u128)> = ranges
        .into_iter()
        .flat_map(|r| (r.first..=r.last).map(move |n| (r.v6, n)))
        .filter(|&(v6, n)| {
            !excluded
                .iter()
                .any(|r| r.v6 == v6 && (r.first..=r.last).contains(&n))
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    Ok(out.into_iter().map(|(v6, n)| num_ip(v6, n)).collect())
}

/// Subnets of this host's active, non-loopback interfaces: IPv4 (very large
/// subnets narrowed to the /24 around the host address) and global or
/// unique-local IPv6 prefixes (scope only unless /112 or longer).
pub fn local_subnets() -> Vec<String> {
    let mut out = Vec::new();
    for iface in if_addrs::get_if_addrs().unwrap_or_default() {
        if iface.is_loopback() {
            continue;
        }
        let cidr = match &iface.addr {
            if_addrs::IfAddr::V4(v4) => {
                if v4.ip.is_link_local() {
                    continue;
                }
                let prefix = u32::from(v4.netmask).count_ones().max(24);
                let mask = u32::MAX << (32 - prefix);
                let net = Ipv4Addr::from(u32::from(v4.ip) & mask);
                format!("{net}/{prefix}")
            }
            if_addrs::IfAddr::V6(v6) => {
                if !ipv6_routable(v6.ip) {
                    continue;
                }
                // Some systems report no prefix length: assume a /64.
                let prefix = match u128::from(v6.netmask).count_ones() {
                    0 => 64,
                    p => p,
                };
                let mask = u128::MAX << (128 - prefix);
                let net = Ipv6Addr::from(u128::from(v6.ip) & mask);
                format!("{net}/{prefix}")
            }
        };
        if !out.contains(&cidr) {
            out.push(cidr);
        }
    }
    out
}

/// Global or unique-local: an IPv6 address that names one interface beyond
/// its link (not link-local, multicast, loopback, unspecified or
/// IPv4-mapped).
pub fn ipv6_routable(ip: Ipv6Addr) -> bool {
    let link_local = ip.segments()[0] & 0xffc0 == 0xfe80;
    !link_local
        && !ip.is_multicast()
        && !ip.is_loopback()
        && !ip.is_unspecified()
        && ip.to_ipv4_mapped().is_none()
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
        if let (Some(ip), Some(mac)) = (ip, mac)
            && ipv6_routable(ip)
            && mac.is_unicast()
        {
            out.push((IpAddr::V6(ip), mac));
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Addresses the network map may treat as the way out, best first: this
/// host's IPv4 default gateways, then, when this host forwards packets (ONO
/// on the router or firewall), its own non-loopback addresses. Cached for a
/// minute; the map asks every 15 s per open browser.
pub fn gateway_hints() -> Vec<String> {
    use std::sync::Mutex;
    use std::time::Instant;
    static CACHE: Mutex<Option<(Instant, Vec<String>)>> = Mutex::new(None);
    if let Ok(c) = CACHE.lock()
        && let Some((at, v)) = c.as_ref()
        && at.elapsed() < Duration::from_secs(60)
    {
        return v.clone();
    }
    let mut out: Vec<String> = default_gateways().iter().map(IpAddr::to_string).collect();
    if ip_forwarding() {
        out.extend(
            local_addresses()
                .into_iter()
                .filter(|a| !a.is_loopback())
                .map(|a| a.to_string()),
        );
    }
    if let Ok(mut c) = CACHE.lock() {
        *c = Some((Instant::now(), out.clone()));
    }
    out
}

/// IPv4 default gateways of this host (empty when they cannot be read).
pub fn default_gateways() -> Vec<IpAddr> {
    #[cfg(target_os = "linux")]
    if let Ok(text) = std::fs::read_to_string("/proc/net/route") {
        return parse_proc_route(&text);
    }
    let output = if cfg!(windows) {
        std::process::Command::new("route")
            .args(["print", "-4", "0.0.0.0"])
            .output()
    } else {
        std::process::Command::new("route")
            .args(["-n", "get", "default"])
            .output()
    };
    match output {
        Ok(o) if o.status.success() => {
            let text = String::from_utf8_lossy(&o.stdout);
            if cfg!(windows) {
                parse_route_print(&text)
            } else {
                parse_route_get(&text)
            }
        }
        _ => Vec::new(),
    }
}

/// Whether this host routes IPv4 packets between interfaces.
pub fn ip_forwarding() -> bool {
    if cfg!(target_os = "linux") {
        return std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
            .is_ok_and(|s| s.trim() == "1");
    }
    if cfg!(windows) {
        return false;
    }
    std::process::Command::new("sysctl")
        .args(["-n", "net.inet.ip.forwarding"])
        .output()
        .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "1")
}

/// Linux `/proc/net/route`: gateways of the 0.0.0.0/0 routes (hex,
/// host byte order on little-endian machines).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_route(text: &str) -> Vec<IpAddr> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let (dest, gw, mask) = (f.get(1)?, f.get(2)?, f.get(7)?);
            if *dest != "00000000" || *mask != "00000000" {
                return None;
            }
            let n = u32::from_str_radix(gw, 16).ok()?;
            (n != 0).then(|| IpAddr::V4(Ipv4Addr::from(n.to_le_bytes())))
        })
        .collect()
}

/// BSD/macOS `route -n get default`: the `gateway:` line.
fn parse_route_get(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("gateway:"))
        .filter_map(|g| g.trim().parse().ok())
        .collect()
}

/// Windows `route print -4`: rows `0.0.0.0  0.0.0.0  <gateway>  <interface>  <metric>`.
fn parse_route_print(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 4 || f[0] != "0.0.0.0" || f[1] != "0.0.0.0" {
                return None;
            }
            f[2].parse::<Ipv4Addr>().ok().map(IpAddr::V4)
        })
        .collect()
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
    use std::{
        net::{IpAddr, Ipv6Addr},
        time::Duration,
    };
    use windows_sys::Win32::{
        NetworkManagement::IpHelper::{
            ICMP_ECHO_REPLY, ICMPV6_ECHO_REPLY_LH, IP_OPTION_INFORMATION, IP_TTL_EXPIRED_TRANSIT,
            Icmp6CreateFile, Icmp6SendEcho2, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho,
        },
        Networking::WinSock::{AF_INET6, SOCKADDR_IN6},
    };

    /// ICMPv6 echo through the IP Helper API (no administrator rights).
    fn ping6(ip: Ipv6Addr, timeout: Duration) -> Option<Duration> {
        // SAFETY: plain Win32 calls; both socket addresses and the reply
        // buffer outlive the synchronous call, the reply is read unaligned
        // from a buffer large enough for it, and the handle is closed on
        // every path.
        unsafe {
            let handle = Icmp6CreateFile();
            if handle.is_null() || handle as isize == -1 {
                return None;
            }
            let source = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                ..Default::default()
            };
            let mut dest = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                ..Default::default()
            };
            dest.sin6_addr.u.Byte = ip.octets();
            let payload = *b"ono-discovery-01";
            let mut reply =
                vec![0u8; std::mem::size_of::<ICMPV6_ECHO_REPLY_LH>() + payload.len() + 64];
            let n = Icmp6SendEcho2(
                handle,
                std::ptr::null_mut(),
                None,
                std::ptr::null(),
                &source,
                &dest,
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
            let r = std::ptr::read_unaligned(reply.as_ptr() as *const ICMPV6_ECHO_REPLY_LH);
            (r.Status == 0).then(|| Duration::from_millis(u64::from(r.RoundTripTime)))
        }
    }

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
        let v4 = match ip {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(v6) => return ping6(v6, timeout),
        };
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

    /// ICMPv6 echo on an unprivileged datagram socket. The kernel fills in
    /// the checksum and identifier and strips the IPv6 header.
    fn ping6(ip: IpAddr, timeout: Duration) -> Option<Duration> {
        let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::ICMPV6)).ok()?;
        s.set_read_timeout(Some(timeout)).ok()?;
        let mut pkt = vec![128u8, 0, 0, 0, 0x4f, 0x4e, 0, 1];
        pkt.extend_from_slice(b"ono-discovery-01");
        let start = Instant::now();
        s.send_to(&pkt, &SocketAddr::new(ip, 0).into()).ok()?;
        let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); 1500];
        while start.elapsed() < timeout {
            let (n, from) = s.recv_from(&mut buf).ok()?;
            // SAFETY: recv_from initialized the first n bytes.
            let kind = (n > 0).then(|| unsafe { buf[0].assume_init() });
            if from.as_socket()?.ip() == ip && kind == Some(129) {
                return Some(start.elapsed());
            }
        }
        None
    }
    /// Unprivileged ICMP datagram socket (Linux with ping_group_range,
    /// macOS). Not available on FreeBSD without privileges.
    pub fn ping(ip: IpAddr, timeout: Duration) -> Option<Duration> {
        if ip.is_ipv6() {
            return ping6(ip, timeout);
        }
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
    fn default_gateway_parsers() {
        let proc = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                    eth0\t00000000\t0102A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
                    eth0\t0002A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n";
        assert_eq!(parse_proc_route(proc), vec![IpAddr::from([192, 168, 2, 1])]);
        let bsd = "   route to: default\ndestination: default\n       mask: default\n    gateway: 203.0.113.1\n  interface: vtnet1\n";
        assert_eq!(parse_route_get(bsd), vec![IpAddr::from([203, 0, 113, 1])]);
        let win = "IPv4 Route Table\n===\nActive Routes:\nNetwork Destination        Netmask          Gateway       Interface  Metric\n          0.0.0.0          0.0.0.0    192.168.2.254      192.168.2.2     25\n        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331\n";
        assert_eq!(
            parse_route_print(win),
            vec![IpAddr::from([192, 168, 2, 254])]
        );
        assert!(parse_route_print("0.0.0.0 0.0.0.0 On-link 10.0.0.1 5").is_empty());
    }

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

    #[test]
    fn ipv6_ping_of_loopback() {
        let r = ping(IpAddr::V6(Ipv6Addr::LOCALHOST), Duration::from_millis(1000));
        // The IP Helper API needs no privileges; elsewhere an unprivileged
        // ICMPv6 socket may not be allowed.
        if cfg!(windows) {
            assert!(r.is_some(), "no ICMPv6 echo reply from ::1");
        }
    }

    #[test]
    fn ipv6_targets_and_scope() {
        let r = parse_target("2001:db8::/126").unwrap();
        assert!(r.v6 && r.sweepable());
        // The subnet-router anycast address is left out.
        let hosts = expand(&["2001:db8::/126".into()], &[], 10).unwrap();
        assert_eq!(
            hosts,
            ["2001:db8::1", "2001:db8::2", "2001:db8::3"].map(|s| s.parse::<IpAddr>().unwrap())
        );
        assert_eq!(expand(&["2001:db8::5".into()], &[], 1).unwrap().len(), 1);
        // A /112 is swept (within max_hosts), a /64 only sets the scope.
        assert_eq!(
            expand(&["fd00::/112".into()], &["fd00::/113".into()], 70_000)
                .unwrap()
                .len(),
            32_768
        );
        assert!(expand(&["fd00::/112".into()], &[], 1000).is_err());
        assert!(!parse_target("2001:db8::/64").unwrap().sweepable());
        assert!(
            expand(&["2001:db8::/64".into(), "10.0.0.0/30".into()], &[], 10)
                .unwrap()
                .iter()
                .all(IpAddr::is_ipv4)
        );
        let scope = Scope::new(
            &["10.0.0.0/24".into(), "2001:db8:1::/64".into()],
            &["2001:db8:1::99".into()],
        );
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(scope.contains(ip("2001:db8:1::5")));
        assert!(scope.contains(ip("10.0.0.7")));
        assert!(scope.contains(ip("::ffff:10.0.0.7")));
        assert!(!scope.contains(ip("2001:db8:2::5")));
        assert!(!scope.contains(ip("2001:db8:1::99")));
        assert!(scope.excludes(ip("2001:db8:1::99")));
        assert!(!scope.contains(ip("10.0.1.1")));
        // Covering, as the run-now API checks it.
        let net = parse_target("2001:db8:1::/64").unwrap();
        assert!(net.covers(&parse_target("2001:db8:1::/120").unwrap()));
        assert!(!net.covers(&parse_target("2001:db8::/48").unwrap()));
        assert!(!net.covers(&parse_target("10.0.0.1").unwrap()));
        assert!(parse_target("2001:db8::/129").is_err());
        assert!(parse_target("2001:db8::zz").is_err());
        assert!(ipv6_routable("fd00::1".parse().unwrap()));
        assert!(!ipv6_routable("fe80::1".parse().unwrap()));
        assert!(!ipv6_routable("::ffff:10.0.0.1".parse().unwrap()));
    }
}
