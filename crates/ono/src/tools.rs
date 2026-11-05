//! Interactive diagnostics: ping, traceroute, Wake-on-LAN, deep port scan.

use crate::net;
use ono_core::inventory::Mac;
use serde::Serialize;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PingResult {
    pub method: &'static str,
    /// Round-trip time per attempt in ms; `None` = no answer.
    pub replies: Vec<Option<f64>>,
}

pub fn ping(ip: IpAddr, count: u32, ports: &[u16]) -> PingResult {
    let count = count.clamp(1, 10);
    let timeout = Duration::from_millis(1000);
    if net::icmp_available() {
        let replies = (0..count)
            .map(|_| net::ping(ip, timeout).map(|d| d.as_secs_f64() * 1000.0))
            .collect();
        return PingResult {
            method: "icmp",
            replies,
        };
    }
    let port = ports.first().copied().unwrap_or(443);
    let replies = (0..count)
        .map(|_| {
            let start = Instant::now();
            match TcpStream::connect_timeout(&SocketAddr::new(ip, port), timeout) {
                Ok(_) => Some(start.elapsed().as_secs_f64() * 1000.0),
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    Some(start.elapsed().as_secs_f64() * 1000.0)
                }
                Err(_) => None,
            }
        })
        .collect();
    PingResult {
        method: "tcp",
        replies,
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Hop {
    pub ttl: u8,
    pub address: Option<String>,
    pub rtt_ms: Option<f64>,
}

/// Trace the route to `ip` (at most 30 hops).
pub fn traceroute(ip: IpAddr) -> Result<Vec<Hop>, String> {
    let timeout = Duration::from_millis(1000);
    if cfg!(windows) {
        let mut hops = Vec::new();
        let mut silent = 0;
        for ttl in 1..=30u8 {
            match net::icmp_hop(ip, ttl, timeout) {
                Some((from, rtt, reached)) => {
                    silent = 0;
                    hops.push(Hop {
                        ttl,
                        address: Some(from.to_string()),
                        rtt_ms: Some(rtt.as_secs_f64() * 1000.0),
                    });
                    if reached {
                        break;
                    }
                }
                None => {
                    hops.push(Hop {
                        ttl,
                        address: None,
                        rtt_ms: None,
                    });
                    silent += 1;
                    if silent >= 5 {
                        break;
                    }
                }
            }
        }
        return Ok(hops);
    }
    // The address is a parsed IpAddr, passed as one argument: no shell.
    let out = std::process::Command::new("traceroute")
        .args(["-n", "-q", "1", "-w", "1", "-m", "30", &ip.to_string()])
        .output()
        .map_err(|e| format!("traceroute not available: {e}"))?;
    Ok(parse_traceroute(&String::from_utf8_lossy(&out.stdout)))
}

/// Parse `traceroute -n -q 1` output lines like ` 3  10.0.0.1  1.234 ms` or ` 4  *`.
pub fn parse_traceroute(text: &str) -> Vec<Hop> {
    text.lines()
        .filter_map(|l| {
            let mut t = l.split_whitespace();
            let ttl: u8 = t.next()?.parse().ok()?;
            let addr = t.next()?;
            if addr == "*" {
                return Some(Hop {
                    ttl,
                    address: None,
                    rtt_ms: None,
                });
            }
            let address = addr.parse::<IpAddr>().ok()?.to_string();
            let rtt_ms = t.next().and_then(|v| v.parse().ok());
            Some(Hop {
                ttl,
                address: Some(address),
                rtt_ms,
            })
        })
        .take(30)
        .collect()
}

/// Wake-on-LAN magic packet (6×0xff + 16×MAC) to UDP 9 on the limited
/// broadcast and every local IPv4 subnet's broadcast address.
pub fn wake(mac: Mac) -> Result<usize, String> {
    let mut packet = vec![0xffu8; 6];
    for _ in 0..16 {
        packet.extend_from_slice(&mac.0);
    }
    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    socket.set_broadcast(true).map_err(|e| e.to_string())?;
    let mut targets = vec![Ipv4Addr::BROADCAST];
    for iface in if_addrs::get_if_addrs().unwrap_or_default() {
        if let if_addrs::IfAddr::V4(v4) = iface.addr
            && !v4.ip.is_loopback()
            && let Some(b) = v4.broadcast
        {
            targets.push(b);
        }
    }
    targets.sort();
    targets.dedup();
    let mut sent = 0;
    for t in &targets {
        if socket.send_to(&packet, (*t, 9)).is_ok() {
            sent += 1;
        }
    }
    if sent == 0 {
        return Err("no interface accepted the broadcast".into());
    }
    Ok(sent)
}

/// Common service ports beyond discovery's short list.
pub const TOP_PORTS: &[u16] = &[
    20, 21, 22, 23, 25, 53, 69, 80, 81, 88, 110, 111, 119, 123, 135, 137, 139, 143, 161, 179, 389,
    427, 443, 445, 465, 500, 514, 515, 548, 554, 587, 623, 631, 636, 873, 902, 993, 995, 1080,
    1194, 1433, 1521, 1723, 1883, 1900, 2000, 2049, 2082, 2083, 2222, 2375, 2376, 3000, 3128, 3260,
    3306, 3389, 3478, 3689, 4443, 4444, 5000, 5001, 5060, 5222, 5353, 5432, 5555, 5601, 5672, 5900,
    5985, 5986, 6379, 6443, 7000, 7443, 8000, 8006, 8008, 8009, 8080, 8081, 8086, 8088, 8123, 8291,
    8443, 8444, 8554, 8728, 8880, 8883, 8888, 9000, 9090, 9091, 9100, 9200, 9443, 10000, 10443,
    11211, 27017, 32400, 49152, 51820, 62078,
];

/// TCP-connect scan of one host. `range` is "top" or "1-1024" style.
pub fn deep_scan(ip: IpAddr, range: &str) -> Result<Vec<u16>, String> {
    let ports: Vec<u16> = if range == "top" {
        TOP_PORTS.to_vec()
    } else {
        let (a, b) = range
            .split_once('-')
            .ok_or("range must be \"top\" or \"first-last\"")?;
        let (a, b): (u16, u16) = (
            a.trim().parse().map_err(|_| "bad port")?,
            b.trim().parse().map_err(|_| "bad port")?,
        );
        if a == 0 || b < a {
            return Err("bad port range".into());
        }
        (a..=b).collect()
    };
    let timeout = Duration::from_millis(400);
    let next = AtomicUsize::new(0);
    let open = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..256.min(ports.len()) {
            s.spawn(|| {
                while let Some(&p) = ports.get(next.fetch_add(1, Ordering::Relaxed)) {
                    if TcpStream::connect_timeout(&SocketAddr::new(ip, p), timeout).is_ok()
                        && let Ok(mut o) = open.lock()
                    {
                        o.push(p);
                    }
                }
            });
        }
    });
    let mut open = open.into_inner().unwrap_or_default();
    open.sort_unstable();
    Ok(open)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn traceroute_output_parsing() {
        let text = "traceroute to 8.8.8.8 (8.8.8.8), 30 hops max, 60 byte packets\n 1  192.168.1.1  0.512 ms\n 2  *\n 3  10.10.0.1  9.8 ms\n";
        let hops = parse_traceroute(text);
        assert_eq!(hops.len(), 3);
        assert_eq!(hops[0].address.as_deref(), Some("192.168.1.1"));
        assert_eq!(hops[1].address, None);
        assert_eq!(hops[2].rtt_ms, Some(9.8));
    }

    #[test]
    fn deep_scan_finds_loopback_listener() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let p = l.local_addr().unwrap().port();
        let open = deep_scan("127.0.0.1".parse().unwrap(), &format!("{p}-{p}")).unwrap();
        assert_eq!(open, vec![p]);
        assert!(deep_scan("127.0.0.1".parse().unwrap(), "5-1").is_err());
        assert!(deep_scan("127.0.0.1".parse().unwrap(), "x").is_err());
    }

    #[test]
    fn ping_loopback_answers() {
        let r = ping("127.0.0.1".parse().unwrap(), 2, &[]);
        assert_eq!(r.replies.len(), 2);
    }
}
