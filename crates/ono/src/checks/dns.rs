//! DNS check: resolve a name with the system resolver, or ask one server
//! directly over UDP (A or AAAA). The response parser uses checked offsets
//! and follows at most a bounded number of compression pointers.

use super::{Options, result};
use ono_store::ServiceResult;
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket},
    time::{Duration, Instant},
};

pub fn server_addr(s: &str) -> Result<SocketAddr, String> {
    let s = s.trim();
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 53));
    }
    s.parse::<SocketAddr>()
        .map_err(|_| format!("server: an IP address, optionally with :port ({s})"))
}

pub fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(18 + name.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // RD, 1 question
    for label in name.trim_end_matches('.').split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes()); // IN
    q
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]))
}

/// Offset just past the (possibly compressed) name starting at `i`.
fn skip_name(b: &[u8], mut i: usize) -> Option<usize> {
    for _ in 0..128 {
        let len = *b.get(i)? as usize;
        match len {
            0 => return Some(i + 1),
            l if l & 0xc0 == 0xc0 => {
                b.get(i + 1)?;
                return Some(i + 2);
            }
            l if l & 0xc0 != 0 => return None,
            l => i = i.checked_add(1 + l)?,
        }
    }
    None
}

#[cfg(test)]
pub fn skip_name_for_test(b: &[u8], i: usize) -> Option<usize> {
    skip_name(b, i)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    Addresses(Vec<IpAddr>),
    /// RCODE other than NOERROR (3 = NXDOMAIN).
    Error(u8),
}

/// Parse a response to query `id`; `None` when it is not a valid answer.
pub fn parse(b: &[u8], id: u16, qtype: u16) -> Option<Answer> {
    if u16_at(b, 0)? != id || b.get(2)? & 0x80 == 0 {
        return None;
    }
    let rcode = b.get(3)? & 0x0f;
    if rcode != 0 {
        return Some(Answer::Error(rcode));
    }
    let qd = u16_at(b, 4)?;
    let an = u16_at(b, 6)?;
    let mut i = 12;
    for _ in 0..qd {
        i = skip_name(b, i)?.checked_add(4)?;
    }
    let mut out = Vec::new();
    for _ in 0..an.min(64) {
        i = skip_name(b, i)?;
        let t = u16_at(b, i)?;
        let len = u16_at(b, i + 8)? as usize;
        let data = b.get(i + 10..i.checked_add(10 + len)?)?;
        match (t, len) {
            (1, 4) if qtype == 1 => out.push(IpAddr::V4(Ipv4Addr::new(
                data[0], data[1], data[2], data[3],
            ))),
            (28, 16) if qtype == 28 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(data);
                out.push(IpAddr::V6(Ipv6Addr::from(a)));
            }
            _ => {}
        }
        i += 10 + len;
    }
    Some(Answer::Addresses(out))
}

fn ask(server: SocketAddr, name: &str, qtype: u16, timeout: Duration) -> Result<Answer, String> {
    let bind: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0".parse().unwrap_or_else(|_| unreachable!())
    } else {
        "[::]:0".parse().unwrap_or_else(|_| unreachable!())
    };
    let sock = UdpSocket::bind(bind).map_err(|e| e.to_string())?;
    sock.connect(server).map_err(|e| e.to_string())?;
    let mut idb = [0u8; 2];
    getrandom::fill(&mut idb).map_err(|e| e.to_string())?;
    let id = u16::from_be_bytes(idb);
    let started = Instant::now();
    // Two tries, half the time each (UDP can be lost).
    for _ in 0..2 {
        sock.send(&query(id, name, qtype))
            .map_err(|e| e.to_string())?;
        let until = started + timeout;
        let mut buf = [0u8; 1500];
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            let _ =
                sock.set_read_timeout(Some(left.min(timeout / 2).max(Duration::from_millis(20))));
            match sock.recv(&mut buf) {
                Ok(n) => {
                    if let Some(a) = parse(&buf[..n], id, qtype) {
                        return Ok(a);
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    break;
                }
                Err(e) => return Err(super::net_error(&e)),
            }
        }
        if started.elapsed() >= timeout {
            break;
        }
    }
    Err(format!("no answer from {server}"))
}

pub fn check(name: &str, o: &Options, timeout: Duration) -> ServiceResult {
    let qtype = if o.record == "AAAA" { 28 } else { 1 };
    let started = Instant::now();
    let found: Result<Vec<IpAddr>, String> = if o.server.is_empty() {
        (name, 0)
            .to_socket_addrs()
            .map(|it| {
                it.map(|a| a.ip())
                    .filter(|ip| ip.is_ipv6() == (qtype == 28))
                    .collect()
            })
            .map_err(|e| format!("cannot resolve: {e}"))
    } else {
        match server_addr(&o.server).and_then(|s| ask(s, name, qtype, timeout)) {
            Ok(Answer::Addresses(a)) => Ok(a),
            Ok(Answer::Error(3)) => Err("no such name (NXDOMAIN)".into()),
            Ok(Answer::Error(2)) => Err("server failure (SERVFAIL)".into()),
            Ok(Answer::Error(5)) => Err("refused by the server".into()),
            Ok(Answer::Error(c)) => Err(format!("error code {c}")),
            Err(e) => Err(e),
        }
    };
    let ms = started.elapsed().as_millis() as u64;
    match found {
        Err(e) => result(false, None, e),
        Ok(a) if a.is_empty() => result(false, Some(ms), format!("no {} records", o.record)),
        Ok(mut a) => {
            a.sort();
            a.dedup();
            let list = a
                .iter()
                .take(4)
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            let wanted: Vec<IpAddr> = o.expect.iter().filter_map(|e| e.parse().ok()).collect();
            if !wanted.is_empty() && !a.iter().any(|x| wanted.contains(x)) {
                result(false, Some(ms), format!("unexpected answer {list}"))
            } else {
                result(true, Some(ms), list)
            }
        }
    }
}
