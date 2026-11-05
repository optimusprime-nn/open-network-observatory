//! NetBIOS node status query (RFC 1002 4.2.17 request / 4.2.18 response)
//! over UDP 137. Answered by Windows hosts with NetBIOS over TCP/IP enabled
//! and by Samba's `nmbd`.

use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use ono_core::inventory::Mac;

use crate::{
    dns::Reader,
    net::{Deadline, recv_until, transient, txid, udp_for},
};

pub const NETBIOS_NS_PORT: u16 = 137;
/// NBSTAT question/record type (RFC 1002 4.2.1.3).
const TYPE_NBSTAT: u16 = 0x0021;
const CLASS_IN: u16 = 0x0001;
/// Group-name bit in NAME_FLAGS (RFC 1002 4.2.18).
const GROUP_BIT: u16 = 0x8000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetbiosName {
    /// The 15-character name with trailing spaces removed.
    pub name: String,
    /// The 16th byte (service suffix): 0x00 workstation, 0x20 file server,
    /// 0x1C domain controllers (group), 0x1B domain master browser, ...
    pub suffix: u8,
    pub group: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetbiosInfo {
    /// First unique name with suffix 0x00 (or 0x20).
    pub computer_name: Option<String>,
    /// First group name with suffix 0x00 (or 0x1E): workgroup or domain.
    pub workgroup: Option<String>,
    /// Unit ID from the statistics block. `None` when absent or all zero
    /// (Samba reports zeros).
    pub mac: Option<Mac>,
    /// True when the statistics block was present but the unit ID was all
    /// zeros, as Samba's nmbd reports (Windows reports the adapter MAC).
    pub zero_unit_id: bool,
    pub names: Vec<NetbiosName>,
}

impl NetbiosInfo {
    pub fn has(&self, suffix: u8, group: bool) -> bool {
        self.names
            .iter()
            .any(|n| n.suffix == suffix && n.group == group)
    }
}

/// RFC 1002 4.2.17 NODE STATUS REQUEST for the wildcard name `*`.
///
/// Header: ID, flags 0 (opcode QUERY, no RD/B), QDCOUNT 1. Question name:
/// `*` padded with NULs to 16 bytes, first-level encoded (RFC 1001 14.1: each
/// nibble + 'A') to 32 bytes `CKAAAA...`, one label; QTYPE NBSTAT, QCLASS IN.
pub fn encode_request(id: u16) -> [u8; 50] {
    let mut b = [0u8; 50];
    b[0..2].copy_from_slice(&id.to_be_bytes());
    b[5] = 1; // QDCOUNT
    b[12] = 0x20;
    let mut raw = [0u8; 16];
    raw[0] = b'*';
    for (i, byte) in raw.iter().enumerate() {
        b[13 + 2 * i] = b'A' + (byte >> 4);
        b[14 + 2 * i] = b'A' + (byte & 0x0f);
    }
    b[45] = 0; // root label
    b[46..48].copy_from_slice(&TYPE_NBSTAT.to_be_bytes());
    b[48..50].copy_from_slice(&CLASS_IN.to_be_bytes());
    b
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetbiosError {
    Truncated,
    NotAResponse,
    WrongId,
    Rcode(u8),
    NoNodeStatus,
}

/// Parse an RFC 1002 4.2.18 NODE STATUS RESPONSE. `expect_id` (if given)
/// must match the transaction ID.
pub fn parse_response(buf: &[u8], expect_id: Option<u16>) -> Result<NetbiosInfo, NetbiosError> {
    let t = |_| NetbiosError::Truncated;
    let mut r = Reader::new(buf);
    let id = r.u16().map_err(t)?;
    let flags = r.u16().map_err(t)?;
    let qd = r.u16().map_err(t)?;
    let an = r.u16().map_err(t)?;
    r.u16().map_err(t)?;
    r.u16().map_err(t)?;
    if flags & 0x8000 == 0 {
        return Err(NetbiosError::NotAResponse);
    }
    if expect_id.is_some_and(|e| e != id) {
        return Err(NetbiosError::WrongId);
    }
    if flags & 0x000f != 0 {
        return Err(NetbiosError::Rcode((flags & 0x0f) as u8));
    }
    // Responses carry no question section, but skip any defensively.
    for _ in 0..qd.min(4) {
        r.name().map_err(t)?;
        r.take(4).map_err(t)?;
    }
    for _ in 0..an.min(4) {
        r.name().map_err(t)?;
        let rtype = r.u16().map_err(t)?;
        let class = r.u16().map_err(t)?;
        r.u32().map_err(t)?;
        let rdlen = r.u16().map_err(t)? as usize;
        let rdata = r.take(rdlen).map_err(t)?;
        if rtype == TYPE_NBSTAT && class == CLASS_IN {
            return parse_rdata(rdata);
        }
    }
    Err(NetbiosError::NoNodeStatus)
}

fn parse_rdata(rdata: &[u8]) -> Result<NetbiosInfo, NetbiosError> {
    let count = *rdata.first().ok_or(NetbiosError::Truncated)? as usize;
    let names_end = 1 + count * 18;
    let table = rdata.get(1..names_end).ok_or(NetbiosError::Truncated)?;
    let mut info = NetbiosInfo::default();
    for entry in table.as_chunks::<18>().0 {
        let raw = &entry[..15];
        let name: String = raw
            .iter()
            .map(|&c| {
                if c.is_ascii_graphic() || c == b' ' {
                    c as char
                } else {
                    '?'
                }
            })
            .collect::<String>()
            .trim_end_matches([' ', '?'])
            .to_string();
        let flags = u16::from_be_bytes([entry[16], entry[17]]);
        info.names.push(NetbiosName {
            name,
            suffix: entry[15],
            group: flags & GROUP_BIT != 0,
        });
    }
    let pick = |suffix: u8, group: bool| {
        info.names
            .iter()
            .find(|n| n.suffix == suffix && n.group == group && !n.name.is_empty())
            .map(|n| n.name.clone())
    };
    info.computer_name = pick(0x00, false).or_else(|| pick(0x20, false));
    info.workgroup = pick(0x00, true).or_else(|| pick(0x1e, true));
    if let Some(unit) = rdata.get(names_end..names_end + 6) {
        let mut m = [0u8; 6];
        m.copy_from_slice(unit);
        if m == [0; 6] {
            info.zero_unit_id = true;
        } else {
            info.mac = Some(Mac(m));
        }
    }
    Ok(info)
}

/// Query `ip:137` for its NetBIOS name table.
pub fn netbios_names(ip: Ipv4Addr, timeout: Duration) -> Option<NetbiosInfo> {
    netbios_names_at(SocketAddr::new(ip.into(), NETBIOS_NS_PORT), timeout)
}

/// As [`netbios_names`] against an explicit address (tests, odd ports).
/// Sends the request twice (at start and at half the timeout) since UDP is
/// lossy; only datagrams from `addr` with the matching ID are accepted.
pub fn netbios_names_at(addr: SocketAddr, timeout: Duration) -> Option<NetbiosInfo> {
    let deadline = Deadline::after(timeout);
    let resend = Deadline::after(timeout / 2);
    let socket = udp_for(addr).ok()?;
    let id = txid();
    let req = encode_request(id);
    socket.send_to(&req, addr).ok()?;
    let mut resent = false;
    let mut buf = [0u8; 1500];
    loop {
        let window = if resent { deadline } else { resend };
        match recv_until(&socket, window, &mut buf) {
            Ok(Some((n, from))) => {
                if from.ip() == addr.ip()
                    && let Ok(info) = parse_response(&buf[..n], Some(id))
                {
                    return Some(info);
                }
            }
            Ok(None) if !resent => {
                resent = true;
                let _ = socket.send_to(&req, addr);
            }
            Ok(None) => return None,
            Err(e) if transient(&e) && deadline.remaining().is_some() => {}
            Err(_) => return None,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::{net::UdpSocket, thread};

    #[test]
    fn request_bytes() {
        let b = encode_request(0x1234);
        let mut want = vec![0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20];
        want.extend_from_slice(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        want.extend_from_slice(&[0, 0, 0x21, 0, 1]);
        assert_eq!(&b[..], &want[..]);
    }

    fn entry(name: &str, suffix: u8, flags: u16) -> Vec<u8> {
        let mut e = format!("{name:<15}").into_bytes();
        e.push(suffix);
        e.extend_from_slice(&flags.to_be_bytes());
        e
    }

    /// RFC 1002 4.2.18 response as Windows sends it.
    pub(crate) fn sample_response(id: u16, mac: [u8; 6]) -> Vec<u8> {
        let mut b = id.to_be_bytes().to_vec();
        b.extend_from_slice(&[0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0]);
        b.push(0x20);
        b.extend_from_slice(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        b.push(0);
        b.extend_from_slice(&[0, 0x21, 0, 1, 0, 0, 0, 0]);
        let mut rdata = vec![4];
        rdata.extend(entry("DESKTOP-ABC123", 0x00, 0x0400)); // unique, active
        rdata.extend(entry("WORKGROUP", 0x00, 0x8400)); // group
        rdata.extend(entry("DESKTOP-ABC123", 0x20, 0x0400));
        rdata.extend(entry("WORKGROUP", 0x1e, 0x8400));
        rdata.extend_from_slice(&mac);
        rdata.extend_from_slice(&[0; 40]); // rest of statistics
        b.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        b.extend(rdata);
        b
    }

    #[test]
    fn parse_windows_response() {
        let info = parse_response(&sample_response(7, [0, 0x15, 0x5d, 1, 2, 3]), Some(7)).unwrap();
        assert_eq!(info.computer_name.as_deref(), Some("DESKTOP-ABC123"));
        assert_eq!(info.workgroup.as_deref(), Some("WORKGROUP"));
        assert_eq!(info.mac, Some(Mac([0, 0x15, 0x5d, 1, 2, 3])));
        assert!(!info.zero_unit_id);
        assert_eq!(info.names.len(), 4);
        assert!(info.has(0x20, false) && info.has(0x1e, true));
        assert_eq!(
            parse_response(&sample_response(7, [0; 6]), Some(8)),
            Err(NetbiosError::WrongId)
        );
        let samba = parse_response(&sample_response(7, [0; 6]), None).unwrap();
        assert!(samba.mac.is_none() && samba.zero_unit_id);
    }

    #[test]
    fn parse_malformed() {
        let ok = sample_response(1, [1, 2, 3, 4, 5, 6]);
        // NUM_NAMES larger than the data.
        let mut b = ok.clone();
        b[56] = 200;
        assert_eq!(parse_response(&b, None), Err(NetbiosError::Truncated));
        // Request, not response.
        let mut b = ok.clone();
        b[2] = 0;
        assert_eq!(parse_response(&b, None), Err(NetbiosError::NotAResponse));
        // Error rcode.
        let mut b = ok.clone();
        b[3] = 0x03;
        assert_eq!(parse_response(&b, None), Err(NetbiosError::Rcode(3)));
        // No statistics -> no MAC, still names.
        let short = &ok[..56 + 1 + 4 * 18];
        let mut s = short.to_vec();
        let rdlen = (1 + 4 * 18) as u16;
        s[54..56].copy_from_slice(&rdlen.to_be_bytes());
        let info = parse_response(&s, None).unwrap();
        assert!(info.mac.is_none() && !info.zero_unit_id);
        assert_eq!(parse_response(&[], None), Err(NetbiosError::Truncated));
    }

    #[test]
    fn fuzz_parser() {
        let seed = sample_response(9, [1, 2, 3, 4, 5, 6]);
        crate::fuzz::mutate_each(&[&seed, &encode_request(3)], 5000, 0x137, |b| {
            let _ = parse_response(b, None);
        });
    }

    #[test]
    fn query_fake_responder() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        let t = thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, from) = server.recv_from(&mut buf).unwrap();
            assert_eq!(n, 50);
            assert_eq!(&buf[12..15], b"\x20CK");
            let id = u16::from_be_bytes([buf[0], buf[1]]);
            // Wrong ID first (must be ignored), then the real answer.
            server
                .send_to(&sample_response(id.wrapping_add(1), [9; 6]), from)
                .unwrap();
            server
                .send_to(&sample_response(id, [0, 1, 2, 3, 4, 5]), from)
                .unwrap();
        });
        let info = netbios_names_at(addr, Duration::from_secs(3)).unwrap();
        t.join().unwrap();
        assert_eq!(info.mac, Some(Mac([0, 1, 2, 3, 4, 5])));
        assert_eq!(info.computer_name.as_deref(), Some("DESKTOP-ABC123"));
    }

    #[test]
    fn silent_host_times_out() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        let start = std::time::Instant::now();
        assert!(netbios_names_at(addr, Duration::from_millis(300)).is_none());
        assert!(start.elapsed() < Duration::from_secs(3));
        drop(server);
    }
}
