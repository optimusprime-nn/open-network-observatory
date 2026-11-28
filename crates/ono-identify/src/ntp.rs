//! NTP client query (RFC 5905) over UDP 123: is this host a time server,
//! and how close to a reference clock is it? A stratum 1 server has its own
//! reference (GPS, PPS, a radio clock) and names it in the reference ID.

use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use crate::net::{Deadline, clean_text, recv_until, transient, txid, udp_for};

pub const NTP_PORT: u16 = 123;
const PACKET_LEN: usize = 48;
/// LI 0, version 4, mode 3 (client).
const CLIENT_FIRST_BYTE: u8 = 0x23;
const MODE_SERVER: u8 = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtpInfo {
    /// 1 = primary (own reference clock), 2-15 = synchronised from another
    /// server, 16 = not synchronised. 0 (kiss-o'-death) is not returned.
    pub stratum: u8,
    /// Leap indicator; 3 means the server's clock is not synchronised.
    pub leap: u8,
    pub version: u8,
    /// For stratum 1, the reference clock's code (`GPS`, `PPS`, `DCF`,
    /// `GNSS`, ...); `None` otherwise or when it is not printable.
    pub reference: Option<String>,
}

impl NtpInfo {
    /// A primary server whose clock is synchronised to its own reference.
    pub fn primary(&self) -> bool {
        self.stratum == 1 && self.leap != 3
    }
}

/// A client request whose transmit timestamp is `cookie`; the server copies
/// it into the origin timestamp of its answer (RFC 5905 8).
pub fn encode_request(cookie: u64) -> [u8; PACKET_LEN] {
    let mut b = [0u8; PACKET_LEN];
    b[0] = CLIENT_FIRST_BYTE;
    b[40..48].copy_from_slice(&cookie.to_be_bytes());
    b
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NtpError {
    Truncated,
    NotAServer,
    WrongOrigin,
    /// Stratum 0: a kiss-o'-death (rate limited, denied).
    Kiss,
}

/// Parse a server's answer. `expect_cookie` (if given) must be echoed as
/// the origin timestamp.
pub fn parse_response(buf: &[u8], expect_cookie: Option<u64>) -> Result<NtpInfo, NtpError> {
    let b = buf.get(..PACKET_LEN).ok_or(NtpError::Truncated)?;
    let leap = b[0] >> 6;
    let version = (b[0] >> 3) & 0x07;
    if b[0] & 0x07 != MODE_SERVER {
        return Err(NtpError::NotAServer);
    }
    let mut origin = [0u8; 8];
    origin.copy_from_slice(&b[24..32]);
    if expect_cookie.is_some_and(|c| c != u64::from_be_bytes(origin)) {
        return Err(NtpError::WrongOrigin);
    }
    let stratum = b[1];
    if stratum == 0 {
        return Err(NtpError::Kiss);
    }
    let reference = (stratum == 1)
        .then(|| {
            let raw = &b[12..16];
            let end = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
            let code = &raw[..end];
            (!code.is_empty()
                && code
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'.'))
            .then(|| clean_text(code, 4))
        })
        .flatten();
    Ok(NtpInfo {
        stratum: stratum.min(16),
        leap,
        version,
        reference,
    })
}

/// Ask `ip:123` for the time.
pub fn ntp_query(ip: IpAddr, timeout: Duration) -> Option<NtpInfo> {
    ntp_query_at(SocketAddr::new(ip, NTP_PORT), timeout)
}

/// As [`ntp_query`] against an explicit address (tests, odd ports). Sends
/// the request twice (at start and at half the timeout) since UDP is lossy;
/// only answers from `addr` echoing this request's cookie are accepted.
pub fn ntp_query_at(addr: SocketAddr, timeout: Duration) -> Option<NtpInfo> {
    let deadline = Deadline::after(timeout);
    let resend = Deadline::after(timeout / 2);
    let socket = udp_for(addr).ok()?;
    let cookie = (u64::from(txid()) << 48) | (u64::from(txid()) << 24) | u64::from(txid());
    let req = encode_request(cookie);
    socket.send_to(&req, addr).ok()?;
    let mut resent = false;
    let mut buf = [0u8; 512];
    loop {
        let window = if resent { deadline } else { resend };
        match recv_until(&socket, window, &mut buf) {
            Ok(Some((n, from))) => {
                if from.ip() == addr.ip()
                    && let Ok(info) = parse_response(&buf[..n], Some(cookie))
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

    /// A server's answer: LI/VN/mode byte, stratum, reference ID, origin.
    pub(crate) fn answer(first: u8, stratum: u8, refid: &[u8; 4], origin: u64) -> Vec<u8> {
        let mut b = vec![0u8; PACKET_LEN];
        b[0] = first;
        b[1] = stratum;
        b[2] = 4; // poll
        b[3] = 0xec; // precision -20
        b[12..16].copy_from_slice(refid);
        b[24..32].copy_from_slice(&origin.to_be_bytes());
        b[40..48].copy_from_slice(&0xe9d2_0000_0000_0000u64.to_be_bytes());
        b
    }

    #[test]
    fn request_bytes() {
        let b = encode_request(0x0102_0304_0506_0708);
        assert_eq!(b[0], 0x23);
        assert!(b[1..40].iter().all(|&x| x == 0));
        assert_eq!(&b[40..], &[1, 2, 3, 4, 5, 6, 7, 8]);
    }

    #[test]
    fn parse_answers() {
        // Version 4 server, stratum 1 from GPS.
        let gps = parse_response(&answer(0x24, 1, b"GPS\0", 9), Some(9)).unwrap();
        assert_eq!((gps.stratum, gps.leap, gps.version), (1, 0, 4));
        assert_eq!(gps.reference.as_deref(), Some("GPS"));
        assert!(gps.primary());
        // Stratum 2: the reference ID is an upstream address, not a code.
        let s2 = parse_response(&answer(0x24, 2, &[192, 168, 2, 1], 9), None).unwrap();
        assert_eq!((s2.stratum, s2.reference.as_deref()), (2, None));
        assert!(!s2.primary());
        // Stratum 1 still waiting for a fix (leap 3) is not primary.
        let nofix = parse_response(&answer(0xe4, 1, b"GNSS", 9), None).unwrap();
        assert_eq!(nofix.reference.as_deref(), Some("GNSS"));
        assert!(!nofix.primary());
        // Unprintable stratum 1 reference IDs are dropped.
        assert_eq!(
            parse_response(&answer(0x24, 1, &[1, 2, 3, 4], 9), None)
                .unwrap()
                .reference,
            None
        );
    }

    #[test]
    fn parse_malformed() {
        assert_eq!(parse_response(&[], None), Err(NtpError::Truncated));
        assert_eq!(
            parse_response(&answer(0x24, 1, b"GPS\0", 1)[..47], None),
            Err(NtpError::Truncated)
        );
        // A client request echoed back is not an answer.
        assert_eq!(
            parse_response(&encode_request(1), None),
            Err(NtpError::NotAServer)
        );
        assert_eq!(
            parse_response(&answer(0x24, 1, b"GPS\0", 1), Some(2)),
            Err(NtpError::WrongOrigin)
        );
        assert_eq!(
            parse_response(&answer(0xe4, 0, b"RATE", 1), None),
            Err(NtpError::Kiss)
        );
        assert_eq!(
            parse_response(&answer(0x24, 200, b"GPS\0", 1), None)
                .unwrap()
                .stratum,
            16
        );
    }

    #[test]
    fn fuzz_parser() {
        let seed = answer(0x24, 1, b"PPS\0", 5);
        crate::fuzz::mutate_each(&[&seed, &encode_request(3)], 5000, 0x123, |b| {
            let _ = parse_response(b, None);
        });
    }

    #[test]
    fn query_fake_server() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        let t = thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, from) = server.recv_from(&mut buf).unwrap();
            assert_eq!((n, buf[0]), (PACKET_LEN, 0x23));
            let mut cookie = [0u8; 8];
            cookie.copy_from_slice(&buf[40..48]);
            let cookie = u64::from_be_bytes(cookie);
            // A stale answer (wrong origin) is ignored, then the real one.
            server
                .send_to(&answer(0x24, 3, b"XXXX", cookie.wrapping_add(1)), from)
                .unwrap();
            server
                .send_to(&answer(0x24, 1, b"PPS\0", cookie), from)
                .unwrap();
        });
        let info = ntp_query_at(addr, Duration::from_secs(3)).unwrap();
        t.join().unwrap();
        assert_eq!((info.stratum, info.reference.as_deref()), (1, Some("PPS")));
    }

    #[test]
    fn silent_host_times_out() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        let start = std::time::Instant::now();
        assert!(ntp_query_at(addr, Duration::from_millis(300)).is_none());
        assert!(start.elapsed() < Duration::from_secs(3));
        drop(server);
    }
}
