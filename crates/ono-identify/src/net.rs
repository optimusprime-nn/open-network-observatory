//! Shared socket helpers: deadlines, bounded TCP reads, UDP sockets.

use std::{
    io::{self, ErrorKind, Read},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket},
    sync::atomic::{AtomicU16, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Absolute deadline derived from a caller timeout.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Deadline(Instant);

impl Deadline {
    pub(crate) fn after(timeout: Duration) -> Self {
        // Saturate instead of panicking on absurd timeouts.
        let now = Instant::now();
        Deadline(
            now.checked_add(timeout)
                .unwrap_or(now + Duration::from_secs(86_400)),
        )
    }

    /// Time left, or `None` once expired. Never returns a zero duration
    /// (a zero socket timeout means "block forever" to std).
    pub(crate) fn remaining(&self) -> Option<Duration> {
        let left = self.0.checked_duration_since(Instant::now())?;
        if left.is_zero() { None } else { Some(left) }
    }
}

/// A transaction ID that differs between calls. Not a security property:
/// responses are also filtered by source address.
pub(crate) fn txid() -> u16 {
    static COUNTER: AtomicU16 = AtomicU16::new(0x5a17);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let c = COUNTER.fetch_add(0x9e37, Ordering::Relaxed);
    ((nanos >> 7) as u16) ^ c
}

/// Connect with a timeout bounded by the deadline.
pub(crate) fn tcp_connect(addr: SocketAddr, deadline: Deadline) -> io::Result<TcpStream> {
    let left = deadline
        .remaining()
        .ok_or_else(|| io::Error::from(ErrorKind::TimedOut))?;
    let stream = TcpStream::connect_timeout(&addr, left)?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Read until EOF, `cap` bytes, the deadline, or `done(buf)` returns true.
/// Returns whatever was read (possibly empty) unless the first read fails
/// with a hard error.
pub(crate) fn read_bounded(
    stream: &mut TcpStream,
    deadline: Deadline,
    cap: usize,
    mut done: impl FnMut(&[u8]) -> bool,
) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(cap.min(8192));
    let mut chunk = [0u8; 4096];
    while buf.len() < cap {
        let Some(left) = deadline.remaining() else {
            break;
        };
        stream.set_read_timeout(Some(left))?;
        let want = chunk.len().min(cap - buf.len());
        match stream.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if done(&buf) {
                    break;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => break,
            Err(e) if buf.is_empty() => return Err(e),
            Err(_) => break,
        }
    }
    Ok(buf)
}

/// Unconnected UDP socket on the wildcard address of `target`'s family.
pub(crate) fn udp_for(target: SocketAddr) -> io::Result<UdpSocket> {
    let any: IpAddr = match target {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    UdpSocket::bind(SocketAddr::new(any, 0))
}

/// UDP socket bound to `bind`; if `target` is IPv4 multicast, the outgoing
/// multicast interface is set to the bind address and the TTL to `ttl`.
pub(crate) fn udp_multicast(
    bind: SocketAddr,
    target: SocketAddr,
    ttl: u32,
) -> io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let domain = if bind.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.bind(&bind.into())?;
    if let (SocketAddr::V4(b), SocketAddr::V4(t)) = (bind, target)
        && t.ip().is_multicast()
    {
        if !b.ip().is_unspecified() {
            socket.set_multicast_if_v4(b.ip())?;
        }
        socket.set_multicast_ttl_v4(ttl)?;
    }
    Ok(socket.into())
}

/// Receive one datagram before the deadline. `Ok(None)` on timeout.
/// Connection-reset errors (ICMP port unreachable on Windows) map to `Ok(None)`
/// only through the caller's retry loop; they are returned as errors here.
pub(crate) fn recv_until(
    socket: &UdpSocket,
    deadline: Deadline,
    buf: &mut [u8],
) -> io::Result<Option<(usize, SocketAddr)>> {
    let Some(left) = deadline.remaining() else {
        return Ok(None);
    };
    socket.set_read_timeout(Some(left))?;
    match socket.recv_from(buf) {
        Ok(r) => Ok(Some(r)),
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Is this receive error something to skip (keep listening) rather than abort?
pub(crate) fn transient(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        ErrorKind::ConnectionReset | ErrorKind::ConnectionRefused | ErrorKind::Interrupted
    ) || e.raw_os_error() == Some(10040) // WSAEMSGSIZE: datagram larger than buffer
}

/// Lossy, bounded conversion of untrusted bytes into a display string:
/// control characters become U+FFFD, output is at most `max` chars.
pub(crate) fn clean_text(bytes: &[u8], max: usize) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| if c.is_control() { '\u{fffd}' } else { c })
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deadline_expires() {
        let d = Deadline::after(Duration::ZERO);
        assert!(d.remaining().is_none());
        assert!(
            Deadline::after(Duration::from_secs(5))
                .remaining()
                .is_some()
        );
        // Absurd timeouts saturate rather than panic.
        assert!(Deadline::after(Duration::MAX).remaining().is_some());
    }

    #[test]
    fn clean_text_strips_controls() {
        assert_eq!(
            clean_text(b" a\x07b\r\n ", 10),
            "a\u{fffd}b\u{fffd}\u{fffd}"
        );
        assert_eq!(clean_text(b"abcdef", 3), "abc");
        assert_eq!(clean_text(&[0xff, b'x'], 5), "\u{fffd}x");
    }
}
