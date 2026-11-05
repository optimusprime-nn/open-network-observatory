//! SSH identification string (RFC 4253 section 4.2).
//!
//! The server sends `SSH-protoversion-softwareversion SP comments CR LF`
//! (at most 255 bytes) and may send other lines first. We only read; nothing
//! is sent, so no key exchange or authentication is attempted.

use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use crate::net::{Deadline, clean_text, read_bounded, tcp_connect};

/// Total bytes read looking for the identification line.
const MAX_READ: usize = 8 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshBanner {
    /// The whole identification line without CR LF.
    pub raw: String,
    /// `2.0` (or `1.99` for servers that also speak SSH-1).
    pub proto_version: String,
    /// e.g. `OpenSSH_9.6p1`
    pub software: String,
    /// e.g. `Ubuntu-3ubuntu13.5`
    pub comments: Option<String>,
}

impl SshBanner {
    /// Operating system / platform hint from well-known banners:
    /// OpenSSH distribution suffixes (`Ubuntu`, `Debian`, `Raspbian`,
    /// `FreeBSD`), `OpenSSH_for_Windows`, MikroTik `ROSSSH`, `Cisco-`,
    /// HPE/H3C `Comware`, `dropbear` (embedded Linux).
    pub fn os_hint(&self) -> Option<&'static str> {
        let all = format!(
            "{} {}",
            self.software,
            self.comments.as_deref().unwrap_or("")
        )
        .to_ascii_lowercase();
        let rules: [(&str, &str); 9] = [
            ("openssh_for_windows", "Windows"),
            ("raspbian", "Raspberry Pi OS"),
            ("ubuntu", "Ubuntu"),
            ("debian", "Debian"),
            ("freebsd", "FreeBSD"),
            ("rosssh", "RouterOS"),
            ("cisco-", "Cisco IOS"),
            ("comware", "Comware"),
            ("dropbear", "embedded Linux (Dropbear)"),
        ];
        rules
            .iter()
            .find(|(needle, _)| all.contains(needle))
            .map(|&(_, os)| os)
    }
}

/// Parse one identification line (with or without the trailing CR LF).
pub fn parse_banner(line: &str) -> Option<SshBanner> {
    let line = line.trim_end_matches(['\r', '\n']);
    if line.len() > 255 {
        return None;
    }
    let rest = line.strip_prefix("SSH-")?;
    let (proto, rest) = rest.split_once('-')?;
    if proto.is_empty() || !proto.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return None;
    }
    let (software, comments) = match rest.split_once(' ') {
        Some((s, c)) => (s, Some(c)),
        None => (rest, None),
    };
    if software.is_empty() {
        return None;
    }
    Some(SshBanner {
        raw: clean_text(line.as_bytes(), 255),
        proto_version: proto.to_string(),
        software: clean_text(software.as_bytes(), 255),
        comments: comments
            .map(|c| clean_text(c.as_bytes(), 255))
            .filter(|c| !c.is_empty()),
    })
}

/// Find the identification line in what the server sent so far.
pub fn find_banner(buf: &[u8]) -> Option<SshBanner> {
    buf.split(|&b| b == b'\n')
        .filter(|l| l.starts_with(b"SSH-"))
        .find_map(|l| parse_banner(&String::from_utf8_lossy(l)))
}

/// Connect to `ip:22` and read the identification string.
pub fn ssh_banner(ip: IpAddr, timeout: Duration) -> Option<SshBanner> {
    ssh_banner_at(SocketAddr::new(ip, 22), timeout)
}

pub fn ssh_banner_at(addr: SocketAddr, timeout: Duration) -> Option<SshBanner> {
    let deadline = Deadline::after(timeout);
    let mut stream = tcp_connect(addr, deadline).ok()?;
    let buf = read_bounded(&mut stream, deadline, MAX_READ, |b| {
        // Stop at the first complete SSH- line.
        b.split(|&c| c == b'\n')
            .rev()
            .skip(1)
            .any(|l| l.starts_with(b"SSH-"))
    })
    .ok()?;
    find_banner(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Write, net::TcpListener, thread};

    #[test]
    fn parse_examples() {
        let b = parse_banner("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n").unwrap();
        assert_eq!(b.proto_version, "2.0");
        assert_eq!(b.software, "OpenSSH_9.6p1");
        assert_eq!(b.comments.as_deref(), Some("Ubuntu-3ubuntu13.5"));
        assert_eq!(b.os_hint(), Some("Ubuntu"));
        let d = parse_banner("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3").unwrap();
        assert_eq!(d.os_hint(), Some("Debian"));
        assert_eq!(
            parse_banner("SSH-2.0-OpenSSH_9.7 FreeBSD-20240318")
                .unwrap()
                .os_hint(),
            Some("FreeBSD")
        );
        assert_eq!(
            parse_banner("SSH-2.0-OpenSSH_for_Windows_9.5")
                .unwrap()
                .os_hint(),
            Some("Windows")
        );
        assert_eq!(
            parse_banner("SSH-2.0-ROSSSH").unwrap().os_hint(),
            Some("RouterOS")
        );
        assert_eq!(
            parse_banner("SSH-1.99-Cisco-1.25").unwrap().os_hint(),
            Some("Cisco IOS")
        );
        assert_eq!(
            parse_banner("SSH-2.0-dropbear_2022.83").unwrap().os_hint(),
            Some("embedded Linux (Dropbear)")
        );
        assert_eq!(parse_banner("SSH-2.0-Go").unwrap().os_hint(), None);
        assert!(parse_banner("SSH-2.0-").is_none());
        assert!(parse_banner("SSH-x-y").is_none());
        assert!(parse_banner("HTTP/1.1 200 OK").is_none());
        assert!(parse_banner(&format!("SSH-2.0-{}", "a".repeat(300))).is_none());
    }

    #[test]
    fn preamble_lines_skipped() {
        let b = find_banner(
            b"Welcome\r\nauthorized use only\r\nSSH-2.0-OpenSSH_8.4p1 Raspbian-5+deb11u3\r\n",
        )
        .unwrap();
        assert_eq!(b.os_hint(), Some("Raspberry Pi OS"));
    }

    #[test]
    fn fake_server() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let t = thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.write_all(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n")
                .unwrap();
            // Keep the connection open: the client must stop at the line.
            thread::sleep(Duration::from_millis(1500));
        });
        let start = std::time::Instant::now();
        let b = ssh_banner_at(addr, Duration::from_secs(5)).unwrap();
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!(b.software, "OpenSSH_9.6p1");
        t.join().unwrap();
    }

    #[test]
    fn silent_server_times_out() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let t = thread::spawn(move || {
            let (_s, _) = l.accept().unwrap();
            thread::sleep(Duration::from_millis(800));
        });
        assert!(ssh_banner_at(addr, Duration::from_millis(300)).is_none());
        t.join().unwrap();
    }

    #[test]
    fn fuzz_parser() {
        crate::fuzz::mutate_each(
            &[b"x\r\nSSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"],
            3000,
            22,
            |b| {
                if let Some(s) = find_banner(b) {
                    let _ = s.os_hint();
                }
            },
        );
    }
}
