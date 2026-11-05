//! Syslog receiver (UDP): RFC 5424 and RFC 3164 ("BSD") messages.
//!
//! Messages are stored and attributed to inventory devices by source
//! address. Messages at or above the configured severity also become events,
//! at most one per source per `event_cooldown`.

use crate::{config::Syslog as Config, log};
use ono_store::{Store, SyslogMessage, now_ms};
use std::{
    collections::HashMap,
    net::{IpAddr, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const MAX_MESSAGE: usize = 4096;

/// Parsed fields of one syslog datagram. Missing parts stay `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    pub facility: Option<u8>,
    pub severity: Option<u8>,
    pub host: Option<String>,
    pub app: Option<String>,
    pub message: String,
}

fn clean(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == '\t')
        .take(MAX_MESSAGE)
        .collect::<String>()
        .trim()
        .to_string()
}

fn nil(s: &str) -> Option<String> {
    (s != "-" && !s.is_empty()).then(|| clean(s))
}

/// Parse a datagram. Never fails: unrecognized input is kept as the message.
pub fn parse(datagram: &[u8]) -> Parsed {
    let text = String::from_utf8_lossy(&datagram[..datagram.len().min(MAX_MESSAGE * 2)]);
    let text = text.trim_start_matches('\u{feff}');
    let mut out = Parsed {
        facility: None,
        severity: None,
        host: None,
        app: None,
        message: String::new(),
    };
    // <PRI>: 1-3 digits, value 0..=191.
    let mut rest = text;
    if let Some(r) = text.strip_prefix('<')
        && let Some(end) = r.find('>').filter(|&e| (1..=3).contains(&e))
        && let Ok(pri) = r[..end].parse::<u16>()
        && pri <= 191
    {
        out.facility = Some((pri / 8) as u8);
        out.severity = Some((pri % 8) as u8);
        rest = &r[end + 1..];
    }
    // RFC 5424: VERSION SP TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID SP SD [SP MSG]
    if let Some(r) = rest.strip_prefix("1 ") {
        let mut parts = r.splitn(6, ' ');
        let (_ts, host, app, _proc, _msgid, tail) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next().unwrap_or(""),
        );
        out.host = host.and_then(nil);
        out.app = app.and_then(nil);
        // Skip structured data: "-" or one or more [ ... ] blocks.
        let msg = if let Some(m) = tail.strip_prefix('-') {
            m
        } else {
            let mut depth = 0usize;
            let mut escaped = false;
            let mut cut = tail.len();
            for (i, c) in tail.char_indices() {
                match c {
                    '\\' if depth > 0 && !escaped => {
                        escaped = true;
                        continue;
                    }
                    '[' if !escaped => depth += 1,
                    ']' if !escaped && depth > 0 => depth -= 1,
                    ' ' if depth == 0 => {
                        cut = i;
                        break;
                    }
                    _ => {}
                }
                escaped = false;
            }
            &tail[cut..]
        };
        out.message = clean(msg);
        return out;
    }
    // RFC 3164: "Mmm dd hh:mm:ss HOST TAG[pid]: MSG" — all parts optional in practice.
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mut r = rest;
    if r.len() >= 16
        && months.iter().any(|m| r.starts_with(m))
        && r.as_bytes()[3] == b' '
        && r.is_char_boundary(15)
    {
        // Byte length was checked above, but byte 15 may fall inside a
        // multi-byte character: never slice a str at a raw byte offset.
        r = r.get(15..).unwrap_or_default();
        r = r.trim_start();
        // Hostname, unless the next token already looks like a tag.
        if let Some((host, tail)) = r.split_once(' ')
            && !host.ends_with(':')
            && !host.contains('[')
        {
            out.host = nil(host);
            r = tail;
        }
    }
    if let Some((tag, msg)) = r.split_once(": ")
        && !tag.is_empty()
        && tag.len() <= 48
        && !tag.contains(' ')
    {
        let app = tag.split('[').next().unwrap_or(tag);
        out.app = nil(app);
        out.message = clean(msg);
    } else {
        out.message = clean(r);
    }
    out
}

pub struct Receiver {
    pub received: Arc<AtomicU64>,
}

/// Bind and start the receiver thread. Returns `Err` if the port cannot be
/// bound (for example 514 without privileges on Unix).
pub fn spawn(
    cfg: &Config,
    store: Arc<Store>,
    shutdown: Arc<AtomicBool>,
) -> std::io::Result<Receiver> {
    let socket = UdpSocket::bind(&cfg.listen)?;
    socket.set_read_timeout(Some(Duration::from_millis(250)))?;
    let received = Arc::new(AtomicU64::new(0));
    let counter = received.clone();
    let threshold = cfg.event_severity;
    let cooldown = Duration::from_secs(cfg.event_cooldown_minutes.max(1) * 60);
    let allow: Vec<IpAddr> = cfg.allow.iter().filter_map(|a| a.parse().ok()).collect();
    log::info(format!("syslog receiver on udp/{}", socket.local_addr()?));
    thread::Builder::new()
        .name("ono-syslog".into())
        .spawn(move || {
            let mut buf = vec![0u8; 8192];
            let mut batch: Vec<SyslogMessage> = Vec::new();
            let mut last_flush = Instant::now();
            let mut last_event: HashMap<IpAddr, Instant> = HashMap::new();
            while !shutdown.load(Ordering::Relaxed) {
                match socket.recv_from(&mut buf) {
                    Ok((n, from)) => {
                        if !allow.is_empty() && !allow.contains(&from.ip()) {
                            continue;
                        }
                        counter.fetch_add(1, Ordering::Relaxed);
                        // A parser bug must never stop the receiver.
                        let Ok(p) = std::panic::catch_unwind(|| parse(&buf[..n])) else {
                            continue;
                        };
                        let severe = p.severity.is_some_and(|s| s <= threshold);
                        let raise = severe
                            && last_event
                                .get(&from.ip())
                                .is_none_or(|t| t.elapsed() >= cooldown);
                        if raise {
                            if last_event.len() > 10_000 {
                                last_event.clear();
                            }
                            last_event.insert(from.ip(), Instant::now());
                        }
                        batch.push(SyslogMessage {
                            ts: now_ms(),
                            source_ip: from.ip().to_string(),
                            facility: p.facility,
                            severity: p.severity,
                            host: p.host,
                            app: p.app,
                            message: p.message,
                            raise_event: raise,
                        });
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => {}
                }
                if !batch.is_empty()
                    && (batch.len() >= 500 || last_flush.elapsed() >= Duration::from_millis(500))
                {
                    store.submit_syslog(std::mem::take(&mut batch));
                    last_flush = Instant::now();
                }
            }
            if !batch.is_empty() {
                store.submit_syslog(batch);
            }
        })?;
    Ok(Receiver { received })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc5424() {
        let p = parse(b"<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 [exampleSDID@32473 iut=\"3\" eventSource=\"App\\]lication\"] An application event");
        assert_eq!(p.facility, Some(20));
        assert_eq!(p.severity, Some(5));
        assert_eq!(p.host.as_deref(), Some("mymachine.example.com"));
        assert_eq!(p.app.as_deref(), Some("evntslog"));
        assert_eq!(p.message, "An application event");
        let p = parse(b"<34>1 2003-10-11T22:14:15.003Z host su - - - 'su root' failed");
        assert_eq!(p.severity, Some(2));
        assert_eq!(p.message, "'su root' failed");
    }

    #[test]
    fn rfc3164_and_vendor_variants() {
        let p = parse(
            b"<34>Oct 11 22:14:15 mymachine su[123]: 'su root' failed for lonvick on /dev/pts/8",
        );
        assert_eq!((p.facility, p.severity), (Some(4), Some(2)));
        assert_eq!(p.host.as_deref(), Some("mymachine"));
        assert_eq!(p.app.as_deref(), Some("su"));
        assert!(p.message.starts_with("'su root' failed"));
        // OPNsense/FreeBSD style without hostname.
        let p = parse(b"<13>Nov  5 10:01:02 filterlog[4242]: 5,,,1000000103,igb0,match,block,in");
        assert_eq!(p.app.as_deref(), Some("filterlog"));
        assert!(p.message.starts_with("5,,,"));
        // Cisco style: sequence and mnemonic, no RFC header.
        let p = parse(b"<187>123: *Mar  1 00:01:02.345: %LINK-3-UPDOWN: Interface Gi0/1, changed state to down");
        assert_eq!(p.severity, Some(3));
        assert!(p.message.contains("%LINK-3-UPDOWN"));
    }

    #[test]
    fn multibyte_at_timestamp_boundary_does_not_panic() {
        // Audit ONO-4: byte 15 inside "é".
        let p = parse(b"Jan aaaaaaaaaa\xc3\xa9xyz");
        assert!(p.message.contains("xyz"), "{p:?}");
        for i in 0..40 {
            let mut v = b"<13>Oct 11 22:14:15 h app: m".to_vec();
            v.insert(4 + (i % 20), 0xc3);
            v.insert(5 + (i % 20), 0xa9);
            let _ = parse(&v);
        }
    }

    #[test]
    fn garbage_never_panics() {
        for input in [
            &b""[..],
            b"<",
            b"<999>x",
            b"<12",
            b"<1>1 ",
            b"\xff\xfe\x00<3>",
            b"<0>Jan",
        ] {
            let _ = parse(input);
        }
        let mut x: u32 = 7;
        for _ in 0..20_000 {
            let len = (x % 64) as usize;
            let buf: Vec<u8> = (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    let alphabet = b"<>1 -[]\\: abcJanOct0123456789\x00\xff";
                    alphabet[x as usize % alphabet.len()]
                })
                .collect();
            let _ = parse(&buf);
        }
        assert!(parse(&[b'a'; 20_000]).message.len() <= MAX_MESSAGE);
    }
}
