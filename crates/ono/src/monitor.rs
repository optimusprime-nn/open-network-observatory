//! Availability checks and alert delivery threads.

use crate::{config::Config, log, net};
use ono_store::{CheckResult, EventRow, Severity, Store, now_ms};
use std::{
    net::{IpAddr, SocketAddr, TcpStream},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// Ports tried when ICMP is unavailable or a device ignores it.
const FALLBACK_PORTS: [u16; 6] = [443, 80, 22, 53, 8443, 445];

/// One reachability check: ICMP first, then known or common TCP ports.
pub fn check(ip: IpAddr, ports: &[u16], timeout: Duration, icmp: bool) -> (bool, Option<u32>) {
    if icmp && let Some(rtt) = net::ping(ip, timeout) {
        return (true, Some(rtt.as_millis().min(u128::from(u32::MAX)) as u32));
    }
    // Windows retries a refused SYN for about two seconds before reporting
    // it, so a shorter timeout would turn "refused" (host up) into "timeout".
    let tcp_timeout = if cfg!(windows) {
        timeout.max(Duration::from_millis(2200))
    } else {
        timeout
    };
    let mut tried = Vec::new();
    for &p in ports.iter().chain(FALLBACK_PORTS.iter()) {
        if tried.contains(&p) || tried.len() >= 4 {
            continue;
        }
        tried.push(p);
        let start = Instant::now();
        // A refused connection also proves the host is up.
        match TcpStream::connect_timeout(&SocketAddr::new(ip, p), tcp_timeout) {
            Ok(_) => return (true, Some(start.elapsed().as_millis() as u32)),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                return (true, Some(start.elapsed().as_millis() as u32));
            }
            Err(_) => {}
        }
    }
    (false, None)
}

pub fn spawn(config: Arc<RwLock<Config>>, store: Arc<Store>, shutdown: Arc<AtomicBool>) {
    {
        let (config, store, shutdown) = (config.clone(), store.clone(), shutdown.clone());
        thread::Builder::new()
            .name("ono-monitor".into())
            .spawn(move || {
                let icmp = net::icmp_available();
                let mut next = Instant::now() + Duration::from_secs(20);
                while !shutdown.load(Ordering::Relaxed) {
                    thread::sleep(Duration::from_millis(500));
                    if Instant::now() < next {
                        continue;
                    }
                    let cfg = config.read().map(|c| c.clone()).unwrap_or_default();
                    next =
                        Instant::now() + Duration::from_secs(cfg.monitor.interval_seconds.max(10));
                    if cfg.alerts.exporter_silent_minutes > 0 {
                        store.sweep_exporters((cfg.alerts.exporter_silent_minutes * 60_000) as i64);
                    }
                    if !cfg.monitor.enabled {
                        continue;
                    }
                    let targets = store.monitor_targets().unwrap_or_default();
                    let timeout = Duration::from_millis(cfg.monitor.timeout_ms.clamp(100, 10_000));
                    let results = Mutex::new(Vec::with_capacity(targets.len()));
                    let index = AtomicUsize::new(0);
                    thread::scope(|s| {
                        for _ in 0..32.min(targets.len()) {
                            s.spawn(|| {
                                while let Some(t) =
                                    targets.get(index.fetch_add(1, Ordering::Relaxed))
                                {
                                    let Ok(ip) = t.ip.parse::<IpAddr>() else {
                                        continue;
                                    };
                                    let (ok, rtt_ms) = check(ip, &t.ports, timeout, icmp);
                                    if let Ok(mut r) = results.lock() {
                                        r.push(CheckResult {
                                            device_id: t.device_id,
                                            ok,
                                            rtt_ms,
                                            checked_ms: now_ms(),
                                        });
                                    }
                                }
                            });
                        }
                    });
                    let results = results.into_inner().unwrap_or_default();
                    if !results.is_empty() {
                        store.record_checks(results, cfg.monitor.fail_threshold);
                    }
                }
            })
            .expect("spawn monitor thread");
    }
    thread::Builder::new()
        .name("ono-notify".into())
        .spawn(move || {
            while !shutdown.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_secs(5));
                let cfg = config.read().map(|c| c.alerts.clone()).unwrap_or_default();
                deliver_pending(&store, &cfg);
            }
        })
        .expect("spawn notify thread");
}

/// Send pending events at or above the configured severity to every
/// destination. Events below it, or with no destinations configured, are
/// marked handled so adding a webhook later does not replay history.
pub fn deliver_pending(store: &Store, cfg: &crate::config::Alerts) {
    let min = Severity::parse(&cfg.min_severity).unwrap_or(Severity::Warning);
    let _ = store.skip_below(min);
    let Ok(pending) = store.pending_notifications(min, 50) else {
        return;
    };
    if pending.is_empty() {
        return;
    }
    let destinations = cfg.webhooks.len()
        + usize::from(!cfg.ntfy.is_empty())
        + usize::from(cfg.email.configured());
    let mut done = Vec::new();
    for e in &pending {
        if destinations == 0 {
            done.push(e.id);
            continue;
        }
        let mut delivered = 0;
        for url in &cfg.webhooks {
            match send_webhook(url, e) {
                Ok(()) => delivered += 1,
                Err(err) => log::warn(format!("webhook delivery failed: {err}")),
            }
        }
        if !cfg.ntfy.is_empty() {
            match send_ntfy(&cfg.ntfy, e) {
                Ok(()) => delivered += 1,
                Err(err) => log::warn(format!("ntfy delivery failed: {err}")),
            }
        }
        if cfg.email.configured() {
            match send_email(&cfg.email, e) {
                Ok(()) => delivered += 1,
                Err(err) => log::warn(format!("email delivery failed: {err}")),
            }
        }
        // Give up on an event after an hour of failed retries.
        if delivered > 0 || now_ms() - e.ts > 3_600_000 {
            done.push(e.id);
        }
    }
    let _ = store.mark_notified(&done);
}

fn icon(sev: &str) -> &'static str {
    match sev {
        "critical" => "🔴",
        "warning" => "🟠",
        _ => "🔵",
    }
}

/// One JSON body understood by Slack, Teams (incoming webhooks),
/// Mattermost, Rocket.Chat (`text`) and Discord (`content`).
pub fn webhook_body(e: &EventRow) -> serde_json::Value {
    let text = format!(
        "{} ONO {}: {}\n{}",
        icon(&e.severity),
        e.severity,
        e.subject,
        e.message
    );
    serde_json::json!({
        "text": text,
        "content": text,
        "event": {
            "id": e.id, "ts": e.ts, "kind": e.kind, "severity": e.severity,
            "device_id": e.device_id, "subject": e.subject, "message": e.message,
        }
    })
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .user_agent("open-network-observatory")
        .build()
        .into()
}

pub fn send_webhook(url: &str, e: &EventRow) -> Result<(), String> {
    agent()
        .post(url)
        .header("Content-Type", "application/json")
        .send(webhook_body(e).to_string())
        .map(|_| ())
        .map_err(|err| format!("{}: {err}", redact(url)))
}

pub fn send_ntfy(url: &str, e: &EventRow) -> Result<(), String> {
    let priority = match e.severity.as_str() {
        "critical" => "urgent",
        "warning" => "high",
        _ => "default",
    };
    agent()
        .post(url)
        .header("Title", ascii(&format!("ONO: {}", e.subject)))
        .header("Priority", priority)
        .header(
            "Tags",
            if e.severity == "info" {
                "information_source"
            } else {
                "warning"
            },
        )
        .send(e.message.as_bytes())
        .map(|_| ())
        .map_err(|err| format!("{}: {err}", redact(url)))
}

/// Send one event by SMTP.
pub fn send_email(cfg: &crate::config::Email, e: &EventRow) -> Result<(), String> {
    use lettre::{
        Message, SmtpTransport, Transport,
        message::{Mailbox, header::ContentType},
        transport::smtp::authentication::Credentials,
    };
    let from: Mailbox = if cfg.from.is_empty() {
        format!("ONO <ono@{}>", cfg.smtp_host)
    } else {
        cfg.from.clone()
    }
    .parse()
    .map_err(|err| format!("from address: {err}"))?;
    let mut msg = Message::builder()
        .from(from)
        .subject(ascii(&format!("[ONO {}] {}", e.severity, e.subject)));
    for to in &cfg.to {
        msg = msg.to(to
            .parse()
            .map_err(|err| format!("to address {to}: {err}"))?);
    }
    let body = format!(
        "{}

{}

Severity: {}
Event: {}
Time: {} (Unix ms)

-- Open Network Observatory",
        e.subject, e.message, e.severity, e.kind, e.ts
    );
    let msg = msg
        .header(ContentType::TEXT_PLAIN)
        .body(body)
        .map_err(|err| err.to_string())?;
    let builder = match cfg.security.as_str() {
        "tls" => SmtpTransport::relay(&cfg.smtp_host),
        "none" => Ok(SmtpTransport::builder_dangerous(&cfg.smtp_host)),
        _ => SmtpTransport::starttls_relay(&cfg.smtp_host),
    }
    .map_err(|err| format!("smtp {}: {err}", cfg.smtp_host))?;
    let mut builder = builder
        .port(cfg.smtp_port)
        .timeout(Some(Duration::from_secs(15)));
    if !cfg.username.is_empty() {
        builder = builder.credentials(Credentials::new(cfg.username.clone(), cfg.password.clone()));
    }
    builder
        .build()
        .send(&msg)
        .map(|_| ())
        .map_err(|err| format!("smtp {}: {err}", cfg.smtp_host))
}

/// Header values must be visible ASCII.
fn ascii(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                '?'
            }
        })
        .take(200)
        .collect()
}

/// Webhook URLs embed secrets in their path: log only scheme and host.
fn redact(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let host = rest.split('/').next().unwrap_or("");
    format!("{}://{host}/…", url.split("://").next().unwrap_or("http"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn refused_port_counts_as_up_and_unroutable_as_down() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let (ok, _) = check(
            "127.0.0.1".parse().unwrap(),
            &[port],
            Duration::from_millis(500),
            false,
        );
        assert!(ok, "connection refused proves the host answers");
        // TEST-NET-1 is never routed.
        let (ok, rtt) = check(
            "192.0.2.1".parse().unwrap(),
            &[9],
            Duration::from_millis(150),
            false,
        );
        assert!(!ok && rtt.is_none());
    }

    #[test]
    fn webhook_body_and_delivery_to_loopback() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/hooks/secret-token", l.local_addr().unwrap());
        let server = thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut buf = vec![0u8; 8192];
            let mut got = Vec::new();
            while !String::from_utf8_lossy(&got).contains("\"content\"") {
                let n = s.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            s.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
            String::from_utf8_lossy(&got).into_owned()
        });
        let e = EventRow {
            id: 7,
            ts: 1,
            kind: "device_down".into(),
            severity: "critical".into(),
            device_id: Some(3),
            subject: "core-sw is down".into(),
            message: "no answer".into(),
            acknowledged: false,
        };
        send_webhook(&url, &e).unwrap();
        let req = server.join().unwrap();
        assert!(req.starts_with("POST /hooks/secret-token"));
        assert!(req.contains("core-sw is down"));
        assert!(!redact(&url).contains("secret-token"));
        assert!(send_webhook("http://127.0.0.1:1/x", &e).is_err());
    }

    #[test]
    fn email_to_loopback_smtp() {
        use std::io::{BufRead, BufReader};
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut w = s.try_clone().unwrap();
            let mut r = BufReader::new(s);
            let mut data = String::new();
            w.write_all(b"220 fake ESMTP\r\n").unwrap();
            let mut in_data = false;
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                if in_data {
                    if line == ".\r\n" {
                        in_data = false;
                        w.write_all(b"250 queued\r\n").unwrap();
                    } else {
                        data.push_str(&line);
                    }
                    continue;
                }
                let cmd = line.to_ascii_uppercase();
                let reply: &[u8] = if cmd.starts_with("EHLO") {
                    b"250-fake\r\n250 8BITMIME\r\n"
                } else if cmd.starts_with("DATA") {
                    in_data = true;
                    b"354 go\r\n"
                } else if cmd.starts_with("QUIT") {
                    w.write_all(b"221 bye\r\n").unwrap();
                    break;
                } else {
                    b"250 ok\r\n"
                };
                w.write_all(reply).unwrap();
            }
            data
        });
        let cfg = crate::config::Email {
            smtp_host: "127.0.0.1".into(),
            smtp_port: port,
            security: "none".into(),
            from: "ono@example.net".into(),
            to: vec!["admin@example.net".into()],
            ..Default::default()
        };
        let e = EventRow {
            id: 1,
            ts: 1,
            kind: "device_down".into(),
            severity: "critical".into(),
            device_id: None,
            subject: "core-sw is down".into(),
            message: "no answer".into(),
            acknowledged: false,
        };
        send_email(&cfg, &e).unwrap();
        let data = server.join().unwrap();
        assert!(
            data.contains("Subject: [ONO critical] core-sw is down"),
            "{data}"
        );
        assert!(data.contains("no answer"));
    }
}
