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
    let destinations = cfg.webhooks.len() + usize::from(!cfg.ntfy.is_empty());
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
}
