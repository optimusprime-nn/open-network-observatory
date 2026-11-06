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

/// Day sets as used by maintenance windows and report schedules: "daily",
/// "weekdays", "weekends", "mon", "mon-fri", "sat,sun". Bit 0 = Monday.
pub fn parse_days(days_s: &str) -> Result<u8, String> {
    const NAMES: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
    let day = |d: &str| {
        NAMES
            .iter()
            .position(|n| *n == d.to_ascii_lowercase())
            .ok_or(format!("unknown day {d}"))
    };
    let mut days = 0u8;
    for part in days_s.split(',') {
        match part.to_ascii_lowercase().as_str() {
            "daily" | "every" => days = 0x7f,
            "weekdays" => days |= 0x1f,
            "weekends" => days |= 0x60,
            p if p.contains('-') => {
                let (a, b) = p.split_once('-').unwrap_or((p, p));
                let (a, b) = (day(a)?, day(b)?);
                let mut i = a;
                loop {
                    days |= 1 << i;
                    if i == b {
                        break;
                    }
                    i = (i + 1) % 7;
                }
            }
            p => days |= 1 << day(p)?,
        }
    }
    if days == 0 {
        return Err("no days given".into());
    }
    Ok(days)
}

/// A weekly quiet period in local time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window {
    /// Bit 0 = Monday .. bit 6 = Sunday.
    days: u8,
    start: u32,
    end: u32,
}

impl Window {
    /// "sun 02:00-04:00", "daily 23:30-00:30", "mon-fri 12:00-13:00", "sat,sun 00:00-06:00".
    pub fn parse(s: &str) -> Result<Self, String> {
        let (days_s, times) = s
            .trim()
            .split_once(' ')
            .ok_or("expected \"<days> HH:MM-HH:MM\"")?;
        let days = parse_days(days_s)?;
        let hm = |t: &str| -> Result<u32, String> {
            let (h, m) = t.trim().split_once(':').ok_or("times are HH:MM")?;
            let (h, m): (u32, u32) = (
                h.parse().map_err(|_| "bad hour")?,
                m.parse().map_err(|_| "bad minute")?,
            );
            if h > 23 || m > 59 {
                return Err("time out of range".into());
            }
            Ok(h * 60 + m)
        };
        let (a, b) = times.trim().split_once('-').ok_or("expected HH:MM-HH:MM")?;
        Ok(Self {
            days,
            start: hm(a)?,
            end: hm(b)?,
        })
    }

    /// Whether local `weekday` (0 = Monday) at `minute` of the day is inside.
    /// A window past midnight belongs to the day it starts on.
    pub fn contains(&self, weekday: u32, minute: u32) -> bool {
        let on = |d: u32| self.days & (1 << (d % 7)) != 0;
        if self.start <= self.end {
            on(weekday) && minute >= self.start && minute < self.end
        } else {
            (on(weekday) && minute >= self.start) || (on((weekday + 6) % 7) && minute < self.end)
        }
    }
}

/// Whether now (local time) falls into any configured maintenance window.
pub fn in_maintenance(windows: &[String]) -> bool {
    use chrono::{Datelike, Timelike};
    let now = chrono::Local::now();
    let (wd, minute) = (
        now.weekday().num_days_from_monday(),
        now.hour() * 60 + now.minute(),
    );
    windows
        .iter()
        .filter_map(|w| Window::parse(w).ok())
        .any(|w| w.contains(wd, minute))
}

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
                let mut busy: std::collections::HashSet<i64> = std::collections::HashSet::new();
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
                    store.set_utilization_alert(cfg.alerts.interface_utilization_percent);
                    if cfg.alerts.traffic_threshold_mbps > 0 {
                        let limit = (cfg.alerts.traffic_threshold_mbps * 1_000_000) as i64;
                        let now_busy = store.busy_devices(5, limit).unwrap_or_default();
                        let ids: std::collections::HashSet<i64> =
                            now_busy.iter().map(|d| d.0).collect();
                        for (id, name, bps) in &now_busy {
                            if busy.insert(*id) {
                                store.add_event(
                                    "traffic_high",
                                    Severity::Warning,
                                    Some(*id),
                                    &format!("{name}: {} Mbit/s", bps / 1_000_000),
                                    &format!(
                                        "Average traffic over 5 minutes exceeded {} Mbit/s.",
                                        cfg.alerts.traffic_threshold_mbps
                                    ),
                                );
                            }
                        }
                        busy.retain(|id| {
                            let still = ids.contains(id);
                            if !still {
                                store.add_event(
                                    "traffic_normal",
                                    Severity::Info,
                                    Some(*id),
                                    "Traffic back below threshold",
                                    "Average traffic is below the threshold again.",
                                );
                            }
                            still
                        });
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
    let _ = store.skip_muted();
    if in_maintenance(&cfg.maintenance) {
        // Recorded, not sent: nothing is replayed when the window ends.
        if let Ok(n) = store.skip_all_pending()
            && n > 0
        {
            log::info(format!(
                "maintenance window: {n} notification(s) suppressed"
            ));
        }
        return;
    }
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
            match send_webhook_checked(url, e, cfg.allow_local_destinations) {
                Ok(()) => delivered += 1,
                Err(err) => log::warn(format!("webhook delivery failed: {err}")),
            }
        }
        if !cfg.ntfy.is_empty() {
            match send_ntfy_checked(&cfg.ntfy, e, cfg.allow_local_destinations) {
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

pub(crate) fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .user_agent("open-network-observatory")
        .build()
        .into()
}

/// Refuse destinations that resolve to loopback, link-local (including the
/// 169.254.169.254 cloud metadata service), unspecified or multicast
/// addresses unless `allow_local` is set.
pub fn check_destination(url: &str, allow_local: bool) -> Result<(), String> {
    use std::net::ToSocketAddrs;
    let rest = url
        .strip_prefix("https://")
        .map(|r| (r, 443))
        .or_else(|| url.strip_prefix("http://").map(|r| (r, 80)));
    let Some((rest, default_port)) = rest else {
        return Err("only http(s) URLs are allowed".into());
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, tail) = v6.split_once(']').ok_or("bad IPv6 host")?;
        (
            h.to_string(),
            tail.strip_prefix(':')
                .and_then(|p| p.parse().ok())
                .unwrap_or(default_port),
        )
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => {
                (h.to_string(), p.parse().map_err(|_| "bad port")?)
            }
            _ => (authority.to_string(), default_port),
        }
    };
    if allow_local {
        return Ok(());
    }
    let addrs: Vec<std::net::SocketAddr> = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|err| format!("{host}: {err}"))?
        .collect();
    let local = |ip: IpAddr| match ip {
        IpAddr::V4(v) => {
            v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_multicast()
                || v.is_broadcast()
        }
        IpAddr::V6(v) => {
            v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || (v.segments()[0] & 0xffc0) == 0xfe80
                || v.to_ipv4_mapped()
                    .is_some_and(|m| m.is_loopback() || m.is_link_local())
        }
    };
    if addrs.iter().any(|a| local(a.ip())) {
        return Err(format!(
            "{host} resolves to a loopback or link-local address; set [alerts] allow_local_destinations = true if intended"
        ));
    }
    Ok(())
}

pub fn send_webhook_checked(url: &str, e: &EventRow, allow_local: bool) -> Result<(), String> {
    check_destination(url, allow_local).map_err(|err| format!("{}: {err}", redact(url)))?;
    agent()
        .post(url)
        .header("Content-Type", "application/json")
        .send(webhook_body(e).to_string())
        .map(|_| ())
        .map_err(|err| format!("{}: {err}", redact(url)))
}

pub fn send_ntfy_checked(url: &str, e: &EventRow, allow_local: bool) -> Result<(), String> {
    check_destination(url, allow_local).map_err(|err| format!("{}: {err}", redact(url)))?;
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
    let body = format!(
        "{}\n\n{}\n\nSeverity: {}\nEvent: {}\nTime: {} (Unix ms)\n\n-- Open Network Observatory",
        e.subject, e.message, e.severity, e.kind, e.ts
    );
    send_mail(
        cfg,
        &format!("[ONO {}] {}", e.severity, e.subject),
        body,
        None,
    )
}

/// Send a message by SMTP: plain text, plus an HTML alternative if given.
pub fn send_mail(
    cfg: &crate::config::Email,
    subject: &str,
    text: String,
    html: Option<String>,
) -> Result<(), String> {
    use lettre::{
        Message, SmtpTransport, Transport,
        message::{Mailbox, MultiPart, header::ContentType},
        transport::smtp::authentication::Credentials,
    };
    let from: Mailbox = if cfg.from.is_empty() {
        format!("ONO <ono@{}>", cfg.smtp_host)
    } else {
        cfg.from.clone()
    }
    .parse()
    .map_err(|err| format!("from address: {err}"))?;
    let mut msg = Message::builder().from(from).subject(ascii(subject));
    for to in &cfg.to {
        msg = msg.to(to
            .parse()
            .map_err(|err| format!("to address {to}: {err}"))?);
    }
    let msg = match html {
        Some(html) => msg.multipart(MultiPart::alternative_plain_html(text, html)),
        None => msg.header(ContentType::TEXT_PLAIN).body(text),
    }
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
pub(crate) fn ascii(s: &str) -> String {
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
pub(crate) fn redact(url: &str) -> String {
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
    fn maintenance_windows() {
        let w = Window::parse("sun 02:00-04:00").unwrap();
        assert!(w.contains(6, 3 * 60));
        assert!(!w.contains(6, 4 * 60));
        assert!(!w.contains(5, 3 * 60));
        let night = Window::parse("daily 23:30-00:30").unwrap();
        assert!(night.contains(2, 23 * 60 + 45));
        assert!(
            night.contains(3, 10),
            "past midnight belongs to the previous day"
        );
        let lunch = Window::parse("mon-fri 12:00-13:00").unwrap();
        assert!(lunch.contains(4, 12 * 60 + 30) && !lunch.contains(5, 12 * 60 + 30));
        let wrap = Window::parse("fri-mon 00:00-06:00").unwrap();
        assert!(wrap.contains(0, 60) && wrap.contains(6, 60) && !wrap.contains(2, 60));
        assert!(Window::parse("someday 01:00-02:00").is_err());
        assert!(Window::parse("sun 25:00-26:00").is_err());
        assert!(Window::parse("sun").is_err());
    }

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
        // Loopback destinations are refused unless explicitly allowed (ONO-6).
        assert!(
            send_webhook_checked(&url, &e, false)
                .unwrap_err()
                .contains("loopback")
        );
        send_webhook_checked(&url, &e, true).unwrap();
        let req = server.join().unwrap();
        assert!(req.starts_with("POST /hooks/secret-token"));
        assert!(req.contains("core-sw is down"));
        assert!(!redact(&url).contains("secret-token"));
        assert!(send_webhook_checked("http://127.0.0.1:1/x", &e, true).is_err());
        assert!(check_destination("http://169.254.169.254/latest/meta-data", false).is_err());
        assert!(check_destination("http://[::1]:8080/", false).is_err());
        assert!(check_destination("http://user:pw@127.0.0.1/", false).is_err());
        assert!(check_destination("ftp://example.com/", true).is_err());
        assert!(check_destination("https://192.0.2.10/hook", false).is_ok());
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
