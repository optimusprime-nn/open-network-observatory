//! Summary reports: rendering (HTML and plain text) and scheduled delivery.

use crate::{config::Config, log, monitor};
use ono_store::{Report, Store};
use std::{
    fmt::Write as _,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

/// A report schedule in local time: "daily 08:00", "mon 07:30",
/// "weekdays 18:00", "mon,thu 09:00".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Schedule {
    days: u8,
    minute: u32,
}

/// A scheduled report is still sent if the service was busy or asleep for
/// up to this many minutes after its time.
const GRACE_MINUTES: u32 = 10;

impl Schedule {
    pub fn parse(s: &str) -> Result<Self, String> {
        let (days, time) = s
            .trim()
            .split_once(' ')
            .ok_or("expected \"<days> HH:MM\", e.g. \"daily 08:00\"")?;
        let days = monitor::parse_days(days)?;
        let (h, m) = time.trim().split_once(':').ok_or("time is HH:MM")?;
        let (h, m): (u32, u32) = (
            h.parse().map_err(|_| "bad hour")?,
            m.parse().map_err(|_| "bad minute")?,
        );
        if h > 23 || m > 59 {
            return Err("time out of range".into());
        }
        Ok(Self {
            days,
            minute: h * 60 + m,
        })
    }

    fn on(&self, weekday: u32) -> bool {
        self.days & (1 << (weekday % 7)) != 0
    }

    /// Minutes since this schedule fired, if local `weekday` (0 = Monday)
    /// and `minute` of the day fall within its grace period.
    pub fn due(&self, weekday: u32, minute: u32) -> Option<u32> {
        (self.on(weekday) && minute >= self.minute && minute < self.minute + GRACE_MINUTES)
            .then(|| minute - self.minute)
    }

    /// Hours the report fired on `weekday` covers: back to the previous
    /// scheduled day, so "daily" covers 24 hours and "mon" a week.
    pub fn period_hours(&self, weekday: u32) -> i64 {
        (1..=7)
            .find(|back| self.on((weekday + 7 - back) % 7))
            .map_or(168, |d| i64::from(d) * 24)
    }
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

pub fn bytes(n: i64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB", "PB"];
    let mut v = n.max(0) as f64;
    let mut i = 0;
    while v >= 1000.0 && i < units.len() - 1 {
        v /= 1000.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", units[i])
    }
}

pub fn local_time(ms: i64) -> String {
    use chrono::TimeZone;
    chrono::Local.timestamp_millis_opt(ms).single().map_or_else(
        || ms.to_string(),
        |t| t.format("%Y-%m-%d %H:%M").to_string(),
    )
}

fn period(r: &Report) -> String {
    format!("{} to {}", local_time(r.from_ms), local_time(r.to_ms))
}

/// A remote collector's bytes in the report period (zero when it reported none).
fn collector_bytes(r: &Report, id: i64) -> i64 {
    r.collector_traffic
        .iter()
        .find(|t| t.collector_id == id)
        .map_or(0, |t| t.bytes)
}

/// What the remote collectors carried in the period, when there are any:
/// " Remote collectors: 1.2 GB more."
fn remote_traffic(r: &Report) -> String {
    if r.collectors.is_empty() {
        return String::new();
    }
    let total: i64 = r.collector_traffic.iter().map(|t| t.bytes.max(0)).sum();
    format!(" Remote collectors: {} more.", bytes(total))
}

fn top_name(t: &ono_store::TopRow) -> String {
    match &t.label {
        Some(l) => format!("{l} ({})", t.key),
        None => t.key.clone(),
    }
}

fn conversation(t: &ono_store::TopRow) -> String {
    let peer = match (&t.peer_label, &t.peer) {
        (Some(l), Some(p)) => format!("{l} ({p})"),
        (None, Some(p)) => p.clone(),
        _ => String::new(),
    };
    let port = match (t.protocol, t.port) {
        (Some(6), Some(p)) if p > 0 => format!(" tcp/{p}"),
        (Some(17), Some(p)) if p > 0 => format!(" udp/{p}"),
        (Some(pr), _) => format!(" proto {pr}"),
        _ => String::new(),
    };
    format!("{} → {peer}{port}", top_name(t))
}

/// A plain-text summary, used for email bodies and chat webhooks.
pub fn render_text(r: &Report, title: &str) -> String {
    let mut o = String::new();
    let i = &r.inventory;
    let e = &r.events;
    let _ = writeln!(o, "{title}\n{}\n", period(r));
    let _ = writeln!(
        o,
        "Devices: {} ({} up, {} down), {} new",
        i.devices,
        i.up,
        i.down,
        i.new_devices.len()
    );
    let _ = writeln!(
        o,
        "Events: {} ({} critical, {} warning, {} info)",
        e.total, e.critical, e.warning, e.info
    );
    let _ = writeln!(
        o,
        "Traffic: {} in {} flows.{}",
        bytes(r.traffic.bytes),
        r.traffic.flows,
        remote_traffic(r)
    );
    let worst: Vec<_> = r
        .availability
        .iter()
        .filter(|a| a.uptime < 99.95)
        .take(10)
        .collect();
    if !worst.is_empty() {
        let _ = writeln!(o, "\nLeast available:");
        for a in worst {
            let _ = writeln!(o, "  {:>6.2}%  {}", a.uptime, a.name);
        }
    }
    let failing: Vec<_> = r
        .services
        .iter()
        .filter(|s| s.state == "down" || s.uptime.is_some_and(|u| u < 99.95))
        .take(10)
        .collect();
    if !failing.is_empty() {
        let _ = writeln!(o, "\nServices:");
        for s in failing {
            let _ = writeln!(
                o,
                "  {:>7}  {}{}",
                s.uptime.map(|u| format!("{u:.2}%")).unwrap_or_default(),
                s.name,
                if s.state == "down" { " (down now)" } else { "" }
            );
        }
    }
    if !r.collectors.is_empty() {
        let _ = writeln!(o, "\nRemote collectors:");
        for c in &r.collectors {
            let state = match c.last_seen_ms {
                None => "never reported".to_string(),
                Some(_) if c.silent => "SILENT".to_string(),
                Some(_) => format!(
                    "{} devices, {} down, {} of traffic",
                    c.devices,
                    c.down,
                    bytes(collector_bytes(r, c.id))
                ),
            };
            let _ = writeln!(o, "  {}: {state}", c.name);
        }
    }
    let broken: Vec<_> = r.compliance.iter().filter(|c| c.failing > 0).collect();
    if !broken.is_empty() {
        let _ = writeln!(o, "\nCompliance:");
        for c in broken.iter().take(10) {
            let _ = writeln!(
                o,
                "  {} ({}): {} failing{}",
                c.name,
                c.severity,
                c.failing,
                if c.failing_names.is_empty() {
                    String::new()
                } else {
                    format!(": {}", c.failing_names.join(", "))
                }
            );
        }
    }
    let backups: Vec<_> = r
        .config_backups
        .iter()
        .filter(|b| b.failing || b.changes > 0)
        .take(10)
        .collect();
    if !backups.is_empty() {
        let _ = writeln!(o, "\nConfiguration backups:");
        for b in backups {
            let what = if b.failing {
                format!("failing: {}", b.last_detail.as_deref().unwrap_or(""))
            } else {
                format!("{} change(s)", b.changes)
            };
            let _ = writeln!(o, "  {}  {what}", b.name);
        }
    }
    if !i.down_devices.is_empty() {
        let _ = writeln!(o, "\nDown now:");
        for d in i.down_devices.iter().take(10) {
            let _ = writeln!(o, "  {} {}", d.name, d.ip.as_deref().unwrap_or(""));
        }
    }
    if !r.traffic.top_talkers.is_empty() {
        let _ = writeln!(o, "\nTop talkers:");
        for t in r.traffic.top_talkers.iter().take(5) {
            let _ = writeln!(o, "  {:>10}  {}", bytes(t.bytes), top_name(t));
        }
    }
    if !e.notable.is_empty() {
        let _ = writeln!(o, "\nRecent alerts:");
        for ev in e.notable.iter().take(10) {
            let _ = writeln!(
                o,
                "  {} [{}] {}",
                local_time(ev.ts),
                ev.severity,
                ev.subject
            );
        }
    }
    o
}

fn table(o: &mut String, heads: &[&str], rows: Vec<Vec<String>>) {
    if rows.is_empty() {
        o.push_str("<p class=muted>None.</p>");
        return;
    }
    o.push_str("<table><tr>");
    for h in heads {
        let _ = write!(o, "<th>{}</th>", esc(h));
    }
    o.push_str("</tr>");
    for r in rows {
        o.push_str("<tr>");
        for c in r {
            let _ = write!(o, "<td>{}</td>", esc(&c));
        }
        o.push_str("</tr>");
    }
    o.push_str("</table>");
}

/// A self-contained HTML page (no scripts, no external resources), for
/// email and for download from the dashboard.
pub fn render_html(r: &Report, title: &str) -> String {
    let i = &r.inventory;
    let e = &r.events;
    let mut o = String::new();
    let _ = write!(
        o,
        "<!doctype html><html><head><meta charset=utf-8><title>{t}</title><style>\
body{{font:14px/1.45 -apple-system,Segoe UI,Roboto,sans-serif;color:#1d232b;background:#fff;max-width:960px;margin:24px auto;padding:0 16px}}\
h1{{font-size:22px;margin:0}}h2{{font-size:16px;margin:28px 0 8px;border-bottom:1px solid #dde2e8;padding-bottom:4px}}\
.muted{{color:#66707c}}.tiles{{display:flex;flex-wrap:wrap;gap:10px;margin:16px 0}}\
.tile{{border:1px solid #dde2e8;border-radius:8px;padding:10px 14px;min-width:130px}}.tile b{{display:block;font-size:20px}}\
table{{border-collapse:collapse;width:100%}}th,td{{text-align:left;padding:5px 8px;border-bottom:1px solid #eef1f4;vertical-align:top}}\
th{{font-weight:600;color:#3f4853;background:#f6f8fa}}.bad{{color:#b42318}}\
@media print{{body{{margin:0}}}}</style></head><body><h1>{t}</h1><div class=muted>{p} · generated {g}</div>",
        t = esc(title),
        p = esc(&period(r)),
        g = esc(&local_time(r.generated_ms))
    );
    let tile = |o: &mut String, label: &str, value: String, bad: bool| {
        let _ = write!(
            o,
            "<div class=tile><b{}>{}</b><span class=muted>{}</span></div>",
            if bad { " class=bad" } else { "" },
            esc(&value),
            esc(label)
        );
    };
    o.push_str("<div class=tiles>");
    tile(&mut o, "devices", i.devices.to_string(), false);
    tile(&mut o, "down now", i.down.to_string(), i.down > 0);
    tile(
        &mut o,
        "new devices",
        i.new_devices.len().to_string(),
        false,
    );
    tile(
        &mut o,
        "critical events",
        e.critical.to_string(),
        e.critical > 0,
    );
    tile(&mut o, "warnings", e.warning.to_string(), false);
    tile(&mut o, "traffic", bytes(r.traffic.bytes), false);
    o.push_str("</div>");

    o.push_str("<h2>Availability (monitored devices)</h2>");
    table(
        &mut o,
        &["Device", "Site", "Uptime", "Checks", "Avg RTT"],
        r.availability
            .iter()
            .take(50)
            .map(|a| {
                vec![
                    a.name.clone(),
                    a.site.clone().unwrap_or_default(),
                    format!("{:.2}%", a.uptime),
                    a.checks.to_string(),
                    a.avg_rtt_ms
                        .map(|v| format!("{v:.1} ms"))
                        .unwrap_or_default(),
                ]
            })
            .collect(),
    );
    if !r.services.is_empty() {
        o.push_str("<h2>Services</h2>");
        table(
            &mut o,
            &[
                "Check",
                "Device",
                "Now",
                "Uptime",
                "Avg response",
                "Certificate",
            ],
            r.services
                .iter()
                .take(100)
                .map(|s| {
                    vec![
                        format!("{} ({} {})", s.name, s.kind, s.target),
                        s.device.clone().unwrap_or_default(),
                        s.state.clone(),
                        s.uptime.map(|u| format!("{u:.2}%")).unwrap_or_default(),
                        s.avg_rtt_ms
                            .map(|v| format!("{v:.0} ms"))
                            .unwrap_or_default(),
                        s.cert_expires_ms
                            .map(|t| format!("expires {}", local_time(t)))
                            .unwrap_or_default(),
                    ]
                })
                .collect(),
        );
    }
    if !r.collectors.is_empty() {
        o.push_str("<h2>Remote collectors</h2>");
        table(
            &mut o,
            &[
                "Collector",
                "State",
                "Devices",
                "Down",
                "Traffic",
                "Last report",
            ],
            r.collectors
                .iter()
                .map(|c| {
                    vec![
                        c.name.clone(),
                        match c.last_seen_ms {
                            None => "never reported".into(),
                            Some(_) if c.silent => "silent".into(),
                            Some(_) => "reporting".into(),
                        },
                        c.devices.to_string(),
                        c.down.to_string(),
                        bytes(collector_bytes(r, c.id)),
                        c.last_seen_ms.map(local_time).unwrap_or_default(),
                    ]
                })
                .collect(),
        );
    }
    if !r.compliance.is_empty() {
        o.push_str("<h2>Compliance</h2>");
        table(
            &mut o,
            &["Rule", "Severity", "Passing", "Failing", "Failing devices"],
            r.compliance
                .iter()
                .take(100)
                .map(|c| {
                    vec![
                        c.name.clone(),
                        c.severity.clone(),
                        c.passing.to_string(),
                        c.failing.to_string(),
                        c.failing_names.join(", "),
                    ]
                })
                .collect(),
        );
    }
    if !r.config_backups.is_empty() {
        o.push_str("<h2>Configuration backups</h2>");
        table(
            &mut o,
            &["Backup", "Device", "Changes", "Last fetch", "Result"],
            r.config_backups
                .iter()
                .take(100)
                .map(|b| {
                    vec![
                        b.name.clone(),
                        b.device.clone().unwrap_or_default(),
                        b.changes.to_string(),
                        b.last_ms.map(local_time).unwrap_or_default(),
                        match b.last_ok {
                            Some(true) => "ok".into(),
                            Some(false) => {
                                format!("failed: {}", b.last_detail.as_deref().unwrap_or(""))
                            }
                            None => "not run yet".into(),
                        },
                    ]
                })
                .collect(),
        );
    }
    let dev_rows = |list: &[ono_store::ReportDevice], seen: bool| {
        list.iter()
            .map(|d| {
                vec![
                    d.name.clone(),
                    d.ip.clone().unwrap_or_default(),
                    d.kind.clone(),
                    d.site.clone().unwrap_or_default(),
                    local_time(if seen { d.last_seen } else { d.first_seen }),
                ]
            })
            .collect::<Vec<_>>()
    };
    o.push_str("<h2>Down now</h2>");
    table(
        &mut o,
        &["Device", "Address", "Kind", "Site", "Last seen"],
        dev_rows(&i.down_devices, true),
    );
    o.push_str("<h2>New devices</h2>");
    table(
        &mut o,
        &["Device", "Address", "Kind", "Site", "First seen"],
        dev_rows(&i.new_devices, false),
    );
    if i.sites.iter().any(|s| s.site.is_some()) {
        o.push_str("<h2>Sites</h2>");
        table(
            &mut o,
            &["Site", "Devices", "Up", "Down"],
            i.sites
                .iter()
                .map(|s| {
                    vec![
                        s.site.clone().unwrap_or_else(|| "(no site)".into()),
                        s.devices.to_string(),
                        s.up.to_string(),
                        s.down.to_string(),
                    ]
                })
                .collect(),
        );
    }
    o.push_str("<h2>Alerts</h2>");
    table(
        &mut o,
        &["Time", "Severity", "Subject"],
        e.notable
            .iter()
            .map(|ev| vec![local_time(ev.ts), ev.severity.clone(), ev.subject.clone()])
            .collect(),
    );
    if !e.by_kind.is_empty() {
        let _ = write!(
            o,
            "<p class=muted>All events: {}</p>",
            esc(&e
                .by_kind
                .iter()
                .map(|(k, n)| format!("{k} {n}"))
                .collect::<Vec<_>>()
                .join(", "))
        );
    }
    let t = &r.traffic;
    let _ = write!(
        o,
        "<h2>Traffic</h2><p>{} in {} packets and {} flows.{}</p>",
        esc(&bytes(t.bytes)),
        t.packets,
        t.flows,
        esc(&remote_traffic(r))
    );
    o.push_str("<h3>Top talkers</h3>");
    table(
        &mut o,
        &["Address", "Bytes", "Flows"],
        t.top_talkers
            .iter()
            .map(|x| vec![top_name(x), bytes(x.bytes), x.flows.to_string()])
            .collect(),
    );
    o.push_str("<h3>Top conversations</h3>");
    table(
        &mut o,
        &["Conversation", "Bytes", "Flows"],
        t.top_conversations
            .iter()
            .map(|x| vec![conversation(x), bytes(x.bytes), x.flows.to_string()])
            .collect(),
    );
    o.push_str("<h3>Top services</h3>");
    table(
        &mut o,
        &["Protocol/port", "Bytes", "Flows"],
        t.top_ports
            .iter()
            .map(|x| vec![x.key.clone(), bytes(x.bytes), x.flows.to_string()])
            .collect(),
    );
    o.push_str("<p class=muted>Open Network Observatory</p></body></html>");
    o
}

/// Send a report to the destinations enabled in `[reports]`. Returns one
/// message per failed destination; an empty list with `sent == 0` means
/// nothing is configured.
pub fn deliver(cfg: &Config, report: &Report, title: &str) -> (usize, Vec<String>) {
    let (mut sent, mut errors) = (0, Vec::new());
    let a = &cfg.alerts;
    let text = render_text(report, title);
    if cfg.reports.email && a.email.configured() {
        match monitor::send_mail(
            &a.email,
            title,
            text.clone(),
            Some(render_html(report, title)),
        ) {
            Ok(()) => sent += 1,
            Err(e) => errors.push(format!("email: {e}")),
        }
    }
    if cfg.reports.webhooks {
        let short: String = text.chars().take(1900).collect();
        let body = serde_json::json!({ "text": text, "content": short, "report": report });
        for url in &a.webhooks {
            let r = monitor::check_destination(url, a.allow_local_destinations)
                .map_err(|e| format!("{}: {e}", monitor::redact(url)))
                .and_then(|()| {
                    monitor::agent()
                        .post(url)
                        .header("Content-Type", "application/json")
                        .send(body.to_string())
                        .map(|_| ())
                        .map_err(|e| format!("{}: {e}", monitor::redact(url)))
                });
            match r {
                Ok(()) => sent += 1,
                Err(e) => errors.push(format!("webhook {e}")),
            }
        }
    }
    if cfg.reports.ntfy {
        let i = &report.inventory;
        let msg = format!(
            "{} devices, {} down, {} new. {} critical / {} warning events. {} traffic.",
            i.devices,
            i.down,
            i.new_devices.len(),
            report.events.critical,
            report.events.warning,
            bytes(report.traffic.bytes)
        );
        for url in std::iter::once(&a.ntfy).filter(|u| !u.is_empty()) {
            let r = monitor::check_destination(url, a.allow_local_destinations)
                .map_err(|e| format!("{}: {e}", monitor::redact(url)))
                .and_then(|()| {
                    monitor::agent()
                        .post(url)
                        .header("Title", monitor::ascii(title))
                        .header("Tags", "bar_chart")
                        .send(msg.as_bytes())
                        .map(|_| ())
                        .map_err(|e| format!("{}: {e}", monitor::redact(url)))
                });
            match r {
                Ok(()) => sent += 1,
                Err(e) => errors.push(format!("ntfy {e}")),
            }
        }
    }
    (sent, errors)
}

pub fn title(hours: i64) -> String {
    match hours {
        24 => "ONO daily report".into(),
        168 => "ONO weekly report".into(),
        h if h % 24 == 0 => format!("ONO report ({} days)", h / 24),
        h => format!("ONO report ({h} hours)"),
    }
}

/// Fire due schedules. Each (schedule, slot) is claimed in the database
/// first, so restarts and a second instance on the same database do not
/// send twice.
pub fn spawn(config: Arc<RwLock<Config>>, store: Arc<Store>, shutdown: Arc<AtomicBool>) {
    let _ = thread::Builder::new()
        .name("ono-reports".into())
        .spawn(move || {
            while !shutdown.load(Ordering::Relaxed) {
                for _ in 0..30 {
                    if shutdown.load(Ordering::Relaxed) {
                        return;
                    }
                    thread::sleep(Duration::from_secs(1));
                }
                let cfg = config.read().map(|c| c.clone()).unwrap_or_default();
                run_due(&cfg, &store, chrono::Local::now());
            }
        });
}

pub fn run_due(cfg: &Config, store: &Store, now: chrono::DateTime<chrono::Local>) -> usize {
    use chrono::{Datelike, Timelike};
    let (wd, minute) = (
        now.weekday().num_days_from_monday(),
        now.hour() * 60 + now.minute(),
    );
    let mut fired = 0;
    for s in &cfg.reports.schedules {
        let Ok(sched) = Schedule::parse(s) else {
            continue;
        };
        let Some(late) = sched.due(wd, minute) else {
            continue;
        };
        let slot = (now.timestamp_millis() / 60_000 - i64::from(late)) * 60_000;
        if !store.claim_report_slot(s, slot).unwrap_or(false) {
            continue;
        }
        fired += 1;
        let hours = sched.period_hours(wd);
        match store.report(hours, cfg.online_window_ms()) {
            Ok(r) => {
                let (sent, errors) = deliver(cfg, &r, &title(hours));
                for e in &errors {
                    log::warn(format!("report \"{s}\": {e}"));
                }
                if sent == 0 && errors.is_empty() {
                    log::warn(format!(
                        "report \"{s}\": no destination enabled in [reports] / [alerts]"
                    ));
                }
            }
            Err(e) => log::warn(format!("report \"{s}\": {e}")),
        }
    }
    fired
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedules() {
        let d = Schedule::parse("daily 08:00").unwrap();
        assert_eq!(d.due(2, 8 * 60), Some(0));
        assert_eq!(d.due(2, 8 * 60 + 9), Some(9));
        assert_eq!(d.due(2, 8 * 60 + 10), None);
        assert_eq!(d.due(2, 7 * 60 + 59), None);
        assert_eq!(d.period_hours(3), 24);
        let w = Schedule::parse("mon 07:30").unwrap();
        assert_eq!(w.due(0, 7 * 60 + 30), Some(0));
        assert_eq!(w.due(1, 7 * 60 + 30), None);
        assert_eq!(w.period_hours(0), 168);
        let mt = Schedule::parse("mon,thu 09:00").unwrap();
        assert_eq!(mt.period_hours(0), 96, "thu -> mon");
        assert_eq!(mt.period_hours(3), 72, "mon -> thu");
        assert_eq!(
            Schedule::parse("weekdays 18:00").unwrap().period_hours(0),
            72,
            "fri -> mon"
        );
        for bad in ["08:00", "daily", "daily 24:00", "funday 08:00", "daily 8"] {
            assert!(Schedule::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn scheduled_report_is_delivered_once() {
        use std::io::{Read, Write};
        let dir = tempfile::tempdir().unwrap();
        let store =
            Store::open(dir.path().join("t.db"), ono_store::StoreConfig::default()).unwrap();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut cfg = Config::default();
        cfg.alerts.webhooks = vec![format!("http://{}/hook", l.local_addr().unwrap())];
        cfg.alerts.allow_local_destinations = true;
        cfg.reports.webhooks = true;
        let now = chrono::Local::now();
        {
            use chrono::Timelike;
            cfg.reports.schedules = vec![format!("daily {:02}:{:02}", now.hour(), now.minute())];
        }
        let server = thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let (mut got, mut buf) = (Vec::new(), [0u8; 8192]);
            while !String::from_utf8_lossy(&got).contains("\"report\"") {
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
        assert_eq!(run_due(&cfg, &store, now), 1);
        let body = server.join().unwrap();
        assert!(body.contains("ONO daily report"), "{body}");
        assert_eq!(run_due(&cfg, &store, now), 0, "same slot is not sent twice");
    }

    #[test]
    fn rendering_escapes_network_text() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            Store::open(dir.path().join("t.db"), ono_store::StoreConfig::default()).unwrap();
        store.add_event(
            "test",
            ono_store::Severity::Critical,
            None,
            "<script>alert(1)</script>",
            "x",
        );
        store.flush();
        let r = store.report(24, 3_600_000).unwrap();
        let html = render_html(&r, "T");
        assert!(!html.contains("<script>"), "{html}");
        assert!(html.contains("&lt;script&gt;"));
        assert!(render_text(&r, "T").contains("[critical] <script>"));
    }

    #[test]
    fn helpers() {
        assert_eq!(bytes(999), "999 B");
        assert_eq!(bytes(1_500_000), "1.5 MB");
        assert_eq!(
            esc("<a href=\"x\">&'"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;"
        );
        assert_eq!(title(24), "ONO daily report");
        assert_eq!(title(72), "ONO report (3 days)");
    }
}
