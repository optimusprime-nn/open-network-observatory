//! Federation: this ONO as a remote collector reporting to a central ONO,
//! and the central's side of receiving reports.
//!
//! A remote sends `POST /api/v1/federation/report` every
//! `federation.interval_seconds` with its collector token: its devices
//! (name, address, type, site, tags, up/down) and the map links between
//! them, a summary of its own counts, its per-minute traffic since the last
//! good report with its top lists for the last hour, and the events since
//! the last report. The central answers with the last
//! event id it stored; only then does the remote move its cursor, so a
//! report that fails is sent again and nothing is lost or doubled. The
//! first report starts at the newest event (history is not replayed).
//!
//! HTTPS is required unless the central is on a loopback address. A
//! self-signed central is trusted through `federation.ca_file` (its
//! certificate); redirects are not followed.

use crate::{config::Federation, log};
use ono_store::{RemoteDevice, Store};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    io::Read,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

/// Events per report; more wait for the next one.
const EVENTS_PER_REPORT: i64 = 500;
/// Devices per report.
const DEVICES_PER_REPORT: i64 = 5000;
/// Rows per top list, and the window they cover.
const TOP_ROWS: i64 = 20;
const TOP_MINUTES: i64 = 60;
/// Traffic minutes sent again for late flow records.
const TRAFFIC_OVERLAP_MS: i64 = 5 * 60_000;
/// Largest report body the central accepts.
pub const MAX_REPORT_BYTES: usize = 8 * 1024 * 1024;

/// `https://host[:port]` (a path is allowed), or `http://` to a loopback
/// address; no credentials in the URL.
pub fn check_central_url(url: &str) -> Result<(), String> {
    let u = url.trim();
    let (scheme, rest) = u.split_once("://").ok_or("expected https://host[:port]")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || u.contains(char::is_whitespace) {
        return Err("expected https://host[:port] with no credentials".into());
    }
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        authority.rsplit_once(':').map_or(authority, |(h, _)| h)
    };
    match scheme {
        "https" => Ok(()),
        "http" if is_loopback(host) => Ok(()),
        "http" => Err("use https:// (plain http only to a loopback address)".into()),
        _ => Err("expected https://".into()),
    }
}

fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Where the last report stands, for the dashboard.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Status {
    pub central: String,
    pub last_attempt_ms: Option<i64>,
    pub last_ok_ms: Option<i64>,
    pub last_error: Option<String>,
    pub devices_sent: usize,
    pub events_sent: usize,
}

pub type SharedStatus = Arc<Mutex<Status>>;

/// `http(s)://host[:port][/path]` without credentials: a link to a
/// collector's own dashboard.
pub fn check_dashboard_url(url: &str) -> Result<(), String> {
    let u = url.trim();
    let rest = u
        .strip_prefix("https://")
        .or_else(|| u.strip_prefix("http://"))
        .ok_or("expected http:// or https://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty()
        || authority.contains('@')
        || u.len() > 300
        || u.chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '"' || c == '<' || c == '>')
    {
        return Err(
            "expected http(s)://host[:port][/path], at most 300 characters, no credentials".into(),
        );
    }
    Ok(())
}

/// One row of a collector's top list: like a local top-list row, without
/// the collector's own device ids.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct TopEntry {
    pub key: String,
    pub label: Option<String>,
    pub peer: Option<String>,
    pub peer_label: Option<String>,
    pub protocol: Option<i64>,
    pub port: Option<i64>,
    pub bytes: i64,
    pub packets: i64,
    pub flows: i64,
}

/// A collector's top lists over its last `minutes`.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(default)]
pub struct TopLists {
    pub minutes: i64,
    pub talkers: Vec<TopEntry>,
    pub conversations: Vec<TopEntry>,
    pub ports: Vec<TopEntry>,
    pub protocols: Vec<TopEntry>,
}

fn clip(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

impl TopLists {
    /// Bounded and cleaned, as the central stores it: at most 50 rows per
    /// list, short printable text, no negative counts.
    pub fn clean(mut self) -> Self {
        self.minutes = self.minutes.clamp(1, 1440);
        for list in [
            &mut self.talkers,
            &mut self.conversations,
            &mut self.ports,
            &mut self.protocols,
        ] {
            list.truncate(50);
            for e in list.iter_mut() {
                e.key = clip(&e.key, 80);
                e.peer = e.peer.as_deref().map(|v| clip(v, 80));
                e.label = e.label.as_deref().map(|v| clip(v, 200));
                e.peer_label = e.peer_label.as_deref().map(|v| clip(v, 200));
                e.protocol = e.protocol.filter(|p| (0..=255).contains(p));
                e.port = e.port.filter(|p| (0..=65535).contains(p));
                e.bytes = e.bytes.max(0);
                e.packets = e.packets.max(0);
                e.flows = e.flows.max(0);
            }
        }
        self
    }
}

/// The traffic part of a report.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TrafficReport {
    pub series: Vec<ono_store::SeriesPoint>,
    pub top: Option<TopLists>,
}

/// What the central answers.
#[derive(Debug, Deserialize)]
struct Answer {
    ack: i64,
}

/// A report: this collector's devices, summary and new events.
pub fn build_report(
    store: &Store,
    online_window_ms: i64,
    after: i64,
    traffic_since_ms: Option<i64>,
    dashboard_url: &str,
) -> Result<(Value, i64, usize, usize, i64), String> {
    fn e(x: impl ToString) -> String {
        x.to_string()
    }
    let devices: Vec<RemoteDevice> = store
        .devices("", DEVICES_PER_REPORT, 0, online_window_ms)
        .map_err(e)?
        .into_iter()
        .map(|d| RemoteDevice {
            id: d.id,
            name: d.name,
            kind: d.kind,
            ip: d.ip,
            mac: d.mac,
            vendor: d.vendor,
            site: d.site,
            status: d.status,
            last_seen: d.last_seen,
            snmp: d.snmp,
            tags: d.tags,
        })
        .collect();
    let sent: std::collections::HashSet<i64> = devices.iter().map(|d| d.id).collect();
    let links: Vec<ono_store::RemoteLink> = store
        .topology(online_window_ms, 5)
        .map_err(e)?
        .edges
        .into_iter()
        .filter(|l| sent.contains(&l.from) && sent.contains(&l.to))
        .take(ono_store::MAX_REPORT_LINKS)
        .map(|l| ono_store::RemoteLink {
            from: l.from,
            to: l.to,
            kind: l.kind,
            from_port: l.from_port,
            to_port: l.to_port,
            confidence: l.confidence,
            bytes_per_s: l.bytes_per_s,
        })
        .collect();
    // Minutes since the last good report (again from a little earlier, for
    // late records), or the last hour; at most a day.
    let now = ono_store::now_ms();
    let since = traffic_since_ms.map_or(now - 60 * 60_000, |t| t - TRAFFIC_OVERLAP_MS);
    let minutes = ((now - since) / 60_000 + 1).clamp(1, 1440);
    let series = store.series(minutes, None).map_err(e)?;
    let top = |by| -> Result<Vec<TopEntry>, String> {
        Ok(store
            .top(by, TOP_MINUTES, TOP_ROWS)
            .map_err(e)?
            .into_iter()
            .map(|r| TopEntry {
                key: r.key,
                label: r.label,
                peer: r.peer,
                peer_label: r.peer_label,
                protocol: r.protocol,
                port: r.port,
                bytes: r.bytes,
                packets: r.packets,
                flows: r.flows,
            })
            .collect())
    };
    use ono_store::TopBy;
    let traffic = TrafficReport {
        series,
        top: Some(TopLists {
            minutes: TOP_MINUTES,
            talkers: top(TopBy::Talkers)?,
            conversations: top(TopBy::Conversations)?,
            ports: top(TopBy::Ports)?,
            protocols: top(TopBy::Protocols)?,
        }),
    };
    let (events, scanned) = store.events_after(after, EVENTS_PER_REPORT).map_err(e)?;
    let last_sent = events.last().map_or(after, |x| x.id);
    let ov = store.overview(online_window_ms).map_err(e)?;
    let summary = json!({
        "devices": ov.devices,
        "devices_up": ov.devices_up,
        "snmp_devices": ov.snmp_devices,
        "links": ov.links,
        "exporters": ov.exporters,
        "flows_last_hour": ov.flows_last_hour,
        "bytes_last_hour": ov.bytes_last_hour,
        "open_alerts": store.open_alerts().map_err(e)?,
    });
    let (nd, ne) = (devices.len(), events.len());
    let body = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "summary": summary,
        "devices": devices,
        "events": events,
        "links": links,
        "traffic": traffic,
        "dashboard_url": (!dashboard_url.trim().is_empty()).then(|| dashboard_url.trim()),
    });
    Ok((body, last_sent, nd, ne, scanned))
}

fn agent(cfg: &Federation) -> Result<ureq::Agent, String> {
    let mut b = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(30)))
        .max_redirects(0)
        .http_status_as_error(false)
        .user_agent(concat!(
            "open-network-observatory/",
            env!("CARGO_PKG_VERSION")
        ));
    if !cfg.ca_file.is_empty() {
        let pem = std::fs::read(&cfg.ca_file).map_err(|e| format!("{}: {e}", cfg.ca_file))?;
        let certs: Vec<_> = ureq::tls::parse_pem(&pem)
            .filter_map(|i| match i {
                Ok(ureq::tls::PemItem::Certificate(c)) => Some(c),
                _ => None,
            })
            .collect();
        if certs.is_empty() {
            return Err(format!("{}: no certificate in the file", cfg.ca_file));
        }
        b = b.tls_config(
            ureq::tls::TlsConfig::builder()
                .root_certs(ureq::tls::RootCerts::new_with_certs(&certs))
                .build(),
        );
    }
    Ok(b.build().into())
}

/// Send one report and move the cursor when the central acknowledges it.
pub fn push_once(
    cfg: &Federation,
    store: &Store,
    online_window_ms: i64,
    traffic_since_ms: Option<i64>,
) -> Result<(usize, usize), String> {
    check_central_url(&cfg.central_url)?;
    let token = cfg.token()?;
    if token.is_empty() {
        return Err("no collector token".into());
    }
    let after = match store.federation_cursor().map_err(|e| e.to_string())? {
        Some(c) => c,
        // First report: start now, do not replay history.
        None => {
            let now = store.last_event_id().map_err(|e| e.to_string())?;
            store
                .set_federation_cursor(now)
                .map_err(|e| e.to_string())?;
            now
        }
    };
    let (body, last_sent, nd, ne, scanned) = build_report(
        store,
        online_window_ms,
        after,
        traffic_since_ms,
        &cfg.dashboard_url,
    )?;
    let url = format!(
        "{}/api/v1/federation/report",
        cfg.central_url.trim().trim_end_matches('/')
    );
    let mut res = agent(cfg)?
        .post(&url)
        .header("Authorization", format!("Bearer {token}"))
        .header("Content-Type", "application/json")
        .send(body.to_string())
        .map_err(|e| crate::checks::http_error(&e))?;
    let status = res.status().as_u16();
    let mut text = String::new();
    let _ = res
        .body_mut()
        .as_reader()
        .take(64 * 1024)
        .read_to_string(&mut text);
    if status == 401 || status == 403 {
        return Err(format!(
            "HTTP {status}: the central refused the collector token"
        ));
    }
    if !(200..300).contains(&status) {
        let why = serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|v| v["error"].as_str().map(String::from))
            .unwrap_or_default();
        return Err(format!("HTTP {status} {why}").trim().to_string());
    }
    let answer: Answer =
        serde_json::from_str(&text).map_err(|e| format!("unexpected answer: {e}"))?;
    // Everything sent was stored: continue after what was looked at.
    // Otherwise continue after what the central acknowledged.
    let next = if answer.ack >= last_sent {
        scanned
    } else {
        answer.ack.max(after)
    };
    store
        .set_federation_cursor(next)
        .map_err(|e| e.to_string())?;
    Ok((nd, ne))
}

/// Report to the central at the configured interval (remote side), and
/// mark silent collectors (central side).
pub fn spawn(
    config: Arc<RwLock<crate::config::Config>>,
    store: Arc<Store>,
    status: SharedStatus,
    shutdown: Arc<AtomicBool>,
) {
    thread::Builder::new()
        .name("ono-federation".into())
        .spawn(move || {
            thread::sleep(Duration::from_secs(10));
            let mut since_sweep = u64::MAX / 2;
            let mut since_push = u64::MAX / 2;
            while !shutdown.load(Ordering::Relaxed) {
                let (fed, window) = config
                    .read()
                    .map(|c| (c.federation.clone(), c.online_window_ms()))
                    .unwrap_or_default();
                if since_sweep >= 60 {
                    since_sweep = 0;
                    let silent_ms = (fed.silent_after_minutes.max(2) * 60_000) as i64;
                    if let Err(e) = store.sweep_collectors(silent_ms, ono_store::now_ms()) {
                        log::warn(format!("federation: {e}"));
                    }
                }
                if fed.enabled() && since_push >= fed.interval_seconds {
                    since_push = 0;
                    let now = ono_store::now_ms();
                    let last_ok = status.lock().ok().and_then(|s| s.last_ok_ms);
                    let r = push_once(&fed, &store, window, last_ok);
                    if let Ok(mut s) = status.lock() {
                        s.central.clone_from(&fed.central_url);
                        s.last_attempt_ms = Some(now);
                        match &r {
                            Ok((d, e)) => {
                                s.last_ok_ms = Some(now);
                                s.last_error = None;
                                s.devices_sent = *d;
                                s.events_sent = *e;
                            }
                            Err(e) => {
                                // Log only a change of error, not every retry.
                                if s.last_error.as_deref() != Some(e.as_str()) {
                                    log::warn(format!("federation: report to central failed: {e}"));
                                }
                                s.last_error = Some(e.clone());
                            }
                        }
                    }
                }
                thread::sleep(Duration::from_secs(1));
                since_sweep += 1;
                since_push += 1;
            }
        })
        .expect("spawn federation thread");
}

pub mod queries;

#[cfg(test)]
mod tests;
