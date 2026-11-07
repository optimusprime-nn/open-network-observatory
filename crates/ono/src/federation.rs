//! Federation: this ONO as a remote collector reporting to a central ONO,
//! and the central's side of receiving reports.
//!
//! A remote sends `POST /api/v1/federation/report` every
//! `federation.interval_seconds` with its collector token: its devices
//! (name, address, type, site, up/down), a summary of its own counts, and
//! the events since the last report. The central answers with the last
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
        })
        .collect();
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
    let (body, last_sent, nd, ne, scanned) = build_report(store, online_window_ms, after)?;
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
                    let r = push_once(&fed, &store, window);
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

#[cfg(test)]
mod tests;
