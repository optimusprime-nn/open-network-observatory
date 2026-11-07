//! Syslog storage: messages attributed to inventory devices by source address.

use crate::{Job, Result, Store, monitor};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::Serialize;

/// Kept at most; the oldest rows beyond this are pruned during maintenance.
pub const MAX_SYSLOG_ROWS: i64 = 500_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyslogMessage {
    pub ts: i64,
    pub source_ip: String,
    pub facility: Option<u8>,
    /// RFC 5424 severity 0 (emergency) .. 7 (debug).
    pub severity: Option<u8>,
    pub host: Option<String>,
    pub app: Option<String>,
    pub message: String,
    /// Also record an event for this message (decided by the receiver,
    /// which applies severity thresholds and rate limits).
    pub raise_event: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct LogRow {
    pub id: i64,
    pub ts: i64,
    pub source_ip: String,
    pub device_id: Option<i64>,
    pub device: Option<String>,
    pub facility: Option<u8>,
    pub severity: Option<u8>,
    pub host: Option<String>,
    pub app: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Default)]
pub struct LogQuery {
    pub device_id: Option<i64>,
    pub source_ip: Option<String>,
    /// Only messages at this severity or more severe (numerically ≤).
    pub max_severity: Option<u8>,
    pub text: Option<String>,
    pub limit: i64,
    /// Only messages from devices at these sites (a site-limited user).
    pub sites: Option<Vec<String>>,
}

pub const SEVERITY_NAMES: [&str; 8] = [
    "emergency",
    "alert",
    "critical",
    "error",
    "warning",
    "notice",
    "info",
    "debug",
];

pub(crate) fn insert(tx: &Transaction, msgs: &[SyslogMessage]) -> rusqlite::Result<()> {
    for m in msgs {
        let device: Option<i64> = tx
            .prepare_cached("SELECT device_id FROM addresses WHERE ip = ?1")?
            .query_row([&m.source_ip], |r| r.get(0))
            .optional()?
            .flatten();
        tx.prepare_cached(
            "INSERT INTO syslog(ts, source_ip, device_id, facility, severity, host, app, message)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?
        .execute(params![
            m.ts,
            m.source_ip,
            device,
            m.facility,
            m.severity,
            m.host,
            m.app,
            m.message
        ])?;
        if m.raise_event {
            let sev = match m.severity {
                Some(0..=2) => monitor::Severity::Critical,
                _ => monitor::Severity::Warning,
            };
            let who = match device {
                Some(id) => monitor::device_name(tx, id)?,
                None => m.host.clone().unwrap_or_else(|| m.source_ip.clone()),
            };
            let level = m
                .severity
                .map_or("log", |s| SEVERITY_NAMES[usize::from(s.min(7))]);
            let mut text: String = m.message.chars().take(300).collect();
            if let Some(app) = &m.app {
                text = format!("{app}: {text}");
            }
            monitor::emit(
                tx,
                m.ts,
                "syslog",
                sev,
                device,
                &format!("{who}: syslog {level}"),
                &text,
            )?;
        }
    }
    Ok(())
}

pub(crate) fn prune(conn: &rusqlite::Connection, now: i64) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM syslog WHERE ts < ?1", [now - 30 * 86_400_000])?;
    let max_id: Option<i64> = conn.query_row("SELECT MAX(id) FROM syslog", [], |r| r.get(0))?;
    if let Some(max) = max_id {
        conn.execute("DELETE FROM syslog WHERE id <= ?1", [max - MAX_SYSLOG_ROWS])?;
    }
    Ok(())
}

impl Store {
    /// Queue syslog messages; never blocks (drops are counted with the
    /// other storage queue drops).
    pub fn submit_syslog(&self, msgs: Vec<SyslogMessage>) -> bool {
        self.try_job(Job::Syslog(msgs))
    }

    /// The device currently holding an address, if any.
    pub fn device_for_ip(&self, ip: &str) -> Result<Option<i64>> {
        self.read(|c| {
            c.query_row("SELECT device_id FROM addresses WHERE ip = ?1", [ip], |r| {
                r.get(0)
            })
            .optional()
            .map(Option::flatten)
        })
    }

    pub fn logs(&self, q: &LogQuery) -> Result<Vec<LogRow>> {
        let text = q
            .text
            .as_ref()
            .filter(|t| !t.is_empty())
            .map(|t| format!("%{t}%"));
        let sites = crate::site_param(q.sites.as_deref());
        self.read(|c| {
            c.prepare_cached(&format!(
                "SELECT l.id, l.ts, l.source_ip, l.device_id,
                    COALESCE(d.label, d.sys_name, d.hostname, d.primary_ip), l.facility, l.severity, l.host, l.app, l.message
                 FROM syslog l LEFT JOIN devices d ON d.id = l.device_id
                 WHERE (?1 IS NULL OR l.device_id = ?1) AND (?2 IS NULL OR l.source_ip = ?2)
                    AND (?3 IS NULL OR l.severity <= ?3)
                    AND (?4 IS NULL OR l.message LIKE ?4 OR l.app LIKE ?4 OR l.host LIKE ?4)
                    AND {}
                 ORDER BY l.id DESC LIMIT ?5",
                crate::groups::device_at_sites("?6", "l.device_id")
            ))?
            .query_map(params![q.device_id, q.source_ip, q.max_severity, text, q.limit.clamp(1, 5000), sites], |r| {
                Ok(LogRow {
                    id: r.get(0)?,
                    ts: r.get(1)?,
                    source_ip: r.get(2)?,
                    device_id: r.get(3)?,
                    device: r.get(4)?,
                    facility: r.get(5)?,
                    severity: r.get(6)?,
                    host: r.get(7)?,
                    app: r.get(8)?,
                    message: r.get(9)?,
                })
            })?
            .collect()
        })
    }
}
