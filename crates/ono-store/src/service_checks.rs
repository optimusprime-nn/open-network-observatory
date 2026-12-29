//! Service checks: definitions, state, hourly history and their events.
//!
//! The probes themselves live in the `ono` binary; this module stores what
//! to check and what happened. `options` is an opaque JSON string here.

use crate::{
    Result, Severity, Store,
    monitor::{device_name, emit},
    now_ms,
};
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

pub const SERVICE_KINDS: [&str; 4] = ["http", "tcp", "tls", "dns"];
/// Most checks one database holds.
pub const MAX_SERVICE_CHECKS: i64 = 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewService {
    pub device_id: Option<i64>,
    pub name: String,
    pub kind: String,
    pub target: String,
    pub options: String,
    pub interval_s: i64,
    pub timeout_ms: i64,
    pub fail_threshold: i64,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ServiceRow {
    pub id: i64,
    pub device_id: Option<i64>,
    pub device_name: Option<String>,
    pub name: String,
    pub kind: String,
    pub target: String,
    /// JSON object.
    pub options: String,
    pub interval_s: i64,
    pub timeout_ms: i64,
    pub fail_threshold: i64,
    pub enabled: bool,
    pub created_ms: i64,
    /// "up", "down" or "unknown" (not checked yet, or disabled).
    pub state: String,
    pub state_since: Option<i64>,
    pub fails: i64,
    pub last_ms: Option<i64>,
    pub last_ok: Option<bool>,
    pub last_rtt_ms: Option<i64>,
    pub last_detail: Option<String>,
    pub cert_expires_ms: Option<i64>,
    /// Percent of checks that succeeded in the last 24 hours / 7 days.
    pub uptime_24h: Option<f64>,
    pub uptime_7d: Option<f64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ServiceResult {
    pub ok: bool,
    pub rtt_ms: Option<i64>,
    /// Short human-readable outcome ("HTTP 200", "connection refused").
    pub detail: String,
    /// Certificate expiry seen by a TLS (or HTTPS) check.
    pub cert_expires_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ServicePoint {
    pub t: i64,
    pub checks: i64,
    pub ok: i64,
    pub avg_rtt_ms: Option<f64>,
}

fn uptime_sql(window: &str) -> String {
    format!(
        "(SELECT CASE WHEN SUM(h.checks) > 0 THEN 100.0 * SUM(h.ok) / SUM(h.checks) END
          FROM service_history h WHERE h.check_id = s.id AND h.bucket_ms >= {window})"
    )
}

fn columns() -> String {
    format!(
        "s.id, s.device_id, (SELECT COALESCE(d.label, d.sys_name, d.hostname, d.primary_ip) FROM devices d WHERE d.id = s.device_id),
         s.name, s.kind, s.target, s.options, s.interval_s, s.timeout_ms, s.fail_threshold, s.enabled, s.created_ms,
         s.state, s.state_since, s.fails, s.last_ms, s.last_ok, s.last_rtt_ms, s.last_detail, s.cert_expires_ms,
         {}, {}",
        uptime_sql("?1 - 86400000"),
        uptime_sql("?1 - 604800000")
    )
}

fn row(r: &rusqlite::Row) -> rusqlite::Result<ServiceRow> {
    Ok(ServiceRow {
        id: r.get(0)?,
        device_id: r.get(1)?,
        device_name: r.get(2)?,
        name: r.get(3)?,
        kind: r.get(4)?,
        target: r.get(5)?,
        options: r.get(6)?,
        interval_s: r.get(7)?,
        timeout_ms: r.get(8)?,
        fail_threshold: r.get(9)?,
        enabled: r.get(10)?,
        created_ms: r.get(11)?,
        state: r.get(12)?,
        state_since: r.get(13)?,
        fails: r.get(14)?,
        last_ms: r.get(15)?,
        last_ok: r.get(16)?,
        last_rtt_ms: r.get(17)?,
        last_detail: r.get(18)?,
        cert_expires_ms: r.get(19)?,
        uptime_24h: r.get(20)?,
        uptime_7d: r.get(21)?,
    })
}

fn check_new(s: &NewService) -> Result<()> {
    let bad = |m: &str| Err(crate::err(m.to_string()));
    if !SERVICE_KINDS.contains(&s.kind.as_str()) {
        return bad("kind must be http, tcp, tls or dns");
    }
    if s.name.trim().is_empty() || s.name.chars().count() > 100 {
        return bad("name: 1-100 characters");
    }
    if s.target.is_empty() || s.target.len() > 2000 {
        return bad("target: 1-2000 characters");
    }
    if s.options.len() > 4000 {
        return bad("options too large");
    }
    if !(30..=86_400).contains(&s.interval_s) {
        return bad("interval_s: 30-86400");
    }
    if !(200..=30_000).contains(&s.timeout_ms) {
        return bad("timeout_ms: 200-30000");
    }
    if !(1..=20).contains(&s.fail_threshold) {
        return bad("fail_threshold: 1-20");
    }
    Ok(())
}

impl Store {
    pub fn create_service(&self, s: &NewService) -> Result<i64> {
        check_new(s)?;
        self.write_now(|c| {
            let n: i64 = c.query_row("SELECT COUNT(*) FROM service_checks", [], |r| r.get(0))?;
            if n >= MAX_SERVICE_CHECKS {
                return Err(crate::err(format!(
                    "at most {MAX_SERVICE_CHECKS} service checks"
                )));
            }
            if let Some(d) = s.device_id {
                let exists = c
                    .query_row("SELECT 1 FROM devices WHERE id = ?1", [d], |_| Ok(()))
                    .optional()?
                    .is_some();
                if !exists {
                    return Err(crate::err(format!("no device {d}")));
                }
            }
            c.execute(
                "INSERT INTO service_checks(device_id, name, kind, target, options, interval_s, timeout_ms,
                    fail_threshold, enabled, created_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    s.device_id,
                    s.name.trim(),
                    s.kind,
                    s.target,
                    s.options,
                    s.interval_s,
                    s.timeout_ms,
                    s.fail_threshold,
                    s.enabled,
                    now_ms()
                ],
            )?;
            Ok(c.last_insert_rowid())
        })
    }

    /// Replace a check's definition. A changed kind, target or options
    /// resets its state (the old results described something else).
    pub fn update_service(&self, id: i64, s: &NewService) -> Result<bool> {
        check_new(s)?;
        self.write_now(|c| {
            let old: Option<(String, String, String)> = c
                .query_row(
                    "SELECT kind, target, options FROM service_checks WHERE id = ?1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some(old) = old else { return Ok(false) };
            let reset = old != (s.kind.clone(), s.target.clone(), s.options.clone()) || !s.enabled;
            c.execute(
                "UPDATE service_checks SET device_id = ?2, name = ?3, kind = ?4, target = ?5, options = ?6,
                    interval_s = ?7, timeout_ms = ?8, fail_threshold = ?9, enabled = ?10
                 WHERE id = ?1",
                params![
                    id,
                    s.device_id,
                    s.name.trim(),
                    s.kind,
                    s.target,
                    s.options,
                    s.interval_s,
                    s.timeout_ms,
                    s.fail_threshold,
                    s.enabled
                ],
            )?;
            if reset {
                c.execute(
                    "UPDATE service_checks SET state = 'unknown', state_since = NULL, fails = 0,
                        last_ms = NULL, last_ok = NULL, last_rtt_ms = NULL, last_detail = NULL,
                        cert_expires_ms = NULL, cert_warned = 0
                     WHERE id = ?1",
                    [id],
                )?;
            }
            Ok(true)
        })
    }

    pub fn delete_service(&self, id: i64) -> Result<bool> {
        self.write_now(|c| Ok(c.execute("DELETE FROM service_checks WHERE id = ?1", [id])? > 0))
    }

    /// All checks, or those of one device; down first, then by name.
    pub fn services(&self, device: Option<i64>) -> Result<Vec<ServiceRow>> {
        self.read(|c| {
            c.prepare_cached(&format!(
                "SELECT {} FROM service_checks s WHERE (?2 IS NULL OR s.device_id = ?2)
                 ORDER BY s.state <> 'down', s.name COLLATE NOCASE, s.id",
                columns()
            ))?
            .query_map(params![now_ms(), device], row)?
            .collect()
        })
    }

    pub fn service(&self, id: i64) -> Result<Option<ServiceRow>> {
        self.read(|c| {
            c.query_row(
                &format!("SELECT {} FROM service_checks s WHERE s.id = ?2", columns()),
                params![now_ms(), id],
                row,
            )
            .optional()
        })
    }

    /// Enabled checks whose interval has passed at `now`.
    pub fn due_services(&self, now: i64) -> Result<Vec<ServiceRow>> {
        self.read(|c| {
            c.prepare_cached(&format!(
                "SELECT {} FROM service_checks s
                 WHERE s.enabled = 1 AND (s.last_ms IS NULL OR s.last_ms + s.interval_s * 1000 <= ?1)
                 ORDER BY COALESCE(s.last_ms, 0) LIMIT 200",
                columns()
            ))?
            .query_map([now], row)?
            .collect()
        })
    }

    /// Store one result: history, state changes and their events.
    /// `cert_warn_ms`: raise a warning once when a certificate expires
    /// within this many milliseconds (cleared again after renewal).
    pub fn record_service(
        &self,
        id: i64,
        r: &ServiceResult,
        at: i64,
        cert_warn_ms: Option<i64>,
    ) -> Result<()> {
        self.write_now(|c| {
            let tx = c.unchecked_transaction()?;
            let cur: Option<(String, i64, i64, String, Option<i64>, bool)> = tx
                .query_row(
                    "SELECT state, fails, fail_threshold, name, device_id, cert_warned FROM service_checks WHERE id = ?1",
                    [id],
                    |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?, x.get(3)?, x.get(4)?, x.get(5)?)),
                )
                .optional()?;
            let Some((state, fails, threshold, name, device, warned)) = cur else {
                return Ok(());
            };
            let label = match device {
                Some(d) => format!("{} ({name})", device_name(&tx, d)?),
                None => name.clone(),
            };
            let bucket = at - at.rem_euclid(3_600_000);
            tx.execute(
                "INSERT INTO service_history(check_id, bucket_ms, checks, ok, rtt_sum) VALUES (?1, ?2, 1, ?3, ?4)
                 ON CONFLICT(check_id, bucket_ms) DO UPDATE SET checks = checks + 1, ok = ok + excluded.ok,
                    rtt_sum = rtt_sum + excluded.rtt_sum",
                params![id, bucket, r.ok as i64, if r.ok { r.rtt_ms.unwrap_or(0) } else { 0 }],
            )?;
            let detail: String = r.detail.chars().take(300).collect();
            let fails = if r.ok { 0 } else { fails + 1 };
            let new_state = if r.ok {
                "up"
            } else if fails >= threshold {
                "down"
            } else if state == "unknown" {
                "unknown"
            } else {
                state.as_str()
            };
            tx.execute(
                "UPDATE service_checks SET fails = ?2, last_ms = ?3, last_ok = ?4, last_rtt_ms = ?5,
                    last_detail = ?6, cert_expires_ms = COALESCE(?7, cert_expires_ms),
                    state = ?8, state_since = CASE WHEN state = ?8 THEN state_since ELSE ?3 END
                 WHERE id = ?1",
                params![id, fails, at, r.ok, r.rtt_ms, detail, r.cert_expires_ms, new_state],
            )?;
            if new_state == "down" && state != "down" {
                emit(
                    &tx,
                    at,
                    "service_down",
                    Severity::Critical,
                    device,
                    &format!("{label} is failing"),
                    &format!("{name}: {detail} ({fails} checks in a row)."),
                )?;
            } else if new_state == "up" && state == "down" {
                emit(
                    &tx,
                    at,
                    "service_up",
                    Severity::Info,
                    device,
                    &format!("{label} is working again"),
                    &format!("{name}: {detail}."),
                )?;
            }
            if let (Some(exp), Some(warn)) = (r.cert_expires_ms, cert_warn_ms) {
                let soon = exp - at <= warn;
                if soon && !warned && exp > at {
                    let days = (exp - at) / 86_400_000;
                    emit(
                        &tx,
                        at,
                        "cert_expiring",
                        Severity::Warning,
                        device,
                        &format!("{label}: certificate expires in {days} days"),
                        &format!("The TLS certificate checked by {name} expires in {days} days."),
                    )?;
                }
                if soon != warned {
                    tx.execute(
                        "UPDATE service_checks SET cert_warned = ?2 WHERE id = ?1",
                        params![id, soon],
                    )?;
                }
            }
            tx.commit()?;
            Ok(())
        })
    }

    /// Hourly history for the last `days`.
    pub fn service_history(&self, id: i64, days: i64) -> Result<Vec<ServicePoint>> {
        let since = now_ms() - days.clamp(1, 90) * 86_400_000;
        self.read(|c| {
            c.prepare_cached(
                "SELECT bucket_ms, checks, ok, rtt_sum FROM service_history WHERE check_id = ?1 AND bucket_ms >= ?2 ORDER BY bucket_ms",
            )?
            .query_map(params![id, since], |r| {
                let ok: i64 = r.get(2)?;
                let sum: i64 = r.get(3)?;
                Ok(ServicePoint {
                    t: r.get(0)?,
                    checks: r.get(1)?,
                    ok,
                    avg_rtt_ms: (ok > 0).then_some(sum as f64 / ok as f64),
                })
            })?
            .collect()
        })
    }

    /// (total, down, certificates expiring within `warn_ms`) for the overview.
    pub fn service_counts(&self, warn_ms: i64) -> Result<(i64, i64, i64)> {
        let now = now_ms();
        self.read(|c| {
            c.query_row(
                "SELECT COUNT(*), COALESCE(SUM(state = 'down'), 0),
                    COALESCE(SUM(cert_expires_ms IS NOT NULL AND cert_expires_ms - ?1 <= ?2), 0)
                 FROM service_checks WHERE enabled = 1",
                params![now, warn_ms],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
        })
    }
}
