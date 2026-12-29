//! Availability monitoring, events and alert bookkeeping.
//!
//! The monitor in the daemon probes devices and submits [`CheckResult`]s;
//! the writer applies a small state machine (`fail_threshold` consecutive
//! failures → down, one success → up), keeps hourly availability buckets,
//! and records events. Notification delivery reads pending events back.

use crate::{Job, Result, Store, now_ms};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::Serialize;

/// Kinds monitored automatically unless the user opts a device out.
pub const AUTO_MONITORED: &str = "'router','firewall','switch','access_point','server'";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "info" => Self::Info,
            "warning" => Self::Warning,
            "critical" => Self::Critical,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorTarget {
    pub device_id: i64,
    pub ip: String,
    pub name: String,
    /// Known open TCP ports, used when ICMP is unavailable or blocked.
    pub ports: Vec<u16>,
    pub state: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckResult {
    pub device_id: i64,
    pub ok: bool,
    pub rtt_ms: Option<u32>,
    pub checked_ms: i64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct EventRow {
    pub id: i64,
    pub ts: i64,
    pub kind: String,
    pub severity: String,
    pub device_id: Option<i64>,
    pub subject: String,
    pub message: String,
    pub acknowledged: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct AvailabilityPoint {
    pub t: i64,
    pub checks: i64,
    pub ok: i64,
    pub avg_rtt_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct AvailabilitySummary {
    pub state: String,
    pub state_since: Option<i64>,
    pub last_rtt_ms: Option<i64>,
    pub last_check_ms: Option<i64>,
    pub monitored: bool,
    pub monitored_auto: bool,
    /// Notifications for this device are suppressed until then.
    pub muted_until: Option<i64>,
    pub uptime_24h: Option<f64>,
    pub uptime_7d: Option<f64>,
    pub points: Vec<AvailabilityPoint>,
}

/// Filter for [`Store::events`].
#[derive(Debug, Clone, Default)]
pub struct EventQuery {
    pub since_ms: Option<i64>,
    pub device_id: Option<i64>,
    pub kind: Option<String>,
    pub unacknowledged: bool,
    pub min_severity: Option<Severity>,
    pub limit: i64,
    /// Only events of devices at these sites (a site-limited user).
    pub sites: Option<Vec<String>>,
}

pub(crate) fn emit(
    tx: &Transaction,
    ts: i64,
    kind: &str,
    severity: Severity,
    device_id: Option<i64>,
    subject: &str,
    message: &str,
) -> rusqlite::Result<()> {
    tx.prepare_cached(
        "INSERT INTO events(ts, kind, severity, device_id, subject, message) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?
    .execute(params![ts, kind, severity.as_str(), device_id, subject, message])?;
    Ok(())
}

pub(crate) fn device_name(tx: &Transaction, id: i64) -> rusqlite::Result<String> {
    tx.query_row(
        "SELECT COALESCE(label, sys_name, hostname, primary_ip, primary_mac, 'device ' || id) FROM devices WHERE id = ?1",
        [id],
        |r| r.get(0),
    )
    .optional()
    .map(|n| n.unwrap_or_else(|| format!("device {id}")))
}

/// Whether a device is monitored (user choice, else infrastructure kinds).
pub(crate) fn is_monitored(tx: &Transaction, id: i64) -> rusqlite::Result<bool> {
    tx.query_row(
        &format!(
            "SELECT COALESCE(monitored, kind IN ({AUTO_MONITORED})) FROM devices WHERE id = ?1"
        ),
        [id],
        |r| r.get::<_, bool>(0),
    )
    .optional()
    .map(|v| v.unwrap_or(false))
}

pub(crate) fn apply_checks(
    tx: &Transaction,
    results: &[CheckResult],
    fail_threshold: u32,
) -> rusqlite::Result<()> {
    let threshold = i64::from(fail_threshold.max(1));
    for r in results {
        let row: Option<(String, i64)> = tx
            .query_row(
                "SELECT state, fail_count FROM devices WHERE id = ?1",
                [r.device_id],
                |x| Ok((x.get(0)?, x.get(1)?)),
            )
            .optional()?;
        let Some((state, fails)) = row else { continue };
        let bucket = r.checked_ms - r.checked_ms.rem_euclid(3_600_000);
        tx.prepare_cached(
            "INSERT INTO availability(device_id, bucket_ms, checks, ok, rtt_sum) VALUES (?1, ?2, 1, ?3, ?4)
             ON CONFLICT(device_id, bucket_ms) DO UPDATE SET checks = checks + 1, ok = ok + excluded.ok,
                rtt_sum = rtt_sum + excluded.rtt_sum",
        )?
        .execute(params![r.device_id, bucket, r.ok as i64, r.rtt_ms.unwrap_or(0)])?;
        let name = device_name(tx, r.device_id)?;
        if r.ok {
            tx.execute(
                "UPDATE devices SET fail_count = 0, last_rtt_ms = ?2, last_check_ms = ?3,
                    last_seen = MAX(last_seen, ?3),
                    state = 'up', state_since = CASE WHEN state = 'up' THEN state_since ELSE ?3 END
                 WHERE id = ?1",
                params![r.device_id, r.rtt_ms, r.checked_ms],
            )?;
            if state == "down" {
                emit(
                    tx,
                    r.checked_ms,
                    "device_up",
                    Severity::Info,
                    Some(r.device_id),
                    &format!("{name} is back up"),
                    &match r.rtt_ms {
                        Some(ms) => format!("{name} answered again ({ms} ms)."),
                        None => format!("{name} answered again."),
                    },
                )?;
            }
        } else {
            let fails = fails + 1;
            let goes_down = fails >= threshold && state != "down";
            tx.execute(
                "UPDATE devices SET fail_count = ?2, last_check_ms = ?3,
                    state = CASE WHEN ?4 THEN 'down' ELSE state END,
                    state_since = CASE WHEN ?4 THEN ?3 ELSE state_since END
                 WHERE id = ?1",
                params![r.device_id, fails, r.checked_ms, goes_down],
            )?;
            if goes_down {
                emit(
                    tx,
                    r.checked_ms,
                    "device_down",
                    Severity::Critical,
                    Some(r.device_id),
                    &format!("{name} is down"),
                    &format!("{name} did not answer {fails} consecutive checks."),
                )?;
            }
        }
    }
    Ok(())
}

/// Flag exporters that stopped sending, and clear the flag when they resume.
pub(crate) fn exporter_sweep(
    tx: &Transaction,
    silent_after_ms: i64,
    now: i64,
) -> rusqlite::Result<()> {
    let cut = now - silent_after_ms;
    let gone: Vec<(i64, String, i64, i64)> = tx
        .prepare_cached("SELECT id, ip, source_id, last_seen FROM exporters WHERE silent = 0 AND last_seen < ?1")?
        .query_map([cut], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for (id, ip, source, last) in gone {
        tx.execute("UPDATE exporters SET silent = 1 WHERE id = ?1", [id])?;
        let minutes = (now - last) / 60_000;
        emit(
            tx,
            now,
            "exporter_silent",
            Severity::Warning,
            None,
            &format!("NetFlow exporter {ip} went silent"),
            &format!("No flow packets from {ip} (source ID {source}) for {minutes} minutes."),
        )?;
    }
    let back: Vec<(i64, String)> = tx
        .prepare_cached("SELECT id, ip FROM exporters WHERE silent = 1 AND last_seen >= ?1")?
        .query_map([cut], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for (id, ip) in back {
        tx.execute("UPDATE exporters SET silent = 0 WHERE id = ?1", [id])?;
        emit(
            tx,
            now,
            "exporter_resumed",
            Severity::Info,
            None,
            &format!("NetFlow exporter {ip} is sending again"),
            "Flow packets are arriving again.",
        )?;
    }
    Ok(())
}

fn event_row(r: &rusqlite::Row) -> rusqlite::Result<EventRow> {
    Ok(EventRow {
        id: r.get(0)?,
        ts: r.get(1)?,
        kind: r.get(2)?,
        severity: r.get(3)?,
        device_id: r.get(4)?,
        subject: r.get(5)?,
        message: r.get(6)?,
        acknowledged: r.get(7)?,
    })
}

fn severities_at_least(min: Option<Severity>) -> &'static str {
    match min {
        None | Some(Severity::Info) => "'info','warning','critical'",
        Some(Severity::Warning) => "'warning','critical'",
        Some(Severity::Critical) => "'critical'",
    }
}

impl Store {
    /// Devices to check: user-monitored, or infrastructure kinds by default.
    pub fn monitor_targets(&self) -> Result<Vec<MonitorTarget>> {
        self.read(|c| {
            c.prepare_cached(&format!(
                "SELECT d.id, d.primary_ip, COALESCE(d.label, d.sys_name, d.hostname, d.primary_ip), d.state,
                    (SELECT group_concat(port) FROM services s WHERE s.device_id = d.id)
                 FROM devices d
                 WHERE d.primary_ip IS NOT NULL AND COALESCE(d.monitored, d.kind IN ({AUTO_MONITORED})) = 1"
            ))?
            .query_map([], |r| {
                let ports: Option<String> = r.get(4)?;
                Ok(MonitorTarget {
                    device_id: r.get(0)?,
                    ip: r.get(1)?,
                    name: r.get(2)?,
                    state: r.get(3)?,
                    ports: ports
                        .unwrap_or_default()
                        .split(',')
                        .filter_map(|p| p.parse().ok())
                        .collect(),
                })
            })?
            .collect()
        })
    }

    /// Submit monitor results (blocking send; low rate).
    pub fn record_checks(&self, results: Vec<CheckResult>, fail_threshold: u32) {
        self.send(Job::Checks(results, fail_threshold));
    }

    /// Check exporters for silence longer than `silent_after_ms`.
    pub fn sweep_exporters(&self, silent_after_ms: i64) {
        self.send(Job::ExporterSweep(silent_after_ms));
    }

    /// Record an event produced outside the writer (e.g. a notification test).
    pub fn add_event(
        &self,
        kind: &str,
        severity: Severity,
        device_id: Option<i64>,
        subject: &str,
        message: &str,
    ) {
        self.send(Job::Event {
            kind: kind.into(),
            severity,
            device_id,
            subject: subject.into(),
            message: message.into(),
        });
    }

    pub fn events(&self, q: &EventQuery) -> Result<Vec<EventRow>> {
        self.read(|c| {
            c.prepare_cached(&format!(
                "SELECT id, ts, kind, severity, device_id, subject, message, acknowledged FROM events
                 WHERE ts >= ?1 AND (?2 IS NULL OR device_id = ?2) AND (?3 IS NULL OR kind = ?3)
                    AND (?4 = 0 OR acknowledged = 0) AND severity IN ({}) AND {}
                 ORDER BY id DESC LIMIT ?5",
                severities_at_least(q.min_severity),
                crate::groups::device_at_sites("?6", "device_id")
            ))?
            .query_map(
                params![
                    q.since_ms.unwrap_or(0),
                    q.device_id,
                    q.kind,
                    q.unacknowledged,
                    q.limit.clamp(1, 5000),
                    crate::site_param(q.sites.as_deref())
                ],
                event_row,
            )?
            .collect()
        })
    }

    /// Unacknowledged warning/critical events.
    pub fn open_alerts(&self) -> Result<i64> {
        self.read(|c| {
            c.query_row(
                "SELECT COUNT(*) FROM events WHERE acknowledged = 0 AND severity IN ('warning','critical')",
                [],
                |r| r.get(0),
            )
        })
    }

    /// Acknowledge the given events, or all when `ids` is empty.
    pub fn ack_events(&self, ids: &[i64]) -> Result<usize> {
        self.write_now(|c| {
            if ids.is_empty() {
                return c.execute(
                    "UPDATE events SET acknowledged = 1 WHERE acknowledged = 0",
                    [],
                );
            }
            let mut n = 0;
            for id in ids {
                n += c.execute("UPDATE events SET acknowledged = 1 WHERE id = ?1", [id])?;
            }
            Ok(n)
        })
    }

    /// Events not yet handed to the notifier, oldest first.
    pub fn pending_notifications(&self, min: Severity, limit: i64) -> Result<Vec<EventRow>> {
        self.read(|c| {
            c.prepare_cached(&format!(
                "SELECT id, ts, kind, severity, device_id, subject, message, acknowledged FROM events
                 WHERE notified = 0 AND severity IN ({}) ORDER BY id LIMIT ?1",
                severities_at_least(Some(min))
            ))?
            .query_map([limit.clamp(1, 500)], event_row)?
            .collect()
        })
    }

    /// Mark events as delivered (or deliberately skipped).
    pub fn mark_notified(&self, ids: &[i64]) -> Result<()> {
        self.write_now(|c| {
            for id in ids {
                c.execute("UPDATE events SET notified = 1 WHERE id = ?1", [id])?;
            }
            Ok(())
        })
    }

    /// Mark everything below `min` as handled so it is never sent.
    pub fn skip_below(&self, min: Severity) -> Result<()> {
        let below = match min {
            Severity::Info => return Ok(()),
            Severity::Warning => "'info'",
            Severity::Critical => "'info','warning'",
        };
        self.write_now(|c| {
            c.execute(
                &format!(
                    "UPDATE events SET notified = 1 WHERE notified = 0 AND severity IN ({below})"
                ),
                [],
            )?;
            Ok(())
        })
    }

    /// Suppress notifications for a device until `until` (ms); `None` unmutes.
    pub fn set_muted(&self, id: i64, until: Option<i64>) -> Result<bool> {
        self.write_now(|c| {
            Ok(c.execute(
                "UPDATE devices SET muted_until = ?2 WHERE id = ?1",
                params![id, until],
            )? > 0)
        })
    }

    /// Mark pending events of muted devices as handled (never sent).
    pub fn skip_muted(&self) -> Result<usize> {
        self.write_now(|c| {
            c.execute(
                "UPDATE events SET notified = 1 WHERE notified = 0 AND EXISTS
                    (SELECT 1 FROM devices d WHERE d.id = events.device_id AND d.muted_until > events.ts)",
                [],
            )
        })
    }

    /// Mark every pending event as handled (maintenance window).
    pub fn skip_all_pending(&self) -> Result<usize> {
        self.write_now(|c| c.execute("UPDATE events SET notified = 1 WHERE notified = 0", []))
    }

    /// Devices whose average traffic over the last `minutes` exceeds
    /// `threshold_bps` (bits/s): (id, name, bits/s).
    pub fn busy_devices(
        &self,
        minutes: i64,
        threshold_bps: i64,
    ) -> Result<Vec<(i64, String, i64)>> {
        let secs = minutes.clamp(1, 60) * 60;
        let since = now_ms() - secs * 1000;
        self.read(|c| {
            c.prepare_cached(
                "SELECT a.device_id, COALESCE(d.label, d.sys_name, d.hostname, d.primary_ip, 'device ' || d.id),
                    SUM(t.bytes) * 8 / ?2
                 FROM traffic_minutes t JOIN addresses a ON a.ip = t.src OR a.ip = t.dst
                 JOIN devices d ON d.id = a.device_id
                 WHERE t.bucket_ms >= ?1
                 GROUP BY a.device_id HAVING SUM(t.bytes) * 8 / ?2 > ?3",
            )?
            .query_map(params![since, secs, threshold_bps], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect()
        })
    }

    /// Set a device's monitoring: `Some(true/false)` explicit, `None` automatic.
    pub fn set_monitored(&self, id: i64, monitored: Option<bool>) -> Result<bool> {
        self.write_now(|c| {
            Ok(c.execute(
                "UPDATE devices SET monitored = ?2 WHERE id = ?1",
                params![id, monitored],
            )? > 0)
        })
    }

    pub fn availability(&self, id: i64, days: i64) -> Result<AvailabilitySummary> {
        let now = now_ms();
        let since = now - days.clamp(1, 90) * 86_400_000;
        self.read(|c| {
            let muted_until: Option<i64> =
                c.query_row("SELECT muted_until FROM devices WHERE id = ?1", [id], |r| r.get(0))?;
            let (state, state_since, last_rtt_ms, last_check_ms, monitored, auto): (String, Option<i64>, Option<i64>, Option<i64>, bool, bool) = c.query_row(
                &format!(
                    "SELECT state, state_since, last_rtt_ms, last_check_ms,
                        COALESCE(monitored, kind IN ({AUTO_MONITORED})), monitored IS NULL FROM devices WHERE id = ?1"
                ),
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )?;
            let points: Vec<AvailabilityPoint> = c
                .prepare_cached(
                    "SELECT bucket_ms, checks, ok, rtt_sum FROM availability WHERE device_id = ?1 AND bucket_ms >= ?2 ORDER BY bucket_ms",
                )?
                .query_map(params![id, since], |r| {
                    let ok: i64 = r.get(2)?;
                    let rtt: i64 = r.get(3)?;
                    Ok(AvailabilityPoint {
                        t: r.get(0)?,
                        checks: r.get(1)?,
                        ok,
                        avg_rtt_ms: (ok > 0).then_some(rtt as f64 / ok as f64),
                    })
                })?
                .collect::<rusqlite::Result<_>>()?;
            let ratio = |from: i64| {
                let (checks, ok) = points
                    .iter()
                    .filter(|p| p.t >= from - 3_600_000)
                    .fold((0, 0), |(c, o), p| (c + p.checks, o + p.ok));
                (checks > 0).then_some(ok as f64 / checks as f64 * 100.0)
            };
            Ok(AvailabilitySummary {
                uptime_24h: ratio(now - 86_400_000),
                uptime_7d: ratio(now - 7 * 86_400_000),
                state,
                state_since,
                last_rtt_ms,
                last_check_ms,
                monitored,
                monitored_auto: auto,
                muted_until: muted_until.filter(|&m| m > now),
                points,
            })
        })
    }
}
