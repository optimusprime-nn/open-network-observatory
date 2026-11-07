//! Summary report over a period: inventory, availability, events and traffic.

use crate::{Result, Store, TopBy, TopRow, now_ms};
use rusqlite::params;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub generated_ms: i64,
    pub from_ms: i64,
    pub to_ms: i64,
    pub hours: i64,
    pub inventory: ReportInventory,
    /// Monitored devices, least available first.
    pub availability: Vec<ReportAvailability>,
    /// Service checks, least available first.
    pub services: Vec<ReportService>,
    /// Configuration backups: changed or failing ones first.
    pub config_backups: Vec<ReportBackup>,
    /// Enabled compliance rules, most failures first.
    pub compliance: Vec<ReportCompliance>,
    /// Remote collectors (central side).
    pub collectors: Vec<crate::CollectorRow>,
    /// Each remote collector's traffic in the period, most first.
    pub collector_traffic: Vec<crate::CollectorTraffic>,
    pub events: ReportEvents,
    pub traffic: ReportTraffic,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReportInventory {
    pub devices: i64,
    pub up: i64,
    pub down: i64,
    pub new_devices: Vec<ReportDevice>,
    pub down_devices: Vec<ReportDevice>,
    pub sites: Vec<crate::SiteRow>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ReportDevice {
    pub id: i64,
    pub name: String,
    pub ip: Option<String>,
    pub kind: String,
    pub site: Option<String>,
    pub first_seen: i64,
    pub last_seen: i64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ReportAvailability {
    pub id: i64,
    pub name: String,
    pub site: Option<String>,
    pub checks: i64,
    /// Percent of checks that succeeded in the period.
    pub uptime: f64,
    pub avg_rtt_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ReportCompliance {
    pub id: i64,
    pub name: String,
    pub severity: String,
    pub passing: i64,
    pub failing: i64,
    /// Up to 10 failing jobs (device name, else job name).
    pub failing_names: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ReportBackup {
    pub id: i64,
    pub name: String,
    pub device: Option<String>,
    /// Versions stored in the period after the first one (configuration
    /// changes seen).
    pub changes: i64,
    pub last_ms: Option<i64>,
    pub last_ok: Option<bool>,
    pub failing: bool,
    pub last_detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ReportService {
    pub id: i64,
    pub name: String,
    pub kind: String,
    pub target: String,
    pub device: Option<String>,
    pub state: String,
    pub checks: i64,
    /// Percent of checks in the period that passed (None: not checked).
    pub uptime: Option<f64>,
    pub avg_rtt_ms: Option<f64>,
    pub cert_expires_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReportEvents {
    pub total: i64,
    pub critical: i64,
    pub warning: i64,
    pub info: i64,
    pub by_kind: Vec<(String, i64)>,
    /// Most recent warning and critical events (at most 50).
    pub notable: Vec<crate::EventRow>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReportTraffic {
    pub bytes: i64,
    pub packets: i64,
    pub flows: i64,
    pub top_talkers: Vec<TopRow>,
    pub top_conversations: Vec<TopRow>,
    pub top_ports: Vec<TopRow>,
}

const NAME: &str = "COALESCE(label, sys_name, hostname, primary_ip, primary_mac, 'device ' || id)";

impl Store {
    /// Build a report over the last `hours` (1 to 744). Devices count as up
    /// by the same rule as the device list, using `online_window_ms`.
    pub fn report(&self, hours: i64, online_window_ms: i64) -> Result<Report> {
        let hours = hours.clamp(1, 744);
        let to = now_ms();
        let from = to - hours * 3_600_000;
        let sites = self.sites(online_window_ms)?;
        let online_after = to - online_window_ms;
        let (inventory_rows, availability, events_counts, by_kind, traffic_totals) =
            self.read(|c| {
                let device = |r: &rusqlite::Row| -> rusqlite::Result<(ReportDevice, String)> {
                    Ok((
                        ReportDevice {
                            id: r.get(0)?,
                            name: r.get(1)?,
                            ip: r.get(2)?,
                            kind: r.get(3)?,
                            site: r.get(4)?,
                            first_seen: r.get(5)?,
                            last_seen: r.get(6)?,
                        },
                        r.get(7)?,
                    ))
                };
                let rows: Vec<(ReportDevice, String)> = c
                    .prepare(&format!(
                        "SELECT id, {NAME}, primary_ip, kind, site, first_seen, last_seen,
                            CASE WHEN state IN ('up','down') THEN state
                                 WHEN last_seen >= ?1 THEN 'up' ELSE 'down' END
                         FROM devices ORDER BY first_seen DESC"
                    ))?
                    .query_map([online_after], device)?
                    .collect::<rusqlite::Result<_>>()?;
                let availability: Vec<ReportAvailability> = c
                    .prepare(&format!(
                        "SELECT d.id, {NAME}, d.site, SUM(a.checks), SUM(a.ok),
                            CASE WHEN SUM(a.ok) > 0 THEN 1.0 * SUM(a.rtt_sum) / SUM(a.ok) END
                         FROM availability a JOIN devices d ON d.id = a.device_id
                         WHERE a.bucket_ms >= ?1 GROUP BY d.id HAVING SUM(a.checks) > 0"
                    ))?
                    .query_map([from], |r| {
                        let checks: i64 = r.get(3)?;
                        let ok: i64 = r.get(4)?;
                        Ok(ReportAvailability {
                            id: r.get(0)?,
                            name: r.get(1)?,
                            site: r.get(2)?,
                            checks,
                            uptime: 100.0 * ok as f64 / checks as f64,
                            avg_rtt_ms: r.get(5)?,
                        })
                    })?
                    .collect::<rusqlite::Result<_>>()?;
                let counts: (i64, i64, i64, i64) = c.query_row(
                    "SELECT COUNT(*), COALESCE(SUM(severity = 'critical'), 0),
                        COALESCE(SUM(severity = 'warning'), 0), COALESCE(SUM(severity = 'info'), 0)
                     FROM events WHERE ts >= ?1",
                    [from],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )?;
                let by_kind: Vec<(String, i64)> = c
                    .prepare(
                        "SELECT kind, COUNT(*) n FROM events WHERE ts >= ?1 GROUP BY kind ORDER BY n DESC, kind",
                    )?
                    .query_map([from], |r| Ok((r.get(0)?, r.get(1)?)))?
                    .collect::<rusqlite::Result<_>>()?;
                let traffic: (i64, i64, i64) = c.query_row(
                    "SELECT COALESCE(SUM(bytes), 0), COALESCE(SUM(packets), 0), COALESCE(SUM(flows), 0)
                     FROM traffic_minutes WHERE bucket_ms >= ?1",
                    params![from],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?;
                Ok((rows, availability, counts, by_kind, traffic))
            })?;
        let mut availability = availability;
        availability.sort_by(|a, b| {
            a.uptime
                .total_cmp(&b.uptime)
                .then_with(|| a.name.cmp(&b.name))
        });
        let up = inventory_rows.iter().filter(|(_, s)| s == "up").count() as i64;
        let new_devices: Vec<ReportDevice> = inventory_rows
            .iter()
            .filter(|(d, _)| d.first_seen >= from)
            .take(100)
            .map(|(d, _)| d.clone())
            .collect();
        let down_devices: Vec<ReportDevice> = inventory_rows
            .iter()
            .filter(|(_, s)| s == "down")
            .take(100)
            .map(|(d, _)| d.clone())
            .collect();
        let mut services: Vec<ReportService> = self.read(|c| {
            c.prepare(
                "SELECT s.id, s.name, s.kind, s.target,
                    (SELECT COALESCE(d.label, d.sys_name, d.hostname, d.primary_ip) FROM devices d WHERE d.id = s.device_id),
                    s.state, COALESCE(SUM(h.checks), 0), SUM(h.ok), SUM(h.rtt_sum), s.cert_expires_ms
                 FROM service_checks s LEFT JOIN service_history h ON h.check_id = s.id AND h.bucket_ms >= ?1
                 WHERE s.enabled = 1 GROUP BY s.id",
            )?
            .query_map([from], |r| {
                let checks: i64 = r.get(6)?;
                let ok: Option<i64> = r.get(7)?;
                let sum: Option<i64> = r.get(8)?;
                Ok(ReportService {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    kind: r.get(2)?,
                    target: r.get(3)?,
                    device: r.get(4)?,
                    state: r.get(5)?,
                    checks,
                    uptime: (checks > 0).then(|| 100.0 * ok.unwrap_or(0) as f64 / checks as f64),
                    avg_rtt_ms: match (ok, sum) {
                        (Some(ok), Some(sum)) if ok > 0 => Some(sum as f64 / ok as f64),
                        _ => None,
                    },
                    cert_expires_ms: r.get(9)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()
        })?;
        services.sort_by(|a, b| {
            a.uptime
                .unwrap_or(101.0)
                .total_cmp(&b.uptime.unwrap_or(101.0))
                .then_with(|| a.name.cmp(&b.name))
        });
        let config_backups: Vec<ReportBackup> = self.read(|c| {
            c.prepare(
                "SELECT b.id, b.name,
                    (SELECT COALESCE(d.label, d.sys_name, d.hostname, d.primary_ip) FROM devices d WHERE d.id = b.device_id),
                    (SELECT COUNT(*) FROM config_versions v WHERE v.backup_id = b.id AND v.taken_ms >= ?1
                        AND v.added IS NOT NULL),
                    b.last_ms, b.last_ok, b.failing, b.last_detail
                 FROM config_backups b WHERE b.enabled = 1
                 ORDER BY b.failing DESC, 4 DESC, b.name COLLATE NOCASE LIMIT 500",
            )?
            .query_map([from], |r| {
                Ok(ReportBackup {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    device: r.get(2)?,
                    changes: r.get(3)?,
                    last_ms: r.get(4)?,
                    last_ok: r.get(5)?,
                    failing: r.get(6)?,
                    last_detail: r.get(7)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()
        })?;
        let failing = self.compliance_results(None, None, None, true)?;
        let mut compliance: Vec<ReportCompliance> = self
            .rules()?
            .into_iter()
            .filter(|r| r.enabled)
            .map(|r| ReportCompliance {
                failing_names: failing
                    .iter()
                    .filter(|x| x.rule_id == r.id)
                    .take(10)
                    .map(|x| {
                        x.device_name
                            .clone()
                            .unwrap_or_else(|| x.backup_name.clone())
                    })
                    .collect(),
                id: r.id,
                name: r.name,
                severity: r.severity,
                passing: r.passing,
                failing: r.failing,
            })
            .collect();
        compliance.sort_by(|a, b| b.failing.cmp(&a.failing).then_with(|| a.name.cmp(&b.name)));
        let notable = self.events(&crate::EventQuery {
            since_ms: Some(from),
            min_severity: Some(crate::Severity::Warning),
            limit: 50,
            ..Default::default()
        })?;
        let minutes = hours * 60;
        Ok(Report {
            generated_ms: to,
            from_ms: from,
            to_ms: to,
            hours,
            inventory: ReportInventory {
                devices: inventory_rows.len() as i64,
                up,
                down: inventory_rows.len() as i64 - up,
                new_devices,
                down_devices,
                sites,
            },
            availability,
            services,
            config_backups,
            compliance,
            collectors: self.collectors()?,
            collector_traffic: self.collector_traffic_between(from, to)?,
            events: ReportEvents {
                total: events_counts.0,
                critical: events_counts.1,
                warning: events_counts.2,
                info: events_counts.3,
                by_kind,
                notable,
            },
            traffic: ReportTraffic {
                bytes: traffic_totals.0,
                packets: traffic_totals.1,
                flows: traffic_totals.2,
                top_talkers: self.top(TopBy::Talkers, minutes, 10)?,
                top_conversations: self.top(TopBy::Conversations, minutes, 10)?,
                top_ports: self.top(TopBy::Ports, minutes, 10)?,
            },
        })
    }

    /// Record that scheduled report `schedule` was sent for `slot_ms`.
    /// Returns false if it had already been sent (another process or a
    /// restart within the same slot).
    pub fn claim_report_slot(&self, schedule: &str, slot_ms: i64) -> Result<bool> {
        self.write_now(|c| {
            c.execute(
                "DELETE FROM report_runs WHERE sent_ms < ?1",
                [now_ms() - 90 * 86_400_000],
            )?;
            Ok(c.execute(
                "INSERT OR IGNORE INTO report_runs(schedule, slot_ms, sent_ms) VALUES (?1, ?2, ?3)",
                params![schedule, slot_ms, now_ms()],
            )? > 0)
        })
    }
}
