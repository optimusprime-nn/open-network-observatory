//! Federation: remote ONO collectors report to a central ONO.
//!
//! On the central side each collector is registered by an administrator and
//! gets its own token (stored as a SHA-256 hash, like API tokens). A report
//! replaces the collector's device list and adds its new events to the
//! central event stream (so alerts go out centrally), tagged with the
//! collector and prefixed with its name. Events carry the remote event id;
//! only ids above the last one stored are accepted, and the answer tells
//! the collector where to continue, so a retried report adds nothing twice.
//!
//! On the remote side [`Store::federation_cursor`] keeps the last event id
//! the central acknowledged.

use crate::{Result, Severity, Store, monitor::emit, now_ms};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

/// Most collectors one central holds.
pub const MAX_COLLECTORS: i64 = 200;
/// Most devices, events, traffic minutes and links in one report.
pub const MAX_REPORT_DEVICES: usize = 20_000;
pub const MAX_REPORT_EVENTS: usize = 1_000;
pub const MAX_REPORT_MINUTES: usize = 1_500;
pub const MAX_REPORT_LINKS: usize = 20_000;
/// Largest stored top-lists snapshot (JSON).
pub const MAX_TOP_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CollectorRow {
    pub id: i64,
    pub name: String,
    pub created_ms: i64,
    pub last_seen_ms: Option<i64>,
    pub last_ip: Option<String>,
    pub version: Option<String>,
    pub silent: bool,
    /// Devices in the last report.
    pub devices: i64,
    /// Of those, reported down.
    pub down: i64,
    /// The collector's own summary from its last report (JSON).
    pub summary: Option<String>,
    pub last_event_id: i64,
    /// The collector's own dashboard, when it reports one.
    pub dashboard_url: Option<String>,
}

/// One device as a collector reports it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct RemoteDevice {
    pub id: i64,
    pub name: String,
    pub kind: String,
    pub ip: Option<String>,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub site: Option<String>,
    pub status: String,
    pub last_seen: i64,
    pub snmp: bool,
    pub tags: Vec<String>,
}

/// A map link between two of a collector's devices (their remote ids).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct RemoteLink {
    pub from: i64,
    pub to: i64,
    pub kind: String,
    pub from_port: String,
    pub to_port: String,
    pub confidence: String,
    pub bytes_per_s: i64,
}

/// Bytes, packets and flows per collector over a time window.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CollectorTraffic {
    pub collector_id: i64,
    pub collector: String,
    pub bytes: i64,
    pub packets: i64,
    pub flows: i64,
}

/// One event as a collector reports it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct RemoteEvent {
    pub id: i64,
    pub ts: i64,
    pub kind: String,
    pub severity: String,
    pub subject: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CollectorDeviceRow {
    pub collector_id: i64,
    pub collector: String,
    #[serde(flatten)]
    pub device: RemoteDevice,
}

/// A report as received.
#[derive(Debug, Clone, Copy, Default)]
pub struct IncomingReport<'a> {
    pub version: &'a str,
    pub source_ip: Option<&'a str>,
    /// The collector's own counts (JSON text, stored as received).
    pub summary: &'a str,
    pub devices: &'a [RemoteDevice],
    pub events: &'a [RemoteEvent],
    /// Per-minute traffic totals; stored minutes are replaced.
    pub traffic: &'a [crate::SeriesPoint],
    /// The collector's top lists (JSON text, checked by the caller);
    /// `None` keeps the previous ones.
    pub top: Option<&'a str>,
    pub links: &'a [RemoteLink],
    /// Already checked by the caller.
    pub dashboard_url: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReportOutcome {
    /// The last remote event id stored; the collector continues after it.
    pub ack: i64,
    pub devices: usize,
    pub events_added: usize,
}

const COLLECTOR_COLUMNS: &str = "c.id, c.name, c.created_ms, c.last_seen_ms, c.last_ip, c.version,
    c.silent, (SELECT COUNT(*) FROM collector_devices d WHERE d.collector_id = c.id),
    (SELECT COUNT(*) FROM collector_devices d WHERE d.collector_id = c.id AND d.status = 'down'),
    c.summary, c.last_event_id, c.dashboard_url";

fn collector_row(r: &rusqlite::Row) -> rusqlite::Result<CollectorRow> {
    Ok(CollectorRow {
        id: r.get(0)?,
        name: r.get(1)?,
        created_ms: r.get(2)?,
        last_seen_ms: r.get(3)?,
        last_ip: r.get(4)?,
        version: r.get(5)?,
        silent: r.get(6)?,
        devices: r.get(7)?,
        down: r.get(8)?,
        summary: r.get(9)?,
        last_event_id: r.get(10)?,
        dashboard_url: r.get(11)?,
    })
}

/// Text from a collector: printable, trimmed, at most `max` characters.
fn clip(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == '\t')
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

fn clip_opt(s: &Option<String>, max: usize) -> Option<String> {
    s.as_deref().map(|v| clip(v, max)).filter(|v| !v.is_empty())
}

/// At most 16 tags of at most 40 characters, one per line.
fn join_tags(tags: &[String]) -> Option<String> {
    let t: Vec<String> = tags
        .iter()
        .map(|t| clip(t, 40))
        .filter(|t| !t.is_empty())
        .take(16)
        .collect();
    (!t.is_empty()).then(|| t.join("\n"))
}

fn split_tags(s: Option<String>) -> Vec<String> {
    s.map(|s| s.lines().map(String::from).collect())
        .unwrap_or_default()
}

/// A collector name: 1-64 letters, digits, spaces, `-`, `_`, `.`.
pub fn check_collector_name(name: &str) -> std::result::Result<String, String> {
    let n = name.trim();
    if n.is_empty()
        || n.chars().count() > 64
        || !n
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
    {
        return Err("collector name: 1-64 letters, digits, spaces, '-', '_' or '.'".into());
    }
    Ok(n.to_string())
}

impl Store {
    pub fn create_collector(&self, name: &str, token_hash: &str) -> Result<i64> {
        let name = check_collector_name(name).map_err(crate::err)?;
        self.write_now(|c| {
            let n: i64 = c.query_row("SELECT COUNT(*) FROM collectors", [], |r| r.get(0))?;
            if n >= MAX_COLLECTORS {
                return Err(crate::err(format!("at most {MAX_COLLECTORS} collectors")));
            }
            let exists = c
                .query_row("SELECT 1 FROM collectors WHERE name = ?1", [&name], |_| {
                    Ok(())
                })
                .optional()?
                .is_some();
            if exists {
                return Err(crate::err(format!("a collector named {name} exists")));
            }
            c.execute(
                "INSERT INTO collectors(name, token_hash, created_ms) VALUES (?1, ?2, ?3)",
                params![name, token_hash, now_ms()],
            )?;
            Ok(c.last_insert_rowid())
        })
    }

    /// A new token; the old one stops working at once.
    pub fn rotate_collector_token(&self, id: i64, token_hash: &str) -> Result<bool> {
        self.write_now(|c| {
            Ok(c.execute(
                "UPDATE collectors SET token_hash = ?2 WHERE id = ?1",
                params![id, token_hash],
            )? > 0)
        })
    }

    /// Remove a collector and its devices; its forwarded events stay.
    pub fn delete_collector(&self, id: i64) -> Result<bool> {
        self.write_now(|c| Ok(c.execute("DELETE FROM collectors WHERE id = ?1", [id])? > 0))
    }

    pub fn collectors(&self) -> Result<Vec<CollectorRow>> {
        self.read(|c| {
            c.prepare_cached(&format!(
                "SELECT {COLLECTOR_COLUMNS} FROM collectors c ORDER BY c.name COLLATE NOCASE"
            ))?
            .query_map([], collector_row)?
            .collect()
        })
    }

    pub fn collector(&self, id: i64) -> Result<Option<CollectorRow>> {
        self.read(|c| {
            c.query_row(
                &format!("SELECT {COLLECTOR_COLUMNS} FROM collectors c WHERE c.id = ?1"),
                [id],
                collector_row,
            )
            .optional()
        })
    }

    /// The collector a token belongs to.
    pub fn collector_by_token(&self, token_hash: &str) -> Result<Option<CollectorRow>> {
        self.read(|c| {
            c.query_row(
                &format!("SELECT {COLLECTOR_COLUMNS} FROM collectors c WHERE c.token_hash = ?1"),
                [token_hash],
                collector_row,
            )
            .optional()
        })
    }

    /// Devices reported by one collector, or by all.
    pub fn collector_devices(
        &self,
        collector: Option<i64>,
        q: &str,
    ) -> Result<Vec<CollectorDeviceRow>> {
        let pattern = format!("%{}%", q.trim());
        self.read(|c| {
            c.prepare_cached(
                "SELECT d.collector_id, c.name, d.remote_id, d.name, d.kind, d.ip, d.mac, d.vendor,
                    d.site, d.status, d.last_seen, d.snmp, d.tags
                 FROM collector_devices d JOIN collectors c ON c.id = d.collector_id
                 WHERE (?1 IS NULL OR d.collector_id = ?1)
                   AND (?2 = '%%' OR d.name LIKE ?2 OR d.ip LIKE ?2 OR d.mac LIKE ?2
                        OR d.vendor LIKE ?2 OR d.site LIKE ?2 OR d.kind LIKE ?2
                        OR d.tags LIKE ?2 OR c.name LIKE ?2)
                 ORDER BY c.name COLLATE NOCASE, d.status = 'up', d.name COLLATE NOCASE
                 LIMIT 5000",
            )?
            .query_map(params![collector, pattern], |r| {
                Ok(CollectorDeviceRow {
                    collector_id: r.get(0)?,
                    collector: r.get(1)?,
                    device: RemoteDevice {
                        id: r.get(2)?,
                        name: r.get(3)?,
                        kind: r.get(4)?,
                        ip: r.get(5)?,
                        mac: r.get(6)?,
                        vendor: r.get(7)?,
                        site: r.get(8)?,
                        status: r.get(9)?,
                        last_seen: r.get(10)?,
                        snmp: r.get(11)?,
                        tags: split_tags(r.get(12)?),
                    },
                })
            })?
            .collect()
        })
    }

    /// Store a collector's report: replace its devices, add new events.
    pub fn record_report(&self, id: i64, r: IncomingReport, at: i64) -> Result<ReportOutcome> {
        let IncomingReport {
            version,
            source_ip,
            summary,
            devices,
            events,
            traffic,
            top,
            links,
            dashboard_url,
        } = r;
        if traffic.len() > MAX_REPORT_MINUTES {
            return Err(crate::err(format!(
                "at most {MAX_REPORT_MINUTES} traffic minutes per report"
            )));
        }
        if links.len() > MAX_REPORT_LINKS {
            return Err(crate::err(format!(
                "at most {MAX_REPORT_LINKS} links per report"
            )));
        }
        if top.is_some_and(|t| t.len() > MAX_TOP_BYTES) {
            return Err(crate::err("top lists larger than 256 KiB".into()));
        }
        if devices.len() > MAX_REPORT_DEVICES {
            return Err(crate::err(format!(
                "at most {MAX_REPORT_DEVICES} devices per report"
            )));
        }
        if events.len() > MAX_REPORT_EVENTS {
            return Err(crate::err(format!(
                "at most {MAX_REPORT_EVENTS} events per report"
            )));
        }
        let summary: String = summary.chars().take(4000).collect();
        self.write_now(|c| {
            let tx = c.unchecked_transaction()?;
            let cur: Option<(String, i64, bool)> = tx
                .query_row(
                    "SELECT name, last_event_id, silent FROM collectors WHERE id = ?1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((name, mut last, silent)) = cur else {
                return Err(crate::err("no such collector".into()));
            };
            tx.execute("DELETE FROM collector_devices WHERE collector_id = ?1", [id])?;
            let mut seen = std::collections::HashSet::new();
            {
                let mut ins = tx.prepare_cached(
                    "INSERT INTO collector_devices(collector_id, remote_id, name, kind, ip, mac, vendor,
                        site, status, last_seen, snmp, tags)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                )?;
                for d in devices.iter().filter(|d| seen.insert(d.id)) {
                    let status = match d.status.as_str() {
                        "up" | "down" | "stale" => d.status.as_str(),
                        _ => "unknown",
                    };
                    ins.execute(params![
                        id,
                        d.id,
                        clip(&d.name, 200),
                        clip(&d.kind, 40),
                        clip_opt(&d.ip, 64),
                        clip_opt(&d.mac, 32),
                        clip_opt(&d.vendor, 200),
                        clip_opt(&d.site, 64),
                        status,
                        d.last_seen.min(at),
                        d.snmp,
                        join_tags(&d.tags)
                    ])?;
                }
            }
            tx.execute("DELETE FROM collector_links WHERE collector_id = ?1", [id])?;
            {
                let mut ins = tx.prepare_cached(
                    "INSERT OR IGNORE INTO collector_links(collector_id, from_id, to_id, kind,
                        from_port, to_port, confidence, bytes_per_s)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                )?;
                for l in links
                    .iter()
                    .filter(|l| l.from != l.to && seen.contains(&l.from) && seen.contains(&l.to))
                {
                    let confidence = match l.confidence.as_str() {
                        "high" | "medium" | "low" => l.confidence.as_str(),
                        _ => "low",
                    };
                    ins.execute(params![
                        id,
                        l.from,
                        l.to,
                        clip(&l.kind, 20),
                        clip(&l.from_port, 64),
                        clip(&l.to_port, 64),
                        confidence,
                        l.bytes_per_s.max(0)
                    ])?;
                }
            }
            {
                // Whole minutes no later than now and no older than 31 days;
                // a minute sent again replaces the stored one.
                let mut ins = tx.prepare_cached(
                    "INSERT OR REPLACE INTO collector_traffic(collector_id, bucket_ms, bytes, packets, flows)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                )?;
                for p in traffic.iter().filter(|p| {
                    p.t % 60_000 == 0 && p.t <= at && p.t >= at - 31 * 86_400_000
                }) {
                    ins.execute(params![
                        id,
                        p.t,
                        p.bytes.max(0),
                        p.packets.max(0),
                        p.flows.max(0)
                    ])?;
                }
            }
            if let Some(t) = top {
                tx.execute(
                    "UPDATE collectors SET traffic_top = ?2, traffic_top_ms = ?3 WHERE id = ?1",
                    params![id, t, at],
                )?;
            }
            tx.execute(
                "UPDATE collectors SET dashboard_url = ?2 WHERE id = ?1",
                params![id, dashboard_url],
            )?;
            let mut added = 0;
            let mut sorted: Vec<&RemoteEvent> = events.iter().filter(|e| e.id > last).collect();
            sorted.sort_by_key(|e| e.id);
            for e in sorted {
                // A collector's clock may be off: keep events in the past.
                let ts = if e.ts <= 0 { at } else { e.ts.min(at) };
                let severity = Severity::parse(&e.severity).unwrap_or(Severity::Info);
                tx.execute(
                    "INSERT INTO events(ts, kind, severity, device_id, subject, message, collector_id)
                     VALUES (?1, ?2, ?3, NULL, ?4, ?5, ?6)",
                    params![
                        ts,
                        clip(&e.kind, 40),
                        severity.as_str(),
                        format!("[{name}] {}", clip(&e.subject, 300)),
                        clip(&e.message, 2000),
                        id
                    ],
                )?;
                last = e.id;
                added += 1;
            }
            tx.execute(
                "UPDATE collectors SET last_seen_ms = ?2, last_ip = ?3, version = ?4, summary = ?5,
                    last_event_id = ?6, silent = 0 WHERE id = ?1",
                params![id, at, source_ip, clip(version, 40), summary, last],
            )?;
            if silent {
                emit(
                    &tx,
                    at,
                    "collector_resumed",
                    Severity::Info,
                    None,
                    &format!("Collector {name} is reporting again"),
                    "",
                )?;
            }
            tx.commit()?;
            Ok(ReportOutcome {
                ack: last,
                devices: seen.len(),
                events_added: added,
            })
        })
    }

    /// Per-minute traffic of one collector, or summed over all, for the
    /// last `minutes`.
    pub fn collector_series(
        &self,
        collector: Option<i64>,
        minutes: i64,
    ) -> Result<Vec<crate::SeriesPoint>> {
        let since = now_ms() - minutes.clamp(1, 60 * 24 * 31) * 60_000;
        self.read(|c| {
            c.prepare_cached(
                "SELECT bucket_ms, SUM(bytes), SUM(packets), SUM(flows) FROM collector_traffic
                 WHERE bucket_ms >= ?1 AND (?2 IS NULL OR collector_id = ?2)
                 GROUP BY bucket_ms ORDER BY bucket_ms",
            )?
            .query_map(params![since, collector], |r| {
                Ok(crate::SeriesPoint {
                    t: r.get(0)?,
                    bytes: r.get(1)?,
                    packets: r.get(2)?,
                    flows: r.get(3)?,
                })
            })?
            .collect()
        })
    }

    /// Each collector's traffic totals over the last `minutes`.
    pub fn collector_traffic(&self, minutes: i64) -> Result<Vec<CollectorTraffic>> {
        let since = now_ms() - minutes.clamp(1, 60 * 24 * 31) * 60_000;
        self.collector_traffic_between(since, i64::MAX)
    }

    /// Each collector's traffic totals in the minute buckets from `from_ms`
    /// to `to_ms` (both inclusive), most traffic first. Collectors without
    /// traffic in the window are listed with zero totals.
    pub fn collector_traffic_between(
        &self,
        from_ms: i64,
        to_ms: i64,
    ) -> Result<Vec<CollectorTraffic>> {
        self.read(|c| {
            c.prepare_cached(
                "SELECT c.id, c.name, COALESCE(SUM(t.bytes), 0), COALESCE(SUM(t.packets), 0),
                    COALESCE(SUM(t.flows), 0)
                 FROM collectors c LEFT JOIN collector_traffic t
                    ON t.collector_id = c.id AND t.bucket_ms >= ?1 AND t.bucket_ms <= ?2
                 GROUP BY c.id ORDER BY 3 DESC, c.name COLLATE NOCASE",
            )?
            .query_map([from_ms, to_ms], |r| {
                Ok(CollectorTraffic {
                    collector_id: r.get(0)?,
                    collector: r.get(1)?,
                    bytes: r.get(2)?,
                    packets: r.get(3)?,
                    flows: r.get(4)?,
                })
            })?
            .collect()
        })
    }

    /// A collector's last top lists (JSON) and when they arrived.
    pub fn collector_top(&self, id: i64) -> Result<Option<(String, i64)>> {
        self.read(|c| {
            Ok(c.query_row(
                "SELECT traffic_top, traffic_top_ms FROM collectors WHERE id = ?1",
                [id],
                |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, Option<i64>>(1)?)),
            )
            .optional()?
            .and_then(|(t, ms)| Some((t?, ms?))))
        })
    }

    /// Map links of one collector, or of all: (collector id, link).
    pub fn collector_links(&self, collector: Option<i64>) -> Result<Vec<(i64, RemoteLink)>> {
        self.read(|c| {
            c.prepare_cached(
                "SELECT collector_id, from_id, to_id, kind, from_port, to_port, confidence, bytes_per_s
                 FROM collector_links WHERE ?1 IS NULL OR collector_id = ?1 LIMIT 200000",
            )?
            .query_map([collector], |r| {
                Ok((
                    r.get(0)?,
                    RemoteLink {
                        from: r.get(1)?,
                        to: r.get(2)?,
                        kind: r.get(3)?,
                        from_port: r.get(4)?,
                        to_port: r.get(5)?,
                        confidence: r.get(6)?,
                        bytes_per_s: r.get(7)?,
                    },
                ))
            })?
            .collect()
        })
    }

    /// Mark collectors that have not reported for `silent_after_ms` (and
    /// have reported before) as silent, once, with a warning event.
    pub fn sweep_collectors(&self, silent_after_ms: i64, at: i64) -> Result<usize> {
        self.write_now(|c| {
            let tx = c.unchecked_transaction()?;
            let quiet: Vec<(i64, String, i64)> = tx
                .prepare(
                    "SELECT id, name, last_seen_ms FROM collectors
                     WHERE silent = 0 AND last_seen_ms IS NOT NULL AND last_seen_ms < ?1",
                )?
                .query_map([at - silent_after_ms], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?
                .collect::<rusqlite::Result<_>>()?;
            for (id, name, last) in &quiet {
                tx.execute("UPDATE collectors SET silent = 1 WHERE id = ?1", [id])?;
                emit(
                    &tx,
                    at,
                    "collector_silent",
                    Severity::Warning,
                    None,
                    &format!("Collector {name} stopped reporting"),
                    &format!("No report for {} minutes.", (at - last) / 60_000),
                )?;
            }
            tx.commit()?;
            Ok(quiet.len())
        })
    }

    /// Remote side: the last event id the central acknowledged.
    pub fn federation_cursor(&self) -> Result<Option<i64>> {
        self.read(|c| {
            c.query_row(
                "SELECT value FROM kv WHERE key = 'federation_cursor'",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map(|v| v.and_then(|s| s.parse().ok()))
        })
    }

    pub fn set_federation_cursor(&self, id: i64) -> Result<()> {
        self.write_now(|c| {
            c.execute(
                "INSERT INTO kv(key, value) VALUES ('federation_cursor', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = ?1",
                [id.to_string()],
            )?;
            Ok(())
        })
    }

    /// Remote side: the newest event id (where a first report starts, so
    /// history is not replayed).
    pub fn last_event_id(&self) -> Result<i64> {
        self.read(|c| c.query_row("SELECT COALESCE(MAX(id), 0) FROM events", [], |r| r.get(0)))
    }

    /// Remote side: up to `limit` events after `after`, oldest first, and
    /// the highest id looked at. Events that came from a collector are left
    /// out (a central that is itself a collector does not forward what it
    /// received), but still count as looked at, so the cursor moves past them.
    pub fn events_after(&self, after: i64, limit: i64) -> Result<(Vec<RemoteEvent>, i64)> {
        let rows: Vec<(RemoteEvent, bool)> = self.read(|c| {
            c.prepare_cached(
                "SELECT id, ts, kind, severity, subject, message, collector_id IS NOT NULL FROM events
                 WHERE id > ?1 ORDER BY id LIMIT ?2",
            )?
            .query_map(params![after, limit.clamp(1, MAX_REPORT_EVENTS as i64)], |r| {
                Ok((
                    RemoteEvent {
                        id: r.get(0)?,
                        ts: r.get(1)?,
                        kind: r.get(2)?,
                        severity: r.get(3)?,
                        subject: r.get(4)?,
                        message: r.get(5)?,
                    },
                    r.get(6)?,
                ))
            })?
            .collect()
        })?;
        let scanned = rows.last().map_or(after, |(e, _)| e.id);
        Ok((
            rows.into_iter()
                .filter(|(_, forwarded)| !forwarded)
                .map(|(e, _)| e)
                .collect(),
            scanned,
        ))
    }
}
