//! Configuration backups: what to fetch from which device, and every
//! distinct version fetched, with change and failure events.
//!
//! Fetching lives in the `ono` binary; credentials stay in its config file
//! and are referenced here only by profile name. Versions are stored only
//! when the (normalised) text changes; an unchanged fetch moves
//! `last_seen_ms` forward.

use crate::{
    Result, Severity, Store,
    monitor::{device_name, emit},
    now_ms,
    schema::checksum,
};
use ono_core::textdiff;
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

/// Most backup jobs one database holds.
pub const MAX_CONFIG_BACKUPS: i64 = 500;
/// Largest configuration stored.
pub const MAX_CONFIG_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewBackup {
    pub device_id: Option<i64>,
    pub name: String,
    pub profile: String,
    pub target: String,
    pub interval_hours: i64,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct BackupRow {
    pub id: i64,
    pub device_id: Option<i64>,
    pub device_name: Option<String>,
    pub name: String,
    pub profile: String,
    pub target: String,
    pub interval_hours: i64,
    pub enabled: bool,
    pub created_ms: i64,
    pub last_ms: Option<i64>,
    pub last_ok: Option<bool>,
    pub last_detail: Option<String>,
    /// When the newest stored version was first seen.
    pub last_change_ms: Option<i64>,
    pub failing: bool,
    pub versions: i64,
    pub latest_version: Option<i64>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct VersionRow {
    pub id: i64,
    pub backup_id: i64,
    /// First fetched with this content.
    pub taken_ms: i64,
    /// Last fetched with this content.
    pub last_seen_ms: i64,
    pub hash: String,
    pub size: i64,
    pub lines: i64,
    /// Lines added/removed against the previous version (None for the first).
    pub added: Option<i64>,
    pub removed: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupOutcome {
    /// A new version was stored; `first` when there was none before.
    Changed {
        version: i64,
        first: bool,
    },
    Unchanged {
        version: i64,
    },
    Failed,
    /// The job no longer exists.
    Gone,
}

const COLUMNS: &str = "b.id, b.device_id,
    (SELECT COALESCE(d.label, d.sys_name, d.hostname, d.primary_ip) FROM devices d WHERE d.id = b.device_id),
    b.name, b.profile, b.target, b.interval_hours, b.enabled, b.created_ms, b.last_ms, b.last_ok,
    b.last_detail, b.last_change_ms, b.failing,
    (SELECT COUNT(*) FROM config_versions v WHERE v.backup_id = b.id),
    (SELECT v.id FROM config_versions v WHERE v.backup_id = b.id ORDER BY v.taken_ms DESC, v.id DESC LIMIT 1)";

fn row(r: &rusqlite::Row) -> rusqlite::Result<BackupRow> {
    Ok(BackupRow {
        id: r.get(0)?,
        device_id: r.get(1)?,
        device_name: r.get(2)?,
        name: r.get(3)?,
        profile: r.get(4)?,
        target: r.get(5)?,
        interval_hours: r.get(6)?,
        enabled: r.get(7)?,
        created_ms: r.get(8)?,
        last_ms: r.get(9)?,
        last_ok: r.get(10)?,
        last_detail: r.get(11)?,
        last_change_ms: r.get(12)?,
        failing: r.get(13)?,
        versions: r.get(14)?,
        latest_version: r.get(15)?,
    })
}

const VERSION_COLUMNS: &str =
    "id, backup_id, taken_ms, last_seen_ms, hash, size, lines, added, removed";

fn version_row(r: &rusqlite::Row) -> rusqlite::Result<VersionRow> {
    Ok(VersionRow {
        id: r.get(0)?,
        backup_id: r.get(1)?,
        taken_ms: r.get(2)?,
        last_seen_ms: r.get(3)?,
        hash: r.get(4)?,
        size: r.get(5)?,
        lines: r.get(6)?,
        added: r.get(7)?,
        removed: r.get(8)?,
    })
}

fn check_new(b: &NewBackup) -> Result<()> {
    let bad = |m: &str| Err(crate::err(m.to_string()));
    if b.name.trim().is_empty() || b.name.chars().count() > 100 {
        return bad("name: 1-100 characters");
    }
    if b.profile.is_empty() || b.profile.len() > 100 {
        return bad("profile: 1-100 characters");
    }
    if b.target.is_empty() || b.target.len() > 2000 {
        return bad("target: 1-2000 characters");
    }
    if !(1..=720).contains(&b.interval_hours) {
        return bad("interval_hours: 1-720");
    }
    Ok(())
}

fn device_exists(c: &rusqlite::Connection, id: Option<i64>) -> Result<()> {
    if let Some(d) = id {
        let found = c
            .query_row("SELECT 1 FROM devices WHERE id = ?1", [d], |_| Ok(()))
            .optional()?
            .is_some();
        if !found {
            return Err(crate::err(format!("no device {d}")));
        }
    }
    Ok(())
}

impl Store {
    pub fn create_backup(&self, b: &NewBackup) -> Result<i64> {
        check_new(b)?;
        self.write_now(|c| {
            let n: i64 = c.query_row("SELECT COUNT(*) FROM config_backups", [], |r| r.get(0))?;
            if n >= MAX_CONFIG_BACKUPS {
                return Err(crate::err(format!(
                    "at most {MAX_CONFIG_BACKUPS} backup jobs"
                )));
            }
            device_exists(c, b.device_id)?;
            c.execute(
                "INSERT INTO config_backups(device_id, name, profile, target, interval_hours, enabled, created_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    b.device_id,
                    b.name.trim(),
                    b.profile,
                    b.target,
                    b.interval_hours,
                    b.enabled,
                    now_ms()
                ],
            )?;
            Ok(c.last_insert_rowid())
        })
    }

    /// Replace a job's definition; stored versions are kept. A changed
    /// profile or target clears the last result.
    pub fn update_backup(&self, id: i64, b: &NewBackup) -> Result<bool> {
        check_new(b)?;
        self.write_now(|c| {
            let old: Option<(String, String)> = c
                .query_row(
                    "SELECT profile, target FROM config_backups WHERE id = ?1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some(old) = old else { return Ok(false) };
            device_exists(c, b.device_id)?;
            c.execute(
                "UPDATE config_backups SET device_id = ?2, name = ?3, profile = ?4, target = ?5,
                    interval_hours = ?6, enabled = ?7 WHERE id = ?1",
                params![
                    id,
                    b.device_id,
                    b.name.trim(),
                    b.profile,
                    b.target,
                    b.interval_hours,
                    b.enabled
                ],
            )?;
            if old != (b.profile.clone(), b.target.clone()) {
                c.execute(
                    "UPDATE config_backups SET last_ms = NULL, last_ok = NULL, last_detail = NULL, failing = 0
                     WHERE id = ?1",
                    [id],
                )?;
            }
            Ok(true)
        })
    }

    /// Delete a job and all its versions.
    pub fn delete_backup(&self, id: i64) -> Result<bool> {
        self.write_now(|c| Ok(c.execute("DELETE FROM config_backups WHERE id = ?1", [id])? > 0))
    }

    /// All jobs, or one device's; failing first, then by name.
    pub fn backups(&self, device: Option<i64>) -> Result<Vec<BackupRow>> {
        self.read(|c| {
            c.prepare_cached(&format!(
                "SELECT {COLUMNS} FROM config_backups b WHERE (?1 IS NULL OR b.device_id = ?1)
                 ORDER BY b.failing DESC, b.name COLLATE NOCASE, b.id"
            ))?
            .query_map([device], row)?
            .collect()
        })
    }

    pub fn backup(&self, id: i64) -> Result<Option<BackupRow>> {
        self.read(|c| {
            c.query_row(
                &format!("SELECT {COLUMNS} FROM config_backups b WHERE b.id = ?1"),
                [id],
                row,
            )
            .optional()
        })
    }

    /// Enabled jobs whose interval has passed at `now`. A failed fetch is
    /// retried after an hour (or its interval, if shorter).
    pub fn due_backups(&self, now: i64) -> Result<Vec<BackupRow>> {
        self.read(|c| {
            c.prepare_cached(&format!(
                "SELECT {COLUMNS} FROM config_backups b
                 WHERE b.enabled = 1 AND (b.last_ms IS NULL OR b.last_ms +
                    CASE WHEN b.last_ok = 0 THEN MIN(b.interval_hours, 1) ELSE b.interval_hours END * 3600000 <= ?1)
                 ORDER BY COALESCE(b.last_ms, 0) LIMIT 100"
            ))?
            .query_map([now], row)?
            .collect()
        })
    }

    /// Store one fetch: `Ok(text)` with the normalised configuration, or
    /// `Err(reason)`. Keeps at most `keep` versions per job (oldest go).
    pub fn record_backup(
        &self,
        id: i64,
        result: std::result::Result<&str, &str>,
        at: i64,
        keep: usize,
    ) -> Result<BackupOutcome> {
        if let Ok(t) = result
            && t.len() > MAX_CONFIG_BYTES
        {
            return self.record_backup(id, Err("configuration larger than 8 MiB"), at, keep);
        }
        self.write_now(|c| {
            let tx = c.unchecked_transaction()?;
            let cur: Option<(String, Option<i64>, bool)> = tx
                .query_row(
                    "SELECT name, device_id, failing FROM config_backups WHERE id = ?1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((name, device, failing)) = cur else {
                return Ok(BackupOutcome::Gone);
            };
            let label = match device {
                Some(d) => format!("{} ({name})", device_name(&tx, d)?),
                None => name.clone(),
            };
            let outcome = match result {
                Err(why) => {
                    let why: String = why.chars().take(300).collect();
                    tx.execute(
                        "UPDATE config_backups SET last_ms = ?2, last_ok = 0, last_detail = ?3, failing = 1 WHERE id = ?1",
                        params![id, at, why],
                    )?;
                    if !failing {
                        emit(
                            &tx,
                            at,
                            "backup_failed",
                            Severity::Warning,
                            device,
                            &format!("{label}: configuration backup failed"),
                            &format!("{name}: {why}"),
                        )?;
                    }
                    BackupOutcome::Failed
                }
                Ok(text) => {
                    let latest: Option<(i64, String)> = tx
                        .query_row(
                            "SELECT id, content FROM config_versions WHERE backup_id = ?1
                             ORDER BY taken_ms DESC, id DESC LIMIT 1",
                            [id],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .optional()?;
                    let outcome = match &latest {
                        Some((vid, old)) if old == text => {
                            tx.execute(
                                "UPDATE config_versions SET last_seen_ms = ?2 WHERE id = ?1",
                                params![vid, at],
                            )?;
                            BackupOutcome::Unchanged { version: *vid }
                        }
                        _ => {
                            let counts = latest.as_ref().map(|(_, old)| {
                                let d = textdiff::diff_lines(
                                    old,
                                    text,
                                    textdiff::DEFAULT_MAX_EDITS,
                                );
                                (d.added as i64, d.removed as i64)
                            });
                            tx.execute(
                                "INSERT INTO config_versions(backup_id, taken_ms, last_seen_ms, hash, size, lines,
                                    added, removed, content) VALUES (?1, ?2, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                                params![
                                    id,
                                    at,
                                    checksum(text),
                                    text.len() as i64,
                                    textdiff::split_lines(text).len() as i64,
                                    counts.map(|c| c.0),
                                    counts.map(|c| c.1),
                                    text
                                ],
                            )?;
                            let version = tx.last_insert_rowid();
                            tx.execute(
                                "UPDATE config_backups SET last_change_ms = ?2 WHERE id = ?1",
                                params![id, at],
                            )?;
                            if let Some((added, removed)) = counts {
                                emit(
                                    &tx,
                                    at,
                                    "config_changed",
                                    Severity::Warning,
                                    device,
                                    &format!("{label}: configuration changed"),
                                    &format!(
                                        "{name}: {added} lines added, {removed} removed since the previous backup."
                                    ),
                                )?;
                            }
                            tx.execute(
                                "DELETE FROM config_versions WHERE backup_id = ?1 AND id NOT IN
                                    (SELECT id FROM config_versions WHERE backup_id = ?1
                                     ORDER BY taken_ms DESC, id DESC LIMIT ?2)",
                                params![id, keep.max(1) as i64],
                            )?;
                            BackupOutcome::Changed {
                                version,
                                first: latest.is_none(),
                            }
                        }
                    };
                    let detail = match &outcome {
                        BackupOutcome::Changed { first: true, .. } => "first version stored",
                        BackupOutcome::Changed { .. } => "changed: new version stored",
                        _ => "unchanged",
                    };
                    tx.execute(
                        "UPDATE config_backups SET last_ms = ?2, last_ok = 1, last_detail = ?3, failing = 0 WHERE id = ?1",
                        params![id, at, detail],
                    )?;
                    if failing {
                        emit(
                            &tx,
                            at,
                            "backup_recovered",
                            Severity::Info,
                            device,
                            &format!("{label}: configuration backup working again"),
                            &format!("{name}: {detail}."),
                        )?;
                    }
                    outcome
                }
            };
            tx.commit()?;
            Ok(outcome)
        })
    }

    /// A job's versions, newest first.
    pub fn config_versions(&self, backup: i64) -> Result<Vec<VersionRow>> {
        self.read(|c| {
            c.prepare_cached(&format!(
                "SELECT {VERSION_COLUMNS} FROM config_versions WHERE backup_id = ?1 ORDER BY taken_ms DESC, id DESC"
            ))?
            .query_map([backup], version_row)?
            .collect()
        })
    }

    /// One version with its text.
    pub fn config_version(&self, version: i64) -> Result<Option<(VersionRow, String)>> {
        self.read(|c| {
            c.query_row(
                &format!("SELECT {VERSION_COLUMNS}, content FROM config_versions WHERE id = ?1"),
                [version],
                |r| Ok((version_row(r)?, r.get(9)?)),
            )
            .optional()
        })
    }

    /// The version stored before `version` for the same job.
    pub fn previous_config_version(&self, version: i64) -> Result<Option<i64>> {
        self.read(|c| {
            c.query_row(
                "SELECT p.id FROM config_versions v JOIN config_versions p ON p.backup_id = v.backup_id
                 WHERE v.id = ?1 AND (p.taken_ms < v.taken_ms OR (p.taken_ms = v.taken_ms AND p.id < v.id))
                 ORDER BY p.taken_ms DESC, p.id DESC LIMIT 1",
                [version],
                |r| r.get(0),
            )
            .optional()
        })
    }

    /// (enabled jobs, failing, changed within `since_ms` of now).
    pub fn backup_counts(&self, since_ms: i64) -> Result<(i64, i64, i64)> {
        let since = now_ms() - since_ms;
        self.read(|c| {
            c.query_row(
                "SELECT COUNT(*), COALESCE(SUM(failing), 0),
                    COALESCE(SUM(last_change_ms IS NOT NULL AND last_change_ms >= ?1
                        AND (SELECT COUNT(*) FROM config_versions v WHERE v.backup_id = config_backups.id) > 1), 0)
                 FROM config_backups WHERE enabled = 1",
                [since],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
        })
    }
}
