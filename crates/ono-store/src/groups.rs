//! Operator grouping (sites and tags), bulk edits, CSV inventory import and
//! online backups.

use crate::{Result, Store, now_ms};
use ono_core::inventory::{DeviceKind, Mac};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use std::{net::IpAddr, path::Path};

pub const MAX_TAGS: usize = 16;

/// A site name: 1-64 printable characters, trimmed.
pub fn check_site(site: &str) -> std::result::Result<&str, String> {
    let s = site.trim();
    if s.is_empty() || s.chars().count() > 64 || s.chars().any(char::is_control) {
        return Err("a site name is 1-64 printable characters".into());
    }
    Ok(s)
}

/// The SQL parameter for "the device's site is one of these": the sites,
/// ASCII lower-case, each between unit separators (site names cannot hold
/// control characters). `None` = no limit. Use with [`site_in`].
pub fn site_param(sites: Option<&[String]>) -> Option<String> {
    sites.map(|list| {
        let mut s = String::from("\u{1f}");
        for site in list {
            s.push_str(&site.trim().to_ascii_lowercase());
            s.push('\u{1f}');
        }
        s
    })
}

/// SQL condition: `column` (a site) is in the list bound at `param`
/// (from [`site_param`]), or the list is NULL. A device without a site is
/// outside every list.
pub(crate) fn site_in(param: &str, column: &str) -> String {
    format!(
        "({param} IS NULL OR ({column} IS NOT NULL AND instr({param}, char(31) || lower({column}) || char(31)) > 0))"
    )
}

/// SQL condition on an optional device id column: the device is at one of
/// the sites bound at `param`, or the list is NULL. Rows without a device
/// are outside every list.
pub(crate) fn device_at_sites(param: &str, column: &str) -> String {
    format!(
        "({param} IS NULL OR {column} IN (SELECT sd.id FROM devices sd WHERE {}))",
        site_in(param, "sd.site")
    )
}

/// What a site-limited user may see: the devices at their sites and every
/// address known for them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SiteScope {
    pub devices: std::collections::HashSet<i64>,
    pub ips: std::collections::HashSet<String>,
}

impl SiteScope {
    pub fn device(&self, id: Option<i64>) -> bool {
        id.is_some_and(|d| self.devices.contains(&d))
    }

    pub fn ip(&self, ip: Option<&str>) -> bool {
        ip.is_some_and(|i| self.ips.contains(i))
    }
}

/// A tag: 1-32 characters from letters, digits, `-`, `_`, `.` and `:`.
/// Tags are compared case-insensitively and stored lower-case.
pub fn check_tag(tag: &str) -> std::result::Result<String, String> {
    let t = tag.trim().to_ascii_lowercase();
    if t.is_empty()
        || t.len() > 32
        || !t
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
    {
        return Err(format!(
            "tag {tag:?}: 1-32 letters, digits, '-', '_', '.' or ':'"
        ));
    }
    Ok(t)
}

pub fn check_tags<S: AsRef<str>>(tags: &[S]) -> std::result::Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for t in tags {
        let t = check_tag(t.as_ref())?;
        if !out.contains(&t) {
            out.push(t);
        }
    }
    if out.len() > MAX_TAGS {
        return Err(format!("at most {MAX_TAGS} tags per device"));
    }
    out.sort();
    Ok(out)
}

pub(crate) fn encode_tags(tags: &[String]) -> Option<String> {
    (!tags.is_empty()).then(|| format!(",{},", tags.join(",")))
}

pub(crate) fn decode_tags(s: Option<String>) -> Vec<String> {
    s.unwrap_or_default()
        .split(',')
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect()
}

/// A change applied to many devices at once. `None` leaves a field alone;
/// `site: Some(None)` clears the site.
#[derive(Debug, Clone, Default)]
pub struct BulkEdit {
    pub site: Option<Option<String>>,
    pub add_tags: Vec<String>,
    pub remove_tags: Vec<String>,
    pub kind: Option<String>,
    pub monitored: Option<Option<bool>>,
    pub muted_until: Option<Option<i64>>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SiteRow {
    /// `None` is the group of devices without a site.
    pub site: Option<String>,
    pub devices: i64,
    pub up: i64,
    pub down: i64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct TagRow {
    pub tag: String,
    pub devices: i64,
}

/// One row of an inventory import. Empty optional fields leave the stored
/// value unchanged.
#[derive(Debug, Clone, PartialEq)]
pub struct ImportRow {
    pub ip: IpAddr,
    pub label: Option<String>,
    pub kind: Option<String>,
    pub site: Option<String>,
    pub tags: Option<Vec<String>>,
    pub notes: Option<String>,
    pub monitored: Option<bool>,
    /// Identifies the device when the address is new: a row for an address
    /// ONO has not seen creates a device only with a MAC or a host name.
    pub mac: Option<Mac>,
    pub hostname: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct ImportResult {
    pub created: usize,
    pub updated: usize,
    /// Rows for addresses ONO has not seen, with no MAC or host name to
    /// create a device from (an address plan's unused or reserved entries).
    pub skipped: usize,
}

fn apply_tags(c: &Connection, id: i64, add: &[String], remove: &[String]) -> Result<()> {
    if add.is_empty() && remove.is_empty() {
        return Ok(());
    }
    let current: Option<String> = c
        .query_row("SELECT tags FROM devices WHERE id = ?1", [id], |r| r.get(0))
        .optional()?
        .flatten();
    let mut tags = decode_tags(current);
    tags.retain(|t| !remove.contains(t));
    for t in add {
        if !tags.contains(t) {
            tags.push(t.clone());
        }
    }
    let tags = check_tags(&tags).map_err(crate::err)?;
    c.execute(
        "UPDATE devices SET tags = ?2 WHERE id = ?1",
        params![id, encode_tags(&tags)],
    )?;
    Ok(())
}

fn status_sql(online_after: i64) -> String {
    // Mirrors query::status: checked state wins, otherwise recency.
    format!(
        "CASE WHEN state IN ('up','down') THEN state WHEN last_seen >= {online_after} THEN 'up' ELSE 'down' END"
    )
}

impl Store {
    /// Set or clear (`Some("")`) a device's site and replace its tags.
    pub fn set_site_tags(
        &self,
        id: i64,
        site: Option<&str>,
        tags: Option<&[String]>,
    ) -> Result<bool> {
        let site = match site.map(str::trim) {
            None => None,
            Some("") => Some(None),
            Some(s) => Some(Some(check_site(s).map_err(crate::err)?.to_string())),
        };
        let tags = tags
            .map(|t| check_tags(t).map_err(crate::err))
            .transpose()?;
        self.write_now(|c| {
            let exists = c
                .query_row("SELECT 1 FROM devices WHERE id = ?1", [id], |_| Ok(()))
                .optional()?
                .is_some();
            if !exists {
                return Ok(false);
            }
            if let Some(site) = &site {
                c.execute(
                    "UPDATE devices SET site = ?2 WHERE id = ?1",
                    params![id, site],
                )?;
            }
            if let Some(tags) = &tags {
                c.execute(
                    "UPDATE devices SET tags = ?2 WHERE id = ?1",
                    params![id, encode_tags(tags)],
                )?;
            }
            Ok(true)
        })
    }

    /// Apply one edit to many devices in a single transaction. Returns how
    /// many of `ids` exist (and were changed).
    pub fn bulk_update(&self, ids: &[i64], edit: &BulkEdit) -> Result<usize> {
        if ids.len() > 5000 {
            return Err(crate::err("at most 5000 devices per bulk edit".into()));
        }
        let site = match &edit.site {
            Some(Some(s)) if !s.trim().is_empty() => {
                Some(Some(check_site(s).map_err(crate::err)?.to_string()))
            }
            Some(_) => Some(None),
            None => None,
        };
        let add = check_tags(&edit.add_tags).map_err(crate::err)?;
        let remove = check_tags(&edit.remove_tags).map_err(crate::err)?;
        if let Some(k) = &edit.kind
            && DeviceKind::parse(k).is_none()
        {
            return Err(crate::err(format!("unknown device kind {k}")));
        }
        self.write_now(|c| {
            c.execute_batch("BEGIN IMMEDIATE")?;
            let run = || -> Result<usize> {
                let mut n = 0;
                for &id in ids {
                    let exists = c
                        .query_row("SELECT 1 FROM devices WHERE id = ?1", [id], |_| Ok(()))
                        .optional()?
                        .is_some();
                    if !exists {
                        continue;
                    }
                    n += 1;
                    if let Some(site) = &site {
                        c.execute(
                            "UPDATE devices SET site = ?2 WHERE id = ?1",
                            params![id, site],
                        )?;
                    }
                    if let Some(k) = &edit.kind {
                        c.execute(
                            "UPDATE devices SET kind = ?2, kind_locked = 1 WHERE id = ?1",
                            params![id, k],
                        )?;
                    }
                    if let Some(m) = edit.monitored {
                        c.execute(
                            "UPDATE devices SET monitored = ?2 WHERE id = ?1",
                            params![id, m],
                        )?;
                    }
                    if let Some(m) = edit.muted_until {
                        c.execute(
                            "UPDATE devices SET muted_until = ?2 WHERE id = ?1",
                            params![id, m],
                        )?;
                    }
                    apply_tags(c, id, &add, &remove)?;
                }
                Ok(n)
            };
            match run() {
                Ok(n) => {
                    c.execute_batch("COMMIT")?;
                    Ok(n)
                }
                Err(e) => {
                    let _ = c.execute_batch("ROLLBACK");
                    Err(e)
                }
            }
        })
    }

    /// Device counts per site, with up/down by the same rule as the device list.
    /// Devices and addresses at these sites.
    pub fn site_scope(&self, sites: &[String]) -> Result<SiteScope> {
        let p = site_param(Some(sites));
        self.read(|c| {
            let devices = c
                .prepare_cached(&format!(
                    "SELECT d.id FROM devices d WHERE {}",
                    site_in("?1", "d.site")
                ))?
                .query_map([&p], |r| r.get::<_, i64>(0))?
                .collect::<rusqlite::Result<_>>()?;
            let ips = c
                .prepare_cached(&format!(
                    "SELECT a.ip FROM addresses a WHERE {}
                     UNION SELECT d.primary_ip FROM devices d WHERE d.primary_ip IS NOT NULL AND {}",
                    device_at_sites("?1", "a.device_id"),
                    site_in("?1", "d.site")
                ))?
                .query_map([&p], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<_>>()?;
            Ok(SiteScope { devices, ips })
        })
    }

    pub fn sites(&self, online_window_ms: i64) -> Result<Vec<SiteRow>> {
        let st = status_sql(now_ms() - online_window_ms);
        self.read(|c| {
            c.prepare(&format!(
                "SELECT site, COUNT(*), SUM(({st}) = 'up'), SUM(({st}) = 'down') FROM devices
                 GROUP BY site ORDER BY site IS NULL, site COLLATE NOCASE"
            ))?
            .query_map([], |r| {
                Ok(SiteRow {
                    site: r.get(0)?,
                    devices: r.get(1)?,
                    up: r.get(2)?,
                    down: r.get(3)?,
                })
            })?
            .collect()
        })
    }

    pub fn tags(&self) -> Result<Vec<TagRow>> {
        let rows: Vec<Option<String>> = self.read(|c| {
            c.prepare("SELECT tags FROM devices WHERE tags IS NOT NULL")?
                .query_map([], |r| r.get(0))?
                .collect()
        })?;
        let mut counts: std::collections::BTreeMap<String, i64> = Default::default();
        for t in rows.into_iter().flat_map(decode_tags) {
            *counts.entry(t).or_default() += 1;
        }
        Ok(counts
            .into_iter()
            .map(|(tag, devices)| TagRow { tag, devices })
            .collect())
    }

    /// Create or update devices from an inventory list, matching on address.
    /// All rows are validated first; nothing is written if any row is invalid.
    pub fn import_devices(&self, rows: &[ImportRow]) -> Result<ImportResult> {
        if rows.len() > 10_000 {
            return Err(crate::err("at most 10000 rows per import".into()));
        }
        let mut checked = Vec::with_capacity(rows.len());
        for (i, r) in rows.iter().enumerate() {
            let line = i + 2;
            let bad = |e: String| crate::err(format!("row {line}: {e}"));
            if r.ip.is_unspecified() || r.ip.is_multicast() {
                return Err(bad(format!("{} is not a host address", r.ip)));
            }
            if let Some(k) = &r.kind
                && DeviceKind::parse(k).is_none()
            {
                let kinds: Vec<&str> = DeviceKind::ALL.iter().map(|k| k.as_str()).collect();
                return Err(bad(format!(
                    "unknown device kind {k:?} (use one of {})",
                    kinds.join(", ")
                )));
            }
            let site = r
                .site
                .as_deref()
                .map(|s| check_site(s).map(str::to_string))
                .transpose()
                .map_err(bad)?;
            let tags = r.tags.as_deref().map(check_tags).transpose().map_err(bad)?;
            for (name, v, max) in [
                ("label", &r.label, 128),
                ("notes", &r.notes, 2000),
                ("hostname", &r.hostname, 253),
            ] {
                if v.as_ref().is_some_and(|v| v.chars().count() > max) {
                    return Err(bad(format!("{name} is longer than {max} characters")));
                }
            }
            checked.push((r, site, tags));
        }
        let now = now_ms();
        self.write_now(|c| {
            c.execute_batch("BEGIN IMMEDIATE")?;
            let run = || -> Result<ImportResult> {
                let mut res = ImportResult::default();
                for (r, site, tags) in &checked {
                    let ip = r.ip.to_string();
                    let existing: Option<i64> = c
                        .query_row(
                            "SELECT device_id FROM addresses WHERE ip = ?1 AND device_id IS NOT NULL",
                            [&ip],
                            |row| row.get(0),
                        )
                        .optional()?;
                    let mac = r.mac.filter(Mac::is_unicast).map(|m| m.to_string());
                    // A new address: the device that has the row's MAC, else
                    // a new device when the row says what it is, else nothing.
                    let by_mac: Option<i64> = match (existing, &mac) {
                        (None, Some(m)) => c
                            .query_row("SELECT device_id FROM macs WHERE mac = ?1", [m], |row| row.get(0))
                            .optional()?,
                        _ => None,
                    };
                    let id = match (existing, by_mac) {
                        (Some(id), _) => {
                            res.updated += 1;
                            id
                        }
                        (None, Some(id)) => {
                            res.updated += 1;
                            id
                        }
                        (None, None) if mac.is_none() && r.hostname.is_none() => {
                            res.skipped += 1;
                            continue;
                        }
                        (None, None) => {
                            c.execute(
                                "INSERT INTO devices(primary_ip, primary_mac, first_seen, last_seen)
                                 VALUES (?1, ?2, ?3, ?3)",
                                params![ip, mac, now],
                            )?;
                            res.created += 1;
                            c.last_insert_rowid()
                        }
                    };
                    if existing.is_none() {
                        c.execute(
                            "INSERT INTO addresses(ip, device_id, family, mac, hostname, source, first_seen, last_seen)
                             VALUES (?1, ?2, ?3, ?4, ?5, 'manual', ?6, ?6)
                             ON CONFLICT(ip) DO UPDATE SET device_id = excluded.device_id",
                            params![ip, id, if r.ip.is_ipv4() { 4 } else { 6 }, mac, r.hostname, now],
                        )?;
                    }
                    if let Some(m) = &mac {
                        // Only a MAC no other device has.
                        c.execute(
                            "INSERT OR IGNORE INTO macs(mac, device_id, first_seen, last_seen) VALUES (?1, ?2, ?3, ?3)",
                            params![m, id, now],
                        )?;
                        c.execute(
                            "UPDATE devices SET primary_mac = COALESCE(primary_mac, ?2) WHERE id = ?1",
                            params![id, m],
                        )?;
                    }
                    if let Some(h) = &r.hostname {
                        c.execute("UPDATE devices SET hostname = ?2 WHERE id = ?1", params![id, h])?;
                    }
                    c.execute(
                        "UPDATE devices SET
                            label = COALESCE(?2, label),
                            kind = COALESCE(?3, kind),
                            kind_locked = CASE WHEN ?3 IS NULL THEN kind_locked ELSE 1 END,
                            site = COALESCE(?4, site),
                            notes = COALESCE(?5, notes),
                            monitored = CASE WHEN ?6 IS NULL THEN monitored ELSE ?6 END
                         WHERE id = ?1",
                        params![id, r.label, r.kind, site, r.notes, r.monitored],
                    )?;
                    if let Some(tags) = tags {
                        c.execute(
                            "UPDATE devices SET tags = ?2 WHERE id = ?1",
                            params![id, encode_tags(tags)],
                        )?;
                    }
                }
                Ok(res)
            };
            match run() {
                Ok(r) => {
                    c.execute_batch("COMMIT")?;
                    Ok(r)
                }
                Err(e) => {
                    let _ = c.execute_batch("ROLLBACK");
                    Err(e)
                }
            }
        })
    }

    /// Write a consistent, compacted copy of the database to `dest`, which
    /// must not exist. Runs on its own connection, so ingestion and the API
    /// continue while it copies.
    pub fn backup_to(&self, dest: &Path) -> Result<()> {
        backup_database(&self.path, dest)
    }
}

/// Copy the database at `src` to `dest` (which must not exist) with
/// `VACUUM INTO`: a consistent snapshot even while a service writes to it.
pub fn backup_database(src: &Path, dest: &Path) -> Result<()> {
    if dest.exists() {
        return Err(crate::err(format!("{} already exists", dest.display())));
    }
    if !src.exists() {
        return Err(crate::err(format!("{} does not exist", src.display())));
    }
    let c = Connection::open_with_flags(
        src,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    c.busy_timeout(std::time::Duration::from_secs(10))?;
    c.execute("VACUUM INTO ?1", [dest.to_string_lossy()])?;
    Ok(())
}

/// Whether another process has the database open. Taking SQLite's exclusive
/// lock in WAL mode requires being the only connection.
pub fn database_in_use(path: &Path) -> Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    let c = Connection::open(path)?;
    c.busy_timeout(std::time::Duration::from_millis(200))?;
    c.pragma_update(None, "locking_mode", "EXCLUSIVE")?;
    let busy = match c.execute_batch("BEGIN EXCLUSIVE; COMMIT;") {
        Ok(()) => false,
        Err(rusqlite::Error::SqliteFailure(e, _))
            if matches!(
                e.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            ) =>
        {
            true
        }
        Err(e) => return Err(e),
    };
    Ok(busy)
}

/// Replace the database at `target` with a verified backup. The current
/// file is kept as `<target>.before-restore`. Refuses while the database is
/// in use (stop the service first). Returns the backup's schema version.
pub fn restore_database(backup: &Path, target: &Path) -> Result<i64> {
    let version = verify_backup(backup)?;
    if database_in_use(target)? {
        return Err(crate::err(
            "the database is in use: stop the ONO service before restoring".into(),
        ));
    }
    let io = |e: std::io::Error| crate::err(e.to_string());
    if target.exists() {
        let keep = target.with_extension("before-restore");
        if keep.exists() {
            std::fs::remove_file(&keep).map_err(io)?;
        }
        // Fold the WAL into the main file so the kept copy is complete.
        {
            let c = Connection::open(target)?;
            c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        }
        std::fs::rename(target, &keep).map_err(io)?;
    }
    for ext in ["db-wal", "db-shm"] {
        let side = target.with_extension(ext);
        if side.exists() {
            std::fs::remove_file(&side).map_err(io)?;
        }
    }
    let tmp = target.with_extension("restoring");
    std::fs::copy(backup, &tmp).map_err(io)?;
    std::fs::rename(&tmp, target).map_err(io)?;
    Ok(version)
}

/// Check that `path` is an ONO database this binary can open: SQLite
/// integrity check passes and its schema is not newer than ours. Returns the
/// schema version.
pub fn verify_backup(path: &Path) -> Result<i64> {
    let c = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let ok: String = c.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    if ok != "ok" {
        return Err(crate::err(format!("integrity check failed: {ok}")));
    }
    let version: i64 = c
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |r| r.get(0),
        )
        .map_err(|_| crate::err("not an ONO database (no schema_migrations table)".into()))?;
    let known = crate::schema::MIGRATIONS.last().map_or(0, |m| m.0);
    if version > known {
        return Err(crate::err(format!(
            "backup schema {version} is newer than this binary ({known})"
        )));
    }
    Ok(version)
}
