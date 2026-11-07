//! Compliance rules checked against the newest stored configuration of each
//! backup job, with one result per (rule, job) and events when a job starts
//! or stops breaking a rule.
//!
//! Evaluation is `ono_core::compliance` (pure); this module stores rules
//! and results. Configurations are read in one pass, evaluated without
//! holding the database, and the results written in one transaction.
//!
//! Findings hold configuration lines, which can contain secrets, so they
//! are kept here for administrators and never put in events.

use crate::{
    Result, Severity, Store,
    monitor::{device_name, emit},
};
use ono_core::compliance::{self, Kind, Outcome, Rule};
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

/// Most rules one database holds.
pub const MAX_COMPLIANCE_RULES: i64 = 200;

/// A rule as created or edited.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NewRule {
    pub name: String,
    pub description: String,
    /// info | warning | critical: the severity of its events.
    pub severity: String,
    /// require | forbid
    pub kind: String,
    pub patterns: Vec<String>,
    pub block: Option<String>,
    pub unless: Vec<String>,
    pub ignore_case: bool,
    /// Only jobs using this backup profile (empty = any).
    pub scope_profile: String,
    /// Only jobs whose device is at this site (empty = any).
    pub scope_site: String,
    /// Only jobs whose device has this tag (empty = any).
    pub scope_tag: String,
    /// Only jobs whose name matches this glob, ignoring case (empty = any).
    pub scope_name: String,
    pub enabled: bool,
}

impl NewRule {
    fn rule(&self) -> Result<Rule> {
        let kind = Kind::parse(&self.kind)
            .ok_or_else(|| crate::err("kind must be require or forbid".into()))?;
        Ok(Rule {
            kind,
            patterns: self.patterns.clone(),
            block: self.block.clone().filter(|b| !b.trim().is_empty()),
            unless: self.unless.clone(),
            ignore_case: self.ignore_case,
        })
    }

    fn check(&self) -> Result<Rule> {
        let bad = |m: &str| crate::err(m.to_string());
        if self.name.trim().is_empty() || self.name.chars().count() > 100 {
            return Err(bad("name: 1-100 characters"));
        }
        if self.description.chars().count() > 1000 {
            return Err(bad("description: at most 1000 characters"));
        }
        if Severity::parse(&self.severity).is_none() {
            return Err(bad("severity must be info, warning or critical"));
        }
        for s in [
            &self.scope_profile,
            &self.scope_site,
            &self.scope_tag,
            &self.scope_name,
        ] {
            if s.len() > 200 || s.contains(['\n', '\r']) {
                return Err(bad("scope: one line, at most 200 characters"));
            }
        }
        let r = self.rule()?;
        r.validate().map_err(crate::err)?;
        Ok(r)
    }

    /// Whether a job falls under this rule.
    fn covers(&self, t: &Target) -> bool {
        (self.scope_profile.is_empty() || self.scope_profile == t.profile)
            && (self.scope_site.is_empty() || t.site.as_deref() == Some(self.scope_site.as_str()))
            && (self.scope_tag.is_empty()
                || t.tags
                    .as_deref()
                    .is_some_and(|x| x.contains(&format!(",{},", self.scope_tag))))
            && (self.scope_name.is_empty()
                || compliance::glob(&self.scope_name.to_lowercase(), &t.name.to_lowercase()))
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RuleRow {
    pub id: i64,
    pub name: String,
    pub description: String,
    pub severity: String,
    pub kind: String,
    pub patterns: Vec<String>,
    pub block: Option<String>,
    pub unless: Vec<String>,
    pub ignore_case: bool,
    pub scope_profile: String,
    pub scope_site: String,
    pub scope_tag: String,
    pub scope_name: String,
    pub enabled: bool,
    pub created_ms: i64,
    pub updated_ms: i64,
    /// Jobs checked against it that pass / fail.
    pub passing: i64,
    pub failing: i64,
}

impl RuleRow {
    pub fn new_rule(&self) -> NewRule {
        NewRule {
            name: self.name.clone(),
            description: self.description.clone(),
            severity: self.severity.clone(),
            kind: self.kind.clone(),
            patterns: self.patterns.clone(),
            block: self.block.clone(),
            unless: self.unless.clone(),
            ignore_case: self.ignore_case,
            scope_profile: self.scope_profile.clone(),
            scope_site: self.scope_site.clone(),
            scope_tag: self.scope_tag.clone(),
            scope_name: self.scope_name.clone(),
            enabled: self.enabled,
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct FindingRow {
    pub line: usize,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ComplianceResult {
    pub rule_id: i64,
    pub rule_name: String,
    pub severity: String,
    pub backup_id: i64,
    pub backup_name: String,
    pub device_id: Option<i64>,
    pub device_name: Option<String>,
    pub version_id: i64,
    pub ok: bool,
    /// Offending lines (or blocks) found; `findings` keeps the first 20.
    pub total: i64,
    pub findings: Vec<FindingRow>,
    pub checked_ms: i64,
    /// When the current pass/fail state began.
    pub since_ms: i64,
}

/// Why a check runs: only checks of a new configuration raise events, so
/// adding or editing a rule does not flood the alert channels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckReason {
    NewVersion,
    RuleChanged,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CheckSummary {
    pub checked: usize,
    pub failing: usize,
    /// Results that went from passing (or unchecked) to failing.
    pub newly_failing: usize,
}

const RULE_COLUMNS: &str = "r.id, r.name, r.description, r.severity, r.kind, r.patterns, r.block,
    r.unless_patterns, r.ignore_case, r.scope_profile, r.scope_site, r.scope_tag, r.scope_name,
    r.enabled, r.created_ms, r.updated_ms,
    (SELECT COUNT(*) FROM compliance_results x WHERE x.rule_id = r.id AND x.ok = 1),
    (SELECT COUNT(*) FROM compliance_results x WHERE x.rule_id = r.id AND x.ok = 0)";

fn lines_of(s: String) -> Vec<String> {
    s.lines()
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect()
}

fn rule_row(r: &rusqlite::Row) -> rusqlite::Result<RuleRow> {
    Ok(RuleRow {
        id: r.get(0)?,
        name: r.get(1)?,
        description: r.get(2)?,
        severity: r.get(3)?,
        kind: r.get(4)?,
        patterns: lines_of(r.get(5)?),
        block: r.get(6)?,
        unless: lines_of(r.get(7)?),
        ignore_case: r.get(8)?,
        scope_profile: r.get(9)?,
        scope_site: r.get(10)?,
        scope_tag: r.get(11)?,
        scope_name: r.get(12)?,
        enabled: r.get(13)?,
        created_ms: r.get(14)?,
        updated_ms: r.get(15)?,
        passing: r.get(16)?,
        failing: r.get(17)?,
    })
}

/// A job with its newest configuration.
struct Target {
    backup_id: i64,
    name: String,
    profile: String,
    device_id: Option<i64>,
    site: Option<String>,
    tags: Option<String>,
    version_id: i64,
    content: String,
}

fn encode_findings(o: &Outcome) -> String {
    o.findings
        .iter()
        .map(|f| format!("{}\t{}\n", f.line, f.text))
        .collect()
}

fn decode_findings(s: &str) -> Vec<FindingRow> {
    s.lines()
        .filter_map(|l| {
            let (n, t) = l.split_once('\t')?;
            Some(FindingRow {
                line: n.parse().ok()?,
                text: t.to_string(),
            })
        })
        .collect()
}

const RESULT_COLUMNS: &str = "x.rule_id, r.name, r.severity, x.backup_id, b.name, b.device_id,
    (SELECT COALESCE(d.label, d.sys_name, d.hostname, d.primary_ip) FROM devices d WHERE d.id = b.device_id),
    x.version_id, x.ok, x.total, x.findings, x.checked_ms, x.since_ms";

fn result_row(r: &rusqlite::Row) -> rusqlite::Result<ComplianceResult> {
    let findings: String = r.get(10)?;
    Ok(ComplianceResult {
        rule_id: r.get(0)?,
        rule_name: r.get(1)?,
        severity: r.get(2)?,
        backup_id: r.get(3)?,
        backup_name: r.get(4)?,
        device_id: r.get(5)?,
        device_name: r.get(6)?,
        version_id: r.get(7)?,
        ok: r.get(8)?,
        total: r.get(9)?,
        findings: decode_findings(&findings),
        checked_ms: r.get(11)?,
        since_ms: r.get(12)?,
    })
}

impl Store {
    pub fn create_rule(&self, n: &NewRule) -> Result<i64> {
        n.check()?;
        let now = crate::now_ms();
        self.write_now(|c| {
            let count: i64 =
                c.query_row("SELECT COUNT(*) FROM compliance_rules", [], |r| r.get(0))?;
            if count >= MAX_COMPLIANCE_RULES {
                return Err(crate::err(format!(
                    "at most {MAX_COMPLIANCE_RULES} compliance rules"
                )));
            }
            c.execute(
                "INSERT INTO compliance_rules(name, description, severity, kind, patterns, block,
                    unless_patterns, ignore_case, scope_profile, scope_site, scope_tag, scope_name,
                    enabled, created_ms, updated_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?14)",
                params![
                    n.name.trim(),
                    n.description,
                    n.severity,
                    n.kind,
                    n.patterns.join("\n"),
                    n.block.as_deref().filter(|b| !b.trim().is_empty()),
                    n.unless.join("\n"),
                    n.ignore_case,
                    n.scope_profile,
                    n.scope_site,
                    n.scope_tag,
                    n.scope_name,
                    n.enabled,
                    now
                ],
            )?;
            Ok(c.last_insert_rowid())
        })
    }

    /// Replace a rule. Its results are re-made by the next check.
    pub fn update_rule(&self, id: i64, n: &NewRule) -> Result<bool> {
        n.check()?;
        self.write_now(|c| {
            let changed = c.execute(
                "UPDATE compliance_rules SET name = ?2, description = ?3, severity = ?4, kind = ?5,
                    patterns = ?6, block = ?7, unless_patterns = ?8, ignore_case = ?9,
                    scope_profile = ?10, scope_site = ?11, scope_tag = ?12, scope_name = ?13,
                    enabled = ?14, updated_ms = ?15 WHERE id = ?1",
                params![
                    id,
                    n.name.trim(),
                    n.description,
                    n.severity,
                    n.kind,
                    n.patterns.join("\n"),
                    n.block.as_deref().filter(|b| !b.trim().is_empty()),
                    n.unless.join("\n"),
                    n.ignore_case,
                    n.scope_profile,
                    n.scope_site,
                    n.scope_tag,
                    n.scope_name,
                    n.enabled,
                    crate::now_ms()
                ],
            )? > 0;
            if changed && !n.enabled {
                c.execute("DELETE FROM compliance_results WHERE rule_id = ?1", [id])?;
            }
            Ok(changed)
        })
    }

    pub fn delete_rule(&self, id: i64) -> Result<bool> {
        self.write_now(|c| {
            c.execute("DELETE FROM compliance_results WHERE rule_id = ?1", [id])?;
            Ok(c.execute("DELETE FROM compliance_rules WHERE id = ?1", [id])? > 0)
        })
    }

    pub fn rules(&self) -> Result<Vec<RuleRow>> {
        self.read(|c| {
            c.prepare_cached(&format!(
                "SELECT {RULE_COLUMNS} FROM compliance_rules r ORDER BY r.name COLLATE NOCASE, r.id"
            ))?
            .query_map([], rule_row)?
            .collect()
        })
    }

    pub fn rule(&self, id: i64) -> Result<Option<RuleRow>> {
        self.read(|c| {
            c.query_row(
                &format!("SELECT {RULE_COLUMNS} FROM compliance_rules r WHERE r.id = ?1"),
                [id],
                rule_row,
            )
            .optional()
        })
    }

    fn targets(&self, backup: Option<i64>) -> Result<Vec<Target>> {
        self.read(|c| {
            c.prepare_cached(
                "SELECT b.id, b.name, b.profile, b.device_id, d.site, d.tags, v.id, v.content
                 FROM config_backups b
                 LEFT JOIN devices d ON d.id = b.device_id
                 JOIN config_versions v ON v.id = (SELECT v2.id FROM config_versions v2
                    WHERE v2.backup_id = b.id ORDER BY v2.taken_ms DESC, v2.id DESC LIMIT 1)
                 WHERE ?1 IS NULL OR b.id = ?1",
            )?
            .query_map([backup], |r| {
                Ok(Target {
                    backup_id: r.get(0)?,
                    name: r.get(1)?,
                    profile: r.get(2)?,
                    device_id: r.get(3)?,
                    site: r.get(4)?,
                    tags: r.get(5)?,
                    version_id: r.get(6)?,
                    content: r.get(7)?,
                })
            })?
            .collect()
        })
    }

    /// Check rules against the newest configuration of jobs: one job's
    /// (`backup`), one rule's (`rule`), or everything. Results for jobs a
    /// rule no longer covers, and for disabled rules, are removed.
    pub fn check_compliance(
        &self,
        backup: Option<i64>,
        rule: Option<i64>,
        reason: CheckReason,
        at: i64,
    ) -> Result<CheckSummary> {
        let rules: Vec<RuleRow> = self
            .rules()?
            .into_iter()
            .filter(|r| rule.is_none_or(|id| id == r.id))
            .collect();
        let targets = self.targets(backup)?;
        // Evaluate without holding the database.
        let mut verdicts: Vec<(&RuleRow, &Target, Outcome)> = Vec::new();
        let mut uncovered: Vec<(i64, i64)> = Vec::new();
        for r in &rules {
            let n = r.new_rule();
            let Ok(compiled) = n.rule() else { continue };
            for t in &targets {
                if r.enabled && n.covers(t) {
                    verdicts.push((r, t, compiled.evaluate(&t.content)));
                } else {
                    uncovered.push((r.id, t.backup_id));
                }
            }
        }
        self.write_now(|c| {
            let tx = c.unchecked_transaction()?;
            let mut summary = CheckSummary::default();
            for (rule_id, backup_id) in uncovered {
                tx.execute(
                    "DELETE FROM compliance_results WHERE rule_id = ?1 AND backup_id = ?2",
                    params![rule_id, backup_id],
                )?;
            }
            for (r, t, o) in verdicts {
                // The job or rule may have gone while evaluating.
                let alive: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM config_backups WHERE id = ?1)
                        AND EXISTS(SELECT 1 FROM compliance_rules WHERE id = ?2)",
                    params![t.backup_id, r.id],
                    |x| x.get(0),
                )?;
                if !alive {
                    continue;
                }
                let prev: Option<(bool, i64)> = tx
                    .query_row(
                        "SELECT ok, since_ms FROM compliance_results WHERE rule_id = ?1 AND backup_id = ?2",
                        params![r.id, t.backup_id],
                        |x| Ok((x.get(0)?, x.get(1)?)),
                    )
                    .optional()?;
                let since = match prev {
                    Some((ok, since)) if ok == o.ok => since,
                    _ => at,
                };
                tx.execute(
                    "INSERT INTO compliance_results(rule_id, backup_id, version_id, ok, total, findings, checked_ms, since_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(rule_id, backup_id) DO UPDATE SET version_id = ?3, ok = ?4, total = ?5,
                        findings = ?6, checked_ms = ?7, since_ms = ?8",
                    params![
                        r.id,
                        t.backup_id,
                        t.version_id,
                        o.ok,
                        o.total as i64,
                        encode_findings(&o),
                        at,
                        since
                    ],
                )?;
                summary.checked += 1;
                if !o.ok {
                    summary.failing += 1;
                }
                let was_ok = prev.map(|p| p.0);
                let newly_failing = !o.ok && was_ok != Some(false);
                if newly_failing {
                    summary.newly_failing += 1;
                }
                if reason != CheckReason::NewVersion {
                    continue;
                }
                let label = match t.device_id {
                    Some(d) => format!("{} ({})", device_name(&tx, d)?, t.name),
                    None => t.name.clone(),
                };
                if newly_failing {
                    let what = if o.total == 0 {
                        "no line matches".to_string()
                    } else if o.total == 1 {
                        "1 offending line".to_string()
                    } else {
                        format!("{} offending lines", o.total)
                    };
                    emit(
                        &tx,
                        at,
                        "compliance_failed",
                        Severity::parse(&r.severity).unwrap_or(Severity::Warning),
                        t.device_id,
                        &format!("{label}: breaks compliance rule \"{}\"", r.name),
                        &format!(
                            "{}: {what} in the newest configuration (see Compliance).",
                            r.name
                        ),
                    )?;
                } else if o.ok && was_ok == Some(false) {
                    emit(
                        &tx,
                        at,
                        "compliance_passed",
                        Severity::Info,
                        t.device_id,
                        &format!("{label}: meets compliance rule \"{}\" again", r.name),
                        &format!("{}: the newest configuration passes.", r.name),
                    )?;
                }
            }
            tx.commit()?;
            Ok(summary)
        })
    }

    /// Results, optionally for one rule, job or device, failing first.
    pub fn compliance_results(
        &self,
        rule: Option<i64>,
        backup: Option<i64>,
        device: Option<i64>,
        failing_only: bool,
    ) -> Result<Vec<ComplianceResult>> {
        self.read(|c| {
            c.prepare_cached(&format!(
                "SELECT {RESULT_COLUMNS} FROM compliance_results x
                 JOIN compliance_rules r ON r.id = x.rule_id
                 JOIN config_backups b ON b.id = x.backup_id
                 WHERE (?1 IS NULL OR x.rule_id = ?1) AND (?2 IS NULL OR x.backup_id = ?2)
                   AND (?3 IS NULL OR b.device_id = ?3) AND (?4 = 0 OR x.ok = 0)
                 ORDER BY x.ok, CASE r.severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END,
                    r.name COLLATE NOCASE, b.name COLLATE NOCASE
                 LIMIT 5000"
            ))?
            .query_map(params![rule, backup, device, failing_only], result_row)?
            .collect()
        })
    }

    /// (enabled rules, failing results, jobs failing at least one rule).
    pub fn compliance_counts(&self) -> Result<(i64, i64, i64)> {
        self.read(|c| {
            c.query_row(
                "SELECT (SELECT COUNT(*) FROM compliance_rules WHERE enabled = 1),
                        (SELECT COUNT(*) FROM compliance_results WHERE ok = 0),
                        (SELECT COUNT(DISTINCT backup_id) FROM compliance_results WHERE ok = 0)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
        })
    }

    /// Try an unsaved rule against one job's newest configuration.
    pub fn test_rule(&self, n: &NewRule, backup: i64) -> Result<Option<Outcome>> {
        let rule = n.check()?;
        Ok(self
            .targets(Some(backup))?
            .first()
            .map(|t| rule.evaluate(&t.content)))
    }
}
