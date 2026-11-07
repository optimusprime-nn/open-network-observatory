//! Compliance API: rules (viewers read, administrators change), results
//! (offending lines for administrators only, since they are configuration
//! text), a dry run of an unsaved rule, and starter templates.

use crate::{
    auth::{Principal, Role},
    web::{ApiError, ApiResult, Shared, blocking, s},
};
use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use ono_store::{CheckReason, NewRule, now_ms};
use serde::{Deserialize, Serialize};
use serde_json::json;

fn bad(e: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, e.into())
}

/// A ready-made rule to start from.
#[derive(Serialize)]
pub struct Template {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    /// Which devices it is written for.
    pub vendor: &'static str,
    pub severity: &'static str,
    pub kind: &'static str,
    pub patterns: &'static [&'static str],
    pub block: Option<&'static str>,
    pub unless: &'static [&'static str],
    pub ignore_case: bool,
}

pub const TEMPLATES: &[Template] = &[
    Template {
        id: "ios-no-telnet",
        name: "No Telnet on VTY lines",
        description: "Remote CLI access only over SSH.",
        vendor: "Cisco IOS / IOS-XE",
        severity: "critical",
        kind: "forbid",
        patterns: &["transport input *telnet*", "transport input all"],
        block: Some("line vty *"),
        unless: &[],
        ignore_case: false,
    },
    Template {
        id: "ios-ssh-v2",
        name: "SSH version 2 only",
        description: "SSH version 1 has known weaknesses.",
        vendor: "Cisco IOS / IOS-XE",
        severity: "warning",
        kind: "require",
        patterns: &["ip ssh version 2"],
        block: None,
        unless: &[],
        ignore_case: false,
    },
    Template {
        id: "ios-password-encryption",
        name: "Password encryption on",
        description: "Hides type 7 passwords in the configuration (obfuscation, not real encryption).",
        vendor: "Cisco IOS / IOS-XE",
        severity: "warning",
        kind: "require",
        patterns: &["service password-encryption"],
        block: None,
        unless: &[],
        ignore_case: false,
    },
    Template {
        id: "ios-ntp",
        name: "NTP server configured",
        description: "Correct clocks keep logs and certificates usable.",
        vendor: "Cisco IOS, NX-OS, Arista EOS",
        severity: "warning",
        kind: "require",
        patterns: &["ntp server *"],
        block: None,
        unless: &[],
        ignore_case: false,
    },
    Template {
        id: "ios-syslog",
        name: "Remote syslog configured",
        description: "Logs leave the device (for example to ONO's syslog receiver).",
        vendor: "Cisco IOS, NX-OS, Arista EOS",
        severity: "warning",
        kind: "require",
        patterns: &["logging host *", "logging server *", "logging *.*.*.*"],
        block: None,
        unless: &[],
        ignore_case: false,
    },
    Template {
        id: "snmp-default-communities",
        name: "No default SNMP communities",
        description: "public and private are the first communities anyone tries.",
        vendor: "Cisco, Arista, Aruba",
        severity: "critical",
        kind: "forbid",
        patterns: &[
            "snmp-server community public*",
            "snmp-server community private*",
            "snmp-server community \"public\"*",
            "snmp-server community \"private\"*",
        ],
        block: None,
        unless: &[],
        ignore_case: true,
    },
    Template {
        id: "snmp-no-rw",
        name: "No read-write SNMP communities",
        description: "SNMP write access lets anyone with the community change the device.",
        vendor: "Cisco IOS / IOS-XE",
        severity: "critical",
        kind: "forbid",
        patterns: &["snmp-server community * RW*", "snmp-server community * rw*"],
        block: None,
        unless: &[],
        ignore_case: false,
    },
    Template {
        id: "ios-banner",
        name: "Login banner set",
        description: "A warning banner shown before login.",
        vendor: "Cisco IOS / IOS-XE",
        severity: "info",
        kind: "require",
        patterns: &["banner login *", "banner motd *"],
        block: None,
        unless: &[],
        ignore_case: false,
    },
    Template {
        id: "ios-interface-descriptions",
        name: "Active interfaces have a description",
        description: "Every Ethernet interface that is not shut down says what it connects to.",
        vendor: "Cisco IOS, NX-OS, Arista EOS",
        severity: "info",
        kind: "require",
        patterns: &["description *"],
        block: Some("interface *Ethernet*"),
        unless: &["shutdown"],
        ignore_case: false,
    },
    Template {
        id: "ios-no-http-server",
        name: "No plain HTTP management",
        description: "The unencrypted web server is off.",
        vendor: "Cisco IOS / IOS-XE",
        severity: "warning",
        kind: "forbid",
        patterns: &["ip http server"],
        block: None,
        unless: &[],
        ignore_case: false,
    },
    Template {
        id: "junos-no-telnet",
        name: "No Telnet service",
        description: "Remote CLI access only over SSH.",
        vendor: "Juniper Junos (set format)",
        severity: "critical",
        kind: "forbid",
        patterns: &["set system services telnet*"],
        block: None,
        unless: &[],
        ignore_case: false,
    },
    Template {
        id: "junos-ntp",
        name: "NTP server configured",
        description: "Correct clocks keep logs and certificates usable.",
        vendor: "Juniper Junos (set format)",
        severity: "warning",
        kind: "require",
        patterns: &["set system ntp server *"],
        block: None,
        unless: &[],
        ignore_case: false,
    },
    Template {
        id: "opnsense-ssh-no-root",
        name: "SSH root login disabled",
        description: "OPNsense config.xml: root may not log in over SSH.",
        vendor: "OPNsense",
        severity: "warning",
        kind: "forbid",
        patterns: &["<permitrootlogin>1</permitrootlogin>"],
        block: None,
        unless: &[],
        ignore_case: false,
    },
];

/// Rules with pass/fail counts, the overall counts and the templates.
pub async fn list(State(app): State<Shared>, Extension(p): Extension<Principal>) -> ApiResult {
    let scope = crate::scope::scope(&app, &p).await?;
    let (rules, counts) = blocking(&app, move |a| {
        let mut rules = a.store.rules().map_err(s)?;
        let Some(scope) = scope else {
            return Ok((rules, a.store.compliance_counts().map_err(s)?));
        };
        // Counts over the user's own jobs only.
        let results: Vec<_> = a
            .store
            .compliance_results(None, None, None, false)
            .map_err(s)?
            .into_iter()
            .filter(|r| scope.device(r.device_id))
            .collect();
        for r in &mut rules {
            r.passing = results.iter().filter(|x| x.rule_id == r.id && x.ok).count() as i64;
            r.failing = results
                .iter()
                .filter(|x| x.rule_id == r.id && !x.ok)
                .count() as i64;
        }
        let failing: Vec<_> = results.iter().filter(|x| !x.ok).collect();
        let mut jobs: Vec<i64> = failing.iter().map(|x| x.backup_id).collect();
        jobs.sort_unstable();
        jobs.dedup();
        let enabled = rules.iter().filter(|r| r.enabled).count() as i64;
        Ok((rules, (enabled, failing.len() as i64, jobs.len() as i64)))
    })
    .await?;
    Ok(Json(json!({
        "rules": rules,
        "enabled_rules": counts.0,
        "failing_results": counts.1,
        "failing_backups": counts.2,
        "templates": TEMPLATES,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Body {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default = "warning")]
    severity: String,
    kind: String,
    patterns: Vec<String>,
    #[serde(default)]
    block: Option<String>,
    #[serde(default)]
    unless: Vec<String>,
    #[serde(default)]
    ignore_case: bool,
    #[serde(default)]
    scope_profile: String,
    #[serde(default)]
    scope_site: String,
    #[serde(default)]
    scope_tag: String,
    #[serde(default)]
    scope_name: String,
    #[serde(default = "yes")]
    enabled: bool,
}

fn warning() -> String {
    "warning".into()
}

fn yes() -> bool {
    true
}

impl Body {
    fn into_new(self) -> NewRule {
        let clean = |v: Vec<String>| -> Vec<String> {
            v.into_iter()
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect()
        };
        NewRule {
            name: self.name,
            description: self.description,
            severity: self.severity,
            kind: self.kind,
            patterns: clean(self.patterns),
            block: self
                .block
                .map(|b| b.trim().to_string())
                .filter(|b| !b.is_empty()),
            unless: clean(self.unless),
            ignore_case: self.ignore_case,
            scope_profile: self.scope_profile.trim().into(),
            scope_site: self.scope_site.trim().into(),
            scope_tag: self.scope_tag.trim().into(),
            scope_name: self.scope_name.trim().into(),
            enabled: self.enabled,
        }
    }
}

fn store_err(e: impl ToString) -> ApiError {
    bad(e.to_string())
}

pub async fn create(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    Json(b): Json<Body>,
) -> ApiResult {
    let n = b.into_new();
    let name = n.name.clone();
    let a = app.clone();
    let (id, summary) = tokio::task::spawn_blocking(move || {
        let id = a.store.create_rule(&n).map_err(store_err)?;
        let summary = a
            .store
            .check_compliance(None, Some(id), CheckReason::RuleChanged, now_ms())
            .map_err(store_err)?;
        Ok::<_, ApiError>((id, summary))
    })
    .await
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))??;
    app.store
        .audit(&p.name, "compliance_rule_created", &name, None);
    Ok(Json(json!({ "id": id, "check": summary })))
}

pub async fn update(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    Path(id): Path<i64>,
    Json(b): Json<Body>,
) -> ApiResult {
    let n = b.into_new();
    let name = n.name.clone();
    let a = app.clone();
    let (found, summary) = tokio::task::spawn_blocking(move || {
        let found = a.store.update_rule(id, &n).map_err(store_err)?;
        let summary = if found {
            Some(
                a.store
                    .check_compliance(None, Some(id), CheckReason::RuleChanged, now_ms())
                    .map_err(store_err)?,
            )
        } else {
            None
        };
        Ok::<_, ApiError>((found, summary))
    })
    .await
    .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))??;
    if !found {
        return Err(ApiError(StatusCode::NOT_FOUND, "no such rule".into()));
    }
    app.store
        .audit(&p.name, "compliance_rule_changed", &name, None);
    Ok(Json(json!({ "ok": true, "check": summary })))
}

pub async fn delete(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    Path(id): Path<i64>,
) -> ApiResult {
    let row = blocking(&app, move |a| {
        let row = a.store.rule(id).map_err(s)?;
        a.store.delete_rule(id).map_err(s)?;
        Ok(row)
    })
    .await?
    .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "no such rule".into()))?;
    app.store
        .audit(&p.name, "compliance_rule_deleted", &row.name, None);
    Ok(Json(json!({ "ok": true })))
}

/// Check every rule against every job's newest configuration now.
pub async fn check(State(app): State<Shared>, Extension(p): Extension<Principal>) -> ApiResult {
    let summary = blocking(&app, |a| {
        a.store
            .check_compliance(None, None, CheckReason::RuleChanged, now_ms())
            .map_err(s)
    })
    .await?;
    app.store.audit(&p.name, "compliance_checked", "", None);
    Ok(Json(json!(summary)))
}

#[derive(Deserialize)]
pub struct ResultsQ {
    rule: Option<i64>,
    backup: Option<i64>,
    device: Option<i64>,
    #[serde(default)]
    failing: bool,
}

/// Results; offending lines only for administrators.
pub async fn results(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    Query(q): Query<ResultsQ>,
) -> ApiResult {
    let scope = crate::scope::scope(&app, &p).await?;
    let mut rows = blocking(&app, move |a| {
        a.store
            .compliance_results(q.rule, q.backup, q.device, q.failing)
            .map_err(s)
    })
    .await?;
    if let Some(scope) = scope {
        rows.retain(|r| scope.device(r.device_id));
    }
    let admin = p.role == Role::Admin;
    if !admin {
        for r in &mut rows {
            r.findings.clear();
        }
    }
    Ok(Json(json!({ "results": rows, "findings_shown": admin })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestBody {
    rule: Body,
    backup_id: i64,
}

/// Try an unsaved rule against one job's newest configuration (admin: the
/// answer contains configuration lines).
pub async fn test(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    Json(b): Json<TestBody>,
) -> ApiResult {
    if p.role != Role::Admin {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "this needs an administrator".into(),
        ));
    }
    let n = b.rule.into_new();
    let backup = b.backup_id;
    if let Some(scope) = crate::scope::scope(&app, &p).await? {
        let job = blocking(&app, move |a| a.store.backup(backup).map_err(s)).await?;
        if !job.is_some_and(|j| scope.device(j.device_id)) {
            return Err(crate::scope::not_found("backup job"));
        }
    }
    let a = app.clone();
    let outcome = tokio::task::spawn_blocking(move || a.store.test_rule(&n, backup))
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(store_err)?
        .ok_or_else(|| bad("that backup has no stored configuration yet"))?;
    Ok(Json(json!({
        "ok": outcome.ok,
        "total": outcome.total,
        "blocks": outcome.blocks,
        "findings": outcome.findings.iter().map(|f| json!({ "line": f.line, "text": f.text })).collect::<Vec<_>>(),
    })))
}

#[cfg(test)]
mod tests;
