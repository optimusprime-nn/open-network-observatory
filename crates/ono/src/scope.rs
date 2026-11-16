//! Per-site permissions: what a user limited to some sites may reach.
//!
//! A site-limited user (viewer or administrator) sees only the devices at
//! their sites and what belongs to those devices: events, logs, the map,
//! traffic to or from the devices' addresses, service checks, backup jobs
//! and compliance results. Requests are refused unless their route is in
//! [`allowed`] (default deny), and each allowed handler narrows its answer
//! with [`SiteScope`]. Global settings, accounts, the audit log, discovery,
//! exporters, reports, metrics and the database copy stay with unlimited
//! administrators, as do creating or changing backup jobs and service checks
//! (a job points stored credentials at a target, and a check makes ONO
//! connect to an arbitrary host).

use crate::{
    auth::Principal,
    web::{ApiError, App, Shared},
};
use axum::http::{Method, StatusCode};
use ono_store::{DeviceFilter, EventQuery, Severity, SiteScope};
use serde_json::{Value, json};

/// Whether a site-limited user may make this request. `path` is the
/// request path, with or without the `/api/v1` prefix.
pub fn allowed(method: &Method, path: &str) -> bool {
    // Inside the API router the /api/v1 prefix is already stripped.
    let rest = path.strip_prefix("/api/v1").unwrap_or(path);
    let seg: Vec<&str> = rest.trim_matches('/').split('/').collect();
    let id = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let get = *method == Method::GET || *method == Method::HEAD;
    let post = *method == Method::POST;
    let patch = *method == Method::PATCH;
    let delete = *method == Method::DELETE;
    match seg.as_slice() {
        ["auth", "me"] => get,
        ["auth", "logout" | "password"] => post,
        ["auth", "tokens"] => get || post,
        ["auth", "tokens", t] => delete && id(t),
        ["overview" | "devices" | "sites" | "events" | "logs" | "topology"] => get,
        ["devices", "bulk"] => post,
        ["devices", d] => id(d) && (get || patch || delete),
        ["devices", d, "availability"] => id(d) && get,
        ["devices", d, "wake" | "scan"] => id(d) && post,
        ["events", "ack"] => post,
        ["traffic", "top" | "series" | "analysis"] | ["flows"] => get,
        ["tools", "ping" | "traceroute"] => post,
        ["services"] => get,
        ["services", s, "run"] => id(s) && post,
        ["services", s, "history"] => id(s) && get,
        ["config-backups"] => get,
        ["config-backups", b, "run"] => id(b) && post,
        ["config-backups", b, "versions"] => id(b) && get,
        ["config-backups", "versions", v] => id(v) && get,
        ["config-backups", "versions", v, "diff"] => id(v) && get,
        ["compliance"] => get,
        ["compliance", "results"] => get,
        ["compliance", "test"] => post,
        _ => false,
    }
}

/// The caller's scope; `None` = not limited.
pub fn scope_of(app: &App, p: &Principal) -> Result<Option<SiteScope>, String> {
    match &p.sites {
        None => Ok(None),
        Some(sites) => app
            .store
            .site_scope(sites)
            .map(Some)
            .map_err(|e| e.to_string()),
    }
}

fn err(x: impl ToString) -> String {
    x.to_string()
}

pub fn not_found(what: &str) -> ApiError {
    ApiError(StatusCode::NOT_FOUND, format!("no such {what}"))
}

/// The caller's scope, looked up off the async executor.
pub async fn scope(app: &Shared, p: &Principal) -> Result<Option<SiteScope>, ApiError> {
    if p.sites.is_none() {
        return Ok(None);
    }
    let p = p.clone();
    crate::web::blocking(app, move |a| scope_of(a, &p)).await
}

/// 404 (not 403, so nothing is revealed) for a device outside the scope.
pub fn require_device(
    scope: &Option<SiteScope>,
    id: Option<i64>,
    what: &str,
) -> Result<(), ApiError> {
    match scope {
        Some(s) if !s.device(id) => Err(not_found(what)),
        _ => Ok(()),
    }
}

/// A site a limited user may assign: one of their own.
pub fn may_assign_site(p: &Principal, site: &str) -> bool {
    p.sites
        .as_ref()
        .is_none_or(|list| list.iter().any(|s| s.eq_ignore_ascii_case(site.trim())))
}

/// The overview for a site-limited user, built from their devices only.
/// Collector-wide figures (exporters, flows in the last hour) are left out.
pub fn overview(app: &App, sites: &[String], scope: &SiteScope) -> Result<Value, String> {
    let w = app.online_window_ms();
    let devices = app
        .store
        .devices_filtered(
            &DeviceFilter {
                sites: Some(sites),
                ..Default::default()
            },
            5000,
            0,
            w,
        )
        .map_err(err)?;
    let mut kinds: Vec<(String, i64)> = Vec::new();
    for d in &devices {
        match kinds.iter_mut().find(|(k, _)| *k == d.kind) {
            Some(k) => k.1 += 1,
            None => kinds.push((d.kind.clone(), 1)),
        }
    }
    kinds.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let topo = app.store.topology(w, 5).map_err(err)?;
    let links = topo
        .edges
        .iter()
        .filter(|l| scope.devices.contains(&l.from) && scope.devices.contains(&l.to))
        .count();
    let open_alerts = app
        .store
        .events(&EventQuery {
            unacknowledged: true,
            min_severity: Some(Severity::Warning),
            limit: 5000,
            sites: Some(sites.to_vec()),
            ..Default::default()
        })
        .map_err(err)?
        .len();
    let down: Vec<Value> = app
        .store
        .monitor_targets()
        .map_err(err)?
        .into_iter()
        .filter(|t| t.state == "down" && scope.devices.contains(&t.device_id))
        .map(|t| json!({ "id": t.device_id, "name": t.name, "ip": t.ip }))
        .collect();
    let now = ono_store::now_ms();
    let services: Vec<_> = app
        .store
        .services(None)
        .map_err(err)?
        .into_iter()
        .filter(|c| c.enabled && scope.device(c.device_id))
        .collect();
    let services_down: Vec<Value> = services
        .iter()
        .filter(|c| c.state == "down")
        .map(|c| json!({ "id": c.id, "name": c.name, "detail": c.last_detail, "device_id": c.device_id }))
        .collect();
    let certs = services
        .iter()
        .filter(|c| {
            c.cert_expires_ms
                .is_some_and(|t| t - now <= 14 * 86_400_000)
        })
        .count();
    let jobs: Vec<_> = app
        .store
        .backups(None)
        .map_err(err)?
        .into_iter()
        .filter(|j| j.enabled && scope.device(j.device_id))
        .collect();
    let changed = jobs
        .iter()
        .filter(|j| j.versions > 1 && j.last_change_ms.is_some_and(|t| t >= now - 86_400_000))
        .count();
    let results: Vec<_> = app
        .store
        .compliance_results(None, None, None, false)
        .map_err(err)?
        .into_iter()
        .filter(|r| scope.device(r.device_id))
        .collect();
    let failing: Vec<_> = results.iter().filter(|r| !r.ok).collect();
    let mut failing_jobs: Vec<i64> = failing.iter().map(|r| r.backup_id).collect();
    failing_jobs.sort_unstable();
    failing_jobs.dedup();
    let rules = app
        .store
        .rules()
        .map_err(err)?
        .iter()
        .filter(|r| r.enabled)
        .count();
    Ok(json!({
        "devices": devices.len(),
        "devices_up": devices.iter().filter(|d| d.status == "up").count(),
        "snmp_devices": devices.iter().filter(|d| d.snmp).count(),
        "links": links,
        "exporters": Value::Null,
        "flows_last_hour": Value::Null,
        "bytes_last_hour": Value::Null,
        "kinds": kinds,
        "open_alerts": open_alerts,
        "down": down,
        "services": { "total": services.len(), "down": services_down.len(), "certs_expiring": certs },
        "services_down": services_down,
        "config_backups": {
            "total": jobs.len(),
            "failing": jobs.iter().filter(|j| j.failing).count(),
            "changed_24h": changed,
        },
        "compliance": { "rules": rules, "violations": failing.len(), "failing_backups": failing_jobs.len() },
        "sites": sites,
    }))
}

#[cfg(test)]
mod tests {
    use super::allowed;
    use axum::http::Method;

    #[test]
    fn default_deny() {
        let g = Method::GET;
        let p = Method::POST;
        for (m, path) in [
            (&g, "/api/v1/devices"),
            (&g, "/api/v1/devices/12"),
            (&Method::PATCH, "/api/v1/devices/12"),
            (&Method::PATCH, "/devices/12"),
            (&g, "/api/v1/events"),
            (&p, "/api/v1/events/ack"),
            (&g, "/api/v1/config-backups/versions/3/diff"),
            (&p, "/api/v1/config-backups/3/run"),
            (&g, "/api/v1/compliance/results"),
            (&p, "/api/v1/auth/logout"),
            (&Method::DELETE, "/api/v1/auth/tokens/4"),
        ] {
            assert!(allowed(m, path), "{m} {path}");
        }
        for (m, path) in [
            (&g, "/api/v1/config"),
            (&Method::PUT, "/api/v1/devices/12"),
            (&Method::PATCH, "/api/v1/users/3"),
            (&g, "/users"),
            (&Method::PUT, "/api/v1/config"),
            (&g, "/api/v1/users"),
            (&g, "/api/v1/audit"),
            (&g, "/api/v1/backup"),
            (&g, "/api/v1/exporters"),
            (&g, "/api/v1/stats"),
            (&p, "/api/v1/discovery/run"),
            (&p, "/api/v1/devices/import"),
            (&g, "/api/v1/reports/summary"),
            (&g, "/api/v1/events/export"),
            (&g, "/api/v1/metrics"),
            (&p, "/api/v1/config-backups"),
            (&Method::PUT, "/api/v1/config-backups/3"),
            (&Method::DELETE, "/api/v1/config-backups/3"),
            (&p, "/api/v1/services"),
            (&p, "/api/v1/services/test"),
            (&p, "/api/v1/compliance/rules"),
            (&p, "/api/v1/compliance/check"),
            (&p, "/api/v1/alerts/test"),
            (&g, "/api/v1/devices/12/../../users"),
            (&g, "/api/v1/devices/x"),
            (&g, "/metrics"),
            (&g, "/api/v2/devices"),
        ] {
            assert!(!allowed(m, path), "{m} {path}");
        }
    }
}

#[cfg(test)]
mod api_tests;
