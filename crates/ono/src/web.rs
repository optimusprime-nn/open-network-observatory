//! HTTP API (docs/API.md) and the embedded dashboard.

use crate::{config::Config, discovery::Engine};
use axum::{
    Json, Router,
    extract::{Path, Query, Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use ono_core::collector::CollectorStats;
use ono_store::{Store, TopBy};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    sync::{Arc, Mutex, RwLock},
    time::Instant,
};

pub struct App {
    pub config: Arc<RwLock<Config>>,
    pub config_path: PathBuf,
    pub store: Arc<Store>,
    pub discovery: Engine,
    pub collector: Arc<Mutex<Option<ono_core::collector::Collector>>>,
    pub collector_error: Option<String>,
    pub started: Instant,
    /// Set when saved settings need a restart to take effect.
    pub restart_pending: Mutex<Vec<String>>,
    /// Datagrams received by the syslog listener, when it is running.
    pub syslog_received: Option<Arc<std::sync::atomic::AtomicU64>>,
    /// Traps received, when the trap listener is running.
    pub traps_received: Option<Arc<std::sync::atomic::AtomicU64>>,
    /// The trap receiver, for detailed counters and its SNMPv3 engine ID.
    pub traps: Option<crate::traps::TrapReceiver>,
    /// Lower-case host names accepted in Host/Origin headers.
    pub allowed_hosts: Vec<String>,
    /// CSP frame-ancestors source list ("'none'" by default).
    pub frame_ancestors: String,
    /// Failed sign-in limiter.
    pub limiter: crate::auth::Limiter,
    /// Single sign-on flows in progress.
    pub oidc: crate::oidc::Flows,
    /// Host keys of backed-up devices.
    pub known_hosts: PathBuf,
    /// This ONO's reports to a central (when it is a remote collector).
    pub federation: crate::federation::SharedStatus,
    /// The Proxmox VE poller's last results, and a way to poll now.
    pub proxmox: crate::proxmox::SharedStatus,
    pub proxmox_trigger: crate::proxmox::Trigger,
    /// The VMware vSphere poller's last results, and a way to poll now.
    pub vmware: crate::vmware::SharedStatus,
    pub vmware_trigger: crate::vmware::Trigger,
    /// Country lookups for the traffic analysis page.
    pub geo: Arc<crate::geo::Geo>,
    pub names: Arc<crate::names::Names>,
    /// Flow searches waiting for remote collectors (central side).
    pub flow_queries: crate::federation::queries::FlowQueries,
    /// Windows sign-in handshakes in progress.
    pub negotiate: crate::negotiate::Handshakes,
}

/// Host names the server answers to: loopback, the listen address (or every
/// local address when listening on all interfaces), the machine name, and
/// configured extras.
pub fn allowed_hosts(cfg: &Config) -> Vec<String> {
    let mut out: Vec<String> = vec!["localhost".into(), "127.0.0.1".into(), "::1".into()];
    if let Ok(listen) = cfg.server.listen.parse::<std::net::SocketAddr>() {
        if listen.ip().is_unspecified() {
            out.extend(
                crate::net::local_addresses()
                    .into_iter()
                    .map(|a| a.to_string()),
            );
        } else {
            out.push(listen.ip().to_string());
        }
    }
    for var in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(h) = std::env::var(var)
            && !h.is_empty()
        {
            out.push(h.clone());
            out.push(format!("{h}.local"));
        }
    }
    if let Ok(h) = std::fs::read_to_string("/etc/hostname") {
        let h = h.trim();
        if !h.is_empty() {
            out.push(h.to_string());
        }
    }
    out.extend(cfg.server.allowed_hosts.iter().cloned());
    let mut out: Vec<String> = out
        .into_iter()
        .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Host part of a Host header or Origin authority ("[::1]:8787" -> "::1").
fn host_only(authority: &str) -> String {
    let a = authority.trim();
    let host = if let Some(rest) = a.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        a.rsplit_once(':').map_or(a, |(h, p)| {
            if p.chars().all(|c| c.is_ascii_digit()) {
                h
            } else {
                a
            }
        })
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// Refuse requests addressed to unknown host names (DNS rebinding) and
/// state-changing requests initiated by other sites (CSRF).
async fn request_guard(State(app): State<Shared>, req: Request, next: Next) -> Response {
    let h = req.headers();
    if let Some(host) = h.get(header::HOST).and_then(|v| v.to_str().ok())
        && !app.allowed_hosts.contains(&host_only(host))
    {
        return ApiError(
            StatusCode::MISDIRECTED_REQUEST,
            "unknown host name; add it to [server] allowed_hosts".into(),
        )
        .into_response();
    }
    let safe = matches!(
        *req.method(),
        axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS
    );
    if !safe {
        let cross_site = h
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v == "cross-site");
        let bad_origin = h
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|o| {
                o == "null"
                    || o.split_once("://").is_none_or(|(_, authority)| {
                        !app.allowed_hosts.contains(&host_only(authority))
                    })
            });
        if cross_site || bad_origin {
            return ApiError(StatusCode::FORBIDDEN, "cross-site request refused".into())
                .into_response();
        }
    }
    next.run(req).await
}

impl App {
    pub(crate) fn online_window_ms(&self) -> i64 {
        self.config
            .read()
            .map(|c| c.online_window_ms())
            .unwrap_or(3_600_000)
    }

    fn collector_stats(&self) -> Option<CollectorStats> {
        self.collector.lock().ok()?.as_ref().map(|c| c.stats())
    }

    /// Senders the collector dropped (not allowed, undecodable), newest first.
    fn dropped_senders(&self) -> Vec<Value> {
        let to_ms = |t: std::time::SystemTime| {
            t.duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as i64)
        };
        self.collector
            .lock()
            .ok()
            .and_then(|c| c.as_ref().map(|c| c.dropped_senders()))
            .unwrap_or_default()
            .into_iter()
            .map(|d| {
                json!({
                    "ip": d.ip.to_string(),
                    "not_allowed": d.not_allowed,
                    "undecodable": d.undecodable,
                    "last_error": d.last_error,
                    "last_ms": to_ms(d.last),
                })
            })
            .collect()
    }
}

pub(crate) type Shared = Arc<App>;

pub struct ApiError(pub StatusCode, pub String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

pub(crate) type ApiResult = Result<Json<Value>, ApiError>;

/// Run a blocking store query off the async executor.
pub(crate) async fn blocking<T, F>(app: &Shared, f: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce(&App) -> Result<T, String> + Send + 'static,
{
    let app = app.clone();
    tokio::task::spawn_blocking(move || f(&app))
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e))
}

pub(crate) fn s<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

pub fn router(app: Shared) -> Router {
    let app_for_headers = app.clone();
    let api = Router::new()
        .route("/stats", get(stats))
        .route("/overview", get(overview))
        .route("/devices", get(crate::web_inventory::devices))
        .route("/devices/bulk", post(crate::web_inventory::bulk))
        .route("/devices/delete", post(crate::web_inventory::delete_many))
        .route("/devices/import", post(crate::web_inventory::import))
        .route("/sites", get(crate::web_inventory::sites))
        .route("/reports/summary", get(crate::web_inventory::report))
        .route("/reports/send", post(crate::web_inventory::send_report))
        .route("/events/export", get(crate::web_inventory::events_csv))
        .route("/backup", get(crate::web_inventory::backup))
        .route(
            "/devices/{id}",
            get(device).patch(patch_device).delete(delete_device),
        )
        .route(
            "/services",
            get(crate::web_services::list).post(crate::web_services::create),
        )
        .route("/services/test", post(crate::web_services::test))
        .route(
            "/services/{id}",
            axum::routing::put(crate::web_services::update).delete(crate::web_services::delete),
        )
        .route("/services/{id}/run", post(crate::web_services::run))
        .route("/services/{id}/history", get(crate::web_services::history))
        .route(
            "/config-backups",
            get(crate::web_backups::list).post(crate::web_backups::create),
        )
        .route(
            "/config-backups/{id}",
            axum::routing::put(crate::web_backups::update).delete(crate::web_backups::delete),
        )
        .route("/config-backups/{id}/run", post(crate::web_backups::run))
        .route(
            "/config-backups/{id}/versions",
            get(crate::web_backups::versions),
        )
        .route(
            "/config-backups/versions/{vid}",
            get(crate::web_backups::version),
        )
        .route(
            "/config-backups/versions/{vid}/diff",
            get(crate::web_backups::diff),
        )
        .route("/compliance", get(crate::web_compliance::list))
        .route("/compliance/rules", post(crate::web_compliance::create))
        .route(
            "/compliance/rules/{id}",
            axum::routing::put(crate::web_compliance::update).delete(crate::web_compliance::delete),
        )
        .route("/compliance/check", post(crate::web_compliance::check))
        .route("/compliance/test", post(crate::web_compliance::test))
        .route("/compliance/results", get(crate::web_compliance::results))
        .route(
            "/federation/collectors",
            get(crate::web_federation::list).post(crate::web_federation::create),
        )
        .route(
            "/federation/collectors/{id}",
            axum::routing::delete(crate::web_federation::delete),
        )
        .route(
            "/federation/collectors/{id}/token",
            post(crate::web_federation::rotate),
        )
        .route("/federation/devices", get(crate::web_federation::devices))
        .route("/federation/traffic", get(crate::web_federation::traffic))
        .route(
            "/federation/collectors/{id}/flows",
            get(crate::web_federation::flows),
        )
        .route("/proxmox", get(proxmox_status))
        .route("/proxmox/poll", post(proxmox_poll))
        .route("/vmware", get(vmware_status))
        .route("/vmware/poll", post(vmware_poll))
        .route("/topology", get(topology))
        .route("/traffic/analysis", get(traffic_analysis))
        .route("/traffic/owner", get(traffic_owner))
        .route("/traffic/top", get(top))
        .route("/traffic/series", get(series))
        .route("/flows", get(flows))
        .route("/exporters", get(exporters))
        .route("/devices/{id}/availability", get(availability))
        .route("/devices/{id}/wake", post(wake))
        .route("/devices/{id}/scan", post(scan_device))
        .route("/tools/ping", post(tool_ping))
        .route("/tools/traceroute", post(tool_traceroute))
        .route("/events", get(events))
        .route("/logs", get(logs))
        .route("/events/ack", post(ack_events))
        .route("/alerts/test", post(test_alert))
        .route("/discovery/run", post(discovery_run))
        .route("/discovery/status", get(discovery_status))
        .route("/config", get(get_config).put(put_config))
        .route("/auth/me", get(crate::web_auth::me))
        .route("/auth/ldap/test", post(crate::web_auth::directory_test))
        .route("/auth/password", post(crate::web_auth::change_password))
        .route(
            "/auth/tokens",
            get(crate::web_auth::list_tokens).post(crate::web_auth::create_token),
        )
        .route(
            "/auth/tokens/{id}",
            axum::routing::delete(crate::web_auth::delete_token),
        )
        .route(
            "/users",
            get(crate::web_auth::list_users).post(crate::web_auth::create_user),
        )
        .route(
            "/users/{id}",
            axum::routing::patch(crate::web_auth::update_user).delete(crate::web_auth::delete_user),
        )
        .route("/audit", get(crate::web_auth::audit_log))
        .layer(middleware::from_fn_with_state(
            app.clone(),
            crate::web_auth::authenticate,
        ));
    let metrics_route =
        Router::new()
            .route("/metrics", get(prometheus))
            .layer(middleware::from_fn_with_state(
                app.clone(),
                crate::web_auth::authenticate,
            ));
    Router::new()
        .merge(metrics_route)
        .route("/api/v1/health", get(health))
        // Collector reports: a collector token, not a user's sign-in.
        .route(
            "/api/v1/federation/report",
            post(crate::web_federation::report).layer(axum::extract::DefaultBodyLimit::max(
                crate::federation::MAX_REPORT_BYTES + 1024,
            )),
        )
        // Flow searches: collectors' long polls and answers (collector token).
        .route(
            "/api/v1/federation/queries",
            get(crate::web_federation::poll_queries),
        )
        .route(
            "/api/v1/federation/queries/{id}",
            post(crate::web_federation::answer_query).layer(axum::extract::DefaultBodyLimit::max(
                crate::federation::queries::MAX_ANSWER_BYTES + 1024,
            )),
        )
        .route("/api/v1/auth/status", get(crate::web_auth::status))
        .route("/api/v1/auth/login", post(crate::web_auth::login))
        .route("/api/v1/auth/setup", post(crate::web_auth::setup))
        .route("/api/v1/auth/logout", post(crate::web_auth::logout))
        .route("/api/v1/auth/oidc/start", get(crate::web_oidc::start))
        .route("/api/v1/auth/oidc/callback", get(crate::web_oidc::callback))
        .route("/api/v1/auth/negotiate", get(crate::web_auth::negotiate))
        .nest("/api/v1", api)
        .route("/", get(index))
        .route("/app.js", get(app_js))
        .route("/app.css", get(app_css))
        .route("/world.json", get(world_json))
        .fallback(get(index))
        .layer(middleware::from_fn_with_state(app.clone(), request_guard))
        .with_state(app)
        .layer(middleware::from_fn_with_state(
            app_for_headers,
            security_headers,
        ))
}

async fn security_headers(State(app): State<Shared>, req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    // Framing is refused unless [server] frame_ancestors names who may embed
    // the dashboard (the OPNsense plugin does, for its own GUI).
    let ancestors = app.frame_ancestors.clone();
    let csp = format!(
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; frame-ancestors {ancestors}"
    );
    if let Ok(v) = HeaderValue::from_str(&csp) {
        h.insert(header::CONTENT_SECURITY_POLICY, v);
    }
    if ancestors == "'none'" {
        h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    }
    res
}

/// Compare in time independent of where the inputs differ and of the
/// secret's length (both sides are folded over the longer length).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let n = a.len().max(b.len());
    let mut diff = (a.len() ^ b.len()) as u64;
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= u64::from(x ^ y);
    }
    diff == 0
}

async fn prometheus(State(app): State<Shared>) -> Result<Response, ApiError> {
    let body = blocking(&app, crate::metrics::render).await?;
    Ok((
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
        .into_response())
}

async fn health(State(app): State<Shared>) -> Json<Value> {
    let token = app
        .config
        .read()
        .map(|c| !c.server.token.is_empty())
        .unwrap_or(false);
    let tls = app.config.read().map(|c| c.server.tls).unwrap_or(false);
    Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_s": app.started.elapsed().as_secs(),
        "auth": token,
        "tls": tls,
    }))
}

async fn stats(State(app): State<Shared>) -> ApiResult {
    let collector = app.collector_stats();
    let discovery = app.discovery.status();
    let store = app.store.stats();
    let (listen, enabled) = app
        .config
        .read()
        .map(|c| (c.netflow.listen.clone(), c.netflow.enabled))
        .unwrap_or_default();
    Ok(Json(json!({
        "netflow": {
            "enabled": enabled,
            "listen": listen,
            "running": collector.is_some(),
            "dropped_senders": app.dropped_senders(),
            "error": app.collector_error,
            "collector": collector.map(|c| json!({
                "datagrams_received": c.datagrams_received,
                "bytes_received": c.bytes_received,
                "queue_drops": c.queue_drops,
                "not_allowed": c.not_allowed,
                "recv_errors": c.recv_errors,
                "queue_depth": c.queue_depth,
                "decoder": format!("{:?}", c.decoder),
                "packets": c.decoder.packets,
                "malformed": c.decoder.malformed,
                "flows": c.decoder.flows,
                "templates_cached": c.decoder.templates_cached,
                "unknown_template_flowsets": c.decoder.unknown_template_flowsets,
                "sequence_missing": c.decoder.sequence_missing,
                "exporter_restarts": c.decoder.exporter_restarts,
            })),
        },
        "discovery": discovery,
        "storage": store,
        "federation": app.federation.lock().ok().and_then(|f| f.last_attempt_ms.is_some().then(|| f.clone())),
        "syslog": {
            "running": app.syslog_received.is_some(),
            "received": app.syslog_received.as_ref().map(|c| c.load(std::sync::atomic::Ordering::Relaxed)),
        },
        "traps": {
            "running": app.traps_received.is_some(),
            "received": app.traps_received.as_ref().map(|c| c.load(std::sync::atomic::Ordering::Relaxed)),
            "stats": app.traps.as_ref().map(|t| t.stats()),
            "engine_id": app.traps.as_ref().map(|t| t.engine_id.clone()),
        },
        "restart_pending": app.restart_pending.lock().map(|v| v.clone()).unwrap_or_default(),
        "uptime_s": app.started.elapsed().as_secs(),
        "version": env!("CARGO_PKG_VERSION"),
    })))
}

async fn overview(
    State(app): State<Shared>,
    axum::Extension(who): axum::Extension<crate::auth::Principal>,
) -> ApiResult {
    if let Some(sites) = who.sites.clone() {
        let v = blocking(&app, move |a| {
            let scope = a.store.site_scope(&sites).map_err(s)?;
            crate::scope::overview(a, &sites, &scope)
        })
        .await?;
        return Ok(Json(v));
    }
    let w = app.online_window_ms();
    let v = blocking(&app, move |a| {
        let down = a
            .store
            .monitor_targets()
            .map_err(s)?
            .into_iter()
            .filter(|t| t.state == "down")
            .map(|t| json!({ "id": t.device_id, "name": t.name, "ip": t.ip }))
            .collect::<Vec<_>>();
        let services_down: Vec<Value> = a
            .store
            .services(None)
            .map_err(s)?
            .into_iter()
            .filter(|c| c.state == "down" && c.enabled)
            .map(|c| json!({ "id": c.id, "name": c.name, "detail": c.last_detail, "device_id": c.device_id }))
            .collect();
        Ok((
            a.store.overview(w).map_err(s)?,
            a.store.open_alerts().map_err(s)?,
            down,
            a.store.service_counts(14 * 86_400_000).map_err(s)?,
            services_down,
            a.store.backup_counts(86_400_000).map_err(s)?,
            a.store.compliance_counts().map_err(s)?,
            a.store.collectors().map_err(s)?,
        ))
    })
    .await?;
    let (v, open, down, svc, services_down, bk, cmp, cols) =
        (v.0, v.1, v.2, v.3, v.4, v.5, v.6, v.7);
    let mut v = json!(v);
    v["open_alerts"] = json!(open);
    v["down"] = json!(down);
    v["services"] = json!({ "total": svc.0, "down": svc.1, "certs_expiring": svc.2 });
    v["services_down"] = json!(services_down);
    v["config_backups"] = json!({ "total": bk.0, "failing": bk.1, "changed_24h": bk.2 });
    v["compliance"] = json!({ "rules": cmp.0, "violations": cmp.1, "failing_backups": cmp.2 });
    v["collectors"] = json!({
        "total": cols.len(),
        "silent": cols.iter().filter(|c| c.silent).count(),
        "devices": cols.iter().map(|c| c.devices).sum::<i64>(),
        "down": cols.iter().map(|c| c.down).sum::<i64>(),
    });
    Ok(Json(v))
}

async fn device(
    State(app): State<Shared>,
    axum::Extension(who): axum::Extension<crate::auth::Principal>,
    Path(id): Path<i64>,
) -> ApiResult {
    let scope = crate::scope::scope(&app, &who).await?;
    crate::scope::require_device(&scope, Some(id), "device")?;
    let w = app.online_window_ms();
    match blocking(&app, move |a| a.store.device(id, w).map_err(s)).await? {
        Some(d) => Ok(Json(json!(d))),
        None => Err(ApiError(StatusCode::NOT_FOUND, "no such device".into())),
    }
}

#[derive(Deserialize)]
struct DevicePatch {
    label: Option<String>,
    kind: Option<String>,
    notes: Option<String>,
    /// true, false, or "auto"
    monitored: Option<Value>,
    /// Suppress notifications for this many minutes; 0 unmutes.
    mute_minutes: Option<i64>,
    /// Site name; "" clears it.
    site: Option<String>,
    /// Replaces the tag set.
    tags: Option<Vec<String>>,
}

async fn patch_device(
    State(app): State<Shared>,
    axum::Extension(who): axum::Extension<crate::auth::Principal>,
    Path(id): Path<i64>,
    Json(p): Json<DevicePatch>,
) -> ApiResult {
    let scope = crate::scope::scope(&app, &who).await?;
    crate::scope::require_device(&scope, Some(id), "device")?;
    if let Some(site) = &p.site
        && who.sites.is_some()
        && (site.trim().is_empty() || !crate::scope::may_assign_site(&who, site))
    {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "you can only move devices to one of your sites".into(),
        ));
    }
    let monitored = match &p.monitored {
        None => None,
        Some(Value::Bool(b)) => Some(Some(*b)),
        Some(Value::String(a)) if a == "auto" => Some(None),
        Some(_) => {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "monitored must be true, false or \"auto\"".into(),
            ));
        }
    };
    let ok = blocking(&app, move |a| {
        if let Some(m) = monitored {
            a.store.set_monitored(id, m).map_err(s)?;
        }
        if (p.site.is_some() || p.tags.is_some())
            && !a
                .store
                .set_site_tags(id, p.site.as_deref(), p.tags.as_deref())
                .map_err(s)?
        {
            return Ok(false);
        }
        if let Some(mins) = p.mute_minutes {
            let until = (mins > 0).then(|| ono_store::now_ms() + mins.min(366 * 24 * 60) * 60_000);
            a.store.set_muted(id, until).map_err(s)?;
        }
        a.store
            .update_device(
                id,
                p.label.as_deref(),
                p.kind.as_deref(),
                p.notes.as_deref(),
            )
            .map_err(s)
    })
    .await
    .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.1))?;
    if ok {
        Ok(Json(json!({ "ok": true })))
    } else {
        Err(ApiError(StatusCode::NOT_FOUND, "no such device".into()))
    }
}

#[derive(Deserialize)]
struct TargetBody {
    ip: String,
    count: Option<u32>,
}

fn parse_ip(s: &str) -> Result<std::net::IpAddr, ApiError> {
    s.trim()
        .parse()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, format!("not an IP address: {s}")))
}

/// Site-limited users may only reach their own devices' addresses.
async fn reachable(
    app: &Shared,
    who: &crate::auth::Principal,
    ip: std::net::IpAddr,
) -> Result<(), ApiError> {
    if let Some(scope) = crate::scope::scope(app, who).await?
        && !scope.ip(Some(&ip.to_string()))
    {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "you can only reach the devices at your sites".into(),
        ));
    }
    Ok(())
}

async fn tool_ping(
    State(app): State<Shared>,
    axum::Extension(who): axum::Extension<crate::auth::Principal>,
    Json(b): Json<TargetBody>,
) -> ApiResult {
    let ip = parse_ip(&b.ip)?;
    reachable(&app, &who, ip).await?;
    let r = blocking(&app, move |_| {
        Ok(crate::tools::ping(ip, b.count.unwrap_or(4), &[]))
    })
    .await?;
    Ok(Json(json!(r)))
}

async fn tool_traceroute(
    State(app): State<Shared>,
    axum::Extension(who): axum::Extension<crate::auth::Principal>,
    Json(b): Json<TargetBody>,
) -> ApiResult {
    let ip = parse_ip(&b.ip)?;
    reachable(&app, &who, ip).await?;
    let hops = blocking(&app, move |_| crate::tools::traceroute(ip)).await?;
    Ok(Json(json!({ "hops": hops })))
}

async fn wake(
    State(app): State<Shared>,
    axum::Extension(who): axum::Extension<crate::auth::Principal>,
    Path(id): Path<i64>,
) -> ApiResult {
    let scope = crate::scope::scope(&app, &who).await?;
    crate::scope::require_device(&scope, Some(id), "device")?;
    let sent = blocking(&app, move |a| {
        let d = a.store.device(id, 1).map_err(s)?.ok_or("no such device")?;
        let mac: ono_core::inventory::Mac = d
            .summary
            .mac
            .as_deref()
            .ok_or("this device has no known MAC address")?
            .parse()
            .map_err(|e: &str| e.to_string())?;
        crate::tools::wake(mac)
    })
    .await
    .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.1))?;
    Ok(Json(json!({ "sent": sent })))
}

#[derive(Deserialize, Default)]
struct ScanBody {
    range: Option<String>,
}

async fn scan_device(
    State(app): State<Shared>,
    axum::Extension(who): axum::Extension<crate::auth::Principal>,
    Path(id): Path<i64>,
    body: Option<Json<ScanBody>>,
) -> ApiResult {
    let scope = crate::scope::scope(&app, &who).await?;
    crate::scope::require_device(&scope, Some(id), "device")?;
    let range = body.and_then(|b| b.0.range).unwrap_or_else(|| "top".into());
    let open = blocking(&app, move |a| {
        let d = a.store.device(id, 1).map_err(s)?.ok_or("no such device")?;
        let ip: std::net::IpAddr = d
            .summary
            .ip
            .as_deref()
            .ok_or("this device has no address")?
            .parse()
            .map_err(s)?;
        let open = crate::tools::deep_scan(ip, &range)?;
        let mut o = ono_core::inventory::HostObservation::new(
            ip,
            ono_core::inventory::ObservationSource::Probe,
            ono_store::now_ms() as u64,
        );
        o.open_tcp_ports = open.clone();
        if !open.is_empty() {
            a.store.record_discovery(vec![o], None);
        }
        Ok(open)
    })
    .await
    .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e.1))?;
    Ok(Json(json!({ "open_tcp_ports": open })))
}

#[derive(Deserialize)]
struct AvailQ {
    days: Option<i64>,
}

async fn availability(
    State(app): State<Shared>,
    axum::Extension(who): axum::Extension<crate::auth::Principal>,
    Path(id): Path<i64>,
    Query(q): Query<AvailQ>,
) -> ApiResult {
    let scope = crate::scope::scope(&app, &who).await?;
    crate::scope::require_device(&scope, Some(id), "device")?;
    let v = blocking(&app, move |a| {
        a.store.availability(id, q.days.unwrap_or(7)).map_err(s)
    })
    .await?;
    Ok(Json(json!(v)))
}

#[derive(Deserialize)]
struct EventsQ {
    limit: Option<i64>,
    since: Option<i64>,
    kind: Option<String>,
    device: Option<i64>,
    open: Option<bool>,
    min: Option<String>,
}

async fn events(
    State(app): State<Shared>,
    axum::Extension(who): axum::Extension<crate::auth::Principal>,
    Query(q): Query<EventsQ>,
) -> ApiResult {
    let query = ono_store::EventQuery {
        since_ms: q.since,
        device_id: q.device,
        kind: q.kind.filter(|k| !k.is_empty()),
        unacknowledged: q.open.unwrap_or(false),
        min_severity: q.min.as_deref().and_then(ono_store::Severity::parse),
        limit: q.limit.unwrap_or(200),
        sites: who.sites.clone(),
    };
    let sites = who.sites.clone();
    let (rows, open) = blocking(&app, move |a| {
        let open = match sites {
            None => a.store.open_alerts().map_err(s)?,
            Some(sites) => a
                .store
                .events(&ono_store::EventQuery {
                    unacknowledged: true,
                    min_severity: Some(ono_store::Severity::Warning),
                    limit: 5000,
                    sites: Some(sites),
                    ..Default::default()
                })
                .map_err(s)?
                .len() as i64,
        };
        Ok((a.store.events(&query).map_err(s)?, open))
    })
    .await?;
    Ok(Json(json!({ "events": rows, "open_alerts": open })))
}

#[derive(Deserialize)]
struct LogsQ {
    device: Option<i64>,
    ip: Option<String>,
    max_severity: Option<u8>,
    q: Option<String>,
    limit: Option<i64>,
}

async fn logs(
    State(app): State<Shared>,
    axum::Extension(who): axum::Extension<crate::auth::Principal>,
    Query(q): Query<LogsQ>,
) -> ApiResult {
    let query = ono_store::LogQuery {
        device_id: q.device,
        source_ip: q.ip.filter(|i| !i.is_empty()),
        max_severity: q.max_severity,
        text: q.q,
        limit: q.limit.unwrap_or(300),
        sites: who.sites.clone(),
    };
    let rows = blocking(&app, move |a| a.store.logs(&query).map_err(s)).await?;
    Ok(Json(json!(rows)))
}

#[derive(Deserialize, Default)]
struct AckBody {
    #[serde(default)]
    ids: Vec<i64>,
}

async fn ack_events(
    State(app): State<Shared>,
    axum::Extension(who): axum::Extension<crate::auth::Principal>,
    Json(b): Json<AckBody>,
) -> ApiResult {
    let sites = who.sites.clone();
    let n = blocking(&app, move |a| {
        let Some(sites) = sites else {
            return a.store.ack_events(&b.ids).map_err(s);
        };
        // Only the user's own open events; an empty list means all of them.
        let open: Vec<i64> = a
            .store
            .events(&ono_store::EventQuery {
                unacknowledged: true,
                limit: 5000,
                sites: Some(sites),
                ..Default::default()
            })
            .map_err(s)?
            .into_iter()
            .map(|e| e.id)
            .filter(|id| b.ids.is_empty() || b.ids.contains(id))
            .collect();
        if open.is_empty() {
            return Ok(0);
        }
        a.store.ack_events(&open).map_err(s)
    })
    .await?;
    Ok(Json(json!({ "acknowledged": n })))
}

/// Send a test message to every configured destination and report each result.
async fn test_alert(State(app): State<Shared>) -> ApiResult {
    let alerts = app
        .config
        .read()
        .map(|c| c.alerts.clone())
        .unwrap_or_default();
    let results = blocking(&app, move |a| {
        let e = ono_store::EventRow {
            id: 0,
            ts: ono_store::now_ms(),
            kind: "test".into(),
            severity: "warning".into(),
            device_id: None,
            subject: "Test notification".into(),
            message: "Open Network Observatory can reach this destination.".into(),
            acknowledged: false,
        };
        let mut out = Vec::new();
        for (i, url) in alerts.webhooks.iter().enumerate() {
            let r = crate::monitor::send_webhook_checked(url, &e, alerts.allow_local_destinations);
            out.push(json!({ "destination": format!("webhook {}", i + 1), "ok": r.is_ok(), "error": r.err() }));
        }
        if alerts.email.configured() {
            let r = crate::monitor::send_email(&alerts.email, &e);
            out.push(json!({ "destination": "email", "ok": r.is_ok(), "error": r.err() }));
        }
        if !alerts.ntfy.is_empty() {
            let r = crate::monitor::send_ntfy_checked(&alerts.ntfy, &e, alerts.allow_local_destinations);
            out.push(json!({ "destination": "ntfy", "ok": r.is_ok(), "error": r.err() }));
        }
        a.store.add_event(
            "test",
            ono_store::Severity::Info,
            None,
            "Test notification sent",
            &format!("{} destination(s) tried.", out.len()),
        );
        Ok(out)
    })
    .await?;
    Ok(Json(json!({ "results": results })))
}

async fn delete_device(
    State(app): State<Shared>,
    axum::Extension(p): axum::Extension<crate::auth::Principal>,
    Path(id): Path<i64>,
) -> ApiResult {
    let scope = crate::scope::scope(&app, &p).await?;
    crate::scope::require_device(&scope, Some(id), "device")?;
    let ok = blocking(&app, move |a| a.store.delete_device(id).map_err(s)).await?;
    if ok {
        app.store
            .audit(&p.name, "device_deleted", &format!("#{id}"), None);
    }
    Ok(Json(json!({ "ok": ok })))
}

#[derive(Deserialize)]
struct TopoQ {
    minutes: Option<i64>,
    /// Include the devices and links of remote collectors.
    remote: Option<bool>,
}

async fn topology(
    State(app): State<Shared>,
    axum::Extension(who): axum::Extension<crate::auth::Principal>,
    Query(q): Query<TopoQ>,
) -> ApiResult {
    let w = app.online_window_ms();
    let scope = crate::scope::scope(&app, &who).await?;
    let v = blocking(&app, move |a| {
        let hints = crate::net::gateway_hints();
        let mut t = a
            .store
            .topology_via(w, q.minutes.unwrap_or(5), &hints)
            .map_err(s)?;
        if let Some(scope) = scope {
            // Their devices and the links between them; no outside node.
            t.nodes.retain(|n| scope.devices.contains(&n.id));
            t.edges
                .retain(|e| scope.devices.contains(&e.from) && scope.devices.contains(&e.to));
            t.gateway = t.gateway.filter(|g| scope.devices.contains(g));
            return Ok(json!(t));
        }
        let mut v = json!(t);
        if q.remote.unwrap_or(false) {
            crate::web_federation::add_remote_topology(&a.store, &mut v).map_err(s)?;
        }
        Ok(v)
    })
    .await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct TopQ {
    minutes: Option<i64>,
    by: Option<String>,
    limit: Option<i64>,
    /// "local" (default), or a collector id.
    source: Option<String>,
}

/// Where traffic figures come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    Local,
    /// This ONO plus every collector.
    All,
    Collector(i64),
}

/// 404 unless the collector exists.
async fn known_collector(app: &Shared, src: Source) -> Result<(), ApiError> {
    let Source::Collector(id) = src else {
        return Ok(());
    };
    let found = blocking(app, move |a| a.store.collector(id).map_err(s)).await?;
    match found {
        Some(_) => Ok(()),
        None => Err(ApiError(StatusCode::NOT_FOUND, "no such collector".into())),
    }
}

fn source(raw: Option<&str>, who: &crate::auth::Principal) -> Result<Source, ApiError> {
    let src = match raw.unwrap_or("local") {
        "" | "local" => return Ok(Source::Local),
        "all" => Source::All,
        id => Source::Collector(id.parse().map_err(|_| {
            ApiError(
                StatusCode::BAD_REQUEST,
                "source must be local, all or a collector id".into(),
            )
        })?),
    };
    // Accounts limited to sites do not see collectors.
    if who.sites.is_some() {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "remote collectors are not available to accounts limited to sites".into(),
        ));
    }
    Ok(src)
}

async fn top(
    State(app): State<Shared>,
    axum::Extension(who): axum::Extension<crate::auth::Principal>,
    Query(q): Query<TopQ>,
) -> ApiResult {
    let by = TopBy::parse(q.by.as_deref().unwrap_or("talkers")).ok_or_else(|| {
        ApiError(
            StatusCode::BAD_REQUEST,
            "by must be talkers|conversations|ports|protocols|exporters".into(),
        )
    })?;
    let src = source(q.source.as_deref(), &who)?;
    known_collector(&app, src).await?;
    match src {
        Source::Local => {}
        Source::All => {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "top lists are per source: local or a collector id".into(),
            ));
        }
        Source::Collector(id) => {
            let v = blocking(&app, move |a| {
                crate::web_federation::remote_top(&a.store, id, by, q.limit.unwrap_or(20))
                    .map_err(s)
            })
            .await?;
            return Ok(Json(v));
        }
    }
    let scope = crate::scope::scope(&app, &who).await?;
    let v = blocking(&app, move |a| {
        let limit = q.limit.unwrap_or(20).clamp(1, 1000);
        let Some(scope) = scope else {
            return a.store.top(by, q.minutes.unwrap_or(60), limit).map_err(s);
        };
        // Rows that involve the user's devices, from a wider ranking.
        // Port, protocol and exporter totals cover all traffic, so a
        // site-limited user gets none.
        if !matches!(by, TopBy::Talkers | TopBy::Conversations) {
            return Ok(Vec::new());
        }
        let mut rows = a
            .store
            .top(by, q.minutes.unwrap_or(60), (limit * 20).min(5000))
            .map_err(s)?;
        rows.retain(|r| {
            scope.device(r.device_id) || scope.ip(Some(&r.key)) || scope.ip(r.peer.as_deref())
        });
        rows.truncate(limit as usize);
        Ok(rows)
    })
    .await?;
    Ok(Json(json!(v)))
}

#[derive(Deserialize)]
struct SeriesQ {
    minutes: Option<i64>,
    device: Option<i64>,
    /// "local" (default), "all" or a collector id.
    source: Option<String>,
}

/// Add up per-minute points from several sources.
fn sum_series(parts: Vec<Vec<ono_store::SeriesPoint>>) -> Vec<ono_store::SeriesPoint> {
    let mut by_t: std::collections::BTreeMap<i64, ono_store::SeriesPoint> = Default::default();
    for p in parts.into_iter().flatten() {
        let e = by_t.entry(p.t).or_insert(ono_store::SeriesPoint {
            t: p.t,
            bytes: 0,
            packets: 0,
            flows: 0,
        });
        e.bytes += p.bytes;
        e.packets += p.packets;
        e.flows += p.flows;
    }
    by_t.into_values().collect()
}

async fn series(
    State(app): State<Shared>,
    axum::Extension(who): axum::Extension<crate::auth::Principal>,
    Query(q): Query<SeriesQ>,
) -> ApiResult {
    let src = source(q.source.as_deref(), &who)?;
    known_collector(&app, src).await?;
    if src != Source::Local {
        if q.device.is_some() {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "device works only with the local source".into(),
            ));
        }
        let minutes = q.minutes.unwrap_or(60);
        let v = blocking(&app, move |a| {
            Ok(match src {
                Source::Collector(id) => a.store.collector_series(Some(id), minutes).map_err(s)?,
                _ => sum_series(vec![
                    a.store.series(minutes, None).map_err(s)?,
                    a.store.collector_series(None, minutes).map_err(s)?,
                ]),
            })
        })
        .await?;
        return Ok(Json(json!(v)));
    }
    let scope = crate::scope::scope(&app, &who).await?;
    if q.device.is_some() {
        crate::scope::require_device(&scope, q.device, "device")?;
    }
    let v = blocking(&app, move |a| {
        let minutes = q.minutes.unwrap_or(60);
        match (scope, q.device) {
            (Some(scope), None) => {
                // The sum over the user's devices.
                let mut ids: Vec<i64> = scope.devices.into_iter().collect();
                ids.sort_unstable();
                ids.truncate(500);
                let mut sum: Vec<ono_store::SeriesPoint> = Vec::new();
                for id in ids {
                    for p in a.store.series(minutes, Some(id)).map_err(s)? {
                        match sum.iter_mut().find(|x| x.t == p.t) {
                            Some(x) => {
                                x.bytes += p.bytes;
                                x.packets += p.packets;
                                x.flows += p.flows;
                            }
                            None => sum.push(p),
                        }
                    }
                }
                sum.sort_by_key(|p| p.t);
                Ok(sum)
            }
            (_, device) => a.store.series(minutes, device).map_err(s),
        }
    })
    .await?;
    Ok(Json(json!(v)))
}

#[derive(Deserialize)]
struct FlowsQ {
    minutes: Option<i64>,
    ip: Option<String>,
    port: Option<u16>,
    limit: Option<i64>,
}

async fn flows(
    State(app): State<Shared>,
    axum::Extension(who): axum::Extension<crate::auth::Principal>,
    Query(q): Query<FlowsQ>,
) -> ApiResult {
    let scope = crate::scope::scope(&app, &who).await?;
    let v = blocking(&app, move |a| {
        let ip = q.ip.filter(|i| !i.is_empty());
        let limit = q.limit.unwrap_or(200).clamp(1, 5000);
        let Some(scope) = scope else {
            return a
                .store
                .flows(q.minutes.unwrap_or(5), ip.as_deref(), q.port, limit)
                .map_err(s);
        };
        // Flows to or from the user's devices, from a wider window.
        let mut rows = a
            .store
            .flows(
                q.minutes.unwrap_or(5),
                ip.as_deref(),
                q.port,
                (limit * 20).min(20_000),
            )
            .map_err(s)?;
        rows.retain(|f| scope.ip(f.src.as_deref()) || scope.ip(f.dst.as_deref()));
        rows.truncate(limit as usize);
        Ok(rows)
    })
    .await?;
    Ok(Json(json!(v)))
}

async fn exporters(State(app): State<Shared>) -> ApiResult {
    let v = blocking(&app, |a| a.store.exporters().map_err(s)).await?;
    Ok(Json(json!(v)))
}

#[derive(Deserialize, Default)]
struct RunBody {
    networks: Option<Vec<String>>,
}

async fn discovery_run(
    State(app): State<Shared>,
    body: Option<Json<RunBody>>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let networks = body.and_then(|b| b.0.networks).filter(|n| !n.is_empty());
    if let Some(n) = &networks {
        // Only addresses inside the configured (or attached) networks: a
        // pass sends the SNMP credentials to every target.
        let configured = app
            .config
            .read()
            .map(|c| c.discovery.networks.clone())
            .unwrap_or_default();
        let scope = if configured.is_empty() {
            crate::net::local_subnets()
        } else {
            configured
        };
        let scope: Vec<crate::net::Range> = scope
            .iter()
            .filter_map(|s| crate::net::parse_target(s).ok())
            .collect();
        for t in n {
            let target =
                crate::net::parse_target(t).map_err(|e| ApiError(StatusCode::BAD_REQUEST, e))?;
            if !scope.iter().any(|s| s.covers(&target)) {
                return Err(ApiError(
                    StatusCode::FORBIDDEN,
                    format!(
                        "{t} is outside the discovery networks; add it in Settings > Discovery first"
                    ),
                ));
            }
        }
    }
    if app.discovery.status().running {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "discovery is already running".into(),
        ));
    }
    if !app.discovery.run_now(networks) {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "a discovery pass is already queued".into(),
        ));
    }
    Ok((StatusCode::ACCEPTED, Json(json!({ "queued": true }))))
}

async fn discovery_status(State(app): State<Shared>) -> ApiResult {
    let status = app.discovery.status();
    let runs = blocking(&app, |a| a.store.discovery_runs(20).map_err(s)).await?;
    Ok(Json(json!({ "status": status, "runs": runs })))
}

/// Who generates the config file when ONO must not edit it: the OPNsense
/// plugin writes ono.toml from the firewall's own settings (and would
/// overwrite changes made here at its next Apply).
fn config_manager(path: &std::path::Path) -> Option<&'static str> {
    use std::io::Read as _;
    let mut head = [0u8; 512];
    let n = std::fs::File::open(path)
        .and_then(|mut f| f.read(&mut head))
        .unwrap_or(0);
    String::from_utf8_lossy(&head[..n])
        .contains("generated by the os-ono plugin")
        .then_some("the OPNsense plugin: Services > Network Observatory > Settings on the firewall")
}

/// Whether the service may write its config file (opened for appending,
/// nothing written).
fn config_writable(path: &std::path::Path) -> bool {
    std::fs::OpenOptions::new().append(true).open(path).is_ok() || !path.exists()
}

async fn get_config(State(app): State<Shared>) -> ApiResult {
    let c = app.config.read().map(|c| c.redacted()).unwrap_or_default();
    Ok(Json(json!({
        "config": c,
        "path": app.config_path.display().to_string(),
        "managed_by": config_manager(&app.config_path),
        "writable": config_writable(&app.config_path),
    })))
}

async fn put_config(
    State(app): State<Shared>,
    axum::Extension(p): axum::Extension<crate::auth::Principal>,
    Json(new): Json<Config>,
) -> ApiResult {
    if let Some(by) = config_manager(&app.config_path) {
        return Err(ApiError(
            StatusCode::CONFLICT,
            format!("this configuration is managed by {by}; change it there"),
        ));
    }
    let current = app.config.read().map(|c| c.clone()).unwrap_or_default();
    let new = new.merge_secrets(&current);
    new.validate()
        .map_err(|e| ApiError(StatusCode::BAD_REQUEST, e))?;
    // File locations are not editable over the API: they decide where the
    // service reads and writes with its own privileges.
    for (key, old, now) in [
        ("storage.path", &current.storage.path, &new.storage.path),
        ("server.cert", &current.server.cert, &new.server.cert),
        ("server.key", &current.server.key, &new.server.key),
        // Its contents are sent to the token endpoint, so over the API it
        // could be used to read other files.
        (
            "oidc.client_secret_file",
            &current.oidc.client_secret_file,
            &new.oidc.client_secret_file,
        ),
        // Where directory passwords are sent, which certificates are trusted
        // for it, and a file read with the service's privileges.
        ("ldap.url", &current.ldap.url, &new.ldap.url),
        ("ldap.ca_file", &current.ldap.ca_file, &new.ldap.ca_file),
        (
            "ldap.bind_password_file",
            &current.ldap.bind_password_file,
            &new.ldap.bind_password_file,
        ),
        // A program the service runs, and where it trusts host keys.
        (
            "backups.ssh_program",
            &current.backups.ssh_program,
            &new.backups.ssh_program,
        ),
        (
            "backups.known_hosts",
            &current.backups.known_hosts,
            &new.backups.known_hosts,
        ),
        // Where this ONO sends its devices and events, and with what.
        (
            "federation.central_url",
            &current.federation.central_url,
            &new.federation.central_url,
        ),
        (
            "federation.token",
            &current.federation.token,
            &new.federation.token,
        ),
        (
            "federation.token_file",
            &current.federation.token_file,
            &new.federation.token_file,
        ),
        (
            "federation.ca_file",
            &current.federation.ca_file,
            &new.federation.ca_file,
        ),
    ] {
        if old != now {
            return Err(ApiError(
                StatusCode::FORBIDDEN,
                format!("{key} can only be changed in the config file"),
            ));
        }
    }
    // Backup profiles hold credentials, key and password file paths and
    // commands run on devices.
    if new.backups.profiles != current.backups.profiles {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "backups.profiles can only be changed in the config file".into(),
        ));
    }
    new.save(&app.config_path)
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    // Discovery and SNMP settings apply on the next pass; listeners and
    // storage need a restart.
    let mut restart = Vec::new();
    if new.server != current.server {
        restart.push("server".to_string());
    }
    if new.traps != current.traps {
        restart.push("traps".to_string());
    }
    if new.syslog != current.syslog {
        restart.push("syslog".to_string());
    }
    if new.netflow != current.netflow {
        restart.push("netflow".to_string());
    }
    if new.storage != current.storage {
        restart.push("storage".to_string());
    }
    if let Ok(mut c) = app.config.write() {
        *c = new;
    }
    if let Ok(mut r) = app.restart_pending.lock() {
        for x in &restart {
            if !r.contains(x) {
                r.push(x.clone());
            }
        }
    }
    app.store.audit(
        &p.name,
        "config_saved",
        &format!("restart required: {restart:?}"),
        None,
    );
    Ok(Json(json!({ "ok": true, "restart_required": restart })))
}

const INDEX: &str = include_str!("../ui/index.html");
const APP_JS: &str = include_str!("../ui/app.js");
const APP_CSS: &str = include_str!("../ui/app.css");

async fn index() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], INDEX)
}

async fn app_js() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        APP_JS,
    )
}

async fn app_css() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], APP_CSS)
}

/// Country outlines for the traffic map: Natural Earth 1:110m (public
/// domain), as SVG paths in an equirectangular 720x360 frame.
const WORLD_JSON: &str = include_str!("../ui/world.json");

async fn world_json() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        WORLD_JSON,
    )
}

#[derive(Deserialize)]
struct AnalysisQ {
    minutes: Option<i64>,
}

/// Applications, categories, protocols, top talkers and countries of the
/// last `minutes` (default 60). A site-limited user gets the traffic to or
/// from their devices only.
async fn traffic_analysis(
    State(app): State<Shared>,
    axum::Extension(who): axum::Extension<crate::auth::Principal>,
    Query(q): Query<AnalysisQ>,
) -> ApiResult {
    let minutes = q.minutes.unwrap_or(60).clamp(1, 60 * 24 * 31);
    let scope = crate::scope::scope(&app, &who).await?;
    let v = blocking(&app, move |a| {
        let only: Option<Vec<String>> = scope.map(|sc| sc.ips.iter().cloned().collect());
        let b = a
            .store
            .traffic_breakdown(minutes, 15, only.as_deref())
            .map_err(s)?;
        let rdns = a
            .config
            .read()
            .map(|c| c.geo.enabled && c.geo.reverse_dns)
            .unwrap_or(false);
        Ok(crate::analysis::build(&b, &a.geo, &a.names, rdns, minutes))
    })
    .await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct OwnerQ {
    ip: String,
}

/// Who an address belongs to: country and network (AS number and
/// organisation) from the local databases, and its reverse DNS name (looked
/// up now when it is not cached and `[geo] reverse_dns` is on).
async fn traffic_owner(State(app): State<Shared>, Query(q): Query<OwnerQ>) -> ApiResult {
    let ip: std::net::IpAddr =
        q.ip.trim()
            .parse()
            .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "ip: not an IP address".into()))?;
    let v = blocking(&app, move |a| {
        let rdns = a
            .config
            .read()
            .map(|c| c.geo.enabled && c.geo.reverse_dns)
            .unwrap_or(false);
        let public = crate::geo::is_public(ip);
        let name = if public && rdns {
            a.names.resolve_now(ip)
        } else {
            None
        };
        let owner = a.geo.owner(ip);
        Ok(serde_json::json!({
            "ip": ip.to_string(),
            "public": public,
            "country": a.geo.country(ip),
            "asn": owner.as_ref().map(|o| o.asn),
            "org": owner.and_then(|o| o.org),
            "name": name,
            "reverse_dns": rdns,
        }))
    })
    .await?;
    Ok(Json(v))
}

/// The Proxmox VE poller's last results per server (administrators).
async fn proxmox_status(
    State(app): State<Shared>,
    axum::Extension(p): axum::Extension<crate::auth::Principal>,
) -> ApiResult {
    proxmox_admin(&p)?;
    let st = app.proxmox.lock().map(|x| x.clone()).unwrap_or_default();
    Ok(Json(serde_json::json!(st)))
}

/// Read the Proxmox VE servers now (administrators).
async fn proxmox_poll(
    State(app): State<Shared>,
    axum::Extension(p): axum::Extension<crate::auth::Principal>,
) -> ApiResult {
    proxmox_admin(&p)?;
    let queued = app.proxmox_trigger.poll_now();
    Ok(Json(serde_json::json!({ "queued": queued })))
}

/// The VMware vSphere poller's last results per server (administrators).
async fn vmware_status(
    State(app): State<Shared>,
    axum::Extension(p): axum::Extension<crate::auth::Principal>,
) -> ApiResult {
    proxmox_admin(&p)?;
    let st = app.vmware.lock().map(|x| x.clone()).unwrap_or_default();
    Ok(Json(serde_json::json!(st)))
}

/// Read the VMware servers now (administrators).
async fn vmware_poll(
    State(app): State<Shared>,
    axum::Extension(p): axum::Extension<crate::auth::Principal>,
) -> ApiResult {
    proxmox_admin(&p)?;
    let queued = app.vmware_trigger.poll_now();
    Ok(Json(serde_json::json!({ "queued": queued })))
}

/// Hypervisor settings and status are for full administrators only.
fn proxmox_admin(p: &crate::auth::Principal) -> Result<(), ApiError> {
    if p.role == crate::auth::Role::Admin && p.sites.is_none() {
        Ok(())
    } else {
        Err(ApiError(
            axum::http::StatusCode::FORBIDDEN,
            "this needs an administrator".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_parsing() {
        assert_eq!(host_only("127.0.0.1:8787"), "127.0.0.1");
        assert_eq!(host_only("[::1]:8787"), "::1");
        assert_eq!(host_only("Example.COM."), "example.com");
        assert_eq!(
            host_only("rebind.attacker.example:8787"),
            "rebind.attacker.example"
        );
    }

    #[test]
    fn token_compare() {
        assert!(constant_time_eq(b"secret-token", b"secret-token"));
        assert!(!constant_time_eq(b"secret-token", b"secret-tokeN"));
        assert!(!constant_time_eq(b"secret", b"secret-token"));
        assert!(!constant_time_eq(b"", b"x"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn allowed_hosts_include_loopback_and_extras() {
        let mut cfg = Config::default();
        cfg.server.allowed_hosts = vec!["Ono.Example.".into()];
        let h = allowed_hosts(&cfg);
        for want in ["localhost", "127.0.0.1", "::1", "ono.example"] {
            assert!(h.contains(&want.to_string()), "{want} in {h:?}");
        }
        assert!(!h.contains(&"attacker.example".to_string()));
    }
}
