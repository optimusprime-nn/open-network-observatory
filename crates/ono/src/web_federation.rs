//! Federation API, central side: register collectors (administrators),
//! list them and their devices, and receive their reports. The report
//! endpoint is outside user sign-in: it takes only a collector token.

use crate::{
    auth::{self, Principal, Role},
    web::{ApiError, ApiResult, Shared, blocking, s},
};
use axum::{
    Extension, Json,
    extract::{ConnectInfo, Path, Query, State},
    http::{HeaderMap, StatusCode, header},
};
use ono_store::{RemoteDevice, RemoteEvent};
use serde::Deserialize;
use serde_json::{Value, json};
use std::net::SocketAddr;

fn bad(e: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, e.into())
}

fn admin(p: &Principal) -> Result<(), ApiError> {
    if p.role == Role::Admin && p.sites.is_none() {
        Ok(())
    } else {
        Err(ApiError(
            StatusCode::FORBIDDEN,
            "this needs an administrator".into(),
        ))
    }
}

/// The TOML a remote ONO needs, with the token.
fn snippet(central: &str, token: &str) -> String {
    format!(
        "[federation]\ncentral_url = \"{central}\"\ntoken = \"{token}\"   # or token_file = \"...\"\n# ca_file = \"central-cert.pem\"   # for a self-signed central\n"
    )
}

/// Collectors with their status, and this ONO's own reporting status.
pub async fn list(State(app): State<Shared>) -> ApiResult {
    let rows = blocking(&app, |a| a.store.collectors().map_err(s)).await?;
    let silent_ms = app
        .config
        .read()
        .map(|c| c.federation.silent_after_minutes * 60_000)
        .unwrap_or(300_000) as i64;
    let me = app.federation.lock().map(|x| x.clone()).unwrap_or_default();
    let list: Vec<Value> = rows
        .into_iter()
        .map(|c| {
            let mut v = json!(c);
            v["summary"] = c
                .summary
                .as_deref()
                .and_then(|x| serde_json::from_str(x).ok())
                .unwrap_or(Value::Null);
            v["state"] = json!(match c.last_seen_ms {
                None => "waiting",
                Some(_) if c.silent => "silent",
                Some(t) if ono_store::now_ms() - t > silent_ms => "late",
                Some(_) => "ok",
            });
            v
        })
        .collect();
    Ok(Json(json!({
        "collectors": list,
        "reporting": me.last_attempt_ms.is_some().then_some(me),
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewCollector {
    name: String,
    /// This central's address as the remote will reach it, for the snippet.
    #[serde(default)]
    central_url: String,
}

pub async fn create(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    Json(b): Json<NewCollector>,
) -> ApiResult {
    admin(&p)?;
    let name = ono_store::check_collector_name(&b.name).map_err(bad)?;
    let token = auth::random_token("onoc_").map_err(bad)?;
    let hash = auth::sha256_hex(&token);
    let n = name.clone();
    let a = app.clone();
    let id = tokio::task::spawn_blocking(move || a.store.create_collector(&n, &hash))
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(|e| bad(e.to_string()))?;
    app.store.audit(&p.name, "collector_created", &name, None);
    let central = if b.central_url.trim().is_empty() {
        "https://<this server>:8787".to_string()
    } else {
        b.central_url.trim().trim_end_matches('/').to_string()
    };
    Ok(Json(json!({
        "id": id,
        "token": token,
        "config": snippet(&central, &token),
    })))
}

/// A new token for a collector; the old one stops working.
pub async fn rotate(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    Path(id): Path<i64>,
) -> ApiResult {
    admin(&p)?;
    let token = auth::random_token("onoc_").map_err(bad)?;
    let hash = auth::sha256_hex(&token);
    let found = blocking(&app, move |a| {
        a.store.rotate_collector_token(id, &hash).map_err(s)
    })
    .await?;
    if !found {
        return Err(crate::scope::not_found("collector"));
    }
    app.store
        .audit(&p.name, "collector_token_rotated", &format!("#{id}"), None);
    Ok(Json(json!({ "token": token })))
}

pub async fn delete(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    Path(id): Path<i64>,
) -> ApiResult {
    admin(&p)?;
    let row = blocking(&app, move |a| {
        let row = a.store.collector(id).map_err(s)?;
        a.store.delete_collector(id).map_err(s)?;
        Ok(row)
    })
    .await?
    .ok_or_else(|| crate::scope::not_found("collector"))?;
    app.store
        .audit(&p.name, "collector_deleted", &row.name, None);
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct DevicesQ {
    collector: Option<i64>,
    #[serde(default)]
    q: String,
}

pub async fn devices(State(app): State<Shared>, Query(q): Query<DevicesQ>) -> ApiResult {
    let rows = blocking(&app, move |a| {
        a.store.collector_devices(q.collector, &q.q).map_err(s)
    })
    .await?;
    Ok(Json(json!(rows)))
}

#[derive(Deserialize)]
pub struct TrafficQ {
    minutes: Option<i64>,
}

/// Traffic per collector over the window, and this ONO's own total.
pub async fn traffic(State(app): State<Shared>, Query(q): Query<TrafficQ>) -> ApiResult {
    let minutes = q.minutes.unwrap_or(60).clamp(1, 60 * 24 * 31);
    let v = blocking(&app, move |a| {
        let local = a.store.series(minutes, None).map_err(s)?;
        let (bytes, packets, flows) = local.iter().fold((0, 0, 0), |(b, p, f), x| {
            (b + x.bytes, p + x.packets, f + x.flows)
        });
        Ok(json!({
            "minutes": minutes,
            "local": { "bytes": bytes, "packets": packets, "flows": flows },
            "collectors": a.store.collector_traffic(minutes).map_err(s)?,
        }))
    })
    .await?;
    Ok(Json(v))
}

/// A collector's last top list `by`, shaped like local top-list rows (no
/// device ids), with when it arrived and the window it covers.
pub fn remote_top(
    store: &ono_store::Store,
    id: i64,
    by: ono_store::TopBy,
    limit: i64,
) -> Result<Value, String> {
    use ono_store::TopBy;
    if store.collector(id).map_err(|e| e.to_string())?.is_none() {
        return Err("no such collector".into());
    }
    let Some((text, at)) = store.collector_top(id).map_err(|e| e.to_string())? else {
        return Ok(json!([]));
    };
    let lists: crate::federation::TopLists = serde_json::from_str(&text).unwrap_or_default();
    let rows = match by {
        TopBy::Talkers => lists.talkers,
        TopBy::Conversations => lists.conversations,
        TopBy::Ports => lists.ports,
        TopBy::Protocols => lists.protocols,
        TopBy::Exporters => Vec::new(),
    };
    let limit = limit.clamp(1, 1000) as usize;
    Ok(json!(
        rows.into_iter()
            .take(limit)
            .map(|r| {
                let mut v = json!(r);
                v["device_id"] = Value::Null;
                v["reported_ms"] = json!(at);
                v["window_minutes"] = json!(lists.minutes);
                v
            })
            .collect::<Vec<_>>()
    ))
}

/// Map id of a collector's device: negative, so it never meets a local id,
/// and exact in JavaScript (collector ids below 2^12, remote ids below 2^40).
pub fn remote_node_id(collector: i64, remote: i64) -> Option<i64> {
    ((0..1 << 12).contains(&collector) && (0..1i64 << 40).contains(&remote))
        .then(|| -((collector << 40) | remote))
}

/// Add every collector's devices and links to a topology answer. Remote
/// nodes carry `collector`, `collector_id` and `remote_id`; their site is
/// prefixed with the collector's name.
pub fn add_remote_topology(store: &ono_store::Store, topo: &mut Value) -> ono_store::Result<()> {
    let devices = store.collector_devices(None, "")?;
    let links = store.collector_links(None)?;
    let mut known = std::collections::HashSet::new();
    let mut nodes = Vec::new();
    for d in devices {
        let Some(id) = remote_node_id(d.collector_id, d.device.id) else {
            continue;
        };
        known.insert(id);
        let site = match &d.device.site {
            Some(site) => format!("{} · {site}", d.collector),
            None => d.collector.clone(),
        };
        nodes.push(json!({
            "id": id, "label": d.device.name, "kind": d.device.kind, "ip": d.device.ip,
            "vendor": d.device.vendor, "status": d.device.status, "last_seen": d.device.last_seen,
            "bytes_per_s": 0, "site": site, "tags": d.device.tags,
            "collector": d.collector, "collector_id": d.collector_id, "remote_id": d.device.id,
        }));
    }
    let mut edges = Vec::new();
    for (cid, l) in links {
        let (Some(from), Some(to)) = (remote_node_id(cid, l.from), remote_node_id(cid, l.to))
        else {
            continue;
        };
        if known.contains(&from) && known.contains(&to) {
            edges.push(json!({
                "from": from, "to": to, "kind": l.kind, "from_port": l.from_port,
                "to_port": l.to_port, "confidence": l.confidence, "bytes_per_s": l.bytes_per_s,
            }));
        }
    }
    if let Some(n) = topo["nodes"].as_array_mut() {
        n.extend(nodes);
    }
    if let Some(e) = topo["edges"].as_array_mut() {
        e.extend(edges);
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct Report {
    #[serde(default)]
    version: String,
    #[serde(default)]
    summary: Value,
    #[serde(default)]
    devices: Vec<RemoteDevice>,
    #[serde(default)]
    events: Vec<RemoteEvent>,
    #[serde(default)]
    links: Vec<ono_store::RemoteLink>,
    #[serde(default)]
    traffic: crate::federation::TrafficReport,
    #[serde(default)]
    dashboard_url: Option<String>,
}

/// A collector's report (collector token only, never a user's).
pub async fn report(
    State(app): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| t.starts_with("onoc_"))
        .ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "collector token required".into()))?
        .to_string();
    if body.len() > crate::federation::MAX_REPORT_BYTES {
        return Err(ApiError(
            StatusCode::PAYLOAD_TOO_LARGE,
            "report larger than 8 MiB".into(),
        ));
    }
    let r: Report = serde_json::from_slice(&body).map_err(|e| bad(format!("report: {e}")))?;
    let hash = auth::sha256_hex(&token);
    let ip = peer.ip().to_string();
    let out = blocking(&app, move |a| {
        let Some(c) = a.store.collector_by_token(&hash).map_err(s)? else {
            return Ok(None);
        };
        let summary = r.summary.to_string();
        let top = r
            .traffic
            .top
            .map(|t| serde_json::to_string(&t.clean()).unwrap_or_default());
        // A malformed link is dropped, not an error: it is only a link.
        let dashboard = r
            .dashboard_url
            .as_deref()
            .map(str::trim)
            .filter(|u| crate::federation::check_dashboard_url(u).is_ok());
        a.store
            .record_report(
                c.id,
                ono_store::IncomingReport {
                    version: &r.version,
                    source_ip: Some(&ip),
                    summary: &summary,
                    devices: &r.devices,
                    events: &r.events,
                    traffic: &r.traffic.series,
                    top: top.as_deref(),
                    links: &r.links,
                    dashboard_url: dashboard,
                },
                ono_store::now_ms(),
            )
            .map(Some)
            .map_err(s)
    })
    .await
    .map_err(|e| bad(e.1))?
    .ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "unknown collector token".into()))?;
    Ok(Json(json!(out)))
}

/// The collector token on a collector's request.
fn collector_token(headers: &HeaderMap) -> Result<String, ApiError> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| t.starts_with("onoc_"))
        .map(str::to_string)
        .ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "collector token required".into()))
}

/// The collector a collector token belongs to.
async fn collector_by_token(app: &Shared, headers: &HeaderMap) -> Result<i64, ApiError> {
    let hash = auth::sha256_hex(&collector_token(headers)?);
    blocking(app, move |a| a.store.collector_by_token(&hash).map_err(s))
        .await
        .map_err(|e| bad(e.1))?
        .map(|c| c.id)
        .ok_or_else(|| ApiError(StatusCode::UNAUTHORIZED, "unknown collector token".into()))
}

/// A collector's long poll for flow searches (collector token only).
pub async fn poll_queries(State(app): State<Shared>, headers: HeaderMap) -> ApiResult {
    let id = collector_by_token(&app, &headers).await?;
    let queries = app
        .flow_queries
        .poll(
            id,
            std::time::Duration::from_secs(crate::federation::queries::POLL_SECONDS),
        )
        .await;
    Ok(Json(json!({ "queries": queries })))
}

/// A collector's answer to a flow search (collector token only).
pub async fn answer_query(
    State(app): State<Shared>,
    Path(query): Path<u64>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult {
    use crate::federation::queries::{FlowAnswer, MAX_ROWS};
    let id = collector_by_token(&app, &headers).await?;
    let mut answer: FlowAnswer =
        serde_json::from_slice(&body).map_err(|e| bad(format!("answer: {e}")))?;
    answer.rows.truncate(MAX_ROWS as usize);
    if let Some(e) = &mut answer.error {
        *e = e.chars().filter(|c| !c.is_control()).take(300).collect();
    }
    if !app.flow_queries.answer(id, query, answer) {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            "no such search (it may have timed out)".into(),
        ));
    }
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct FlowsQ {
    minutes: Option<i64>,
    ip: Option<String>,
    port: Option<u16>,
    limit: Option<i64>,
    /// Seconds to wait for the collector (1-60, default 20).
    wait: Option<u64>,
}

/// Search one collector's raw flow records. Accounts limited to sites are
/// refused by the route list.
pub async fn flows(
    State(app): State<Shared>,
    Extension(who): Extension<Principal>,
    Path(id): Path<i64>,
    Query(q): Query<FlowsQ>,
) -> ApiResult {
    use crate::federation::queries::{FlowQuery, Refused};
    let query = FlowQuery {
        id: 0,
        minutes: q.minutes.unwrap_or(15),
        ip: q.ip,
        port: q.port,
        limit: q.limit.unwrap_or(200),
    }
    .clean()
    .map_err(bad)?;
    let collector = blocking(&app, move |a| a.store.collector(id).map_err(s))
        .await
        .map_err(|e| bad(e.1))?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "no such collector".into()))?;
    app.store.audit(
        &who.name,
        "federation_flow_search",
        &format!(
            "{}: {} min{}{}",
            collector.name,
            query.minutes,
            query
                .ip
                .as_deref()
                .map(|i| format!(", ip {i}"))
                .unwrap_or_default(),
            query
                .port
                .map(|p| format!(", port {p}"))
                .unwrap_or_default()
        ),
        None,
    );
    let wait = std::time::Duration::from_secs(q.wait.unwrap_or(20).clamp(1, 60));
    match app.flow_queries.ask(id, query.clone(), wait).await {
        Ok(a) => match a.error {
            Some(e) => Err(ApiError(
                StatusCode::BAD_GATEWAY,
                format!("{} could not search: {e}", collector.name),
            )),
            None => Ok(Json(json!({
                "collector": collector.name,
                "minutes": query.minutes,
                "rows": a.rows,
            }))),
        },
        Err(Refused::Busy) => Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            format!(
                "{} already has searches waiting; try again shortly",
                collector.name
            ),
        )),
        Err(Refused::TimedOut) => Err(ApiError(
            StatusCode::GATEWAY_TIMEOUT,
            format!(
                "{} did not answer within {} s: it may be offline, older than this version, or have flow searches turned off",
                collector.name,
                wait.as_secs()
            ),
        )),
    }
}
