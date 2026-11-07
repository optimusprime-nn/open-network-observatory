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
pub struct Report {
    #[serde(default)]
    version: String,
    #[serde(default)]
    summary: Value,
    #[serde(default)]
    devices: Vec<RemoteDevice>,
    #[serde(default)]
    events: Vec<RemoteEvent>,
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
        a.store
            .record_report(
                c.id,
                ono_store::IncomingReport {
                    version: &r.version,
                    source_ip: Some(&ip),
                    summary: &summary,
                    devices: &r.devices,
                    events: &r.events,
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
