//! Service check API: list, create, edit, delete, run now, test a
//! definition without saving it, and hourly history.

use crate::{
    auth::Principal,
    checks,
    web::{ApiError, ApiResult, Shared, blocking, s},
};
use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use ono_store::{NewService, ServiceResult, ServiceRow};
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Duration;

fn bad(e: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, e.into())
}

fn view(r: &ServiceRow) -> Value {
    let mut v = json!(r);
    v["options"] = serde_json::from_str(&r.options).unwrap_or_else(|_| json!({}));
    v
}

fn outcome(r: &ServiceResult) -> Value {
    json!({ "ok": r.ok, "rtt_ms": r.rtt_ms, "detail": r.detail, "cert_expires_ms": r.cert_expires_ms })
}

#[derive(Deserialize)]
pub struct ListQ {
    device: Option<i64>,
}

pub async fn list(
    State(app): State<Shared>,
    axum::Extension(p): axum::Extension<crate::auth::Principal>,
    Query(q): Query<ListQ>,
) -> ApiResult {
    let scope = crate::scope::scope(&app, &p).await?;
    let mut rows = blocking(&app, move |a| a.store.services(q.device).map_err(s)).await?;
    if let Some(scope) = scope {
        rows.retain(|r| scope.device(r.device_id));
    }
    Ok(Json(json!(rows.iter().map(view).collect::<Vec<_>>())))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Body {
    #[serde(default)]
    device_id: Option<i64>,
    name: String,
    kind: String,
    target: String,
    #[serde(default)]
    options: Option<Value>,
    #[serde(default)]
    interval_s: Option<i64>,
    #[serde(default)]
    timeout_ms: Option<i64>,
    #[serde(default)]
    fail_threshold: Option<i64>,
    #[serde(default)]
    enabled: Option<bool>,
}

impl Body {
    fn into_new(self) -> Result<NewService, ApiError> {
        let options = match self.options {
            None | Some(Value::Null) => "{}".to_string(),
            Some(v @ Value::Object(_)) => v.to_string(),
            Some(_) => return Err(bad("options must be an object")),
        };
        checks::prepare(NewService {
            device_id: self.device_id,
            name: self.name,
            kind: self.kind,
            target: self.target,
            options,
            interval_s: self.interval_s.unwrap_or(60),
            timeout_ms: self.timeout_ms.unwrap_or(5000),
            fail_threshold: self.fail_threshold.unwrap_or(2),
            enabled: self.enabled.unwrap_or(true),
        })
        .map_err(bad)
    }
}

pub async fn create(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    Json(b): Json<Body>,
) -> ApiResult {
    let n = b.into_new()?;
    let (name, kind, target) = (n.name.clone(), n.kind.clone(), n.target.clone());
    let a = app.clone();
    let id = tokio::task::spawn_blocking(move || a.store.create_service(&n))
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(|e| bad(e.to_string()))?;
    app.store.audit(
        &p.name,
        "service_check_created",
        &format!("{name}: {kind} {target}"),
        None,
    );
    Ok(Json(json!({ "id": id })))
}

pub async fn update(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    Path(id): Path<i64>,
    Json(b): Json<Body>,
) -> ApiResult {
    let n = b.into_new()?;
    let name = n.name.clone();
    let a = app.clone();
    let found = tokio::task::spawn_blocking(move || a.store.update_service(id, &n))
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(|e| bad(e.to_string()))?;
    if !found {
        return Err(ApiError(StatusCode::NOT_FOUND, "no such check".into()));
    }
    app.store
        .audit(&p.name, "service_check_changed", &name, None);
    Ok(Json(json!({ "ok": true })))
}

pub async fn delete(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    Path(id): Path<i64>,
) -> ApiResult {
    let row = blocking(&app, move |a| {
        let row = a.store.service(id).map_err(s)?;
        a.store.delete_service(id).map_err(s)?;
        Ok(row)
    })
    .await?;
    let Some(row) = row else {
        return Err(ApiError(StatusCode::NOT_FOUND, "no such check".into()));
    };
    app.store
        .audit(&p.name, "service_check_deleted", &row.name, None);
    Ok(Json(json!({ "ok": true })))
}

/// Run a stored check now and record the result.
pub async fn run(
    State(app): State<Shared>,
    axum::Extension(p): axum::Extension<crate::auth::Principal>,
    Path(id): Path<i64>,
) -> ApiResult {
    let scope = crate::scope::scope(&app, &p).await?;
    let (r, row) = blocking(&app, move |a| {
        let row = a.store.service(id).map_err(s)?.ok_or("no such check")?;
        if scope.as_ref().is_some_and(|sc| !sc.device(row.device_id)) {
            return Err("no such check".into());
        }
        let r = checks::run_and_record(&a.store, &row);
        Ok((r, a.store.service(id).map_err(s)?))
    })
    .await
    .map_err(|e| {
        if e.1 == "no such check" {
            ApiError(StatusCode::NOT_FOUND, e.1)
        } else {
            e
        }
    })?;
    Ok(Json(
        json!({ "result": outcome(&r), "check": row.as_ref().map(view) }),
    ))
}

/// Try a definition without saving it.
pub async fn test(State(app): State<Shared>, Json(b): Json<Body>) -> ApiResult {
    let n = b.into_new()?;
    let o = checks::Options::parse(&n.options).map_err(bad)?;
    let timeout = Duration::from_millis(n.timeout_ms.clamp(200, 30_000) as u64);
    let r = blocking(&app, move |_| {
        Ok(checks::run(&n.kind, &n.target, &o, timeout))
    })
    .await?;
    Ok(Json(outcome(&r)))
}

#[derive(Deserialize)]
pub struct HistoryQ {
    days: Option<i64>,
}

pub async fn history(
    State(app): State<Shared>,
    axum::Extension(p): axum::Extension<crate::auth::Principal>,
    Path(id): Path<i64>,
    Query(q): Query<HistoryQ>,
) -> ApiResult {
    if let Some(scope) = crate::scope::scope(&app, &p).await? {
        let row = blocking(&app, move |a| a.store.service(id).map_err(s)).await?;
        if !row.is_some_and(|r| scope.device(r.device_id)) {
            return Err(crate::scope::not_found("check"));
        }
    }
    let days = q.days.unwrap_or(7);
    let points = blocking(&app, move |a| a.store.service_history(id, days).map_err(s)).await?;
    Ok(Json(json!({ "points": points })))
}
