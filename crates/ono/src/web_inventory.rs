//! Inventory API: filtered device lists and CSV export, bulk edits, CSV
//! import, sites and tags, reports and database backups.

use crate::{
    auth::{Principal, Role},
    csv,
    web::{ApiError, ApiResult, Shared, blocking, s},
};
use axum::{
    Extension, Json,
    body::Body,
    extract::{Query, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use ono_store::{BulkEdit, DeviceFilter, ImportRow};
use serde::Deserialize;
use serde_json::{Value, json};

fn bad(e: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, e.into())
}

/// An administrator of everything (not limited to some sites).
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

fn download(content_type: &'static str, filename: &str, body: impl Into<Body>) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type.to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        body.into(),
    )
        .into_response()
}

fn stamp() -> String {
    chrono::Local::now().format("%Y%m%d-%H%M").to_string()
}

#[derive(Deserialize)]
pub struct DevicesQ {
    #[serde(default)]
    q: String,
    site: Option<String>,
    tag: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
    format: Option<String>,
}

pub async fn devices(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    Query(q): Query<DevicesQ>,
) -> Result<Response, ApiError> {
    let w = app.online_window_ms();
    let csv_out = q.format.as_deref() == Some("csv");
    let sites = p.sites.clone();
    let rows = blocking(&app, move |a| {
        let f = DeviceFilter {
            q: &q.q,
            site: q.site.as_deref(),
            tag: q.tag.as_deref().filter(|t| !t.is_empty()),
            sites: sites.as_deref(),
        };
        let limit = q.limit.unwrap_or(if csv_out { 5000 } else { 500 });
        a.store
            .devices_filtered(&f, limit, q.offset.unwrap_or(0), w)
            .map_err(s)
    })
    .await?;
    if !csv_out {
        return Ok(Json(json!(rows)).into_response());
    }
    let doc = csv::write(
        &[
            "id",
            "name",
            "label",
            "ip",
            "mac",
            "kind",
            "vendor",
            "hostname",
            "sys_name",
            "site",
            "tags",
            "status",
            "snmp",
            "open_ports",
            "first_seen",
            "last_seen",
        ],
        rows.iter().map(|d| {
            vec![
                d.id.to_string(),
                d.name.clone(),
                d.label.clone().unwrap_or_default(),
                d.ip.clone().unwrap_or_default(),
                d.mac.clone().unwrap_or_default(),
                d.kind.clone(),
                d.vendor.clone().unwrap_or_default(),
                d.hostname.clone().unwrap_or_default(),
                d.sys_name.clone().unwrap_or_default(),
                d.site.clone().unwrap_or_default(),
                d.tags.join(" "),
                d.status.clone(),
                d.snmp.to_string(),
                d.open_ports
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(" "),
                crate::reports::local_time(d.first_seen),
                crate::reports::local_time(d.last_seen),
            ]
        }),
    );
    Ok(download(
        "text/csv; charset=utf-8",
        &format!("ono-devices-{}.csv", stamp()),
        doc,
    ))
}

#[derive(Deserialize)]
pub struct EventsCsvQ {
    since: Option<i64>,
    min: Option<String>,
    limit: Option<i64>,
}

pub async fn events_csv(
    State(app): State<Shared>,
    Query(q): Query<EventsCsvQ>,
) -> Result<Response, ApiError> {
    let query = ono_store::EventQuery {
        since_ms: q.since,
        min_severity: q.min.as_deref().and_then(ono_store::Severity::parse),
        limit: q.limit.unwrap_or(5000),
        ..Default::default()
    };
    let rows = blocking(&app, move |a| a.store.events(&query).map_err(s)).await?;
    let doc = csv::write(
        &[
            "id",
            "time",
            "severity",
            "kind",
            "device_id",
            "subject",
            "message",
            "acknowledged",
        ],
        rows.iter().map(|e| {
            vec![
                e.id.to_string(),
                crate::reports::local_time(e.ts),
                e.severity.clone(),
                e.kind.clone(),
                e.device_id.map(|d| d.to_string()).unwrap_or_default(),
                e.subject.clone(),
                e.message.clone(),
                e.acknowledged.to_string(),
            ]
        }),
    );
    Ok(download(
        "text/csv; charset=utf-8",
        &format!("ono-events-{}.csv", stamp()),
        doc,
    ))
}

/// `true`, `false` or `"auto"` (back to the default for the device kind).
fn monitored(v: &Option<Value>) -> Result<Option<Option<bool>>, ApiError> {
    match v {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(Some(*b))),
        Some(Value::String(a)) if a == "auto" => Ok(Some(None)),
        Some(_) => Err(bad("monitored must be true, false or \"auto\"")),
    }
}

#[derive(Deserialize)]
pub struct BulkBody {
    ids: Vec<i64>,
    /// A site name, or "" / null to clear it. Absent = unchanged.
    #[serde(default, with = "double_option")]
    site: Option<Option<String>>,
    #[serde(default)]
    add_tags: Vec<String>,
    #[serde(default)]
    remove_tags: Vec<String>,
    kind: Option<String>,
    monitored: Option<Value>,
    mute_minutes: Option<i64>,
}

/// Distinguish an absent field from an explicit `null`.
mod double_option {
    use serde::{Deserialize, Deserializer};
    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<Option<String>>, D::Error> {
        Ok(Some(Option::deserialize(d)?))
    }
}

pub async fn bulk(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    Json(b): Json<BulkBody>,
) -> ApiResult {
    if b.ids.is_empty() {
        return Err(bad("no devices selected"));
    }
    if p.sites.is_some() {
        let scope = crate::scope::scope(&app, &p).await?;
        for id in &b.ids {
            crate::scope::require_device(&scope, Some(*id), "device")?;
        }
        if let Some(site) = &b.site
            && site
                .as_deref()
                .is_none_or(|s| s.trim().is_empty() || !crate::scope::may_assign_site(&p, s))
        {
            return Err(ApiError(
                StatusCode::FORBIDDEN,
                "you can only move devices to one of your sites".into(),
            ));
        }
    }
    let edit = BulkEdit {
        site: b.site.map(|s| s.filter(|s| !s.trim().is_empty())),
        add_tags: b.add_tags,
        remove_tags: b.remove_tags,
        kind: b.kind.filter(|k| !k.is_empty()),
        monitored: monitored(&b.monitored)?,
        muted_until: b
            .mute_minutes
            .map(|m| (m > 0).then(|| ono_store::now_ms() + m.min(366 * 24 * 60) * 60_000)),
    };
    let ids = b.ids;
    let count = ids.len();
    let n = blocking(&app, move |a| a.store.bulk_update(&ids, &edit).map_err(s))
        .await
        .map_err(|e| bad(e.1))?;
    app.store.audit(
        &p.name,
        "devices_bulk_edit",
        &format!("{n} of {count} devices"),
        None,
    );
    Ok(Json(json!({ "ok": true, "updated": n })))
}

#[derive(Deserialize)]
pub struct DeleteBody {
    ids: Vec<i64>,
}

/// Remove many devices at once (Devices page > select > Remove).
pub async fn delete_many(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    Json(b): Json<DeleteBody>,
) -> ApiResult {
    if b.ids.is_empty() {
        return Err(bad("no devices selected"));
    }
    if p.sites.is_some() {
        let scope = crate::scope::scope(&app, &p).await?;
        for id in &b.ids {
            crate::scope::require_device(&scope, Some(*id), "device")?;
        }
    }
    let ids = b.ids;
    let count = ids.len();
    let n = blocking(&app, move |a| a.store.delete_devices(&ids).map_err(s))
        .await
        .map_err(|e| bad(e.1))?;
    app.store.audit(
        &p.name,
        "devices_deleted",
        &format!("{n} of {count} devices"),
        None,
    );
    Ok(Json(json!({ "ok": true, "deleted": n })))
}

fn parse_bool(v: &str) -> Result<Option<bool>, String> {
    match v.trim().to_ascii_lowercase().as_str() {
        "" => Ok(None),
        "1" | "true" | "yes" | "y" | "on" => Ok(Some(true)),
        "0" | "false" | "no" | "n" | "off" => Ok(Some(false)),
        o => Err(format!("monitored: {o:?} is not yes/no")),
    }
}

/// Parse an inventory CSV: a header row naming any of `ip` (required),
/// `label`, `kind`, `site`, `tags` (space or `;` separated), `notes` and
/// `monitored`, and `mac` and `hostname` (or `fqdn`), which let a row for an
/// address ONO has not seen create a device, in any order. Unknown columns are ignored, so an export can
/// be edited and imported back (its `label` column wins over `name`).
/// docs/DEVICE_IMPORT.md describes the format for users.
pub fn parse_import(text: &str) -> Result<Vec<ImportRow>, String> {
    let mut rows = csv::parse(text)?.into_iter();
    let header: Vec<String> = rows
        .next()
        .ok_or("the file is empty")?
        .into_iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .collect();
    let col = |name: &str| header.iter().position(|h| h == name);
    let ip_col = col("ip")
        .or_else(|| col("address"))
        .ok_or("the header row needs an \"ip\" column")?;
    let (label, kind, site, tags, notes, mon) = (
        col("label").or_else(|| col("name")),
        col("kind"),
        col("site"),
        col("tags"),
        col("notes"),
        col("monitored"),
    );
    let (mac_col, host_col) = (col("mac"), col("hostname").or_else(|| col("fqdn")));
    let mut out = Vec::new();
    for (i, r) in rows.enumerate() {
        let line = i + 2;
        let get = |c: Option<usize>| {
            c.and_then(|c| r.get(c))
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let ip_s = get(Some(ip_col)).ok_or(format!("row {line}: no ip"))?;
        let ip = ip_s
            .parse()
            .map_err(|_| format!("row {line}: {ip_s:?} is not an IP address"))?;
        out.push(ImportRow {
            ip,
            label: get(label),
            kind: get(kind).map(|k| k.to_ascii_lowercase()),
            site: get(site),
            tags: get(tags).map(|t| {
                t.split([' ', ';', ','])
                    .filter(|t| !t.is_empty())
                    .map(str::to_string)
                    .collect()
            }),
            notes: get(notes),
            monitored: parse_bool(&get(mon).unwrap_or_default())
                .map_err(|e| format!("row {line}: {e}"))?,
            mac: get(mac_col)
                .map(|m| {
                    m.parse()
                        .map_err(|_| format!("row {line}: {m:?} is not a MAC address"))
                })
                .transpose()?,
            hostname: get(host_col),
        });
    }
    if out.is_empty() {
        return Err("no device rows below the header".into());
    }
    Ok(out)
}

pub async fn import(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    body: String,
) -> ApiResult {
    let rows = parse_import(&body).map_err(bad)?;
    let res = blocking(&app, move |a| a.store.import_devices(&rows).map_err(s))
        .await
        .map_err(|e| bad(e.1))?;
    app.store.audit(
        &p.name,
        "devices_imported",
        &format!(
            "{} created, {} updated, {} skipped",
            res.created, res.updated, res.skipped
        ),
        None,
    );
    Ok(Json(json!(res)))
}

pub async fn sites(State(app): State<Shared>, Extension(p): Extension<Principal>) -> ApiResult {
    let w = app.online_window_ms();
    let limit = p.sites.clone();
    let (sites, tags) = blocking(&app, move |a| {
        let mut sites = a.store.sites(w).map_err(s)?;
        let Some(limit) = limit else {
            return Ok((sites, a.store.tags().map_err(s)?));
        };
        sites.retain(|r| {
            r.site
                .as_deref()
                .is_some_and(|x| limit.iter().any(|l| l.eq_ignore_ascii_case(x)))
        });
        // Tags of their own devices only.
        let devices = a
            .store
            .devices_filtered(
                &DeviceFilter {
                    sites: Some(&limit),
                    ..Default::default()
                },
                5000,
                0,
                w,
            )
            .map_err(s)?;
        let mut tags: Vec<ono_store::TagRow> = Vec::new();
        for t in devices.iter().flat_map(|d| d.tags.iter()) {
            match tags.iter_mut().find(|x| &x.tag == t) {
                Some(x) => x.devices += 1,
                None => tags.push(ono_store::TagRow {
                    tag: t.clone(),
                    devices: 1,
                }),
            }
        }
        tags.sort_by(|a, b| a.tag.cmp(&b.tag));
        Ok((sites, tags))
    })
    .await?;
    Ok(Json(json!({ "sites": sites, "tags": tags })))
}

#[derive(Deserialize)]
pub struct ReportQ {
    hours: Option<i64>,
    format: Option<String>,
}

pub async fn report(
    State(app): State<Shared>,
    Query(q): Query<ReportQ>,
) -> Result<Response, ApiError> {
    let w = app.online_window_ms();
    let hours = q.hours.unwrap_or(24).clamp(1, 744);
    let r = blocking(&app, move |a| a.store.report(hours, w).map_err(s)).await?;
    let title = crate::reports::title(r.hours);
    Ok(match q.format.as_deref() {
        Some("html") => download(
            "text/html; charset=utf-8",
            &format!("ono-report-{}.html", stamp()),
            crate::reports::render_html(&r, &title),
        ),
        Some("text") => (
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            crate::reports::render_text(&r, &title),
        )
            .into_response(),
        _ => Json(json!(r)).into_response(),
    })
}

#[derive(Deserialize)]
pub struct SendBody {
    hours: Option<i64>,
}

pub async fn send_report(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    body: Option<Json<SendBody>>,
) -> ApiResult {
    admin(&p)?;
    let hours = body.and_then(|b| b.0.hours).unwrap_or(24).clamp(1, 744);
    let (sent, errors) = blocking(&app, move |a| {
        let cfg = a.config.read().map(|c| c.clone()).unwrap_or_default();
        let r = a.store.report(hours, cfg.online_window_ms()).map_err(s)?;
        Ok(crate::reports::deliver(
            &cfg,
            &r,
            &crate::reports::title(hours),
        ))
    })
    .await?;
    if sent == 0 && errors.is_empty() {
        return Err(bad(
            "no report destination: enable email, webhooks or ntfy under Settings → Reports and configure them under Alerts",
        ));
    }
    Ok(Json(
        json!({ "ok": errors.is_empty(), "sent": sent, "errors": errors }),
    ))
}

/// A file streamed to the client and deleted once the response is done.
struct TempFileStream {
    inner: Option<tokio_util::io::ReaderStream<tokio::fs::File>>,
    path: std::path::PathBuf,
}

impl futures_core::Stream for TempFileStream {
    type Item = std::io::Result<axum::body::Bytes>;
    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        match self.inner.as_mut() {
            Some(s) => std::pin::Pin::new(s).poll_next(cx),
            None => std::task::Poll::Ready(None),
        }
    }
}

impl Drop for TempFileStream {
    fn drop(&mut self) {
        self.inner.take();
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Download a consistent copy of the database. It holds the whole inventory,
/// flow history, audit log and password hashes, so it is for administrators
/// only and every download is audited. The snapshot is written next to the
/// database (inside the service's protected directory), streamed, then deleted.
pub async fn backup(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
) -> Result<Response, ApiError> {
    admin(&p)?;
    let internal = |e: String| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e);
    let name = crate::auth::random_token("backup-").map_err(internal)?;
    let dir = app
        .store
        .path()
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_default();
    let path = dir.join(format!("{}.db", &name[..24]));
    let target = path.clone();
    let size = blocking(&app, move |a| {
        let r = a
            .store
            .backup_to(&target)
            .map_err(s)
            .and_then(|()| ono_store::verify_backup(&target).map_err(s))
            .and_then(|_| std::fs::metadata(&target).map(|m| m.len()).map_err(s));
        if r.is_err() {
            let _ = std::fs::remove_file(&target);
        }
        r
    })
    .await?;
    let file = match tokio::fs::File::open(&path).await {
        Ok(f) => f,
        Err(e) => {
            let _ = std::fs::remove_file(&path);
            return Err(internal(e.to_string()));
        }
    };
    let stream = TempFileStream {
        inner: Some(tokio_util::io::ReaderStream::with_capacity(
            file,
            256 * 1024,
        )),
        path,
    };
    app.store
        .audit(&p.name, "backup_downloaded", &format!("{size} bytes"), None);
    let mut resp = download(
        "application/vnd.sqlite3",
        &format!("ono-backup-{}.db", stamp()),
        Body::from_stream(stream),
    );
    if let Ok(v) = size.to_string().parse() {
        resp.headers_mut().insert(header::CONTENT_LENGTH, v);
    }
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_parsing() {
        let rows = parse_import(
            "Name,IP,Kind,Site,Tags,Monitored,extra\n\
             gw,10.0.0.1,Router,HQ,core;edge,yes,x\n\
             ,10.0.0.2,,,,,\n",
        )
        .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].label.as_deref(), Some("gw"));
        assert_eq!(rows[0].kind.as_deref(), Some("router"));
        assert_eq!(rows[0].tags, Some(vec!["core".to_string(), "edge".into()]));
        assert_eq!(rows[0].monitored, Some(true));
        assert_eq!(rows[1].label, None);
        assert_eq!(rows[1].monitored, None);
        assert!(parse_import("label\nx\n").unwrap_err().contains("\"ip\""));
        assert!(
            parse_import("ip\nnot-an-ip\n")
                .unwrap_err()
                .contains("row 2")
        );
        assert!(parse_import("ip,monitored\n10.0.0.1,maybe\n").is_err());
        assert!(parse_import("ip\n").is_err());
    }
}
