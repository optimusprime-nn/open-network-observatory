//! Configuration backup API: jobs, run now, versions, a version's text
//! (administrators only) and diffs between versions.

use crate::{
    auth::Principal,
    backups,
    web::{ApiError, ApiResult, Shared, blocking, s},
};
use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use ono_core::textdiff::{self, Line};
use ono_store::{BackupOutcome, NewBackup};
use serde::Deserialize;
use serde_json::{Value, json};

fn bad(e: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, e.into())
}

fn not_found(what: &str) -> ApiError {
    ApiError(StatusCode::NOT_FOUND, format!("no such {what}"))
}

#[derive(Deserialize)]
pub struct ListQ {
    device: Option<i64>,
}

/// Jobs, plus the profiles (names and kinds only) and presets to pick from.
pub async fn list(State(app): State<Shared>, Query(q): Query<ListQ>) -> ApiResult {
    let jobs = blocking(&app, move |a| a.store.backups(q.device).map_err(s)).await?;
    let cfg = app
        .config
        .read()
        .map(|c| c.backups.clone())
        .unwrap_or_default();
    let profiles: Vec<Value> = cfg
        .profiles
        .iter()
        .map(|p| {
            json!({
                "name": p.name,
                "kind": p.kind,
                "preset": p.preset,
                "label": backups::preset(&p.preset).map(|x| x.label),
                "session": if p.kind != "ssh" {
                    ""
                } else if p.shell() {
                    "shell"
                } else {
                    "exec"
                },
                "enable": p.enable,
            })
        })
        .collect();
    Ok(Json(json!({
        "jobs": jobs,
        "profiles": profiles,
        "enabled": cfg.enabled,
        "keep_versions": cfg.keep_versions,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Body {
    #[serde(default)]
    device_id: Option<i64>,
    name: String,
    profile: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    interval_hours: Option<i64>,
    #[serde(default)]
    enabled: Option<bool>,
}

impl Body {
    fn into_new(self, app: &Shared) -> Result<NewBackup, ApiError> {
        let cfg = app
            .config
            .read()
            .map(|c| c.backups.clone())
            .unwrap_or_default();
        let p = cfg
            .profile(&self.profile)
            .ok_or_else(|| bad(format!("no backup profile named {}", self.profile)))?;
        let target = if p.kind == "opnsense-local" {
            "local".to_string()
        } else {
            self.target.trim().to_string()
        };
        backups::validate_target(p, &target).map_err(bad)?;
        Ok(NewBackup {
            device_id: self.device_id,
            name: self.name,
            profile: self.profile,
            target,
            interval_hours: self.interval_hours.unwrap_or(24),
            enabled: self.enabled.unwrap_or(true),
        })
    }
}

pub async fn create(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    Json(b): Json<Body>,
) -> ApiResult {
    let n = b.into_new(&app)?;
    let detail = format!("{}: {} {}", n.name, n.profile, n.target);
    let a = app.clone();
    let id = tokio::task::spawn_blocking(move || a.store.create_backup(&n))
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(|e| bad(e.to_string()))?;
    app.store
        .audit(&p.name, "config_backup_created", &detail, None);
    Ok(Json(json!({ "id": id })))
}

pub async fn update(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    Path(id): Path<i64>,
    Json(b): Json<Body>,
) -> ApiResult {
    let n = b.into_new(&app)?;
    let detail = format!("{}: {} {}", n.name, n.profile, n.target);
    let a = app.clone();
    let found = tokio::task::spawn_blocking(move || a.store.update_backup(id, &n))
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(|e| bad(e.to_string()))?;
    if !found {
        return Err(not_found("backup job"));
    }
    app.store
        .audit(&p.name, "config_backup_changed", &detail, None);
    Ok(Json(json!({ "ok": true })))
}

pub async fn delete(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    Path(id): Path<i64>,
) -> ApiResult {
    let row = blocking(&app, move |a| {
        let row = a.store.backup(id).map_err(s)?;
        a.store.delete_backup(id).map_err(s)?;
        Ok(row)
    })
    .await?;
    let row = row.ok_or_else(|| not_found("backup job"))?;
    app.store.audit(
        &p.name,
        "config_backup_deleted",
        &format!("{} ({} versions)", row.name, row.versions),
        None,
    );
    Ok(Json(json!({ "ok": true })))
}

/// Fetch now (also when scheduled backups are switched off).
pub async fn run(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    Path(id): Path<i64>,
) -> ApiResult {
    let job = blocking(&app, move |a| a.store.backup(id).map_err(s))
        .await?
        .ok_or_else(|| not_found("backup job"))?;
    let name = job.name.clone();
    let (outcome, row) = blocking(&app, move |a| {
        let cfg = a
            .config
            .read()
            .map(|c| c.backups.clone())
            .unwrap_or_default();
        let outcome = backups::run_and_record(&a.store, &cfg, &a.known_hosts, &job)?;
        Ok((outcome, a.store.backup(id).map_err(s)?))
    })
    .await?;
    let result = match outcome {
        BackupOutcome::Changed { version, first } => {
            json!({ "ok": true, "changed": true, "first": first, "version": version })
        }
        BackupOutcome::Unchanged { version } => {
            json!({ "ok": true, "changed": false, "version": version })
        }
        BackupOutcome::Failed => json!({ "ok": false }),
        BackupOutcome::Gone => return Err(not_found("backup job")),
    };
    app.store.audit(&p.name, "config_backup_run", &name, None);
    Ok(Json(json!({ "result": result, "job": row })))
}

pub async fn versions(State(app): State<Shared>, Path(id): Path<i64>) -> ApiResult {
    let v = blocking(&app, move |a| {
        if a.store.backup(id).map_err(s)?.is_none() {
            return Ok(None);
        }
        a.store.config_versions(id).map(Some).map_err(s)
    })
    .await?
    .ok_or_else(|| not_found("backup job"))?;
    Ok(Json(json!({ "versions": v })))
}

#[derive(Deserialize)]
pub struct VersionQ {
    #[serde(default)]
    download: bool,
}

fn file_name(name: &str, taken_ms: i64) -> String {
    let safe: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "-_.".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    let day = chrono::DateTime::from_timestamp_millis(taken_ms)
        .map_or_else(String::new, |d| d.format("%Y%m%d-%H%MZ").to_string());
    format!("{safe}-{day}.txt")
}

/// A version's text: JSON, or a plain-text download.
pub async fn version(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    Path(vid): Path<i64>,
    Query(q): Query<VersionQ>,
) -> Result<Response, ApiError> {
    let (v, text, job) = blocking(&app, move |a| {
        let Some((v, text)) = a.store.config_version(vid).map_err(s)? else {
            return Ok(None);
        };
        let job = a.store.backup(v.backup_id).map_err(s)?;
        Ok(Some((v, text, job)))
    })
    .await?
    .ok_or_else(|| not_found("version"))?;
    let name = job
        .as_ref()
        .map_or("config", |j| j.name.as_str())
        .to_string();
    app.store.audit(
        &p.name,
        "config_version_read",
        &format!("{name} version {vid}"),
        None,
    );
    if q.download {
        let mut res = text.into_response();
        let h = res.headers_mut();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        if let Ok(v) = HeaderValue::from_str(&format!(
            "attachment; filename=\"{}\"",
            file_name(&name, v.taken_ms)
        )) {
            h.insert(header::CONTENT_DISPOSITION, v);
        }
        return Ok(res);
    }
    Ok(Json(json!({ "version": v, "job": job, "text": text })).into_response())
}

#[derive(Deserialize)]
pub struct DiffQ {
    /// The older version; default the one before.
    against: Option<i64>,
    context: Option<usize>,
}

/// Differences from `against` (or the previous version) to `vid`.
pub async fn diff(
    State(app): State<Shared>,
    Path(vid): Path<i64>,
    Query(q): Query<DiffQ>,
) -> ApiResult {
    let context = q.context.unwrap_or(3).min(50);
    let found = blocking(&app, move |a| {
        let Some((new_v, new_t)) = a.store.config_version(vid).map_err(s)? else {
            return Ok(None);
        };
        let old_id = match q.against {
            Some(x) => Some(x),
            None => a.store.previous_config_version(vid).map_err(s)?,
        };
        let old = match old_id {
            Some(x) => a.store.config_version(x).map_err(s)?,
            None => None,
        };
        if let Some((o, _)) = &old
            && o.backup_id != new_v.backup_id
        {
            return Err("versions belong to different backup jobs".into());
        }
        if q.against.is_some() && old.is_none() {
            return Err("no such version to compare against".into());
        }
        Ok(Some((new_v, new_t, old)))
    })
    .await?;
    let (new_v, new_t, old) = found.ok_or_else(|| not_found("version"))?;
    let (old_v, old_t) = match old {
        Some((v, t)) => (Some(v), t),
        None => (None, String::new()),
    };
    let d = textdiff::diff_lines(&old_t, &new_t, textdiff::DEFAULT_MAX_EDITS);
    let hunks: Vec<Value> = textdiff::hunks(&d, context)
        .into_iter()
        .map(|h| {
            json!({
                "old_start": h.old_start, "old_len": h.old_len,
                "new_start": h.new_start, "new_len": h.new_len,
                "lines": h.lines.iter().map(|l| match l {
                    Line::Same(t) => json!([" ", t]),
                    Line::Removed(t) => json!(["-", t]),
                    Line::Added(t) => json!(["+", t]),
                }).collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(Json(json!({
        "from": old_v,
        "to": new_v,
        "added": d.added,
        "removed": d.removed,
        "approximate": d.approximate,
        "hunks": hunks,
    })))
}

#[cfg(test)]
mod tests {

    use serde_json::{Value, json};
    use std::sync::{Arc, Mutex, RwLock, atomic::AtomicBool};

    struct Server {
        base: String,
        app: crate::web::Shared,
        _dir: tempfile::TempDir,
    }

    /// The real router on loopback: config token "admin-tok" (admin) and an
    /// API token "viewer-tok" for a viewer account.
    fn serve() -> Server {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(
            ono_store::Store::open(dir.path().join("t.db"), ono_store::StoreConfig::default())
                .unwrap(),
        );
        let viewer = store.create_user("viewer", "!", "viewer").unwrap();
        store
            .create_token(
                viewer,
                "t",
                &crate::auth::sha256_hex("viewer-tok"),
                "viewer",
            )
            .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let mut cfg = crate::config::Config::default();
        cfg.discovery.enabled = false;
        cfg.server.token = "admin-tok".into();
        cfg.backups.profiles = vec![crate::config::BackupProfile {
            name: "lab".into(),
            kind: "http".into(),
            username: "u".into(),
            password: "profile-secret".into(),
            ..Default::default()
        }];
        cfg.validate().unwrap();
        let config_path = dir.path().join("ono.toml");
        cfg.save(&config_path).unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let config = Arc::new(RwLock::new(cfg.clone()));
        let app = Arc::new(crate::web::App {
            discovery: crate::discovery::Engine::spawn(config.clone(), store.clone(), shutdown),
            config,
            config_path,
            store,
            collector: Arc::new(Mutex::new(None)),
            collector_error: None,
            started: std::time::Instant::now(),
            restart_pending: Mutex::new(Vec::new()),
            syslog_received: None,
            traps_received: None,
            traps: None,
            allowed_hosts: crate::web::allowed_hosts(&cfg),
            frame_ancestors: "'none'".into(),
            limiter: crate::auth::Limiter::default(),
            oidc: crate::oidc::Flows::default(),
            known_hosts: dir.path().join("kh"),
        });
        let router = crate::web::router(app.clone());
        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async move {
                let l = tokio::net::TcpListener::from_std(listener).unwrap();
                axum::serve(
                    l,
                    router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
                )
                .await
                .unwrap();
            });
        });
        Server {
            base,
            app,
            _dir: dir,
        }
    }

    /// (status, body text, Content-Disposition)
    fn call(method: &str, url: &str, token: &str, body: Option<Value>) -> (u16, String, String) {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build()
            .into();
        let auth = format!("Bearer {token}");
        let res = match (method, body) {
            ("GET", _) => agent.get(url).header("Authorization", &auth).call(),
            ("DELETE", _) => agent.delete(url).header("Authorization", &auth).call(),
            ("PUT", Some(b)) => agent
                .put(url)
                .header("Authorization", &auth)
                .header("Content-Type", "application/json")
                .send(b.to_string()),
            (_, b) => agent
                .post(url)
                .header("Authorization", &auth)
                .header("Content-Type", "application/json")
                .send(b.unwrap_or(json!({})).to_string()),
        };
        let mut res = res.unwrap();
        let disp = res
            .headers()
            .get("content-disposition")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let status = res.status().as_u16();
        (
            status,
            res.body_mut().read_to_string().unwrap_or_default(),
            disp,
        )
    }

    #[test]
    fn api_roles_versions_and_diffs() {
        let srv = serve();
        let b = &srv.base;
        let url = |p: &str| format!("{b}/api/v1/config-backups{p}");
        // Viewers see jobs and profile names, never profile secrets.
        let (st, body, _) = call("GET", &url(""), "viewer-tok", None);
        assert_eq!(st, 200, "{body}");
        assert!(
            body.contains("\"lab\"") && !body.contains("profile-secret"),
            "{body}"
        );
        // Loopback, closed port: "run now" must not reach any real network.
        let job = json!({"name": "nas", "profile": "lab", "target": "http://127.0.0.1:1/conf"});
        assert_eq!(
            call("POST", &url(""), "viewer-tok", Some(job.clone())).0,
            403
        );
        let (st, body, _) = call(
            "POST",
            &url(""),
            "admin-tok",
            Some(json!({"name": "x", "profile": "nope", "target": "https://nas.lan/"})),
        );
        assert_eq!(st, 400);
        assert!(body.contains("no backup profile"), "{body}");
        let (st, body, _) = call(
            "POST",
            &url(""),
            "admin-tok",
            Some(json!({"name": "x", "profile": "lab", "target": "https://u:p@nas.lan/"})),
        );
        assert_eq!(st, 400, "{body}");
        let (st, body, _) = call("POST", &url(""), "admin-tok", Some(job));
        assert_eq!(st, 200, "{body}");
        let id = serde_json::from_str::<Value>(&body).unwrap()["id"]
            .as_i64()
            .unwrap();
        // Two versions, recorded as the scheduler would.
        let store = &srv.app.store;
        store
            .record_backup(id, Ok("a\nb\nsecret-hash $1$x\n"), 1_000, 10)
            .unwrap();
        store
            .record_backup(id, Ok("a\nB\nsecret-hash $1$x\n"), 2_000, 10)
            .unwrap();
        let (st, body, _) = call("GET", &url(&format!("/{id}/versions")), "viewer-tok", None);
        assert_eq!(st, 200);
        let v: Value = serde_json::from_str(&body).unwrap();
        let (newest, oldest) = (
            v["versions"][0]["id"].as_i64().unwrap(),
            v["versions"][1]["id"].as_i64().unwrap(),
        );
        assert!(!body.contains("secret-hash"), "metadata only: {body}");
        // Contents and diffs are for administrators.
        for p in [
            format!("/versions/{newest}"),
            format!("/versions/{newest}/diff"),
            format!("/versions/{newest}?download=true"),
        ] {
            assert_eq!(call("GET", &url(&p), "viewer-tok", None).0, 403, "{p}");
        }
        let (st, body, _) = call(
            "GET",
            &url(&format!("/versions/{newest}")),
            "admin-tok",
            None,
        );
        assert_eq!(st, 200);
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap()["text"],
            "a\nB\nsecret-hash $1$x\n"
        );
        let (st, body, disp) = call(
            "GET",
            &url(&format!("/versions/{oldest}?download=true")),
            "admin-tok",
            None,
        );
        assert_eq!((st, body.as_str()), (200, "a\nb\nsecret-hash $1$x\n"));
        assert_eq!(disp, "attachment; filename=\"nas-19700101-0000Z.txt\"");
        let (st, body, _) = call(
            "GET",
            &url(&format!("/versions/{newest}/diff")),
            "admin-tok",
            None,
        );
        assert_eq!(st, 200);
        let d: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            (d["added"].as_i64(), d["removed"].as_i64()),
            (Some(1), Some(1))
        );
        assert_eq!(d["hunks"][0]["lines"][1], json!(["-", "b"]));
        assert_eq!(d["from"]["id"].as_i64(), Some(oldest));
        // Run now against the closed port: a recorded failure.
        let (st, body, _) = call("POST", &url(&format!("/{id}/run")), "admin-tok", None);
        assert_eq!(st, 200, "{body}");
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap()["result"]["ok"],
            false
        );
        // Profiles cannot be edited over the API; the rest of the config can.
        let cfg_url = format!("{b}/api/v1/config");
        let (_, body, _) = call("GET", &cfg_url, "admin-tok", None);
        assert!(!body.contains("profile-secret"));
        let mut c: Value = serde_json::from_str(&body).unwrap();
        c["config"]["backups"]["keep_versions"] = json!(5);
        let (st, body, _) = call("PUT", &cfg_url, "admin-tok", Some(c["config"].clone()));
        assert_eq!(st, 200, "{body}");
        let kept = srv.app.config.read().unwrap().backups.clone();
        assert_eq!(kept.keep_versions, 5);
        assert_eq!(kept.profiles[0].password, "profile-secret");
        for (key, val) in [
            (
                "profiles",
                json!([{"name": "lab", "kind": "ssh", "preset": "linux", "username": "u", "command": "cat /etc/shadow"}]),
            ),
            ("ssh_program", json!("C:/evil.exe")),
            ("known_hosts", json!("/tmp/kh")),
        ] {
            let mut c2 = c["config"].clone();
            c2["backups"][key] = val;
            let (st, body, _) = call("PUT", &cfg_url, "admin-tok", Some(c2));
            assert_eq!(st, 403, "{key}: {body}");
        }
        assert_eq!(
            call("DELETE", &url(&format!("/{id}")), "admin-tok", None).0,
            200
        );
        assert_eq!(
            call(
                "GET",
                &url(&format!("/versions/{newest}")),
                "admin-tok",
                None
            )
            .0,
            404
        );
    }
    #[test]
    fn download_names_are_safe() {
        let n = super::file_name("core sw/../\"x\"", 0);
        assert!(n.starts_with("core_sw_.._"), "{n}");
        assert!(!n.contains(['/', '"', ' ', ':', '\\']), "{n}");
    }
}
