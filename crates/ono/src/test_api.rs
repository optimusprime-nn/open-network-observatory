//! A loopback server with the real router, for API tests: config token
//! `admin-tok` (admin) and an API token `viewer-tok` for a viewer account.

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex, RwLock, atomic::AtomicBool};
use std::thread;

pub struct Server {
    pub base: String,
    pub app: crate::web::Shared,
    _dir: tempfile::TempDir,
}

/// The real router on loopback: config token "admin-tok" (admin) and an
/// API token "viewer-tok" for a viewer account.
pub fn serve() -> Server {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        ono_store::Store::open(dir.path().join("t.db"), ono_store::StoreConfig::default()).unwrap(),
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
        federation: crate::federation::SharedStatus::default(),
        proxmox: Default::default(),
        proxmox_trigger: crate::proxmox::Trigger::detached(),
        vmware: Default::default(),
        vmware_trigger: crate::vmware::Trigger::detached(),
        geo: Default::default(),
        names: Default::default(),
        flow_queries: Default::default(),
        negotiate: Default::default(),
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
pub fn call(method: &str, url: &str, token: &str, body: Option<Value>) -> (u16, String, String) {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let auth = format!("Bearer {token}");
    let res = match (method, body) {
        ("GET", _) => agent.get(url).header("Authorization", &auth).call(),
        ("DELETE", _) => agent.delete(url).header("Authorization", &auth).call(),
        ("PATCH", Some(b)) => agent
            .patch(url)
            .header("Authorization", &auth)
            .header("Content-Type", "application/json")
            .send(b.to_string()),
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

/// One-shot HTTP server on loopback; returns the request head it saw.
pub fn http_once(status: &str, body: &'static str) -> (String, thread::JoinHandle<String>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let status = status.to_string();
    let h = thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut r = BufReader::new(s.try_clone().unwrap());
        let mut head = String::new();
        loop {
            let mut line = String::new();
            if r.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                break;
            }
            head.push_str(&line);
        }
        write!(
            s,
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        head
    });
    (format!("http://{addr}"), h)
}
