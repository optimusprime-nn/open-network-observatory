use super::*;
use crate::test_api::{call, serve};
use ono_store::{ImportRow, Severity, StoreConfig};
use serde_json::json;
use std::net::SocketAddr;

#[test]
fn central_urls() {
    for ok in [
        "https://ono.example",
        "https://ono.example:8443/",
        "https://[2001:db8::1]:8443",
        "http://127.0.0.1:8787",
        "http://localhost:8787",
        "http://[::1]:8787",
    ] {
        assert!(check_central_url(ok).is_ok(), "{ok}");
    }
    for bad in [
        "",
        "ono.example",
        "http://ono.example",
        "http://10.0.0.1:8787",
        "ftp://ono.example",
        "https://user:pw@ono.example",
        "https://",
        "https://ono .example",
    ] {
        assert!(check_central_url(bad).is_err(), "{bad}");
    }
}

/// A remote ONO's own store with two devices.
fn remote_store(dir: &std::path::Path) -> Store {
    let s = Store::open(dir.join("remote.db"), StoreConfig::default()).unwrap();
    s.import_devices(&[
        ImportRow {
            ip: "10.9.0.1".parse().unwrap(),
            label: Some("branch-fw".into()),
            kind: Some("firewall".into()),
            site: Some("Branch".into()),
            tags: None,
            notes: None,
            monitored: None,
            mac: None,
            hostname: Some("imported.test".into()),
        },
        ImportRow {
            ip: "10.9.0.2".parse().unwrap(),
            label: Some("branch-sw".into()),
            kind: Some("switch".into()),
            site: None,
            tags: None,
            notes: None,
            monitored: None,
            mac: None,
            hostname: Some("imported.test".into()),
        },
    ])
    .unwrap();
    s
}

fn register(base: &str, name: &str) -> String {
    let (code, body, _) = call(
        "POST",
        &format!("{base}/api/v1/federation/collectors"),
        "admin-tok",
        Some(json!({ "name": name, "central_url": base })),
    );
    assert_eq!(code, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert!(v["config"].as_str().unwrap().contains("[federation]"));
    v["token"].as_str().unwrap().to_string()
}

#[test]
fn remote_reports_to_a_central_on_loopback() {
    let central = serve();
    let base = central.base.clone();
    // Viewers can list collectors but not register them.
    let (code, _, _) = call(
        "POST",
        &format!("{base}/api/v1/federation/collectors"),
        "viewer-tok",
        Some(json!({"name": "x"})),
    );
    assert_eq!(code, 403);
    let token = register(&base, "branch-1");
    assert!(token.starts_with("onoc_"));

    let dir = tempfile::tempdir().unwrap();
    let remote = remote_store(dir.path());
    // History before the first report is not replayed.
    remote.add_event("device_down", Severity::Critical, None, "old news", "");
    remote.flush();
    let cfg = Federation {
        central_url: base.clone(),
        token: token.clone(),
        ..Default::default()
    };
    assert_eq!(push_once(&cfg, &remote, 3_600_000, None).unwrap(), (2, 0));
    let (_, body, _) = call(
        "GET",
        &format!("{base}/api/v1/federation/devices?q=branch"),
        "viewer-tok",
        None,
    );
    let devs: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(devs.as_array().unwrap().len(), 2, "{body}");
    assert_eq!(devs[0]["collector"], "branch-1");
    let (_, body, _) = call(
        "GET",
        &format!("{base}/api/v1/federation/collectors"),
        "viewer-tok",
        None,
    );
    let v: Value = serde_json::from_str(&body).unwrap();
    let c = &v["collectors"][0];
    assert_eq!(
        (c["state"].as_str(), c["devices"].as_i64()),
        (Some("ok"), Some(2))
    );
    assert_eq!(c["summary"]["devices"], 2);
    assert_eq!(c["last_ip"], "127.0.0.1");
    assert!(!body.contains(&token), "the token is never listed");

    // New events arrive once, prefixed, and alert centrally.
    remote.add_event(
        "device_down",
        Severity::Critical,
        None,
        "branch-sw down",
        "no answer",
    );
    remote.add_event("device_up", Severity::Info, None, "branch-sw up", "");
    remote.flush();
    assert_eq!(push_once(&cfg, &remote, 3_600_000, None).unwrap(), (2, 2));
    assert_eq!(
        push_once(&cfg, &remote, 3_600_000, None).unwrap(),
        (2, 0),
        "nothing twice"
    );
    let ev = central
        .app
        .store
        .events(&ono_store::EventQuery {
            limit: 50,
            ..Default::default()
        })
        .unwrap();
    let forwarded: Vec<_> = ev
        .iter()
        .filter(|e| e.subject.starts_with("[branch-1]"))
        .collect();
    assert_eq!(forwarded.len(), 2, "{ev:?}");
    assert!(
        forwarded
            .iter()
            .any(|e| e.subject == "[branch-1] branch-sw down" && e.severity == "critical")
    );
    assert!(!ev.iter().any(|e| e.subject.contains("old news")));
    let pending = central
        .app
        .store
        .pending_notifications(Severity::Warning, 50)
        .unwrap();
    assert!(
        pending
            .iter()
            .any(|e| e.subject == "[branch-1] branch-sw down"),
        "goes to the alert channels"
    );

    // A wrong token is refused and says so; user tokens are not collector tokens.
    let wrong = Federation {
        token: "onoc_wrong".into(),
        ..cfg.clone()
    };
    assert!(
        push_once(&wrong, &remote, 3_600_000, None)
            .unwrap_err()
            .contains("refused")
    );
    for t in ["admin-tok", "viewer-tok"] {
        let (code, _, _) = call(
            "POST",
            &format!("{base}/api/v1/federation/report"),
            t,
            Some(json!({})),
        );
        assert_eq!(code, 401, "{t}");
    }
    // Rotating the token stops the old one.
    let id = central.app.store.collectors().unwrap()[0].id;
    let (code, body, _) = call(
        "POST",
        &format!("{base}/api/v1/federation/collectors/{id}/token"),
        "admin-tok",
        None,
    );
    assert_eq!(code, 200, "{body}");
    assert!(push_once(&cfg, &remote, 3_600_000, None).is_err());
    let new_token: Value = serde_json::from_str(&body).unwrap();
    let cfg = Federation {
        token: new_token["token"].as_str().unwrap().into(),
        ..cfg
    };
    assert!(push_once(&cfg, &remote, 3_600_000, None).is_ok());
    // Malformed and oversized reports.
    let (code, _, _) = call(
        "POST",
        &format!("{base}/api/v1/federation/report"),
        &cfg.token,
        Some(json!({"devices": "no"})),
    );
    assert_eq!(code, 400);
    // Deleting the collector removes its devices.
    let (code, _, _) = call(
        "DELETE",
        &format!("{base}/api/v1/federation/collectors/{id}"),
        "viewer-tok",
        None,
    );
    assert_eq!(code, 403);
    let (code, _, _) = call(
        "DELETE",
        &format!("{base}/api/v1/federation/collectors/{id}"),
        "admin-tok",
        None,
    );
    assert_eq!(code, 200);
    assert!(
        central
            .app
            .store
            .collector_devices(None, "")
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_self_signed_central_is_trusted_only_through_ca_file() {
    let central = serve();
    let token = register(&central.base, "tls-branch");
    // Serve the same app over HTTPS with a fresh self-signed certificate.
    let cert =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".into(), "localhost".into()]).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (cert_path, key_path) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = free.local_addr().unwrap();
    drop(free);
    let router = crate::web::router(central.app.clone());
    let (cp, kp) = (cert_path.clone(), key_path.clone());
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let _ = rustls::crypto::ring::default_provider().install_default();
            let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(&cp, &kp)
                .await
                .unwrap();
            axum_server::bind_rustls(addr, tls)
                .serve(router.into_make_service_with_connect_info::<SocketAddr>())
                .await
                .unwrap();
        });
    });
    let up = std::time::Instant::now() + Duration::from_secs(10);
    while std::net::TcpStream::connect(addr).is_err() {
        assert!(std::time::Instant::now() < up, "TLS server did not start");
        thread::sleep(Duration::from_millis(50));
    }
    let remote = remote_store(dir.path());
    let cfg = Federation {
        central_url: format!("https://{addr}"),
        token,
        ..Default::default()
    };
    // Untrusted without the certificate.
    let e = push_once(&cfg, &remote, 3_600_000, None).unwrap_err();
    assert!(!e.contains("refused"), "{e}");
    // Trusted with it.
    let trusted = Federation {
        ca_file: cert_path.display().to_string(),
        ..cfg.clone()
    };
    assert_eq!(
        push_once(&trusted, &remote, 3_600_000, None).unwrap(),
        (2, 0)
    );
    // A file without a certificate is an error, not a silent fallback.
    let empty = dir.path().join("empty.pem");
    std::fs::write(&empty, "nothing here").unwrap();
    let bad = Federation {
        ca_file: empty.display().to_string(),
        ..cfg
    };
    assert!(
        push_once(&bad, &remote, 3_600_000, None)
            .unwrap_err()
            .contains("no certificate")
    );
}

#[test]
fn config_validation_and_api_locks() {
    let mut c = crate::config::Config::default();
    c.federation.central_url = "https://central.example".into();
    assert!(
        c.validate().unwrap_err().contains("token"),
        "a token is required"
    );
    c.federation.token = "onoc_x".into();
    c.validate().unwrap();
    c.federation.token_file = "t.txt".into();
    assert!(c.validate().is_err(), "not both");
    c.federation.token_file.clear();
    c.federation.central_url = "http://central.example".into();
    assert!(c.validate().unwrap_err().contains("https"));
    c.federation.central_url = "https://central.example".into();
    c.federation.interval_seconds = 5;
    assert!(c.validate().is_err());
    c.federation.interval_seconds = 60;
    let r = c.redacted();
    assert_ne!(r.federation.token, "onoc_x");
    assert_eq!(r.merge_secrets(&c).federation.token, "onoc_x");
}

/// A NetFlow v9 packet from 192.0.2.1 with one flow, received now.
fn flow_packet(src: [u8; 4], dst: [u8; 4], bytes: u64) -> ono_core::netflow::Packet {
    use ono_core::netflow::{Decoder, builder::PacketBuilder, field};
    let t = &[
        (field::IPV4_SRC_ADDR, 4),
        (field::IPV4_DST_ADDR, 4),
        (field::L4_DST_PORT, 2),
        (field::PROTOCOL, 1),
        (field::IN_BYTES, 8),
    ];
    let mut r = src.to_vec();
    r.extend(dst);
    r.extend(443u16.to_be_bytes());
    r.push(6);
    r.extend(bytes.to_be_bytes());
    let p = PacketBuilder::new(1, 0)
        .unix_secs((ono_store::now_ms() / 1000) as u32)
        .template(256, t)
        .data(256, &[r])
        .build();
    Decoder::default()
        .decode("192.0.2.1:2055".parse().unwrap(), &p)
        .unwrap()
}

fn get_json(url: &str, token: &str) -> (u16, Value) {
    let (code, body, _) = call("GET", url, token, None);
    (code, serde_json::from_str(&body).unwrap_or(Value::Null))
}

#[test]
fn remote_traffic_and_devices_reach_the_central_views() {
    let central = serve();
    let base = central.base.clone();
    let token = register(&base, "branch-traffic");
    let dir = tempfile::tempdir().unwrap();
    let remote = remote_store(dir.path());
    let now = std::time::SystemTime::now();
    assert!(remote.submit_packet(now, flow_packet([10, 9, 0, 1], [10, 9, 0, 2], 4000)));
    assert!(remote.submit_packet(now, flow_packet([10, 9, 0, 1], [10, 9, 0, 3], 1000)));
    remote.flush();
    // The central has traffic of its own too.
    assert!(
        central
            .app
            .store
            .submit_packet(now, flow_packet([10, 0, 0, 1], [10, 0, 0, 2], 300))
    );
    central.app.store.flush();
    let cfg = Federation {
        central_url: base.clone(),
        token,
        dashboard_url: "https://ono.branch.example:8787".into(),
        ..Default::default()
    };
    push_once(&cfg, &remote, 3_600_000, None).unwrap();
    let (_, list) = get_json(
        &format!("{base}/api/v1/federation/collectors"),
        "viewer-tok",
    );
    let c = &list["collectors"][0];
    assert_eq!(c["dashboard_url"], "https://ono.branch.example:8787");
    let id = c["id"].as_i64().unwrap();

    // Throughput: the collector alone, and everything together.
    let sum = |v: &Value| -> i64 {
        v.as_array()
            .unwrap()
            .iter()
            .map(|p| p["bytes"].as_i64().unwrap())
            .sum()
    };
    let (code, s) = get_json(
        &format!("{base}/api/v1/traffic/series?source={id}"),
        "viewer-tok",
    );
    assert_eq!((code, sum(&s)), (200, 5000));
    let (_, s) = get_json(
        &format!("{base}/api/v1/traffic/series?source=all"),
        "viewer-tok",
    );
    assert_eq!(sum(&s), 5300);
    let (_, s) = get_json(&format!("{base}/api/v1/traffic/series"), "viewer-tok");
    assert_eq!(sum(&s), 300);
    // A second report sends the same minutes again: nothing doubles.
    push_once(&cfg, &remote, 3_600_000, Some(ono_store::now_ms())).unwrap();
    let (_, s) = get_json(
        &format!("{base}/api/v1/traffic/series?source={id}"),
        "viewer-tok",
    );
    assert_eq!(sum(&s), 5000);
    let (_, t) = get_json(
        &format!("{base}/api/v1/federation/traffic?minutes=60"),
        "viewer-tok",
    );
    assert_eq!(t["local"]["bytes"], 300);
    assert_eq!(t["collectors"][0]["bytes"], 5000);

    // The summary report and the metrics count the collector's traffic.
    let report = central.app.store.report(24, 600_000).unwrap();
    assert_eq!(report.collector_traffic.len(), 1);
    assert_eq!(report.collector_traffic[0].bytes, 5000);
    let text = crate::reports::render_text(&report, "t");
    assert!(text.contains("Remote collectors: 5.0 KB more."), "{text}");
    assert!(
        text.contains("2 devices, 0 down, 5.0 KB of traffic"),
        "{text}"
    );
    let html = crate::reports::render_html(&report, "t");
    assert!(html.contains("<th>Traffic</th>"), "{html}");
    let metrics = crate::metrics::render(&central.app).unwrap();
    let labels = format!("{{collector=\"branch-traffic\",id=\"{id}\"}}");
    assert!(
        metrics.contains(&format!(
            "ono_collector_traffic_bytes_last_hour{labels} 5000"
        )),
        "{metrics}"
    );
    assert!(
        metrics.contains(&format!("ono_collector_last_report_seconds{labels} ")),
        "{metrics}"
    );

    // Top lists as the collector reported them, without its device ids.
    let (code, top) = get_json(
        &format!("{base}/api/v1/traffic/top?source={id}&by=talkers"),
        "viewer-tok",
    );
    assert_eq!(code, 200);
    assert_eq!(top[0]["key"], "10.9.0.1");
    assert_eq!(top[0]["bytes"], 5000);
    assert_eq!(top[0]["label"], "branch-fw");
    assert_eq!(top[0]["device_id"], Value::Null);
    assert_eq!(top[0]["window_minutes"], 60);
    let (_, top) = get_json(
        &format!("{base}/api/v1/traffic/top?source={id}&by=conversations"),
        "viewer-tok",
    );
    assert_eq!(top.as_array().unwrap().len(), 2);
    let (code, _) = get_json(
        &format!("{base}/api/v1/traffic/top?source=all"),
        "viewer-tok",
    );
    assert_eq!(code, 400);
    let (code, _) = get_json(
        &format!("{base}/api/v1/traffic/top?source=999&by=talkers"),
        "viewer-tok",
    );
    assert_eq!(code, 404);
    let (code, _) = get_json(
        &format!("{base}/api/v1/traffic/series?source=999"),
        "viewer-tok",
    );
    assert_eq!(code, 404);
    let (code, _) = get_json(
        &format!("{base}/api/v1/traffic/series?source=x"),
        "viewer-tok",
    );
    assert_eq!(code, 400);

    // The map with the collector's devices, which never collide with local ids.
    let (_, topo) = get_json(&format!("{base}/api/v1/topology?remote=true"), "viewer-tok");
    let remote_nodes: Vec<&Value> = topo["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["collector"] == "branch-traffic")
        .collect();
    assert_eq!(remote_nodes.len(), 2);
    assert!(remote_nodes.iter().all(|n| n["id"].as_i64().unwrap() < 0));
    assert!(
        remote_nodes
            .iter()
            .any(|n| n["site"] == "branch-traffic · Branch" && n["label"] == "branch-fw")
    );
    let (_, topo) = get_json(&format!("{base}/api/v1/topology"), "viewer-tok");
    assert!(!topo.to_string().contains("branch-traffic"));

    // Accounts limited to sites see none of it.
    let ltd = central.app.store.create_user("ltd", "!", "viewer").unwrap();
    central
        .app
        .store
        .set_user_sites(ltd, Some(&["Branch".to_string()]))
        .unwrap();
    central
        .app
        .store
        .create_token(ltd, "t", &crate::auth::sha256_hex("ltd-tok"), "viewer")
        .unwrap();
    for url in [
        format!("{base}/api/v1/traffic/series?source={id}"),
        format!("{base}/api/v1/traffic/top?source={id}"),
        format!("{base}/api/v1/federation/traffic"),
    ] {
        assert_eq!(get_json(&url, "ltd-tok").0, 403, "{url}");
    }
    let (_, topo) = get_json(&format!("{base}/api/v1/topology?remote=true"), "ltd-tok");
    assert!(!topo.to_string().contains("branch-traffic"));
}

#[test]
fn dashboard_urls() {
    for ok in [
        "https://ono.example",
        "http://10.0.0.5:8787/",
        "https://[2001:db8::1]:8787/ono",
    ] {
        assert!(check_dashboard_url(ok).is_ok(), "{ok}");
    }
    for bad in [
        "",
        "ono.example",
        "javascript:alert(1)",
        "https://u:p@ono.example",
        "https://",
        "https://a b",
        "https://a\"><x",
    ] {
        assert!(check_dashboard_url(bad).is_err(), "{bad}");
    }
}

#[test]
fn top_lists_are_cleaned() {
    let long = "x".repeat(500);
    let t = TopLists {
        minutes: 0,
        talkers: (0..80)
            .map(|i| TopEntry {
                key: format!("10.0.0.{i}\u{7}"),
                label: Some(long.clone()),
                port: Some(70_000),
                protocol: Some(6),
                bytes: -1,
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    }
    .clean();
    assert_eq!(t.minutes, 1);
    assert_eq!(t.talkers.len(), 50);
    assert_eq!(t.talkers[0].key, "10.0.0.0");
    assert_eq!(t.talkers[0].label.as_ref().unwrap().len(), 200);
    assert_eq!(
        (t.talkers[0].port, t.talkers[0].protocol, t.talkers[0].bytes),
        (None, Some(6), 0)
    );
}

#[test]
fn flow_searches_reach_the_collector_and_come_back() {
    let central = serve();
    let base = central.base.clone();
    let token = register(&base, "branch-flows");
    let other_token = register(&base, "other-site");
    let dir = tempfile::tempdir().unwrap();
    let remote = remote_store(dir.path());
    let now = std::time::SystemTime::now();
    assert!(remote.submit_packet(now, flow_packet([10, 9, 0, 1], [10, 9, 0, 2], 4000)));
    assert!(remote.submit_packet(now, flow_packet([10, 9, 0, 3], [10, 9, 0, 4], 500)));
    remote.flush();
    let cfg = Federation {
        central_url: base.clone(),
        token: token.clone(),
        ..Default::default()
    };
    let (_, list) = get_json(
        &format!("{base}/api/v1/federation/collectors"),
        "viewer-tok",
    );
    let id = list["collectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "branch-flows")
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    let search = |query: &'static str| {
        let url = format!("{base}/api/v1/federation/collectors/{id}/flows?{query}");
        std::thread::spawn(move || get_json(&url, "viewer-tok"))
    };

    // A viewer's search, answered by the collector's long poll.
    let pending = search("minutes=60&ip=10.9.0.1");
    assert_eq!(answer_once_retrying(&cfg, &remote), 1);
    let (code, v) = pending.join().unwrap();
    assert_eq!(code, 200, "{v}");
    assert_eq!(v["collector"], "branch-flows");
    let rows = v["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["src"], "10.9.0.1");
    assert_eq!(rows[0]["bytes"], 4000);
    // Without a filter, limited to one row.
    let pending = search("minutes=60&limit=1");
    assert_eq!(answer_once_retrying(&cfg, &remote), 1);
    let (code, v) = pending.join().unwrap();
    assert_eq!((code, v["rows"].as_array().unwrap().len()), (200, 1));
    // Every search is in the audit log.
    let audit = central.app.store.audit_log(20).unwrap();
    assert_eq!(
        audit
            .iter()
            .filter(|a| a.action == "federation_flow_search")
            .count(),
        2
    );

    // Nobody answers: the user is told, quickly with a short wait.
    let (code, v) = get_json(
        &format!("{base}/api/v1/federation/collectors/{id}/flows?wait=1"),
        "viewer-tok",
    );
    assert_eq!(code, 504, "{v}");
    // Bad input and unknown collectors.
    let (code, _) = get_json(
        &format!("{base}/api/v1/federation/collectors/{id}/flows?ip=nope"),
        "viewer-tok",
    );
    assert_eq!(code, 400);
    let (code, _) = get_json(
        &format!("{base}/api/v1/federation/collectors/999/flows?wait=1"),
        "viewer-tok",
    );
    assert_eq!(code, 404);

    // Tokens stay in their lanes: users cannot poll, collectors cannot
    // search, and nobody answers a search that does not exist.
    let (code, _, _) = call(
        "GET",
        &format!("{base}/api/v1/federation/queries"),
        "admin-tok",
        None,
    );
    assert_eq!(code, 401);
    let (code, _, _) = call(
        "GET",
        &format!("{base}/api/v1/federation/collectors/{id}/flows?wait=1"),
        &token,
        None,
    );
    assert_eq!(code, 401);
    let (code, _, _) = call(
        "POST",
        &format!("{base}/api/v1/federation/queries/12345"),
        &other_token,
        Some(json!({ "rows": [] })),
    );
    assert_eq!(code, 404);

    // Accounts limited to sites cannot search collectors.
    let ltd = central.app.store.create_user("ltd", "!", "viewer").unwrap();
    central
        .app
        .store
        .set_user_sites(ltd, Some(&["Branch".to_string()]))
        .unwrap();
    central
        .app
        .store
        .create_token(ltd, "t", &crate::auth::sha256_hex("ltd-tok"), "viewer")
        .unwrap();
    let (code, _) = get_json(
        &format!("{base}/api/v1/federation/collectors/{id}/flows?wait=1"),
        "ltd-tok",
    );
    assert_eq!(code, 403);
}

/// One long poll that answers at least one search (the search may be
/// queued just after a poll returned empty).
fn answer_once_retrying(cfg: &Federation, store: &Store) -> usize {
    for _ in 0..3 {
        let n = queries::answer_once(cfg, store).unwrap();
        if n > 0 {
            return n;
        }
    }
    0
}
