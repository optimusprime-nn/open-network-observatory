//! Site limits end to end on the real router: a viewer and an
//! administrator limited to the "branch" site against an unlimited admin.

use crate::test_api::{call, serve};
use ono_store::{ImportRow, NewBackup, NewRule, Severity, SyslogMessage};
use serde_json::{Value, json};

fn ip(s: &str) -> std::net::IpAddr {
    s.parse().unwrap()
}

fn json_of(body: &str) -> Value {
    serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {body}"))
}

#[test]
fn site_limited_accounts_see_and_change_only_their_sites() {
    let srv = serve();
    let st = &srv.app.store;
    let row = |addr: &str, label: &str, site: Option<&str>| ImportRow {
        ip: ip(addr),
        label: Some(label.into()),
        kind: Some("switch".into()),
        site: site.map(String::from),
        tags: Some(vec![label.into()]),
        notes: None,
        monitored: None,
        mac: None,
        hostname: Some("imported.test".into()),
    };
    st.import_devices(&[
        row("10.0.0.2", "hq-sw", Some("HQ")),
        row("10.0.1.2", "branch-sw", Some("Branch")),
        row("10.0.2.5", "printer", None),
    ])
    .unwrap();
    let devs = st.devices("", 10, 0, 3_600_000).unwrap();
    let id = |n: &str| {
        devs.iter()
            .find(|d| d.label.as_deref() == Some(n))
            .unwrap()
            .id
    };
    let (hq, branch, printer) = (id("hq-sw"), id("branch-sw"), id("printer"));
    // Accounts: a viewer and an administrator limited to the branch (the
    // site is matched without regard to case).
    for (name, role, tok) in [
        ("bv", "viewer", "branch-viewer-tok"),
        ("ba", "admin", "branch-admin-tok"),
    ] {
        let u = st.create_user(name, "!", role).unwrap();
        st.set_user_sites(u, Some(&["branch".to_string()])).unwrap();
        st.create_token(u, "t", &crate::auth::sha256_hex(tok), role)
            .unwrap();
    }
    let (bv, ba) = ("branch-viewer-tok", "branch-admin-tok");
    let base = srv.base.clone();
    let url = |p: &str| format!("{base}/api/v1{p}");
    // Events, logs, backups, compliance for both sites.
    for d in [hq, branch, printer] {
        st.add_event(
            "device_down",
            Severity::Critical,
            Some(d),
            &format!("down {d}"),
            "",
        );
    }
    st.add_event("test", Severity::Warning, None, "no device", "");
    st.submit_syslog(
        ["10.0.0.2", "10.0.1.2"]
            .iter()
            .map(|a| SyslogMessage {
                ts: ono_store::now_ms(),
                source_ip: a.to_string(),
                facility: None,
                severity: Some(3),
                host: None,
                app: None,
                message: format!("log from {a}"),
                raise_event: false,
            })
            .collect(),
    );
    st.flush();
    let job = |device: i64, name: &str| {
        let j = st
            .create_backup(&NewBackup {
                device_id: Some(device),
                name: name.into(),
                profile: "lab".into(),
                target: "http://127.0.0.1:1/c".into(),
                interval_hours: 24,
                enabled: true,
            })
            .unwrap();
        st.record_backup(
            j,
            Ok("hostname x\nsnmp-server community secret RW\n"),
            1_000,
            5,
        )
        .unwrap();
        j
    };
    let (hq_job, branch_job) = (job(hq, "hq config"), job(branch, "branch config"));
    st.create_rule(&NewRule {
        name: "No RW".into(),
        severity: "critical".into(),
        kind: "forbid".into(),
        patterns: vec!["snmp-server community * RW".into()],
        enabled: true,
        ..Default::default()
    })
    .unwrap();
    st.check_compliance(None, None, ono_store::CheckReason::RuleChanged, 2_000)
        .unwrap();

    // Who am I.
    let (code, body, _) = call("GET", &url("/auth/me"), bv, None);
    assert_eq!(code, 200);
    assert_eq!(json_of(&body)["sites"], json!(["branch"]));

    // Devices: only the branch switch; others are 404 (not 403).
    for tok in [bv, ba] {
        let (_, body, _) = call("GET", &url("/devices"), tok, None);
        let v = json_of(&body);
        let names: Vec<&str> = v
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d["label"].as_str().unwrap())
            .collect();
        assert_eq!(names, ["branch-sw"]);
        assert_eq!(
            call("GET", &url(&format!("/devices/{branch}")), tok, None).0,
            200
        );
        for other in [hq, printer] {
            assert_eq!(
                call("GET", &url(&format!("/devices/{other}")), tok, None).0,
                404
            );
            assert_eq!(
                call(
                    "GET",
                    &url(&format!("/devices/{other}/availability")),
                    tok,
                    None
                )
                .0,
                404
            );
        }
    }
    // Unlimited admin still sees all three.
    let (_, body, _) = call("GET", &url("/devices"), "admin-tok", None);
    assert_eq!(json_of(&body).as_array().unwrap().len(), 3);

    // Global things are refused, even for the limited administrator.
    for path in [
        "/config",
        "/users",
        "/audit",
        "/backup",
        "/exporters",
        "/stats",
        "/reports/summary",
        "/events/export",
        "/discovery/status",
    ] {
        let (code, body, _) = call("GET", &url(path), ba, None);
        assert_eq!(code, 403, "{path}: {body}");
    }
    assert_eq!(call("GET", &format!("{base}/metrics"), ba, None).0, 403);
    for (path, body) in [
        ("/discovery/run", json!({})),
        ("/devices/import", json!({})),
        ("/alerts/test", json!({})),
        ("/compliance/check", json!({})),
        (
            "/compliance/rules",
            json!({"name": "x", "kind": "forbid", "patterns": ["a"]}),
        ),
        (
            "/config-backups",
            json!({"name": "x", "profile": "lab", "target": "http://127.0.0.1:1/"}),
        ),
        (
            "/services",
            json!({"name": "x", "kind": "tcp", "target": "127.0.0.1:1"}),
        ),
        (
            "/services/test",
            json!({"name": "x", "kind": "tcp", "target": "127.0.0.1:1"}),
        ),
        (
            "/users",
            json!({"username": "evil", "password": "long-enough-pass", "role": "admin"}),
        ),
    ] {
        let (code, b, _) = call("POST", &url(path), ba, Some(body));
        assert_eq!(code, 403, "{path}: {b}");
    }
    assert_eq!(
        call(
            "PUT",
            &url(&format!("/config-backups/{branch_job}")),
            ba,
            Some(json!({"name": "x", "profile": "lab", "target": "http://127.0.0.1:2/"}))
        )
        .0,
        403
    );
    // Pinging somewhere else is refused before anything is sent.
    let (code, _, _) = call(
        "POST",
        &url("/tools/ping"),
        ba,
        Some(json!({"ip": "10.0.0.2"})),
    );
    assert_eq!(code, 403);

    // Events and logs: only the branch device's; the open-alert count too.
    let (_, body, _) = call("GET", &url("/events?limit=50"), bv, None);
    let v = json_of(&body);
    let ev = v["events"].as_array().unwrap();
    assert_eq!(ev.len(), 1, "{body}");
    assert_eq!(ev[0]["device_id"], branch);
    assert_eq!(v["open_alerts"], 1);
    let (_, body, _) = call("GET", &url("/logs"), bv, None);
    let logs = json_of(&body);
    assert_eq!(logs.as_array().unwrap().len(), 1, "{body}");
    assert!(body.contains("10.0.1.2") && !body.contains("10.0.0.2"));
    // Acknowledging "all" only touches their own events.
    let (code, body, _) = call("POST", &url("/events/ack"), ba, Some(json!({"ids": []})));
    assert_eq!(code, 200, "{body}");
    assert_eq!(json_of(&body)["acknowledged"], 1);
    let (_, body, _) = call("GET", &url("/events?open=true&limit=50"), "admin-tok", None);
    assert_eq!(
        json_of(&body)["events"].as_array().unwrap().len(),
        3,
        "{body}"
    );
    // Naming someone else's event id does nothing.
    let hq_event = json_of(
        &call(
            "GET",
            &url(&format!("/events?device={hq}")),
            "admin-tok",
            None,
        )
        .1,
    )["events"][0]["id"]
        .as_i64()
        .unwrap();
    let (_, body, _) = call(
        "POST",
        &url("/events/ack"),
        ba,
        Some(json!({"ids": [hq_event]})),
    );
    assert_eq!(json_of(&body)["acknowledged"], 0);

    // Sites, tags, map and overview.
    let (_, body, _) = call("GET", &url("/sites"), bv, None);
    let v = json_of(&body);
    assert_eq!(v["sites"].as_array().unwrap().len(), 1, "{body}");
    assert_eq!(v["sites"][0]["site"], "Branch");
    assert_eq!(v["tags"].as_array().unwrap().len(), 1);
    assert!(!body.contains("hq-sw"));
    let (_, body, _) = call("GET", &url("/topology"), bv, None);
    let v = json_of(&body);
    assert_eq!(v["nodes"].as_array().unwrap().len(), 1, "{body}");
    let (_, body, _) = call("GET", &url("/overview"), bv, None);
    let v = json_of(&body);
    assert_eq!(
        (v["devices"].as_i64(), v["open_alerts"].as_i64()),
        (Some(1), Some(0))
    );
    assert!(v["exporters"].is_null());
    assert_eq!(v["config_backups"]["total"], 1);
    assert_eq!(v["compliance"]["violations"], 1);
    // Traffic breakdowns that cover all traffic are empty for them.
    let (_, body, _) = call("GET", &url("/traffic/top?by=ports"), bv, None);
    assert_eq!(body.trim(), "[]");
    assert_eq!(
        call(
            "GET",
            &url(&format!("/traffic/series?device={hq}")),
            bv,
            None
        )
        .0,
        404
    );

    // Changing devices: their own only, and only to their own sites.
    let put =
        |tok: &str, d: i64, b: Value| call("PATCH", &url(&format!("/devices/{d}")), tok, Some(b)).0;
    assert_eq!(put(ba, hq, json!({"label": "mine now"})), 404);
    assert_eq!(put(ba, branch, json!({"site": "HQ"})), 403);
    assert_eq!(put(ba, branch, json!({"site": ""})), 403);
    assert_eq!(
        put(
            ba,
            branch,
            json!({"label": "branch-core", "site": "BRANCH"})
        ),
        200
    );
    assert_eq!(put(bv, branch, json!({"label": "viewer"})), 403);
    let bulk = |b: Value| call("POST", &url("/devices/bulk"), ba, Some(b)).0;
    assert_eq!(bulk(json!({"ids": [branch, hq], "kind": "router"})), 404);
    assert_eq!(bulk(json!({"ids": [branch], "site": "HQ"})), 403);
    assert_eq!(bulk(json!({"ids": [branch], "site": null})), 403);
    assert_eq!(bulk(json!({"ids": [branch], "kind": "router"})), 200);
    assert_eq!(
        call("DELETE", &url(&format!("/devices/{hq}")), ba, None).0,
        404
    );

    // Backups and compliance: their jobs only.
    let (_, body, _) = call("GET", &url("/config-backups"), bv, None);
    let jobs = json_of(&body)["jobs"].as_array().unwrap().clone();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0]["id"], branch_job);
    assert_eq!(
        call(
            "GET",
            &url(&format!("/config-backups/{hq_job}/versions")),
            ba,
            None
        )
        .0,
        404
    );
    assert_eq!(
        call(
            "POST",
            &url(&format!("/config-backups/{hq_job}/run")),
            ba,
            None
        )
        .0,
        404
    );
    let hq_version = st.config_versions(hq_job).unwrap()[0].id;
    let branch_version = st.config_versions(branch_job).unwrap()[0].id;
    assert_eq!(
        call(
            "GET",
            &url(&format!("/config-backups/versions/{hq_version}")),
            ba,
            None
        )
        .0,
        404
    );
    assert_eq!(
        call(
            "GET",
            &url(&format!("/config-backups/versions/{hq_version}/diff")),
            ba,
            None
        )
        .0,
        404
    );
    assert_eq!(
        call(
            "GET",
            &url(&format!("/config-backups/versions/{branch_version}")),
            ba,
            None
        )
        .0,
        200
    );
    // A limited viewer still cannot read configuration text at all.
    assert_eq!(
        call(
            "GET",
            &url(&format!("/config-backups/versions/{branch_version}")),
            bv,
            None
        )
        .0,
        403
    );
    let (_, body, _) = call("GET", &url("/compliance"), bv, None);
    let v = json_of(&body);
    assert_eq!(
        (
            v["rules"][0]["failing"].as_i64(),
            v["failing_backups"].as_i64()
        ),
        (Some(1), Some(1))
    );
    let (_, body, _) = call("GET", &url("/compliance/results"), bv, None);
    assert_eq!(json_of(&body)["results"].as_array().unwrap().len(), 1);
    let (code, _, _) = call(
        "POST",
        &url("/compliance/test"),
        ba,
        Some(
            json!({"backup_id": hq_job, "rule": {"name": "t", "kind": "forbid", "patterns": ["*"]}}),
        ),
    );
    assert_eq!(code, 404);
    let (code, _, _) = call(
        "POST",
        &url("/compliance/test"),
        ba,
        Some(
            json!({"backup_id": branch_job, "rule": {"name": "t", "kind": "forbid", "patterns": ["*"]}}),
        ),
    );
    assert_eq!(code, 200);

    // Tokens: a limited administrator sees and deletes only their own.
    let (_, body, _) = call("GET", &url("/auth/tokens?all=true"), ba, None);
    let toks = json_of(&body);
    let toks = toks
        .as_array()
        .or_else(|| toks["tokens"].as_array())
        .unwrap()
        .clone();
    assert!(toks.iter().all(|t| t["username"] == "ba"), "{body}");
    let viewer_token = st
        .tokens(None)
        .unwrap()
        .into_iter()
        .find(|t| t.username == "bv")
        .unwrap()
        .id;
    call(
        "DELETE",
        &url(&format!("/auth/tokens/{viewer_token}")),
        ba,
        None,
    );
    assert!(
        st.tokens(None)
            .unwrap()
            .iter()
            .any(|t| t.id == viewer_token),
        "not deleted"
    );

    // Managing site limits (unlimited administrators only).
    let (code, body, _) = call(
        "POST",
        &url("/users"),
        "admin-tok",
        Some(
            json!({"username": "hq-viewer", "password": "long-enough-pass", "role": "viewer", "sites": ["HQ"]}),
        ),
    );
    assert_eq!(code, 200, "{body}");
    let new_id = json_of(&body)["id"].as_i64().unwrap();
    assert_eq!(
        st.user_by_id(new_id).unwrap().unwrap().sites,
        Some(vec!["HQ".into()])
    );
    for bad in [
        json!({"sites": []}),
        json!({"sites": [" "]}),
        json!({"sites": ["a\nb"]}),
    ] {
        let (code, _, _) = call(
            "PATCH",
            &url(&format!("/users/{new_id}")),
            "admin-tok",
            Some(bad.clone()),
        );
        assert_eq!(code, 400, "{bad}");
    }
    let (code, _, _) = call(
        "PATCH",
        &url(&format!("/users/{new_id}")),
        "admin-tok",
        Some(json!({"sites": null})),
    );
    assert_eq!(code, 200);
    assert_eq!(st.user_by_id(new_id).unwrap().unwrap().sites, None);
    let (code, _, _) = call(
        "POST",
        &url("/users"),
        "admin-tok",
        Some(
            json!({"username": "nobody", "password": "long-enough-pass", "role": "viewer", "sites": []}),
        ),
    );
    assert_eq!(code, 400);
    assert!(
        st.user_by_name("nobody").unwrap().is_none(),
        "nothing created on a bad list"
    );
}

#[test]
fn the_last_unlimited_administrator_cannot_be_limited() {
    let srv = serve();
    let st = &srv.app.store;
    let a = st.create_user("root", "!", "admin").unwrap();
    let base = srv.base.clone();
    let (code, body, _) = call(
        "PATCH",
        &format!("{base}/api/v1/users/{a}"),
        "admin-tok",
        Some(json!({"sites": ["HQ"]})),
    );
    assert_eq!(code, 400, "{body}");
    assert!(body.contains("last administrator"), "{body}");
    // With a second unlimited administrator it is allowed, and the limited
    // one no longer counts as an administrator of everything.
    let b = st.create_user("root2", "!", "admin").unwrap();
    let (code, _, _) = call(
        "PATCH",
        &format!("{base}/api/v1/users/{a}"),
        "admin-tok",
        Some(json!({"sites": ["HQ"]})),
    );
    assert_eq!(code, 200);
    assert_eq!(st.admin_count().unwrap(), 1);
    let (code, _, _) = call(
        "DELETE",
        &format!("{base}/api/v1/users/{b}"),
        "admin-tok",
        None,
    );
    assert_eq!(code, 400, "root2 is now the last unlimited administrator");
}
