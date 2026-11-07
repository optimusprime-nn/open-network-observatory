use super::TEMPLATES;
use crate::test_api::{call, http_once, serve};
use ono_core::compliance::{Kind, Rule};
use ono_store::NewBackup;
use serde_json::{Value, json};

#[test]
fn templates_are_valid_and_unique() {
    let mut ids = std::collections::HashSet::new();
    for t in TEMPLATES {
        assert!(ids.insert(t.id), "duplicate {}", t.id);
        let rule = Rule {
            kind: Kind::parse(t.kind).unwrap(),
            patterns: t.patterns.iter().map(|p| p.to_string()).collect(),
            block: t.block.map(String::from),
            unless: t.unless.iter().map(|p| p.to_string()).collect(),
            ignore_case: t.ignore_case,
        };
        rule.validate().unwrap_or_else(|e| panic!("{}: {e}", t.id));
        assert!(ono_store::Severity::parse(t.severity).is_some(), "{}", t.id);
    }
}

#[test]
fn api_rules_results_roles_and_the_backup_hook() {
    let srv = serve();
    let b = &srv.base;
    let url = |p: &str| format!("{b}/api/v1/compliance{p}");
    let job = srv
        .app
        .store
        .create_backup(&NewBackup {
            device_id: None,
            name: "core-sw".into(),
            profile: "lab".into(),
            target: "http://127.0.0.1:1/conf".into(),
            interval_hours: 24,
            enabled: true,
        })
        .unwrap();
    srv.app
        .store
        .record_backup(
            job,
            Ok("hostname core\nsnmp-server community T0pS3cret RW\nline vty 0 4\n transport input telnet\nend\n"),
            1_000,
            10,
        )
        .unwrap();
    // Viewers read rules and templates but cannot change them.
    let (st, body, _) = call("GET", &url(""), "viewer-tok", None);
    assert_eq!(st, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert!(v["templates"].as_array().unwrap().len() >= 10);
    let rule = json!({
        "name": "No RW SNMP",
        "severity": "critical",
        "kind": "forbid",
        "patterns": ["snmp-server community * RW*", " "],
    });
    let (st, _, _) = call("POST", &url("/rules"), "viewer-tok", Some(rule.clone()));
    assert_eq!(st, 403);
    for bad in [
        json!({"name": "x", "kind": "deny", "patterns": ["a"]}),
        json!({"name": "x", "kind": "forbid", "patterns": []}),
        json!({"name": "x", "kind": "forbid", "patterns": ["a"], "unless": ["b"]}),
        json!({"name": "x", "kind": "forbid", "patterns": ["a"], "surprise": 1}),
    ] {
        let (st, body, _) = call("POST", &url("/rules"), "admin-tok", Some(bad.clone()));
        assert!(st == 400 || st == 422, "{bad} -> {st} {body}");
    }
    let (st, body, _) = call("POST", &url("/rules"), "admin-tok", Some(rule));
    assert_eq!(st, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    let id = v["id"].as_i64().unwrap();
    assert_eq!(v["check"]["checked"], 1);
    assert_eq!(v["check"]["failing"], 1);
    // Results: viewers see pass/fail, administrators also the lines.
    let (_, body, _) = call("GET", &url("/results?failing=true"), "viewer-tok", None);
    assert!(!body.contains("T0pS3cret"), "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["results"][0]["ok"], false);
    assert_eq!(v["findings_shown"], false);
    let (_, body, _) = call(
        "GET",
        &url(&format!("/results?rule={id}")),
        "admin-tok",
        None,
    );
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["results"][0]["findings"][0]["line"], 2);
    assert!(body.contains("T0pS3cret"));
    // Dry run of an unsaved block rule.
    let test = json!({
        "backup_id": job,
        "rule": {"name": "t", "kind": "forbid", "patterns": ["transport input *telnet*"], "block": "line vty *"},
    });
    let (st, _, _) = call("POST", &url("/test"), "viewer-tok", Some(test.clone()));
    assert_eq!(st, 403);
    let (st, body, _) = call("POST", &url("/test"), "admin-tok", Some(test));
    assert_eq!(st, 200, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        (v["ok"].as_bool(), v["blocks"].as_i64()),
        (Some(false), Some(1))
    );
    // A fixed configuration fetched by "back up now" is checked at once
    // and raises an event without configuration text.
    let (base, served) = http_once(
        "200 OK",
        "hostname core\nsnmp-server community T0pS3cret RO\nend\n",
    );
    let mut j = srv.app.store.backup(job).unwrap().unwrap();
    j.target = format!("{base}/conf");
    srv.app
        .store
        .update_backup(
            job,
            &NewBackup {
                device_id: None,
                name: j.name.clone(),
                profile: j.profile.clone(),
                target: j.target.clone(),
                interval_hours: 24,
                enabled: true,
            },
        )
        .unwrap();
    // A failing state first, so the fix is a transition.
    srv.app
        .store
        .check_compliance(None, None, ono_store::CheckReason::NewVersion, 1_500)
        .unwrap();
    let (st, body, _) = call(
        "POST",
        &format!("{b}/api/v1/config-backups/{job}/run"),
        "admin-tok",
        None,
    );
    assert_eq!(st, 200, "{body}");
    served.join().unwrap();
    let (_, body, _) = call(
        "GET",
        &url(&format!("/results?rule={id}")),
        "admin-tok",
        None,
    );
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["results"][0]["ok"], true, "{body}");
    let (_, body, _) = call(
        "GET",
        &format!("{b}/api/v1/events?limit=20"),
        "admin-tok",
        None,
    );
    assert!(body.contains("compliance_passed"), "{body}");
    assert!(!body.contains("T0pS3cret"));
    // Edit, check everything, delete.
    let (st, _, _) = call(
        "PUT",
        &url(&format!("/rules/{id}")),
        "admin-tok",
        Some(
            json!({"name": "No RW SNMP", "kind": "forbid", "patterns": ["snmp-server community *"]}),
        ),
    );
    assert_eq!(st, 200);
    let (st, body, _) = call("POST", &url("/check"), "admin-tok", None);
    assert_eq!(st, 200, "{body}");
    assert!(body.contains("\"failing\":1"), "{body}");
    let (st, _, _) = call("DELETE", &url(&format!("/rules/{id}")), "viewer-tok", None);
    assert_eq!(st, 403);
    let (st, _, _) = call("DELETE", &url(&format!("/rules/{id}")), "admin-tok", None);
    assert_eq!(st, 200);
    let (st, _, _) = call("DELETE", &url(&format!("/rules/{id}")), "admin-tok", None);
    assert_eq!(st, 404);
}
