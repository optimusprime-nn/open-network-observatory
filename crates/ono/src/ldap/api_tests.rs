//! Directory sign-in through the real router and the fake directory.

use super::tests::{Tls, ad, ad_config, start};
use crate::test_api::{call, serve};
use serde_json::{Value, json};

/// POST /auth/login without credentials: (status, body, session cookie).
fn login(base: &str, user: &str, pw: &str) -> (u16, Value, Option<String>) {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let mut r = agent
        .post(format!("{base}/api/v1/auth/login"))
        .header("Content-Type", "application/json")
        .send(json!({ "username": user, "password": pw }).to_string())
        .unwrap();
    let cookie = r
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|c| c.starts_with("ono_session=") && !c.starts_with("ono_session=;"))
        .map(|c| c.split(';').next().unwrap().to_string());
    let status = r.status().as_u16();
    let body = serde_json::from_str(&r.body_mut().read_to_string().unwrap()).unwrap_or(Value::Null);
    (status, body, cookie)
}

fn me(base: &str, cookie: &str) -> Value {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into();
    let mut r = agent
        .get(format!("{base}/api/v1/auth/me"))
        .header("Cookie", cookie)
        .call()
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    serde_json::from_str(&r.body_mut().read_to_string().unwrap()).unwrap()
}

fn with_ldap(s: &crate::test_api::Server, l: crate::config::Ldap) {
    let mut c = s.app.config.write().unwrap();
    c.ldap = l;
    c.validate().unwrap();
}

fn users(base: &str) -> Vec<Value> {
    let (st, body, _) = call("GET", &format!("{base}/api/v1/users"), "admin-tok", None);
    assert_eq!(st, 200, "{body}");
    serde_json::from_str(&body).unwrap()
}

fn audit(base: &str) -> String {
    call(
        "GET",
        &format!("{base}/api/v1/audit?limit=200"),
        "admin-tok",
        None,
    )
    .1
}

#[test]
fn directory_accounts_sign_in_and_follow_their_groups() {
    let s = serve();
    with_ldap(&s, ad_config(&start(ad(), Tls::Plain)));
    let (st, body, _) = call("GET", &format!("{}/api/v1/auth/status", s.base), "", None);
    assert_eq!(st, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["directory"],
        true
    );

    let (st, b, cookie) = login(&s.base, "alice", "alice-pass-1");
    assert_eq!(st, 200, "{b}");
    assert_eq!(b["via"], "directory");
    assert_eq!(b["role"], "admin");
    let who = me(&s.base, &cookie.unwrap());
    assert_eq!(who["user"], "alice");
    assert_eq!(who["role"], "admin");
    // The same account the next time, also by user principal name.
    assert_eq!(login(&s.base, "alice@corp.example", "alice-pass-1").0, 200);
    let list = users(&s.base);
    let alice: Vec<_> = list.iter().filter(|u| u["directory"] == true).collect();
    assert_eq!(alice.len(), 1, "{list:?}");
    assert_eq!(alice[0]["username"], "alice");
    assert_eq!(alice[0]["sso"], true);

    let (st, b, _) = login(&s.base, "bob", "bob-pass-1");
    assert_eq!((st, b["role"].clone()), (200, json!("viewer")));

    let (st, b, cookie) = login(&s.base, "eve", "eve-pass-1");
    assert_eq!(st, 403);
    assert!(
        b["error"].as_str().unwrap().contains("none of the groups"),
        "{b}"
    );
    assert!(cookie.is_none());

    let (st, wrong, _) = login(&s.base, "alice", "not-her-password");
    let (st2, unknown, _) = login(&s.base, "nobody", "not-her-password");
    assert_eq!((st, st2), (401, 401));
    assert_eq!(wrong, unknown);
    let log = audit(&s.base);
    assert!(
        log.contains("directory sign-in as admin; account created"),
        "{log}"
    );
    assert!(
        log.contains("directory: the directory refused the password"),
        "{log}"
    );
    // A directory account has no ONO password to sign in with.
    assert_eq!(login(&s.base, "alice", "!sso").0, 401);
}

#[test]
fn local_accounts_answer_for_their_own_names() {
    let s = serve();
    let hash = crate::auth::hash_password("local-pass-123").unwrap();
    s.app.store.create_user("alice", &hash, "admin").unwrap();
    s.app.store.create_user("rescue", &hash, "admin").unwrap();
    let url = start(ad(), Tls::Plain);
    with_ldap(&s, ad_config(&url));
    // The local alice, not the directory's.
    assert_eq!(login(&s.base, "alice", "alice-pass-1").0, 401);
    assert_eq!(login(&s.base, "alice", "local-pass-123").0, 200);
    assert!(!users(&s.base).iter().any(|u| u["directory"] == true));

    // With the directory down, local accounts still work.
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    with_ldap(&s, ad_config(&format!("ldap://127.0.0.1:{port}")));
    let (st, b, _) = login(&s.base, "bob", "bob-pass-1");
    assert_eq!(st, 503, "{b}");
    assert!(b["error"].as_str().unwrap().contains("local account"));
    assert_eq!(login(&s.base, "rescue", "local-pass-123").0, 200);
}

#[test]
fn sites_come_from_site_groups() {
    let s = serve();
    let mut cfg = ad_config(&start(ad(), Tls::Plain));
    cfg.site_groups.insert("Paris".into(), vec!["paris".into()]);
    cfg.all_sites_groups = vec!["Domain Admins".into()];
    with_ldap(&s, cfg.clone());
    let (st, b, cookie) = login(&s.base, "alice", "alice-pass-1");
    assert_eq!(st, 200, "{b}");
    assert_eq!(me(&s.base, &cookie.unwrap())["sites"], json!(["paris"]));
    // Bob is in no site group.
    let (st, b, _) = login(&s.base, "bob", "bob-pass-1");
    assert_eq!(st, 403);
    assert!(b["error"].as_str().unwrap().contains("site"), "{b}");
    // Every site for an all-sites group.
    cfg.all_sites_groups = vec!["NetOps".into()];
    with_ldap(&s, cfg);
    let (_, _, cookie) = login(&s.base, "alice", "alice-pass-1");
    assert_eq!(me(&s.base, &cookie.unwrap())["sites"], Value::Null);
    assert!(audit(&s.base).contains("sites: all"));
}

#[test]
fn ono_can_still_disable_and_new_accounts_can_be_off() {
    let s = serve();
    let mut cfg = ad_config(&start(ad(), Tls::Plain));
    with_ldap(&s, cfg.clone());
    assert_eq!(login(&s.base, "alice", "alice-pass-1").0, 200);
    let id = s.app.store.user_by_name("alice").unwrap().unwrap().id;
    s.app.store.update_user(id, None, Some(true), None).unwrap();
    let (st, b, _) = login(&s.base, "alice", "alice-pass-1");
    assert_eq!(st, 403);
    assert!(b["error"].as_str().unwrap().contains("disabled"), "{b}");
    cfg.create_users = false;
    with_ldap(&s, cfg);
    assert_eq!(login(&s.base, "bob", "bob-pass-1").0, 403);
}

#[test]
fn the_directory_url_and_files_are_config_file_only() {
    let s = serve();
    with_ldap(&s, ad_config(&start(ad(), Tls::Plain)));
    let (st, body, _) = call(
        "GET",
        &format!("{}/api/v1/config", s.base),
        "admin-tok",
        None,
    );
    assert_eq!(st, 200);
    let mut cfg: Value = serde_json::from_str::<Value>(&body).unwrap()["config"].clone();
    assert_eq!(cfg["ldap"]["bind_password"], crate::config::REDACTED);
    assert!(!body.contains("svc-pass-1"));
    // Other directory settings can be changed; the redacted password stays.
    cfg["ldap"]["nested_groups"] = json!(true);
    let (st, b, _) = call(
        "PUT",
        &format!("{}/api/v1/config", s.base),
        "admin-tok",
        Some(cfg.clone()),
    );
    assert_eq!(st, 200, "{b}");
    assert_eq!(
        s.app.config.read().unwrap().ldap.bind_password,
        "svc-pass-1"
    );
    for (k, v) in [
        ("url", json!("ldaps://elsewhere.example")),
        ("ca_file", json!("C:/x.pem")),
        ("bind_password_file", json!("C:/Windows/win.ini")),
    ] {
        let mut c = cfg.clone();
        c["ldap"][k] = v;
        let (st, b, _) = call(
            "PUT",
            &format!("{}/api/v1/config", s.base),
            "admin-tok",
            Some(c),
        );
        assert_eq!(st, 403, "{k}: {b}");
        assert!(b.contains(&format!("ldap.{k}")), "{b}");
    }
}

#[test]
fn the_settings_test_explains_and_signs_nobody_in() {
    let s = serve();
    let mut cfg = ad_config(&start(ad(), Tls::Plain));
    cfg.nested_groups = true;
    with_ldap(&s, cfg);
    let before = users(&s.base).len();
    let url = format!("{}/api/v1/auth/ldap/test", s.base);
    let (st, b, _) = call(
        "POST",
        &url,
        "admin-tok",
        Some(json!({ "username": "carol", "password": "carol-pass-1" })),
    );
    assert_eq!(st, 200, "{b}");
    let r: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(r["ok"], true);
    assert_eq!(r["role"], "admin");
    assert_eq!(r["verdict"], "would sign in");
    assert!(r["steps"].as_array().unwrap().len() >= 4, "{r}");
    let (_, b, _) = call(
        "POST",
        &url,
        "admin-tok",
        Some(json!({ "username": "carol", "password": "wrong-pass" })),
    );
    let r: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(
        (r["ok"].clone(), r["kind"].clone()),
        (json!(false), json!("credentials"))
    );
    let (_, b, _) = call(
        "POST",
        &url,
        "admin-tok",
        Some(json!({ "username": "eve", "password": "eve-pass-1" })),
    );
    let r: Value = serde_json::from_str(&b).unwrap();
    assert!(r["verdict"].as_str().unwrap().starts_with("refused"), "{r}");
    assert_eq!(users(&s.base).len(), before);
    // Administrators only.
    let (st, _, _) = call(
        "POST",
        &url,
        "viewer-tok",
        Some(json!({ "username": "carol", "password": "carol-pass-1" })),
    );
    assert_eq!(st, 403);
    assert!(audit(&s.base).contains("ldap_test"));
}
