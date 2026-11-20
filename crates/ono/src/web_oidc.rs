//! Single sign-on endpoints: `/api/v1/auth/oidc/start` and the callback.

use crate::{
    auth,
    oidc::{self, BINDING_COOKIE},
    web::{App, Shared},
};
use axum::{
    extract::{ConnectInfo, RawQuery, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use std::net::SocketAddr;

const START_PATH: &str = "/api/v1/auth/oidc/start";

fn oidc_config(app: &App) -> Option<crate::config::Oidc> {
    app.config
        .read()
        .ok()
        .map(|c| c.oidc.clone())
        .filter(|o| o.enabled)
}

fn redirect(to: &str, cookies: &[String]) -> Response {
    let mut r = StatusCode::SEE_OTHER.into_response();
    if let Ok(v) = HeaderValue::from_str(to) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    for c in cookies {
        if let Ok(v) = HeaderValue::from_str(c) {
            r.headers_mut().append(header::SET_COOKIE, v);
        }
    }
    r
}

/// Cookies for sign-on carry Secure when the callback is HTTPS (directly or
/// through an HTTPS reverse proxy).
fn secure(app: &App, cfg: &crate::config::Oidc) -> bool {
    app.config.read().map(|c| c.server.tls).unwrap_or(false)
        || cfg.redirect_url.starts_with("https://")
}

fn binding_cookie(value: &str, max_age: u64, secure: bool) -> String {
    format!(
        "{BINDING_COOKIE}={value}; HttpOnly; SameSite=Lax; Path=/api/v1/auth/oidc; Max-Age={max_age}{}",
        if secure { "; Secure" } else { "" }
    )
}

/// "scheme://host[:port]" of the configured callback.
fn callback_origin(redirect_url: &str) -> Option<(String, String)> {
    let (scheme, host, port) = oidc::origin(redirect_url)?;
    let default = if scheme == "https" { 443 } else { 80 };
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    let authority = if port == default {
        host
    } else {
        format!("{host}:{port}")
    };
    Some((format!("{scheme}://{authority}"), authority))
}

fn failed(code: &str) -> Response {
    redirect(&format!("/?sso={code}#/overview"), &[])
}

/// Begin a sign-in: redirect the browser to the identity provider.
pub async fn start(
    State(app): State<Shared>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let Some(cfg) = oidc_config(&app) else {
        return failed("off");
    };
    // The browser-binding cookie must be set on the host the provider will
    // send the browser back to. If the dashboard was opened under another
    // name, move there first (once; a proxy rewriting Host must not loop).
    if let Some((origin, authority)) = callback_origin(&cfg.redirect_url) {
        let here = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let hopped = q
            .as_deref()
            .and_then(|q| oidc::query_param(q, "hop"))
            .is_some();
        if here != authority && !hopped {
            return redirect(&format!("{origin}{START_PATH}?hop=1"), &[]);
        }
    }
    let a = app.clone();
    let c = cfg.clone();
    let begun = tokio::task::spawn_blocking(move || a.oidc.begin(&c)).await;
    match begun {
        Ok(Ok(b)) => redirect(
            &b.url,
            &[binding_cookie(&b.binding, 300, secure(&app, &cfg))],
        ),
        Ok(Err(f)) => {
            crate::log::warn(format!("single sign-on: {}", f.detail));
            app.store.audit("sso", "sso_failed", &f.detail, None);
            failed(f.code)
        }
        Err(e) => {
            crate::log::warn(format!("single sign-on: {e}"));
            failed("internal")
        }
    }
}

/// The provider sends the browser here with `code` and `state`.
pub async fn callback(
    State(app): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let ip = peer.ip().to_string();
    let Some(cfg) = oidc_config(&app) else {
        return failed("off");
    };
    let sec = secure(&app, &cfg);
    let clear = binding_cookie("", 0, sec);
    let q = q.unwrap_or_default();
    let param = |k| oidc::query_param(&q, k).unwrap_or_default();
    let deny = |code: &'static str, actor: &str, detail: String| {
        crate::log::warn(format!("single sign-on refused ({code}): {detail}"));
        app.store.audit(actor, "sso_failed", &detail, Some(&ip));
        redirect(
            &format!("/?sso={code}#/overview"),
            std::slice::from_ref(&clear),
        )
    };
    let error = param("error");
    if !error.is_empty() {
        let text: String = format!("{error} {}", param("error_description"))
            .chars()
            .filter(|c| c.is_ascii_graphic() || *c == ' ')
            .take(200)
            .collect();
        return deny("denied", "sso", format!("provider: {text}"));
    }
    let binding = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|c| auth::cookie(c, BINDING_COOKIE))
        .map(str::to_string);
    let (a, c, state, code) = (app.clone(), cfg.clone(), param("state"), param("code"));
    let finished =
        tokio::task::spawn_blocking(move || a.oidc.finish(&c, &state, &code, binding.as_deref()))
            .await;
    let identity = match finished {
        Ok(Ok(i)) => i,
        Ok(Err(f)) => return deny(f.code, "sso", f.detail),
        Err(e) => return deny("internal", "sso", e.to_string()),
    };
    let who = identity
        .names
        .first()
        .cloned()
        .unwrap_or_else(|| identity.subject.clone());
    let role = oidc::role_for(&identity.groups, &cfg);
    let sites = auth::sites_from_groups(&cfg.site_groups, &cfg.all_sites_groups, |g| {
        identity.groups.iter().any(|x| x == g)
    });
    let groups = identity.groups.join(", ");
    let (a, iss, create, w) = (
        app.clone(),
        cfg.issuer.clone(),
        cfg.create_users,
        who.clone(),
    );
    let id = identity.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        crate::web_auth::bind_identity(
            &a.store,
            crate::web_auth::Vouched {
                issuer: &iss,
                subject: &id.subject,
                names: &id.names,
                who: &w,
                role,
                sites,
                create,
                how: "single sign-on",
            },
        )
    })
    .await;
    let (user, detail) = match outcome {
        Ok(Ok(v)) => v,
        Ok(Err(r)) if r.code == "nogroup" => {
            return deny(
                "nogroup",
                &who,
                format!("{} (token groups: {groups})", r.detail),
            );
        }
        Ok(Err(r)) => return deny(r.code, &who, r.detail),
        Err(e) => return deny("internal", &who, e.to_string()),
    };
    let token = match auth::random_token("") {
        Ok(t) => t,
        Err(e) => return deny("internal", &who, e),
    };
    let (a, hash, ttl, uid) = (
        app.clone(),
        auth::sha256_hex(&token),
        cfg.session_ms(),
        user.id,
    );
    match tokio::task::spawn_blocking(move || a.store.create_session(&hash, uid, ttl)).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return deny("internal", &who, e.to_string()),
        Err(e) => return deny("internal", &who, e.to_string()),
    }
    app.store.audit(&user.username, "login", &detail, Some(&ip));
    redirect(
        "/#/overview",
        &[clear, auth::session_cookie_for(&token, sec, ttl)],
    )
}

#[cfg(test)]
mod tests {
    use crate::oidc::query_param;
    use crate::oidc::tests::{Fake, Signer, claims, start_idp};
    use serde_json::{Value, json};
    use std::sync::{Arc, Mutex, RwLock, atomic::AtomicBool};

    struct Server {
        base: String,
        app: crate::web::Shared,
        _dir: tempfile::TempDir,
    }

    /// The real router on loopback with sign-on pointed at `issuer`.
    fn serve(issuer: &str, admin: &[&str], viewer: &[&str], create: bool) -> Server {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(
            ono_store::Store::open(dir.path().join("t.db"), ono_store::StoreConfig::default())
                .unwrap(),
        );
        // A local administrator, so the server is not in open mode.
        store.create_user("admin", "!", "admin").unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let mut cfg = crate::config::Config::default();
        cfg.discovery.enabled = false;
        cfg.oidc = crate::config::Oidc {
            enabled: true,
            issuer: issuer.into(),
            client_id: "ono-client".into(),
            client_secret: "s3cret/value".into(),
            redirect_url: format!("{base}{}", crate::oidc::CALLBACK_PATH),
            admin_groups: admin.iter().map(|s| s.to_string()).collect(),
            viewer_groups: viewer.iter().map(|s| s.to_string()).collect(),
            create_users: create,
            ..Default::default()
        };
        cfg.validate().unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let config = Arc::new(RwLock::new(cfg.clone()));
        let app = Arc::new(crate::web::App {
            discovery: crate::discovery::Engine::spawn(config.clone(), store.clone(), shutdown),
            config,
            config_path: dir.path().join("ono.toml"),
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
            known_hosts: std::path::PathBuf::from("backup_known_hosts"),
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

    fn agent() -> ureq::Agent {
        ureq::Agent::config_builder()
            .max_redirects(0)
            .http_status_as_error(false)
            .build()
            .into()
    }

    /// (status, Location, Set-Cookie values)
    fn get(url: &str, cookie: Option<&str>, host: Option<&str>) -> (u16, String, Vec<String>) {
        let mut r = agent().get(url);
        if let Some(c) = cookie {
            r = r.header("Cookie", c);
        }
        if let Some(h) = host {
            r = r.header("Host", h);
        }
        let res = r.call().unwrap();
        let loc = res
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let cookies = res
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_string))
            .collect();
        (res.status().as_u16(), loc, cookies)
    }

    fn cookie_value(cookies: &[String], name: &str) -> Option<String> {
        cookies.iter().find_map(|c| {
            let first = c.split(';').next()?;
            let (k, v) = first.split_once('=')?;
            (k == name && !v.is_empty()).then(|| v.to_string())
        })
    }

    /// Run a whole sign-in for a token with `groups`; returns the callback's
    /// (Location, Set-Cookie values).
    fn sign_in(
        s: &Server,
        idp: &Fake,
        key: &Signer,
        issuer: &str,
        groups: Value,
        sub: &str,
    ) -> (String, Vec<String>) {
        let (status, loc, cookies) = get(&format!("{}/api/v1/auth/oidc/start", s.base), None, None);
        assert_eq!(status, 303);
        assert!(loc.contains("/application/o/authorize/"), "{loc}");
        let binding = cookie_value(&cookies, "ono_oidc").expect("binding cookie");
        assert!(cookies[0].contains("HttpOnly") && cookies[0].contains("SameSite=Lax"));
        let q = loc.split_once('?').unwrap().1;
        let (state, nonce) = (
            query_param(q, "state").unwrap(),
            query_param(q, "nonce").unwrap(),
        );
        let mut c = claims(issuer, &nonce);
        c["groups"] = groups;
        c["sub"] = json!(sub);
        idp.lock().unwrap().codes.insert(
            format!("code-{state}"),
            (query_param(q, "code_challenge").unwrap(), key.sign(&c)),
        );
        let (status, loc, cookies) = get(
            &format!(
                "{}/api/v1/auth/oidc/callback?code=code-{state}&state={state}",
                s.base
            ),
            Some(&format!("ono_oidc={binding}")),
            None,
        );
        assert_eq!(status, 303);
        (loc, cookies)
    }

    fn me(s: &Server, session: &str) -> (u16, Value) {
        let mut res = agent()
            .get(&format!("{}/api/v1/auth/me", s.base))
            .header("Cookie", &format!("ono_session={session}"))
            .call()
            .unwrap();
        let status = res.status().as_u16();
        let body = res.body_mut().read_to_string().unwrap();
        (status, serde_json::from_str(&body).unwrap_or(Value::Null))
    }

    #[test]
    fn sign_on_through_the_router() {
        let (issuer, idp) = start_idp();
        let key = Signer::new("ec-1");
        idp.lock().unwrap().jwks = json!({ "keys": [key.jwk()] });
        let s = serve(&issuer, &["ono-admins"], &["ono-viewers"], true);

        // Viewer group: signed in as a viewer with a new account.
        let (loc, cookies) = sign_in(&s, &idp, &key, &issuer, json!(["ono-viewers"]), "u-1");
        assert_eq!(loc, "/#/overview");
        let session = cookie_value(&cookies, "ono_session").expect("session cookie");
        assert!(
            cookies
                .iter()
                .any(|c| c.starts_with("ono_oidc=;") && c.contains("Max-Age=0"))
        );
        let session_cookie = cookies
            .iter()
            .find(|c| c.starts_with("ono_session="))
            .unwrap();
        assert!(
            session_cookie.contains("SameSite=Strict") && session_cookie.contains("Max-Age=28800")
        );
        let (status, who) = me(&s, &session);
        assert_eq!(status, 200);
        assert_eq!(
            (who["user"].as_str(), who["role"].as_str()),
            (Some("nick"), Some("viewer"))
        );
        // Viewers still cannot read secrets.
        let res = agent()
            .get(&format!("{}/api/v1/config", s.base))
            .header("Cookie", &format!("ono_session={session}"))
            .call()
            .unwrap();
        assert_eq!(res.status().as_u16(), 403);

        // Added to the admin group: same account, now an administrator,
        // and the earlier session follows the new role.
        let (_, cookies) = sign_in(&s, &idp, &key, &issuer, json!(["ono-admins"]), "u-1");
        let admin_session = cookie_value(&cookies, "ono_session").unwrap();
        assert_eq!(me(&s, &admin_session).1["role"], "admin");
        assert_eq!(me(&s, &session).1["role"], "admin");

        // Sign-on settings apply without a restart, but the secret file can
        // only be changed in the config file.
        let mut res = agent()
            .get(&format!("{}/api/v1/config", s.base))
            .header("Cookie", &format!("ono_session={admin_session}"))
            .call()
            .unwrap();
        let mut config: Value =
            serde_json::from_str(&res.body_mut().read_to_string().unwrap()).unwrap();
        let mut config = config["config"].take();
        assert_ne!(config["oidc"]["client_secret"], "s3cret/value");
        let put = |c: &Value| {
            let mut res = agent()
                .put(&format!("{}/api/v1/config", s.base))
                .header("Cookie", &format!("ono_session={admin_session}"))
                .header("Content-Type", "application/json")
                .send(c.to_string())
                .unwrap();
            let status = res.status().as_u16();
            let body = res.body_mut().read_to_string().unwrap();
            (status, body)
        };
        let mut sneaky = config.clone();
        sneaky["oidc"]["client_secret_file"] = json!("/etc/ono/tls.key");
        let (status, body) = put(&sneaky);
        assert_eq!(status, 403, "{body}");
        config["oidc"]["viewer_groups"] = json!(["ono-viewers", "ono-readers"]);
        let (status, body) = put(&config);
        assert_eq!(status, 200, "{body}");
        assert!(body.contains(r#""restart_required":[]"#), "{body}");
        let live = s.app.config.read().unwrap().oidc.clone();
        assert_eq!(live.viewer_groups.len(), 2);
        assert_eq!(live.client_secret, "s3cret/value");
        let users = s.app.store.users().unwrap();
        assert_eq!(users.len(), 2, "{users:?}");

        // In no listed group: refused, no session, audited.
        let (loc, cookies) = sign_in(&s, &idp, &key, &issuer, json!(["family"]), "u-2");
        assert_eq!(loc, "/?sso=nogroup#/overview");
        assert!(cookie_value(&cookies, "ono_session").is_none());
        let audit = s.app.store.audit_log(50).unwrap();
        assert!(audit.iter().any(
            |a| a.action == "sso_failed" && a.detail.contains("none of the configured groups")
        ));
        assert!(
            audit
                .iter()
                .any(|a| a.action == "login" && a.detail.contains("account created"))
        );
        assert!(
            audit
                .iter()
                .any(|a| a.action == "login" && a.detail.contains("role changed from viewer"))
        );

        // Disabled in ONO: refused even though the provider says yes, and
        // its sessions are gone.
        let id = users.iter().find(|u| u.username == "nick").unwrap().id;
        s.app.store.update_user(id, None, Some(true), None).unwrap();
        let (loc, _) = sign_in(&s, &idp, &key, &issuer, json!(["ono-admins"]), "u-1");
        assert_eq!(loc, "/?sso=disabled#/overview");
        assert_eq!(me(&s, &admin_session).0, 401);

        // Callback without the browser's binding cookie.
        let (_, loc, _) = get(&format!("{}/api/v1/auth/oidc/start", s.base), None, None);
        let q = loc.split_once('?').unwrap().1.to_string();
        let state = query_param(&q, "state").unwrap();
        let (_, loc, _) = get(
            &format!("{}/api/v1/auth/oidc/callback?code=c&state={state}", s.base),
            None,
            None,
        );
        assert_eq!(loc, "/?sso=browser#/overview");
        // The provider reported an error (e.g. its policy refused the user).
        let (_, loc, _) = get(
            &format!(
                "{}/api/v1/auth/oidc/callback?error=access_denied&state=x",
                s.base
            ),
            None,
            None,
        );
        assert_eq!(loc, "/?sso=denied#/overview");
    }

    #[test]
    fn site_groups_limit_single_sign_on_accounts() {
        let (issuer, idp) = start_idp();
        let key = Signer::new("ec-5");
        idp.lock().unwrap().jwks = json!({ "keys": [key.jwk()] });
        let s = serve(&issuer, &["ono-admins"], &["ono-viewers"], true);
        {
            let mut c = s.app.config.write().unwrap();
            c.oidc
                .site_groups
                .insert("paris-staff".into(), vec!["Paris".into()]);
            c.oidc.all_sites_groups = vec!["hq".into()];
            c.validate().unwrap();
        }
        let (loc, cookies) = sign_in(
            &s,
            &idp,
            &key,
            &issuer,
            json!(["ono-admins", "paris-staff"]),
            "u-7",
        );
        assert_eq!(loc, "/#/overview");
        let session = cookie_value(&cookies, "ono_session").unwrap();
        assert_eq!(me(&s, &session).1["sites"], json!(["Paris"]));
        // In no site group: refused, and no account is made.
        let (loc, _) = sign_in(&s, &idp, &key, &issuer, json!(["ono-viewers"]), "u-8");
        assert_eq!(loc, "/?sso=nosite#/overview");
        assert!(s.app.store.sso_issuers().unwrap().len() == 1);
        // The all-sites group lifts the limit at the next sign-in.
        let (_, cookies) = sign_in(&s, &idp, &key, &issuer, json!(["ono-admins", "hq"]), "u-7");
        let session = cookie_value(&cookies, "ono_session").unwrap();
        assert_eq!(me(&s, &session).1["sites"], Value::Null);
    }

    #[test]
    fn start_moves_to_the_callback_host_once() {
        let (issuer, idp) = start_idp();
        let key = Signer::new("ec-9");
        idp.lock().unwrap().jwks = json!({ "keys": [key.jwk()] });
        let s = serve(&issuer, &["ono-admins"], &[], false);
        let port = s.base.rsplit(':').next().unwrap().to_string();
        let (status, loc, cookies) = get(
            &format!("{}/api/v1/auth/oidc/start", s.base),
            None,
            Some(&format!("localhost:{port}")),
        );
        assert_eq!(status, 303);
        assert_eq!(loc, format!("{}/api/v1/auth/oidc/start?hop=1", s.base));
        assert!(cookies.is_empty());
        // After one hop it proceeds even if the Host still differs.
        let (_, loc, _) = get(
            &format!("{}/api/v1/auth/oidc/start?hop=1", s.base),
            None,
            Some(&format!("localhost:{port}")),
        );
        assert!(loc.contains("/application/o/authorize/"), "{loc}");
        // Status advertises the button.
        let mut res = agent()
            .get(&format!("{}/api/v1/auth/status", s.base))
            .call()
            .unwrap();
        let st: Value = serde_json::from_str(&res.body_mut().read_to_string().unwrap()).unwrap();
        assert_eq!(st["sso"]["label"], "Sign in with single sign-on");
        assert_eq!(st["authenticated"], false);
        // create_users off: a provider user with no account is refused.
        let (loc, _) = sign_in(&s, &idp, &key, &issuer, json!(["ono-admins"]), "u-9");
        assert_eq!(loc, "/?sso=noaccount#/overview");
    }
}
