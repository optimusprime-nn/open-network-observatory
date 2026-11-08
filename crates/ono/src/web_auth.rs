//! Account endpoints and request authentication.

use crate::{
    auth::{self, Principal, Role},
    web::{ApiError, App},
};
use axum::{
    Extension, Json,
    extract::{ConnectInfo, Path, Query, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{net::SocketAddr, sync::Arc};

type Shared = Arc<App>;
type ApiResult = Result<Json<Value>, ApiError>;

fn err(status: StatusCode, msg: impl Into<String>) -> ApiError {
    ApiError(status, msg.into())
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

fn session_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|c| auth::cookie(c, auth::SESSION_COOKIE))
        .map(str::to_string)
}

fn principal_of(u: ono_store::UserRow, via: &'static str) -> Principal {
    Principal {
        user_id: Some(u.id),
        role: Role::parse(&u.role).unwrap_or(Role::Viewer),
        name: u.username,
        via,
        sites: u.sites,
    }
}

/// Identify the caller. `Ok(None)` = anonymous and not allowed.
pub fn resolve(app: &App, headers: &HeaderMap) -> Result<Option<Principal>, String> {
    let config_token = app
        .config
        .read()
        .map(|c| c.server.token.clone())
        .unwrap_or_default();
    if let Some(given) = bearer(headers) {
        if !config_token.is_empty()
            && crate::web::constant_time_eq(given.as_bytes(), config_token.as_bytes())
        {
            return Ok(Some(Principal {
                user_id: None,
                name: "config-token".into(),
                role: Role::Admin,
                via: "config-token",
                sites: None,
            }));
        }
        if let Some(u) = app
            .store
            .token_user(&auth::sha256_hex(given))
            .map_err(|e| e.to_string())?
        {
            return Ok(Some(principal_of(u, "api-token")));
        }
        return Ok(None);
    }
    if let Some(t) = session_token(headers)
        && let Some(u) = app
            .store
            .session_user(&auth::sha256_hex(&t))
            .map_err(|e| e.to_string())?
    {
        return Ok(Some(principal_of(u, "session")));
    }
    // No accounts and no token: the original open-on-loopback behaviour
    // (Host/Origin checks still apply).
    if config_token.is_empty() && app.store.user_count().map_err(|e| e.to_string())? == 0 {
        return Ok(Some(Principal {
            user_id: None,
            name: "local".into(),
            role: Role::Admin,
            via: "open",
            sites: None,
        }));
    }
    Ok(None)
}

/// Requests a viewer may make besides reads.
fn viewer_may_write(path: &str) -> bool {
    path.ends_with("/auth/logout")
        || path.ends_with("/auth/password")
        || path.contains("/auth/tokens")
}

/// Reads that need the admin role (secrets and accounts).
fn admin_only_read(path: &str) -> bool {
    path.ends_with("/config")
        || path.contains("/users")
        || path.ends_with("/audit")
        || path.ends_with("/backup")
        // Device configurations hold password hashes and keys.
        || path.contains("/config-backups/versions/")
}

pub async fn authenticate(State(app): State<Shared>, mut req: Request, next: Next) -> Response {
    let a = app.clone();
    let headers = req.headers().clone();
    let who = match tokio::task::spawn_blocking(move || resolve(&a, &headers)).await {
        Ok(Ok(w)) => w,
        Ok(Err(e)) => return err(StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    let Some(p) = who else {
        return err(StatusCode::UNAUTHORIZED, "sign in required").into_response();
    };
    let path = req.uri().path().to_string();
    let read = matches!(*req.method(), Method::GET | Method::HEAD);
    if p.role == Role::Viewer
        && ((!read && !viewer_may_write(&path)) || (read && admin_only_read(&path)))
    {
        return err(StatusCode::FORBIDDEN, "this needs an administrator").into_response();
    }
    // Site-limited accounts: only the routes that narrow their answer to
    // the user's sites (default deny).
    if p.sites.is_some() && !crate::scope::allowed(req.method(), &path) {
        return err(
            StatusCode::FORBIDDEN,
            "not available to accounts limited to some sites",
        )
        .into_response();
    }
    req.extensions_mut().insert(p);
    next.run(req).await
}

fn secure(app: &App) -> bool {
    app.config.read().map(|c| c.server.tls).unwrap_or(false)
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, ApiError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(|e| err(StatusCode::BAD_REQUEST, e))
}

fn s<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

pub async fn status(State(app): State<Shared>, headers: HeaderMap) -> ApiResult {
    let a = app.clone();
    let (users, who) =
        blocking(move || Ok((a.store.user_count().map_err(s)?, resolve(&a, &headers)?))).await?;
    let directory = app.config.read().map(|c| c.ldap.enabled).unwrap_or(false);
    let windows = app
        .config
        .read()
        .ok()
        .filter(|c| c.kerberos.enabled)
        .map(|c| json!({ "label": c.kerberos.button_label }));
    let (token, sso) = app
        .config
        .read()
        .map(|c| {
            (
                !c.server.token.is_empty(),
                c.oidc
                    .enabled
                    .then(|| json!({ "label": c.oidc.button_label })),
            )
        })
        .unwrap_or((false, None));
    Ok(Json(json!({
        "sso": sso,
        "directory": directory,
        "windows": windows,
        "accounts": users > 0,
        "config_token": token,
        "authenticated": who.is_some(),
        "user": who.as_ref().map(|p| &p.name),
        "role": who.as_ref().map(|p| p.role),
        "via": who.as_ref().map(|p| p.via),
    })))
}

#[derive(Deserialize)]
pub struct Login {
    username: String,
    password: String,
}

fn with_cookie(body: Value, cookie: String) -> Response {
    let mut r = Json(body).into_response();
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        r.headers_mut().insert(header::SET_COOKIE, v);
    }
    r
}

async fn start_session(app: &Shared, user_id: i64) -> Result<String, ApiError> {
    let token = auth::random_token("").map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let a = app.clone();
    let hash = auth::sha256_hex(&token);
    blocking(move || {
        a.store
            .create_session(&hash, user_id, auth::SESSION_TTL_MS)
            .map_err(s)
    })
    .await?;
    Ok(token)
}

pub async fn login(
    State(app): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(b): Json<Login>,
) -> Result<Response, ApiError> {
    let ip_key = format!("ip:{}", peer.ip());
    let user_key = format!("user:{}", b.username.to_ascii_lowercase());
    if app.limiter.blocked(&ip_key) || app.limiter.blocked(&user_key) {
        return Err(err(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed sign-ins; try again in a few minutes",
        ));
    }
    let directory = app
        .config
        .read()
        .ok()
        .map(|c| c.ldap.clone())
        .filter(|l| l.enabled);
    let a = app.clone();
    let name = b.username.clone();
    let password = b.password.clone();
    let use_directory = directory.is_some();
    let local = blocking(move || {
        let u = a.store.user_by_name(&name).map_err(s)?;
        // A local account with a password answers for its own name; every
        // other name goes to the directory when one is configured.
        let has_password = u
            .as_ref()
            .is_some_and(|u| u.password_hash != ono_store::SSO_PASSWORD_HASH);
        if !has_password && use_directory {
            return Ok(None);
        }
        let ok = match &u {
            Some(u) => auth::verify_password(&password, &u.password_hash) && !u.disabled,
            None => {
                let _ = auth::verify_password(&password, auth::dummy_hash());
                false
            }
        };
        Ok(Some(u.filter(|_| ok)))
    })
    .await?;
    let user = match (local, directory) {
        (Some(u), _) => u,
        (None, Some(cfg)) => {
            return directory_login(
                &app,
                peer,
                &b.username,
                &b.password,
                cfg,
                &ip_key,
                &user_key,
            )
            .await;
        }
        (None, None) => None,
    };
    let Some(user) = user else {
        app.limiter.fail(&ip_key);
        app.limiter.fail(&user_key);
        app.store.audit(
            &b.username,
            "login_failed",
            "",
            Some(&peer.ip().to_string()),
        );
        return Err(err(StatusCode::UNAUTHORIZED, "wrong user name or password"));
    };
    app.limiter.clear(&user_key);
    let token = start_session(&app, user.id).await?;
    let _ = app.store.record_login(user.id);
    app.store
        .audit(&user.username, "login", "", Some(&peer.ip().to_string()));
    Ok(with_cookie(
        json!({ "ok": true, "user": user.username, "role": user.role }),
        auth::session_cookie(&token, secure(&app)),
    ))
}

/// Why an identity from a directory or provider was not let in.
pub struct Refusal {
    /// Short code for the sign-in page ("nogroup", "disabled", ...).
    pub code: &'static str,
    /// What the user is told.
    pub message: String,
    /// What the audit log gets.
    pub detail: String,
}

fn refuse(code: &'static str, message: impl Into<String>, detail: String) -> Refusal {
    Refusal {
        code,
        message: message.into(),
        detail,
    }
}

/// An identity a directory or provider vouched for.
pub struct Vouched<'a> {
    /// "ldap", or the provider's issuer.
    pub issuer: &'a str,
    pub subject: &'a str,
    pub names: &'a [String],
    pub who: &'a str,
    pub role: Option<Role>,
    pub sites: auth::SiteDecision,
    pub create: bool,
    /// "directory sign-in" / "single sign-on".
    pub how: &'a str,
}

/// Find or create the account bound to an identity, set its role and
/// sites from the groups, and say what changed (for the audit log).
pub fn bind_identity(
    store: &ono_store::Store,
    v: Vouched,
) -> Result<(ono_store::UserRow, String), Refusal> {
    let Some(role) = v.role else {
        return Err(refuse(
            "nogroup",
            "your account is in none of the groups allowed to sign in to ONO",
            format!("{} is in none of the configured groups", v.who),
        ));
    };
    if v.sites == auth::SiteDecision::Refused {
        return Err(refuse(
            "nosite",
            "your account is in none of the groups that give access to a site",
            format!("{} is in none of the configured site groups", v.who),
        ));
    }
    let internal = |e: String| refuse("internal", "sign-in failed; see the ONO log", e);
    let outcome = store
        .sso_sign_in(v.issuer, v.subject, v.names, role.as_str(), v.create)
        .map_err(|e| internal(e.to_string()))?;
    let (user, created, previous) = match outcome {
        ono_store::SsoOutcome::SignedIn {
            user,
            created,
            previous_role,
        } => (user, created, previous_role),
        ono_store::SsoOutcome::Disabled(name) => {
            return Err(refuse(
                "disabled",
                "this account is disabled in ONO",
                format!("account {name} is disabled"),
            ));
        }
        ono_store::SsoOutcome::NotProvisioned => {
            return Err(refuse(
                "noaccount",
                "you have no ONO account yet, and new accounts are not created automatically",
                format!("{} has no ONO account and create_users is off", v.who),
            ));
        }
    };
    let mut detail = format!("{} as {}", v.how, user.role);
    if created {
        detail.push_str("; account created");
    }
    if let Some(p) = previous {
        detail.push_str(&format!("; role changed from {p}"));
    }
    let want = match &v.sites {
        auth::SiteDecision::All => Some(None),
        auth::SiteDecision::Only(list) => Some(Some(list.clone())),
        _ => None,
    };
    let mut user = user;
    if let Some(want) = want {
        let same = match (&want, &user.sites) {
            (None, None) => true,
            (Some(a), Some(b)) => {
                a.len() == b.len()
                    && a.iter()
                        .all(|x| b.iter().any(|y| y.eq_ignore_ascii_case(x)))
            }
            _ => false,
        };
        if !same {
            store
                .set_user_sites(user.id, want.as_deref())
                .map_err(|e| internal(e.to_string()))?;
            detail.push_str(&match &want {
                None => "; sites: all".to_string(),
                Some(l) => format!("; sites: {}", l.join(", ")),
            });
            user.sites = want;
        }
    }
    Ok((user, detail))
}

/// Sign in with a directory account.
async fn directory_login(
    app: &Shared,
    peer: SocketAddr,
    username: &str,
    password: &str,
    cfg: crate::config::Ldap,
    ip_key: &str,
    user_key: &str,
) -> Result<Response, ApiError> {
    let ip = peer.ip().to_string();
    let mut trace = Vec::new();
    let identity = match crate::ldap::authenticate(&cfg, username, password, &mut trace).await {
        Ok(i) => i,
        Err(crate::ldap::Failure::Credentials(d)) => {
            app.limiter.fail(ip_key);
            app.limiter.fail(user_key);
            app.store.audit(
                username,
                "login_failed",
                &format!("directory: {d}"),
                Some(&ip),
            );
            return Err(err(StatusCode::UNAUTHORIZED, "wrong user name or password"));
        }
        Err(crate::ldap::Failure::Directory(d)) => {
            app.limiter.fail(ip_key);
            crate::log::warn(format!("directory sign-in unavailable: {d}"));
            app.store.audit(
                username,
                "login_failed",
                &format!("directory unavailable: {d}"),
                Some(&ip),
            );
            return Err(err(
                StatusCode::SERVICE_UNAVAILABLE,
                "the directory could not be reached; try again, or sign in with a local account",
            ));
        }
    };
    let role = crate::ldap::role_for(&identity.groups, &cfg);
    let sites = auth::sites_from_groups(&cfg.site_groups, &cfg.all_sites_groups, |g| {
        crate::ldap::in_any(&identity.groups, std::slice::from_ref(&g.to_string()))
    });
    let (a, who, create) = (app.clone(), username.to_string(), cfg.create_users);
    let bound = tokio::task::spawn_blocking(move || {
        bind_identity(
            &a.store,
            Vouched {
                issuer: "ldap",
                subject: &identity.subject,
                names: &identity.names,
                who: &format!("{who} ({})", identity.dn),
                role,
                sites,
                create,
                how: "directory sign-in",
            },
        )
    })
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let (user, detail) = match bound {
        Ok(v) => v,
        Err(r) => {
            app.store
                .audit(username, "login_failed", &r.detail, Some(&ip));
            let status = if r.code == "internal" {
                StatusCode::INTERNAL_SERVER_ERROR
            } else {
                StatusCode::FORBIDDEN
            };
            return Err(err(status, r.message));
        }
    };
    app.limiter.clear(user_key);
    let token = auth::random_token("").map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let (a, hash, ttl, uid) = (
        app.clone(),
        auth::sha256_hex(&token),
        cfg.session_ms(),
        user.id,
    );
    blocking(move || a.store.create_session(&hash, uid, ttl).map_err(s)).await?;
    app.store.audit(&user.username, "login", &detail, Some(&ip));
    Ok(with_cookie(
        json!({ "ok": true, "user": user.username, "role": user.role, "via": "directory" }),
        auth::session_cookie_for(&token, secure(app), ttl),
    ))
}

#[derive(Deserialize)]
pub struct DirectoryTest {
    username: String,
    password: String,
}

/// Try a directory sign-in with the saved settings, step by step, without
/// signing in or creating an account.
pub async fn directory_test(
    State(app): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(p): Extension<Principal>,
    Json(b): Json<DirectoryTest>,
) -> ApiResult {
    admin(&p)?;
    let cfg = app
        .config
        .read()
        .map(|c| c.ldap.clone())
        .unwrap_or_default();
    if !cfg.enabled {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "directory sign-in is off; turn it on and save first",
        ));
    }
    let ip_key = format!("ip:{}", peer.ip());
    if app.limiter.blocked(&ip_key) {
        return Err(err(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed sign-ins; try again in a few minutes",
        ));
    }
    let mut trace = Vec::new();
    let result = crate::ldap::authenticate(&cfg, &b.username, &b.password, &mut trace).await;
    app.store.audit(
        &p.name,
        "ldap_test",
        &format!(
            "{}: {}",
            b.username,
            if result.is_ok() {
                "accepted"
            } else {
                "refused"
            }
        ),
        Some(&peer.ip().to_string()),
    );
    Ok(Json(match result {
        Ok(i) => {
            let role = crate::ldap::role_for(&i.groups, &cfg);
            let sites = auth::sites_from_groups(&cfg.site_groups, &cfg.all_sites_groups, |g| {
                crate::ldap::in_any(&i.groups, std::slice::from_ref(&g.to_string()))
            });
            let (verdict, sites) = match (&role, &sites) {
                (None, _) => (
                    "refused: in none of the admin or viewer groups",
                    json!(null),
                ),
                (_, auth::SiteDecision::Refused) => {
                    ("refused: in none of the site groups", json!(null))
                }
                (_, auth::SiteDecision::Only(l)) => ("would sign in", json!(l)),
                (_, auth::SiteDecision::All) => ("would sign in", json!("all")),
                (_, auth::SiteDecision::Unchanged) => ("would sign in", json!("unchanged")),
            };
            json!({
                "ok": true, "steps": trace, "dn": i.dn, "subject": i.subject,
                "groups": i.groups, "role": role, "sites": sites, "verdict": verdict,
            })
        }
        Err(e) => {
            if matches!(e, crate::ldap::Failure::Credentials(_)) {
                app.limiter.fail(&ip_key);
            }
            json!({
                "ok": false, "steps": trace,
                "kind": if matches!(e, crate::ldap::Failure::Credentials(_)) { "credentials" } else { "directory" },
                "error": e.to_string(),
            })
        }
    }))
}

/// First account. Allowed only while none exists, from this machine or with
/// the config token.
pub async fn setup(
    State(app): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(b): Json<Login>,
) -> Result<Response, ApiError> {
    let config_token = app
        .config
        .read()
        .map(|c| c.server.token.clone())
        .unwrap_or_default();
    let token_ok = bearer(&headers).is_some_and(|t| {
        !config_token.is_empty()
            && crate::web::constant_time_eq(t.as_bytes(), config_token.as_bytes())
    });
    if !peer.ip().is_loopback() && !token_ok {
        return Err(err(
            StatusCode::FORBIDDEN,
            "create the first account from this machine, or send the config token",
        ));
    }
    auth::check_username(&b.username).map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    auth::check_password(&b.password).map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    let a = app.clone();
    let name = b.username.clone();
    let id = blocking(move || {
        if a.store.user_count().map_err(s)? > 0 {
            return Err("accounts already exist; sign in instead".into());
        }
        let hash = auth::hash_password(&b.password)?;
        a.store.create_user(&name, &hash, "admin").map_err(s)
    })
    .await?;
    let token = start_session(&app, id).await?;
    app.store.audit(
        &b.username,
        "setup",
        "first administrator created",
        Some(&peer.ip().to_string()),
    );
    Ok(with_cookie(
        json!({ "ok": true, "user": b.username, "role": "admin" }),
        auth::session_cookie(&token, secure(&app)),
    ))
}

pub async fn logout(State(app): State<Shared>, headers: HeaderMap) -> Response {
    if let Some(t) = session_token(&headers) {
        let _ = app.store.delete_session(&auth::sha256_hex(&t));
    }
    with_cookie(json!({ "ok": true }), auth::clear_cookie(secure(&app)))
}

pub async fn me(Extension(p): Extension<Principal>) -> Json<Value> {
    Json(json!({ "user": p.name, "role": p.role, "via": p.via, "id": p.user_id, "sites": p.sites }))
}

#[derive(Deserialize)]
pub struct PasswordChange {
    current: String,
    new: String,
}

pub async fn change_password(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    Json(b): Json<PasswordChange>,
) -> ApiResult {
    let id = p.user_id.ok_or_else(|| {
        err(
            StatusCode::BAD_REQUEST,
            "this login has no account password",
        )
    })?;
    auth::check_password(&b.new).map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    let a = app.clone();
    blocking(move || {
        let u = a.store.user_by_id(id).map_err(s)?.ok_or("no such user")?;
        if !auth::verify_password(&b.current, &u.password_hash) {
            return Err("the current password is wrong".into());
        }
        a.store
            .update_user(id, None, None, Some(&auth::hash_password(&b.new)?))
            .map_err(s)?;
        Ok(())
    })
    .await?;
    app.store.audit(&p.name, "password_changed", "", None);
    Ok(Json(
        json!({ "ok": true, "signed_out": "all sessions ended; sign in again" }),
    ))
}

/// An administrator of everything (not limited to some sites).
fn admin(p: &Principal) -> Result<(), ApiError> {
    if p.role == Role::Admin && p.sites.is_none() {
        Ok(())
    } else {
        Err(err(StatusCode::FORBIDDEN, "this needs an administrator"))
    }
}

pub async fn list_users(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
) -> ApiResult {
    admin(&p)?;
    let a = app.clone();
    let (users, sso) = blocking(move || {
        Ok((
            a.store.users().map_err(s)?,
            a.store.sso_issuers().map_err(s)?,
        ))
    })
    .await?;
    let list: Vec<Value> = users
        .into_iter()
        .map(|u| {
            let mut v = json!(u);
            let issuer = sso.get(&u.id);
            v["sso"] = json!(issuer.is_some());
            v["directory"] = json!(issuer.is_some_and(|i| i == "ldap"));
            v["windows"] = json!(issuer.is_some_and(|i| i == "windows"));
            v
        })
        .collect();
    Ok(Json(json!(list)))
}

#[derive(Deserialize)]
pub struct NewUser {
    username: String,
    password: String,
    role: String,
    /// Limit the user to these sites; absent or null = every site.
    #[serde(default)]
    sites: Option<Vec<String>>,
}

/// Distinguish an absent field from an explicit `null`.
mod double_option {
    use serde::{Deserialize, Deserializer};
    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<Option<Vec<String>>>, D::Error> {
        Ok(Some(Option::deserialize(d)?))
    }
}

pub async fn create_user(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    Json(b): Json<NewUser>,
) -> ApiResult {
    admin(&p)?;
    auth::check_username(&b.username).map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    auth::check_password(&b.password).map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    let role = Role::parse(&b.role)
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "role must be admin or viewer"))?;
    let a = app.clone();
    let name = b.username.clone();
    let sites = b.sites.clone();
    let id = blocking(move || {
        if a.store.user_by_name(&name).map_err(s)?.is_some() {
            return Err(format!("user {name} already exists"));
        }
        if let Some(list) = &sites {
            // Validate before creating, so a bad list creates nothing.
            for site in list {
                ono_store::check_site(site)?;
            }
            if list.is_empty() {
                return Err("a site-limited user needs at least one site".into());
            }
        }
        let id = a
            .store
            .create_user(&name, &auth::hash_password(&b.password)?, role.as_str())
            .map_err(s)?;
        if sites.is_some() {
            a.store.set_user_sites(id, sites.as_deref()).map_err(s)?;
        }
        Ok(id)
    })
    .await?;
    app.store.audit(
        &p.name,
        "user_created",
        &format!(
            "{} ({}{})",
            b.username,
            role.as_str(),
            b.sites
                .as_ref()
                .map(|l| format!(", sites: {}", l.join(", ")))
                .unwrap_or_default()
        ),
        None,
    );
    Ok(Json(json!({ "id": id })))
}

#[derive(Deserialize)]
pub struct UserPatch {
    role: Option<String>,
    disabled: Option<bool>,
    password: Option<String>,
    /// A list limits the user to those sites; `null` removes the limit.
    #[serde(default, deserialize_with = "double_option::deserialize")]
    sites: Option<Option<Vec<String>>>,
}

pub async fn update_user(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    Path(id): Path<i64>,
    Json(b): Json<UserPatch>,
) -> ApiResult {
    admin(&p)?;
    if let Some(r) = &b.role {
        Role::parse(r)
            .ok_or_else(|| err(StatusCode::BAD_REQUEST, "role must be admin or viewer"))?;
    }
    if let Some(pw) = &b.password {
        auth::check_password(pw).map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    }
    let a = app.clone();
    let detail = format!(
        "role={:?} disabled={:?} password={}{}",
        b.role,
        b.disabled,
        b.password.is_some(),
        match &b.sites {
            None => String::new(),
            Some(None) => " sites=all".into(),
            Some(Some(l)) => format!(" sites={}", l.join(", ")),
        }
    );
    blocking(move || {
        let u = a.store.user_by_id(id).map_err(s)?.ok_or("no such user")?;
        let loses_admin = u.role == "admin"
            && !u.disabled
            && u.sites.is_none()
            && (b.role.as_deref() == Some("viewer")
                || b.disabled == Some(true)
                || matches!(b.sites, Some(Some(_))));
        if loses_admin && a.store.admin_count().map_err(s)? <= 1 {
            return Err("this is the last administrator".into());
        }
        let hash = b.password.as_deref().map(auth::hash_password).transpose()?;
        a.store
            .update_user(id, b.role.as_deref(), b.disabled, hash.as_deref())
            .map_err(s)?;
        if let Some(sites) = &b.sites {
            a.store.set_user_sites(id, sites.as_deref()).map_err(s)?;
        }
        Ok(())
    })
    .await?;
    app.store
        .audit(&p.name, "user_updated", &format!("#{id} {detail}"), None);
    Ok(Json(json!({ "ok": true })))
}

pub async fn delete_user(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    Path(id): Path<i64>,
) -> ApiResult {
    admin(&p)?;
    if p.user_id == Some(id) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "you cannot delete your own account",
        ));
    }
    let a = app.clone();
    blocking(move || {
        let u = a.store.user_by_id(id).map_err(s)?.ok_or("no such user")?;
        if u.role == "admin"
            && !u.disabled
            && u.sites.is_none()
            && a.store.admin_count().map_err(s)? <= 1
        {
            return Err("this is the last administrator".into());
        }
        a.store.delete_user(id).map_err(s)?;
        Ok(())
    })
    .await?;
    app.store
        .audit(&p.name, "user_deleted", &format!("#{id}"), None);
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct TokensQ {
    all: Option<bool>,
}

pub async fn list_tokens(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    Query(q): Query<TokensQ>,
) -> ApiResult {
    let scope = if q.all.unwrap_or(false) && p.role == Role::Admin && p.sites.is_none() {
        None
    } else {
        Some(p.user_id.unwrap_or(-1))
    };
    let a = app.clone();
    let rows = blocking(move || a.store.tokens(scope).map_err(s)).await?;
    Ok(Json(json!(rows)))
}

#[derive(Deserialize)]
pub struct NewToken {
    name: String,
}

pub async fn create_token(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    Json(b): Json<NewToken>,
) -> ApiResult {
    let uid = p.user_id.ok_or_else(|| {
        err(
            StatusCode::BAD_REQUEST,
            "sign in with an account to create API tokens",
        )
    })?;
    let name: String = b.name.trim().chars().take(64).collect();
    if name.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "give the token a name"));
    }
    let token =
        auth::random_token("ono_").map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let (hash, prefix) = (auth::sha256_hex(&token), token[..10].to_string());
    let a = app.clone();
    let n = name.clone();
    let id = blocking(move || a.store.create_token(uid, &n, &hash, &prefix).map_err(s)).await?;
    app.store.audit(&p.name, "token_created", &name, None);
    // The token is shown once; only its hash is stored.
    Ok(Json(json!({ "id": id, "token": token, "name": name })))
}

pub async fn delete_token(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    Path(id): Path<i64>,
) -> ApiResult {
    // Site-limited administrators manage only their own tokens.
    let owner = if p.role == Role::Admin && p.sites.is_none() {
        None
    } else {
        Some(p.user_id.unwrap_or(-1))
    };
    let a = app.clone();
    let ok = blocking(move || a.store.delete_token(id, owner).map_err(s)).await?;
    if ok {
        app.store
            .audit(&p.name, "token_revoked", &format!("#{id}"), None);
    }
    Ok(Json(json!({ "ok": ok })))
}

#[derive(Deserialize)]
pub struct AuditQ {
    limit: Option<i64>,
}

pub async fn audit_log(
    State(app): State<Shared>,
    Extension(p): Extension<Principal>,
    Query(q): Query<AuditQ>,
) -> ApiResult {
    admin(&p)?;
    let a = app.clone();
    let rows = blocking(move || a.store.audit_log(q.limit.unwrap_or(200)).map_err(s)).await?;
    Ok(Json(json!(rows)))
}

/// Where a Windows sign-in sends the browser afterwards.
fn negotiate_redirect(to: &str, cookie: Option<String>, mutual: &[u8]) -> Response {
    let mut r = StatusCode::SEE_OTHER.into_response();
    if let Ok(v) = HeaderValue::from_str(to) {
        r.headers_mut().insert(header::LOCATION, v);
    }
    if let Some(c) = cookie.and_then(|c| HeaderValue::from_str(&c).ok()) {
        r.headers_mut().insert(header::SET_COOKIE, c);
    }
    if !mutual.is_empty()
        && let Ok(v) = HeaderValue::from_str(&format!("Negotiate {}", crate::oidc::b64_std(mutual)))
    {
        r.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    r
}

fn negotiate_failed(code: &str) -> Response {
    negotiate_redirect(&format!("/?sso={code}#/overview"), None, &[])
}

/// Ask the browser for (more of) a Negotiate handshake. Shown as a page when
/// the browser cannot sign in to this address automatically.
fn negotiate_challenge(token: &[u8]) -> Response {
    let mut r = (
        StatusCode::UNAUTHORIZED,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        "<!doctype html><meta charset=utf-8><title>Windows sign-in</title>\
         <p>Windows sign-in did not complete. This browser may not be allowed to sign in to this \
         address automatically, or this PC is not signed in to the domain.</p>\
         <p><a href=\"/?sso=windows#/overview\">Back to the sign-in page</a></p>",
    )
        .into_response();
    let value = if token.is_empty() {
        "Negotiate".to_string()
    } else {
        format!("Negotiate {}", crate::oidc::b64_std(token))
    };
    if let Ok(v) = HeaderValue::from_str(&value) {
        r.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    r
}

/// Windows integrated sign-in (HTTP Negotiate). The browser comes here from
/// the sign-in page's button; on success it gets a session cookie and goes
/// to the dashboard, otherwise back to the sign-in page with a reason.
pub async fn negotiate(
    State(app): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let Some(cfg) = app
        .config
        .read()
        .ok()
        .map(|c| c.kerberos.clone())
        .filter(|k| k.enabled)
    else {
        return negotiate_failed("off");
    };
    let ip = peer.ip().to_string();
    let ip_key = format!("ip:{ip}");
    if app.limiter.blocked(&ip_key) {
        return negotiate_failed("locked");
    }
    let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Negotiate "))
        .map(str::trim)
    else {
        return negotiate_challenge(&[]);
    };
    let Some(token) = crate::oidc::b64_std_decode(token) else {
        app.limiter.fail(&ip_key);
        return negotiate_failed("windows");
    };
    let a = app.clone();
    let step = tokio::task::spawn_blocking(move || a.negotiate.step(peer, &token)).await;
    let (identity, mutual) = match step {
        Ok(Ok(crate::negotiate::Step::Continue(out))) => return negotiate_challenge(&out),
        Ok(Ok(crate::negotiate::Step::Done(identity, out))) => (identity, out),
        Ok(Err(e)) => {
            app.limiter.fail(&ip_key);
            crate::log::warn(format!("Windows sign-in from {ip} failed: {e}"));
            app.store.audit(
                "",
                "login_failed",
                &format!("Windows sign-in: {e}"),
                Some(&ip),
            );
            return negotiate_failed("windows");
        }
        Err(e) => {
            crate::log::warn(format!("Windows sign-in: {e}"));
            return negotiate_failed("windows");
        }
    };
    if !identity.package.eq_ignore_ascii_case("Kerberos") && !cfg.allow_ntlm {
        app.store.audit(
            &identity.name,
            "login_failed",
            &format!(
                "Windows sign-in used {} and kerberos.allow_ntlm is off",
                if identity.package.is_empty() {
                    "an unknown package"
                } else {
                    &identity.package
                }
            ),
            Some(&ip),
        );
        return negotiate_failed("ntlm");
    }
    let role = if crate::negotiate::in_any(&identity.groups, &cfg.admin_groups) {
        Some(Role::Admin)
    } else if crate::negotiate::in_any(&identity.groups, &cfg.viewer_groups) {
        Some(Role::Viewer)
    } else {
        None
    };
    let sites = auth::sites_from_groups(&cfg.site_groups, &cfg.all_sites_groups, |g| {
        crate::negotiate::group_matches(&identity.groups, g)
    });
    let (a, create) = (app.clone(), cfg.create_users);
    let who = identity.name.clone();
    let bound = tokio::task::spawn_blocking(move || {
        bind_identity(
            &a.store,
            Vouched {
                issuer: "windows",
                subject: &identity.sid,
                names: &identity.account_names(),
                who: &format!("{} ({})", identity.name, identity.sid),
                role,
                sites,
                create,
                how: &format!("Windows sign-in ({})", identity.package),
            },
        )
    })
    .await;
    let (user, detail) = match bound {
        Ok(Ok(v)) => v,
        Ok(Err(r)) => {
            app.store.audit(&who, "login_failed", &r.detail, Some(&ip));
            return negotiate_failed(r.code);
        }
        Err(e) => {
            crate::log::warn(format!("Windows sign-in: {e}"));
            return negotiate_failed("windows");
        }
    };
    let Ok(session) = auth::random_token("") else {
        return negotiate_failed("windows");
    };
    let (a, hash, ttl, uid) = (
        app.clone(),
        auth::sha256_hex(&session),
        cfg.session_ms(),
        user.id,
    );
    let created =
        tokio::task::spawn_blocking(move || a.store.create_session(&hash, uid, ttl)).await;
    if !matches!(created, Ok(Ok(_))) {
        return negotiate_failed("windows");
    }
    app.limiter.clear(&ip_key);
    app.store.audit(&user.username, "login", &detail, Some(&ip));
    negotiate_redirect(
        "/#/overview",
        Some(auth::session_cookie_for(&session, secure(&app), ttl)),
        &mutual,
    )
}
