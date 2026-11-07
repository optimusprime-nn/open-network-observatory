//! Sign-in with a directory account: Active Directory, OpenLDAP, FreeIPA,
//! Samba and other LDAP v3 directories.
//!
//! A sign-in finds the user's entry (as a service account, or as the user
//! when there is none), checks the password with a bind as that entry, and
//! reads the user's groups, which give the role (and optionally the sites).
//! The connection is always TLS (ldaps:// or StartTLS), except plain
//! ldap:// to a loopback address for testing.

use crate::{auth::Role, config::Ldap as Cfg};
use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry, SearchOptions, ldap_escape};
use std::{sync::Arc, time::Duration};

pub const DEFAULT_USER_FILTER: &str =
    "(&(objectClass=person)(|(sAMAccountName={user})(userPrincipalName={user})(uid={user})))";
pub const DEFAULT_GROUP_FILTER: &str = "(|(member={dn})(uniqueMember={dn})(memberUid={user}))";
/// Active Directory's "in this group, directly or through other groups".
const AD_IN_CHAIN: &str = "1.2.840.113556.1.4.1941";
const MAX_GROUPS: usize = 1000;
/// LDAP result codes.
const INVALID_CREDENTIALS: u32 = 49;
const SIZE_LIMIT_EXCEEDED: u32 = 4;

/// Who a successful sign-in is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub dn: String,
    /// Stable id of the entry: objectGUID (AD), entryUUID (OpenLDAP),
    /// nsUniqueId / ipaUniqueID, or the DN when the directory has none.
    pub subject: String,
    /// User names to try for a new ONO account, in order.
    pub names: Vec<String>,
    /// Group DNs.
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// Unknown user, wrong password, locked or disabled account: the user
    /// is told only "wrong user name or password". The text is for the
    /// audit log.
    Credentials(String),
    /// The directory could not be used (unreachable, TLS, service account,
    /// bad base DN): not the user's fault.
    Directory(String),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::Credentials(m) | Failure::Directory(m) => f.write_str(m),
        }
    }
}

/// `url` is ldaps://host[:port] or ldap://host[:port] (StartTLS, or plain
/// to loopback only). Returns the host.
pub fn check_url(url: &str, starttls: bool) -> Result<String, String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or("expected ldaps://host[:port]")?;
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty()
        || authority.contains(['/', '?', '#', '@'])
        || authority.contains(char::is_whitespace)
    {
        return Err("expected ldaps://host[:port], with no path or credentials".into());
    }
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next().unwrap_or("").to_string()
    } else {
        authority
            .rsplit_once(':')
            .map_or(authority, |(h, _)| h)
            .to_string()
    };
    if host.is_empty() {
        return Err("no host name".into());
    }
    match (scheme, starttls) {
        ("ldaps", false) => Ok(host),
        ("ldaps", true) => Err("starttls is for ldap:// URLs; ldaps:// is already TLS".into()),
        ("ldap", true) => Ok(host),
        ("ldap", false) if is_loopback(&host) => Ok(host),
        ("ldap", false) => Err(
            "passwords would cross the network unencrypted: use ldaps://, or set starttls".into(),
        ),
        _ => Err("expected ldaps:// or ldap://".into()),
    }
}

fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// A filter that uses at least one of the `{name}` placeholders in
/// `allowed`, no others, and parses once they are filled in.
pub fn check_filter(filter: &str, allowed: &[&str]) -> Result<(), String> {
    if filter.len() > 1024 {
        return Err("at most 1024 characters".into());
    }
    let names: Vec<String> = allowed.iter().map(|a| format!("{{{a}}}")).collect();
    if !names.iter().any(|n| filter.contains(n.as_str())) {
        return Err(format!("needs {}", names.join(" or ")));
    }
    let mut filled = filter.to_string();
    for a in allowed {
        filled = filled.replace(&format!("{{{a}}}"), "x");
    }
    if filled.contains(['{', '}']) {
        return Err(format!("unknown placeholder; allowed: {}", names.join(" ")));
    }
    ldap3::parse_filter(&filled)
        .map(|_| ())
        .map_err(|_| "not a valid LDAP filter, e.g. (uid={user})".into())
}

/// A user name that can go into a filter and a bind name as it is: letters,
/// digits and . _ - @, at most 128.
pub fn login_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with(['-', '.', '@'])
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-@".contains(c))
}

/// Value of the first RDN of a DN ("NetOps" for "CN=NetOps,OU=Groups,...").
pub fn first_rdn_value(dn: &str) -> String {
    let mut out = String::new();
    let mut chars = dn.chars();
    let mut seen_eq = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(n) = chars.next()
                    && seen_eq
                {
                    out.push(n);
                }
            }
            ',' | '+' => break,
            '=' if !seen_eq => seen_eq = true,
            c if seen_eq => out.push(c),
            _ => {}
        }
    }
    out.trim().to_string()
}

/// `wanted` (a full DN, or a group's name) names `group` (a DN). Case is
/// ignored.
pub fn group_matches(group: &str, wanted: &str) -> bool {
    let wanted = wanted.trim();
    if wanted.contains('=') {
        normalize_dn(group) == normalize_dn(wanted)
    } else {
        first_rdn_value(group).eq_ignore_ascii_case(wanted)
    }
}

/// Lower case with the spaces around separators removed, so
/// "CN=A, OU=B" and "cn=a,ou=b" compare equal.
fn normalize_dn(dn: &str) -> String {
    let mut out = String::with_capacity(dn.len());
    let mut escaped = false;
    for c in dn.trim().chars() {
        if escaped {
            out.push(c);
            escaped = false;
            continue;
        }
        if c == '\\' {
            escaped = true;
            out.push(c);
            continue;
        }
        if matches!(c, ',' | '=' | '+') {
            while out.ends_with(' ') {
                out.pop();
            }
            out.push(c);
            continue;
        }
        if c == ' ' && matches!(out.chars().last(), Some(',' | '=' | '+')) {
            continue;
        }
        out.extend(c.to_lowercase());
    }
    out
}

pub fn in_any(groups: &[String], wanted: &[String]) -> bool {
    groups
        .iter()
        .any(|g| wanted.iter().any(|w| group_matches(g, w)))
}

/// Strongest role the groups grant; `None` = not allowed in.
pub fn role_for(groups: &[String], cfg: &Cfg) -> Option<Role> {
    if in_any(groups, &cfg.admin_groups) {
        Some(Role::Admin)
    } else if in_any(groups, &cfg.viewer_groups) {
        Some(Role::Viewer)
    } else {
        None
    }
}

/// Check a user name and password against the directory. `trace` gets one
/// line per step, for the settings page's test.
pub async fn authenticate(
    cfg: &Cfg,
    user: &str,
    password: &str,
    trace: &mut Vec<String>,
) -> Result<Identity, Failure> {
    if !login_name_ok(user) {
        return Err(Failure::Credentials(
            "the user name has characters a directory user name cannot have".into(),
        ));
    }
    // An empty password is an "unauthenticated bind", which directories
    // accept for any name.
    if password.is_empty() || password.len() > 1024 {
        return Err(Failure::Credentials("empty or over-long password".into()));
    }
    let step = Duration::from_secs(cfg.timeout_seconds.clamp(2, 60));
    match tokio::time::timeout(step * 8, run(cfg, user, password, step, trace)).await {
        Ok(r) => r,
        Err(_) => Err(Failure::Directory(format!(
            "the directory did not answer within {} seconds",
            step.as_secs() * 8
        ))),
    }
}

fn tls_config(cfg: &Cfg) -> Result<Arc<rustls::ClientConfig>, Failure> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let mut roots = rustls::RootCertStore::empty();
    if cfg.ca_file.is_empty() {
        for c in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(c);
        }
        if roots.is_empty() {
            return Err(Failure::Directory(
                "no trusted certificate authorities found on this machine; set ldap.ca_file".into(),
            ));
        }
    } else {
        let pem = std::fs::read(&cfg.ca_file)
            .map_err(|e| Failure::Directory(format!("ldap.ca_file: {}: {e}", cfg.ca_file)))?;
        for c in CertificateDer::pem_slice_iter(&pem) {
            let c = c.map_err(|e| Failure::Directory(format!("ldap.ca_file: {e}")))?;
            roots
                .add(c)
                .map_err(|e| Failure::Directory(format!("ldap.ca_file: {e}")))?;
        }
        if roots.is_empty() {
            return Err(Failure::Directory(format!(
                "ldap.ca_file: {} holds no certificate",
                cfg.ca_file
            )));
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let c = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| Failure::Directory(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(c))
}

fn dir(context: &str) -> impl Fn(ldap3::LdapError) -> Failure + '_ {
    move |e| Failure::Directory(format!("{context}: {e}"))
}

async fn run(
    cfg: &Cfg,
    user: &str,
    password: &str,
    step: Duration,
    trace: &mut Vec<String>,
) -> Result<Identity, Failure> {
    let mut settings = LdapConnSettings::new()
        .set_conn_timeout(step)
        .set_starttls(cfg.starttls);
    if cfg.url.starts_with("ldaps://") || cfg.starttls {
        settings = settings.set_config(tls_config(cfg)?);
    }
    let (conn, mut ldap) = LdapConnAsync::with_settings(settings, &cfg.url)
        .await
        .map_err(dir(&format!("connecting to {}", cfg.url)))?;
    ldap3::drive!(conn);
    trace.push(format!(
        "Connected to {}{}",
        cfg.url,
        if cfg.starttls { " (StartTLS)" } else { "" }
    ));
    let result = signed_in(&mut ldap, cfg, user, password, step, trace).await;
    let _ = ldap.unbind().await;
    result
}

async fn signed_in(
    ldap: &mut ldap3::Ldap,
    cfg: &Cfg,
    user: &str,
    password: &str,
    step: Duration,
    trace: &mut Vec<String>,
) -> Result<Identity, Failure> {
    let service = !cfg.bind_dn.is_empty();
    if service {
        let pw = cfg.bind_password().map_err(Failure::Directory)?;
        let r = ldap
            .with_timeout(step)
            .simple_bind(&cfg.bind_dn, &pw)
            .await
            .map_err(dir("service account bind"))?;
        if r.rc != 0 {
            return Err(Failure::Directory(format!(
                "the directory refused the service account {} (result {}{})",
                cfg.bind_dn,
                r.rc,
                text(&r.text)
            )));
        }
        trace.push(format!("Signed in as the service account {}", cfg.bind_dn));
    } else {
        let name = cfg.bind_template.replace("{user}", user);
        user_bind(ldap, &name, password, step).await?;
        trace.push(format!("Password accepted for {name}"));
    }
    let entry = find_user(ldap, cfg, user, step).await?;
    trace.push(format!("Found the user: {}", entry.dn));
    let mut groups = groups_of(ldap, cfg, user, &entry, step).await?;
    groups.sort_by_key(|g| g.to_lowercase());
    groups.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    trace.push(if groups.is_empty() {
        "The user is in no groups that ONO can see".into()
    } else {
        format!("Groups ({}): {}", groups.len(), groups.join("; "))
    });
    if service {
        // Every read is done; only now check the password.
        user_bind(ldap, &entry.dn, password, step).await?;
        trace.push("Password accepted".into());
    }
    let names = ["sAMAccountName", "uid"]
        .iter()
        .filter_map(|a| values(&entry, a).into_iter().next())
        .filter_map(|v| String::from_utf8(v).ok())
        .chain(std::iter::once(user.to_string()))
        .collect();
    Ok(Identity {
        subject: subject_of(&entry),
        dn: entry.dn,
        names,
        groups,
    })
}

fn text(t: &str) -> String {
    let t: String = t
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect::<String>();
    let t = t.trim();
    if t.is_empty() {
        String::new()
    } else {
        format!(": {t}")
    }
}

async fn user_bind(
    ldap: &mut ldap3::Ldap,
    dn: &str,
    password: &str,
    step: Duration,
) -> Result<(), Failure> {
    let r = ldap
        .with_timeout(step)
        .simple_bind(dn, password)
        .await
        .map_err(dir("user bind"))?;
    match r.rc {
        0 => Ok(()),
        // Invalid credentials (also locked, disabled and expired accounts
        // in Active Directory, whose text says which), and policy refusals.
        INVALID_CREDENTIALS | 19 | 50 | 53 => Err(Failure::Credentials(format!(
            "the directory refused the password for {dn} (result {}{})",
            r.rc,
            text(&r.text)
        ))),
        rc => Err(Failure::Directory(format!(
            "bind as {dn} failed (result {rc}{})",
            text(&r.text)
        ))),
    }
}

fn search_error(what: &str, r: &ldap3::LdapResult) -> Failure {
    Failure::Directory(format!("{what} failed (result {}{})", r.rc, text(&r.text)))
}

async fn find_user(
    ldap: &mut ldap3::Ldap,
    cfg: &Cfg,
    user: &str,
    step: Duration,
) -> Result<SearchEntry, Failure> {
    let filter = cfg.user_filter.replace("{user}", &ldap_escape(user));
    let mut attrs = vec![
        "objectGUID",
        "entryUUID",
        "nsUniqueId",
        "ipaUniqueID",
        "sAMAccountName",
        "uid",
    ];
    if !cfg.group_attribute.is_empty() {
        attrs.push(cfg.group_attribute.as_str());
    }
    let ldap3::SearchResult(found, r) = ldap
        .with_search_options(SearchOptions::new().sizelimit(2))
        .with_timeout(step)
        .search(&cfg.user_base, Scope::Subtree, &filter, attrs)
        .await
        .map_err(dir("user search"))?;
    let entries: Vec<SearchEntry> = found
        .into_iter()
        .filter(|e| !e.is_ref() && !e.is_intermediate())
        .map(SearchEntry::construct)
        .collect();
    match r.rc {
        0 | SIZE_LIMIT_EXCEEDED => {}
        _ => {
            return Err(search_error(
                &format!("user search under {}", cfg.user_base),
                &r,
            ));
        }
    }
    if entries.len() > 1 || r.rc == SIZE_LIMIT_EXCEEDED {
        return Err(Failure::Credentials(format!(
            "more than one directory entry matches {filter}; make ldap.user_filter stricter"
        )));
    }
    entries.into_iter().next().ok_or_else(|| {
        Failure::Credentials(format!(
            "no directory entry under {} matches {filter}",
            cfg.user_base
        ))
    })
}

/// All values of an attribute, text or binary, by case-insensitive name.
fn values(e: &SearchEntry, name: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for (k, v) in &e.attrs {
        if k.eq_ignore_ascii_case(name) {
            out.extend(v.iter().map(|s| s.as_bytes().to_vec()));
        }
    }
    for (k, v) in &e.bin_attrs {
        if k.eq_ignore_ascii_case(name) {
            out.extend(v.iter().cloned());
        }
    }
    out
}

fn subject_of(e: &SearchEntry) -> String {
    if let Some(g) = values(e, "objectGUID").into_iter().find(|g| g.len() == 16) {
        return format!(
            "guid:{}",
            g.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
    }
    for a in ["entryUUID", "nsUniqueId", "ipaUniqueID"] {
        if let Some(v) = values(e, a)
            .into_iter()
            .filter_map(|v| String::from_utf8(v).ok())
            .find(|v| !v.is_empty() && v.len() <= 200)
        {
            return format!("uuid:{}", v.to_ascii_lowercase());
        }
    }
    let dn = normalize_dn(&e.dn);
    // The store keeps subjects of at most 255 characters.
    if dn.len() <= 250 {
        format!("dn:{dn}")
    } else {
        format!("dnhash:{}", crate::auth::sha256_hex(&dn))
    }
}

async fn groups_of(
    ldap: &mut ldap3::Ldap,
    cfg: &Cfg,
    user: &str,
    entry: &SearchEntry,
    step: Duration,
) -> Result<Vec<String>, Failure> {
    let mut groups: Vec<String> = if cfg.group_attribute.is_empty() {
        Vec::new()
    } else {
        values(entry, &cfg.group_attribute)
            .into_iter()
            .filter_map(|v| String::from_utf8(v).ok())
            .collect()
    };
    let dn = ldap_escape(entry.dn.as_str()).into_owned();
    let mut searches = Vec::new();
    if !cfg.group_base.is_empty() {
        searches.push((
            cfg.group_base.clone(),
            cfg.group_filter
                .replace("{dn}", &dn)
                .replace("{user}", &ldap_escape(user)),
        ));
    }
    if cfg.nested_groups {
        let base = if cfg.group_base.is_empty() {
            &cfg.user_base
        } else {
            &cfg.group_base
        };
        searches.push((base.clone(), format!("(member:{AD_IN_CHAIN}:={dn})")));
    }
    for (base, filter) in searches {
        let ldap3::SearchResult(found, r) = ldap
            .with_search_options(SearchOptions::new().sizelimit(MAX_GROUPS as i32))
            .with_timeout(step)
            .search(&base, Scope::Subtree, &filter, vec!["1.1"])
            .await
            .map_err(dir("group search"))?;
        if r.rc != 0 && r.rc != SIZE_LIMIT_EXCEEDED {
            return Err(search_error(&format!("group search under {base}"), &r));
        }
        groups.extend(
            found
                .into_iter()
                .filter(|e| !e.is_ref() && !e.is_intermediate())
                .map(|e| SearchEntry::construct(e).dn),
        );
    }
    groups.truncate(MAX_GROUPS);
    Ok(groups)
}

#[cfg(test)]
pub mod tests;

#[cfg(test)]
mod api_tests;
