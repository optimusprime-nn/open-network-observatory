//! Accounts: password hashing, tokens, principals and login rate limiting.

use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

pub const SESSION_COOKIE: &str = "ono_session";
pub const SESSION_TTL_MS: i64 = 7 * 86_400_000;
pub const MIN_PASSWORD: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Admin,
    Viewer,
}

impl Role {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "admin" => Some(Self::Admin),
            "viewer" => Some(Self::Viewer),
            _ => None,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Viewer => "viewer",
        }
    }
}

/// Who is making a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub user_id: Option<i64>,
    pub name: String,
    pub role: Role,
    /// "session", "api-token", "config-token" or "open" (no accounts, no token).
    pub via: &'static str,
    /// The sites this caller may see; `None` = every site (see scope.rs).
    pub sites: Option<Vec<String>>,
}

/// 32 random bytes from the OS, hex encoded, with a recognisable prefix.
pub fn random_token(prefix: &str) -> Result<String, String> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|e| format!("random source: {e}"))?;
    Ok(format!(
        "{prefix}{}",
        b.iter().map(|x| format!("{x:02x}")).collect::<String>()
    ))
}

pub fn sha256_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes())
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// Argon2id with the crate's recommended parameters, as a PHC string.
pub fn hash_password(password: &str) -> Result<String, String> {
    // The salt comes from the OS random source (password-hash "getrandom").
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|e| e.to_string())
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|h| {
        Argon2::default()
            .verify_password(password.as_bytes(), &h)
            .is_ok()
    })
}

/// A hash to verify against when the user does not exist, so failed logins
/// for unknown names take as long as for known ones.
pub fn dummy_hash() -> &'static str {
    static H: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    H.get_or_init(|| hash_password("ono-dummy-password-for-timing").unwrap_or_default())
}

pub fn check_username(name: &str) -> Result<(), String> {
    let ok = (1..=64).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-@".contains(c));
    if ok {
        Ok(())
    } else {
        Err("user names are 1-64 characters: letters, digits, . _ - @".into())
    }
}

pub fn check_password(pw: &str) -> Result<(), String> {
    if pw.chars().count() < MIN_PASSWORD {
        return Err(format!("passwords need at least {MIN_PASSWORD} characters"));
    }
    if pw.len() > 1024 {
        return Err("password too long".into());
    }
    Ok(())
}

/// Failed-login limiter: at most `MAX_FAILURES` per key per window.
pub struct Limiter {
    failures: Mutex<HashMap<String, (u32, Instant)>>,
}

const MAX_FAILURES: u32 = 5;
const WINDOW: Duration = Duration::from_secs(300);

impl Default for Limiter {
    fn default() -> Self {
        Self {
            failures: Mutex::new(HashMap::new()),
        }
    }
}

impl Limiter {
    pub fn blocked(&self, key: &str) -> bool {
        let Ok(m) = self.failures.lock() else {
            return false;
        };
        m.get(key)
            .is_some_and(|(n, t)| *n >= MAX_FAILURES && t.elapsed() < WINDOW)
    }

    pub fn fail(&self, key: &str) {
        if let Ok(mut m) = self.failures.lock() {
            if m.len() > 10_000 {
                m.retain(|_, (_, t)| t.elapsed() < WINDOW);
            }
            let e = m.entry(key.to_string()).or_insert((0, Instant::now()));
            if e.1.elapsed() >= WINDOW {
                *e = (0, Instant::now());
            }
            e.0 += 1;
        }
    }

    pub fn clear(&self, key: &str) {
        if let Ok(mut m) = self.failures.lock() {
            m.remove(key);
        }
    }
}

/// Value of one cookie from a Cookie header.
pub fn cookie<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    header
        .split(';')
        .map(str::trim)
        .find_map(|kv| kv.strip_prefix(name)?.strip_prefix('='))
}

pub fn session_cookie(token: &str, secure: bool) -> String {
    session_cookie_for(token, secure, SESSION_TTL_MS)
}

pub fn session_cookie_for(token: &str, secure: bool, ttl_ms: i64) -> String {
    format!(
        "{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}{}",
        ttl_ms / 1000,
        if secure { "; Secure" } else { "" }
    )
}

pub fn clear_cookie(secure: bool) -> String {
    format!(
        "{SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{}",
        if secure { "; Secure" } else { "" }
    )
}

/// What a sign-on's groups say about an account's sites.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SiteDecision {
    /// No site groups are configured: keep what the account has.
    Unchanged,
    /// Every site.
    All,
    /// Only these sites.
    Only(Vec<String>),
    /// Site groups are configured and the user is in none of them.
    Refused,
}

/// Sites from `site_groups` (group -> sites) and `all_sites_groups`;
/// `member` says whether the user is in a configured group name.
pub fn sites_from_groups(
    site_groups: &std::collections::BTreeMap<String, Vec<String>>,
    all_sites_groups: &[String],
    member: impl Fn(&str) -> bool,
) -> SiteDecision {
    if site_groups.is_empty() && all_sites_groups.is_empty() {
        return SiteDecision::Unchanged;
    }
    if all_sites_groups.iter().any(|g| member(g)) {
        return SiteDecision::All;
    }
    let mut sites: Vec<String> = Vec::new();
    for (group, list) in site_groups {
        if member(group) {
            for s in list {
                if !sites.iter().any(|x| x.eq_ignore_ascii_case(s)) {
                    sites.push(s.clone());
                }
            }
        }
    }
    if sites.is_empty() {
        SiteDecision::Refused
    } else {
        sites.truncate(100);
        SiteDecision::Only(sites)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sites_from_groups_cases() {
        let mut map = std::collections::BTreeMap::new();
        map.insert("paris".to_string(), vec!["Paris".to_string()]);
        map.insert(
            "west".to_string(),
            vec!["paris".to_string(), "Lyon".to_string()],
        );
        let all = vec!["hq".to_string()];
        let of = |gs: &'static [&'static str]| move |g: &str| gs.contains(&g);
        assert_eq!(
            sites_from_groups(&Default::default(), &[], of(&["paris"])),
            SiteDecision::Unchanged
        );
        assert_eq!(
            sites_from_groups(&map, &all, of(&["paris", "west"])),
            SiteDecision::Only(vec!["Paris".into(), "Lyon".into()])
        );
        assert_eq!(
            sites_from_groups(&map, &all, of(&["west", "hq"])),
            SiteDecision::All
        );
        assert_eq!(
            sites_from_groups(&map, &all, of(&["other"])),
            SiteDecision::Refused
        );
        assert_eq!(
            sites_from_groups(&Default::default(), &all, of(&["other"])),
            SiteDecision::Refused
        );
    }

    #[test]
    fn password_round_trip() {
        let h = hash_password("correct horse battery").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password("correct horse battery", &h));
        assert!(!verify_password("wrong", &h));
        assert!(!verify_password("x", "not a hash"));
    }

    #[test]
    fn tokens_are_random_and_hashed() {
        let a = random_token("ono_").unwrap();
        let b = random_token("ono_").unwrap();
        assert_ne!(a, b);
        assert_eq!(a.len(), 4 + 64);
        assert_eq!(
            sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn limiter_blocks_after_failures() {
        let l = Limiter::default();
        for _ in 0..MAX_FAILURES {
            assert!(!l.blocked("ip"));
            l.fail("ip");
        }
        assert!(l.blocked("ip"));
        l.clear("ip");
        assert!(!l.blocked("ip"));
    }

    #[test]
    fn names_passwords_cookies() {
        assert!(check_username("admin").is_ok());
        assert!(check_username("a b").is_err());
        assert!(check_username("").is_err());
        assert!(check_password("short").is_err());
        assert!(check_password("long enough pw").is_ok());
        assert_eq!(
            cookie("a=1; ono_session=xyz; b=2", SESSION_COOKIE),
            Some("xyz")
        );
        assert_eq!(cookie("ono_sessionx=1", SESSION_COOKIE), None);
        assert!(session_cookie("t", true).contains("Secure"));
    }
}
