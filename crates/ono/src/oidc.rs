//! OpenID Connect single sign-on: authorization code flow with PKCE (S256),
//! state and nonce, for a confidential client (e.g. authentik, Keycloak,
//! Entra ID, Okta).
//!
//! Hardening:
//! - Discovery comes from the configured issuer only; the document's issuer
//!   must match exactly and every endpoint must be on the issuer's origin.
//!   HTTPS is required, except for a loopback issuer (tests, local labs).
//! - HTTP redirects are never followed; bodies are size-limited; 10 s timeout.
//! - ID tokens must be RS256 or ES256, signed by a key from the issuer's
//!   JWKS, with matching issuer, audience, authorized party, nonce and a
//!   current lifetime. `none` and HMAC algorithms are refused.
//! - Each flow is single-use, expires after five minutes and is bound to the
//!   browser that started it (a random cookie whose hash the server keeps).
//! - Roles come only from the configured group names in the signed token.

use crate::{auth::Role, config::Oidc as Cfg};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

pub const CALLBACK_PATH: &str = "/api/v1/auth/oidc/callback";
pub const BINDING_COOKIE: &str = "ono_oidc";
const FLOW_TTL: Duration = Duration::from_secs(300);
const MAX_PENDING: usize = 256;
const META_TTL: Duration = Duration::from_secs(3600);
const JWKS_TTL: Duration = Duration::from_secs(600);
const MAX_BODY: u64 = 1 << 20;
const MAX_TOKEN: usize = 16 * 1024;
/// Clock difference tolerated between ONO and the identity provider.
const LEEWAY_S: i64 = 60;

// ---------- encoding ----------

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B64STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(data: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let chars = chunk.len() + 1;
        for i in 0..4 {
            if i < chars {
                out.push(alphabet[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else if pad {
                out.push('=');
            }
        }
    }
    out
}

/// Padded standard base64 (HTTP basic authentication, client secrets).
pub fn b64_std(data: &[u8]) -> String {
    b64_encode(data, B64STD, true)
}

pub fn b64url_encode(data: &[u8]) -> String {
    b64_encode(data, B64URL, false)
}

/// Standard base64 (padding tolerated), as in HTTP Negotiate headers.
pub fn b64_std_decode(s: &str) -> Option<Vec<u8>> {
    if s.contains(['-', '_']) {
        return None;
    }
    b64url_decode(&s.replace('+', "-").replace('/', "_"))
}

/// Unpadded base64url (padding tolerated). `None` on any invalid input.
pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=');
    if s.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// Percent-encode everything except RFC 3986 unreserved characters.
pub fn pct(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Value of `key` in a URL query string, percent-decoded.
pub fn query_param(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        (k == key).then(|| pct_decode(v))
    })
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                let hex = std::str::from_utf8(&b[i + 1..i + 3]).ok();
                match hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    Some(v) => {
                        out.push(v);
                        i += 2;
                    }
                    None => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------- URLs ----------

/// (scheme, host, port) of an absolute http(s) URL, lower-cased.
pub fn origin(url: &str) -> Option<(String, String, u16)> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default = match scheme.as_str() {
        "https" => 443,
        "http" => 80,
        _ => return None,
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if after.is_empty() => default,
            None => return None,
        };
        (h.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse().ok()?),
            None => (authority.to_string(), default),
        }
    };
    if host.is_empty() {
        return None;
    }
    Some((scheme, host.to_ascii_lowercase(), port))
}

fn loopback(host: &str) -> bool {
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|a| a.is_loopback())
}

/// HTTPS, or plain HTTP to a loopback address.
pub fn check_url(url: &str) -> Result<(String, String, u16), String> {
    let o = origin(url).ok_or_else(|| format!("not an http(s) URL: {url}"))?;
    if o.0 == "http" && !loopback(&o.1) {
        return Err(format!(
            "{url}: HTTPS is required (plain HTTP only to a loopback address)"
        ));
    }
    Ok(o)
}

// ---------- provider documents ----------

#[derive(Debug, Clone, Deserialize)]
pub struct Metadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

/// The discovery document must name the configured issuer exactly and keep
/// every endpoint on the issuer's origin.
pub fn check_metadata(issuer: &str, m: &Metadata) -> Result<(), String> {
    if m.issuer != issuer {
        return Err(format!(
            "discovery names issuer {:?}, expected {issuer:?}",
            m.issuer
        ));
    }
    let want = check_url(issuer)?;
    for (what, url) in [
        ("authorization_endpoint", &m.authorization_endpoint),
        ("token_endpoint", &m.token_endpoint),
        ("jwks_uri", &m.jwks_uri),
    ] {
        if check_url(url)? != want {
            return Err(format!("{what} {url} is not on the issuer's origin"));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Jwks {
    #[serde(default)]
    pub keys: Vec<Jwk>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Jwk {
    #[serde(default)]
    pub kty: String,
    pub kid: Option<String>,
    #[serde(rename = "use")]
    pub use_: Option<String>,
    pub alg: Option<String>,
    pub n: Option<String>,
    pub e: Option<String>,
    pub crv: Option<String>,
    pub x: Option<String>,
    pub y: Option<String>,
}

// ---------- ID token ----------

pub struct Expect<'a> {
    pub issuer: &'a str,
    pub client_id: &'a str,
    pub nonce: &'a str,
    pub now_s: i64,
    pub groups_claim: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub subject: String,
    /// Candidate user names: preferred_username, email, name.
    pub names: Vec<String>,
    pub groups: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TokenError {
    /// No key in the JWKS fits the token (refetch the JWKS once).
    NoKey,
    Bad(String),
}

fn bad(s: impl Into<String>) -> TokenError {
    TokenError::Bad(s.into())
}

fn strip_zeros(b: &[u8]) -> &[u8] {
    let i = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    &b[i..]
}

fn verify_signature(alg: &str, key: &Jwk, msg: &[u8], sig: &[u8]) -> Result<(), TokenError> {
    use ring::signature;
    let field = |v: &Option<String>| -> Result<Vec<u8>, TokenError> {
        v.as_deref()
            .and_then(b64url_decode)
            .ok_or_else(|| bad("signing key is malformed"))
    };
    let ok = match alg {
        "RS256" => {
            let n = field(&key.n)?;
            let e = field(&key.e)?;
            signature::RsaPublicKeyComponents {
                n: strip_zeros(&n),
                e: strip_zeros(&e),
            }
            .verify(&signature::RSA_PKCS1_2048_8192_SHA256, msg, sig)
            .is_ok()
        }
        "ES256" => {
            let x = field(&key.x)?;
            let y = field(&key.y)?;
            if x.len() != 32 || y.len() != 32 || key.crv.as_deref() != Some("P-256") {
                return Err(bad("signing key is not a P-256 key"));
            }
            let mut point = Vec::with_capacity(65);
            point.push(4);
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, &point)
                .verify(msg, sig)
                .is_ok()
        }
        _ => return Err(bad(format!("token algorithm {alg} is not accepted"))),
    };
    if ok {
        Ok(())
    } else {
        Err(bad("token signature is not valid"))
    }
}

/// Check an ID token and return the identity it asserts.
pub fn verify_id_token(token: &str, jwks: &Jwks, e: &Expect) -> Result<Identity, TokenError> {
    if token.len() > MAX_TOKEN {
        return Err(bad("token too large"));
    }
    let parts: Vec<&str> = token.split('.').collect();
    let [h, p, s] = parts[..] else {
        return Err(bad("not a signed JWT"));
    };
    let json = |part: &str| -> Result<Value, TokenError> {
        b64url_decode(part)
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .filter(Value::is_object)
            .ok_or_else(|| bad("token is malformed"))
    };
    let header = json(h)?;
    let alg = header["alg"].as_str().unwrap_or("");
    if !matches!(alg, "RS256" | "ES256") {
        return Err(bad(format!(
            "token algorithm {alg:?} is not accepted (RS256 or ES256)"
        )));
    }
    if header.get("crit").is_some() {
        return Err(bad("token has critical header extensions"));
    }
    let kty = if alg == "RS256" { "RSA" } else { "EC" };
    let kid = header["kid"].as_str();
    let candidates: Vec<&Jwk> = jwks
        .keys
        .iter()
        .filter(|k| k.kty == kty)
        .filter(|k| k.use_.as_deref().is_none_or(|u| u == "sig"))
        .filter(|k| k.alg.as_deref().is_none_or(|a| a == alg))
        .filter(|k| kid.is_none_or(|id| k.kid.as_deref() == Some(id)))
        .collect();
    let key = match candidates[..] {
        [k] => k,
        [] => return Err(TokenError::NoKey),
        _ => return Err(bad("several signing keys fit a token without a key id")),
    };
    let sig = b64url_decode(s).ok_or_else(|| bad("token signature is malformed"))?;
    verify_signature(alg, key, &token.as_bytes()[..h.len() + 1 + p.len()], &sig)?;

    let c = json(p)?;
    if c["iss"].as_str() != Some(e.issuer) {
        return Err(bad("token is from another issuer"));
    }
    let aud_ok = match &c["aud"] {
        Value::String(a) => a == e.client_id,
        Value::Array(list) => {
            list.iter().any(|a| a.as_str() == Some(e.client_id))
                && (list.len() == 1 || c["azp"].as_str() == Some(e.client_id))
        }
        _ => false,
    };
    if !aud_ok {
        return Err(bad("token is for another client"));
    }
    if let Some(azp) = c.get("azp")
        && azp.as_str() != Some(e.client_id)
    {
        return Err(bad("token was issued to another client"));
    }
    let exp = c["exp"]
        .as_i64()
        .ok_or_else(|| bad("token has no expiry"))?;
    if exp + LEEWAY_S <= e.now_s {
        return Err(bad(
            "token has expired (check the clocks of ONO and the provider)",
        ));
    }
    let iat = c["iat"]
        .as_i64()
        .ok_or_else(|| bad("token has no issue time"))?;
    if iat > e.now_s + LEEWAY_S {
        return Err(bad("token is issued in the future (check clocks)"));
    }
    if let Some(nbf) = c.get("nbf")
        && nbf.as_i64().is_none_or(|n| n > e.now_s + LEEWAY_S)
    {
        return Err(bad("token is not valid yet"));
    }
    if c["nonce"].as_str() != Some(e.nonce) {
        return Err(bad("token nonce does not match this sign-in"));
    }
    let subject = c["sub"].as_str().unwrap_or("");
    if subject.is_empty() || subject.len() > 255 {
        return Err(bad("token has no usable subject"));
    }
    let names = ["preferred_username", "email", "name"]
        .iter()
        .filter_map(|k| c[*k].as_str())
        .filter(|v| !v.is_empty())
        .map(|v| v.chars().take(128).collect())
        .collect();
    let groups = match &c[e.groups_claim] {
        Value::Array(list) => list
            .iter()
            .filter_map(Value::as_str)
            .filter(|g| g.len() <= 256)
            .take(1024)
            .map(str::to_string)
            .collect(),
        Value::String(g) => vec![g.clone()],
        _ => Vec::new(),
    };
    Ok(Identity {
        subject: subject.to_string(),
        names,
        groups,
    })
}

/// Strongest role granted by the token's groups; `None` = not allowed in.
pub fn role_for(groups: &[String], cfg: &Cfg) -> Option<Role> {
    let has = |list: &[String]| groups.iter().any(|g| list.contains(g));
    if has(&cfg.admin_groups) {
        Some(Role::Admin)
    } else if has(&cfg.viewer_groups) {
        Some(Role::Viewer)
    } else {
        None
    }
}

pub fn pkce_challenge(verifier: &str) -> String {
    b64url_encode(&Sha256::digest(verifier.as_bytes()))
}

// ---------- the flow ----------

/// A failed sign-in: a short code for the browser and details for the log.
#[derive(Debug)]
pub struct Failure {
    pub code: &'static str,
    pub detail: String,
}

fn fail(code: &'static str, detail: impl Into<String>) -> Failure {
    Failure {
        code,
        detail: detail.into(),
    }
}

struct Pending {
    binding_hash: String,
    nonce: String,
    verifier: String,
    started: Instant,
    issuer: String,
    client_id: String,
    redirect: String,
}

struct Cached<T> {
    at: Instant,
    key: String,
    value: T,
}

/// Sign-ins in progress and cached provider documents.
#[derive(Default)]
pub struct Flows {
    pending: Mutex<HashMap<String, Pending>>,
    meta: Mutex<Option<Cached<Metadata>>>,
    jwks: Mutex<Option<Cached<Jwks>>>,
}

pub struct Begin {
    /// Where to send the browser.
    pub url: String,
    /// Value for the browser-binding cookie.
    pub binding: String,
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .max_redirects(0)
        .http_status_as_error(false)
        .user_agent("open-network-observatory")
        .build()
        .into()
}

fn read_body(r: &mut ureq::http::Response<ureq::Body>) -> Result<String, String> {
    r.body_mut()
        .with_config()
        .limit(MAX_BODY)
        .read_to_string()
        .map_err(|e| e.to_string())
}

fn get_json<T: serde::de::DeserializeOwned>(url: &str) -> Result<T, String> {
    let mut r = agent()
        .get(url)
        .header("Accept", "application/json")
        .call()
        .map_err(|e| format!("{url}: {e}"))?;
    if r.status() != 200 {
        return Err(format!("{url}: HTTP {}", r.status().as_u16()));
    }
    let body = read_body(&mut r).map_err(|e| format!("{url}: {e}"))?;
    serde_json::from_str(&body).map_err(|e| format!("{url}: {e}"))
}

/// Printable ASCII only, at most 200 characters, for logging provider text.
fn printable(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(200)
        .collect()
}

impl Flows {
    fn metadata(&self, cfg: &Cfg) -> Result<Metadata, String> {
        if let Ok(g) = self.meta.lock()
            && let Some(c) = g.as_ref()
            && c.key == cfg.issuer
            && c.at.elapsed() < META_TTL
        {
            return Ok(c.value.clone());
        }
        let url = format!(
            "{}/.well-known/openid-configuration",
            cfg.issuer.trim_end_matches('/')
        );
        check_url(&url)?;
        let m: Metadata = get_json(&url)?;
        check_metadata(&cfg.issuer, &m)?;
        if let Ok(mut g) = self.meta.lock() {
            *g = Some(Cached {
                at: Instant::now(),
                key: cfg.issuer.clone(),
                value: m.clone(),
            });
        }
        Ok(m)
    }

    fn jwks(&self, uri: &str, refresh: bool) -> Result<Jwks, String> {
        if !refresh
            && let Ok(g) = self.jwks.lock()
            && let Some(c) = g.as_ref()
            && c.key == uri
            && c.at.elapsed() < JWKS_TTL
        {
            return Ok(c.value.clone());
        }
        let k: Jwks = get_json(uri)?;
        if let Ok(mut g) = self.jwks.lock() {
            *g = Some(Cached {
                at: Instant::now(),
                key: uri.to_string(),
                value: k.clone(),
            });
        }
        Ok(k)
    }

    /// Start a sign-in (blocking: may fetch the discovery document).
    pub fn begin(&self, cfg: &Cfg) -> Result<Begin, Failure> {
        let meta = self
            .metadata(cfg)
            .map_err(|e| fail("provider", format!("discovery: {e}")))?;
        let random = || crate::auth::random_token("").map_err(|e| fail("internal", e));
        let (state, nonce, verifier, binding) = (random()?, random()?, random()?, random()?);
        {
            let mut p = self
                .pending
                .lock()
                .map_err(|_| fail("internal", "lock poisoned"))?;
            p.retain(|_, v| v.started.elapsed() < FLOW_TTL);
            if p.len() >= MAX_PENDING {
                return Err(fail("busy", "too many sign-ins in progress"));
            }
            p.insert(
                state.clone(),
                Pending {
                    binding_hash: crate::auth::sha256_hex(&binding),
                    nonce: nonce.clone(),
                    verifier: verifier.clone(),
                    started: Instant::now(),
                    issuer: cfg.issuer.clone(),
                    client_id: cfg.client_id.clone(),
                    redirect: cfg.redirect_url.clone(),
                },
            );
        }
        let sep = if meta.authorization_endpoint.contains('?') {
            '&'
        } else {
            '?'
        };
        let url = format!(
            "{}{sep}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
            meta.authorization_endpoint,
            pct(&cfg.client_id),
            pct(&cfg.redirect_url),
            pct(&cfg.scopes.join(" ")),
            pct(&state),
            pct(&nonce),
            pct(&pkce_challenge(&verifier)),
        );
        Ok(Begin { url, binding })
    }

    /// Finish a sign-in from the callback (blocking: calls the provider).
    pub fn finish(
        &self,
        cfg: &Cfg,
        state: &str,
        code: &str,
        binding: Option<&str>,
    ) -> Result<Identity, Failure> {
        // Single use: removed before any other check.
        let p = self
            .pending
            .lock()
            .map_err(|_| fail("internal", "lock poisoned"))?
            .remove(state)
            .ok_or_else(|| fail("expired", "unknown or already used sign-in state"))?;
        if p.started.elapsed() >= FLOW_TTL {
            return Err(fail("expired", "sign-in took longer than five minutes"));
        }
        let same_browser = binding.is_some_and(|b| {
            crate::web::constant_time_eq(
                crate::auth::sha256_hex(b).as_bytes(),
                p.binding_hash.as_bytes(),
            )
        });
        if !same_browser {
            return Err(fail(
                "browser",
                "callback came from a different browser than the sign-in",
            ));
        }
        if p.issuer != cfg.issuer || p.client_id != cfg.client_id || p.redirect != cfg.redirect_url
        {
            return Err(fail("expired", "sign-on settings changed during sign-in"));
        }
        if code.is_empty() || code.len() > 4096 {
            return Err(fail("provider", "provider sent no usable code"));
        }
        let meta = self
            .metadata(cfg)
            .map_err(|e| fail("provider", format!("discovery: {e}")))?;
        let secret = cfg
            .client_secret()
            .map_err(|e| fail("config", format!("client secret: {e}")))?;
        let basic = b64_encode(
            format!("{}:{}", pct(&cfg.client_id), pct(&secret)).as_bytes(),
            B64STD,
            true,
        );
        let mut r = agent()
            .post(&meta.token_endpoint)
            .header("Authorization", &format!("Basic {basic}"))
            .header("Accept", "application/json")
            .send_form([
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", p.redirect.as_str()),
                ("code_verifier", p.verifier.as_str()),
            ])
            .map_err(|e| fail("provider", format!("token endpoint: {e}")))?;
        let status = r.status().as_u16();
        let body =
            read_body(&mut r).map_err(|e| fail("provider", format!("token endpoint: {e}")))?;
        let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        if status != 200 {
            return Err(fail(
                "provider",
                format!(
                    "token endpoint HTTP {status}: {} {}",
                    printable(v["error"].as_str().unwrap_or("")),
                    printable(v["error_description"].as_str().unwrap_or(""))
                ),
            ));
        }
        let token = v["id_token"].as_str().ok_or_else(|| {
            fail(
                "provider",
                "token response has no id_token (is the openid scope requested?)",
            )
        })?;
        let expect = Expect {
            issuer: &cfg.issuer,
            client_id: &cfg.client_id,
            nonce: &p.nonce,
            now_s: chrono::Utc::now().timestamp(),
            groups_claim: &cfg.groups_claim,
        };
        let check = |refresh| -> Result<Identity, Failure> {
            let keys = self
                .jwks(&meta.jwks_uri, refresh)
                .map_err(|e| fail("provider", format!("signing keys: {e}")))?;
            verify_id_token(token, &keys, &expect).map_err(|e| match e {
                TokenError::NoKey => fail("token", "no signing key fits the token"),
                TokenError::Bad(d) => fail("token", d),
            })
        };
        // A key rotation shows up as an unknown key: refetch once.
        match check(false) {
            Err(f) if f.detail == "no signing key fits the token" => check(true),
            r => r,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
