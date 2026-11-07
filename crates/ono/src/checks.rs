//! Service checks: HTTP(S) status and content, TCP ports, TLS certificate
//! validity and expiry, DNS resolution (system resolver or a given server).
//!
//! Checks are defined by administrators and run from this machine on a
//! schedule. Probes are bounded: one connection per check, a timeout for
//! each, at most 1 MiB of an HTTP body read, at most five redirects.

mod dns;

use crate::log;
use ono_store::{NewService, ServiceResult, ServiceRow, Store, now_ms};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// Per-kind settings, stored as JSON with the check.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Options {
    /// http: accepted status codes; empty = 200-399.
    pub expect_status: Vec<u16>,
    /// http: text the response body must contain (first 1 MiB).
    pub keyword: String,
    /// http: "GET" or "HEAD".
    pub method: String,
    /// http, tls: accept certificates that are not trusted (self-signed,
    /// private CA, wrong name). Expiry is still reported.
    pub insecure: bool,
    /// tls: warn this many days before the certificate expires.
    pub warn_days: u32,
    /// dns: "A" or "AAAA".
    pub record: String,
    /// dns: server to ask ("192.168.1.1" or "192.168.1.1:53"); empty = the
    /// system resolver.
    pub server: String,
    /// dns: at least one answer must be one of these addresses.
    pub expect: Vec<String>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            expect_status: Vec::new(),
            keyword: String::new(),
            method: "GET".into(),
            insecure: false,
            warn_days: 14,
            record: "A".into(),
            server: String::new(),
            expect: Vec::new(),
        }
    }
}

impl Options {
    pub fn parse(json: &str) -> Result<Self, String> {
        if json.trim().is_empty() {
            return Ok(Self::default());
        }
        serde_json::from_str(json).map_err(|e| format!("options: {e}"))
    }

    fn warn_ms(&self) -> i64 {
        i64::from(self.warn_days.min(365)) * 86_400_000
    }
}

/// Split "host:port" / "[v6]:port"; `default` when no port is given.
pub fn host_port(target: &str, default: Option<u16>) -> Result<(String, u16), String> {
    let t = target.trim();
    let bad = || format!("{t}: expected host:port");
    let (host, port) = if let Some(rest) = t.strip_prefix('[') {
        let (h, after) = rest.split_once(']').ok_or_else(bad)?;
        match after.strip_prefix(':') {
            Some(p) => (h, Some(p)),
            None if after.is_empty() => (h, None),
            None => return Err(bad()),
        }
    } else if t.matches(':').count() > 1 {
        return Err(format!(
            "{t}: put IPv6 addresses in brackets, e.g. [2001:db8::1]:443"
        ));
    } else {
        match t.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (t, None),
        }
    };
    let port = match port {
        Some(p) => p.parse::<u16>().map_err(|_| bad())?,
        None => default.ok_or_else(bad)?,
    };
    let host_ok = !host.is_empty()
        && host.len() <= 253
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-_:".contains(c));
    if !host_ok || port == 0 {
        return Err(bad());
    }
    Ok((host.to_string(), port))
}

fn dns_name_ok(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 253
        && n.trim_end_matches('.').split('.').all(|l| {
            (1..=63).contains(&l.len())
                && l.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
}

/// Check a definition before it is stored.
pub fn validate(kind: &str, target: &str, o: &Options) -> Result<(), String> {
    match kind {
        "http" => {
            crate::oidc::origin(target)
                .ok_or("target: an http:// or https:// URL without user:password@")?;
            if !o.expect_status.iter().all(|s| (100..=599).contains(s))
                || o.expect_status.len() > 20
            {
                return Err("expect_status: up to 20 codes from 100-599".into());
            }
            if o.keyword.chars().count() > 200 {
                return Err("keyword: at most 200 characters".into());
            }
            if !matches!(o.method.as_str(), "GET" | "HEAD") {
                return Err("method: GET or HEAD".into());
            }
            if o.method == "HEAD" && !o.keyword.is_empty() {
                return Err("keyword needs method GET".into());
            }
        }
        "tcp" => {
            host_port(target, None)?;
        }
        "tls" => {
            host_port(target, Some(443))?;
            if o.warn_days > 365 {
                return Err("warn_days: at most 365".into());
            }
        }
        "dns" => {
            if !dns_name_ok(target) {
                return Err("target: a DNS name such as www.example.com".into());
            }
            if !matches!(o.record.as_str(), "A" | "AAAA") {
                return Err("record: A or AAAA".into());
            }
            if !o.server.is_empty() {
                dns::server_addr(&o.server)?;
            }
            if o.expect.len() > 20
                || o.expect
                    .iter()
                    .any(|a| a.parse::<std::net::IpAddr>().is_err())
            {
                return Err("expect: up to 20 IP addresses".into());
            }
        }
        _ => return Err("kind must be http, tcp, tls or dns".into()),
    }
    Ok(())
}

fn connect(host: &str, port: u16, timeout: Duration) -> Result<(TcpStream, u64), String> {
    let started = Instant::now();
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve {host}: {e}"))?
        .take(4)
        .collect();
    let mut last = format!("cannot resolve {host}");
    for a in addrs {
        let left = timeout.saturating_sub(started.elapsed());
        if left.is_zero() {
            return Err("timed out".into());
        }
        match TcpStream::connect_timeout(&a, left) {
            Ok(s) => return Ok((s, started.elapsed().as_millis() as u64)),
            Err(e) => last = net_error(&e),
        }
    }
    Err(last)
}

fn net_error(e: &std::io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        ConnectionRefused => "connection refused".into(),
        TimedOut | WouldBlock => "timed out".into(),
        ConnectionReset => "connection reset".into(),
        HostUnreachable => "host unreachable".into(),
        NetworkUnreachable => "network unreachable".into(),
        _ => e.to_string(),
    }
}

fn result(ok: bool, rtt: Option<u64>, detail: impl Into<String>) -> ServiceResult {
    ServiceResult {
        ok,
        rtt_ms: rtt.map(|r| r as i64),
        detail: detail.into(),
        cert_expires_ms: None,
    }
}

fn check_tcp(target: &str, timeout: Duration) -> ServiceResult {
    match host_port(target, None).and_then(|(h, p)| connect(&h, p, timeout)) {
        Ok((_, ms)) => result(true, Some(ms), "port open"),
        Err(e) => result(false, None, e),
    }
}

fn human_bytes(n: usize) -> String {
    if n < 1024 {
        format!("{n} B")
    } else if n < 1024 * 1024 {
        format!("{:.1} kB", n as f64 / 1024.0)
    } else {
        format!("{:.1} MB", n as f64 / 1024.0 / 1024.0)
    }
}

fn check_http(target: &str, o: &Options, timeout: Duration) -> ServiceResult {
    let mut b = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .max_redirects(5)
        .http_status_as_error(false)
        .user_agent("open-network-observatory");
    if o.insecure {
        b = b.tls_config(
            ureq::tls::TlsConfig::builder()
                .disable_verification(true)
                .build(),
        );
    }
    let agent: ureq::Agent = b.build().into();
    let started = Instant::now();
    let res = if o.method == "HEAD" {
        agent.head(target).call()
    } else {
        agent.get(target).call()
    };
    let mut res = match res {
        Ok(r) => r,
        Err(e) => return result(false, None, http_error(&e)),
    };
    let ms = started.elapsed().as_millis() as u64;
    let status = res.status().as_u16();
    let status_ok = if o.expect_status.is_empty() {
        (200..400).contains(&status)
    } else {
        o.expect_status.contains(&status)
    };
    if !status_ok {
        return result(
            false,
            Some(ms),
            format!("HTTP {status} (unexpected status)"),
        );
    }
    if o.method == "HEAD" {
        return result(true, Some(ms), format!("HTTP {status}"));
    }
    let mut body = Vec::new();
    let read = res
        .body_mut()
        .as_reader()
        .take(1 << 20)
        .read_to_end(&mut body);
    if let Err(e) = read {
        return result(false, Some(ms), format!("HTTP {status}, body: {e}"));
    }
    if !o.keyword.is_empty() && !String::from_utf8_lossy(&body).contains(&o.keyword) {
        return result(
            false,
            Some(ms),
            format!("HTTP {status}, \"{}\" not found", o.keyword),
        );
    }
    result(
        true,
        Some(ms),
        format!("HTTP {status}, {}", human_bytes(body.len())),
    )
}

pub(crate) fn http_error(e: &ureq::Error) -> String {
    match e {
        ureq::Error::Io(io) => net_error(io),
        ureq::Error::Timeout(_) => "timed out".into(),
        ureq::Error::HostNotFound => "host not found".into(),
        ureq::Error::TooManyRedirects => "too many redirects".into(),
        other => {
            let s = other.to_string();
            if s.contains("certificate") || s.contains("Certificate") {
                format!("certificate not trusted: {s}")
            } else {
                s
            }
        }
    }
}

/// Wraps the WebPKI verifier: records its verdict and the leaf certificate
/// and lets the handshake continue, so expiry is known even when the chain
/// is not trusted. Handshake signatures are still verified.
#[derive(Debug)]
struct Capture {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    verdict: Mutex<Option<Result<(), String>>>,
    leaf: Mutex<Option<Vec<u8>>>,
}

impl rustls::client::danger::ServerCertVerifier for Capture {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let v = self
            .inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
            .map(|_| ())
            .map_err(|e| e.to_string());
        if let Ok(mut g) = self.verdict.lock() {
            *g = Some(v);
        }
        if let Ok(mut g) = self.leaf.lock() {
            *g = Some(end_entity.as_ref().to_vec());
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Certificate facts for the detail line.
struct CertInfo {
    not_after_ms: i64,
    subject: String,
    issuer: String,
}

fn cert_info(der: &[u8]) -> Option<CertInfo> {
    let (_, c) = x509_parser::parse_x509_certificate(der).ok()?;
    let cn = |n: &x509_parser::x509::X509Name| {
        n.iter_common_name()
            .next()
            .and_then(|a| a.as_str().ok())
            .map(|s| s.chars().take(80).collect::<String>())
            .unwrap_or_else(|| n.to_string().chars().take(80).collect())
    };
    Some(CertInfo {
        not_after_ms: c.validity().not_after.timestamp() * 1000,
        subject: cn(c.subject()),
        issuer: cn(c.issuer()),
    })
}

fn roots() -> Arc<rustls::RootCertStore> {
    static R: std::sync::OnceLock<Arc<rustls::RootCertStore>> = std::sync::OnceLock::new();
    R.get_or_init(|| {
        let mut r = rustls::RootCertStore::empty();
        r.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Arc::new(r)
    })
    .clone()
}

fn check_tls(target: &str, o: &Options, timeout: Duration, now: i64) -> ServiceResult {
    check_tls_with(target, o, timeout, now, roots())
}

fn check_tls_with(
    target: &str,
    o: &Options,
    timeout: Duration,
    now: i64,
    roots: Arc<rustls::RootCertStore>,
) -> ServiceResult {
    let (host, port) = match host_port(target, Some(443)) {
        Ok(v) => v,
        Err(e) => return result(false, None, e),
    };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let inner =
        match rustls::client::WebPkiServerVerifier::builder_with_provider(roots, provider.clone())
            .build()
        {
            Ok(v) => v,
            Err(e) => return result(false, None, e.to_string()),
        };
    let capture = Arc::new(Capture {
        inner,
        verdict: Mutex::new(None),
        leaf: Mutex::new(None),
    });
    let config = match rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
    {
        Ok(b) => b
            .dangerous()
            .with_custom_certificate_verifier(capture.clone())
            .with_no_client_auth(),
        Err(e) => return result(false, None, e.to_string()),
    };
    let name = match rustls::pki_types::ServerName::try_from(host.clone()) {
        Ok(n) => n,
        Err(_) => return result(false, None, format!("{host}: not a valid server name")),
    };
    let started = Instant::now();
    let (mut sock, _) = match connect(&host, port, timeout) {
        Ok(s) => s,
        Err(e) => return result(false, None, e),
    };
    let left = timeout
        .saturating_sub(started.elapsed())
        .max(Duration::from_millis(50));
    let _ = sock.set_read_timeout(Some(left));
    let _ = sock.set_write_timeout(Some(left));
    let mut conn = match rustls::ClientConnection::new(Arc::new(config), name) {
        Ok(c) => c,
        Err(e) => return result(false, None, e.to_string()),
    };
    while conn.is_handshaking() {
        if let Err(e) = conn.complete_io(&mut sock) {
            let msg = match e.kind() {
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => {
                    "TLS handshake timed out".to_string()
                }
                _ => format!("TLS handshake failed: {e}"),
            };
            return result(false, None, msg);
        }
    }
    let ms = started.elapsed().as_millis() as u64;
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    let _ = sock.flush();
    let version = conn
        .protocol_version()
        .map(|v| match v {
            rustls::ProtocolVersion::TLSv1_3 => "TLS 1.3".to_string(),
            rustls::ProtocolVersion::TLSv1_2 => "TLS 1.2".to_string(),
            other => format!("{other:?}"),
        })
        .unwrap_or_default();
    let verdict = capture.verdict.lock().ok().and_then(|g| g.clone());
    let Some(info) = capture
        .leaf
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .as_deref()
        .and_then(cert_info)
    else {
        return result(false, Some(ms), "no certificate could be read");
    };
    let days = (info.not_after_ms - now).div_euclid(86_400_000);
    let mut r = ServiceResult {
        ok: true,
        rtt_ms: Some(ms as i64),
        detail: String::new(),
        cert_expires_ms: Some(info.not_after_ms),
    };
    let who = format!("{} from {}", info.subject, info.issuer);
    if info.not_after_ms <= now {
        r.ok = false;
        r.detail = format!("certificate expired {} days ago ({who})", -days);
    } else if let Some(Err(e)) = verdict.filter(|_| !o.insecure) {
        r.ok = false;
        r.detail = format!("certificate not trusted: {e} ({who})");
    } else {
        r.detail = format!("{version}, certificate valid {days} more days ({who})");
    }
    r
}

/// Run one check now.
pub fn run(kind: &str, target: &str, o: &Options, timeout: Duration) -> ServiceResult {
    match kind {
        "http" => check_http(target, o, timeout),
        "tcp" => check_tcp(target, timeout),
        "tls" => check_tls(target, o, timeout, now_ms()),
        "dns" => dns::check(target, o, timeout),
        _ => result(false, None, "unknown check kind"),
    }
}

/// Run a stored check and record the result.
pub fn run_and_record(store: &Store, s: &ServiceRow) -> ServiceResult {
    let o = Options::parse(&s.options).unwrap_or_default();
    let timeout = Duration::from_millis(s.timeout_ms.clamp(200, 30_000) as u64);
    let r = run(&s.kind, &s.target, &o, timeout);
    let warn = (s.kind == "tls").then(|| o.warn_ms());
    if let Err(e) = store.record_service(s.id, &r, now_ms(), warn) {
        log::warn(format!("service check {}: {e}", s.name));
    }
    r
}

/// Normalise and check a definition coming from the API.
pub fn prepare(mut n: NewService) -> Result<NewService, String> {
    let o = Options::parse(&n.options)?;
    n.target = n.target.trim().to_string();
    validate(&n.kind, &n.target, &o)?;
    n.options = serde_json::to_string(&o).map_err(|e| e.to_string())?;
    Ok(n)
}

/// Run due checks every few seconds, at most 16 at a time.
pub fn spawn(store: Arc<Store>, shutdown: Arc<AtomicBool>) {
    thread::Builder::new()
        .name("ono-services".into())
        .spawn(move || {
            thread::sleep(Duration::from_secs(5));
            while !shutdown.load(Ordering::Relaxed) {
                let due = store.due_services(now_ms()).unwrap_or_default();
                if !due.is_empty() {
                    let index = AtomicUsize::new(0);
                    thread::scope(|s| {
                        for _ in 0..16.min(due.len()) {
                            s.spawn(|| {
                                while let Some(c) = due.get(index.fetch_add(1, Ordering::Relaxed)) {
                                    run_and_record(&store, c);
                                }
                            });
                        }
                    });
                }
                for _ in 0..10 {
                    if shutdown.load(Ordering::Relaxed) {
                        return;
                    }
                    thread::sleep(Duration::from_millis(300));
                }
            }
        })
        .expect("spawn service check thread");
}

#[cfg(test)]
mod tests;
