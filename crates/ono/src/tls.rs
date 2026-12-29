//! HTTPS for the dashboard: configured certificate, or a generated
//! self-signed one stored next to the config file.

use std::path::{Path, PathBuf};

/// Certificate and key paths to use, generating a self-signed pair when
/// none is configured and none was generated before.
pub fn ensure_cert(
    cert: &str,
    key: &str,
    config_path: &Path,
) -> Result<(PathBuf, PathBuf), String> {
    if !cert.is_empty() || !key.is_empty() {
        let (c, k) = (PathBuf::from(cert), PathBuf::from(key));
        for p in [&c, &k] {
            if !p.exists() {
                return Err(format!("TLS file not found: {}", p.display()));
            }
        }
        return Ok((c, k));
    }
    let dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let (c, k) = (dir.join("ono-tls-cert.pem"), dir.join("ono-tls-key.pem"));
    if c.exists() && k.exists() {
        return Ok((c, k));
    }
    let mut names = vec!["localhost".to_string()];
    if let Ok(h) = hostname() {
        names.push(h);
    }
    names.extend(
        crate::net::local_addresses()
            .into_iter()
            .map(|a| a.to_string()),
    );
    names.sort();
    names.dedup();
    let generated = rcgen::generate_simple_self_signed(names)
        .map_err(|e| format!("generate certificate: {e}"))?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    std::fs::write(&c, generated.cert.pem()).map_err(|e| format!("{}: {e}", c.display()))?;
    write_private(&k, generated.signing_key.serialize_pem().as_bytes())?;
    crate::log::info(format!(
        "generated self-signed TLS certificate {}",
        c.display()
    ));
    Ok((c, k))
}

/// Serve a renewed certificate without a restart: whenever the files'
/// contents change, load them into the running server. A pair that does not
/// load (half written, or a key that does not match) leaves the certificate
/// in use alone and is tried again.
pub async fn follow_renewals(
    tls: axum_server::tls_rustls::RustlsConfig,
    cert: PathBuf,
    key: PathBuf,
    every: std::time::Duration,
) {
    let read = async || {
        let c = tokio::fs::read(&cert).await.ok()?;
        Some((c, tokio::fs::read(&key).await.ok()?))
    };
    // Loaded once at the first check too: the files may have changed between
    // the server's start and now.
    let mut serving = None;
    let mut failed = None;
    loop {
        tokio::time::sleep(every).await;
        let Some(now) = read().await else { continue };
        if serving.as_ref() == Some(&now) {
            continue;
        }
        match tls.reload_from_pem(now.0.clone(), now.1.clone()).await {
            Ok(()) => {
                if serving.is_some() {
                    crate::log::info(format!("reloaded TLS certificate {}", cert.display()));
                }
                serving = Some(now);
                failed = None;
            }
            // Say so once per pair, not every minute.
            Err(e) if failed.as_ref() != Some(&now) => {
                crate::log::warn(format!(
                    "TLS certificate {} changed but does not load, keeping the one in use: {e}",
                    cert.display()
                ));
                failed = Some(now);
            }
            Err(_) => {}
        }
    }
}

fn hostname() -> Result<String, ()> {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .or_else(|_| std::fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()))
        .map_err(|_| ())
        .and_then(|h| {
            if h.is_empty() {
                Err(())
            } else {
                Ok(h.to_lowercase())
            }
        })
}

/// Write the private key readable by the owner only (Unix); on Windows the
/// ProgramData ACLs of the service directory apply.
fn write_private(path: &Path, data: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        f.write_all(data).map_err(|e| e.to_string())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, data).map_err(|e| format!("{}: {e}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_once_and_reuses() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("ono.toml");
        let (c, k) = ensure_cert("", "", &cfg).unwrap();
        let first = std::fs::read_to_string(&c).unwrap();
        assert!(first.contains("BEGIN CERTIFICATE"));
        assert!(std::fs::read_to_string(&k).unwrap().contains("PRIVATE KEY"));
        let (c2, _) = ensure_cert("", "", &cfg).unwrap();
        assert_eq!(std::fs::read_to_string(c2).unwrap(), first);
        assert!(ensure_cert("missing.pem", "missing.key", &cfg).is_err());
    }

    /// The certificate a client is shown.
    fn served(addr: std::net::SocketAddr) -> Vec<u8> {
        use std::io::Write;
        #[derive(Debug)]
        struct Any;
        impl rustls::client::danger::ServerCertVerifier for Any {
            fn verify_server_cert(
                &self,
                _: &rustls::pki_types::CertificateDer<'_>,
                _: &[rustls::pki_types::CertificateDer<'_>],
                _: &rustls::pki_types::ServerName<'_>,
                _: &[u8],
                _: rustls::pki_types::UnixTime,
            ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }
            fn verify_tls12_signature(
                &self,
                _: &[u8],
                _: &rustls::pki_types::CertificateDer<'_>,
                _: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn verify_tls13_signature(
                &self,
                _: &[u8],
                _: &rustls::pki_types::CertificateDer<'_>,
                _: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error>
            {
                Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
            }
            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                rustls::crypto::ring::default_provider()
                    .signature_verification_algorithms
                    .supported_schemes()
            }
        }
        let cfg = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(Any))
            .with_no_client_auth();
        let conn = rustls::ClientConnection::new(
            std::sync::Arc::new(cfg),
            "localhost".try_into().unwrap(),
        )
        .unwrap();
        let mut s = rustls::StreamOwned::new(conn, std::net::TcpStream::connect(addr).unwrap());
        s.write_all(b"GET / HTTP/1.0\r\n\r\n").unwrap();
        s.conn.peer_certificates().unwrap()[0].to_vec()
    }

    #[test]
    fn a_renewed_certificate_is_served_without_a_restart() {
        use std::time::{Duration, Instant};
        let _ = rustls::crypto::ring::default_provider().install_default();
        let make = || rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let (old, new) = (make(), make());
        let dir = tempfile::tempdir().unwrap();
        let (c, k) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
        std::fs::write(&c, old.cert.pem()).unwrap();
        std::fs::write(&k, old.signing_key.serialize_pem()).unwrap();

        let rt = tokio::runtime::Runtime::new().unwrap();
        let tls = rt
            .block_on(axum_server::tls_rustls::RustlsConfig::from_pem_file(&c, &k))
            .unwrap();
        rt.spawn(follow_renewals(
            tls.clone(),
            c.clone(),
            k.clone(),
            Duration::from_millis(20),
        ));
        let handle = axum_server::Handle::new();
        let server = axum_server::bind_rustls("127.0.0.1:0".parse().unwrap(), tls)
            .handle(handle.clone())
            .serve(axum::Router::new().into_make_service());
        rt.spawn(server);
        let addr = rt.block_on(handle.listening()).unwrap();
        assert_eq!(served(addr), old.cert.der().to_vec());

        // The key first, as the plugin writes them: the pair does not match
        // yet, so the old certificate stays.
        std::fs::write(&k, new.signing_key.serialize_pem()).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(served(addr), old.cert.der().to_vec());

        std::fs::write(&c, new.cert.pem()).unwrap();
        let end = Instant::now() + Duration::from_secs(10);
        while served(addr) != new.cert.der().to_vec() {
            assert!(
                Instant::now() < end,
                "the renewed certificate is not served"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
