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
}
