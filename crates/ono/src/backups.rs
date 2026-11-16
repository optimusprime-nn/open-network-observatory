//! Configuration backups: fetch running configurations from routers,
//! switches, firewalls and servers, normalise them so only real changes
//! count, and hand them to the store.
//!
//! - `ssh`: runs one command on the device with the system OpenSSH client
//!   (Windows 10+, Linux, FreeBSD and macOS ship one). Host keys are trusted
//!   on first use and kept in ONO's own known-hosts file. Passwords are
//!   answered through `SSH_ASKPASS` by this same binary (see
//!   [`askpass_if_requested`]), never put on a command line.
//! - `opnsense`: the OPNsense API's configuration download.
//! - `http`: GET a URL (basic authentication optional).
//! - `opnsense-local`: this machine's /conf/config.xml, when ONO runs on the
//!   firewall itself.

use crate::{
    checks,
    config::{BackupProfile, Backups, Config},
    log,
};
use ono_store::{BackupOutcome, BackupRow, CheckReason, MAX_CONFIG_BYTES, Store, now_ms};
use serde::Serialize;
use std::{
    io::Read,
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// A device type: the command that prints its configuration and lines that
/// change without a configuration change (timestamps, uptime counters).
#[derive(Debug, Serialize)]
pub struct Preset {
    pub name: &'static str,
    pub label: &'static str,
    pub command: &'static str,
    pub ignore: &'static [&'static str],
    /// Commands run first in an interactive session (paging off).
    pub setup: &'static [&'static str],
    /// The device needs an interactive session (no one-shot commands).
    pub shell: bool,
}

pub const PRESETS: &[Preset] = &[
    Preset {
        name: "cisco-ios",
        label: "Cisco IOS / IOS-XE",
        command: "show running-config",
        ignore: &[
            "Building configuration*",
            "Current configuration :*",
            "! Last configuration change at*",
            "! NVRAM config last updated at*",
            "! No configuration change since last restart*",
            "ntp clock-period *",
        ],
        setup: &["terminal length 0", "terminal width 0"],
        shell: false,
    },
    Preset {
        name: "cisco-nxos",
        label: "Cisco NX-OS",
        command: "show running-config",
        ignore: &[
            "!Command: show running-config*",
            "!Running configuration last done at*",
            "!Time:*",
            "!No configuration change since last restart*",
        ],
        setup: &["terminal length 0"],
        shell: false,
    },
    Preset {
        name: "arista-eos",
        label: "Arista EOS",
        command: "show running-config",
        ignore: &[
            "! Command: show running-config*",
            "! device: *",
            "! Time: *",
        ],
        setup: &["terminal length 0"],
        shell: false,
    },
    Preset {
        name: "juniper",
        label: "Juniper Junos (set format)",
        command: "show configuration | display set | no-more",
        ignore: &["## Last commit: *", "## Last changed: *"],
        setup: &["set cli screen-length 0"],
        shell: false,
    },
    Preset {
        name: "mikrotik",
        label: "MikroTik RouterOS",
        command: "/export",
        ignore: &["# * by RouterOS *", "# software id = *"],
        setup: &[],
        shell: false,
    },
    Preset {
        name: "vyos",
        label: "VyOS / EdgeOS",
        command: "/opt/vyatta/bin/vyatta-op-cmd-wrapper show configuration commands",
        ignore: &[],
        setup: &[],
        shell: false,
    },
    Preset {
        name: "fortigate",
        label: "FortiGate",
        command: "show",
        ignore: &["#conf_file_ver=*"],
        setup: &[],
        shell: false,
    },
    Preset {
        name: "pfsense",
        label: "pfSense (config.xml over SSH)",
        command: "cat /cf/conf/config.xml",
        ignore: &[],
        setup: &[],
        shell: false,
    },
    Preset {
        name: "opnsense",
        label: "OPNsense (config.xml over SSH)",
        command: "cat /conf/config.xml",
        ignore: &[],
        setup: &[],
        shell: false,
    },
    Preset {
        name: "cisco-asa",
        label: "Cisco ASA / FTD (interactive)",
        command: "show running-config",
        ignore: &[
            ": Written by *",
            ": Saved",
            ": Serial Number:*",
            ": Hardware:*",
        ],
        setup: &["terminal pager 0"],
        shell: true,
    },
    Preset {
        name: "aruba-switch",
        label: "HPE Aruba / ProCurve switch (interactive)",
        command: "show running-config",
        ignore: &["Running configuration:"],
        setup: &["no page"],
        shell: true,
    },
    Preset {
        name: "cisco-sb",
        label: "Cisco Small Business / Ubiquiti EdgeSwitch (interactive)",
        command: "show running-config",
        ignore: &[],
        setup: &["terminal datadump", "terminal length 0"],
        shell: true,
    },
    Preset {
        name: "linux",
        label: "Linux / Unix server (set the command)",
        command: "",
        ignore: &[],
        setup: &[],
        shell: false,
    },
];

pub fn preset(name: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|p| p.name == name)
}

/// Whole-line match with `*` standing for any run of characters.
pub fn glob(pattern: &str, line: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == line;
    }
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if !line.starts_with(first) || line.len() < first.len() + last.len() {
        return false;
    }
    let mut rest = &line[first.len()..];
    for mid in &parts[1..parts.len() - 1] {
        match rest.find(mid) {
            Some(i) => rest = &rest[i + mid.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

/// Text as stored and compared: UTF-8 (invalid bytes replaced), `\n` line
/// ends, no trailing spaces, no control characters or terminal escapes,
/// ignored lines dropped, no blank lines at either end, a final newline.
pub fn normalise(raw: &[u8], ignore: &[&str]) -> String {
    let text = String::from_utf8_lossy(raw);
    let mut out: Vec<String> = Vec::new();
    for line in text.split('\n') {
        let mut clean = String::with_capacity(line.len());
        let mut chars = line.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\x1b' {
                // CSI sequence: ESC [ params final-byte.
                if chars.peek() == Some(&'[') {
                    chars.next();
                    for d in chars.by_ref() {
                        if ('@'..='~').contains(&d) {
                            break;
                        }
                    }
                }
                continue;
            }
            if c == '\t' || !c.is_control() {
                clean.push(c);
            }
        }
        let clean = clean.trim_end().to_string();
        let t = clean.trim_start();
        if ignore.iter().any(|p| glob(p, t)) {
            continue;
        }
        out.push(clean);
    }
    while out.first().is_some_and(|l| l.is_empty()) {
        out.remove(0);
    }
    while out.last().is_some_and(|l| l.is_empty()) {
        out.pop();
    }
    if out.is_empty() {
        return String::new();
    }
    let mut s = out.join("\n");
    s.push('\n');
    s
}

fn ignore_list(p: &BackupProfile) -> Vec<&str> {
    let mut v: Vec<&str> = preset(&p.preset).map_or(&[][..], |x| x.ignore).to_vec();
    v.extend(p.ignore_lines.iter().map(String::as_str));
    v
}

fn timeout(p: &BackupProfile) -> Duration {
    Duration::from_secs(if p.timeout_seconds == 0 {
        60
    } else {
        p.timeout_seconds
    })
}

/// Check a job's target against its profile's kind.
pub fn validate_target(p: &BackupProfile, target: &str) -> Result<(), String> {
    match p.kind.as_str() {
        "ssh" => {
            let port = if p.port == 0 { 22 } else { p.port };
            let (host, _) = checks::host_port(target, Some(port))?;
            if host.starts_with('-') {
                return Err(format!("{target}: not a host name"));
            }
            Ok(())
        }
        "opnsense" => opnsense_url(target).map(|_| ()),
        "http" => http_url(target).map(|_| ()),
        "opnsense-local" => Ok(()),
        k => Err(format!("unknown profile kind {k}")),
    }
}

fn http_url(target: &str) -> Result<String, String> {
    let t = target.trim();
    let rest = t
        .strip_prefix("https://")
        .or_else(|| t.strip_prefix("http://"))
        .ok_or_else(|| format!("{t}: expected an http:// or https:// URL"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(format!(
            "{t}: expected http(s)://host/path, credentials belong in the profile"
        ));
    }
    if t.contains(char::is_whitespace) {
        return Err(format!("{t}: URL contains spaces"));
    }
    Ok(t.to_string())
}

/// The OPNsense configuration download for a host, `host:port` or base URL.
pub fn opnsense_url(target: &str) -> Result<String, String> {
    let t = target.trim().trim_end_matches('/');
    let base = if t.starts_with("https://") || t.starts_with("http://") {
        http_url(t)?
    } else {
        let (host, port) = checks::host_port(t, Some(443))?;
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        };
        if port == 443 {
            format!("https://{host}")
        } else {
            format!("https://{host}:{port}")
        }
    };
    Ok(format!("{base}/api/core/backup/download/this"))
}

/// Answer OpenSSH's password prompt when this binary runs as its
/// `SSH_ASKPASS` helper. Returns None for a normal start.
pub fn askpass_if_requested() -> Option<ExitCode> {
    std::env::var_os("ONO_ASKPASS")?;
    let prompt = std::env::args().nth(1).unwrap_or_default();
    let secret = std::env::var("ONO_ASKPASS_SECRET").unwrap_or_default();
    Some(match askpass_answer(&prompt, &secret) {
        Some(s) => {
            println!("{s}");
            ExitCode::SUCCESS
        }
        None => ExitCode::FAILURE,
    })
}

/// Only password prompts are answered: a host-key or other yes/no question
/// gets no reply, so ssh gives up.
pub fn askpass_answer<'a>(prompt: &str, secret: &'a str) -> Option<&'a str> {
    let p = prompt.to_lowercase();
    (!secret.is_empty() && (p.contains("password") || p.contains("passcode"))).then_some(secret)
}

/// The OpenSSH command line (program arguments) and extra environment.
pub fn ssh_command(
    program: &str,
    known_hosts: &Path,
    p: &BackupProfile,
    target: &str,
    secret: &str,
    shell: bool,
) -> Result<Command, String> {
    let port = if p.port == 0 { 22 } else { p.port };
    let (host, port) = checks::host_port(target, Some(port))?;
    if host.starts_with('-') {
        return Err(format!("{target}: not a host name"));
    }
    let command = main_command(p);
    if command.is_empty() {
        return Err(format!("profile {}: no command", p.name));
    }
    let secs = timeout(p).as_secs().clamp(5, 30);
    let mut c = Command::new(program);
    // A shell session gets a terminal (-tt: even though stdin is a pipe);
    // a single command gets none.
    c.args(["-F", "none", if shell { "-tt" } else { "-T" }, "-x", "-a"]);
    let mut opt = |kv: String| {
        c.arg("-o").arg(kv);
    };
    opt("StrictHostKeyChecking=accept-new".into());
    opt(format!("UserKnownHostsFile={}", known_hosts.display()));
    opt(format!("ConnectTimeout={secs}"));
    opt("ServerAliveInterval=15".into());
    opt("ServerAliveCountMax=3".into());
    opt("NumberOfPasswordPrompts=1".into());
    opt("ClearAllForwardings=yes".into());
    let mut methods = Vec::new();
    if !p.key_file.is_empty() {
        opt("IdentitiesOnly=yes".into());
        methods.push("publickey");
    }
    if !secret.is_empty() {
        methods.extend(["keyboard-interactive", "password"]);
        opt("BatchMode=no".into());
    } else {
        opt("BatchMode=yes".into());
        if p.key_file.is_empty() {
            // The ONO account's own default keys or agent.
            methods.push("publickey");
        }
    }
    opt(format!("PreferredAuthentications={}", methods.join(",")));
    if p.legacy_algorithms {
        opt("HostKeyAlgorithms=+ssh-rsa".into());
        opt("PubkeyAcceptedAlgorithms=+ssh-rsa".into());
        opt("KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1".into());
    }
    if !p.key_file.is_empty() {
        c.arg("-i").arg(&p.key_file);
    }
    c.arg("-p").arg(port.to_string());
    c.arg("-l").arg(&p.username);
    c.arg("--").arg(host);
    if shell {
        // The device's own CLI starts; the command is typed (session.rs).
        c.env("TERM", "vt100");
    } else {
        c.arg(command);
    }
    if !secret.is_empty() {
        let exe = std::env::current_exe().map_err(|e| format!("askpass: {e}"))?;
        c.env("SSH_ASKPASS", exe)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("ONO_ASKPASS", "1")
            .env("ONO_ASKPASS_SECRET", secret);
        if std::env::var_os("DISPLAY").is_none() {
            // Older OpenSSH only uses askpass with a display set.
            c.env("DISPLAY", "none:0");
        }
    } else {
        c.env_remove("ONO_ASKPASS_SECRET");
    }
    Ok(c)
}

/// The command that shows the configuration.
fn main_command(p: &BackupProfile) -> &str {
    if p.command.is_empty() {
        preset(&p.preset).map_or("", |x| x.command)
    } else {
        p.command.as_str()
    }
}

/// Run an interactive session: type the profile's commands into the
/// device's CLI and keep the configuration command's output.
pub fn run_session(
    mut c: Command,
    script: &session::Script,
    limit: Duration,
    max: usize,
) -> Result<Vec<u8>, String> {
    c.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    let program = c.get_program().to_string_lossy().into_owned();
    let mut child = c.spawn().map_err(|e| format!("{program}: {e}"))?;
    let mut stdin = child.stdin.take().expect("piped");
    let mut stdout = child.stdout.take().expect("piped");
    let err = bounded_reader(child.stderr.take().expect("piped"), 16 * 1024);
    let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(64);
    let reader = thread::spawn(move || {
        let mut chunk = [0u8; 16 * 1024];
        loop {
            match stdout.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send(chunk[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let result = session::drive(&rx, &mut stdin, script, Instant::now() + limit, max);
    drop(stdin);
    // Give the device a moment to log out, then make sure ssh is gone.
    let stop = Instant::now() + Duration::from_secs(5);
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if Instant::now() < stop => {
                // Keep draining so the device is never blocked on output.
                while rx.try_recv().is_ok() {}
                thread::sleep(Duration::from_millis(50));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    drop(rx);
    let _ = reader.join();
    let (stderr, _) = err.join().unwrap_or_default();
    result.map_err(|e| {
        let msg = String::from_utf8_lossy(&stderr);
        let last = msg
            .lines()
            .map(str::trim)
            .rfind(|l| !l.is_empty())
            .unwrap_or("");
        match status.and_then(|s| s.code()) {
            Some(code) if code != 0 && !last.is_empty() => {
                format!("{e} (ssh exited with {code}: {last})")
            }
            _ => e,
        }
    })
}

/// Read a stream into memory up to `max` bytes, draining (and counting) the
/// rest so the child never blocks on a full pipe.
fn bounded_reader(
    mut r: impl Read + Send + 'static,
    max: usize,
) -> thread::JoinHandle<(Vec<u8>, bool)> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        let mut over = false;
        loop {
            match r.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let room = max.saturating_sub(buf.len());
                    if n > room {
                        over = true;
                    }
                    buf.extend_from_slice(&chunk[..n.min(room)]);
                }
            }
        }
        (buf, over)
    })
}

/// Run a command with a deadline; stdout is bounded to `max` bytes.
pub fn run_bounded(mut c: Command, limit: Duration, max: usize) -> Result<Vec<u8>, String> {
    c.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW: no console flashing up under a service or GUI.
        c.creation_flags(0x0800_0000);
    }
    let program = c.get_program().to_string_lossy().into_owned();
    let mut child = c.spawn().map_err(|e| format!("{program}: {e}"))?;
    let out = bounded_reader(child.stdout.take().expect("piped"), max);
    let err = bounded_reader(child.stderr.take().expect("piped"), 16 * 1024);
    let deadline = Instant::now() + limit;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("timed out after {} s", limit.as_secs()));
            }
            Ok(None) => thread::sleep(Duration::from_millis(50)),
            Err(e) => return Err(e.to_string()),
        }
    };
    let (stdout, over) = out.join().unwrap_or_default();
    let (stderr, _) = err.join().unwrap_or_default();
    if !status.success() {
        let msg = String::from_utf8_lossy(&stderr);
        let last = msg
            .lines()
            .map(str::trim)
            .rfind(|l| !l.is_empty())
            .unwrap_or("");
        let code = status
            .code()
            .map_or_else(|| "a signal".to_string(), |c| c.to_string());
        return Err(if last.is_empty() {
            format!("exited with {code}")
        } else {
            format!("exited with {code}: {last}")
        });
    }
    if over {
        return Err("configuration larger than 8 MiB".into());
    }
    Ok(stdout)
}

fn fetch_http(
    url: &str,
    user: &str,
    secret: &str,
    insecure: bool,
    limit: Duration,
) -> Result<Vec<u8>, String> {
    let mut b = ureq::Agent::config_builder()
        .timeout_global(Some(limit))
        .max_redirects(0)
        .http_status_as_error(false)
        .user_agent("open-network-observatory");
    if insecure {
        b = b.tls_config(
            ureq::tls::TlsConfig::builder()
                .disable_verification(true)
                .build(),
        );
    }
    let agent: ureq::Agent = b.build().into();
    let mut req = agent.get(url);
    if !user.is_empty() {
        let token = crate::oidc::b64_std(format!("{user}:{secret}").as_bytes());
        req = req.header("Authorization", format!("Basic {token}"));
    }
    let mut res = req.call().map_err(|e| checks::http_error(&e))?;
    let status = res.status().as_u16();
    if status == 401 || status == 403 {
        return Err(format!("HTTP {status}: credentials refused"));
    }
    if !(200..300).contains(&status) {
        return Err(format!("HTTP {status}"));
    }
    let mut body = Vec::new();
    res.body_mut()
        .as_reader()
        .take(MAX_CONFIG_BYTES as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|e| format!("reading the response: {e}"))?;
    if body.len() > MAX_CONFIG_BYTES {
        return Err("configuration larger than 8 MiB".into());
    }
    Ok(body)
}

/// Where the OPNsense configuration lives on the firewall itself.
pub const OPNSENSE_CONFIG: &str = "/conf/config.xml";

/// Fetch and normalise one configuration.
pub fn fetch(
    cfg: &Backups,
    known_hosts: &Path,
    p: &BackupProfile,
    target: &str,
) -> Result<String, String> {
    validate_target(p, target)?;
    let secret = p.secret()?;
    let limit = timeout(p);
    let raw = match p.kind.as_str() {
        "ssh" if p.shell() => {
            let enable = p.enable_secret()?;
            let script = session::Script {
                enable: p.enable.then_some(enable.as_str()),
                setup: if p.setup_commands.is_empty() {
                    preset(&p.preset).map_or(&[][..], |x| x.setup).to_vec()
                } else {
                    p.setup_commands.iter().map(String::as_str).collect()
                },
                command: main_command(p),
                prompt: (!p.prompt.is_empty()).then_some(p.prompt.as_str()),
                secrets: vec![&secret, &enable],
            };
            run_session(
                ssh_command(&cfg.ssh_program, known_hosts, p, target, &secret, true)?,
                &script,
                limit,
                MAX_CONFIG_BYTES,
            )?
        }
        "ssh" => run_bounded(
            ssh_command(&cfg.ssh_program, known_hosts, p, target, &secret, false)?,
            limit,
            MAX_CONFIG_BYTES,
        )?,
        "opnsense" => {
            let body = fetch_http(
                &opnsense_url(target)?,
                &p.username,
                &secret,
                p.insecure,
                limit,
            )?;
            if !String::from_utf8_lossy(&body[..body.len().min(4096)]).contains("<opnsense") {
                return Err("the response is not an OPNsense configuration (check the API key's backup privilege)".into());
            }
            body
        }
        "http" => fetch_http(&http_url(target)?, &p.username, &secret, p.insecure, limit)?,
        "opnsense-local" => {
            let f = std::fs::File::open(OPNSENSE_CONFIG)
                .map_err(|e| format!("{OPNSENSE_CONFIG}: {e}"))?;
            let mut v = Vec::new();
            f.take(MAX_CONFIG_BYTES as u64 + 1)
                .read_to_end(&mut v)
                .map_err(|e| format!("{OPNSENSE_CONFIG}: {e}"))?;
            if v.len() > MAX_CONFIG_BYTES {
                return Err("configuration larger than 8 MiB".into());
            }
            v
        }
        k => return Err(format!("unknown profile kind {k}")),
    };
    let text = normalise(&raw, &ignore_list(p));
    if text.is_empty() {
        return Err("the device returned no configuration".into());
    }
    Ok(text)
}

/// Fetch a job now and record the result.
pub fn run_and_record(
    store: &Store,
    cfg: &Backups,
    known_hosts: &Path,
    job: &BackupRow,
) -> Result<BackupOutcome, String> {
    let result = match cfg.profile(&job.profile) {
        Some(p) => fetch(cfg, known_hosts, p, &job.target),
        None => Err(format!("no backup profile named {}", job.profile)),
    };
    if let Err(e) = &result {
        log::warn(format!("backup {}: {e}", job.name));
    }
    let outcome = store
        .record_backup(
            job.id,
            result.as_deref().map_err(String::as_str),
            now_ms(),
            cfg.keep_versions,
        )
        .map_err(|e| e.to_string())?;
    if matches!(outcome, BackupOutcome::Changed { .. }) {
        // A new configuration: check it against the compliance rules.
        if let Err(e) =
            store.check_compliance(Some(job.id), None, CheckReason::NewVersion, now_ms())
        {
            log::warn(format!("compliance check of {}: {e}", job.name));
        }
    }
    Ok(outcome)
}

/// Known-hosts file: configured, else next to the database.
pub fn known_hosts_path(cfg: &Config, config_path: &Path) -> PathBuf {
    if cfg.backups.known_hosts.is_empty() {
        cfg.db_path(config_path).parent().map_or_else(
            || PathBuf::from("backup_known_hosts"),
            |d| d.join("backup_known_hosts"),
        )
    } else {
        PathBuf::from(&cfg.backups.known_hosts)
    }
}

/// Fetch due backups every minute, at most 4 at a time.
pub fn spawn(
    config: Arc<RwLock<Config>>,
    store: Arc<Store>,
    known_hosts: PathBuf,
    shutdown: Arc<AtomicBool>,
) {
    thread::Builder::new()
        .name("ono-backups".into())
        .spawn(move || {
            thread::sleep(Duration::from_secs(20));
            while !shutdown.load(Ordering::Relaxed) {
                let cfg = config.read().map(|c| c.backups.clone()).unwrap_or_default();
                if cfg.enabled {
                    let due = store.due_backups(now_ms()).unwrap_or_default();
                    let index = AtomicUsize::new(0);
                    thread::scope(|s| {
                        for _ in 0..4.min(due.len()) {
                            s.spawn(|| {
                                while let Some(j) = due.get(index.fetch_add(1, Ordering::Relaxed)) {
                                    if shutdown.load(Ordering::Relaxed) {
                                        return;
                                    }
                                    let _ = run_and_record(&store, &cfg, &known_hosts, j);
                                }
                            });
                        }
                    });
                }
                for _ in 0..200 {
                    if shutdown.load(Ordering::Relaxed) {
                        return;
                    }
                    thread::sleep(Duration::from_millis(300));
                }
            }
        })
        .expect("spawn backup thread");
}

pub mod session;

#[cfg(test)]
mod tests;
