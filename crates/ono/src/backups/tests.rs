use super::*;
use crate::config::{BackupProfile, Backups, Config};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;

fn profile(kind: &str) -> BackupProfile {
    BackupProfile {
        name: "p".into(),
        kind: kind.into(),
        preset: if kind == "ssh" {
            "cisco-ios".into()
        } else {
            String::new()
        },
        username: "backup".into(),
        ..Default::default()
    }
}

fn args(c: &Command) -> Vec<String> {
    c.get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect()
}

fn env(c: &Command, key: &str) -> Option<String> {
    c.get_envs()
        .find(|(k, _)| *k == key)
        .and_then(|(_, v)| v.map(|v| v.to_string_lossy().into_owned()))
}

#[test]
fn globs() {
    assert!(glob("abc", "abc"));
    assert!(!glob("abc", "abcd"));
    assert!(glob(
        "! Last configuration change at*",
        "! Last configuration change at 10:00 UTC"
    ));
    assert!(glob(
        "# * by RouterOS *",
        "# 2026-01-02 10:00:00 by RouterOS 7.16"
    ));
    assert!(!glob("# * by RouterOS *", "# software id = X"));
    assert!(glob("*", ""));
    assert!(glob("a*a", "aa"));
    assert!(!glob("a*a", "a"));
    assert!(glob("*x*y*", "1x2y3"));
    assert!(!glob("*x*y*", "1y2x3"));
}

#[test]
fn normalising_drops_noise_only() {
    let raw = b"\r\nBuilding configuration...\r\n\r\nCurrent configuration : 1234 bytes\r\n!\r\n! Last configuration change at 10:00:01 UTC Mon Jan 5 2026 by admin\r\nhostname sw1   \r\n\x1b[1minterface\x1b[0m Gi0/1\x07\r\n\tdescription \xff uplink\r\nntp clock-period 36028\r\nend\r\n\r\n";
    let p = profile("ssh");
    let t = normalise(raw, &ignore_list(&p));
    assert_eq!(
        t,
        "!\nhostname sw1\ninterface Gi0/1\n\tdescription \u{fffd} uplink\nend\n"
    );
    // The same configuration fetched later, with new timestamps, is equal.
    let later = b"Building configuration...\n\nCurrent configuration : 1240 bytes\n!\n! Last configuration change at 11:30:00 UTC Mon Jan 5 2026 by admin\nhostname sw1\ninterface Gi0/1\n\tdescription \xff uplink\nntp clock-period 36099\nend\n";
    assert_eq!(normalise(later, &ignore_list(&p)), t);
    // Profile ignore lines add to the preset's.
    let mut p2 = p.clone();
    p2.ignore_lines = vec!["hostname *".into()];
    assert!(!normalise(raw, &ignore_list(&p2)).contains("hostname"));
    assert_eq!(normalise(b"\n \n", &[]), "");
}

#[test]
fn presets_are_unique_and_complete() {
    let mut names: Vec<&str> = PRESETS.iter().map(|p| p.name).collect();
    names.sort();
    names.dedup();
    assert_eq!(names.len(), PRESETS.len());
    for p in PRESETS {
        assert!(!p.label.is_empty());
        assert!(p.command.is_empty() == (p.name == "linux"), "{}", p.name);
    }
}

#[test]
fn ssh_command_line() {
    let kh = Path::new("kh");
    let mut p = profile("ssh");
    let c = ssh_command("ssh", kh, &p, "10.0.0.2", "", false).unwrap();
    let a = args(&c);
    let tail: Vec<&str> = a[a.len() - 7..].iter().map(String::as_str).collect();
    assert_eq!(
        tail,
        [
            "-p",
            "22",
            "-l",
            "backup",
            "--",
            "10.0.0.2",
            "show running-config"
        ]
    );
    for want in [
        "StrictHostKeyChecking=accept-new",
        "UserKnownHostsFile=kh",
        "BatchMode=yes",
        "PreferredAuthentications=publickey",
        "ClearAllForwardings=yes",
    ] {
        assert!(a.iter().any(|x| x == want), "{want} in {a:?}");
    }
    assert!(a[..2] == ["-F".to_string(), "none".to_string()]);
    assert_eq!(env(&c, "ONO_ASKPASS"), None);

    // A password goes to the askpass helper's environment, never argv.
    p.key_file = "id_ed25519".into();
    p.command = "show run all".into();
    p.legacy_algorithms = true;
    let c = ssh_command("ssh", kh, &p, "[2001:db8::2]:2222", "pa ss", false).unwrap();
    let a = args(&c);
    assert!(!a.iter().any(|x| x.contains("pa ss")), "{a:?}");
    assert_eq!(env(&c, "ONO_ASKPASS_SECRET").as_deref(), Some("pa ss"));
    assert_eq!(env(&c, "SSH_ASKPASS_REQUIRE").as_deref(), Some("force"));
    assert!(env(&c, "SSH_ASKPASS").is_some());
    for want in [
        "BatchMode=no",
        "IdentitiesOnly=yes",
        "PreferredAuthentications=publickey,keyboard-interactive,password",
        "HostKeyAlgorithms=+ssh-rsa",
        "2001:db8::2",
        "2222",
        "show run all",
        "id_ed25519",
    ] {
        assert!(a.iter().any(|x| x == want), "{want} in {a:?}");
    }
    // Option injection through the target is refused.
    assert!(ssh_command("ssh", kh, &p, "-oProxyCommand=x", "", false).is_err());
    assert!(ssh_command("ssh", kh, &p, "-v", "", false).is_err());
    let mut none = profile("ssh");
    none.preset = "linux".into();
    assert!(ssh_command("ssh", kh, &none, "h", "", false).is_err());
}

#[test]
fn askpass_answers_password_prompts_only() {
    assert_eq!(
        askpass_answer("backup@10.0.0.2's password: ", "s"),
        Some("s")
    );
    assert_eq!(askpass_answer("Password:", "s"), Some("s"));
    assert_eq!(
        askpass_answer(
            "Are you sure you want to continue connecting (yes/no)?",
            "s"
        ),
        None
    );
    assert_eq!(askpass_answer("Password:", ""), None);
}

#[test]
fn targets() {
    assert_eq!(
        opnsense_url("fw.lan").unwrap(),
        "https://fw.lan/api/core/backup/download/this"
    );
    assert_eq!(
        opnsense_url("10.0.0.1:8443").unwrap(),
        "https://10.0.0.1:8443/api/core/backup/download/this"
    );
    assert_eq!(
        opnsense_url("[2001:db8::1]").unwrap(),
        "https://[2001:db8::1]/api/core/backup/download/this"
    );
    assert_eq!(
        opnsense_url("https://fw.lan/").unwrap(),
        "https://fw.lan/api/core/backup/download/this"
    );
    assert!(opnsense_url("https://key:secret@fw.lan").is_err());
    let http = profile("http");
    assert!(validate_target(&http, "https://nas.lan/config.tgz").is_ok());
    assert!(validate_target(&http, "ftp://nas.lan/").is_err());
    assert!(validate_target(&http, "https://u:p@nas.lan/").is_err());
    let ssh = profile("ssh");
    assert!(validate_target(&ssh, "sw1.lan").is_ok());
    assert!(validate_target(&ssh, "sw1.lan:2222").is_ok());
    assert!(validate_target(&ssh, "sw1 lan").is_err());
    assert!(validate_target(&profile("opnsense-local"), "local").is_ok());
}

/// One-shot HTTP server on loopback; returns the request head it saw.
fn http_once(status: &str, body: &'static str) -> (String, thread::JoinHandle<String>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let status = status.to_string();
    let h = thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut r = BufReader::new(s.try_clone().unwrap());
        let mut head = String::new();
        loop {
            let mut line = String::new();
            if r.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                break;
            }
            head.push_str(&line);
        }
        write!(
            s,
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        head
    });
    (format!("http://{addr}"), h)
}

#[test]
fn opnsense_api_download() {
    let cfg = Backups::default();
    let xml = "<?xml version=\"1.0\"?>\n<opnsense>\n  <system><hostname>fw</hostname></system>\n</opnsense>\n";
    let (base, h) = http_once("200 OK", xml);
    let mut p = profile("opnsense");
    p.username = "KEY".into();
    p.password = "SECRET".into();
    let t = fetch(&cfg, Path::new("kh"), &p, &base).unwrap();
    assert_eq!(t, xml.trim_start_matches('\n'));
    let head = h.join().unwrap();
    assert!(
        head.starts_with("GET /api/core/backup/download/this "),
        "{head}"
    );
    // base64("KEY:SECRET")
    assert!(head.contains("Basic S0VZOlNFQ1JFVA=="), "{head}");

    let (base, h) = http_once("401 Unauthorized", "");
    let e = fetch(&cfg, Path::new("kh"), &p, &base).unwrap_err();
    assert!(e.contains("credentials refused"), "{e}");
    h.join().unwrap();
    // A login page instead of a configuration is not stored.
    let (base, h) = http_once("200 OK", "<html>login</html>");
    let e = fetch(&cfg, Path::new("kh"), &p, &base).unwrap_err();
    assert!(e.contains("not an OPNsense configuration"), "{e}");
    h.join().unwrap();
    // Redirects are not followed (they could lead the credentials away).
    let (base, h) = http_once("302 Found", "");
    let mut g = profile("http");
    g.username = String::new();
    assert!(fetch(&cfg, Path::new("kh"), &g, &format!("{base}/x")).is_err());
    h.join().unwrap();
}

#[test]
fn missing_profile_is_recorded_as_failure() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("t.db"), ono_store::StoreConfig::default()).unwrap();
    let id = store
        .create_backup(&ono_store::NewBackup {
            device_id: None,
            name: "gone".into(),
            profile: "nope".into(),
            target: "h".into(),
            interval_hours: 24,
            enabled: true,
        })
        .unwrap();
    let job = store.backup(id).unwrap().unwrap();
    let out = run_and_record(&store, &Backups::default(), Path::new("kh"), &job).unwrap();
    assert_eq!(out, BackupOutcome::Failed);
    let job = store.backup(id).unwrap().unwrap();
    assert!(job.last_detail.unwrap().contains("no backup profile"));
}

#[test]
fn known_hosts_defaults_next_to_the_database() {
    let mut c = Config::default();
    c.storage.path = "/var/db/ono/ono.db".into();
    assert_eq!(
        known_hosts_path(&c, Path::new("/etc/ono.toml")),
        Path::new("/var/db/ono").join("backup_known_hosts")
    );
    c.backups.known_hosts = "/x/kh".into();
    assert_eq!(
        known_hosts_path(&c, Path::new("/etc/ono.toml")),
        Path::new("/x/kh")
    );
}

#[test]
fn config_validation_and_api_redaction() {
    let mut c = Config::default();
    c.backups.profiles = vec![BackupProfile {
        password: "hunter2".into(),
        ..profile("ssh")
    }];
    c.validate().unwrap();
    let r = c.redacted();
    assert_ne!(r.backups.profiles[0].password, "hunter2");
    // The UI sends the redacted copy back: the stored password stays.
    let merged = r.clone().merge_secrets(&c);
    assert_eq!(merged.backups.profiles, c.backups.profiles);
    for bad in [
        BackupProfile {
            kind: "telnet".into(),
            ..profile("ssh")
        },
        BackupProfile {
            preset: "nope".into(),
            ..profile("ssh")
        },
        BackupProfile {
            preset: String::new(),
            ..profile("ssh")
        },
        BackupProfile {
            username: "-oProxyCommand=x".into(),
            ..profile("ssh")
        },
        BackupProfile {
            password: "a".into(),
            password_file: "b".into(),
            ..profile("ssh")
        },
        BackupProfile {
            key_file: "\\\\server\\share\\key".into(),
            ..profile("ssh")
        },
        BackupProfile {
            username: String::new(),
            ..profile("opnsense")
        },
    ] {
        let mut c = Config::default();
        c.backups.profiles = vec![bad.clone()];
        assert!(c.validate().is_err(), "{bad:?}");
    }
    let mut dup = Config::default();
    dup.backups.profiles = vec![profile("ssh"), profile("ssh")];
    assert!(dup.validate().unwrap_err().contains("duplicate"));
    let mut keep = Config::default();
    keep.backups.keep_versions = 0;
    assert!(keep.validate().is_err());
}

#[test]
fn shell_session_profiles() {
    let shell = BackupProfile {
        session: "shell".into(),
        enable: true,
        enable_password: "en-secret".into(),
        setup_commands: vec!["terminal length 0".into()],
        prompt: "sw1*#".into(),
        ..profile("ssh")
    };
    let mut c = Config::default();
    c.backups.profiles = vec![shell.clone()];
    c.validate().unwrap();
    let r = c.redacted();
    assert_ne!(r.backups.profiles[0].enable_password, "en-secret");
    assert_eq!(
        r.clone().merge_secrets(&c).backups.profiles,
        c.backups.profiles
    );
    // Presets choose the session; `session` overrides them.
    let with = |preset: &str, session: &str| BackupProfile {
        preset: preset.into(),
        session: session.into(),
        ..profile("ssh")
    };
    assert!(!with("cisco-ios", "").shell());
    assert!(with("cisco-ios", "shell").shell());
    assert!(with("cisco-asa", "").shell());
    assert!(with("aruba-switch", "").shell());
    assert!(!with("cisco-asa", "exec").shell());
    for bad in [
        // Shell-only settings on a one-command profile.
        BackupProfile {
            enable: true,
            ..profile("ssh")
        },
        BackupProfile {
            setup_commands: vec!["no page".into()],
            ..profile("ssh")
        },
        BackupProfile {
            session: "telnet".into(),
            ..profile("ssh")
        },
        BackupProfile {
            enable: false,
            ..shell.clone()
        },
        BackupProfile {
            enable_password_file: "f".into(),
            ..shell.clone()
        },
        BackupProfile {
            setup_commands: vec!["terminal length 0\rreload".into()],
            ..shell.clone()
        },
        BackupProfile {
            command: "show run\nreload".into(),
            ..profile("ssh")
        },
    ] {
        let mut c = Config::default();
        c.backups.profiles = vec![bad.clone()];
        assert!(c.validate().is_err(), "{bad:?}");
    }
    // The command line: a terminal, no remote command, a known TERM.
    let kh = Path::new("kh");
    let cmd = ssh_command("ssh", kh, &shell, "sw1", "", true).unwrap();
    let a = args(&cmd);
    assert!(a.contains(&"-tt".to_string()) && !a.contains(&"-T".to_string()));
    assert!(a.ends_with(&["--".to_string(), "sw1".to_string()]), "{a:?}");
    assert_eq!(env(&cmd, "TERM").as_deref(), Some("vt100"));
    // Every interactive preset turns paging off or never pages.
    for p in PRESETS.iter().filter(|p| p.shell) {
        assert!(!p.setup.is_empty() && !p.command.is_empty(), "{}", p.name);
    }
}

#[test]
fn run_bounded_times_out_and_reports_exit_codes() {
    #[cfg(unix)]
    let (ok, fail, slow) = (
        {
            let mut c = Command::new("sh");
            c.args(["-c", "printf 'hostname x\\n'"]);
            c
        },
        {
            let mut c = Command::new("sh");
            c.args(["-c", "echo 'Permission denied (publickey).' >&2; exit 255"]);
            c
        },
        {
            let mut c = Command::new("sh");
            c.args(["-c", "sleep 5"]);
            c
        },
    );
    #[cfg(windows)]
    let (ok, fail, slow) = (
        {
            let mut c = Command::new("cmd");
            c.args(["/C", "echo hostname x"]);
            c
        },
        {
            let mut c = Command::new("cmd");
            c.args(["/C", "echo Permission denied (publickey). 1>&2 & exit 255"]);
            c
        },
        {
            let mut c = Command::new("powershell");
            c.args(["-NoProfile", "-Command", "Start-Sleep -Seconds 5"]);
            c
        },
    );
    let out = run_bounded(ok, Duration::from_secs(10), 1024).unwrap();
    assert!(String::from_utf8_lossy(&out).starts_with("hostname x"));
    let e = run_bounded(fail, Duration::from_secs(10), 1024).unwrap_err();
    assert!(e.contains("255") && e.contains("Permission denied"), "{e}");
    let started = Instant::now();
    let e = run_bounded(slow, Duration::from_millis(500), 1024).unwrap_err();
    assert!(e.contains("timed out"), "{e}");
    assert!(started.elapsed() < Duration::from_secs(4));
    let e = run_bounded(
        Command::new("ono-no-such-program"),
        Duration::from_secs(1),
        1,
    )
    .unwrap_err();
    assert!(e.contains("ono-no-such-program"), "{e}");
}

/// The whole SSH path with a stand-in for the OpenSSH client that prints a
/// configuration and records its arguments.
#[cfg(unix)]
#[test]
fn fake_ssh_end_to_end_versions() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("running-config");
    let seen = dir.path().join("args");
    let fake = dir.path().join("fake-ssh");
    std::fs::write(
        &fake,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nprintf 'Building configuration...\\r\\n! Last configuration change at %s\\r\\n' \"$$\"\ncat '{}'\n",
            seen.display(),
            conf.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(&conf, "hostname sw1\ninterface Gi0/1\n shutdown\n").unwrap();
    let mut cfg = Backups {
        ssh_program: fake.display().to_string(),
        keep_versions: 10,
        ..Default::default()
    };
    cfg.profiles = vec![profile("ssh")];
    let store = Store::open(dir.path().join("t.db"), ono_store::StoreConfig::default()).unwrap();
    let id = store
        .create_backup(&ono_store::NewBackup {
            device_id: None,
            name: "sw1".into(),
            profile: "p".into(),
            target: "sw1.lan:2200".into(),
            interval_hours: 24,
            enabled: true,
        })
        .unwrap();
    let kh = dir.path().join("kh");
    let job = || store.backup(id).unwrap().unwrap();
    assert!(matches!(
        run_and_record(&store, &cfg, &kh, &job()).unwrap(),
        BackupOutcome::Changed { first: true, .. }
    ));
    let a = std::fs::read_to_string(&seen).unwrap();
    assert!(
        a.ends_with("-p\n2200\n-l\nbackup\n--\nsw1.lan\nshow running-config\n"),
        "{a}"
    );
    // Timestamps differ (the PID), configuration does not.
    assert!(matches!(
        run_and_record(&store, &cfg, &kh, &job()).unwrap(),
        BackupOutcome::Unchanged { .. }
    ));
    std::fs::write(&conf, "hostname sw1\ninterface Gi0/1\n no shutdown\n").unwrap();
    assert!(matches!(
        run_and_record(&store, &cfg, &kh, &job()).unwrap(),
        BackupOutcome::Changed { first: false, .. }
    ));
    let v = store.config_versions(id).unwrap();
    assert_eq!(v.len(), 2);
    assert_eq!((v[0].added, v[0].removed), (Some(1), Some(1)));
    // Empty output is a failure, not an empty version.
    std::fs::write(&conf, "").unwrap();
    std::fs::write(&fake, "#!/bin/sh\nexit 0\n").unwrap();
    assert_eq!(
        run_and_record(&store, &cfg, &kh, &job()).unwrap(),
        BackupOutcome::Failed
    );
    assert!(job().last_detail.unwrap().contains("no configuration"));
}

/// The installed OpenSSH client accepts every option ONO passes (an
/// unknown option or algorithm name would fail before connecting). The
/// target is a closed loopback port. Skipped when no client is installed.
#[test]
fn installed_ssh_accepts_the_options() {
    // PATH's client, and on Windows the built-in one a service would find.
    let mut programs = vec!["ssh".to_string()];
    if cfg!(windows) {
        programs.push(r"C:\Windows\System32\OpenSSH\ssh.exe".into());
    }
    programs.retain(|p| Command::new(p).arg("-V").output().is_ok());
    if programs.is_empty() {
        eprintln!("no ssh client; skipped");
        return;
    }
    let free = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    let dir = tempfile::tempdir().unwrap();
    let kh = dir.path().join("kh");
    for (program, legacy, secret, shell) in programs.iter().flat_map(|p| {
        [
            (p.as_str(), false, "", false),
            (p.as_str(), true, "x", false),
            (p.as_str(), false, "x", true),
        ]
    }) {
        let mut p = profile("ssh");
        p.legacy_algorithms = legacy;
        p.timeout_seconds = 5;
        let c = ssh_command(
            program,
            &kh,
            &p,
            &format!("127.0.0.1:{port}"),
            secret,
            shell,
        )
        .unwrap();
        let e = run_bounded(c, Duration::from_secs(20), 1024).unwrap_err();
        let low = e.to_lowercase();
        assert!(
            !low.contains("bad configuration")
                && !low.contains("unsupported")
                && !low.contains("bad ssh2")
                && !low.contains("bad key types")
                && !low.contains("usage:"),
            "{program}: {e}"
        );
        assert!(
            low.contains("refused") || low.contains("connect"),
            "{program}: {e}"
        );
    }
}

/// Both SSH paths against a real OpenSSH server on loopback, running as
/// this user with a throwaway host key and client key. Its forced command
/// is a stand-in device CLI: a `>` user prompt, `enable` with a password
/// read with echo off, and `show running-config`. Needs `sshd`; skipped
/// without one unless ONO_REQUIRE_SSHD is set (CI sets it).
#[cfg(unix)]
#[test]
fn real_sshd_exec_and_shell_sessions() {
    use std::os::unix::fs::PermissionsExt;
    let sshd = ["/usr/sbin/sshd", "/usr/local/sbin/sshd"]
        .into_iter()
        .find(|p| Path::new(p).exists());
    let Some(sshd) = sshd else {
        assert!(
            std::env::var_os("ONO_REQUIRE_SSHD").is_none(),
            "ONO_REQUIRE_SSHD is set but no sshd is installed"
        );
        eprintln!("no sshd; skipped");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let keygen = |name: &str| {
        let out = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(d.join(name))
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    };
    keygen("host_key");
    keygen("user_key");
    std::fs::copy(d.join("user_key.pub"), d.join("authorized_keys")).unwrap();
    for f in ["host_key", "user_key"] {
        std::fs::set_permissions(d.join(f), std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    std::fs::write(
        d.join("config"),
        "hostname sw1\ninterface Gi0/1\n description uplink to core#1\nend\n",
    )
    .unwrap();
    // The stand-in device. A one-shot command (exec) prints the
    // configuration; a terminal session gets the CLI.
    let device = d.join("device.sh");
    std::fs::write(
        &device,
        format!(
            r#"#!/bin/sh
conf='{conf}'
if [ -n "$SSH_ORIGINAL_COMMAND" ]; then
  [ "$SSH_ORIGINAL_COMMAND" = "show running-config" ] && exec cat "$conf"
  echo "% Invalid input" >&2; exit 1
fi
printf 'Authorised access only\n\n'
priv=0
prompt() {{ if [ $priv = 1 ]; then printf 'sw1#'; else printf 'sw1>'; fi; }}
prompt
while IFS= read -r cmd; do
  case "$cmd" in
    enable)
      printf 'Password: '; stty -echo; IFS= read -r pw; stty echo; printf '\n'
      if [ "$pw" = 's3cret!' ]; then priv=1; else printf '%% Access denied\n\n'; fi ;;
    'terminal length 0'|'terminal width 0') ;;
    'show running-config')
      if [ $priv = 1 ]; then cat "$conf"; else printf "%% Invalid input detected at '^' marker.\n"; fi ;;
    exit) exit 0 ;;
    '') ;;
    *) printf '%% Invalid input\n' ;;
  esac
  prompt
done
"#,
            conf = d.join("config").display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&device, std::fs::Permissions::from_mode(0o755)).unwrap();
    let free = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    let user = String::from_utf8(Command::new("id").arg("-un").output().unwrap().stdout)
        .unwrap()
        .trim()
        .to_string();
    std::fs::write(
        d.join("sshd_config"),
        format!(
            "Port {port}\nListenAddress 127.0.0.1\nHostKey {hk}\nPidFile {pid}\n\
             AuthorizedKeysFile {ak}\nStrictModes no\nUsePAM no\n\
             PasswordAuthentication no\nKbdInteractiveAuthentication no\n\
             PubkeyAuthentication yes\nAllowUsers {user}\nPermitTTY yes\n\
             PermitRootLogin prohibit-password\n\
             ForceCommand /bin/sh {dev}\nLogLevel ERROR\n",
            hk = d.join("host_key").display(),
            pid = d.join("sshd.pid").display(),
            ak = d.join("authorized_keys").display(),
            dev = device.display(),
        ),
    )
    .unwrap();
    let mut server = Command::new(sshd)
        .arg("-D")
        .arg("-e")
        .arg("-f")
        .arg(d.join("sshd_config"))
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    struct Kill(std::process::Child);
    impl Drop for Kill {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    // Wait for it to listen.
    let up = Instant::now() + Duration::from_secs(10);
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        if let Ok(Some(s)) = server.try_wait() {
            let mut e = String::new();
            server
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut e)
                .unwrap();
            panic!("sshd exited with {s}: {e}");
        }
        assert!(Instant::now() < up, "sshd did not start");
        thread::sleep(Duration::from_millis(100));
    }
    let _server = Kill(server);
    let cfg = Backups::default();
    let kh = d.join("known_hosts");
    let target = format!("127.0.0.1:{port}");
    let base = BackupProfile {
        name: "p".into(),
        kind: "ssh".into(),
        preset: "cisco-ios".into(),
        username: user,
        key_file: d.join("user_key").display().to_string(),
        timeout_seconds: 20,
        ..Default::default()
    };
    let want = "hostname sw1\ninterface Gi0/1\n description uplink to core#1\nend\n";
    // One command, no terminal; this also records the host key.
    assert_eq!(fetch(&cfg, &kh, &base, &target).unwrap(), want);
    assert!(
        std::fs::read_to_string(&kh)
            .unwrap()
            .contains("ssh-ed25519")
    );
    // An interactive session with enable.
    let shell = BackupProfile {
        session: "shell".into(),
        enable: true,
        enable_password: "s3cret!".into(),
        ..base.clone()
    };
    assert_eq!(fetch(&cfg, &kh, &shell, &target).unwrap(), want);
    // A wrong enable password fails, without showing it.
    let wrong = BackupProfile {
        enable_password: "wrong-pass".into(),
        ..shell.clone()
    };
    let e = fetch(&cfg, &kh, &wrong, &target).unwrap_err();
    assert!(
        e.contains("enable was refused") && !e.contains("wrong-pass"),
        "{e}"
    );
    // Without enable the device refuses the command, with a hint.
    let user_mode = BackupProfile {
        enable: false,
        enable_password: String::new(),
        ..shell
    };
    let e = fetch(&cfg, &kh, &user_mode, &target).unwrap_err();
    assert!(e.contains("enable = true"), "{e}");
}
