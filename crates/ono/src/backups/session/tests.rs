use super::*;
use std::sync::mpsc::{self, Sender};
use std::thread;

/// What a stand-in device does.
#[derive(Clone)]
struct Device {
    /// Prompt without its last character, e.g. `sw1`.
    host: &'static str,
    /// Shown before the first prompt.
    banner: &'static str,
    /// User mode ends with `>`; None = starts privileged (`#`).
    enable_password: Option<&'static str>,
    /// Text after the prompt character.
    prompt_suffix: &'static str,
    /// Lines per page until paging is turned off; 0 = never pages.
    page: usize,
    /// The command that turns paging off.
    no_page: &'static str,
    /// How the pager prompt is erased.
    erase: &'static str,
    pager: &'static str,
    config: String,
    /// Split every output into chunks this long (exercises chunk
    /// boundaries inside prompts).
    chunk: usize,
    /// Say nothing at all.
    silent: bool,
    /// Hang up after the first prompt.
    hang_up: bool,
}

fn cisco() -> Device {
    Device {
        host: "sw1",
        banner: "\r\n\r\nAuthorised access only\r\n\r\n",
        enable_password: Some("s3cret!"),
        prompt_suffix: "",
        page: 4,
        no_page: "terminal length 0",
        erase: "\x08\x08\x08\x08\x08\x08\x08\x08\x08        \x08\x08\x08\x08\x08\x08\x08\x08\x08",
        pager: " --More-- ",
        config: CONFIG.into(),
        chunk: 0,
        silent: false,
        hang_up: false,
    }
}

const CONFIG: &str = "Building configuration...\n\nCurrent configuration : 120 bytes\n!\nhostname sw1\n!\ninterface Gi0/1\n description uplink to core#1\n switchport mode trunk\n!\ninterface Gi0/2\n shutdown\n!\nend\n";

struct ChanWriter(Sender<Vec<u8>>);

impl Write for ChanWriter {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0
            .send(b.to_vec())
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))?;
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Start a device; returns its output channel, its keyboard, and what it
/// was sent (for checks).
fn start(
    d: Device,
) -> (
    Receiver<Vec<u8>>,
    ChanWriter,
    thread::JoinHandle<Vec<String>>,
) {
    let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>();
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>();
    let h = thread::spawn(move || {
        let emit = |s: &str| {
            let b = s.as_bytes();
            if d.chunk == 0 {
                let _ = out_tx.send(b.to_vec());
            } else {
                for c in b.chunks(d.chunk) {
                    let _ = out_tx.send(c.to_vec());
                    thread::sleep(Duration::from_millis(1));
                }
            }
        };
        let mut typed = Vec::new();
        if d.silent {
            while in_rx.recv().is_ok() {}
            return typed;
        }
        let mut privileged = d.enable_password.is_none();
        let mut paging = d.page > 0;
        let prompt =
            |p: bool| format!("{}{}{}", d.host, if p { '#' } else { '>' }, d.prompt_suffix);
        emit(d.banner);
        emit(&prompt(privileged));
        if d.hang_up {
            return typed;
        }
        let mut line = String::new();
        let mut want_password = false;
        let mut pending: Vec<String> = Vec::new();
        while let Ok(bytes) = in_rx.recv() {
            for &b in &bytes {
                let c = b as char;
                if !pending.is_empty() {
                    // At a pager prompt: any key shows the next page.
                    emit(d.erase);
                    let n = d.page.min(pending.len());
                    let page: Vec<String> = pending.drain(..n).collect();
                    for l in &page {
                        emit(&format!("{l}\r\n"));
                    }
                    if pending.is_empty() {
                        emit(&prompt(privileged));
                    } else {
                        emit(d.pager);
                    }
                    continue;
                }
                if c != '\r' {
                    line.push(c);
                    continue;
                }
                let cmd = std::mem::take(&mut line);
                if want_password {
                    want_password = false;
                    typed.push("<password>".into());
                    emit("\r\n");
                    if Some(cmd.as_str()) == d.enable_password {
                        privileged = true;
                    } else {
                        emit("% Access denied\r\n\r\n");
                    }
                    emit(&prompt(privileged));
                    continue;
                }
                typed.push(cmd.clone());
                emit(&format!("{cmd}\r\n"));
                match cmd.as_str() {
                    "enable" => {
                        emit("Password: ");
                        want_password = true;
                        continue;
                    }
                    "exit" => return typed,
                    c if c == d.no_page => paging = false,
                    "show running-config" if privileged => {
                        let lines: Vec<String> = d.config.lines().map(String::from).collect();
                        if paging && lines.len() > d.page {
                            for l in &lines[..d.page] {
                                emit(&format!("{l}\r\n"));
                            }
                            pending = lines[d.page..].to_vec();
                            emit(d.pager);
                            continue;
                        }
                        for l in &lines {
                            emit(&format!("{l}\r\n"));
                        }
                    }
                    "" => {}
                    _ => emit(
                        "                 ^\r\n% Invalid input detected at '^' marker.\r\n\r\n",
                    ),
                }
                emit(&prompt(privileged));
            }
        }
        typed
    });
    (out_rx, ChanWriter(in_tx), h)
}

fn script<'a>(enable: Option<&'a str>, setup: Vec<&'a str>) -> Script<'a> {
    Script {
        enable,
        setup,
        command: "show running-config",
        prompt: None,
        secrets: enable.into_iter().collect(),
    }
}

fn run(d: Device, s: &Script) -> (Result<String, String>, Vec<String>) {
    let (rx, mut tx, h) = start(d);
    let r = drive(
        &rx,
        &mut tx,
        s,
        Instant::now() + Duration::from_secs(10),
        1 << 20,
    )
    .map(|b| String::from_utf8(b).unwrap());
    drop(tx);
    (r, h.join().unwrap())
}

#[test]
fn enable_paging_off_and_exit() {
    let (r, typed) = run(cisco(), &script(Some("s3cret!"), vec!["terminal length 0"]));
    assert_eq!(r.unwrap(), CONFIG);
    assert_eq!(
        typed,
        [
            "enable",
            "<password>",
            "terminal length 0",
            "show running-config",
            "exit"
        ]
    );
}

#[test]
fn pager_prompts_are_answered_and_erased() {
    // The setup command is unknown here, so paging stays on.
    let (r, typed) = run(cisco(), &script(Some("s3cret!"), vec!["no page"]));
    assert_eq!(r.unwrap(), CONFIG);
    assert_eq!(typed.last().unwrap(), "exit");
    // Erased with a carriage return and spaces instead of backspaces, and
    // a pager that is not erased at all.
    for (pager, erase) in [
        ("-- More --", "\r          \r"),
        ("<--- More --->", "\r\x1b[K"),
        ("--More--", "\r\n"),
    ] {
        let d = Device {
            pager,
            erase,
            enable_password: None,
            page: 3,
            ..cisco()
        };
        let (r, _) = run(d, &script(None, vec![]));
        assert_eq!(r.unwrap(), CONFIG, "{pager:?} {erase:?}");
    }
}

#[test]
fn output_in_tiny_chunks() {
    // Chunks end inside prompts ("sw" + "1#") and inside "#1" in the config.
    for chunk in [1, 2, 3, 7] {
        let d = Device { chunk, ..cisco() };
        let (r, _) = run(d, &script(Some("s3cret!"), vec!["terminal length 0"]));
        assert_eq!(r.unwrap(), CONFIG, "chunk {chunk}");
    }
}

#[test]
fn already_privileged_skips_enable() {
    let d = Device {
        enable_password: None,
        ..cisco()
    };
    let (r, typed) = run(d, &script(Some(""), vec!["terminal length 0"]));
    assert_eq!(r.unwrap(), CONFIG);
    assert_eq!(typed[0], "terminal length 0");
}

#[test]
fn refused_enable_is_an_error_without_the_password() {
    let (r, typed) = run(cisco(), &script(Some("wrong-pass"), vec![]));
    let e = r.unwrap_err();
    assert!(e.contains("enable was refused"), "{e}");
    assert!(!e.contains("wrong-pass"));
    assert_eq!(typed.last().unwrap(), "exit");
    // Without enable, the command is refused at the user prompt.
    let (r, _) = run(cisco(), &script(None, vec![]));
    let e = r.unwrap_err();
    assert!(
        e.contains("refused `show running-config`: % Invalid input"),
        "{e}"
    );
    assert!(e.contains("enable = true"), "{e}");
}

#[test]
fn rejections_only_in_short_replies() {
    let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    assert_eq!(
        rejection(&v(&["      ^", "% Invalid input detected at '^' marker."])).as_deref(),
        Some("% Invalid input detected at '^' marker.")
    );
    assert!(rejection(&v(&["error: unknown command: show"])).is_some());
    assert!(rejection(&v(&["-bash: shw: command not found"])).is_none());
    assert!(rejection(&v(&["hostname sw1", "!", "end"])).is_none());
    // A long output is a configuration even if a line looks like an error.
    let mut long = v(&["% Invalid input"]);
    long.extend((0..20).map(|i| format!("line {i}")));
    assert!(rejection(&long).is_none());
}

#[test]
fn juniper_style_prompt() {
    let d = Device {
        host: "admin@fw1",
        banner: "--- JUNOS 23.4R1 built 2024-01-01\r\n{master:0}\r\n",
        enable_password: None,
        prompt_suffix: " ",
        no_page: "set cli screen-length 0",
        config: "set system host-name fw1\nset interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24\n"
            .into(),
        ..cisco()
    };
    let (r, _) = run(d, &script(None, vec!["set cli screen-length 0"]));
    assert_eq!(
        r.unwrap(),
        "set system host-name fw1\nset interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24\n"
    );
}

#[test]
fn configured_prompt() {
    let d = Device {
        host: "[edge]",
        prompt_suffix: " :: ",
        enable_password: None,
        ..cisco()
    };
    let mut s = script(None, vec!["terminal length 0"]);
    // "[edge]# ::" does not end like a prompt; the glob says it is one.
    s.prompt = Some("[edge]* ::");
    let (r, _) = run(d, &s);
    assert_eq!(r.unwrap(), CONFIG);
}

#[test]
fn silent_device_times_out() {
    let d = Device {
        silent: true,
        ..cisco()
    };
    let (rx, mut tx, h) = start(d);
    let t = Instant::now();
    let e = drive(
        &rx,
        &mut tx,
        &script(None, vec![]),
        Instant::now() + Duration::from_millis(700),
        1 << 20,
    )
    .unwrap_err();
    assert!(t.elapsed() < Duration::from_secs(3));
    assert!(e.contains("timed out waiting for the first prompt"), "{e}");
    drop(tx);
    h.join().unwrap();
}

#[test]
fn closed_session_is_reported() {
    let d = Device {
        hang_up: true,
        enable_password: None,
        ..cisco()
    };
    let (r, _) = run(d, &script(None, vec!["terminal length 0"]));
    let e = r.unwrap_err();
    assert!(e.contains("session closed"), "{e}");
}

#[test]
fn output_is_bounded() {
    let d = Device {
        enable_password: None,
        config: "x".repeat(200) + "\n",
        ..cisco()
    };
    let (rx, mut tx, h) = start(d);
    let e = drive(
        &rx,
        &mut tx,
        &script(None, vec!["terminal length 0"]),
        Instant::now() + Duration::from_secs(10),
        150,
    )
    .unwrap_err();
    assert!(e.contains("larger than"), "{e}");
    drop(tx);
    h.join().unwrap();
}

#[test]
fn terminal_effects() {
    assert_eq!(terminal_lines(b"abc\r\ndef"), ["abc", "def"]);
    assert_eq!(terminal_lines(b"hello\rj"), ["jello"]);
    assert_eq!(terminal_lines(b"abc\x08\x08XY"), ["aXY"]);
    assert_eq!(terminal_lines(b"abcdef\r\x1b[Kxy"), ["xy"]);
    assert_eq!(terminal_lines(b"\x1b[1;32mgreen\x1b[0m"), ["green"]);
    assert_eq!(terminal_lines(b"\x1b]0;title\x07text"), ["text"]);
    assert_eq!(terminal_lines(b"\x1b(Bplain\x1b7"), ["plain"]);
    assert_eq!(terminal_lines(b"a\tb\x07"), ["a\tb"]);
    assert_eq!(prompt_base("sw1>"), "sw1");
    assert_eq!(prompt_base("admin@fw1> "), "admin@fw1");
    assert!(looks_like_prompt("sw1#"));
    assert!(looks_like_prompt("[admin@host ~]$ "));
    assert!(!looks_like_prompt(" --More-- "));
    assert!(!looks_like_prompt("interface Gi0/1"));
    assert_eq!(strip_pager(" --More-- ").as_deref(), None);
    assert_eq!(
        strip_pager("--More-- interface Gi0/2").as_deref(),
        Some("interface Gi0/2")
    );
}
