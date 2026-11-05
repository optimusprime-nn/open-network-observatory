//! Minimal timestamped logging to stderr and, when set, a size-capped file.

use std::{
    io::Write,
    path::PathBuf,
    sync::{Mutex, OnceLock},
};

static FILE: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
const MAX_BYTES: u64 = 10 * 1024 * 1024;

/// Also append log lines to `path` (used by the Windows service).
#[cfg_attr(not(windows), allow(dead_code))]
pub fn to_file(path: PathBuf) {
    let _ = FILE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .map(|mut f| *f = Some(path));
}

fn write(level: &str, msg: &str) {
    let ms = ono_store::now_ms();
    let secs = ms / 1000;
    let (h, m, s) = ((secs / 3600) % 24, (secs / 60) % 60, secs % 60);
    let line = format!("{h:02}:{m:02}:{s:02}Z {level} {msg}");
    eprintln!("{line}");
    if let Some(Ok(guard)) = FILE.get().map(|f| f.lock())
        && let Some(path) = guard.as_ref()
    {
        if std::fs::metadata(path).is_ok_and(|m| m.len() > MAX_BYTES) {
            let _ = std::fs::rename(path, path.with_extension("log.1"));
        }
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = writeln!(f, "{line}");
        }
    }
}

pub fn info(msg: impl AsRef<str>) {
    write("INFO", msg.as_ref());
}

pub fn warn(msg: impl AsRef<str>) {
    write("WARN", msg.as_ref());
}
