//! Environment description and process resource usage (best effort, per OS).

use serde::Serialize;
use std::process::Command;

/// How and where the benchmark ran.
#[derive(Debug, Clone, Serialize)]
pub struct Environment {
    pub os: String,
    pub arch: String,
    pub cpu: String,
    pub logical_cpus: usize,
    pub memory_bytes: Option<u64>,
    pub rustc: String,
    pub profile: String,
    pub opt_level: String,
    pub target: String,
    pub debug_assertions: bool,
    pub ono_version: String,
}

impl Environment {
    pub fn detect() -> Self {
        Self {
            os: os_name(),
            arch: std::env::consts::ARCH.into(),
            cpu: cpu_model().unwrap_or_else(|| "unknown".into()),
            logical_cpus: std::thread::available_parallelism().map_or(0, |n| n.get()),
            memory_bytes: total_memory(),
            rustc: env!("ONO_BENCH_RUSTC").into(),
            profile: env!("ONO_BENCH_PROFILE").into(),
            opt_level: env!("ONO_BENCH_OPT_LEVEL").into(),
            target: env!("ONO_BENCH_TARGET").into(),
            debug_assertions: cfg!(debug_assertions),
            ono_version: env!("CARGO_PKG_VERSION").into(),
        }
    }

    pub fn is_debug(&self) -> bool {
        self.debug_assertions || self.opt_level == "0"
    }

    pub fn print(&self) {
        println!("Environment");
        println!("  OS          {} ({})", self.os, self.arch);
        println!("  CPU         {} ({} logical)", self.cpu, self.logical_cpus);
        if let Some(m) = self.memory_bytes {
            println!("  Memory      {}", crate::report::bytes(m));
        }
        println!("  Rust        {}", self.rustc);
        println!(
            "  Build       profile={} opt-level={} target={}",
            self.profile, self.opt_level, self.target
        );
        if self.is_debug() {
            self.warn_debug();
        }
        println!();
    }

    pub fn warn_debug(&self) {
        eprintln!();
        eprintln!("################################################################");
        eprintln!("# WARNING: ono-bench was built WITHOUT optimizations (debug).  #");
        eprintln!("# Numbers are not representative. Rebuild with:                #");
        eprintln!("#   cargo run --release -p ono-bench -- ...                    #");
        eprintln!("################################################################");
        eprintln!();
    }
}

fn run(cmd: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(cmd).args(args).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
}

fn os_name() -> String {
    let base = std::env::consts::OS;
    let detail = if cfg!(windows) {
        run("cmd", &["/C", "ver"])
    } else if cfg!(target_os = "linux") {
        std::fs::read_to_string("/etc/os-release")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find_map(|l| l.strip_prefix("PRETTY_NAME="))
                    .map(|v| v.trim_matches('"').to_string())
            })
    } else {
        run("uname", &["-sr"])
    };
    match detail {
        Some(d) => format!("{base}: {d}"),
        None => base.to_string(),
    }
}

fn cpu_model() -> Option<String> {
    if cfg!(windows) {
        let out = run(
            "reg",
            &[
                "query",
                r"HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0",
                "/v",
                "ProcessorNameString",
            ],
        )?;
        out.lines()
            .find(|l| l.contains("ProcessorNameString"))
            .and_then(|l| l.split("REG_SZ").nth(1))
            .map(|s| s.trim().to_string())
    } else if cfg!(target_os = "linux") {
        std::fs::read_to_string("/proc/cpuinfo").ok().and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("model name"))
                .and_then(|l| l.split(':').nth(1))
                .map(|v| v.trim().to_string())
        })
    } else {
        run("sysctl", &["-n", "hw.model"])
    }
}

#[cfg(windows)]
fn total_memory() -> Option<u64> {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    // SAFETY: MEMORYSTATUSEX is plain data; dwLength is set as the API requires.
    unsafe {
        let mut m: MEMORYSTATUSEX = std::mem::zeroed();
        m.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
        (GlobalMemoryStatusEx(&mut m) != 0).then_some(m.ullTotalPhys)
    }
}

#[cfg(not(windows))]
fn total_memory() -> Option<u64> {
    if cfg!(target_os = "linux") {
        let s = std::fs::read_to_string("/proc/meminfo").ok()?;
        kib_field(&s, "MemTotal:")
    } else {
        run("sysctl", &["-n", "hw.physmem"])?.parse().ok()
    }
}

#[cfg(not(windows))]
fn kib_field(s: &str, name: &str) -> Option<u64> {
    s.lines()
        .find(|l| l.starts_with(name))?
        .split_whitespace()
        .nth(1)?
        .parse::<u64>()
        .ok()
        .map(|k| k * 1024)
}

/// Process memory: peak and current resident set (working set on Windows).
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct Memory {
    /// Peak resident set / working set since process start.
    pub peak_rss_bytes: Option<u64>,
    pub current_rss_bytes: Option<u64>,
    /// Peak private committed bytes (Windows only).
    pub peak_private_bytes: Option<u64>,
}

#[cfg(windows)]
pub fn memory() -> Memory {
    use windows_sys::Win32::System::{
        ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
        Threading::GetCurrentProcess,
    };
    // SAFETY: the counters struct is plain data and its size is passed.
    unsafe {
        let mut c: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
        let size = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        if GetProcessMemoryInfo(GetCurrentProcess(), &mut c, size) == 0 {
            return Memory::default();
        }
        Memory {
            peak_rss_bytes: Some(c.PeakWorkingSetSize as u64),
            current_rss_bytes: Some(c.WorkingSetSize as u64),
            peak_private_bytes: Some(c.PeakPagefileUsage as u64),
        }
    }
}

#[cfg(target_os = "linux")]
pub fn memory() -> Memory {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    Memory {
        peak_rss_bytes: kib_field(&s, "VmHWM:"),
        current_rss_bytes: kib_field(&s, "VmRSS:"),
        peak_private_bytes: None,
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
pub fn memory() -> Memory {
    // SAFETY: getrusage fills a plain struct.
    let max = unsafe {
        let mut u: libc::rusage = std::mem::zeroed();
        (libc::getrusage(libc::RUSAGE_SELF, &mut u) == 0).then_some(u.ru_maxrss as u64)
    };
    // ru_maxrss is in bytes on macOS and in KiB on the BSDs.
    let scale = if cfg!(target_os = "macos") { 1 } else { 1024 };
    Memory {
        peak_rss_bytes: max.map(|m| m * scale),
        current_rss_bytes: None,
        peak_private_bytes: None,
    }
}

/// User + system CPU time consumed by this process so far, in seconds.
#[cfg(windows)]
pub fn cpu_seconds() -> Option<f64> {
    use windows_sys::Win32::{
        Foundation::FILETIME,
        System::Threading::{GetCurrentProcess, GetProcessTimes},
    };
    let ft = |f: FILETIME| (u64::from(f.dwHighDateTime) << 32) | u64::from(f.dwLowDateTime);
    // SAFETY: four plain FILETIME out-parameters.
    unsafe {
        let mut t: [FILETIME; 4] = std::mem::zeroed();
        let [c, e, k, u] = &mut t;
        if GetProcessTimes(GetCurrentProcess(), c, e, k, u) == 0 {
            return None;
        }
        Some((ft(t[2]) + ft(t[3])) as f64 / 1e7)
    }
}

#[cfg(unix)]
pub fn cpu_seconds() -> Option<f64> {
    // SAFETY: getrusage fills a plain struct.
    unsafe {
        let mut u: libc::rusage = std::mem::zeroed();
        if libc::getrusage(libc::RUSAGE_SELF, &mut u) != 0 {
            return None;
        }
        let tv = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1e6;
        Some(tv(u.ru_utime) + tv(u.ru_stime))
    }
}

#[cfg(not(any(windows, unix)))]
pub fn cpu_seconds() -> Option<f64> {
    None
}
