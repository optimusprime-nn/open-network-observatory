//! Records the compiler and build profile so every report states how the
//! benchmark binary was built.

use std::process::Command;

fn main() {
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let version = Command::new(rustc)
        .arg("-V")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "unknown".into());
    println!("cargo:rustc-env=ONO_BENCH_RUSTC={version}");
    for var in ["PROFILE", "OPT_LEVEL", "TARGET"] {
        let value = std::env::var(var).unwrap_or_else(|_| "unknown".into());
        println!("cargo:rustc-env=ONO_BENCH_{var}={value}");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
