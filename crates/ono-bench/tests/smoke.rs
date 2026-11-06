//! Runs the CI smoke mode of the real binary briefly: every flow sent over
//! loopback must be decoded and committed to SQLite.

use std::process::Command;

#[test]
fn pipeline_smoke_commits_every_flow() {
    let out = Command::new(env!("CARGO_BIN_EXE_ono-bench"))
        .args([
            "--json",
            "pipeline",
            "--smoke",
            "--duration",
            "2",
            "--protocol",
            "all",
            "--senders",
            "4",
            "--query-runs",
            "1",
        ])
        .output()
        .expect("run ono-bench");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "stdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("json output");
    let r = &v["results"];
    let sent = r["sent_flows"].as_u64().unwrap();
    assert!(sent > 0);
    assert_eq!(r["flows_written"].as_u64(), Some(sent));
    assert_eq!(r["flows_committed"].as_u64(), Some(sent));
    assert_eq!(v["benchmark"], "pipeline");
    assert!(
        v["environment"]["rustc"]
            .as_str()
            .unwrap()
            .contains("rustc")
    );
}
