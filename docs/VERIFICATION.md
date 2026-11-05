# Verification record

Prepared November 4, 2026 (Pacific/Honolulu). Packaged source checked on Windows x86_64 MSVC, Rust 1.99.1 and Cargo 1.99.1. These results do not establish production readiness or capacity.

| Check | Actual result |
| --- | --- |
| Original ZIP | 11,988 bytes, 17 entries; CRC/integrity and safe path checks passed |
| Source SHA-256 | 72442c055c1d2a408848942fc56b6e4b2f7057a98bc34e46f36f30fedc680363 |
| Source inspection | All nine original files inspected; no build scripts or third-party Cargo dependencies |
| Initial baseline tests | Seven passed, zero failed |
| Initial formatting / Clippy | Formatting and two Clippy lints failed; subsequently corrected |
| Packaged formatting | cargo fmt --all -- --check: passed |
| Packaged Clippy | cargo clippy --locked --workspace --all-targets -- -D warnings: passed |
| Packaged unit tests | Seven passed, zero failed |
| Packaged doc tests | Passed; zero doc tests present |
| Release build | cargo build --locked --release --workspace: passed |
| TCP smoke test | Release CLI found a temporary loopback listener on the selected port |
| CIDR smoke test | /0 rejected with exit 2 before scanning |
| UDP smoke test | Rejected malformed input, then decoded synthetic v9 data with source ID 42 and 1,000 bytes |
| Workflow YAML | Parsed locally; triggers, jobs and read-only contents permission checked; hosted execution pending |
| Local Markdown links | Resolved during packaging |
| Secret review | Source inspection plus credential-pattern scan found no credentials; not an exhaustive security audit |
| Cargo dependencies | Only local workspace crates; advisory workflow not executed locally |
| Linux / FreeBSD / OPNsense | Not built or tested |
| Root telemetry prototype | Preserved outside Cargo targets; not built or tested |
| Capacity / endurance / real exporters | Not measured or tested |
| Git | Intact source baseline and separate handoff changes committed locally; bundle included |
| GitHub | Connector identified Optimusprimeums; CLI stored credential invalid; no repository created or push completed |
| Hosted CI / repository URL | Not run / none verified |

Actual command logs are in [validation/](validation/). Local project paths are normalized to <PROJECT> for portability. The automatic Clippy-fix helper could not use its local coordination socket; manual cleanup followed and strict Clippy passed. The first loopback test could not observe the listener in the restricted execution environment; the loopback-only check passed when rerun with appropriate local socket access.

Changes from the untouched archive: formatting, two Clippy suggestions (as_chunks and a collapsed condition), Cargo.lock, full Apache-2.0 terms with retained attribution, documentation, workflows and ignore/line-ending rules. Cargo remains version 0.1.0 despite the archive's v0.2.0 label. No protocol feature expansion, storage implementation or integrated API is claimed.

Follow [GitHub setup](../GITHUB_SETUP.md) to publish. Verify the actual remote commit and Actions results before reporting success.
