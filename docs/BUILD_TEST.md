# Build and test

## Prerequisites

The actual project is a Rust 2024 virtual workspace with `ono-core` and `ono-cli`, no external Cargo dependencies, and a checked-in lockfile. Use Rust stable with rustfmt and Clippy. Windows MSVC needs the matching C++ linker/SDK; Linux needs its normal linker/build tools. The packaged lint cleanup uses Rust 1.88 APIs/syntax, so use 1.88 or later; only Rust 1.99.1 on Windows has been tested. No formal tested MSRV is claimed.

## Checks

Run these from the project root:

```sh
rustc --version --verbose
cargo --version
cargo metadata --locked --no-deps --format-version 1
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace --all-targets
cargo test --locked --workspace --doc
cargo build --locked --release --workspace
```

Do not regenerate Cargo.lock routinely. Review dependency and feature changes before updating it. There are currently no optional features. The CLI does not implement --help; running without arguments prints usage and returns 2. See README for exact commands.

Seven existing unit tests cover three CIDR cases and four decoder cases. There are no doc tests currently; a successful doc-test command reports zero tests. Cargo does not build/test the root `src/main.rs`, which is outside the workspace. Do not count it as a verified HTTP service.

## Additional validation plan

- Add synthetic decoder tests for exporter/source-ID isolation, IPv6, counters, template replacement, padding, options and restart diagnostics.
- Use only loopback for automatic socket/discovery tests, with bounded timeouts and cleanup.
- Test future storage against temporary databases: migrations, transaction failure, retention, unsigned counters and recovery.
- Keep live exporter and load tests opt-in. Record rate, duration, losses, CPU/RAM/disk and workload.

CI runs formatting, strict Clippy, unit/integration tests, doc tests and a release build on Linux and Windows. A separate workflow runs cargo-audit when dependencies change and weekly. Workflows are supplied but have not run on GitHub. Native FreeBSD execution and OPNsense appliance tests remain separate gates; cross-compilation alone is insufficient.

The handoff includes actual local validation logs and docs/VERIFICATION.md. Compilation success does not prove decoder completeness, production safety or 1,000-device capacity.
