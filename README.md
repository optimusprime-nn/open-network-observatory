# Open Network Observatory (ONO)

Rust network discovery and NetFlow v9 collection, intended to grow into a monitoring platform for approximately 1,000 devices. This is a validated development baseline, not a production collector or a benchmarked capacity claim.

## What works now

- Rust 2024 Cargo workspace: `ono-core` and `ono-cli`, standard library only.
- Sequential IPv4 TCP-connect discovery with at most 4,096 targets and a 150 ms timeout per port. Only addresses with an open selected TCP port are printed.
- NetFlow v9 UDP collection, bound to `127.0.0.1:2055` by default, printing decoded records to stdout.
- Templates scoped by exporter IP, source ID and template ID; IPv4/IPv6 endpoints, ports, protocol, byte/packet counters.
- Checked packet/FlowSet lengths, limits on template fields and record size, plus 30-minute inactivity expiry. There is **no global template-cache limit**.
- Seven unit tests, passing on Windows with Rust 1.99.1. See [verification](docs/VERIFICATION.md) for the complete results and limits.

Not implemented: SQLite persistence, asynchronous ingestion, options-template interpretation, sequence diagnostics, device correlation, ARP/ICMP discovery, IPFIX, sFlow, an integrated API/dashboard, or OPNsense packaging. Unknown-template data is silently skipped. UDP/socket failures can terminate the CLI. Template state can change before a later malformed FlowSet rejects the packet. The decoder is an early implementation and needs hardening before remote deployment.

## Build and run

Install a stable Rust toolchain with Rust 2024 support. This packaged revision uses `as_chunks` and let-chains, requiring Rust 1.88 or later; 1.88 has not been tested, while 1.99.1 has. Use the workspace root containing `Cargo.toml`:

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace --all-targets
cargo test --locked --workspace --doc
cargo build --locked --release --workspace

# TCP discovery: replace this documentation-only address with an authorized CIDR.
cargo run --locked -p ono-cli -- scan 192.0.2.1/32 22,80,443

# Flow collector; stop with Ctrl+C (no graceful drain implementation yet).
cargo run --locked -p ono-cli -- collect-v9
# Explicit management interface, only after configuring exporter/firewall access:
cargo run --locked -p ono-cli -- collect-v9 192.0.2.10:2055
```

Default scan ports: 22, 53, 80, 443, 445, 3389, 8006 and 8080, all using TCP. `--help` is not implemented; no arguments prints scan usage and exits with status 2. The CLI recognizes `scan` and `collect-v9`. UDP reception and stdout processing are synchronous. Only scan systems you administer.

The original archive calls itself v0.2.0, while Cargo metadata says **0.1.0**. That metadata is preserved to avoid pretending a release occurred. A separate root `src/main.rs` contains an older telemetry HTTP prototype but is **not a Cargo target**. It does not establish that the flow collector has an API or UI.

## Development and handoff

- [Architecture and real file map](ARCHITECTURE.md)
- [Roadmap and acceptance criteria](ROADMAP.md)
- [Build/test details](docs/BUILD_TEST.md)
- [NetFlow v9 notes and known gaps](docs/NETFLOW_V9.md)
- [SQLite/storage plan](docs/STORAGE.md)
- [OPNsense/FreeBSD plan](docs/OPNSENSE_FREEBSD.md)
- [Contributing](CONTRIBUTING.md), [Claude instructions](CLAUDE.md), and [GitHub setup](GITHUB_SETUP.md)
- [Source provenance](docs/IMPORT.md), [licensing](docs/LICENSING.md), [verification](docs/VERIFICATION.md)

License: [Apache-2.0](LICENSE). Original attribution is retained in [NOTICE](NOTICE). There are no third-party Cargo dependencies in this baseline. Capacity targets of 1,000 devices, 100,000 active flows and 30-day aggregate history remain unmeasured. Flow visibility depends on what exporters deliver; routed traffic does not cover every switched LAN conversation.

No GitHub repository or remote push has been completed. The intended destination is `Optimusprimeums/open-network-observatory`, private initially. Follow the handoff to publish and verify the exact remote commit and CI results.
