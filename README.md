# Open Network Observatory (ONO)

Apache-2.0 licensed, Rust-only network observability project, initially targeting LAN TCP discovery and eventually passive flow monitoring and OPNsense/FreeBSD integration.

## Current scope (v0.2.0 development baseline)

- Cargo workspace and shared IPv4 subnet calculation library
- CLI TCP-connect scanner for IPv4 CIDR networks
- Bounded target count (4096), 150ms connection timeout, user-selectable ports
- Shows hosts with at least one responding TCP port
- Unit tests for CIDR handling and NetFlow v9 decoding
- UDP NetFlow v9 collector with exporter/domain-scoped templates, bounded parsing, IPv4/IPv6 fields, ports and counters
- NetFlow v9 collector prints decoded flow records to stdout (no database persistence yet)

**Not yet implemented:** ARP/ICMP discovery, UDP port scanning, host fingerprinting, live packet capture, IPFIX, dashboard, API, persistence, or OPNsense integration. NetFlow v9 options templates and enterprise-specific fields are not decoded. The collector is an initial implementation, not a production-hardened decoder. Hosts with no responding TCP ports are not shown. Scanning is sequential in this initial baseline.

## Build and run

Install the stable Rust toolchain with Rust 2024 support, then:

```sh
cargo test --workspace
cargo run -p ono-cli -- scan 192.168.1.0/24 22,80,443
# Start collector on loopback (default):
cargo run -p ono-cli -- collect-v9
# To receive from an authorized remote exporter, explicitly bind an interface:
cargo run -p ono-cli -- collect-v9 0.0.0.0:2055
```

Only scan networks you own or are authorized to assess.

## Design direction

Rust 2024; Tokio/Axum for future API; Leptos/WASM for future UI; SQLite for local persistence; capture backends abstracted for Linux/Windows/FreeBSD. No packet payload retention by default. OPNsense plugin packaging will be a separate integration layer.

## License

Apache License 2.0. See LICENSE.

## Architecture decisions

Target: approximately 1,000 devices, SQLite first, optional remote storage later. NetFlow v9 first, IPFIX next. The v9 decoder currently uses the Rust standard library without third-party dependencies; it maintains a bounded template cache by expiry but has no global cache-size cap yet. Never expose an unauthenticated UDP collector to the public internet. Future work: SQLite writer, rate limiting, sequence metrics, options templates, asynchronous ingestion, capture adapters, REST API and dashboard.

## Verification

The source was packaged and inspected, but this environment has no `cargo` or `rustc`; compilation, tests and real network ingestion have **not** been executed. Run `cargo test --workspace` before deployment.
