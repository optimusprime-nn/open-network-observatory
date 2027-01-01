# Claude cross-development handoff

## Start here

The project lives at github.com/optimusprime-nn/open-network-observatory (private). The user wants
a full, easy-to-use suite: network map (routers/switches/servers via discovery and SNMP),
traffic (NetFlow), Windows-first packaging and an OPNsense plugin. Read README.md,
ARCHITECTURE.md, ROADMAP.md (status table) and docs/VERIFICATION.md before changing behavior.
Never scan or export from real networks as part of tests; use loopback, `ono demo` and synthetic
fixtures. Do not deploy to an appliance.

## Current state

- CI runs only on the optimusprime-nn self-hosted runners (Linux jobs in containers on
  `[self-hosted, Linux, X64, big]`, Windows on `[self-hosted, Windows, X64, msvc]`); do not
  switch jobs back to GitHub-hosted runners.
- Crates: `ono-core` (std only), `ono-snmp`, `ono-store` (rusqlite bundled), `ono` (binary).
- Contracts: docs/CONFIG.md (ono.toml; the OPNsense plugin generates it) and docs/API.md.
- Releases: v0.1.0, v0.1.1, v0.1.2, v0.1.3, v0.1.4, v0.1.5, v0.1.6, v0.1.7, v0.1.8, v0.1.9, v0.1.10, v0.1.11, v0.1.12, v0.1.13, v0.1.14, v0.1.15, v0.1.16, v0.1.17, v0.1.18, v0.1.19, v0.1.20, v0.1.21, v0.1.22, v0.1.23 (the original archive was v0.2.0-labelled; that label was never
  used). Tag only when the user asks, after raising [workspace.package] version in Cargo.toml:
  `.github/workflows/release.yml` requires the tag to match it.
- `src/main.rs` at the root is the preserved original prototype and is not built.
- Windows is exercised locally; Linux in CI; FreeBSD builds in CI; OPNsense field-tested on the
  user's firewall (docs/VERIFICATION.md appliance rounds).
  SNMP is tested only against the in-process fake agent.

## Engineering discipline

Preserve the archive and attribution. Keep source fixes separate from new features. Rustfmt and strict Clippy are expected; packaged lint cleanup uses `as_chunks` and let-chains, making Rust 1.88+ necessary by syntax/API, with only 1.99.1 tested. Re-run documented checks in your environment. Do not add a tested-MSRV claim without actually testing it.

Use checked offsets and bounded allocation/cache/queues. Keep parsing deterministic and independent of sockets/storage. Retain exporter provenance, unsigned counters and timestamp/sampling semantics. Missing values must not silently become zero. Keep SQLite off reception, make rollups idempotent, and model IP addresses as observations rather than durable identity.

Use synthetic fixtures and loopback tests. Do not commit private captures, live databases or secrets. Capacity goals require measured rate, memory, disk and drop results; inventory size alone proves nothing. Update the feature matrix, roadmap and verification as implementation progresses.
