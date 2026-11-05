# Claude cross-development handoff

## Start here

The original Rust source has been imported and inspected. Read README.md, ARCHITECTURE.md, GITHUB_SETUP.md, docs/VERIFICATION.md and ROADMAP.md. The user's current request is to receive this ZIP so Claude can get GitHub running. Do not deploy to a real network or appliance as part of repository setup.

## Verified baseline

- Source archive: `open-network-observatory-v0.2.0-source.zip`, SHA-256 `72442c055c1d2a408848942fc56b6e4b2f7057a98bc34e46f36f30fedc680363`.
- 17 ZIP entries, 11,988 bytes; integrity and safe-path checks passed.
- Two Cargo members: `ono-core` and `ono-cli`; no third-party Cargo dependencies.
- The archive label is v0.2.0 but Cargo says 0.1.0. Do not quietly relabel it as a published release.
- Seven existing unit tests passed on Windows. Full packaged-revision results are in docs/VERIFICATION.md and validation logs.
- `src/main.rs` at the root is outside the virtual Cargo workspace; do not describe it as an integrated flow dashboard.
- Source baseline is preserved as the first Git commit. A Git bundle in the handoff contains local history; see GITHUB_SETUP.md.

## Product direction and current gaps

Rust active discovery and continuous monitoring for about 1,000 devices. NetFlow v9 first, then IPFIX; sFlow is distinct. SQLite first, asynchronous ingestion, correlation, API and UI later. Tokio/rusqlite/Axum/Leptos are proposed, not current dependencies. FreeBSD and OPNsense are planned.

Current discovery is sequential TCP-connect scanning capped at 4,096 addresses, 150 ms per port. Collector is blocking UDP 2055 on localhost by default and prints `Flow` values. Templates are scoped to exporter IP/source ID/template ID, with inactivity expiry but no capacity cap. Unknown templates are silently skipped. Options, sampling, sequence diagnostics, restart invalidation, persistent storage and graceful shutdown are missing. Malformed packets can mutate template state before returning an error. See NetFlow notes before strengthening correctness claims.

## Immediate task: GitHub

Prefer `Optimusprimeums/open-network-observatory`, private initially unless the user directs otherwise. The connector previously authenticated as Optimusprimeums; the installed GitHub CLI credential was invalid. No repository or push was created by this work. Do not claim publication until the URL, remote head and Actions results are verified. Do not embed credentials in code, URLs, logs or the repository.

Use GITHUB_SETUP.md to restore the bundled Git history or initialize from the source tree. Inspect any existing repository before pushing; do not overwrite unrelated history. Run CI on the exact published commit, report failures plainly, and update verification with actual results. Windows has been exercised; Linux, FreeBSD and OPNsense have not.

## Engineering discipline

Preserve the archive and attribution. Keep source fixes separate from new features. Rustfmt and strict Clippy are expected; packaged lint cleanup uses `as_chunks` and let-chains, making Rust 1.88+ necessary by syntax/API, with only 1.99.1 tested. Re-run documented checks in your environment. Do not add a tested-MSRV claim without actually testing it.

Use checked offsets and bounded allocation/cache/queues. Keep parsing deterministic and independent of sockets/storage. Retain exporter provenance, unsigned counters and timestamp/sampling semantics. Missing values must not silently become zero. Keep SQLite off reception, make rollups idempotent, and model IP addresses as observations rather than durable identity.

Use synthetic fixtures and loopback tests. Do not commit private captures, live databases or secrets. Capacity goals require measured rate, memory, disk and drop results; inventory size alone proves nothing. Update the feature matrix, roadmap and verification as implementation progresses.
