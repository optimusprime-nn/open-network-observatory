# Licensing

The original workspace declares `Apache-2.0`, and its LICENSE contains the Apache application notice with `Copyright 2026 Open Network Observatory contributors`. The handoff replaces that abbreviated license file with the full official Apache 2.0 terms and preserves the original copyright in NOTICE. The exact original file remains in both the untouched source archive and baseline Git commit.

The full text was retrieved from [the Apache Software Foundation](https://www.apache.org/licenses/LICENSE-2.0.txt). No new ownership claim or contributor agreement is introduced.

## Third-party dependencies

The baseline had none. The suite now uses crates from crates.io (Tokio, Axum, Clap, Serde, TOML,
rusqlite with bundled SQLite, windows-service/windows-sys, if-addrs, dns-lookup, socket2, ureq and
rustls/ring for alert delivery and dashboard HTTPS, rcgen, axum-server and, in `ono-snmp`,
RustCrypto primitives). On the lockfile as of this change, 193 third-party packages resolve to permissive licenses:
MIT and/or Apache-2.0 (most), plus ISC and Apache-2.0 AND ISC (ring, rustls/webpki), Zlib,
BSD-3-Clause, BSL-1.0, Unlicense, Unicode-3.0 and CDLA-Permissive-2.0 (webpki-roots' Mozilla CA
data). SQLite itself is public domain. No copyleft-only dependency is present (one crate offers
LGPL-2.1 only as one of three options).

`packaging/third_party_notices.py` writes `THIRD-PARTY-NOTICES.txt` for one target: every crate
compiled into `ono` (normal dependencies; proc-macros and build-only crates are left out), its
license expression and repository, and the license and notice files each crate ships, with
identical texts printed once. The Windows installer and zip, the Linux archive and the FreeBSD
package include it. The same script fails when any dependency, build-time ones included, has a
license expression that cannot be met with the allowed set (MIT, Apache-2.0, BSD, ISC, Zlib,
BSL-1.0, Unicode, CDLA-Permissive-2.0, Unlicense, CC0, 0BSD); CI runs it with `--check` on
every push. On the lockfile as of this change: 184 crates ship in the Windows binary, all with
license files. The cargo-audit workflow checks advisories; neither replaces a legal review.
