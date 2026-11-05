# Licensing

The original workspace declares `Apache-2.0`, and its LICENSE contains the Apache application notice with `Copyright 2026 Open Network Observatory contributors`. The handoff replaces that abbreviated license file with the full official Apache 2.0 terms and preserves the original copyright in NOTICE. The exact original file remains in both the untouched source archive and baseline Git commit.

The full text was retrieved from [the Apache Software Foundation](https://www.apache.org/licenses/LICENSE-2.0.txt). No new ownership claim or contributor agreement is introduced.

The inspected Cargo manifests and generated lockfile contain no third-party Cargo dependencies: ono-cli depends only on the local ono-core crate. Future dependencies, native libraries, copied assets and redistributed binaries require their own license/notice review. The cargo-audit workflow checks advisories; it does not replace a license review.
