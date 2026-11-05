# Source provenance and import

Original conversation: Develop Network Scanner, ID `6aec020f-216c-83e8-9af2-c4c7a6a50027`. The user supplied the original ZIP directly after its retained sandbox link could not be accessed.

| Property | Observed value |
| --- | --- |
| Filename | open-network-observatory-v0.2.0-source.zip |
| Bytes | 11,988 |
| Entries, including directories | 17 |
| SHA-256 | 72442c055c1d2a408848942fc56b6e4b2f7057a98bc34e46f36f30fedc680363 |
| ZIP CRC/integrity | Passed |
| Extraction path checks | Passed |
| Original source files | Nine |
| Intact baseline commit | aa2d49c (full ID available in bundled Git history) |

Validation checked entry count and expanded size, absolute/traversal paths, backslashes, colons, trailing dots/spaces, duplicate case-folded destinations, symlinks, destination containment and compression ratios before extraction. These checks and the hash identify the supplied bytes; they are not independent upstream authenticity proof.

All nine source/config/license/readme files were inspected. No third-party dependencies or build scripts were present, and no credentials were observed in the inspected content. The original license is an Apache-2.0 application notice rather than the full terms. The handoff supplies full official terms and retains original attribution in NOTICE.

The unchanged archive was committed first. Subsequent changes add documentation, CI, Cargo.lock, formatting and two Clippy cleanups. Package metadata remains 0.1.0 although the archive is labeled v0.2.0. The root telemetry prototype remains preserved outside Cargo targets. No claim is made that it has been built or integrated.

The original ZIP, inspection metadata and complete local Git history are included under the handoff's `provenance/` directory. No GitHub repository, push or hosted CI result has been verified. See GITHUB_SETUP.md in the project root for publication steps.
