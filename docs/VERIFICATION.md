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

## Suite development round (November 4, 2026)

Windows 11 x86_64 MSVC, Rust/Cargo 1.99.1, branch `phase1-collector-hardening`
([PR #1](https://github.com/Optimusprimeums/open-network-observatory/pull/1)).

| Check | Result |
| --- | --- |
| Hosted CI on the imported baseline `b9a868d` | Rust CI (Ubuntu + Windows) and dependency audit passed |
| `cargo fmt --check`, strict Clippy (workspace, all targets) | Passed |
| `cargo test --workspace` | 104 tests passed, 0 failed (core 33 + doc test, SNMP 53, store 8, daemon 9) |
| Decoder robustness | Deterministic mutation fuzzing (8,000 mutated datagrams) without panics; rejected input leaves state unchanged |
| SNMP | Byte-exact PDU encodings and RFC 3414 / RFC 2202 / RFC 4231 / NIST / FIPS 81 vectors; walkers against an in-process agent. **Not tested against real devices** |
| SNMP → storage → map | Loopback test: fake agent → facts → SQLite → topology with an LLDP edge |
| Access point radios | Store test: every client on an AP radio port (`phy0-ap0`, `wlan0`, ...) placed however many there are (by name, or by ifType ieee80211 for renamed RouterOS `wifi` interfaces), the wired uplink not used, a switch port towards the AP does not take a client off the radio; `packaging/openwrt/test.sh` serves BRIDGE-MIB from a fake sysfs with `bridge fdb` and `brctl showmacs`, under dash and BusyBox (CI). Not yet run on an OpenWrt AP |
| Loopback end-to-end | `ono serve` + `ono generate` (200 packets, 4,000 flows): all ingested, 0 queue drops; discovery of 127.0.0.1/32; API and UI served |
| Dashboard | Checked in a browser with `ono demo`: overview, map (layout, click-through), devices, device panel, traffic |
| OPNsense template | `test/render_ono_toml.py` passes locally (a stand-in for configd, not configd itself) |
| Hosted CI on `dcca1f9` | Rust CI (Ubuntu + Windows), dependency audit, Release build (Windows installer + zip, Linux archive) and FreeBSD workflow all passed |
| FreeBSD 14.3 (CI VM) | Workspace build and tests passed; `ono-0.1.0.pkg` built and installed; `service ono start` ran the daemon as user `ono`; `/api/v1/health` returned `"status":"ok"`; `service ono stop` stopped it. `os-ono-0.1.pkg` plugin package built from the upstream plugins tree |
| OPNsense plugin lint | `php -l`, `xmllint`, `shellcheck` and the template render check passed in CI |
| Not tested | Real NetFlow exporters, real SNMP devices, Linux runtime outside unit tests, OPNsense appliance, Windows installer on a clean machine, load/capacity, long-running soak |

## Monitoring and protocols round (November 5, 2026)

Windows 11 x86_64 MSVC, Rust 1.99.1, branch `monitoring-alerts`
([PR #2](https://github.com/Optimusprimeums/open-network-observatory/pull/2)).

| Check | Result |
| --- | --- |
| fmt, strict Clippy, `cargo test --workspace` | Passed; 231 tests |
| Flow protocols, loopback | One collector on three ports; `ono generate` sent 50 datagrams each of NetFlow v5, v9, IPFIX and sFlow: 4,000 flows stored, 0 malformed, 0 queue drops; protocol recorded per exporter |
| Monitoring | Store tests: threshold state machine, availability buckets, opt-out; Windows refused-connection timing handled |
| Events | Device down/up, new device (single summary on first inventory), interface down/up, exporter silent/resumed |
| Alert delivery | Webhook POST to a loopback HTTP server; ntfy not tested against the real service |
| Syslog | Loopback: RFC 5424, RFC 3164, OPNsense filterlog and Cisco formats parsed; error-level message raised one rate-limited event |
| SNMP traps | Loopback: v2c trap and inform; inform acknowledged; trap logged and raised |
| HTTPS | Generated certificate; `/api/v1/health` and UI over HTTPS; plain HTTP refused |
| Fingerprinting | Crate tests against loopback fake responders (NetBIOS, mDNS, SSDP, HTTP, SSH); built-in OUI table unverified, IEEE CSV recommended |
| UI | `ono demo`: overview down card, events, device monitoring panel, alert settings checked in a browser |
| Not tested | Real exporters of any protocol, real webhooks/ntfy, real syslog/trap senders, fingerprinting on a real LAN (multicast), OPNsense appliance |

## Benchmark round (November 5, 2026)

Windows 11 x86_64 MSVC, Ryzen 9 9900X3D, Rust 1.99.1, release build, branch `bench` on
`main` 77975fd. Full commands, tables and interpretation: [BENCHMARKS.md](BENCHMARKS.md).

| Check | Result |
| --- | --- |
| fmt, strict Clippy (workspace), `cargo test -p ono-bench` | Passed; 11 tests including a 2 s loopback smoke run of the binary |
| Decoder, single thread | v5 1.35–1.38 M, v9 371–430 k, IPFIX 301–426 k, sFlow 1.61–2.29 M datagrams/s; 0 rejected, 0 sequence anomalies |
| Pipeline, loopback, v9, 100,000 flow keys | Highest sustained rate in 8 s steps: 1,264 pps (≈38,000 flows/s), 0 loss; above that the SQLite writer falls behind |
| Pipeline, flat out | 149 k pps received with 0.09% socket loss and 0 collector drops; 95.6% of flows lost at the store queue; peak working set 198 MiB |
| Maintenance / size budget | Pruning limited to 1,000,000 flows per 60 s; a 64 MiB budget ended at 414 MiB; 13.4 s commit stall during the prune pass (3.5 s without pruning) |
| Inventory | 1,000 / 5,000 synthetic devices: discovery commit 82 / 427 ms; device list 1.5 / 7.2 ms; topology 1.1 / 5.6 ms |
| UDP receive buffer | OS default 64 KiB; 0.22% loss on 500-datagram bursts, 0 at 256 KiB (measured on the bench's own socket2 receiver; the collector cannot set SO_RCVBUF) |
| Not measured | Real exporters or NICs, Linux/FreeBSD/OPNsense hardware, runs longer than 125 s, 30-day aggregates, a real full filesystem (see the crash recovery round), power loss |

## Operations round (November 5, 2026)

Windows 11 x86_64 MSVC, Rust 1.99.1, branch `groups-reports` on `main` 3fac566.

| Check | Result |
| --- | --- |
| fmt, strict Clippy (workspace, all targets), `cargo test --workspace` | Passed; 289 tests |
| Sites, tags, bulk edit, import (store) | Tag normalisation and limits, case-insensitive site filter, "no site" filter, search combined with filters, bulk edit skipping unknown ids and rolling back on an invalid value, import creating/updating by address, all-or-nothing on a bad row, later discovery merging into an imported device |
| Reports | Store report against synthetic checks and flows (uptime 75% from 3 of 4 checks, traffic totals, top lists); schedule parsing and period lengths; a due schedule delivered to a loopback webhook exactly once per slot; network text escaped in HTML |
| Backup and restore | `VACUUM INTO` copy verified (integrity check, schema version) and reopened; refuses to overwrite; restore refused while a store has the database open (Windows; Linux/FreeBSD in CI), previous database kept whole |
| API, `ono demo` on loopback | Bulk edit, site/tag filters, CSV export headers, import success and rejection, report JSON/text/HTML, report send without destinations (400), streamed backup (SQLite header, temporary file removed), `ono backup` while serving, `ono restore` refused while serving; schedule validation through PUT /config |
| Permissions | Viewer: 403 on backup, bulk edit, import and report send; 200 on reports, sites and CSV export. Admin backup 200 and audited |
| UI, `ono demo` in a browser | Device selection and bulk tagging, site filter, Reports page, map site filter and "Group by site", Settings → Reports and Backup tabs; no console errors |
| Not tested | Scheduled email delivery to a real SMTP server, very large databases (backup time and size), restore on Linux/FreeBSD outside CI, OPNsense appliance |

## Sign-on and notices round (November 6, 2026)

Windows 11 x86_64 MSVC, Rust 1.99.1, branch `oidc-and-notices` on `main` 6f3eaaf.

| Check | Result |
| --- | --- |
| fmt, strict Clippy (workspace, all targets), `cargo test --workspace` | Passed; 300 tests, 1 ignored (the manual fake provider) |
| ID token checks | RS256 vector made with OpenSSL (only the public key is in the tree) and ES256 tokens signed in the test: valid tokens accepted; wrong nonce, issuer, audience or azp, expired, future-issued, not-yet-valid, missing claims, forged payload, foreign key, `none`/HS256/PS256/RS384, `crit` headers and ambiguous keys refused |
| Flow against a fake provider on loopback | Discovery, PKCE S256 checked by the provider, client secret via HTTP Basic, state single-use, callback from another browser refused, settings changed mid-flow refused, provider errors surfaced, key rotation refetches the JWKS once; a discovery document naming another issuer is refused |
| Router on loopback | Viewer and admin sign-in through `/api/v1/auth/oidc/*`, cookies (binding SameSite=Lax 5 min, session SameSite=Strict 8 h), role change applied to open sessions, user in no listed group refused and audited, disabled account refused and its sessions ended, `create_users = false`, one-time move to the callback host, `oidc.client_secret_file` refused over PUT /config while other sign-on settings apply without a restart |
| Store | Identities bound by (issuer, subject); a provider user named like a local admin gets a separate account; deleting the account removes the binding |
| Browser, fake provider and `ono serve` on loopback | Sign-in button, round trip to the provider and back signed in as a viewer, SSO badge and audit entries under Settings → Accounts, Settings → Single sign-on tab, refusal message on the sign-in form |
| Third-party notices | Generated for x86_64-pc-windows-msvc (184 crates, all with license files), x86_64-unknown-linux-gnu and x86_64-unknown-freebsd; license policy passes for all shipped and build-time crates; SPDX evaluator self-test |
| Not tested | A live authentik (or any real provider), TLS to a provider, the installer/archives/FreeBSD package containing the notices outside CI, OPNsense appliance |

## Service checks round (November 6, 2026)

Windows 11 x86_64 MSVC, Rust 1.99.1, branch `service-checks` on `main` 4cdc953.

| Check | Result |
| --- | --- |
| fmt, strict Clippy (workspace, all targets), `cargo test --workspace` | Passed; 308 tests, 1 ignored (the manual fake identity provider) |
| Store | Validation of kind, name, interval, timeout, threshold and device; due scheduling; up → down only after `fail_threshold` failures, one `service_down` and one `service_up` event per transition, carrying the device; hourly history and 24 h uptime (40% from 2 of 5); certificate warning once inside the window and again only after a renewal; definition changes reset state, renames do not; device deletion keeps the check unattached; history removed with the check |
| HTTP, on loopback | 200 with and without required text, missing text, 500 refused and accepted when listed, HEAD, redirect followed, redirect loop, 404, closed port |
| TCP | Open and closed loopback ports |
| TLS, generated certificates on loopback | Trusted through a test CA (TLS 1.3, issuer and days reported), untrusted against public roots unless `insecure`, self-signed, expired (down even with `insecure`), name mismatch, plain-HTTP server; expiry warning raised through the store |
| DNS | Fake UDP server: A answer behind another record, expected/unexpected address, no AAAA, NXDOMAIN, no answer within the timeout; system resolver for localhost; parser: truncation, pointer loop and 20,000 mutated answers without a panic |
| `ono demo` | Seeded checks (dashboard health, port, localhost DNS, a refused port) and history; list, overview counts and failing list, test without saving, validation errors (400), create, run now, history, Prometheus series, `service_down` event, report text and HTML sections |
| UI in a browser | Services page fits a 1024 px window, add-check form with Test (HTTP 200 with required text) and Save, overview tile, device drawer section, Reports page section |
| Not tested | Real services on the LAN or the internet (public CA trust path), IPv6 targets, long-running scheduling under many checks |

## Configuration backups round (November 6, 2026)

Windows 11 x86_64 MSVC, Rust 1.99.1, branch `config-backups` on `main` 054d059.

| Check | Result |
| --- | --- |
| fmt, strict Clippy (workspace, all targets), `cargo test --workspace` | Passed; 330 tests, 1 ignored (the manual fake identity provider). The Unix-only stand-in SSH test runs in Linux and FreeBSD CI |
| Line diff (`ono-core::textdiff`) | Edit distance equals a plain LCS table on 300 pseudo-random pairs; hunks with context merge and split like `diff -u`; CRLF and final-newline handling; bounded edit distance falls back to replace-all and says so |
| Store | Validation; first version, unchanged fetch (last seen moves, no version), change (diff counts, `config_changed`), failure once (`backup_failed`) then `backup_recovered`, failed jobs due again after an hour, retention keeps the newest N, 8 MiB limit, editing the target clears the last result but keeps versions, deletion removes versions |
| Normalising and presets | Cisco IOS sample with CRLF, terminal escapes, bell, invalid UTF-8 and timestamps: two fetches with different timestamps compare equal; glob matching; profile ignore lines add to the preset's |
| SSH command line | Options, key and password variants, IPv6 target with port, `--` before the host, `-oProxyCommand=x` and `-v` targets refused, password only in the askpass environment; the askpass helper answers password prompts only |
| Installed OpenSSH clients | Every option ONO passes (including the legacy algorithms) accepted by Git for Windows' OpenSSH 10.3 and Windows' built-in OpenSSH 9.5 against a closed loopback port. Found and fixed: `LogLevel=ERROR` made the Windows client print no reason at all |
| `run_bounded` | Output, exit code with the last stderr line, timeout kills the child, missing program |
| OPNsense API on a loopback HTTP server | Basic authentication header, 401 reported as refused credentials, a login page refused as not a configuration, redirects not followed |
| API on a loopback server | Viewers list jobs and profile names (no secrets) and cannot create jobs, read, download or diff versions; unknown profile and credentials in the URL refused; download file name; diff hunks; run now against a closed loopback port recorded as a failure; `PUT /config` keeps profile secrets from the redacted copy and refuses changes to profiles, `ssh_program` and `known_hosts` |
| `ono demo` in a browser | Backups page with two seeded jobs, versions dialog with diff to the previous version and between any two, ▶ against the loopback-only demo profile (failure shown and `backup_failed` event), overview tile, device panel section, Settings → Config backups tab, add-backup form |
| Not tested | Real switches, routers and firewalls; a real SSH server (password prompt path, host-key change); the OPNsense API on an appliance; `opnsense-local` on OPNsense |

## Interactive SSH backups round (November 6, 2026)

Windows 11 x86_64 MSVC, Rust 1.99.1, branch `interactive-ssh-backups` on `main` 4d865a5.

| Check | Result |
| --- | --- |
| fmt, strict Clippy (workspace, all targets), `cargo test --workspace` | Passed on Windows; 342 tests, 1 ignored (the manual fake identity provider). The Unix-only tests (real `sshd`, stand-in ssh) run in Linux and FreeBSD CI, where `ONO_REQUIRE_SSHD=1` makes a missing `sshd` a failure instead of a skip |
| Session driver with in-process stand-in devices | `enable` with a password; paging turned off by a setup command; paging left on with pager prompts erased by backspaces, by carriage return and spaces, by `ESC[K`, and not erased; output in 1, 2, 3 and 7 byte chunks; an already privileged prompt skips `enable`; a wrong enable password refused without appearing in the error; the command refused at a `>` prompt with a hint about `enable`; Junos-style `admin@fw1> ` prompt after a banner; a configured prompt glob; a silent device times out; a dropped session; the size bound |
| Terminal effects | Carriage return, backspace overwrite, `ESC[K`, colour codes, OSC titles, charset selection |
| Error replies | Short `% Invalid input` style replies fail the backup; long output with such a line is kept |
| Profiles | Presets choose the session and `session` overrides; enable, setup commands and prompt refused on one-command profiles; enable password without `enable`; multi-line commands refused; the enable password redacted in the API and kept on save |
| Installed OpenSSH clients | The session command line (`-tt`, no remote command) accepted by Git for Windows' OpenSSH and Windows' built-in OpenSSH against a closed loopback port |
| Real OpenSSH server on loopback (CI) | One-command fetch, then a terminal session with `enable` (password read with echo off), a wrong enable password and a refused command, with a forced-command stand-in device and throwaway keys; host key recorded on first use |
| Not tested | Real devices (the presets' setup commands and pager texts come from vendor documentation); Windows' OpenSSH clients in a terminal session against a server; in-session username/password logins |

## Configuration compliance round (November 7, 2026)

Windows 11 x86_64 MSVC, Rust 1.99.1, branch `compliance-rules` on `main` b06e9b3.

| Check | Result |
| --- | --- |
| fmt, strict Clippy (workspace, all targets), `cargo test --workspace` | Passed on Windows; 352 tests, 1 ignored (the manual fake identity provider) |
| Rule engine (`ono-core::compliance`) | Glob matching agrees with a plain recursive matcher on 20,000 pseudo-random pattern/text pairs over `a b * ?`; require and forbid, several patterns, case folding; blocks with indentation, `unless`, Junos curly braces and tabs; no matching blocks passes; findings capped at 20 and counted; validation |
| Found and fixed in the browser | A `*` in the configuration (the demo's masked `snmp-server community ******** RO`) was taken as a literal match for the pattern's `*`, so the line was missed; the reference comparison now covers it |
| Store | Validation; tag and site scopes; quiet check of a new rule; critical results first; offending line and number kept; a fixed configuration raises `compliance_passed` per rule; a passing job that breaks a rule raises one `compliance_failed` at the rule's severity with no configuration text in subject or message; unchanged state keeps its start time; narrowing a scope and disabling a rule remove results; dry run; deleting a job or rule removes results |
| API on a loopback server | Viewers read rules, templates and results without the offending lines, and cannot create, test or delete rules; bad bodies refused; create checks at once; dry run of a block rule; "back up now" against a loopback HTTP server stores a fixed configuration, checks it straight away and raises `compliance_passed` with no configuration text in the events; edit, check all, delete, 404 after delete; every template validates |
| `ono demo` in a browser | Compliance page with five seeded rules (one violation: SSH version 2 on the core switch), results dialog, add-rule form with templates and Test (pass, pass with blocks, fail with the offending line, and the "no block matched" message), overview tile, device panel section, summary report section, `ono_compliance_failing` metric |
| Not tested | Configurations from real devices (the templates follow vendor documentation) |

## Per-site permissions round (November 7, 2026)

Windows 11 x86_64 MSVC, Rust 1.99.1, branch `site-permissions` on `main` ffb2936.

| Check | Result |
| --- | --- |
| fmt, strict Clippy (workspace, all targets), `cargo test --workspace` | Passed on Windows; 356 tests, 1 ignored (the manual fake identity provider) |
| Route list | Every route a limited account needs is allowed with its method only; settings, users, audit, database copy, exporters, collector stats, discovery, import, reports, event export, metrics, alert tests, rule changes, checks, creating or editing backup jobs and service checks are refused; `PUT` on devices (the route is `PATCH`), non-numeric ids and other prefixes refused |
| Store | Site matching ignores ASCII case, treats a comma as part of a name, and excludes devices without a site; the scope holds the devices and their addresses; user sites are stored de-duplicated, an empty or invalid list is refused, `null` removes the limit |
| API on a loopback server, a viewer and an administrator limited to one site | Device list and device routes (others 404), events and the open-alert count, logs, acknowledging "all" only acknowledges theirs and naming another's event does nothing, sites and tags, the map, the overview (their counts, collector figures null), port totals empty, another site's traffic series 404; editing only their devices and only to their own site (never cleared), bulk edit with another site's device 404; backup jobs, versions, diffs and run limited, a limited viewer still cannot read configuration text; compliance counts and results over their jobs, dry run on another site's job 404; global routes 403 for the limited administrator; ping to another address refused before sending; tokens: only their own listed and deletable; creating, changing and clearing site limits; the last administrator of all sites cannot be limited, and a limited administrator no longer counts as one |
| `ono demo` in a browser | Five devices moved to a "Branch" site, a limited administrator signed in: navigation hides Settings, Discovery, Exporters and Reports and the Scan button; the footer names the sites; overview, map, devices, traffic, events, services, backups, compliance, logs and tools pages load with only their devices, and the create buttons are hidden. Found and fixed: the overview and logs pages failed on the refused collector stats. As the administrator of all sites, the Sites editor in Settings → Accounts |
| Not tested | Single sign-on accounts with site limits (they can be limited after their first sign-in; mapping provider groups to sites is not implemented) |

## Federation round (November 7, 2026)

Windows 11 x86_64 MSVC, Rust 1.99.1, branch `federation` on `site-permissions`.

| Check | Result |
| --- | --- |
| fmt, strict Clippy (workspace, all targets), `cargo test --workspace` | Passed on Windows; 361 tests, 1 ignored (the manual fake identity provider) |
| Store | Collector names validated and unique in any case; token lookup; a report replaces devices (duplicates dropped), adds events once in id order with the collector's name, the remote severity and control characters removed; a retried report adds nothing; too many events refused; silent once, resumed on the next report, never-reporting collectors are not silent; the remote's scan skips forwarded events but moves past them; cursor storage; rotating a token; deleting keeps events |
| Central URL rules | `https://` with host, port, IPv6 and path; `http://` only to loopback; no credentials, spaces or other schemes |
| Loopback, in process | A collector registered over the API (viewers refused), a remote store's first report (no history replayed), devices and summary on the central, new events forwarded once and queued for the central's alert channels, nothing twice on the next report; a wrong token reported as refused; user tokens refused by the report endpoint; a rotated token stops the old one; a malformed report refused; removing a collector removes its devices |
| HTTPS | The central's router served by axum-server with a freshly generated self-signed certificate: refused without `ca_file`, accepted with the certificate as `ca_file`; a `ca_file` without a certificate is an error |
| Config | A token is required (one of token and token_file), https enforced, interval bounds, the token redacted in the API and kept on save |
| Two processes on one PC | `ono demo` as central with a collector added in the UI; a second `ono serve` with its own config and database, `[federation]` pointing at it (token from a file, 15 s interval) and three invented devices imported: they appeared on the central under the collector within one interval; an event raised on the remote (alert test) arrived once as `[loopback-remote] Test notification sent`; the remote's Collectors page showed where it reports and the last good report |
| `ono demo` in a browser | Collectors page with the seeded branch collector (4 devices, 1 down), its devices, the overview tile, the forwarded event |
| Not tested | Separate machines and a WAN; many collectors or large reports (no capacity claims); remote traffic (not implemented) |

## Directory sign-in round (November 6, 2026)

Windows 11 x86_64 MSVC, Rust 1.99.1, branch `feature/ldap-sign-in` on `main` 749d3e5.

| Check | Result |
| --- | --- |
| fmt, strict Clippy (workspace, all targets), `cargo test --workspace` | Passed on Windows; 386 tests, 1 ignored (the manual fake identity provider) |
| Fake directory | An in-process LDAP v3 server on loopback (BER bind, search, unbind and StartTLS; and/or/not, equality, presence and Active Directory's in-chain filters; size limits; anonymous binds accepted for empty passwords and searches refused without a bind, as real directories do) holding a small Active Directory and a small OpenLDAP tree |
| Client against it | Service-account sign-in: entry found, groups from memberOf, role from a group name and from a DN written in another case and spacing, objectGUID as the id, user principal name accepted; the password checked by the last bind, after the only search. Wrong password and unknown user are both credential failures (with AD's `data 52e`); two matching entries refused. Empty passwords and names such as `*`, `alice)(uid=*`, `alice,OU=People` and `a\b` refused before any bind or search. Nested groups through the in-chain rule; direct bind with `{user}@corp.example`; OpenLDAP with `uid=` bind, entryUUID and a group search finding groupOfNames and posixGroup. A refused service account, a wrong base, a closed port, a missing password file and a server that never answers (2 s timeout) are directory failures |
| TLS | ldaps:// with a fresh self-signed certificate: accepted with it as `ca_file`; refused with another certificate, with the machine's CAs, and with a `ca_file` holding no certificate. StartTLS upgrade before the first bind |
| Config | ldap:// to a non-loopback host without StartTLS, StartTLS on ldaps://, credentials or a path in the URL, filters without `{user}` or with unknown placeholders, missing base, groups, template or service password, timeouts and invalid site names refused |
| Router on loopback with the fake directory | Status says directory sign-in is on; sign-in as an administrator and a viewer through `/api/v1/auth/login` with a session; the same account again by user principal name; listed as a directory account; not in a group 403; wrong password and unknown user give identical 401 answers; audit entries for both. A local account with a password answers for its name; with the directory down, directory names get 503 and local accounts still sign in. Site groups limit the account, a user in no site group is refused, an all-sites group lifts the limit. A disabled ONO account and `create_users = false` refused. `GET /config` redacts the service password and `PUT /config` keeps it; `ldap.url`, `ldap.ca_file` and `ldap.bind_password_file` refused over the API. The settings test reports steps, groups, role and verdict, creates no account, and is refused for viewers |
| Single sign-on site groups | Through the fake provider: a site group limits the account, a user in no site group is sent back with `?sso=nosite` and no account is created, the all-sites group lifts the limit at the next sign-in |
| Browser, `ono serve` on loopback | Settings → Directory renders with the URL and CA file read-only; Save works; Test sign-in against a closed loopback port shows "Directory problem: connecting … timeout". Found and fixed: the Test button called a helper that only exists in the Accounts panel; a "Sites from groups" line without sites was split at the DN's own `=` (now needs ` = `) |
| Not tested | A real Active Directory, OpenLDAP, FreeIPA or Samba server; referrals across domains; a large number of groups |

## Federation traffic and merged inventory round (November 6, 2026)

Windows 11 x86_64 MSVC, Rust 1.99.1, branch `feature/federation-traffic-inventory` on `main` 7c09eb7.

| Check | Result |
| --- | --- |
| fmt, strict Clippy (workspace, all targets), `cargo test --workspace` | Passed on Windows; 390 tests, 1 ignored (the manual fake identity provider) |
| Store | Traffic minutes stored per collector; a minute sent again replaces the stored one; minutes that are not whole, in the future or older than 31 days dropped; totals per collector over a window (collectors without traffic listed with 0); top lists kept when a report has none; links only between two different devices of the same report, unknown confidence stored as low, negative rates as 0; tags cleaned and searchable, as is the collector's name; dashboard address stored; more than 1,500 minutes or 256 KiB of top lists refused; removing a collector removes its traffic and links; migration 11 |
| Loopback, in process | A remote store with real NetFlow v9 records reported to the central's router: the collector's series (5000 bytes), every site together (5300 with the central's own 300), the local series alone (300); a second report with overlapping minutes added nothing; per-collector totals; top talkers and conversations as reported, without the collector's device ids, with the window and time; `source=all` refused for top lists; unknown collector 404, malformed source 400; the map with `remote=true` has both remote devices with negative ids and "collector · site", and without it none; an account limited to sites gets 403 for collector sources and the per-collector totals, and no remote nodes on the map. Dashboard address and top-list cleaning rules |
| `ono demo` in a browser | Seeded branch collector with a day of traffic, top lists, links, tags and a dashboard address. Traffic: source choices, "Every site" with the by-source table, one collector with its lists and when they were reported. Devices: the hint "4 more at remote collectors", Everywhere with the Where column, a remote device's read-only panel with the link to its dashboard. Map: Remote collectors on, the collector chosen in the site filter shows its four devices and three links; clicking one opens the remote panel. Collectors: traffic in the last hour and Open ↗. Found and fixed: the map's site list could be replaced after the collector choices were added; a sawtooth demo curve |
| Two processes on one PC | `ono demo` as central with a collector registered over the API; a second `ono serve` with its own config and database, NetFlow on a loopback port, `[federation]` with a token file, 15 s interval and `dashboard_url`; `ono generate` sent 4,000 synthetic flows to it. The central showed the collector's traffic (4,000 flows) in its per-collector totals and its top talkers within one interval. Found and fixed (separate commit): when an extra NetFlow port was taken, the warning named the main port instead |
| Not tested | Separate machines and a WAN; many collectors or large reports (no capacity claims) |

## Collector traffic in reports and metrics round (November 7, 2026)

Windows 11 x86_64 MSVC, Rust 1.99.1, branch `collector-traffic-reports` on `main` d585d9c.

| Check | Result |
| --- | --- |
| fmt, strict Clippy (workspace, all targets), `cargo test --workspace --all-targets` | Passed on Windows; 389 tests, 1 ignored (the manual fake identity provider) |
| Store | Per-collector totals over a window with both ends included: the newest minute alone, the minute before it, a window after the newest minute (0); collectors without traffic listed with 0 |
| Loopback, in process | After a remote store's report (5000 bytes of NetFlow v9): the summary report lists the collector's 5000 bytes; the text report says "Remote collectors: 5.0 KB more." and "2 devices, 0 down, 5.0 KB of traffic"; the HTML report has a Traffic column; `/metrics` has `ono_collector_traffic_bytes_last_hour` 5000 and `ono_collector_last_report_seconds` for it |
| `ono demo` in a browser | Reports page: a "remote traffic" tile and a Traffic column for the seeded branch collector; the text report and `/metrics` show the same collector's traffic |
| Not tested | Separate machines and a WAN; many collectors (no capacity claims) |

## Crash recovery and full-database round (November 7, 2026)

Windows 11 x86_64 MSVC, Rust 1.99.1, branch `storage-crash-recovery` on `main` 987792a.

| Check | Result |
| --- | --- |
| fmt, strict Clippy (workspace, all targets), `cargo test --workspace --all-targets` | Passed on Windows three times in a row; 392 tests, 2 ignored (the manual fake identity provider and the crash test's child) |
| Killed writer | A child process (the test binary started again) writes numbered 8-flow NetFlow v9 packets in batches of up to 7 and reports each flush; it is killed four times on one database at a different point each time. Every time: the database passes `PRAGMA integrity_check` before and after reopening; every packet reported committed is present; no packet is partly stored; raw flow count and bytes equal the minute rollups and the exporter counters. The kills landed mid-write: 20 to 77 packets beyond the last reported commit were stored, all of them whole |
| Full database | Page count capped with `PRAGMA max_page_count` on the writer's connection after 3,200 stored flows: the next failing batch is counted (`write_errors`, `flows_failed`, "database or disk is full"), no queue drops, written + lost equals submitted; the writer then pruned the oldest raw flows (`full_prunes`), and new traffic from a new exporter was stored again while still capped; rollups kept the whole written history; the database passes the integrity check and reopens |
| Failed batch | A new exporter's packet in a batch that fails: nothing counted as written, its flows counted as lost, no exporter row left; the same exporter's next packet is stored with its own row |
| Found and fixed (separate commits) | `flows_written` counted flows of batches that later failed; the exporter id cache was not cleared when only the commit failed; `flush()` could return before a failed batch was counted, because the failing batch dropped its later flush waiters |
| Not tested | Power loss; a real filesystem running out of space (the WAL cannot grow either); a crash during a schema migration |

## Migration crash round (November 7, 2026)

Windows 11 x86_64 MSVC, Rust 1.99.1, branch `migration-crash-test` on `main` e6174ca.

| Check | Result |
| --- | --- |
| fmt, strict Clippy (workspace, all targets), `cargo test --workspace --all-targets` | Passed on Windows twice in a row; 394 tests, 3 ignored (the manual fake identity provider and the two crash tests' children) |
| Upgrades from every version | Databases created at every schema version from 0 to 10 upgrade on open to version 11, pass the integrity check and have exactly the schema of a new database (tables, indexes and their SQL) |
| Killed during an upgrade | A database at version 10 holding a collector; a child process runs migration 11's SQL followed by a long write in the same transaction and is killed once 8 MiB are in the WAL. Afterwards: integrity check passes, still version 10, neither migration 11's table nor the filler exists; the next normal open upgrades to 11, keeps the collector (with the new column empty) and matches a new database's schema. The children are killed even when the test fails |
| Not tested | Power loss during an upgrade; a real full filesystem during an upgrade |

## IPv6 discovery round (November 8, 2026)

Windows 11 x86_64 MSVC, Rust 1.99.1, branch `feature/ipv6-discovery` on `main` 1a88eb4.

| Check | Result |
| --- | --- |
| fmt, strict Clippy (workspace, all targets), `cargo test --workspace --all-targets` | Passed on Windows; 399 tests, 3 ignored (the manual fake identity provider and the two crash tests' children) |
| Targets and scope | IPv6 addresses and CIDRs parsed; a /126 expands to its three hosts without the subnet-router address; a /112 minus a /113 exclusion expands to 32,768 addresses, and is refused above `max_hosts`; a /64 is not expanded but admits addresses inside it; exclusions apply to both families; IPv4-mapped addresses count as IPv4; /129 and malformed addresses refused, also by `ono check-config`; covering rules for the run-now API |
| Loopback sweep | A pass over `::1/128` and `::2/127` with `::2` excluded probed `::1` and `::3`, found `::1` with the listening TCP port, and stored it as a device with address `::1` |
| ICMPv6 | `Icmp6SendEcho2` echo to `::1` answered on Windows without administrator rights; the Linux/macOS datagram-socket path is built in CI but only exercised where unprivileged ICMPv6 is allowed |
| Store | A dual-stack device seen first over IPv6 takes its IPv4 address as the main one and keeps it; an IPv6-only device keeps its IPv6 address. Found and fixed (separate commit): link-local, multicast and other non-unique addresses from SNMP neighbor and address tables were stored |
| Not tested | A real IPv6 network (no scanning of real networks in tests): neighbor caches of real hosts, routers' ipNetToPhysicalTable over SNMP, mDNS/SSDP responders over IPv6, ICMPv6 on Linux or FreeBSD hosts |

## Remote flow search round (November 8, 2026)

Windows 11 x86_64 MSVC, Rust 1.99.1, branch `feature/remote-flow-search` on `main` 6457af2.

| Check | Result |
| --- | --- |
| fmt, strict Clippy (workspace, all targets), `cargo test --workspace --all-targets` | Passed on Windows; 403 tests, 3 ignored (the manual fake identity provider and the two crash tests' children) |
| Search queue | A search handed to the collector already polling for it; another collector cannot answer it, its own collector can, once; nothing is left behind. An unanswered search times out and is withdrawn; a fifth search waiting for one collector is refused while other collectors are unaffected. Window, row count and IP filter cleaned (an injection-shaped filter refused) |
| Loopback, in process | A remote store with NetFlow v9 records answered over the central's router: a viewer's search filtered by IP returned the one matching record with its bytes, a search without filter respected the row limit, both are in the audit log; no poller gives 504 within the requested wait; a bad IP filter 400, an unknown collector 404; a user token cannot poll, a collector token cannot search, an answer to an unknown search 404; an account limited to sites 403 |
| Two processes on one PC | `ono demo` as central with a collector registered over the API; a second `ono serve` (discovery off, NetFlow on a loopback port, `[federation]` with a token file) received 1,000 synthetic flows from `ono generate`. On the central's Traffic page with that collector chosen: Search returned 200 records in about 0.1 s, an IP filter (Enter) returned only that address's 4 records; with the collector stopped, the page said it did not answer within 20 s. Found and fixed (separate commit): when an extra flow port (IPFIX 4739, sFlow 6343) was taken, here by the demo on the same machine, the whole flow collector did not start; now only that port is skipped, with a warning |
| Not tested | Separate machines and a WAN; a proxy or load balancer that closes long-held requests in under 25 s; many collectors searched at once |

## Windows sign-in round (November 8, 2026)

Windows 11 x86_64 MSVC, Rust 1.99.1, branch `feature/kerberos-sign-in` on `main` 446b457; a stand-alone PC (no domain).

| Check | Result |
| --- | --- |
| fmt, strict Clippy (workspace, all targets), `cargo test --workspace --all-targets` | Passed on Windows; 408 tests, 3 ignored (the manual fake identity provider and the two crash tests' children) |
| Groups and names | Matching by `DOMAIN\Group`, by the name alone (never against a SID's text) and by SID, any case; account names `user`, then `user@domain` |
| SSPI in process | An SSPI client for the current Windows user signed in to the server side (Negotiate, here NTLM in two steps): the user's name and SID, Everyone (S-1-1-0) among the groups, nothing left pending; empty, oversized and non-SPNEGO tokens refused |
| HTTP through the router | Off: 303 to `/?sso=off`. On, Everyone as viewers, NTLM allowed: the handshake over one kept-alive connection ended in 303 with a session cookie; `/auth/me` says the Windows user, viewer; the status endpoint offers the button; signing in again with Everyone as administrators made the same account an administrator; the audit log has the Windows sign-ins. In no listed group: `/?sso=nogroup` and no cookie. NTLM with `allow_ntlm` off: `/?sso=ntlm`, audited. A garbage token: `/?sso=windows` |
| Real browser | `ono serve` on loopback with Windows sign-in on: at `http://127.0.0.1` the browser did not negotiate and showed the fallback page; at `http://localhost` it negotiated by itself, the account `nick` was created as a viewer with a session; after signing out the sign-in page showed **Sign in with Windows**, and one click signed in again. Found during the test: a test HTTP client that does not read the 401 page opens a new connection and breaks NTLM's second step (browsers keep it) |
| Not tested | An Active Directory domain with Kerberos tickets, SPNs and group policy for the browser allowlist; ONO on Linux or FreeBSD (refused by the config check) |

## Release v0.1.0 (November 8, 2026)

Tag `v0.1.0` on `main` d33d34d; release workflow run 42430528078 (linux, notices, windows, publish all passed).

| Check | Result |
| --- | --- |
| Assets | Windows installer and zip, Linux tarball, FreeBSD `ono-0.1.0.pkg`, OPNsense `os-ono-0.1.pkg` and plugin source, third-party notices, SHA256SUMS |
| Provenance | The FreeBSD/OPNsense files the publish job attached did not match the FreeBSD run for the tag (42430528085, same commit): they were left in the runner's workspace by an earlier FreeBSD build, and the publish job (no checkout) uploaded everything in `dist`. They were replaced with that run's artifact and SHA256SUMS corrected; every asset was downloaded again and passed `sha256sum -c`. Fixed for later releases: the publish job starts from an empty `dist`, and the release workflow builds the FreeBSD packages in its own run |

## First appliance test, OPNsense on FreeBSD 15.1 (November 11-12, 2026)

v0.1.0 on the user's OPNsense test firewall (FreeBSD 15.1-RELEASE-p6 amd64), with the FreeBSD 15.1 packages from CI, and three MikroTik RouterOS exporters on the LAN. Fixed for v0.1.1 from what it showed.

| Found | Fix |
| --- | --- |
| The v0.1.0 packages are built on FreeBSD 14 | CI builds and packages on 14.3 and 15.1; packages are named `-freebsd14` / `-freebsd15` (#25) |
| `pkg add` of the plugin lists it as "misconfigured", then (registered) "orphaned" | Documented: register with `firmware/register.php install os-ono`; "orphaned" is expected for a package installed by hand (#26) |
| With HTTPS on (the plugin's default) the service showed running but nothing answered: the daemon could not write its certificate in the root-owned config directory and was restarted every few seconds | The rc script creates the certificate as root (root:ono, key 0640); FreeBSD CI starts with HTTPS on and fetches `/api/v1/health` over HTTPS (#26) |
| NetFlow on `127.0.0.1:2055`: "Address already in use", held by OPNsense's Insight collector (flowd) | Plugin default 2056; help and guide say to add it as another destination (#26) |
| ONO's own Settings page failed to save with "Permission denied" (the plugin generates the file) | The page is read-only with a notice naming the plugin; PUT refuses with 409 (#26) |
| The Exporters page always said UDP 2055 and NetFlow v9 | It shows the real listen address and the protocols ONO decodes (#26) |
| OPNsense's own export: hundreds of restarts, most datagrams without a template, millions "missing" | One export per interface through one socket, same source ID, interleaved sequence runs; up to 8 runs are followed and a restart needs uptime to go back over 10 s (#27) |
| Only one of three MikroTiks appeared, with many rejected | MikroTik pads FlowSets with leftover bytes; padding content is no longer checked, only counted (#27) |
| After ONO was configured with discovery on 192.168.2.0/24, the firewall stopped allowing new connections from much of the LAN | CrowdSec (`pf-scan-multi_ports`) banned the NAS at 22:55:52 UTC, the minute ONO's config was written: late answers to ONO's 400 ms probes from the firewall met no pf state, were blocked and logged, and looked like the NAS scanning the firewall. Later the same scenario banned GitHub's Actions broker and Anthropic after an OPNsense upgrade dropped states (taking the CI runners offline). Plugin discovery now uses a 1.5 s timeout and warns to whitelist the LAN in CrowdSec/Suricata; the guide shows the whitelist (#31) |
| Not yet verified on the appliance | v0.1.1 itself: HTTPS start, port 2056, all three MikroTiks listed, restarts no longer counted for OPNsense's export |

## Second appliance round, v0.1.1 on OPNsense (November 13, 2026)

v0.1.1 from the release (FreeBSD 15 packages, checksums verified on the firewall), installed with `pkg add -f` and registered. The user's observations, collected over SSH:

| Checked | Result |
| --- | --- |
| HTTPS start | Service running; `sockstat` shows the dashboard on the LAN address with `tls = true`; health answered over HTTPS |
| NetFlow port | ONO on the configured port (2057), no "Address already in use" |
| All three MikroTiks listed | Yes, after clearing their old pf states (below) |
| CrowdSec | `cscli decisions list`: no active decisions with the LAN whitelisted |

| Found | Fix |
| --- | --- |
| The UI could not be opened by the firewall's name: the self-signed certificate, and the OPNsense GUI sends HSTS for that host name (all ports), so Chrome gives no way past the warning | Plugin 0.1_2: **Certificate** setting, default the web GUI's certificate, exported with its chain before every start/restart (#32) |
| Other names for the UI were refused by the Host check and could not be added from the plugin | Plugin 0.1_2: **Additional host names** (#32) |
| The UI timed out from the LAN | The LAN had no rule passing TCP to the firewall on 8787; documented |
| MikroTik flows arrived at the firewall (tcpdump) but never at ONO, neither accepted nor refused; the new pass rules counted 0 packets | UDP states created before the listen address and rules changed never expired (the exporters send every few seconds) and kept steering the packets. `pfctl -k <exporter>` fixed it; documented in the guide's troubleshooting section |
| With NetFlow on the LAN address, the firewall's own export arrives from that address and was refused (shown under dropped senders) | Documented: add the firewall's address to Allowed exporters |
| Not yet verified on the appliance | Plugin 0.1_2 (certificate export, extra host names); sequence/restart counters for the MikroTiks over time |
