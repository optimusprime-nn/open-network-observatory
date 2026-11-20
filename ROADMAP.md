# Development roadmap

All dates are intentionally unset. Capacity figures are targets until supported by reproducible measurements.

## Status

| Phase | State |
| --- | --- |
| 0. Baseline | Done: published to GitHub, hosted CI green on the imported commit |
| 1. Collector correctness and bounded ingestion | Implemented with synthetic fixtures, mutation fuzzing and loopback tests; soak/load tests not yet run |
| 2. SQLite persistence | Implemented (schema v1, batched writer, rollups, retention, size budget); killed-process recovery (also during an upgrade), upgrades from every schema version and full-database tests (see docs/STORAGE.md); power loss and a real full filesystem open |
| 3. Inventory and correlation | Implemented: MAC/name/address identity, address history, LLDP/CDP/FDB/ARP links, SNMP polling; IPv6 discovery (prefixes from /112 swept, larger ones through neighbor tables, ICMPv6 echo; loopback tests, real IPv6 networks open) |
| 4. API and dashboard | Implemented: REST API, embedded dashboard and network map, HTTPS, user accounts |
| 5. FreeBSD and OPNsense | rc.d, pkg and OPNsense plugin written and built in CI; appliance testing open |
| 6. Scale and more protocols | NetFlow v5, IPFIX and sFlow v5 implemented (see docs/PROTOCOLS.md); loopback benchmarks in docs/BENCHMARKS.md; real-hardware soak open |
| 7. Monitoring, alerts, logs | Implemented: availability checks, events, webhook/ntfy/email delivery, syslog and SNMP v1/v2c/v3 traps, device fingerprinting, dashboard HTTPS |
| 8. Accounts and alert rules | Implemented: users/roles/API tokens/audit log; utilization and traffic thresholds; mute and maintenance windows |
| 9. Operations | Implemented: sites and tags, bulk edit, CSV import/export, summary reports (on demand and scheduled), database backup and restore |
| 10. Sign-on and release hygiene | Implemented: OpenID Connect single sign-on with group-mapped roles (fake-provider tests; live authentik acceptance open); generated third-party notices in every package and a license policy check in CI |
| 11. Service monitoring | Implemented: HTTP(S), TCP, TLS certificate and DNS checks with history, alerts, reports and metrics (loopback tests) |
| 12. Configuration backups | Implemented: SSH (presets for common vendors), interactive SSH sessions (paging, `enable`), OPNsense API and HTTP fetches, change-only versions, diffs, change/failure events, reports and metrics (loopback stand-ins and a loopback OpenSSH server in CI; real devices open) |
| 13. Configuration compliance | Implemented: require/forbid rules with blocks and scopes, templates, dry-run test, results with offending lines (admins only), transition events, overview, device panel, reports and metrics (synthetic configurations) |
| 14. Per-site permissions | Implemented: accounts limited to sites, default-deny route list, every allowed route narrowed to the sites' devices, site administrators, UI and `ono user sites` (loopback API tests); sites from directory and single sign-on groups (phase 16) |
| 15. Federation | Implemented: remote collectors push devices, summaries and events to a central over HTTPS, per-collector tokens, acknowledged event cursor, silent-collector alerts, Collectors page, overview, report and metrics; remote traffic (per-minute totals and top lists, every site together or one collector), remote devices and links in the device list and on the map, links to each collector's dashboard, collector traffic in the summary report and metrics (loopback, HTTPS with a self-signed certificate, two processes on one PC); flow searches on a collector's raw records from the central (long poll, loopback); separate machines open |
| 16. Directory sign-in | Implemented: LDAP / Active Directory accounts on the normal sign-in form over ldaps:// or StartTLS, service-account or direct bind, groups from memberOf, group search and AD nested groups, roles and sites from groups (also for single sign-on), accounts bound to objectGUID/entryUUID, a step-by-step test in Settings (fake directory on loopback; a real directory open) |
| 17. Windows sign-in | Implemented on Windows: Kerberos through HTTP Negotiate (SSPI), roles and sites from Windows groups by name or SID, accounts bound to the SID, NTLM only when allowed, Settings tab (SSPI loopback and HTTP tests on a stand-alone PC with NTLM, a real browser at localhost); a real domain and ONO on Linux/FreeBSD open |
| 18. Hypervisors | Implemented for Proxmox VE: read-only API token; hosts with all NIC MACs and addresses folded into one device, guests on their host with bridge, host ports and VLAN, guest names, addresses from the guest agent and containers, bridges and guests on the device page, Settings tab and OPNsense plugin tab (synthetic API answers and store tests); a real cluster open. VMware vSphere: vCenter Server or standalone ESXi through the SOAP API with a Read-only account, hosts with NIC and VMkernel MACs and addresses, standard and distributed port groups with uplinks and VLANs, VMs with names, power state and VMware Tools addresses, clusters, Settings tab and OPNsense plugin tab (synthetic answers and a fake vSphere API on loopback); a real vCenter or ESXi host open. Hyper-V not started |
| 19. Cisco switches | Implemented: MAC tables of every VLAN through IOS per-VLAN views (community@vlan, SNMPv3 vlan-N context), model/serial/OS version from ENTITY-MIB and sysDescr, per-port access/trunk VLAN, PoE status and error rates on the device page (in-process agent tests; real Cisco hardware open) |
| 20. Traffic analysis | Implemented: applications/categories by port, protocols, flows and average flow size per application, top-talker flow diagram, countries with a world map, the network owner (AS) and reverse DNS name of outside addresses with traffic per owner (DB-IP Country and ASN Lite monthly downloads or placed .mmdb files); store and builder tests, page checked in a browser with synthetic data |

Next candidates: acceptance against a real Active Directory (directory and Windows sign-in) and OpenLDAP; federation between
separate machines. Other candidates: live authentik acceptance, backups of real devices, soak tests on real exporters and on an
OPNsense appliance.

## 0. Establish the imported development baseline

- Retrieve the exact archive; record hash, integrity and safe extraction results.
- Inspect source, license, dependencies and CLI. Document actual module paths.
- Commit an intact imported baseline before separately committing fixes and documentation.
- Run format, Clippy, unit/doc tests and release build. Report failures rather than hiding them.
- Enable CI and publish only after source and secret review.

Acceptance: identifiable source provenance, reproducible lockfile, honest feature matrix, exact commit and verification results. Source recovery, integrity checks and local baseline import are complete. Documentation/CI are packaged; GitHub publication and hosted CI remain for the Claude handoff.

## 1. Collector correctness and bounded ingestion

- Exercise templates, options, malformed FlowSets, IPv4/IPv6, counters and unknown fields.
- Implement or verify bounded cache expiry and exporter restart handling.
- Add sequence diagnostics that distinguish gaps, duplicates, reorder and wraparound.
- Separate receiver, decoder and consumer; bound memory and record every overload path.
- Expose received packets, decoded flows, malformed packets, template misses, queue depth and drops.

Acceptance: deterministic synthetic fixtures and soak tests demonstrate isolation, no panics, bounded memory, graceful shutdown and meaningful drop counters.

## 2. SQLite persistence

- Implement versioned schema, single batched writer, safe migrations and restart recovery.
- Store normalized observations and short-lived raw flow history; add minute aggregates.
- Implement retention, checkpoint monitoring, backups and disk-full handling.
- Exercise unsigned counters, unknown fields and sampling without silent conversion errors.

Acceptance: temporary-database tests cover migration rollback, round trips, retention, crash recovery and aggregate reconciliation. Publish sustained ingestion and disk-growth measurements.

## 3. Inventory and correlation

- Persist discovery schedules and service observations, with explicit scan bounds.
- Model IP reuse, interfaces, NAT visibility, conflicts and identity confidence.
- Add availability history without claiming silence proves a device is offline.

Acceptance: fixtures demonstrate that address reassignment and multiple addresses do not silently merge unrelated devices.

## 4. API and dashboard

- Introduce bounded, paginated inventory, health and historical traffic endpoints.
- Decide API versioning, authentication, remote transport protection and query limits.
- Add device, conversation and collector-health views; show sampling and collection gaps.

Acceptance: API tests cover authorization, range limits and empty data; UI displays measured timestamps, units and data freshness. Target 1–5 second updates only where measured ingestion permits.

## 5. FreeBSD and OPNsense

- Test the collector natively on a chosen FreeBSD release and record target/ABI.
- Package a non-root service, lifecycle management and bounded storage.
- Prototype an OPNsense plugin on a lab appliance; test backup, upgrade and removal.

Acceptance: supported platform versions, rollback procedure, resource budgets and upgrade smoke tests are documented. No production firewall deployment is implied by this plan.

## 6. Scale and additional protocols

Benchmark approximately 1,000 inventory devices, 100,000 active flows, and 30 days of aggregate history as independent workload dimensions. Report exporter rate, record sizes, sampling, CPU, RAM, storage and loss. Add IPFIX first, then evaluate sFlow v5 and optional legacy NetFlow v5 or packet capture based on actual needs.

Acceptance: reproducible generator configuration and raw benchmark results establish sustainable records/second and failure limits; simulated inventory size alone is insufficient.
