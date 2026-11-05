# OPNsense and FreeBSD integration plan

Status: design only. No FreeBSD build, service script, package, OPNsense plugin or appliance compatibility has been verified.

## Phase 1: external collector

Run the collector on a separate management host first. Identify the exporter's actual supported protocol and configure NetFlow v9 only after verifying its output; do not assume every OPNsense exporter emits v9. Bind a specific collector address, allowlist exporters and validate packets with synthetic fixtures followed by a controlled lab export. Routed traffic visibility does not establish visibility of all switched LAN traffic.

Acceptance: export configuration and protocol documented, receiver health visible, restart recovery tested, CPU/RAM/disk measured, and no dependence on firewall-hosted storage.

## Phase 2: native FreeBSD service

Select and record the FreeBSD release, CPU architecture, Rust toolchain and native dependency versions. Build and test on that host or VM; keep OS-specific capture and discovery optional. Compare bundled and system SQLite packaging once dependencies are known. A Linux-hosted cross-check does not validate FreeBSD runtime behavior.

Proposed installation layout: binary under `/usr/local/sbin`, configuration under `/usr/local/etc`, persistent state under `/var/db`, and a restricted service account. These paths and the service name are proposals until a package exists. Use the native rc service lifecycle following the [FreeBSD configuration and services handbook](https://docs.freebsd.org/en/books/handbook/config/). Test start, stop, reload policy, shutdown timeout, signal handling, crash recovery and log rotation. The flow receiver should not require root solely to bind UDP 2055.

Acceptance: reproducible native build, unprivileged runtime, explicit writable paths, clean lifecycle, tested upgrade/rollback and bounded resource use.

## Phase 3: OPNsense plugin

Use the supported [OPNsense plugin development model](https://docs.opnsense.org/development/examples/helloworld.html) rather than editing generated appliance configuration manually. Plan a settings model and validation, service-control actions, configuration templates and a minimal health view. Keep collection independent of the plugin UI.

Proposed settings include enabled state, listen address/port, exporter allowlist, cache and queue limits, storage location, retention, disk budget, and discovery scope/rate. Start disabled, with discovery off. Validate paths and parameters; avoid shell interpolation of user input in privileged service actions.

Acceptance on a lab appliance: install, enable, invalid-config rejection, restart, reboot, export/reimport configuration, upgrade, uninstall without accidental history loss, and recovery from storage exhaustion. Publish exact tested OPNsense/FreeBSD versions. Do not claim official plugin support before packaging and compatibility checks exist.

## Resource and operational gates

Establish CPU, memory and write-rate budgets that preserve firewall responsiveness. Prefer off-appliance history when local flash capacity or write endurance is unsuitable. Keep remote query access disabled until authentication and transport are designed. Document firewall-rule requirements separately from application installation; installation must not silently open broad inbound access.

The release record must include native test results, package provenance, dependency notices, service logs and rollback instructions. No production appliance changes are authorized or performed by this preparation kit.
