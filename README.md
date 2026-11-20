# Open Network Observatory (ONO)

See your whole network — routers, switches, firewalls, servers, workstations, printers — on a
live map, with the traffic flowing across it. One Rust binary does discovery, NetFlow
collection, storage and the dashboard. It runs on Windows (as a service), Linux and
FreeBSD, with an OPNsense plugin in progress.

**New here? Read the [user guide](docs/USER_GUIDE.md)**: installing, a first scan, getting a good map,
traffic, alerts, importing devices and troubleshooting, in plain language.

```text
ono            # start everything with defaults and open http://127.0.0.1:8787
ono demo       # explore the dashboard with an invented network (nothing is scanned)
```

Only scan networks you administer.

## What it does

| Area | Implemented | Notes |
| --- | --- | --- |
| **Discovery** | Parallel ICMP echo + TCP-connect probes of your subnets (auto-detected or configured, IPv4 and IPv6), local ARP and IPv6 neighbor tables, reverse DNS, scheduled and on-demand. IPv6 prefixes from /112 are swept; a /64 is covered through neighbor tables (this computer's, and routers' over SNMP), mDNS and SSDP | ICMP uses `IcmpSendEcho` / `Icmp6SendEcho2` on Windows; on Linux/FreeBSD it needs unprivileged ICMP, otherwise TCP + ARP are used |
| **SNMP** | v1/v2c/v3 client; system info, model, serial and OS version (ENTITY-MIB), interfaces with counters and error rates, access/trunk VLAN and PoE status per port, IP addresses, ARP tables of routers, LLDP and CDP neighbors, bridge forwarding tables of every VLAN (Cisco IOS per-VLAN views; see [docs/CISCO.md](docs/CISCO.md)) | See [crates/ono-snmp](crates/ono-snmp). Tested against an in-process agent, not yet against real vendor hardware |
| **Proxmox VE** | Hosts, bridges, VMs and containers from the API with a read-only token: guests on their host and bridge (host NICs and VLAN on the line), a host's NICs as one device, guest names and addresses (guest agent, containers), bridges and guests on the device page | See [docs/PROXMOX.md](docs/PROXMOX.md). Tested against synthetic API answers; a real cluster not yet |
| **VMware vSphere** | ESXi hosts, standard and distributed port groups and VMs from a vCenter Server or a standalone ESXi host with a Read-only account: VMs on their host and port group (host NICs and VLAN on the line), a host's NICs and VMkernel ports as one device, VM names and the addresses VMware Tools reports, port groups and VMs on the device page | See [docs/VMWARE.md](docs/VMWARE.md). Tested against synthetic API answers and a fake vSphere API on loopback; a real vCenter or ESXi host not yet |
| **Topology** | Links from LLDP/CDP (high confidence), switch and access point port tables (medium on edge ports and AP radios, low behind unmanaged switches; virtual machines on their host when a port has one factory MAC and the rest VM MACs; radios found by ifType or name, so MikroTik works as is; OpenWrt APs via `packaging/openwrt/ono-bridge-mib`, see docs/OPENWRT.md), router ARP and the NetFlow exporter that carries a client's traffic (low); identity by MAC → SNMP name → address, address reuse tracked; a phone's randomized MACs fold into one device (same DNS name, or an address taken over within a day) | Map prefers physical links; inferred links can be hidden |
| **Traffic** | NetFlow v5 and v9, IPFIX and sFlow v5 on UDP 2055, 4739 and 6343 (any protocol on any port; templates, options, sampling, sequence diagnostics; sFlow interface counters feed interface rates), bounded receive queue, per-minute rollups, top talkers / conversations / services / protocols / exporters, raw flow search | Counters are stored unextrapolated; sampling interval shown where exporters report it |
| **Traffic analysis** | Applications and categories (named from protocol and port), protocols, flow counts and average flow size per application, the top talkers as a flow diagram, and a world map of traffic by country (DB-IP Lite downloaded monthly, or your own .mmdb) | [docs/TRAFFIC_ANALYSIS.md](docs/TRAFFIC_ANALYSIS.md). Port-based: no packet inspection |
| **Identification** | MAC vendor (built-in table, or the full IEEE `oui.csv` placed next to the database), NetBIOS names, mDNS services, UPnP/SSDP device descriptions, SSH and HTTP banners → type, OS and model guesses | Heuristics; see [crates/ono-identify](crates/ono-identify) |
| **Accounts** | Optional sign-in with admin and read-only viewer roles, per-user API tokens, audit log; `ono user` for console recovery | Open until the first account is created |
| **Several sites, one dashboard** | Remote ONO collectors at branch offices report to a central ONO over HTTPS (push, works behind NAT): their devices and links appear in the central's device list and map, their traffic on its Traffic page (each collector or every site together, with top talkers), their events in its alerts; per-collector tokens, an alert when a collector goes quiet, links to each collector's own dashboard | [docs/FEDERATION.md](docs/FEDERATION.md); tested on loopback and with two processes on one PC |
| **Per-site permissions** | Limit any account to some sites: it then sees only those sites' devices with their events, logs, map, traffic, checks, backups and compliance results; a limited administrator edits only their own devices | Settings → Accounts, or `ono user sites`; see docs/SECURITY.md |
| **Single sign-on** | OpenID Connect (authentik, Keycloak, Entra ID, Okta, ...): roles from the provider's groups, accounts created at first sign-in, local accounts kept as the emergency way in | [docs/SSO.md](docs/SSO.md); tested against a fake provider on loopback, not yet against a live authentik |
| **Directory sign-in** | Active Directory, OpenLDAP, FreeIPA and Samba accounts on the normal sign-in form, over ldaps:// or StartTLS: roles from directory groups (nested groups in AD), accounts created at first sign-in, a step-by-step test in Settings; sites from groups for directory and single sign-on accounts | [docs/LDAP.md](docs/LDAP.md); tested against a fake directory on loopback, not yet against a real one |
| **Windows sign-in** | **Sign in with Windows**: Kerberos (HTTP Negotiate) for people on domain-joined PCs, no password; roles and sites from Windows groups (by name or SID), accounts bound to the user's SID; NTLM only when allowed | [docs/KERBEROS.md](docs/KERBEROS.md); needs ONO on Windows; tested on a stand-alone PC (NTLM) with a real browser, not yet in a domain |
| **Tools** | Ping, traceroute, deep port scans, Wake-on-LAN from the dashboard; Prometheus `/metrics` | |
| **Monitoring & alerts** | Reachability checks of routers, firewalls, switches, APs and servers (per-device override), hourly availability history, events for device down/up, new devices, interface down/up and utilization, device traffic thresholds, silent exporters, syslog errors and SNMP traps; per-device mute and weekly maintenance windows; delivery to Slack/Teams/Discord/Mattermost webhooks, ntfy push and email (SMTP) | Three failed checks mark a device down |
| **Service checks** | Web pages (status, text on the page), TCP ports, TLS certificates (trust and days to expiry) and DNS names (system resolver or a given server), every 30 s or more; history, uptime, alerts, report section, Prometheus metrics; attach checks to devices | Run from the ONO machine; tested on loopback |
| **Configuration backups** | Router, switch, firewall and server configurations over SSH (Cisco IOS/NX-OS, Arista, Junos, MikroTik, VyOS, FortiGate, pfSense, OPNsense, Cisco ASA, Aruba, Linux), including devices that page output or need `enable` (interactive sessions), the OPNsense API or HTTP; a version kept on every real change, line-by-line differences between any two versions, change and failure alerts, download | [docs/BACKUPS.md](docs/BACKUPS.md); tested with stand-ins on loopback, not yet against real devices |
| **Configuration compliance** | Rules that every backed-up configuration must meet (require or forbid lines, optionally inside blocks such as each interface), starter templates for Cisco, Arista, Aruba, Junos and OPNsense, a test button, alerts when a device starts or stops breaking a rule, report section and metrics | [docs/COMPLIANCE.md](docs/COMPLIANCE.md); tested with synthetic configurations |
| **Logs** | Syslog receiver (RFC 5424/3164 and common vendor formats), SNMP v1/v2c/v3 trap and inform receiver; searchable, attributed to devices | |
| **Sites, tags, bulk edit** | Group devices by site and tags; filter the device list and the map by site, cluster the map by site; select many devices to set site, tags, type, monitoring or mute at once; import an inventory CSV (names, types, sites, tags and notes from an address plan; a template on the Devices page) | [docs/DEVICE_IMPORT.md](docs/DEVICE_IMPORT.md) |
| **Reports** | Summary over 24 h / 7 d / 30 d: availability, new and down devices, alerts, top talkers and services; on screen, as a printable HTML file, or scheduled by email, webhook or ntfy | |
| **Backup** | Download a database backup from Settings, or `ono backup` / `ono restore` | Restore needs the service stopped |
| **Dashboard** | Overview, force-directed network map with animated traffic and PNG export, device inventory with editing and CSV export, traffic, events, logs, exporter health, discovery history, settings editor; optional HTTPS with a generated certificate | Embedded in the binary; works offline; light/dark |
| **API** | JSON REST API, optional bearer token | [docs/API.md](docs/API.md) |
| **Storage** | SQLite (WAL), single batched writer, retention and size budget, checksummed migrations | [docs/STORAGE.md](docs/STORAGE.md) |
| **Windows** | Service install/uninstall/start/stop, Inno Setup installer with firewall rule, portable zip | Installer built in CI; see [packaging/windows](packaging/windows) |
| **FreeBSD / OPNsense** | rc.d service, pkg build, OPNsense MVC plugin | Built in CI on FreeBSD; field-tested on one OPNsense firewall (FreeBSD 15.1) — [docs/OPNSENSE_FREEBSD.md](docs/OPNSENSE_FREEBSD.md) |

Not yet: active IPv6 probing of whole /64 prefixes (too large to sweep; hosts there are found through neighbor tables), Windows sign-in when ONO runs on Linux or FreeBSD. Measured capacity on one machine is in
[docs/BENCHMARKS.md](docs/BENCHMARKS.md); [docs/VERIFICATION.md](docs/VERIFICATION.md) lists what has
and has not been tested.

## Install

**Windows:** run `ono-<version>-windows-x64-setup.exe` from the releases page. It installs the
service (dashboard at <http://127.0.0.1:8787>) and optionally opens UDP 2055 for NetFlow
exporters. Config and database live in `%ProgramData%\ONO`. Or unzip the portable build and run
`ono.exe`; from an elevated prompt, `ono service install` sets up the service.

**Linux:** the releases page has `ono-<version>-linux-x86_64.tar.gz`; the
[user guide](docs/USER_GUIDE.md#linux) shows a systemd service for it. **FreeBSD and OPNsense:**
`ono-<version>-freebsd14/15.pkg` and the `os-ono` plugin, see
[docs/OPNSENSE_FREEBSD.md](docs/OPNSENSE_FREEBSD.md). Or build from source (below).

## Getting the most out of it

1. **Map switches and routers:** add your read-only SNMP community (Settings → SNMP), or a v3
   user in `ono.toml`. LLDP/CDP neighbors and switch port tables are what turn a list of hosts
   into a wiring map.
2. **See traffic:** point NetFlow v9 exporters at this machine, UDP 2055 (OPNsense:
   Reporting → NetFlow; pfSense: softflowd; Cisco, MikroTik, Juniper and others natively). The
   Exporters page has per-vendor hints and health counters.
3. **Several subnets:** list them in Settings → Discovery; routers' ARP tables (via SNMP) also
   reveal hosts on subnets you don't sweep. IPv6 networks work the same way: a /64 such as
   `2001:db8:1::/64` admits the IPv6 neighbors this computer and your routers know there.
4. **Proxmox VE:** add a read-only API token under Settings → Proxmox (OPNsense: the Proxmox
   tab) and VMs and containers hang off their host and bridge, with their names. See
. **VMware vSphere:** add a vCenter Server or ESXi host with a Read-only account under
   Settings → VMware (OPNsense: the VMware tab) and VMs hang off their host and port group, with
   their names. See [docs/VMWARE.md](docs/VMWARE.md).

## Commands

```text
ono [serve] [--open]          collector + discovery + dashboard
ono demo                      invented network with live generated flows
ono discover [CIDR...]        one discovery pass, printed as a table (--json, --save)
ono scan <CIDR> [-p 22,443]   TCP-connect scan
ono collect [BIND]            print decoded NetFlow v9 (--json, --allow, --duration)
ono generate [TARGET]         send synthetic NetFlow v9 (--packets, --records, --pps)
ono user add|passwd|list|delete   dashboard accounts (console recovery)
ono user sites NAME [SITE...]     limit an account to sites (none = all sites)
ono backup [FILE] / restore FILE  database backup (safe while running) / restore (service stopped)
ono check-config / init-config
ono service install|uninstall|start|stop|status      (Windows)
```

All settings: [docs/CONFIG.md](docs/CONFIG.md). Every key is optional.

## Build and test

Rust 1.88+ (2024 edition; developed and tested with 1.99.1):

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked --release -p ono
```

CI runs these on Ubuntu and Windows, builds the FreeBSD package and the Windows installer.

## Layout

| Crate | Role |
| --- | --- |
| `ono-core` | NetFlow v9 decoder, bounded collector pipeline, TCP scan, inventory types (std only) |
| `ono-snmp` | SNMP client and MIB walkers |
| `ono-store` | SQLite schema, ingestion, identity resolution, topology and traffic queries |
| `ono` | The binary: CLI, discovery engine, HTTP API, embedded dashboard, Windows service |

Security model and audit results: [docs/SECURITY.md](docs/SECURITY.md).

More: [user guide](docs/USER_GUIDE.md), [architecture](ARCHITECTURE.md), [roadmap](ROADMAP.md), [NetFlow notes](docs/NETFLOW_V9.md),
[contributing](CONTRIBUTING.md), [provenance of the original source](docs/IMPORT.md).

License: [Apache-2.0](LICENSE); original attribution in [NOTICE](NOTICE). Third-party crates are
listed in `Cargo.lock` and reviewed in [docs/LICENSING.md](docs/LICENSING.md).
