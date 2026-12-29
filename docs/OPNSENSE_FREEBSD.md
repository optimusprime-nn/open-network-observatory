# OPNsense and FreeBSD integration

Status: a FreeBSD package (`ono`), an rc.d service script and an OPNsense plugin
(`os-ono`) exist in this repository, are built in CI on a FreeBSD VM and are
attached to each release. The daemon package is installed and started on plain
FreeBSD in CI and field-tested on one OPNsense firewall (FreeBSD 15.1; see the
appliance rounds in docs/VERIFICATION.md). See [Tested / Not tested](#tested--not-tested)
before relying on it.

| Piece | Location |
| --- | --- |
| rc.d script, sample config, package builder | `packaging/freebsd/` (see its README) |
| OPNsense plugin (official plugins-tree layout) | `opnsense/net-mgmt/ono/` |
| CI: FreeBSD build/test/package + plugin lint | `.github/workflows/freebsd.yml` |

## What gets installed

Two packages, installed in this order:

1. **`ono`** (from `packaging/freebsd/build-pkg.sh`): `/usr/local/sbin/ono`,
   `/usr/local/etc/rc.d/ono`, `/usr/local/etc/ono/ono.toml.sample`, docs. Its
   install scripts create the `ono` user/group (`nologin`, no fixed UID),
   `/var/db/ono` (ono:ono 0750) and `/usr/local/etc/ono` (root:ono 0750).
2. **`os-ono`** (the plugin): settings model, API, pages, configd actions and the
   templates that write `/usr/local/etc/ono/ono.toml` and `/etc/rc.conf.d/ono`.
   `PLUGIN_DEPENDS` is empty because the binary is not in an OPNsense package
   repository; the plugin warns after install if the `ono` package is missing.

The daemon runs as `ono` under `daemon(8)` (`-u ono -P /var/run/ono.pid -R 5`,
stderr to syslog tag `ono`). UDP 2055 and TCP 8787 are above 1024, so it needs no
root privilege. Consequence: ICMP echo probes (raw socket) are not permitted and
discovery falls back to TCP probes, as `docs/CONFIG.md` describes.

## Installing

### Plain FreeBSD

```sh
pkg add ./ono-<version>.pkg
sysrc ono_enable=YES
service ono configtest
service ono start
```

### OPNsense, from a release (manual `pkg add`)

Packages are built for each FreeBSD major release, amd64: on FreeBSD 14.3 (for
FreeBSD 14 and OPNsense releases based on it) and on FreeBSD 15.1 (for FreeBSD 15
and OPNsense releases based on it). A package of one major release does not
install on the other. Find yours on the firewall:

```sh
freebsd-version && uname -m        # e.g. 15.1-RELEASE-p6 and amd64
```

Each release has, for each major release N, `ono-<version>-freebsdN.pkg` (the
daemon) and `os-ono-<version>-freebsdN.pkg` (the plugin), plus
`os-ono-src.tar.gz`, with their hashes in `SHA256SUMS`. (v0.1.0 has FreeBSD 14
packages only, named without the suffix.) The repository is private, so download
them signed in, for example for FreeBSD 15:

```sh
gh release download <tag> --repo optimusprime-nn/open-network-observatory --pattern "*-freebsd15.pkg" --pattern SHA256SUMS
```

The `freebsd-packages-14.3` and `freebsd-packages-15.1` artifacts of any FreeBSD
workflow run have the same files for that commit. Take a configuration backup
(or a snapshot) of the appliance first: this has not been tried on one. Copy the
two packages to the firewall and compare their `sha256` with `SHA256SUMS`.

```sh
# on the firewall, as root (console or SSH); N = 14 or 15
pkg add ./ono-<version>-freebsdN.pkg
pkg add ./os-ono-<version>-freebsdN.pkg
# register the plugin, or System > Firmware > Plugins shows it as "misconfigured"
/usr/local/opnsense/scripts/firmware/register.php install os-ono
```

Once registered, System > Firmware > Plugins lists it as "orphaned" from an
"unknown-repository". That is expected for a package installed by hand: it is
installed and registered, but no configured repository offers it, so firmware
updates leave it alone.

To move to a newer release, use `pkg add -f` with the new files (the same order),
then Apply in the plugin's Settings.

Packages added this way are not from a configured repository: OPNsense firmware
updates will not update them, and `pkg add` does not verify a signature. Remove
with `pkg delete os-ono ono` (the database in `/var/db/ono` and the `ono`
account are kept on purpose).

### OPNsense, building the plugin from the plugins tree

On an OPNsense (or matching FreeBSD) build host with the official plugins tree:

```sh
git clone https://github.com/opnsense/plugins.git
cp -R open-network-observatory/opnsense/net-mgmt/ono plugins/net-mgmt/ono
rm -rf plugins/net-mgmt/ono/test          # local test harness, not plugin content
cd plugins/net-mgmt/ono
make package PLUGIN_DEVEL=                # -> work/pkg/os-ono-<version>.pkg
                                          # (without PLUGIN_DEVEL= the master
                                          #  branch builds os-ono-devel)
```

On the appliance itself `make upgrade` installs the result directly. The `ono`
package still has to be installed separately.

### Configuring on OPNsense

1. **Services > Network Observatory > Settings**: tabs General, NetFlow,
   Discovery, SNMP, Proxmox, VMware, Storage and Alerts map one-to-one onto `ono.toml` (see `docs/CONFIG.md`;
   Proxmox: a list of servers, one per cluster or standalone host, see
   `docs/PROXMOX.md`; each server's authority is exported to
   `/usr/local/etc/ono/proxmox-ca-<uuid>.pem` at every start; VMware: a list of vCenter Servers or
   standalone ESXi hosts, see `docs/VMWARE.md`, authorities in `vmware-ca-<uuid>.pem`).
   Apply regenerates `/usr/local/etc/ono/ono.toml` from `/conf/config.xml` and
   restarts the service; the rc script refuses to start if `ono check-config`
   rejects the file. Do not edit `ono.toml` by hand on OPNsense.
   Settings the plugin has no fields for keep ONO's defaults on OPNsense: email
   alerts, reports, single sign-on, directory sign-in and backup profiles cannot
   be set there yet, and the syslog and trap receivers listen on
   `127.0.0.1:5514` and `127.0.0.1:10162` (only the firewall itself can send to
   them).
2. Defaults match `docs/CONFIG.md` except two listen addresses: the dashboard
   listens on `127.0.0.1:8787` and the NetFlow collector on `127.0.0.1:2056`, so
   nothing is exposed until you change it. The service itself starts disabled.
   The port is 2056, not 2055, because OPNsense's own collector for Reporting >
   Insight (`flowd`) already listens on `127.0.0.1:2055`; ONO then reports
   "Address already in use" (seen on the test firewall).
   Storage and discovery are also sized for a firewall rather than a server: a
   256 MB database budget and 24 hours of raw flows (instead of 2048 MB and 48 h),
   and discovery with 16 parallel probes, at most 1,024 hosts per sweep and no
   a 1.5 s probe timeout (instead of 400 ms). Fingerprinting is chosen per
   method under Discovery: MAC vendor and NTP are on (a local lookup and one
   query per host), NetBIOS, mDNS, UPnP and SSH/HTTP banners are off (mDNS and
   UPnP go out on every interface, WAN included). Plugin 0.1_10 and earlier
   had all fingerprinting off.
   **With CrowdSec or Suricata on the firewall, whitelist the LAN in it before
   enabling discovery.** Answers that arrive after a probe gave up meet no pf
   state; pf blocks and logs them as packets from the probed host to many
   firewall ports, and CrowdSec's `pf-scan-multi_ports` scenario bans that host.
   On the test firewall this banned the NAS at the first sweep, and everything
   that depended on it stopped working. A CrowdSec whitelist for the private
   ranges (a postoverflow with `cidr: [192.168.0.0/16, 10.0.0.0/8,
   172.16.0.0/12]`) prevents it. These defaults only
   apply to a fresh install: a firewall that already saved settings keeps its
   values, so check Storage after upgrading the plugin.
3. **Discovery** is off by default in the plugin (unlike `docs/CONFIG.md`). With
   *Networks* empty, turning it on means "auto-detect attached subnets" (IPv4, and global or
   unique-local IPv6 prefixes). On a firewall that includes the WAN subnet. Enter your internal networks explicitly before
   enabling it.
4. **Local NetFlow export**: OPNsense's NetFlow exporter (Reporting > NetFlow;
   System > Reporting > NetFlow on older releases) is based on `ng_netflow`. Add
   `127.0.0.1:2056` as another destination (Insight keeps `127.0.0.1:2055`). ONO decodes NetFlow v5 and v9, IPFIX and
   sFlow v5 (see `docs/PROTOCOLS.md`), so either version the exporter offers
   works; v9 carries more fields. The Exporters page of the ONO dashboard shows
   what arrives and which protocol it is. Do not reuse a port another local
   collector already listens on. To send the flows to an ONO on another machine
   instead, add `<that-host>:2055` as the destination there.
5. **Dashboard page** (Services > Network Observatory > Dashboard) shows the
   service status (`configctl ono status`), the ONO and plugin versions (they
   are separate packages, upgraded separately; `configctl ono version`), the
   daemon's `/api/v1/health` and
   `/api/v1/stats` (fetched by the firewall from the configured listen address,
   with the token added server-side), and a "Check configuration" button
   (`configctl ono check`, i.e. `ono check-config`).

### The ONO web UI, its name, certificate and token

The plugin does not reverse-proxy or frame the ONO UI (the OPNsense GUI's own
security policy blocks frames from other sites). The Dashboard page has an
**Open the ONO web UI** button that opens `https://<firewall>:<port>/` in a new
tab:

- With the default `127.0.0.1` listen address no browser can reach it except
  through an SSH tunnel: `ssh -L 8787:127.0.0.1:8787 root@<firewall>`, then
  `https://127.0.0.1:8787/`.
- To reach it from the LAN, set the listen address to the firewall's LAN address
  (or `0.0.0.0`) **and a token**; the plugin refuses a non-loopback address
  without one. LAN clients also need a firewall rule that passes TCP to that
  port on the firewall (the default "LAN net to any" rule does; a LAN without it
  times out). WAN access would need an explicit rule and is not recommended.
- **Names.** ONO refuses requests for host names it does not know (DNS
  rebinding protection). The firewall's host name and full name (System:
  Settings: General), its addresses and `localhost` are always accepted; add
  any other name (a DNS alias, a reverse proxy's name) under **Additional host
  names**.
- **Certificate.** With HTTPS on (the default), ONO uses the certificate chosen
  under **Certificate**, by default the web GUI's (System: Settings:
  Administration). `scripts/OPNsense/ONO/export_cert.php` copies it with its CA
  chain to `/usr/local/etc/ono/ono-tls-cert.pem` and its key to
  `ono-tls-key.pem` (root:ono, 0640) before every start or restart of the
  service and every hour (at 17 past). Using the GUI's certificate matters when the GUI sends HSTS: HSTS
  applies to the host name on every port, so a browser will not let anyone
  click past a self-signed certificate on `https://<firewall name>:8787`.
  ONO checks its certificate files every minute and serves a new pair without
  a restart, so an ACME renewal is in use within about an hour (up to plugin
  0.1_14, restart ONO after a renewal); at boot the last exported copy is used. If the
  certificate cannot be found, the existing copy is kept, or the rc.d script
  creates a self-signed pair.
- The ONO UI asks for the token once and stores it in the browser for the ONO
  origin. With HTTPS it is encrypted on the wire; with HTTPS off it is sent in
  plain text on every request.
- Whether the OPNsense GUI's security headers permit framing the ONO UI has not
  been checked; the page always offers a link that opens it in a new tab.

### When exporters or the web UI cannot reach ONO

Found on the test appliance; each step narrows it down.

- **ONO listens where?** `sockstat -46l | grep ono`. A `127.0.0.1` NetFlow
  address only accepts the firewall's own export; other exporters need a LAN
  address. When ONO listens on a LAN address, the firewall's own export arrives
  from that address, so add it to **Allowed exporters**.
- **Refused by ONO?** The Exporters page (or `/api/v1/stats`,
  `netflow.dropped_senders`) lists senders that were refused (not allowed) or
  could not be decoded. A sender missing from both lists never reached ONO.
- **Arriving at the firewall?** `tcpdump -ni <LAN interface> udp port <port>`
  (FreeBSD's tcpdump has no `any` interface).
- **Passed by pf?** `pfctl -vvsr | grep -A2 "port = <port>"` shows each pass
  rule's packet count. A rule that counts nothing while tcpdump sees packets is
  being bypassed by **old states**: exporters send every few seconds, so a UDP
  state created before the listen address or rules changed never expires and
  keeps steering their packets. Clear only the exporters' states:
  `pfctl -k <exporter address>` for each one. Clearing states by network
  would also drop your own SSH session.
- **The web UI times out**: no LAN rule passes TCP to the dashboard port on the
  firewall (a LAN without the default "LAN net to any" rule). **It refuses the
  name**: add it under Additional host names. **The browser rejects the
  certificate with no way past it**: the host name sends HSTS (usually from the
  OPNsense GUI); select a trusted certificate under Certificate.
- **The firewall stops accepting connections from LAN hosts after a discovery
  sweep**: CrowdSec or Suricata banned them as scanners; see the CrowdSec note
  under Configuring on OPNsense.
- **ONO does not start after a reboot, with `install: unknown group ono`**:
  packages up to 0.1.8 let `pw` number the `ono` account 2000. OPNsense owns
  every account with an id of 2000 or more and rebuilds them from its own
  configuration at boot or when its users change (for example after enabling
  another plugin), which deletes the group. From 0.1.9 the account is kept
  below 1000 and `service ono start` recreates it if it is missing. On 0.1.8
  or older, repair it by hand, as root:
  `pw groupadd ono -g 787 && pw usermod ono -u 787 -g ono && chown -R ono:ono /var/db/ono && chgrp -R ono /usr/local/etc/ono && service ono start`
  (pick another id below 1000 if 787 is taken: `pw groupshow -g 787`).

### Logs

The daemon logs to syslog with program name `ono`. The plugin installs a local
syslog-ng filter, so OPNsense should list it under **Services > Network
Observatory > Log File**; on plain FreeBSD it lands in `/var/log/messages`.

## Tested / Not tested

Only what is listed under *Tested* has actually been run. Everything else is
unverified.

### Tested

- Locally on Windows (no PHP, no FreeBSD): all plugin XML files parse; the
  `ono.toml` Jinja template was rendered with a stand-in for OPNsense's configd
  template engine (`opnsense/net-mgmt/ono/test/render_ono_toml.py`) and the
  output parsed with Python's `tomllib`: model defaults reproduce the
  `docs/CONFIG.md` defaults (except the two documented listen addresses), quotes,
  backslashes, control characters and IPv6 addresses round-trip, and every
  rendered key exists in the `docs/CONFIG.md` contract.
- CI today (`.github/workflows/freebsd.yml`, every push; FreeBSD 14.3 and 15.1
  amd64 VMs, each):
  the workspace builds and its tests pass on FreeBSD; the real `ono` package is
  built, added with `pkg add`, passes `service ono configtest`, starts under the
  rc script, answers `/api/v1/health` on loopback, and stops; the plugin package
  is built from the upstream plugins tree. The rc script's supervision (restart
  after a kill, running as `ono`, syslog) is exercised with a stub binary, as
  described next.
- The first CI run, `.github/workflows/freebsd.yml`, run
  [41999724301](https://github.com/Optimusprimeums/open-network-observatory/actions/runs/41999724301)
  on commit `907a8bb` (FreeBSD 14.3-RELEASE amd64 VM via `vmactions/freebsd-vm`
  v1.5.9, `pkg install rust` = rust 1.99.1):
  - `cargo build --locked --release --workspace` and `cargo test --locked
    --workspace` passed (26 unit tests + 1 doc test). The workspace had no `ono`
    crate yet, so **no real `ono` package was built** and the real daemon was
    not run.
  - With a **stub binary** (C program: `check-config` exits 0, `serve` waits for
    SIGTERM) in place of `ono`: `build-pkg.sh` produced `ono-0.0.0.stub.pkg`;
    `pkg add` created user/group `ono` (uid/gid 1001), `/var/db/ono` (ono:ono
    0750), `/usr/local/etc/ono` (root:ono 0750) and `ono.toml` (root:ono 0640)
    from the sample; `service ono configtest`, `start` and `status` worked; the
    child process ran as `ono`; after `kill -KILL` of the child, `daemon(8)`
    restarted it with a new pid; its stderr reached `/var/log/messages` as
    `ono[pid]`; `service ono stop` delivered SIGTERM and `status` then reported
    not running; `pkg delete` kept `/var/db/ono`.
  - `make package` of the plugin inside a shallow clone of the upstream
    `opnsense/plugins` tree produced an `os-ono` package (built as
    `os-ono-devel-0.1.pkg` in that run, because the plugins master branch builds
    `-devel` packages by default; later runs pass `PLUGIN_DEVEL=`). Only
    "PLUGIN_PHP/PLUGIN_PYTHON not set" warnings, as expected off-appliance.
  - Lint job (Ubuntu): `php -l` (PHP 8.5) on all 6 PHP files, `xmllint` on all 8
    XML files, `shellcheck` on the rc script and plugin scripts, and the template
    render check above all passed.

### Not tested

- Anything on an OPNsense appliance: plugin installation, the Settings and
  Dashboard pages, model validation messages, configd actions, template
  generation by the real configd engine, file permissions produced by it,
  service widgets, the log view, HA sync, upgrade and uninstall.
- What OPNsense's NetFlow exporter sends to `127.0.0.1:2056` and whether ONO
  decodes it (the decoders are tested with synthetic packets only).
- The real `ono` daemon under the rc script beyond a start, a health request and
  a stop: long runs, restart after a crash, resource use on a firewall.
- Mixed-content / framing behaviour of the Dashboard page.

## Original integration plan

The plan below predates the packaging work and still defines the acceptance
criteria.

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
