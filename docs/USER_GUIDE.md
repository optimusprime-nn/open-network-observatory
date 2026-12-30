# ONO user guide

This guide is for people who run a home lab or a small office network. It
explains how to install Open Network Observatory (ONO), get a useful map, see
traffic, get alerts, and fix the usual problems. It links to the detailed
documents when you need more.

Only scan networks you administer.

Contents:

1. [What ONO does](#1-what-ono-does)
2. [Install ONO](#2-install-ono)
3. [Your first 15 minutes](#3-your-first-15-minutes)
4. [Get a good map](#4-get-a-good-map)
5. [See traffic](#5-see-traffic)
6. [Manage devices](#6-manage-devices)
7. [Monitoring and alerts](#7-monitoring-and-alerts)
8. [Logs: syslog and SNMP traps](#8-logs-syslog-and-snmp-traps)
9. [Configuration backups and compliance](#9-configuration-backups-and-compliance)
10. [Accounts and sign-in](#10-accounts-and-sign-in)
11. [Several sites](#11-several-sites)
12. [Troubleshooting](#12-troubleshooting)
13. [Where to read more](#13-where-to-read-more)

## 1. What ONO does

ONO finds the devices on your network (routers, switches, firewalls, access
points, servers, PCs, printers, phones), works out how they are connected, and
shows the traffic between them. It is one program that does discovery, flow
collection, storage and a web dashboard. It runs on Windows, Linux and
FreeBSD, and as a plugin on OPNsense.

In the dashboard you get:

- **Overview**: device counts, traffic in the last hour, top talkers and
  services, discovery status.
- **Network map**: devices and the links between them, with live traffic.
- **Devices**: the inventory, with a panel per device (addresses, ports,
  interfaces, connections, availability, logs, tools).
- **Traffic**, **Analysis** and **Exporters**: who talks to whom, which applications, countries and networks, from NetFlow, IPFIX or
  sFlow.
- **Events**: alerts such as a device going down, a new device, a busy port.
- Also **Services** (web, port, certificate and DNS checks), **Backups**,
  **Compliance**, **Logs**, **Collectors**, **Tools**, **Discovery**,
  **Reports** and **Settings**.

To look around without scanning anything, run `ono demo`. It shows an invented
network with generated traffic.

## 2. Install ONO

Releases have a Windows installer, a Linux archive, FreeBSD packages and the
OPNsense plugin. The repository is private, so download from the releases page
while signed in, or with the GitHub CLI:

```sh
gh release download <tag> --repo optimusprime-nn/open-network-observatory --pattern "<file pattern>" --pattern SHA256SUMS
```

Check each file against `SHA256SUMS` before you install it.

### Windows

1. Run `ono-<version>-windows-x64-setup.exe`.
2. Keep the tasks you want:
   - **Run ONO in the background as a Windows service (recommended)**.
   - **Allow NetFlow exporters to reach this PC (inbound UDP 2055)**.
   - **Desktop shortcut to the dashboard** (optional).
3. At the end, choose **Open the dashboard**. It is at
   <http://127.0.0.1:8787>.

The configuration and database are in `%ProgramData%\ONO` (`ono.toml`,
`ono.db`). The service log is `%ProgramData%\ONO\ono.log`.

The installer only opens UDP 2055. If you also want IPFIX (4739), sFlow
(6343), syslog (514), SNMP traps (162) or the dashboard (TCP 8787) reachable
from other machines, allow those in Windows Defender Firewall yourself.

There is also a portable zip. Unzip it and run `ono.exe`. To install the
service from it, open an elevated prompt and run `ono service install`.

### Linux

The release has `ono-<version>-linux-x86_64.tar.gz`. It holds the `ono`
program, the README, the license files and `CONFIG.md`. It is built on
Debian 12 (bookworm). There is no packaged service file yet, so you create
one yourself.

1. Unpack and install the program:

   ```sh
   tar -xzf ono-<version>-linux-x86_64.tar.gz
   sudo install -m 0755 ono/ono /usr/local/bin/ono
   ```

2. Create a service account and its folders:

   ```sh
   sudo useradd --system --no-create-home --shell /usr/sbin/nologin ono
   sudo install -d -o ono -g ono -m 0750 /etc/ono /var/lib/ono
   ```

3. Write a config file, and put the database in `/var/lib/ono`:

   ```sh
   sudo -u ono ono --config /etc/ono/ono.toml init-config
   ```

   Then edit `/etc/ono/ono.toml` and set `path = "/var/lib/ono/ono.db"` under
   `[storage]`. Without it, the database is created next to the config file.
   Also change `[syslog] listen` to `"0.0.0.0:5514"` and `[traps] listen` to
   a port above 1024 (for example `"0.0.0.0:10162"`), because ports below
   1024 need privileges. Check the file with
   `sudo -u ono ono --config /etc/ono/ono.toml check-config`.

4. Create `/etc/systemd/system/ono.service`:

   ```ini
   [Unit]
   Description=Open Network Observatory
   After=network-online.target
   Wants=network-online.target

   [Service]
   User=ono
   Group=ono
   ExecStart=/usr/local/bin/ono --config /etc/ono/ono.toml serve
   Restart=on-failure

   [Install]
   WantedBy=multi-user.target
   ```

5. Start it:

   ```sh
   sudo systemctl daemon-reload
   sudo systemctl enable --now ono
   journalctl -u ono -f
   ```

ONO pings with an unprivileged ICMP socket on Linux. If the Discovery page
says ICMP was unavailable, the `ono` group is outside the kernel's
`net.ipv4.ping_group_range`; widen it (for example
`sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"`) or live with TCP
and ARP detection.

### FreeBSD

```sh
pkg add ./ono-<version>-freebsdN.pkg     # N = 14 or 15, matching freebsd-version
sysrc ono_enable=YES
service ono configtest
service ono start
```

The config is `/usr/local/etc/ono/ono.toml`, the database `/var/db/ono/ono.db`.
ONO runs as the unprivileged user `ono`, so ICMP is not available and
discovery uses TCP probes and ARP. The config file is read-only for that user,
so Settings in the dashboard cannot save; run `chown ono
/usr/local/etc/ono/ono.toml` if you want to edit settings there. Logs go to
`/var/log/messages`. More: [packaging/freebsd/README.md](../packaging/freebsd/README.md).

### OPNsense

The OPNsense packages have been tried on one test firewall (OPNsense on
FreeBSD 15.1); the newest plugin changes (certificate choice, extra host
names) are not yet verified there. Take a configuration backup (or a
snapshot) first.

There are two packages: `ono` (the program and its service) and `os-ono`
(the plugin: settings pages in the OPNsense GUI).

**From the ONO package repository (recommended).** Add it once, as root on
the firewall:

```sh
mkdir -p /usr/local/etc/pkg/keys
fetch -o /usr/local/etc/pkg/keys/ono.pub https://optimusprime-nn.github.io/open-network-observatory/ono.pub
fetch -o /usr/local/etc/pkg/repos/ONO.conf https://optimusprime-nn.github.io/open-network-observatory/ONO.conf
pkg update -f
```

Then install **os-ono** under **System > Firmware > Plugins**; it brings
`ono` with it. Updates arrive with the regular firmware updates. If you
installed by hand before, run `pkg install -f ono os-ono` once so the
packages come from the repository. Details: [PACKAGE_REPO.md](PACKAGE_REPO.md).
Then continue at step 4 below.

**By hand**, in this order:

1. Find your FreeBSD major release on the firewall:

   ```sh
   freebsd-version && uname -m        # e.g. 15.1-RELEASE-p6 and amd64
   ```

2. Download `ono-<version>-freebsdN.pkg` and `os-ono-<version>-freebsdN.pkg`
   for that release (N = 14 or 15), copy them to the firewall and check their
   hashes.
3. As root on the firewall:

   ```sh
   pkg add ./ono-<version>-freebsdN.pkg
   pkg add ./os-ono-<version>-freebsdN.pkg
   /usr/local/opnsense/scripts/firmware/register.php install os-ono
   ```

   System > Firmware > Plugins then lists it as "orphaned" from an "unknown
   repository". That is expected for a package installed by hand. Firmware
   updates do not update it. The package repository above avoids that.
4. Go to **Services > Network Observatory > Settings**. The tabs are
   **General**, **NetFlow**, **Discovery**, **SNMP**, **Proxmox**, **VMware**,
   **Storage** and **Alerts**.
5. On **Discovery**, fill in **Networks** with your internal subnets
   *before* you tick **Enable discovery**. Left empty, ONO scans every
   attached subnet, including the WAN.
6. If CrowdSec or Suricata runs on the firewall, whitelist your LAN in it
   first (see [Troubleshooting](#crowdsec-or-suricata-bans-hosts-after-a-scan)).
7. On **General**, tick **Enable** and press **Apply**.

The plugin's defaults are made for a firewall: the dashboard listens on
`127.0.0.1:8787`, the NetFlow collector on `127.0.0.1:2056`, discovery is off,
and the database is limited to 256 MB with 24 hours of raw flows.

To open the dashboard:

- From the firewall only (default): use an SSH tunnel,
  `ssh -L 8787:127.0.0.1:8787 root@<firewall>`, then open
  `https://127.0.0.1:8787/`.
- From the LAN: on **General**, set **Listen address** to the firewall's LAN
  address and set an **API token** (16 to 256 characters, for example from
  `openssl rand -base64 32`). The plugin refuses a LAN address without a
  token. The ONO dashboard asks for the token once and remembers it in your
  browser.

**Services > Network Observatory > Dashboard** shows the service status, the
ONO and plugin versions, health, statistics, a **Check configuration**
button and a link to the ONO dashboard. **Log File** shows ONO's log.

On OPNsense, settings come from the plugin. The ONO dashboard's Settings page
shows them read-only ("Read-only here"). Do not edit `ono.toml` by hand: Apply
overwrites it. Things the plugin has no fields for (email alerts, syslog and
trap addresses, reports, single sign-on, directory sign-in, backup profiles)
keep their built-in defaults there. Syslog listens on `127.0.0.1:5514` and
traps on `127.0.0.1:10162`, so they only receive from the firewall itself.

To upgrade, `pkg add -f` the new files in the same order, then press Apply.
To remove: `pkg delete os-ono ono` (the database in `/var/db/ono` stays).

Depth: [docs/OPNSENSE_FREEBSD.md](OPNSENSE_FREEBSD.md).

## 3. Your first 15 minutes

### Open the dashboard and sign in

Open <http://127.0.0.1:8787> on the machine where ONO runs. At first there
are no accounts and the dashboard is open to anyone who can reach it (by
default only this machine).

Create an administrator straight away:

1. Go to **Settings > Accounts**.
2. Under **Create the first administrator**, enter a name and a password of
   10 or more characters, then **Create**.

From then on everyone signs in. If you lose the password, reset it on the
ONO machine: `ono user passwd admin` (Windows: from an elevated prompt).

To reach the dashboard from other machines, go to **Settings > Server**, set
**Dashboard address** to `0.0.0.0:8787`, set an **Access token**, tick
**HTTPS**, save, and restart ONO. ONO refuses a non-loopback address without a
token. With HTTPS and no certificate files, ONO makes a self-signed one next
to the config file (`ono-tls-cert.pem`); your browser will warn about it once.

### Tell ONO what to scan

1. Go to **Settings > Discovery**.
2. In **Networks**, list your subnets, for example `192.0.2.0/24,
   198.51.100.0/24`. Blank means the subnets this machine is attached to.
   IPv6 works too: a `/64` such as `2001:db8:1::/64` adds the IPv6 neighbours
   this machine and your routers know about there.
3. Put addresses ONO must never probe in **Exclude**.
4. **Interval (minutes)** is how often discovery runs (default 30; 0 means
   only when you press **Scan now**).
5. **Save settings**.

### Scan now

Press **Scan now** at the top. The button shows progress. Discovery pings and
TCP-probes each address, reads the ARP table, looks up names, fingerprints
devices (vendor, NetBIOS, NTP, mDNS, UPnP, SSH and HTTP banners) and queries SNMP.
A device answering NTP as a stratum 1 server (its own GPS or PPS clock) is
shown as a server with the model "Stratum 1 time server (GPS)".
The **Discovery** page shows each run: networks, hosts probed and found, SNMP
devices, errors.

Each method can be turned off: **Settings > Discovery** (ICMP ping, reverse
DNS, ARP table, IPv6 neighbors, and under **Fingerprint devices** MAC vendor,
NTP, NetBIOS, mDNS, UPnP, SSH and HTTP banners) and **Settings > SNMP**. On
OPNsense they are under Services > Network Observatory > Discovery, where
NetBIOS, mDNS, UPnP and banners start off.

### Read the map

Open **Network map**. Routers and firewalls are hexagons; the legend below the
map lets you hide device types. The lines mean:

| Line | Meaning | Confidence |
| --- | --- | --- |
| Solid | An LLDP or CDP neighbour: the devices say they are cabled together | High |
| Dashed | A switch or access point port table puts the device on that port, or a VM sits on its Proxmox or VMware host | Medium |
| Dotted | Inferred: from a router's ARP table, from the gateway when nothing better is known, or from the NetFlow exporter that carries the device's traffic | Low |

Lines carrying traffic are coloured and animated. Useful controls:

- **Inferred links**: untick to hide the dotted lines.
- **Infrastructure only**: show only routers, firewalls, switches and access
  points.
- **Traffic: 1 min / 5 min / 15 min / 1 hour**: the traffic window.
- **Link rates**: write each link's current rate along its line (from the
  switch port counters when SNMP polls them, otherwise from flow data). A
  link too short for its label shows it when you hover or select one of its
  devices.
- **All sites** and **Group by site**: one site, or sites clustered.
- **Drag** a device to place it; it stays where you drop it. What hangs off it
  (a switch's hosts, the switches behind it) moves along. Hold **Shift** to move
  only the device. Double-click it to let it float again.
- **Re-layout** arranges the whole map afresh and forgets dropped positions.
  Positions dropped in v0.1.22 or earlier are not used by later versions.
- **Fit**, **Export PNG**.

Click a device to open its panel.

After the first scan, the map is usually a star: every host hangs off the
gateway with dotted lines. That is normal. The next section turns it into a
wiring map.

## 4. Get a good map

### SNMP

Switches and routers only show their ports, neighbours and tables over SNMP.

1. On each switch, router and access point, enable SNMP with a read-only
   community, allowed only from the ONO machine.
2. In ONO, **Settings > SNMP > Communities (v1/v2c)**: add the communities.
   They are tried in order. Read-only is enough. (OPNsense plugin: SNMP tab,
   **Communities**.)
3. **Scan now**. Devices that answer get an **SNMP** pill in the device list.

ONO reads system information, interfaces and their counters, IP addresses,
routers' ARP tables, LLDP and CDP neighbours, and bridge forwarding (MAC)
tables. **Interface poll (minutes)** sets how often interface counters are
read (default 5).

**SNMPv3:** the OPNsense plugin has one optional authPriv user on the SNMP
tab. Elsewhere, add `[[snmp.v3]]` entries to `ono.toml` (see
[CONFIG.md](CONFIG.md)); the Settings page shows how many are configured.

**Cisco switches:** ONO also reads each switch's model, serial number and IOS or
NX-OS version, every port's VLAN (or trunk), PoE status and error rate, and the
MAC table of every VLAN (Cisco IOS only shows VLAN 1's unless asked per VLAN;
ONO does that). With SNMPv3 the user's group must allow the `vlan-` contexts.
Switch commands and details: [CISCO.md](CISCO.md).

SNMP support is tested against a simulated agent, not yet against real vendor
hardware.

### LLDP and CDP

LLDP (and Cisco's CDP) neighbour tables give the solid, high-confidence lines.
Turn LLDP on in your switches, and on servers and access points that support
it (Linux and OpenWrt: `lldpd`). ONO reads them from the switches over SNMP;
nothing needs to be set in ONO.

Some bridges pass LLDP on (MikroTik RouterOS does), so the switch port facing
one also hears the devices behind it. When the device on the cable is read
over SNMP too and lists that port as its own neighbour, ONO draws only that
cable; the others hang off the bridge where it hears them. This works when
the switch names the port differently in LLDP and CDP (NX-OS: `Eth1/21` and
`Ethernet1/21`) and when the switch does not list the bridge at all.

A server running `lldpd` sends each interface's MAC address as its port ID;
ONO counts those MACs as the server's own, so a second NIC is not drawn as a
VM hanging off the server.

### Switch MAC tables

With SNMP, ONO reads each switch's forwarding table and places every host on
the edge port where its MAC is seen (dashed lines). Ports that see many MACs
are treated as uplinks or as an unmanaged switch behind the port; hosts there
get low confidence. A port with one factory MAC and several VM MACs is read as
a virtualisation host with its VMs.
A port whose LLDP or CDP neighbour is a server (a Proxmox or Docker host running
`lldpd`) has that server on it, and the other MACs there are its VMs and
containers: they hang off the server, not off the router that lists them in
its ARP table.

### OpenWrt access points

OpenWrt's SNMP agent does not answer the bridge table, so Wi-Fi clients cannot
be placed on the AP. The script `packaging/openwrt/ono-bridge-mib` adds it. In
short:

1. On the AP: `opkg install snmpd` (OpenWrt 25.12+: `apk add snmpd`).
2. Copy the script: `scp -O packaging/openwrt/ono-bridge-mib root@<ap>:/usr/bin/`
   and `chmod 755 /usr/bin/ono-bridge-mib` on the AP.
3. Set a community limited to ONO's address and hook the script into snmpd
   with `uci` (exact commands in [OPENWRT.md](OPENWRT.md)).
4. Add the community in ONO and scan.

Clients then appear on the radio they use. For LLDP install `lldpd`; for
per-client traffic install `softflowd`. All in [OPENWRT.md](OPENWRT.md).

### Proxmox VE

With a read-only API token, ONO puts each VM and container on its host and
bridge (the line shows the bridge, host NIC and VLAN, for example
`vmbr0 (enp59s0) VLAN 20`), folds a host's NICs into one device, and names
guests. This is tested against simulated API answers, not yet against a real
cluster.

1. **Create a token** on any node, as root:

   ```sh
   pveum user add ono@pve
   pveum aclmod / -user ono@pve -role PVEAuditor
   pveum user token add ono@pve observatory --privsep 0
   ```

   Copy the secret it prints; it is shown only once. The token ID is
   `ono@pve!observatory`. For VM addresses from the QEMU guest agent, also
   grant `VM.GuestAgent.Audit` (Proxmox VE 9) or `VM.Monitor` (8) on `/vms`
   (commands in [PROXMOX.md](PROXMOX.md)).

2. **Trust the Proxmox certificate.** Proxmox signs its certificates with its
   own authority, `/etc/pve/pve-root-ca.pem` on a node.
   - OPNsense: System > Trust > Authorities > Add, import that file, then
     choose it under **Certificate authority** in the server entry.
   - Windows, Linux, FreeBSD: copy the file to the ONO machine and enter its
     path as **CA certificate file**.
   - A public (ACME) certificate needs nothing.

3. **Add the server.**
   - Dashboard: **Settings > Proxmox > + Add a Proxmox server**, fill in
     **API URL** (`https://pve1.example.net:8006`), **Token ID**, **Token
     secret**, **CA certificate file**, tick **Read Proxmox VE**, **Save
     settings**. **Read now** reads it straight away; the page shows when each
     server was last read and what went wrong.
   - OPNsense: Settings > **Proxmox**, tick **Read Proxmox VE**, **+** under
     the server list, fill in the dialog, then **Apply**.

**Cluster or separate hosts?** One entry covers a whole cluster: give any
node's URL. Standalone hosts each need their own entry, token and authority
(their own `pve-root-ca.pem`). `pvecm nodes` on a host tells you whether it is
in a cluster.

### VMware vSphere

With a Read-only account on a vCenter Server or a standalone ESXi host, ONO
puts each VM on its host and port group. The line shows the port group, the
host NICs and the VLAN, for example `Servers (vmnic1, vmnic2) VLAN 30`. ONO
also folds a host's NICs into one device and names the VMs. This is tested
against simulated API answers, not yet against a real vCenter or host.

1. **Create the account.** On a vCenter: add a user (for example
   `ono@vsphere.local`), select the vCenter at the top of the inventory,
   **Permissions > Add**, pick the user, the role **Read-only** and
   **Propagate to children**. On a standalone host (Host Client): add a local
   user, then **Host > Actions > Permissions** with the role **Read-only**.
   VM addresses come from VMware Tools in the guests.

2. **Trust the certificate.** A vCenter signs its certificates with its own
   authority: download `https://your-vcenter/certs/download.zip` and use the
   root certificate inside. An ESXi host has its own certificate,
   `/etc/vmware/ssl/rui.crt`.
   - OPNsense: System > Trust > Authorities > Add, import it, then choose it
     under **Certificate authority** in the server entry.
   - Windows, Linux, FreeBSD: copy the file to the ONO machine and enter its
     path as **CA certificate file**.

3. **Add the server.**
   - Dashboard: **Settings > VMware > + Add a vCenter or ESXi host**, fill in
     **Address** (`https://vcenter.example.net`), **User name**,
     **Password**, **CA certificate file**, tick **Read VMware vSphere**,
     **Save settings**. **Read now** reads it straight away.
   - OPNsense: Settings > **VMware**, tick **Read VMware vSphere**, **+**
     under the server list, fill in the dialog, then **Apply**.

**vCenter or separate hosts?** A vCenter entry covers every host it manages;
don't add those hosts again. Hosts without a vCenter each need their own
entry. More in [VMWARE.md](VMWARE.md).

### Phones with random MAC addresses

Phones and laptops often use a random MAC per Wi-Fi network, and change it
from time to time. ONO folds such MACs into one device when they share a DNS
name, or when a new MAC takes over the same address within a day. If a phone
still shows up as several devices, turn off the private address for your own
Wi-Fi on the phone, or remove the extra copies (see
[Removing devices](#remove-a-device-or-re-discover-it)).

## 5. See traffic

Discovery tells you what exists. Flow export tells you who talks to whom.
ONO receives NetFlow v5 and v9, IPFIX and sFlow v5. By default it listens on
UDP 2055, and also on 4739 (IPFIX) and 6343 (sFlow); every port accepts every
protocol. Exports from OPNsense and MikroTik RouterOS have been received on
a test firewall; other exporters are tested only with synthetic packets.

### Point your exporters at ONO

Use ONO's address and port (OPNsense plugin: 2056 by default, see below).

- **OPNsense** (exporting to ONO on the same firewall): Reporting > NetFlow,
  add destination `127.0.0.1:2056`. Keep Insight's own `127.0.0.1:2055`.
  Version 9 carries more fields; v5 also works.
- **OPNsense** (exporting to ONO on another machine): add `<ONO address>:2055`
  as the destination.
- **pfSense**: install softflowd, version 9, host = the ONO machine, port 2055.
- **MikroTik**: IP > Traffic Flow, version 9 or IPFIX, target
  `<ONO address>:2055`.
- **Cisco IOS**: a flow exporter with `destination <ONO address>`,
  `transport udp 2055`, `export-protocol netflow-v9` (or `ipfix`).
- **Linux or OpenWrt (softflowd)**: `softflowd -i eth0 -n 192.0.2.10:2055 -v 9`.

The **Exporters** page repeats these hints with the port ONO really listens
on. To test ONO without a router, run `ono generate 127.0.0.1:2055` on the ONO
machine.

### OPNsense: listen address and port

The plugin's collector listens on `127.0.0.1:2056`. That only accepts the
firewall's own export. Port 2056 is used because OPNsense's Insight collector
already holds `127.0.0.1:2055`.

To receive from other exporters (switches, APs), go to Settings > **NetFlow**,
set **Listen address** to the firewall's LAN address (or `0.0.0.0`), and add a
firewall rule that passes UDP to that port. The firewall's own export then
arrives from the LAN address, so add that address to **Allowed exporters** if
the list is not empty.

### Allowed exporters

**Settings > NetFlow > Allowed exporters** limits which addresses may send.
Blank accepts any sender. Datagrams from other senders are dropped and listed
under **Dropped senders** on the Exporters page.

### The Traffic page

Choose a period (**Last 15 min** to **Last 7 days**) and a tab:
conversations, talkers, ports, protocols, exporters. Below is a throughput
chart and **Recent flow records**, which you can filter by IP and port.

Counters are what the exporter sent. They are not multiplied by the sampling
rate; the Exporters page shows the rate where the exporter reports it.

### The Exporters page

- **Exporters**: every sender with protocol, last packet, packets, flows,
  missing packets (from sequence numbers), restarts, rejected packets, data
  received before its template, and sampling.
- **Dropped senders**: addresses whose datagrams were refused (not allowed) or
  could not be decoded, with the last error.
- **Collector health**: listen address, datagrams, malformed packets, queue
  drops, database size.

An exporter missing from both lists never reached ONO; see
[Exporters do not show up](#exporters-do-not-show-up).

### The Analysis page

**Analysis** breaks a period (15 minutes to 30 days) down by what the traffic
is and where it goes: categories, protocols, applications, flows and average
flow size per application, the 15 busiest source → destination pairs as a
flow diagram, who the busiest outside addresses belong to, traffic by network
owner, and a world map of traffic by country.

- Applications are named from the port and protocol (TCP 993 is IMAPS, UDP
  51820 is WireGuard). ONO sees flow records, not packet contents, so
  encrypted traffic shows as TLS or QUIC, not the website or app inside.
- Countries come from DB-IP's free IP-to-Country Lite database, which ONO
  downloads once a month. Only public addresses get a country. To use your
  own database (for example MaxMind GeoLite2), set `[geo] file`; to stop the
  download, set `[geo] auto_download = false` (OPNsense: untick **Countries and
  networks of addresses** on the NetFlow tab).
- **Outside addresses** lists the busiest public addresses with the
  organisation that holds their network (AS number, from DB-IP's free
  IP-to-ASN Lite database, downloaded with the country one), their reverse
  DNS name and country. Click an address for its registration record. The
  same owner shows next to outside addresses in the flow diagram, and
  **Networks** totals traffic per owner. `[geo] asn_file` uses your own ASN
  database (GeoLite2-ASN); `[geo] reverse_dns = false` (OPNsense: **DNS names
  of outside addresses**) stops the name lookups.

Details: [TRAFFIC_ANALYSIS.md](TRAFFIC_ANALYSIS.md).

## 6. Manage devices

### Names, types, sites, tags and notes

Open a device (click it in **Devices** or on the map). At the bottom, under
**Edit** (the fields are labelled by their grey placeholder text):

- **Name** (the first field, showing the current name): replaces the DNS, SNMP or LLDP name.
- **Type**: router, firewall, switch, access point, server, workstation,
  printer, phone, IoT or unknown. Setting the type stops automatic
  reclassification.
- **Site** (for example `HQ`, `Branch 2`): groups devices on the map and in
  the list, and limits what site-limited accounts see. Leave it empty if you
  have one site.
- **Tags**, separated by spaces: free labels such as `camera` or `storage`.
- **Notes**: free text.

Press **Save**.

To change many devices at once, tick them in **Devices**. A bar appears: set
or clear the site, add or remove a tag, set the type, monitoring
(**Monitor**, **Do not monitor**, **Monitor: automatic**) or mute alerts, then
**Apply**.

The device panel also has **Monitoring**, **Service checks**,
**Configuration backups**, **Compliance**, **Recent logs** and **Tools**
(**Ping**, **Traceroute**, **Scan common ports**, **Scan 1–1024**,
**Wake (WoL)**).

### Import devices from a CSV file

Use **Devices > Import CSV** to bring in names, types, sites, tags and notes
from an address plan or asset list. **CSV template** downloads a file with the
header and two example rows.

The file: plain CSV, UTF-8, comma separated, first row the column names. From
Excel use "CSV UTF-8 (Comma delimited)". Column names are not case-sensitive
and may be in any order. Columns ONO does not know are ignored, so you can keep
your own. At most 10,000 rows.

| Column | Also accepted | Holds | Rules |
| --- | --- | --- | --- |
| `ip` | `address` | The device's IPv4 or IPv6 address | **Required.** One unicast address per row. |
| `label` | `name` | The name to show | Up to 128 characters. If both are present, `label` wins. |
| `kind` | | Device type | `router`, `firewall`, `switch`, `access_point`, `server`, `workstation`, `printer`, `phone`, `iot`, `unknown`. Locks the type. |
| `site` | | Site | 1–64 printable characters. |
| `tags` | | Tags | Separated by spaces, `;` or `,`. Each 1–32 of letters, digits, `-` `_` `.` `:`; at most 16. **Replaces** the device's tags. |
| `notes` | | Free text | Up to 2,000 characters. |
| `monitored` | | Ping and alert when down? | `yes`/`no` (also `true`/`false`, `1`/`0`, `on`/`off`, `y`/`n`). |
| `mac` | | MAC address | `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff` or `aabb.ccdd.eeff`. |
| `hostname` | `fqdn` | DNS name | Up to 253 characters. |

The rules:

- **An empty cell changes nothing.** A file can fill in just the labels, or
  just the tags.
- Each row is matched by its address to the device that holds it now. If the
  address is new to ONO but the `mac` is known, that device is updated.
- A row for an address ONO has never seen **creates a device only if it has a
  `mac` or `hostname`**. Otherwise it is skipped, so the unused addresses of
  an address plan do not become devices. The result says how many rows were
  skipped.
- The whole file is checked first. If any row is wrong, nothing is imported
  and the error names the row (the header is row 1).

Example:

```csv
ip,label,kind,site,tags,notes,monitored,mac,hostname
192.0.2.10,NAS,server,,storage backup,"Rack 1, shelf 2",yes,,nas.example.net
192.0.2.20,Lounge camera,iot,,camera,,no,a4:2b:b0:12:34:56,
192.0.2.30,Core switch,switch,HQ,core,,yes,,
```

Full details: [DEVICE_IMPORT.md](DEVICE_IMPORT.md).

### Export, edit and import back

**Export CSV** downloads the devices that match the current search, site and
tag filters. It has more columns than the import reads (`id`, `vendor`,
`status` and so on are ignored on import). To edit in a spreadsheet:

1. Export and change the cells you want.
2. Delete the rows you did not change, or at least clear their `kind`
   cells: a `kind` locks the type to the exported value.
3. Import the file.

### Remove a device, or re-discover it

Tick devices and press **Remove**, or press **Remove** at the top of a device
panel. This removes the device's addresses, MACs, links, services and
interfaces. Its events, logs, checks and backups stay.

A removed device that is still on the network comes back at the next
discovery run (or press **Scan now**), from scratch. Use this when ONO got a
device wrong.

To undo an import that created devices for unused addresses: in **Devices**
set the status filter to **Not discovered** (no MAC, no name, no SNMP: added
by hand or by import and never found), tick the box in the table header to
select all shown, and press **Remove**.

## 7. Monitoring and alerts

### Availability

ONO checks routers, firewalls, switches, access points and servers
automatically (**Settings > Monitor**). A device is marked down after **Failed
checks before "down"** failures (default 3, checked every 60 seconds).

In a device panel under **Monitoring** you see the state, a 24-hour bar and
availability for 24 hours and 7 days. Choose **Automatic**, **Always
monitor** or **Never monitor** for that device, and mute its alerts for 1 hour
to 7 days.

### Service checks

**Services > Add check** watches things rather than devices:

- **Web page (HTTP/HTTPS)**: status code, optional text on the page.
- **TCP port**: the port accepts connections.
- **TLS certificate**: trusted, and days until it expires.
- **DNS name**: resolves, through this machine's resolver or a given server.

Checks run from the ONO machine, every 30 seconds or more. Failures become
events and alerts. You can attach a check to a device; it then shows in that
device's panel. Tested on loopback only.

### What raises an event

Device down and up, new device, interface down and up, interface busy
(**Interface busy at (% of speed)**, default 90), device traffic above
**Device traffic above (Mbit/s)** (off by default), silent exporters
(**Report silent exporters after (minutes)**, default 15), failing service
checks and expiring certificates, configuration changes and failed backups,
compliance results, silent remote collectors, syslog errors and SNMP traps.

The **Events** page lists them. Filter by type and severity, tick
**Unacknowledged only**, or **Acknowledge all**.

### Where alerts go

**Settings > Alerts**:

- **Send alerts at or above**: info, warning or critical.
- **Webhook URLs**: Slack, Microsoft Teams, Discord, Mattermost or any JSON
  endpoint.
- **ntfy topic URL**: phone push, for example
  `https://ntfy.sh/your-private-topic`.

**Settings > Email**: **SMTP server**, **Port** (587 STARTTLS, 465 TLS),
**Security**, **Username**, **Password**, **From address**, **Recipients**.
Leave the SMTP server empty for no email.

Save, then press **Send test notification**.

On OPNsense, the plugin's **Alerts** tab has availability monitoring, minimum
severity, webhooks, ntfy and silent exporters. The firewall needs outbound
HTTPS to reach them.

### Maintenance windows

**Settings > Alerts > Maintenance windows**: one per line, local time, for
example `sun 02:00-04:00`, `daily 23:30-00:30`, `mon-fri 12:00-13:00`. Events
are still recorded but not sent. To quiet single devices, use mute in the
device panel or the bulk bar.

### Reports

The **Reports** page shows a summary for the last 24 hours, 7 days or 30
days: availability, new and down devices, alerts, top talkers and services.
**Download HTML** gives a printable page; **Send now** sends it.

To send reports on a schedule, use **Settings > Reports > Send a summary
report**, one per line (`daily 08:00`, `mon 07:30`, `weekdays 18:00`), and
choose **By email**, **To the webhooks** or **To ntfy**.

## 8. Logs: syslog and SNMP traps

ONO receives syslog (RFC 5424 and 3164, and common vendor formats) and SNMP
v1, v2c and v3 traps and informs. Messages are attributed to devices and
searchable on the **Logs** page (search text, source IP, level, **Live**).
Messages at error or worse, and traps, also become events.

1. **Settings > Syslog**: **Listen address** (default `0.0.0.0:514`; on Linux
   and FreeBSD use a port above 1024 such as `0.0.0.0:5514`), **Allowed
   senders**, **Raise an event at or above**, **Event cooldown per sender**.
2. **Settings > Traps**: **Listen address** (default `0.0.0.0:162`; on Windows
   the SNMP Trap service may already hold it), **Accepted communities**.
   SNMPv3 trap users go in `ono.toml` under `[[traps.v3]]`.
3. Point your devices' syslog and trap destinations at the ONO machine and
   port. Changing a listen address needs a restart of ONO.

On OPNsense, syslog listens on `127.0.0.1:5514`. To collect the firewall's
own logs, set System > Settings > Logging > Remote to `127.0.0.1:5514`.

## 9. Configuration backups and compliance

ONO can fetch the configuration of routers, switches, firewalls and servers on
a schedule (daily by default), keep a version whenever it really changes, show
line-by-line differences and alert on changes and failures. It works over SSH
(presets for Cisco IOS and NX-OS, Arista, Junos, MikroTik, VyOS, FortiGate,
pfSense, OPNsense, Cisco ASA, Aruba and others), through the OPNsense API, or
over HTTP. Tested against stand-ins only, not yet against real devices.

1. Add a profile (login and device type) to `ono.toml` under
   `[[backups.profiles]]`. Profiles hold credentials, so they cannot be set in
   the dashboard.
2. On the **Backups** page, **Add backup**: pick the device, the profile and
   the interval. ▶ fetches it now.

**Compliance** rules check every stored configuration: require or forbid
lines, optionally inside blocks such as each interface ("must have an NTP
server", "no Telnet on VTY lines"). **Add rule** offers starter templates;
**Check now** re-checks everything.

Details: [BACKUPS.md](BACKUPS.md), [COMPLIANCE.md](COMPLIANCE.md).

## 10. Accounts and sign-in

- **Local users**: **Settings > Accounts**. Add users as **admin** or
  **viewer** (read-only), reset passwords, disable or delete them. The audit
  log of sign-ins and changes is on the same page. Console commands:
  `ono user add NAME --role viewer`, `ono user passwd NAME`, `ono user list`.
- **Sites per user**: in the user list, the sites button limits a user to some
  sites. They then see only those sites' devices with their events, logs,
  traffic, checks, backups and compliance results.
- **API tokens**: **Settings > Accounts > API tokens > Create token**, for
  scripts and Prometheus (`/metrics`). Send `Authorization: Bearer <token>`. A
  token has its owner's role and is shown only once.
- **Single sign-on** (**Settings > Single sign-on**): OpenID Connect with
  authentik, Keycloak, Entra ID, Okta and others; roles and sites from the
  provider's groups. Tested against a simulated provider only.
  [SSO.md](SSO.md)
- **Directory** (**Settings > Directory**): Active Directory, OpenLDAP,
  FreeIPA or Samba accounts on the normal sign-in form, with a **Test
  sign-in** button. Tested against a simulated directory only.
  [LDAP.md](LDAP.md)
- **Windows sign-in** (**Settings > Windows sign-in**): one-click Kerberos
  sign-in on domain-joined PCs. Needs ONO running on Windows. Not yet tested
  in a real domain. [KERBEROS.md](KERBEROS.md)

Local accounts keep working alongside all three as the emergency way in.

## 11. Several sites

Run ONO at each site. Each one reports to a central ONO over HTTPS (it pushes,
so a branch behind NAT only needs outbound HTTPS). The central shows their
devices on its map and device list, their traffic on its Traffic page, their
events in its alerts, and warns when a collector goes quiet.

1. On the central: **Collectors > Add collector**, give it a name. Copy the
   token and settings it shows (shown once).
2. On the branch ONO: add them to `ono.toml` under `[federation]`
   (`central_url`, `token_file` or `token`, and `ca_file` for a self-signed
   central) and restart it.
3. The collector shows as reporting within a minute.

The central needs HTTPS on and a reachable listen address. Tested on one PC
only, not yet between separate machines. Details:
[FEDERATION.md](FEDERATION.md).

## 12. Troubleshooting

### Where the logs are

| Platform | Log |
| --- | --- |
| Windows service | `%ProgramData%\ONO\ono.log` |
| Linux (systemd) | `journalctl -u ono` |
| FreeBSD | `/var/log/messages` (program name `ono`) |
| OPNsense | Services > Network Observatory > Log File |

### Nothing is found, or only a few hosts

- Check **Settings > Discovery > Networks**. Blank means attached subnets
  only.
- Look at the **Discovery** page for errors, and whether ICMP was available.
- Hosts with a firewall that drops pings and closes the probed ports are only
  found through ARP (same subnet) or a router's ARP table over SNMP.

### CrowdSec or Suricata bans hosts after a scan

On a firewall, answers that arrive after a probe gave up meet no pf state. pf
blocks and logs them as packets from the probed host to many firewall ports,
and CrowdSec's `pf-scan-multi_ports` scenario can ban that host. On the test
firewall this banned a NAS at the first sweep.

Fix: whitelist your private ranges in CrowdSec (a postoverflow with
`cidr: [192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12]`) or Suricata before you
enable discovery, and unban hosts that were already banned.

### Exporters do not show up

Work through these in order:

1. **Where does ONO listen?** The **Exporters** page (Collector health,
   Listening) or, on FreeBSD, `sockstat -46l | grep ono`. A `127.0.0.1`
   address only accepts exports from the same machine.
2. **Refused by ONO?** Look under **Dropped senders**. "Not allowed": add the
   address to **Allowed exporters** or empty that list. "Undecodable": the
   error says why.
3. **Arriving at all?** On the ONO machine: `tcpdump -ni <interface> udp port
   2055` (FreeBSD has no `any` interface). On Windows, check that the firewall
   rule for UDP 2055 exists.
4. **OPNsense: blocked by old pf states.** If tcpdump sees packets but the pass
   rule counts nothing (`pfctl -vvsr | grep -A2 "port = 2056"`), old UDP states
   from before you changed the listen address are steering them. Clear only
   the exporters' states: `pfctl -k <exporter address>` for each one. Do not
   clear states by network; it drops your own SSH session too.
5. **OPNsense: wrong port.** ONO on the firewall listens on 2056, not 2055
   (Insight holds 2055). If ONO logs "Address already in use", another
   collector has the port.

### The browser rejects the certificate, or the page does not load

- **No way past the certificate warning**: the host name sends HSTS (usually
  the OPNsense GUI does), so the browser refuses self-signed certificates on
  every port of that name. On OPNsense, choose a trusted certificate under
  General > **Certificate** (the default is the web GUI's own). Elsewhere, set
  **Certificate file (PEM)** and **Private key file (PEM)** in **Settings >
  Server** to a certificate your browsers trust.
- **ONO refuses the name**: ONO only answers for names it knows (DNS
  rebinding protection). Add the name under **Additional host names**
  (OPNsense) or `allowed_hosts` in `[server]` of `ono.toml`.
- **Times out from the LAN**: ONO listens on `127.0.0.1`, or no firewall rule
  passes TCP to the dashboard port.
- **The certificate has expired after an ACME renewal on OPNsense**: up to ONO
  0.1.21 and plugin 0.1_14, ONO read its certificate only when it started.
  Restart ONO. Later versions pick up a renewal by themselves within about an
  hour.

### ONO does not start on OPNsense after a reboot

Symptom: `install: unknown group ono` in the log. Packages up to 0.1.8 gave
the `ono` account an id of 2000 or more, and OPNsense deletes such accounts
when it rebuilds its users. **Fixed in 0.1.9**: upgrade both packages. On 0.1.8
or older, repair it as root:

```sh
pw groupadd ono -g 787 && pw usermod ono -u 787 -g ono && chown -R ono:ono /var/db/ono && chgrp -R ono /usr/local/etc/ono && service ono start
```

(Pick another id below 1000 if 787 is taken: `pw groupshow -g 787`.)

### Proxmox errors

**Settings > Proxmox** shows each server's last error.

| Message | Fix |
| --- | --- |
| `no token secret: enter the secret Proxmox showed when the token was created` | Enter the secret. After changing the URL or token ID you must type it again. On OPNsense, edit the server entry in the plugin and Apply. |
| `no token ID: enter it as user@realm!tokenname` | Enter the token ID, for example `ono@pve!observatory`. |
| `the token was refused (check the token id and secret)` | Wrong ID or secret, or the token was deleted. Create a new one. |
| `permission denied for ...` | Give the user the PVEAuditor role on `/` (`pveum aclmod / -user ono@pve -role PVEAuditor`). If you created the token with privilege separation, give the token the role too, or recreate it with `--privsep 0`. |
| A certificate or TLS error | ONO does not trust the Proxmox authority. Import `/etc/pve/pve-root-ca.pem` (OPNsense: System > Trust > Authorities) and select it, or enter its path. Each standalone host has its own. |
| `...: no certificate in the file` | The CA file path is wrong or not a PEM file. |

When a server cannot be read, guests keep their place for 6 hours.

### VMware errors

**Settings > VMware** shows each server's last error, and the product and
version that answered.

| Message | Fix |
| --- | --- |
| `no user name: ...` or `no password: ...` | Enter it. After changing the address or user name you must type the password again. On OPNsense, edit the server entry in the plugin and Apply. |
| `the user name or password was refused` | Wrong user name or password, or the account is locked. A vCenter SSO user needs its domain: `ono@vsphere.local`. |
| `permission denied: give the account the Read-only role ...` | Add the permission at the top of the inventory with **Propagate to children**. |
| `...: no vSphere API at ...` | The address is not a vCenter or ESXi host (or a proxy is in the way). Enter `https://` and the host name only. |
| A certificate or TLS error | ONO does not trust the certificate. Import the vCenter root from `certs/download.zip`, or the host's `rui.crt`, and select it or enter its path. |
| A host listed as `notResponding` or `disconnected` | vCenter cannot reach that host. Its VMs keep their place for 6 hours. |

### Settings do not save

- "Read-only here": the config is managed by the OPNsense plugin. Change it in
  the plugin and press Apply.
- "Cannot save": the service account may not write `ono.toml` (FreeBSD by
  default). Make the file writable for it, or edit the file by hand.
- Listen addresses, the database file and HTTPS settings need a restart of
  ONO.

## 13. Where to read more

| Document | What it covers |
| --- | --- |
| [README.md](../README.md) | Feature list, commands, building from source |
| [CONFIG.md](CONFIG.md) | Every `ono.toml` setting |
| [OPNSENSE_FREEBSD.md](OPNSENSE_FREEBSD.md) | OPNsense and FreeBSD install, plugin, certificates, diagnosis |
| [packaging/freebsd/README.md](../packaging/freebsd/README.md) | FreeBSD package layout and rc.d options |
| [DEVICE_IMPORT.md](DEVICE_IMPORT.md) | CSV import and removing devices |
| [PACKAGE_REPO.md](PACKAGE_REPO.md) | The signed package repository: add it to a firewall, how releases are published |
| [PROXMOX.md](PROXMOX.md) | Proxmox VE token, certificate and what is read |
| [VMWARE.md](VMWARE.md) | VMware vCenter / ESXi account, certificate and what is read |
| [CISCO.md](CISCO.md) | Cisco IOS / NX-OS: what is read, SNMP setup for every VLAN, backups |
| [TRAFFIC_ANALYSIS.md](TRAFFIC_ANALYSIS.md) | The Analysis page: how applications are named, countries, network owners, DNS names and the DB-IP downloads |
| [OPENWRT.md](OPENWRT.md) | OpenWrt APs: LLDP, bridge table, softflowd |
| [PROTOCOLS.md](PROTOCOLS.md), [NETFLOW_V9.md](NETFLOW_V9.md) | Flow protocols in detail |
| [BACKUPS.md](BACKUPS.md) | Configuration backups and profiles |
| [COMPLIANCE.md](COMPLIANCE.md) | Compliance rules |
| [FEDERATION.md](FEDERATION.md) | Several sites reporting to one ONO |
| [SSO.md](SSO.md) | Single sign-on (OpenID Connect) |
| [LDAP.md](LDAP.md) | Directory sign-in, sites from groups |
| [KERBEROS.md](KERBEROS.md) | Windows sign-in |
| [SECURITY.md](SECURITY.md) | Security model and audit |
| [API.md](API.md) | REST API |
| [STORAGE.md](STORAGE.md) | Database, retention, recovery |
| [BENCHMARKS.md](BENCHMARKS.md) | Measured capacity |
| [VERIFICATION.md](VERIFICATION.md) | What has and has not been tested |
| [ROADMAP.md](../ROADMAP.md) | Status of each area |
