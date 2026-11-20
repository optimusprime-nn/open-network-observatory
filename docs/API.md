# HTTP API (v1)

Served by `ono serve` (and the Windows service / OPNsense daemon) at the `[server] listen`
address. All responses are JSON. Authentication: once a user account exists, every `/api/`
request (except health, auth/status, auth/login, auth/setup) needs a session cookie, a per-user
API token (`Authorization: Bearer ono_…`) or the config `[server] token` (admin). Viewers may only
read, and may not read config, users, the audit log or backups. Without accounts and without a config
token the API is open to clients that pass the Host/Origin checks (loopback by default). Time
values are Unix milliseconds (UTC). Counters are unsigned; values that were not observed are
`null`, never `0`.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/v1/health` | `{status, version, uptime_s}` — no auth required |
| GET | `/api/v1/stats` | collector, decoder, discovery and storage counters; `netflow.dropped_senders`: `[{ip, not_allowed, undecodable, last_error, last_ms}]`, the senders whose datagrams were dropped (at most 64, newest first) |
| GET | `/api/v1/devices` | inventory list (`?q=` search incl. site and tags, `?site=` exact site or empty for none, `?tag=`, `?limit=`, `?offset=`, `?format=csv` for a spreadsheet download: `id, name, label, ip, mac, kind, vendor, hostname, sys_name, site, tags, status, snmp, open_ports, first_seen, last_seen`, where `name` is the name shown and `label` only a name set by hand) |
| POST | `/api/v1/devices/bulk` | `{ids:[...], site?, add_tags?, remove_tags?, kind?, monitored?, mute_minutes?}`; `site: null` or `""` clears; one transaction, all or nothing → `{updated}` |
| POST | `/api/v1/devices/delete` | `{ids:[...]}` remove many devices as `DELETE /devices/{id}` does, in one transaction (at most 5000) → `{ok, deleted}` |
| POST | `/api/v1/devices/import` | CSV body with a header row: `ip` (required), any of `label`/`name`, `kind`, `site`, `tags` (separated by spaces, `;` or `,`), `notes`, `monitored` (yes/no), `mac`, `hostname`/`fqdn`; matched by address, then by `mac`; a new address creates a device only when the row has a `mac` or `hostname`, otherwise the row is skipped; any invalid row rejects the file → `{created, updated, skipped}`. Columns, values and examples: [DEVICE_IMPORT.md](DEVICE_IMPORT.md) |
| GET | `/api/v1/sites` | `{sites:[{site, devices, up, down}], tags:[{tag, devices}]}`; `site: null` is the group without a site |
| GET | `/api/v1/devices/{id}` | one device: addresses, MACs, services, `model`, `serial`, `os`, interfaces (with `admin_up`, `in_errors`, `out_errors`, `errors_per_min`, `vlan`, `trunk`, `poe`), neighbors, traffic summary; `guest` (a Proxmox VE guest or VMware VM: `platform` `proxmox`/`vmware`, `cluster`, `node`, `host_device_id`, `host_name`, `guest_id`, `guest_type` `vm`/`container`, `name`, `running`, `last_seen`, `nics` with `nic`, `mac`, `bridge`, `uplinks`, `vlan`) or null; a host's `bridges` (Proxmox bridges or VMware port groups: `bridge`, `ports`, `addresses`, `vlan_aware`, `last_seen`) and `guests` (`device_id`, `platform`, `name`, `guest_id`, `guest_type`, `running`, `bridges`, `last_seen`) |
| GET | `/api/v1/proxmox` | administrators: the Proxmox VE poller's state → `{enabled, running, next_poll_ms, servers:[{url, ok, error, warnings, cluster, nodes, guests, last_poll_ms}]}` |
| POST | `/api/v1/proxmox/poll` | administrators: read the Proxmox VE servers now → `{queued}` |
| GET | `/api/v1/vmware` | administrators: the VMware vSphere poller's state → `{enabled, running, next_poll_ms, servers:[{url, ok, error, warnings, product, clusters, hosts, vms, last_poll_ms}]}` |
| POST | `/api/v1/vmware/poll` | administrators: read the VMware servers now → `{queued}` |
| PATCH | `/api/v1/devices/{id}` | set `label`, `kind`, `notes`, `site` (`""` clears), `tags` (replaces; 1-32 chars of letters, digits, `-_.:`, at most 16, stored lower-case), `monitored` (`true`, `false` or `"auto"`), `mute_minutes` (0 unmutes) |
| DELETE | `/api/v1/devices/{id}` | remove the device with its addresses, MACs, links, services and interfaces (events, logs, checks and backups stay, without the device); a device still on the network is found again, from scratch, at the next discovery run → `{ok}` |
| GET | `/api/v1/topology` | `{nodes:[...], edges:[...], gateway}` for the network map. `gateway`: the device id treated as the way out (this host's default gateway, or this host itself when it routes, else the only router/firewall; `null` when none): devices without a link get an inferred `kind: "gateway"` edge (low confidence) from it, and traffic to addresses outside the inventory is one `flow` edge from it to the External node (id -1); without a gateway the 30 busiest devices get their own `flow` edge. An edge's `bytes_per_s`: on a host's own line (`fdb`, `arp`, `exporter`, `gateway`; the host is `to`) all of that host's traffic, to the outside and to other devices, since all of it crosses that line, and a virtualisation host's line adds its VMs' traffic; on a link between infrastructure devices (`lldp`/`cdp`, or `fdb` to a switch, router, firewall or access point) the port's measured rate (SNMP interface counters, in plus out, polled within 30 minutes) when ONO has one; otherwise the traffic between its two ends; `?remote=true` adds the collectors' devices (negative ids, with `collector`, `collector_id`, `remote_id`, site "collector · site") and links; ignored for accounts limited to sites |
| GET | `/api/v1/traffic/top` | `?minutes=60&by=talkers\|conversations\|ports\|protocols\|exporters&limit=20`; `&source={collector id}` gives that collector's last reported list (no exporters; `device_id` null; `reported_ms`, `window_minutes`; `minutes` ignored) |
| GET | `/api/v1/traffic/analysis` | `?minutes=60` (1-44640): `total`, `applications`, `categories`, `protocols` (each `name`, `bytes`, `packets`, `flows`, `avg_flow_bytes`; applications with `category`, named from protocol and port), `unknown_ports`, `talkers` (top 15 `src`/`dst` pairs with device ids, labels, `src_country`/`dst_country` and, for public addresses, `src_owner`/`dst_owner` `{country, asn, org, name, name_pending}`), `outside` (the 20 busiest public addresses: `ip`, `bytes`, `flows`, `country`, `asn`, `org`, `name`, `name_pending`), `organisations` (`asn`, `org`, `bytes`, `flows`, `addresses`), `countries` (`code`, `bytes`, `flows`, `addresses`, public addresses only), `geo` and `owners` (the country and ASN databases: `available`, `database`, `built_ms`, `attribution`, `error`; `owners.reverse_dns`). Reverse DNS names are looked up in the background: `name_pending` means ask again shortly |
| GET | `/api/v1/traffic/owner` | `?ip=` one address: `{ip, public, country, asn, org, name, reverse_dns}`; the name is looked up now when it is not cached (public addresses, `[geo] reverse_dns`) |
| GET | `/api/v1/traffic/series` | `?minutes=60&device={id}` per-minute bytes/packets; `&source=local\|all\|{collector id}` (`all` adds up this ONO and every collector; not with `device`). Other sources: 403 for accounts limited to sites, 404 for an unknown collector |
| GET | `/api/v1/flows` | recent raw flows `?minutes=5&ip=&port=&limit=200` |
| GET | `/api/v1/exporters` | NetFlow exporters with sequence/template health |
| GET | `/api/v1/devices/{id}/availability` | `?days=7` state, uptime %, hourly check buckets |
| GET | `/api/v1/services` | service checks (`?device=` for one device): definition, `options` object, state, last result, response time, certificate expiry, uptime 24 h / 7 d; failing first |
| POST | `/api/v1/services` | admin: `{name, kind: http\|tcp\|tls\|dns, target, options?, device_id?, interval_s? (60, 30-86400), timeout_ms? (5000, 200-30000), fail_threshold? (2, 1-20), enabled?}` → `{id}`; options per kind below |
| PUT/DELETE | `/api/v1/services/{id}` | admin: replace (same body; changing kind, target or options resets the state) / delete |
| POST | `/api/v1/services/{id}/run` | admin: run now and record → `{result, check}` |
| POST | `/api/v1/services/test` | admin: run a definition without saving → `{ok, detail, rtt_ms, cert_expires_ms}` |
| GET | `/api/v1/services/{id}/history` | `?days=7` (1-90) hourly `{t, checks, ok, avg_rtt_ms}` |
| GET | `/api/v1/config-backups` | configuration backup jobs (`?device=` for one device) with last result, last change and version count; also `profiles` (name, kind, preset, label, `session` exec|shell, `enable`; never credentials or commands), `enabled`, `keep_versions` |
| POST | `/api/v1/config-backups` | admin: `{name, profile, target, device_id?, interval_hours? (24, 1-720), enabled?}` → `{id}`; the profile must exist in the config file and the target suit its kind (see docs/BACKUPS.md) |
| PUT/DELETE | `/api/v1/config-backups/{id}` | admin: replace (versions kept) / delete with all its versions |
| POST | `/api/v1/config-backups/{id}/run` | admin: fetch now → `{result: {ok, changed?, first?, version?}, job}` |
| GET | `/api/v1/config-backups/{id}/versions` | versions newest first: `{id, taken_ms, last_seen_ms, hash, size, lines, added, removed}` (no text) |
| GET | `/api/v1/config-backups/versions/{vid}` | admin: `{version, job, text}`; `?download=true` returns the text as a file; every read is audited |
| GET | `/api/v1/config-backups/versions/{vid}/diff` | admin: `?against=<older id>` (default the previous version), `?context=3` (0-50) → `{from, to, added, removed, approximate, hunks: [{old_start, old_len, new_start, new_len, lines: [[" "\|"-"\|"+", text]]}]}` |
| GET | `/api/v1/compliance` | compliance rules with `passing`/`failing` counts, `enabled_rules`, `failing_results`, `failing_backups`, and the starter `templates` |
| POST | `/api/v1/compliance/rules` | admin: `{name, kind: require\|forbid, patterns: [..], severity? (warning), description?, block?, unless?: [..], ignore_case?, scope_profile?, scope_site?, scope_tag?, scope_name?, enabled? (true)}` → `{id, check: {checked, failing, newly_failing}}`; checked at once, without events |
| PUT/DELETE | `/api/v1/compliance/rules/{id}` | admin: replace (same body; re-checked) / delete with its results |
| POST | `/api/v1/compliance/check` | admin: check every rule against every job's newest configuration → `{checked, failing, newly_failing}` |
| POST | `/api/v1/compliance/test` | admin: `{backup_id, rule: {..}}` try an unsaved rule → `{ok, total, blocks, findings: [{line, text}]}` |
| GET | `/api/v1/compliance/results` | `?rule=&backup=&device=&failing=true` → `{results: [{rule_id, rule_name, severity, backup_id, backup_name, device_id, device_name, version_id, ok, total, findings, checked_ms, since_ms}], findings_shown}`; `findings` (configuration lines) only for administrators |
| GET | `/api/v1/federation/collectors` | remote collectors `{id, name, state: ok\|late\|silent\|waiting, last_seen_ms, last_ip, version, devices, down, summary, last_event_id}` and, when this ONO reports to a central, `reporting: {central, last_ok_ms, last_error, devices_sent, events_sent}`; tokens are never listed |
| POST | `/api/v1/federation/collectors` | admin of all sites: `{name, central_url?}` → `{id, token, config}`; the token is shown only here |
| POST | `/api/v1/federation/collectors/{id}/token` | admin of all sites: a new token `{token}`; the old one stops working |
| DELETE | `/api/v1/federation/collectors/{id}` | admin of all sites: remove the collector and its devices (its events stay) |
| GET | `/api/v1/federation/devices` | `?collector=&q=` devices the collectors last reported, with `collector`, `collector_id` and `tags`; `q` also matches tags and the collector's name |
| GET | `/api/v1/federation/collectors/{id}/flows` | `?minutes=15&ip=&port=&limit=200&wait=20` search one collector's raw flow records (minutes 1-1440, limit 1-1000, wait 1-60 s) → `{collector, minutes, rows:[...]}` as `/flows`; 504 when the collector does not answer in time, 429 when 4 searches already wait for it, 502 when it reports an error; audited; refused for accounts limited to sites |
| GET | `/api/v1/federation/traffic` | `?minutes=` (default 60) this ONO's total `{local: {bytes, packets, flows}}` and each collector's `collectors: [{collector_id, collector, bytes, packets, flows}]` |
| POST | `/api/v1/federation/report` | collector token only (`Authorization: Bearer onoc_...`, never a user's): `{version, summary, devices: [{id, name, kind, ip, mac, vendor, site, status, last_seen, snmp, tags}], links: [{from, to, kind, from_port, to_port, confidence, bytes_per_s}], traffic: {series: [{t, bytes, packets, flows}], top: {minutes, talkers, conversations, ports, protocols}}, dashboard_url, events: [{id, ts, kind, severity, subject, message}]}` → `{ack, devices, events_added}`; every part but `version` optional; at most 8 MiB, 20,000 devices and links, 1,500 minutes, 1,000 events |
| GET | `/api/v1/federation/queries` | collector token only: a long poll (up to 25 s) → `{queries: [{id, minutes, ip, port, limit}]}`, the flow searches waiting for this collector |
| POST | `/api/v1/federation/queries/{id}` | collector token only: `{rows: [...]}` or `{error}` answers a search handed to this collector; 404 when it is unknown, timed out or another collector's; at most 2 MiB and 1,000 rows |
| GET | `/api/v1/events` | `?limit=&since=&kind=&device=&open=true&min=warning` → `{events, open_alerts}` |
| POST | `/api/v1/events/ack` | `{ids:[...]}`; empty list acknowledges all |
| GET | `/api/v1/events/export` | CSV of events `?since=&min=&limit=` (default 5000) |
| GET | `/api/v1/reports/summary` | `?hours=24` (1-744): inventory, new and down devices, sites, availability per monitored device, event counts and notable alerts, traffic totals and top talkers/conversations/services, remote collectors and each one's traffic (`collector_traffic: [{collector_id, collector, bytes, packets, flows}]`); `?format=html` downloads a self-contained page, `?format=text` a plain summary |
| POST | `/api/v1/reports/send` | admin: `{hours?}` send a report now to the destinations enabled in `[reports]` → `{ok, sent, errors}` |
| GET | `/api/v1/backup` | admin: download a consistent SQLite copy of the database (taken with `VACUUM INTO` while running; audited) |
| POST | `/api/v1/alerts/test` | send a test message to every configured destination; per-destination results |
| GET | `/api/v1/logs` | syslog and trap lines `?device=&ip=&max_severity=&q=&limit=` |
| GET | `/api/v1/overview` | inventory, traffic and alert counts, monitored devices that are down |
| POST | `/api/v1/discovery/run` | start a discovery pass now (`{networks?:[...]}`, IPv4 or IPv6 addresses or CIDRs inside the configured or attached networks); 202 |
| GET | `/api/v1/discovery/status` | running/idle, progress, last run |
| GET | `/api/v1/auth/status` | `{accounts, authenticated, user, role, via, sso, directory}` — no auth required; `sso` is `{label}` when single sign-on is on, else null; `directory` is true when directory (LDAP) sign-in is on |
| GET | `/api/v1/auth/negotiate` | browser: Windows sign-in (HTTP Negotiate). Without a token: 401 `WWW-Authenticate: Negotiate`; each step 401 with the next token; at the end 303 to `/#/overview` with the session cookie, or to `/?sso=<reason>` (off, windows, ntlm, nogroup, nosite, noaccount, disabled, locked). ONO on Windows only |
| GET | `/api/v1/auth/oidc/start` | browser: redirect to the identity provider (sets a 5-minute browser-binding cookie) |
| GET | `/api/v1/auth/oidc/callback` | browser: the provider returns here; on success sets the session cookie and redirects to `/#/overview`, otherwise to `/?sso=<reason>` (`nogroup`, `nosite`, `noaccount`, `disabled`, `denied`, `expired`, `browser`, `token`, `provider`, `config`) |
| POST | `/api/v1/auth/setup` | `{username, password}` first administrator; only while no account exists, from this machine or with the config token |
| POST | `/api/v1/auth/login` | `{username, password}` → session cookie (HttpOnly, SameSite=Strict); 5 failures per 5 min per IP/user → 429. With directory sign-in on, names without a local password go to the directory: 401 wrong name or password, 403 not in an allowed group or site group / disabled / no account, 503 directory unreachable; success adds `via: "directory"` |
| POST | `/api/v1/auth/ldap/test` | admin of all sites: `{username, password}` → `{ok, steps, dn, subject, groups, role, sites, verdict}` or `{ok: false, steps, kind: credentials\|directory, error}`; checks against the saved directory settings without signing in or creating an account |
| POST | `/api/v1/auth/logout` | end the session |
| GET | `/api/v1/auth/me` | current principal: `{user, role, via, id, sites}`; `sites` is null for every site, or the list the account is limited to |
| POST | `/api/v1/auth/password` | `{current, new}`; ends all of the user's sessions |
| GET/POST | `/api/v1/auth/tokens` | list (`?all=true` for admins) / create `{name}` → token shown once |
| DELETE | `/api/v1/auth/tokens/{id}` | revoke |
| GET/POST | `/api/v1/users` | admin of all sites: list (each with `sites`, `sso: true` when bound to a sign-on identity and `directory: true` when that is a directory account) / create `{username, password, role, sites?: [..]}` |
| PATCH/DELETE | `/api/v1/users/{id}` | admin of all sites: `{role, disabled, password, sites}` (`sites`: a list limits the account, `null` removes the limit) / delete (not the last admin of all sites, not yourself) |

**Site-limited accounts** (any role) get only the routes below, each narrowed to the devices at their
sites; every other route answers 403, and a device, job, check or version outside their sites
answers 404:

- `auth/me`, `auth/logout`, `auth/password`, `auth/tokens` (their own tokens only)
- `overview` (their devices; collector-wide figures are null), `devices`, `devices/{id}` (GET,
  PATCH, DELETE), `devices/{id}/availability`, `devices/{id}/wake`, `devices/{id}/scan`,
  `devices/bulk`, `devices/delete` (their devices only); a site can only be set to one of their own, never cleared
- `sites` (their sites and tags), `events`, `events/ack` (their events; `[]` acknowledges theirs),
  `logs`, `topology` (their devices and the links between them)
- `traffic/analysis` (traffic to or from their devices' addresses only) and `traffic/top` (talkers and conversations involving their devices' addresses; ports, protocols and
  exporters are empty), `traffic/series` (their devices, summed), `flows` (to or from their
  devices), `tools/ping` and `tools/traceroute` (their devices' addresses only)
- `services` (list), `services/{id}/run`, `services/{id}/history`
- `config-backups` (list), `config-backups/{id}/run`, `config-backups/{id}/versions`,
  `config-backups/versions/{vid}` and `/diff` (administrators only, as for everyone)
- `compliance` (rules, with counts over their jobs), `compliance/results`, `compliance/test`
  (administrators)
| GET | `/api/v1/audit` | admin: sign-ins, account, token, config and device changes, bulk edits, imports, backup downloads |
| POST | `/api/v1/devices/{id}/scan` | `{range: "top" \| "1-1024"}` TCP scan; records services |
| POST | `/api/v1/devices/{id}/wake` | Wake-on-LAN magic packet |
| POST | `/api/v1/tools/ping`, `/api/v1/tools/traceroute` | `{ip, count?}` |
| GET | `/metrics` | Prometheus exposition (viewer or admin) |
| GET | `/api/v1/config` | effective config with secrets redacted |
| PUT | `/api/v1/config` | replace config (same shape); written to `ono.toml`, applied on restart of affected subsystems |

## Service check options

| Kind | Target | Options |
| --- | --- | --- |
| `http` | `http://` or `https://` URL (no `user:password@`) | `expect_status` (list; default any 2xx/3xx), `keyword` (must appear in the first 1 MiB), `method` (`GET`/`HEAD`), `insecure` (accept untrusted certificates). Up to 5 redirects |
| `tcp` | `host:port`, `[v6]:port` | — |
| `tls` | `host[:port]` (443) | `warn_days` (14; one `cert_expiring` warning when inside, again after a renewal), `insecure` (report expiry of an untrusted certificate without failing) |
| `dns` | name | `server` (IP[:port]; default the system resolver), `record` (`A`/`AAAA`), `expect` (addresses, one must be answered) |

Events: `service_down` (critical, after `fail_threshold` failures in a row), `service_up` (info),
`cert_expiring` (warning). They carry the check's device, so device mutes and maintenance windows
apply. Prometheus: `ono_service_up`, `ono_service_response_milliseconds`,
`ono_certificate_expiry_seconds`.

## Topology

```json
{
  "nodes": [{"id": 12, "label": "core-sw1", "kind": "switch", "ip": "10.0.0.2",
             "vendor": "Cisco", "status": "up", "last_seen": 1700000000000}],
  "edges": [{"from": 12, "to": 40, "kind": "lldp", "from_port": "Gi1/0/1",
             "to_port": "eth0", "bytes_per_s": 123456, "confidence": "high"}]
}
```

`kind` for nodes: `router`, `switch`, `firewall`, `access_point`, `server`, `workstation`,
`printer`, `phone`, `iot`, `unknown`. Edge `kind`: `lldp`, `cdp`, `fdb` (MAC learned on a
switch port or AP radio: `medium` on an edge port with at most 2 MACs or a radio (ifType ieee80211, or an OpenWrt-style name such as `phy0-ap0` or `wlan0`); `low` on a
port with 3 to 64 MACs, no LLDP/CDP neighbour and no router, firewall or switch MAC on it, such as one leading to an unmanaged switch, drawn
on the one such port that sees the fewest hosts and only when no edge port, radio or exporter places
the device), `vm` (a virtual machine on its virtualisation host, `medium`: a switch port whose MACs are one factory MAC, the host, which is drawn on the port, and VM MACs from Proxmox, QEMU/KVM, VMware, Hyper-V, VirtualBox, Xen or Parallels; not when that one MAC is a switch, router, firewall or access point), `arp` (layer-3 adjacency: the host is in a router's or firewall's ARP table; ARP
tables of switches, access points and other devices are not drawn), `exporter` (a device placed behind
the NetFlow exporter, such as an access point running softflowd, that carried most of its traffic
to addresses outside the inventory in the traffic window; never the gateway's own export or that of any switch, router or firewall (they carry the outside traffic of every host behind them), never a
device with an LLDP/CDP link or a medium-confidence FDB link), `flow` (traffic seen only), with
`confidence` `high` (LLDP/CDP), `medium` (FDB edge port or radio, VM), `low` (FDB shared port,
ARP/exporter/flow inference).
