# Configuration backups

ONO can keep the configuration of your routers, switches, firewalls and servers. It fetches each
one on a schedule (daily by default), stores a new version only when the configuration really
changed, raises a **Configuration changed** event with the number of lines added and removed, and
shows what changed between any two versions.

Status: implemented, tested against loopback stand-ins only (a fake SSH client, a local HTTP
server standing in for the OPNsense API). It has not been run against real devices yet; see
"What has been tested" below.

## How it fits together

- **Profiles** (config file only) say how to log in and what to fetch: a username, a password or
  SSH key, and a device type. They are kept out of the API on purpose: they hold credentials, key
  file paths and commands that run on your devices.
- **Backup jobs** (Backups page, or a device's panel) say which device to fetch with which profile,
  and how often. Administrators create them; viewers can see them but not the configurations.

## Profile kinds

| Kind | What it does | Target in the job |
| --- | --- | --- |
| `ssh` | Logs in with the system OpenSSH client and runs one command (from the preset, or `command`) | `host` or `host:port` (`[v6]:port`) |
| `opnsense` | Downloads `config.xml` through the OPNsense API (`/api/core/backup/download/this`) | `firewall.lan`, `10.0.0.1:8443` or `https://fw.lan` |
| `http` | GETs a URL with optional basic authentication | the URL (no `user:password@`) |
| `opnsense-local` | Reads `/conf/config.xml` on the machine ONO runs on | none |

### SSH presets

| Preset | Devices | Command | Lines ignored when comparing |
| --- | --- | --- | --- |
| `cisco-ios` | Cisco IOS / IOS-XE | `show running-config` | "Building configuration", "Current configuration :", last-change and NVRAM timestamps, `ntp clock-period` |
| `cisco-nxos` | Cisco NX-OS | `show running-config` | the `!Command:`, `!Running configuration last done at` and `!Time:` headers |
| `arista-eos` | Arista EOS | `show running-config` | the `! Command:`, `! device:` and `! Time:` headers |
| `juniper` | Junos | `show configuration \| display set \| no-more` | `## Last commit:` / `## Last changed:` |
| `mikrotik` | RouterOS | `/export` | the dated `# ... by RouterOS ...` header, `# software id =` |
| `vyos` | VyOS, EdgeOS | `show configuration commands` (op-mode wrapper) | — |
| `fortigate` | FortiGate | `show` | `#conf_file_ver=` |
| `pfsense` | pfSense | `cat /cf/conf/config.xml` | — |
| `opnsense` | OPNsense over SSH | `cat /conf/config.xml` | — |
| `linux` | anything else | set `command` (for example `cat /etc/nginx/nginx.conf`) | — |

Add your own lines to leave out with `ignore_lines`; `*` matches anything, and the whole
(trimmed) line must match. Every fetch is also normalised: line ends, trailing spaces, terminal
escape codes and blank lines at the start and end do not count as changes.

## Examples

A read-only Cisco account with a password kept in its own file:

```toml
[[backups.profiles]]
name = "cisco"
kind = "ssh"
preset = "cisco-ios"
username = "backup"
password_file = "C:/ProgramData/ONO/secrets/cisco-backup.txt"
```

On IOS, a user at privilege level 15 (or with `show running-config` allowed) is needed; on most
platforms a read-only role that can show the configuration is enough.

A MikroTik with an SSH key:

```toml
[[backups.profiles]]
name = "mikrotik"
kind = "ssh"
preset = "mikrotik"
username = "backup"
key_file = "/var/db/ono/keys/id_ed25519"
```

OPNsense through its API. In OPNsense, create a user that only has the privilege for the backup
page (System > Configuration > Backups; its exact name in the privilege list differs between
OPNsense versions), then an API key for it. The key is the username, the secret is the password.
Use ▶ on the job to check the privilege is enough:

```toml
[[backups.profiles]]
name = "opnsense"
kind = "opnsense"
username = "<API key>"
password_file = "/usr/local/etc/ono/opnsense-api-secret"
insecure = true             # only while the firewall uses its self-signed certificate
```

## SSH details

- The client is the system's OpenSSH (`ssh` on PATH, or `backups.ssh_program`). Windows 10 and later,
  Linux, FreeBSD and macOS include one. ONO runs it with `-F none`, so your own `~/.ssh/config`
  (jump hosts, aliases) is not used, and with agent, X11 and port forwarding off.
- **Host keys are trusted on first use**: the first fetch records the device's key in ONO's own
  known-hosts file (`backup_known_hosts` next to the database); a different key later makes the
  fetch fail, as it should. If a device is replaced, remove its line from that file.
- **Passwords** are never put on a command line. OpenSSH asks ONO itself for them (`SSH_ASKPASS`,
  with `SSH_ASKPASS_REQUIRE=force`, OpenSSH 8.4 or later); the password is passed in the
  environment of that one ssh process, and only password prompts are answered. Keys are tried
  first when both are set. Without a password or key, the ONO service account's own default keys
  are tried.
- Old devices that only offer `ssh-rsa` host keys or SHA-1 key exchange need
  `legacy_algorithms = true`.
- Only one command runs, without a terminal. Devices that need an interactive session (paging,
  `enable` prompts) are not supported yet; use an account that lands at the right privilege level.

## What is stored

Each version keeps the full normalised text, when it was first fetched, when it was last seen
unchanged, its size and line count, and the lines added and removed against the version before.
`keep_versions` (100) bounds how many are kept per job; the oldest go first. A configuration larger
than 8 MiB is refused.

Configurations contain password hashes, SNMP communities, VPN keys and similar secrets. They are
stored in ONO's database, so protect it like the devices themselves: only administrators can read
or download versions (each read is in the audit log), the database file is only readable by the
service, and `GET /api/v1/backup` (the database copy) includes them.

## Events and alerts

| Event | Severity | When |
| --- | --- | --- |
| `config_changed` | warning | a fetch returned a different configuration (not for the first version) |
| `backup_failed` | warning | a fetch failed after working (or never worked); once until it works again |
| `backup_recovered` | info | the first good fetch after failures |

A failed fetch is retried after an hour. These events go through the normal alert channels;
device mutes and maintenance windows apply.

## What has been tested

- Store: versioning, unchanged fetches, retention, events, size limit (unit tests).
- Normalising and each preset's ignore rules against sample output (unit tests).
- The SSH path end to end with a stand-in `ssh` program (Linux and FreeBSD CI), and that the
  installed OpenSSH clients accept every option ONO passes (Git for Windows' OpenSSH 10.3 and
  Windows' built-in OpenSSH 9.5 locally; Ubuntu's in CI) against a closed loopback port.
- The OPNsense API download against a local HTTP server: authentication header, refused
  credentials, a login page instead of a configuration, no redirects followed.
- API roles: viewers cannot read or diff versions; profiles, `ssh_program` and `known_hosts`
  cannot be changed over the API.

Not tested: real switches, routers or firewalls; the password prompt path with a real SSH server;
`opnsense-local` on an OPNsense box (the plugin runs ONO unprivileged, and `/conf/config.xml` may
not be readable by it).
