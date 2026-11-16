# FreeBSD package and rc.d service for `ono`

Status: the package layout and scripts here are built by CI in a FreeBSD VM
(`.github/workflows/freebsd.yml`). See `docs/OPNSENSE_FREEBSD.md` for what that
run has and has not actually exercised. The packages have been installed and run on one
OPNsense firewall (FreeBSD 15.1).

## Files

| File | Purpose |
| --- | --- |
| `ono` | rc.d script, installed as `/usr/local/etc/rc.d/ono` |
| `ono.toml.sample` | default config, installed as `/usr/local/etc/ono/ono.toml.sample`; copied to `ono.toml` at install if absent, removed at deinstall only if unmodified |
| `pkg-plist` | package file list (relative to `/usr/local`) |
| `build-pkg.sh` | stages the files above plus a release binary and runs `pkg create` |

## Layout on the target

| Path | Owner / mode | Notes |
| --- | --- | --- |
| `/usr/local/sbin/ono` | root:wheel 0555 | single binary: `ono serve`, `ono check-config` |
| `/usr/local/etc/rc.d/ono` | root:wheel 0555 | `daemon(8)` supervision |
| `/usr/local/etc/ono/` | root:ono 0750 | config; secrets, so not world-readable |
| `/usr/local/etc/ono/ono.toml` | root:ono 0640 | read-only for the daemon (see below) |
| `/var/db/ono/` | ono:ono 0750 | SQLite database `ono.db` |
| `/var/run/ono.pid` | root | `daemon(8)` supervisor pid (what `service ono status` reports) |
| `/var/run/ono.child.pid` | root | pid of the `ono` process itself |

The `ono` user and group are created by the package (`-s /usr/sbin/nologin`)
and are kept on deinstall, as is `/var/db/ono`. Their ids are below 1000
(787, or the next id free as both uid and gid): OPNsense owns every account
with an id of 2000 or more and rebuilds those from its own configuration at
boot and when its users change, which deleted the `ono` group of packages up
to 0.1.8 (`install: unknown group ono` at start). The rc.d script runs
`/usr/local/libexec/ono/account.sh` before every start, recreating or
renumbering the account and handing `/var/db/ono` and `/usr/local/etc/ono`
to it; installing the package does the same.

## Building

On FreeBSD, after `cargo build --locked --release -p ono`:

```sh
packaging/freebsd/build-pkg.sh                 # -> target/pkg/ono-<version>.pkg
packaging/freebsd/build-pkg.sh -b /path/ono -v 0.1.0 -o /tmp/out
```

The version defaults to `[workspace.package] version` in `Cargo.toml`. The
package ABI is whatever `pkg create` records for the build host (e.g.
`FreeBSD:14:amd64`); build on the same major release and architecture as the
target.

## Running (plain FreeBSD)

```sh
pkg add ./ono-0.1.0.pkg
sysrc ono_enable=YES
service ono configtest      # runs "ono check-config" as user ono
service ono start
service ono status
```

rc.conf knobs: `ono_enable`, `ono_config`, `ono_flags` (appended to `ono
serve`), `ono_runas`, `ono_dbdir`, `ono_restart_delay`, `ono_syslog_facility`,
`ono_syslog_priority`. The daemon's stderr goes to syslog with tag `ono`
(facility `daemon`, priority `notice`, so `/var/log/messages` by default).

`start` refuses to run if `ono check-config` fails. `daemon -R 5` restarts `ono`
five seconds after an unexpected exit; `service ono stop` sends SIGTERM to the
supervisor, which forwards it to `ono` and does not restart it.

### Privileges

`ono` binds UDP 2055 and TCP 8787, both above 1024, so it runs unprivileged.
Consequences to be aware of:

- ICMP echo needs a raw socket, which FreeBSD only grants to root. Per
  `docs/CONFIG.md` the daemon falls back to TCP probes; expect that on FreeBSD.
- The config file is read-only for `ono`, so saving settings from the ONO web
  UI (`PUT /api/v1/config`) will fail with a permission error. On plain FreeBSD,
  `chown ono /usr/local/etc/ono/ono.toml` if you want UI edits (plus the
  directory, if the daemon replaces the file atomically); on OPNsense keep
  it read-only, because the plugin regenerates the file from `/conf/config.xml`.
