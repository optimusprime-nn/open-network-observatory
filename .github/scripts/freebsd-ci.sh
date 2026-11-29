#!/bin/sh
# FreeBSD build, test and packaging, run inside the FreeBSD VM from the
# source root (see .github/workflows/freebsd.yml).
set -eu
freebsd-version -ku
uname -a
rustc --version --verbose
cargo --version
mkdir -p dist
# Keep build output out of the synced workspace (copied back to
# the runner afterwards); only dist/ is needed there.
export CARGO_TARGET_DIR=/var/tmp/ono-target

# --- Rust build and tests ------------------------------------
if cargo pkgid ono >/dev/null 2>&1; then
  cargo build --locked --release -p ono
  have_ono=1
else
  echo "::notice title=No ono package::The workspace has no 'ono' package yet (daemon not landed); building the whole workspace and skipping the ono .pkg."
  cargo build --locked --release --workspace
  have_ono=0
fi
# sshd is in the base system; the backup test must not skip.
ONO_REQUIRE_SSHD=1 cargo test --locked --workspace

# --- rc.d script and package with a stub binary --------------
# Exercises build-pkg.sh, account creation, daemon(8) supervision,
# status/stop and deinstall independently of the real daemon.
# The stub package is NOT uploaded.
stubdir=$(mktemp -d)
cat > "$stubdir/stub.c" <<'EOF'
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
static volatile sig_atomic_t done;
static void on_term(int s) { (void)s; done = 1; }
int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "check-config") == 0) { puts("stub: config ok"); return 0; }
    if (argc > 1 && strcmp(argv[1], "serve") == 0) {
        signal(SIGTERM, on_term);
        fprintf(stderr, "stub serve started as uid %d\n", (int)getuid());
        while (!done) pause();
        fprintf(stderr, "stub serve got SIGTERM\n");
        return 0;
    }
    return 2;
}
EOF
cc -O2 -o "$stubdir/ono" "$stubdir/stub.c"
sh packaging/freebsd/build-pkg.sh -b "$stubdir/ono" -v 0.0.0.stub -o "$stubdir/pkg"
# An older package numbered the account 2000, which OPNsense deletes at boot:
# installing must move it below 1000 and hand the state directory over.
pw groupadd ono -g 2000
pw useradd ono -u 2000 -g ono -d /var/db/ono -s /usr/sbin/nologin -h -
install -d -o ono -g ono -m 0750 /var/db/ono
touch /var/db/ono/ono.db && chown ono:ono /var/db/ono/ono.db
pkg add "$stubdir/pkg/ono-0.0.0.stub.pkg"
id ono
test "$(id -u ono)" -lt 1000
test "$(id -g ono)" -lt 1000
test "$(stat -f %Su:%Sg /var/db/ono/ono.db)" = "ono:ono"
ls -ld /var/db/ono /usr/local/etc/ono
ls -l /usr/local/etc/ono/
sysrc ono_enable=YES
service ono configtest
service ono start
sleep 2
service ono status
child=$(cat /var/run/ono.child.pid)
user=$(ps -o user= -p "$child" | tr -d ' ')
echo "stub child pid $child runs as '$user'"
test "$user" = "ono"
# crash recovery: kill the child, daemon(8) must restart it (-R 5)
kill -KILL "$child"
sleep 8
newchild=$(cat /var/run/ono.child.pid)
echo "restarted child pid $newchild"
test "$newchild" != "$child"
ps -o user= -p "$newchild" >/dev/null
service ono stop
if service ono status; then echo "still running after stop"; exit 1; fi
# OPNsense rebuilding its accounts deletes the group: a start must repair it.
sed -i "" "/^ono:/d" /etc/group
if pw groupshow ono >/dev/null 2>&1; then echo "group not removed"; exit 1; fi
service ono start
sleep 2
service ono status
test "$(id -gn ono)" = "ono"
test "$(id -g ono)" -lt 1000
test "$(stat -f %Sg /var/db/ono/ono.db)" = "ono"
service ono stop
grep -h 'stub serve' /var/log/messages || echo "(no syslog lines found for the stub)"
pkg delete -y ono
test -d /var/db/ono
sysrc -x ono_enable
pw userdel ono
rm -rf /var/db/ono /usr/local/etc/ono

# --- real ono package -----------------------------------------
if [ "$have_ono" = 1 ]; then
  sh packaging/freebsd/build-pkg.sh -b "$CARGO_TARGET_DIR/release/ono" -o dist
  pkg add dist/ono-*.pkg
  sysrc ono_enable=YES
  service ono configtest
  service ono start
  sleep 5
  service ono status
  fetch -qo - http://127.0.0.1:8787/api/v1/health
  echo
  service ono stop
  # HTTPS with a generated certificate (the OPNsense plugin's default): the
  # rc script creates it as root, since the daemon cannot write the config
  # directory.
  conf=/usr/local/etc/ono/ono.toml
  awk '{ print } /^\[server\]/ { print "tls = true" }' "$conf" > "$conf.new"
  mv "$conf.new" "$conf"
  service ono start
  sleep 5
  service ono status
  ls -l /usr/local/etc/ono/
  test "$(stat -f '%Su:%Sg %Lp' /usr/local/etc/ono/ono-tls-key.pem)" = "root:ono 640"
  fetch --no-verify-peer -qo - https://127.0.0.1:8787/api/v1/health
  echo
  # An upgrade stops ONO. Without configd (plain FreeBSD) post-install can
  # only say so: pkg kills daemons its scripts start.
  service ono stop
  pkg add -f dist/ono-*.pkg | tee "$stubdir/reinstall.log"
  grep -q "start it with: service ono start" "$stubdir/reinstall.log"
  pkg delete -y ono
else
  echo "Skipping ono .pkg: no ono binary."
fi

# --- OPNsense plugin package from the upstream plugins tree ---
# Builds os-ono with the official Mk/plugins.mk on plain FreeBSD.
# This checks packaging only; it does not install on OPNsense.
git clone --depth 1 https://github.com/opnsense/plugins.git "$stubdir/plugins"
cp -R opnsense/net-mgmt/ono "$stubdir/plugins/net-mgmt/ono"
rm -rf "$stubdir/plugins/net-mgmt/ono/test"
# The plugins master branch builds "-devel" packages by default;
# PLUGIN_DEVEL= produces the regular os-ono package name.
# os-ono depends on ono (one install from System > Firmware > Plugins brings
# the daemon too); plugins.mk records the dependency from the installed ono.
pkg add dist/ono-*.pkg
make -C "$stubdir/plugins/net-mgmt/ono" package PLUGIN_DEVEL=
pkg delete -y ono
cp "$stubdir"/plugins/net-mgmt/ono/work/pkg/*.pkg dist/
pkg info -d -F dist/os-ono-*.pkg | grep -q '^[[:space:]]*ono-'
for p in dist/*.pkg; do
  echo "== $p"
  pkg info -F "$p"
  pkg info -l -F "$p"
done
ls -l dist
