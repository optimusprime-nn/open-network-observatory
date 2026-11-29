#!/bin/sh
#
# SPDX-License-Identifier: Apache-2.0
#
# Build a FreeBSD binary package ("ono-<version>.pkg") from an already built
# release binary. Must run on FreeBSD (it uses pkg-create(8)); it does not
# compile anything itself.
#
# Usage: packaging/freebsd/build-pkg.sh [-b binary] [-v version] [-o outdir]
#   -b  path to the ono binary        (default: target/release/ono)
#   -v  package version               (default: [workspace.package] version in Cargo.toml)
#   -o  output directory for the .pkg (default: target/pkg)
#
# See packaging/freebsd/README.md for the package layout.

set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "${here}/../.." && pwd)

binary="${root}/target/release/ono"
version=""
outdir="${root}/target/pkg"

while getopts "b:v:o:" opt; do
	case "$opt" in
	b) binary="$OPTARG" ;;
	v) version="$OPTARG" ;;
	o) outdir="$OPTARG" ;;
	*) echo "usage: $0 [-b binary] [-v version] [-o outdir]" >&2; exit 2 ;;
	esac
done

if [ "$(uname -s)" != "FreeBSD" ]; then
	echo "build-pkg.sh: pkg create needs FreeBSD (this is $(uname -s))" >&2
	exit 1
fi
if [ ! -x "$binary" ]; then
	echo "build-pkg.sh: binary not found or not executable: $binary" >&2
	exit 1
fi
if ! file "$binary" | grep -q 'ELF.*FreeBSD'; then
	echo "build-pkg.sh: $binary is not a FreeBSD ELF executable:" >&2
	file "$binary" >&2
	exit 1
fi

if [ -z "$version" ]; then
	# First "version = ..." after [workspace.package].
	version=$(awk '
		/^\[workspace\.package\]/ { inpkg = 1; next }
		/^\[/ { inpkg = 0 }
		inpkg && $1 == "version" { gsub(/[" ]/, "", $3); print $3; exit }
	' "${root}/Cargo.toml")
fi
case "$version" in
''|*[!0-9A-Za-z._]*) echo "build-pkg.sh: bad or missing version '$version' (use -v)" >&2; exit 1 ;;
esac

work=$(mktemp -d -t ono-pkg)
trap 'rm -rf "$work"' EXIT INT TERM
stage="${work}/stage"
meta="${work}/meta"
prefix="/usr/local"
mkdir -p "$stage" "$meta" "$outdir"

# --- staged files -----------------------------------------------------------
install -d "${stage}${prefix}/sbin" "${stage}${prefix}/etc/rc.d" \
	"${stage}${prefix}/etc/ono" "${stage}${prefix}/share/doc/ono" \
	"${stage}${prefix}/libexec/ono"
install -m 0555 "$binary" "${stage}${prefix}/sbin/ono"
strip "${stage}${prefix}/sbin/ono" 2>/dev/null || true
install -m 0555 "${here}/ono" "${stage}${prefix}/etc/rc.d/ono"
install -m 0444 "${here}/ono-account.sh" "${stage}${prefix}/libexec/ono/account.sh"
install -m 0640 "${here}/ono.toml.sample" "${stage}${prefix}/etc/ono/ono.toml.sample"
install -m 0444 "${root}/LICENSE" "${root}/NOTICE" "${stage}${prefix}/share/doc/ono/"
install -m 0444 "${here}/README.md" "${stage}${prefix}/share/doc/ono/README.FreeBSD.md"
# Licenses of the crates compiled into the binary (needs python3 and cargo).
host=$(rustc -vV | sed -n 's/^host: //p')
python3 "${root}/packaging/third_party_notices.py" --target "$host" \
	--out "${stage}${prefix}/share/doc/ono/THIRD-PARTY-NOTICES.txt"
chmod 0444 "${stage}${prefix}/share/doc/ono/THIRD-PARTY-NOTICES.txt"

# pkg-plist is the canonical file list (relative to the prefix).
plist="${work}/plist"
grep -v -e '^#' -e '^[[:space:]]*$' "${here}/pkg-plist" > "$plist"

# Every staged file must be listed and vice versa.
(cd "${stage}${prefix}" && find . -type f | sed 's|^\./||' | sort) > "${work}/staged"
sed -e 's/^@[a-z]* //' "$plist" | sort > "${work}/listed"
if ! cmp -s "${work}/staged" "${work}/listed"; then
	echo "build-pkg.sh: pkg-plist does not match staged files:" >&2
	diff -u "${work}/listed" "${work}/staged" >&2 || true
	exit 1
fi

# --- metadata ---------------------------------------------------------------
cat > "${meta}/+MANIFEST" <<EOF
name: ono
version: "${version}"
origin: net-mgmt/ono
comment: "Open Network Observatory: discovery and NetFlow v9 monitoring"
maintainer: "optimusprimeums@gmail.com"
www: "https://github.com/optimusprime-nn/open-network-observatory"
prefix: "${prefix}"
categories: [ "net-mgmt" ]
licenselogic: "single"
licenses: [ "APACHE20" ]
users: [ "ono" ]
groups: [ "ono" ]
desc: <<EOD
Open Network Observatory (ONO) is a Rust network discovery and NetFlow v9
monitoring suite: a NetFlow collector, active discovery, SNMP enrichment and a
web dashboard/API in a single "ono" binary. This package installs the binary,
an rc.d script that runs it as the unprivileged "ono" account under daemon(8),
and a sample configuration.

WWW: https://github.com/optimusprime-nn/open-network-observatory
EOD
EOF

# The account is created before extraction (so ownership changes in
# post-install cannot race it) and re-checked in post-install, which also sets
# the directory permissions. pw(8) honours PKG_ROOTDIR via -R. Both use
# ono-account.sh, which keeps the ids below 1000 (see there for why) and
# renumbers an account an older package created at 2000 or above.
{
	echo '#!/bin/sh'
	cat "${here}/ono-account.sh"
	echo 'ono_account "${PKG_ROOTDIR:-}" || exit 1'
	echo 'exit 0'
} > "${meta}/+PRE_INSTALL"

{
	echo '#!/bin/sh'
	cat "${here}/ono-account.sh"
	cat <<'EOF'
R="${PKG_ROOTDIR:-}"
ono_account "${R}" || exit 1
# State: owned by ono. Config dir: root-owned, readable by group ono only.
# Files created in it (including the OPNsense template output) inherit group
# ono and mode 0640 from the directory.
install -d -o ono -g ono -m 0750 "${R}/var/db/ono"
install -d -o root -g ono -m 0750 "${R}${PKG_PREFIX:-/usr/local}/etc/ono"
conf="${R}${PKG_PREFIX:-/usr/local}/etc/ono/ono.toml"
if [ ! -e "${conf}" ]; then
	cp -p "${conf}.sample" "${conf}"
fi
for f in ono.toml ono.toml.sample; do
	p="${R}${PKG_PREFIX:-/usr/local}/etc/ono/${f}"
	if [ -f "${p}" ]; then
		chgrp ono "${p}" && chmod g+r,o-rwx "${p}"
	fi
done
# An upgrade stops ONO (pre-deinstall of the old package). pkg kills what
# its scripts leave running, so a daemon started here would not survive:
# on OPNsense, configd starts it (outside pkg); elsewhere, say so.
if [ -z "${R}" ] || [ "${R}" = "/" ]; then
	rc="${PKG_PREFIX:-/usr/local}/etc/rc.d/ono"
	plugin=/usr/local/opnsense/scripts/OPNsense/ONO/service.sh
	if [ -x "${rc}" ] && "${rc}" enabled >/dev/null 2>&1 	    && ! "${rc}" status >/dev/null 2>&1; then
		if [ -x /usr/local/sbin/configctl ] && [ -x "${plugin}" ]; then
			echo "ono: asking configd to start the service again"
			/usr/local/sbin/configctl ono start >/dev/null 2>&1 			    || echo "ono: could not start it; use Services > Network Observatory" >&2
		else
			echo "ono: the service is enabled but stopped; start it with: service ono start"
		fi
	fi
fi
cat <<MSG

ono installed. To run it on plain FreeBSD:
    sysrc ono_enable=YES
    service ono configtest
    service ono start
The dashboard listens on http://127.0.0.1:8787 by default; NetFlow v9 on UDP 2055.
On OPNsense, install the os-ono plugin and configure it under
Services > Network Observatory instead of editing ono.toml.

MSG
exit 0
EOF
} > "${meta}/+POST_INSTALL"

cat > "${meta}/+PRE_DEINSTALL" <<'EOF'
#!/bin/sh
if [ -z "${PKG_ROOTDIR:-}" ] || [ "${PKG_ROOTDIR}" = "/" ]; then
	rc="${PKG_PREFIX:-/usr/local}/etc/rc.d/ono"
	if [ -x "${rc}" ] && "${rc}" onestatus >/dev/null 2>&1; then
		"${rc}" onestop || true
	fi
fi
# Remove ono.toml only if it is still the unmodified sample.
conf="${PKG_ROOTDIR:-}${PKG_PREFIX:-/usr/local}/etc/ono/ono.toml"
if [ -f "${conf}" ] && cmp -s "${conf}" "${conf}.sample"; then
	rm -f "${conf}"
fi
exit 0
EOF

cat > "${meta}/+POST_DEINSTALL" <<'EOF'
#!/bin/sh
cat <<MSG

ono removed. Kept on purpose (history and accounts are not deleted):
    /var/db/ono                (database)
    /usr/local/etc/ono/ono.toml (if modified)
    user and group 'ono'
Remove them manually if no longer wanted:
    rm -rf /var/db/ono && pw userdel ono

MSG
exit 0
EOF

# --- create -----------------------------------------------------------------
pkg create -v -m "$meta" -r "$stage" -p "$plist" -o "$outdir"

pkgfile="${outdir}/ono-${version}.pkg"
if [ ! -f "$pkgfile" ]; then
	echo "build-pkg.sh: expected $pkgfile was not produced" >&2
	ls -l "$outdir" >&2
	exit 1
fi
echo ">>> Built $pkgfile"
pkg info -F "$pkgfile"
echo ">>> Contents:"
pkg info -l -F "$pkgfile"
sha256 "$pkgfile"
