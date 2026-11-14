#!/bin/sh
#
# SPDX-License-Identifier: Apache-2.0
#
# Test ono-bridge-mib against a fake /sys/class/net and fake bridge/brctl
# commands: sh packaging/openwrt/test.sh [shell]. The shell defaults to sh;
# CI also runs it with "busybox sh" (BusyBox awk and sort, as on OpenWrt).
set -eu

here=$(cd "$(dirname "$0")" && pwd)
case ${1:-sh} in
"busybox sh") shell="$(command -v busybox) sh" ;;
*) shell=$(command -v "${1:-sh}") ;;
esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# br-lan: lan (ifindex 3, bridge port 1), phy0-ap0 (ifindex 7, port 2),
# phy1-ap0 (ifindex 12, port 0x3).
sys="$work/sys"
mkdir -p "$sys/br-lan/brif/lan" "$sys/br-lan/brif/phy0-ap0" "$sys/br-lan/brif/phy1-ap0" \
	"$sys/lan" "$sys/phy0-ap0" "$sys/phy1-ap0"
echo 3 >"$sys/lan/ifindex"
echo 7 >"$sys/phy0-ap0/ifindex"
echo 12 >"$sys/phy1-ap0/ifindex"
echo 0x1 >"$sys/br-lan/brif/lan/port_no"
echo 0x2 >"$sys/br-lan/brif/phy0-ap0/port_no"
echo 0x3 >"$sys/br-lan/brif/phy1-ap0/port_no"

mkdir "$work/ip-bridge" "$work/brctl"
cat >"$work/ip-bridge/bridge" <<'EOF'
#!/bin/sh
cat <<'FDB'
AA:BB:CC:00:00:01 dev phy0-ap0 master br-lan
aa:bb:cc:00:00:01 dev phy0-ap0 vlan 1 master br-lan
aa:bb:cc:00:00:02 dev phy1-ap0 master br-lan
00:11:22:33:44:55 dev lan master br-lan
02:00:00:00:00:99 dev lan master br-lan permanent
33:33:00:00:00:01 dev br-lan self permanent
FDB
EOF
cat >"$work/brctl/brctl" <<'EOF'
#!/bin/sh
printf 'port no\tmac addr\t\tis local?\tageing timer\n'
printf '  2\taa:bb:cc:00:00:01\tno\t\t   1.20\n'
printf '  3\taa:bb:cc:00:00:02\tno\t\t   0.50\n'
printf '  1\t00:11:22:33:44:55\tno\t\t  12.00\n'
printf '  1\t02:00:00:00:00:99\tyes\t\t   0.00\n'
EOF
chmod +x "$work/ip-bridge/bridge" "$work/brctl/brctl"

# A PATH with the shell's tools but neither bridge nor brctl.
tools="$work/tools"
mkdir "$tools"
for t in awk sort cat date mv sh; do
	if [ "${1:-sh}" = "busybox sh" ]; then
		ln -s "$(command -v busybox)" "$tools/$t"
	else
		ln -s "$(command -v $t)" "$tools/$t"
	fi
done

fail=0
check() { # name, fake-tool dir, requests, expected replies
	got=$(printf '%b' "$3" | ONO_SYSNET="$sys" ONO_BRIDGE_MIB_CACHE="$work/cache" \
		PATH="$2:$tools" $shell "$here/ono-bridge-mib")
	want=$(printf '%b' "$4")
	if [ "$got" = "$want" ]; then
		echo "ok - $1"
	else
		echo "FAIL - $1"
		echo "--- want"
		echo "$want"
		echo "--- got"
		echo "$got"
		fail=1
	fi
	rm -f "$work/cache"
}

B=.1.3.6.1.2.1.17
C1=170.187.204.0.0.1
C2=170.187.204.0.0.2
W=0.17.34.51.68.85

for impl in ip-bridge brctl; do
	dir="$work/$impl"
	check "$impl: ping" "$dir" 'PING\n' 'PONG'
	check "$impl: walk from the bridge root" "$dir" \
		"getnext\n$B\ngetnext\n$B.1.4.1.1.3\ngetnext\n$B.1.4.1.1.12\ngetnext\n$B.1.4.1.2.12\n" \
		"$B.1.4.1.1.3\ninteger\n3\n$B.1.4.1.1.7\ninteger\n7\n$B.1.4.1.2.3\ninteger\n3\n$B.4.3.1.1.$W\noctet\n00 11 22 33 44 55"
	check "$impl: FDB columns in OID order" "$dir" \
		"getnext\n$B.4.3.1.1.$W\ngetnext\n$B.4.3.1.1.$C1\ngetnext\n$B.4.3.1.1.$C2\ngetnext\n$B.4.3.1.2.$C2\ngetnext\n$B.4.3.1.3.$C2\n" \
		"$B.4.3.1.1.$C1\noctet\naa bb cc 00 00 01\n$B.4.3.1.1.$C2\noctet\naa bb cc 00 00 02\n$B.4.3.1.2.$W\ninteger\n3\n$B.4.3.1.3.$W\ninteger\n3\nNONE"
	check "$impl: ports of the learned MACs" "$dir" \
		"get\n$B.4.3.1.2.$C1\nget\n.1.3.6.1.2.1.17.4.3.1.2.$C2\nget\n1.3.6.1.2.1.17.4.3.1.3.$C1\n" \
		"$B.4.3.1.2.$C1\ninteger\n7\n$B.4.3.1.2.$C2\ninteger\n12\n$B.4.3.1.3.$C1\ninteger\n3"
	check "$impl: local and unknown entries" "$dir" \
		"get\n$B.4.3.1.2.2.0.0.0.0.153\nget\n$B.4.3.1.2.51.51.0.0.0.1\nset\n$B.4.3.1.2.$C1\ninteger 1\n" \
		'NONE\nNONE\nnot-writable'
done
exit $fail
