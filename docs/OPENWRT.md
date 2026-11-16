# OpenWrt access points

ONO draws an access point and its Wi-Fi clients on the map from three things
the AP can provide. Each part is optional.

| What | Gives you on the map | Needs on the AP |
|------|----------------------|-----------------|
| LLDP | A solid line from the switch port to the AP | `lldpd` |
| Bridge table (FDB) over SNMP | Each Wi-Fi client on the radio it is associated with (dashed, medium confidence), idle clients included | `snmpd` and `ono-bridge-mib` |
| NetFlow | Clients that send traffic to the internet, placed behind the AP that carries it (dotted, low confidence); traffic per client | `softflowd` |

A client the AP has on a radio stays there even when a switch also sees it on
the port towards the AP. Without the bridge table or NetFlow, clients hang off
the switch port towards the AP (dotted, low confidence), as hosts behind an
unmanaged switch do. A client placed by neither FDB nor NetFlow hangs off
the gateway. ARP tables of APs and switches are not used to place hosts
(only routers' and firewalls' are), because they list hosts from all over the
LAN.

The commands below are for the AP's shell (`ssh root@<ap>`). Nothing here
changes the AP's network or Wi-Fi settings. OpenWrt 25.12 and later install
packages with `apk` instead of `opkg`: use `apk update` for `opkg update` and
`apk add <package>` for `opkg install <package>`.

## LLDP

```sh
opkg update
opkg install lldpd
/etc/init.d/lldpd enable
/etc/init.d/lldpd start
```

The switch the AP is plugged into then lists it as an LLDP neighbour (Cisco:
`show lldp neighbors`). ONO reads the switch's LLDP table over SNMP, so the
line appears after the next discovery run. Nothing has to be set in ONO for
the AP itself.

## Bridge table over SNMP

OpenWrt's `snmpd` answers the usual system, interface and ARP tables but not
the bridge forwarding table (BRIDGE-MIB). `packaging/openwrt/ono-bridge-mib`
from this repository adds it: a small read-only BusyBox shell script that
snmpd runs, which answers from the kernel's bridge table (`bridge fdb`, or
`brctl showmacs` when `ip-bridge` is not installed).

1. Install snmpd:

   ```sh
   opkg update
   opkg install snmpd luci-app-snmpd
   ```

   `luci-app-snmpd` is optional: it adds Services > SNMP to LuCI, where the
   community and allowed source can be set instead of with the `uci set
   snmpd.public...` lines below. The script hook (`pass`) still needs the
   `uci` commands.

2. Copy the script to the AP from a machine with this repository (`-O`:
   OpenWrt's dropbear has no SFTP server):

   ```sh
   scp -O packaging/openwrt/ono-bridge-mib root@<ap>:/usr/bin/ono-bridge-mib
   ```

   Then on the AP: `chmod 755 /usr/bin/ono-bridge-mib`.

3. Set a read-only community that only ONO's address may use, and hook the
   script in (replace the community and address; 192.0.2.1 is the
   firewall ONO runs on):

   ```sh
   uci set snmpd.public.community='<community>'
   uci set snmpd.public.source='192.0.2.1'
   uci add snmpd pass
   uci set snmpd.@pass[-1].persist='1'
   uci set snmpd.@pass[-1].miboid='.1.3.6.1.2.1.17'
   uci set snmpd.@pass[-1].prog='/usr/bin/ono-bridge-mib'
   uci commit snmpd
   /etc/init.d/snmpd enable
   /etc/init.d/snmpd restart
   ```

   `grep pass /var/run/snmpd.conf` should now show
   `pass_persist .1.3.6.1.2.1.17 /usr/bin/ono-bridge-mib`. The stock config
   also has an IPv6 community (`snmpd.public6`) and a read-write `private`
   one; change or delete them if you do not use them.

4. Check it from the firewall (or any host with net-snmp, from the allowed
   address):

   ```sh
   snmpwalk -v2c -c <community> <ap> 1.3.6.1.2.1.17.4.3.1.2
   ```

   Each line is a client MAC (as six numbers) and the ifIndex of the radio or
   port it is on.

5. In ONO, add the community under SNMP settings (OPNsense: Services > Network Observatory >
   Settings > SNMP) if it is not there already. The next discovery run polls
   the AP: its interfaces, and every client on its radio interfaces
   (`phy0-ap0`, `phy1-ap0`, `wlan0`, `wlan1` and so on) linked to the radio.
   The wired uplink port, which sees the rest of the LAN, is not used to
   place hosts.

The script rebuilds its answer at most every 30 seconds and keeps it in
`/tmp/ono-bridge-mib.cache` (RAM). It only answers reads.

## NetFlow with softflowd

```sh
opkg update
opkg install softflowd
uci set softflowd.@softflowd[0].enabled='1'
uci set softflowd.@softflowd[0].interface='br-lan'
uci set softflowd.@softflowd[0].host_port='192.0.2.1:2056'
uci set softflowd.@softflowd[0].export_version='9'
uci commit softflowd
/etc/init.d/softflowd enable
/etc/init.d/softflowd restart
```

Use ONO's NetFlow listen address and port (OPNsense: Services > Network Observatory >
Settings > NetFlow; the default 127.0.0.1 only accepts the firewall's own
export, so set a LAN address or 0.0.0.0). Add the AP's address to Allowed
exporters if that list is not empty, and allow UDP to that port from the APs
in the firewall rules. The AP then appears on ONO's Exporters page.

ONO places a client behind the AP whose export carried most of the client's
traffic to addresses outside the inventory in the map's traffic window, so a
roaming client follows the AP it uses most. Traffic between two devices in the
inventory places neither of them (a wired NAS that Wi-Fi clients talk to stays
where it is), and the gateway's own export does not count.
