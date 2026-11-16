# Cisco switches

ONO reads Cisco IOS, IOS XE and NX-OS switches over SNMP and backs up their
configuration over SSH. This page lists what it reads and what to set on the
switch.

## What ONO reads

| What | Where it comes from | Shown on |
| --- | --- | --- |
| Name, description, uptime, location | SNMPv2-MIB system group | device page |
| Model, serial number | ENTITY-MIB chassis (the lowest-numbered member of a stack) | device page |
| Operating system and version (`Cisco IOS 15.2(7)E4`, `Cisco NX-OS 9.3(8)`) | sysDescr | device page |
| Ports: name, description, speed, up/down, shut down, traffic | IF-MIB | device page, map line rates |
| Port errors (in + out) and errors per minute | IF-MIB ifInErrors / ifOutErrors | device page (red while they increase) |
| Access VLAN; trunk and its native VLAN | CISCO-VLAN-MEMBERSHIP-MIB, CISCO-VTP-MIB (Q-BRIDGE PVID on other vendors) | device page |
| PoE status per port (on, off, searching, fault) | POWER-ETHERNET-MIB | device page |
| Neighbours | CDP and LLDP | map |
| MAC address table of **every VLAN** | BRIDGE-MIB per VLAN (see below) | map: hosts on their switch port |
| ARP table (layer-3 switches) | IP-MIB | map, addresses |

Ports and error counters are refreshed every `poll_minutes` (Settings >
SNMP); VLAN, trunk and PoE details at each discovery run.

PoE ports are matched to interfaces by name (`Gi2/0/5` for stack member 2,
port 5; `Gi0/5` on a switch without modules). A port ONO cannot match
unambiguously shows no PoE status. Power per port is not read yet.

## MAC tables on every VLAN

Cisco IOS answers a normal SNMP query with VLAN 1's MAC table only. ONO lists
the switch's VLANs (CISCO-VTP-MIB) and reads each one's table through that
VLAN's own view:

- **SNMP v1/v2c:** the community `community@vlan` (for example `public@20`).
  IOS accepts this for any community configured on the switch; nothing to set.
- **SNMPv3:** the context `vlan-20`. The user's group must allow the VLAN
  contexts:

  ```text
  snmp-server group ONO v3 priv context vlan- match prefix read ONO-VIEW
  snmp-server view ONO-VIEW iso included
  ```

A VLAN that does not answer is skipped; the others are still read. NX-OS and
switches that implement Q-BRIDGE list every VLAN in one table and need none
of this.

## Switch setup

Read-only SNMP is enough. On IOS / IOS XE:

```text
snmp-server community <community> RO
! or SNMPv3 (preferred):
snmp-server view ONO-VIEW iso included
snmp-server group ONO v3 priv context vlan- match prefix read ONO-VIEW
snmp-server user ono ONO v3 auth sha <auth-password> priv aes 128 <priv-password>
! CDP is on by default; LLDP helps with non-Cisco neighbours:
lldp run
```

On NX-OS:

```text
snmp-server community <community> group network-operator
! or
snmp-server user ono network-operator auth sha <auth-password> priv aes-128 <priv-password>
feature lldp
```

Then add the community (Settings > SNMP) or the SNMPv3 user (`[[snmp.v3]]`
in `ono.toml`, or the SNMP tab of the OPNsense plugin).

## Configuration backups

Use the `cisco-ios` preset for IOS and IOS XE, `cisco-nxos` for NX-OS
(Config backups page). Both run `show running-config` and ignore the lines
that change on their own (timestamps, `Current configuration : n bytes`,
`ntp clock-period`), so only real changes make a new version.

- The SSH user needs privilege 15 to run `show running-config` in one go
  (`username backup privilege 15 secret ...`). With a lower privilege, set the
  profile's `session = "shell"` and `enable = true` with the enable password.
- Old IOS releases offer only `ssh-rsa` and SHA-1 key exchange: set
  `legacy_algorithms = true` in the profile.

See [BACKUPS.md](BACKUPS.md) for profiles and jobs.

## Tested

These readers are tested against an in-process SNMP agent that answers like
IOS (including `community@vlan` and the `vlan-N` context), not yet against
real Cisco hardware.
