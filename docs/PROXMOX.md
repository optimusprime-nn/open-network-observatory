# Proxmox VE

ONO can read your Proxmox VE hosts and their virtual machines and containers
from the Proxmox API. Discovery alone only sees MAC addresses: it can tell
that a VM is somewhere behind a host's switch port, but not which host NIC or
bridge it uses, what it is called, or that a host with four NICs is one
machine. With the API it knows, so:

- **Guests hang off their host and bridge.** Each VM or container gets a line
  to its host, labelled with the bridge, the host NICs behind it and the VLAN
  tag: `vmbr0 (enp59s0) VLAN 20`. Switch port tables no longer move a guest
  onto a switch port.
- **A host is one device.** The MACs of all its NICs and every address
  configured on it belong to it, so the copies discovery made (one per NIC)
  are folded together.
- **Guests have names**, even without DNS: the VM or container name from
  Proxmox. A name you give the device in ONO still wins.
- **Guests ONO cannot scan are known.** VMs on bridges with no host address
  (another VLAN, a WAN, a storage network) are listed with their MACs, and
  their addresses when the guest agent or the container reports them.
- **The device page** shows a guest's host, Proxmox ID, state and each NIC's
  bridge, host ports and VLAN; a host's page lists its bridges and guests.

Nothing is changed on the Proxmox hosts: every request is a read (GET).

## 1. Create a read-only API token

On any node of the cluster, as root:

```sh
pveum user add ono@pve
pveum aclmod / -user ono@pve -role PVEAuditor
pveum user token add ono@pve observatory --privsep 0
```

The last command prints the token's secret once; copy it. The token ID is
`ono@pve!observatory`.

PVEAuditor is enough for hosts, bridges and guests. To also get VM addresses
from the QEMU guest agent, add the right to ask it:

```sh
# Proxmox VE 9
pveum role add ONOGuestAgent -privs VM.GuestAgent.Audit
# Proxmox VE 8
pveum role add ONOGuestAgent -privs VM.Monitor

pveum aclmod /vms -user ono@pve -role ONOGuestAgent
```

Containers report their addresses without it.

## 2. Trust the Proxmox certificate

Proxmox signs each node's certificate with its own cluster authority, so ONO
must be told to trust it (unless the nodes use a public certificate, for
example from ACME):

- **OPNsense:** System > Trust > Authorities > Add, "Import an existing
  Certificate Authority", paste the contents of `/etc/pve/pve-root-ca.pem`
  from a Proxmox node. Then pick it under Proxmox > Certificate authority.
- **Windows, Linux, FreeBSD:** copy `/etc/pve/pve-root-ca.pem` to the ONO
  machine and enter its path as the CA certificate file.

"Check the certificate" can be turned off for a quick test, but then the
token is sent to whatever answers at that address.

## 3. Tell ONO

- **OPNsense:** Services > Network Observatory > Settings > **Proxmox**: tick
  Read Proxmox VE, then **+** under the server list for each cluster or
  standalone host: API URL (`https://pve1.example.net:8006`, any node of a
  cluster), token ID and secret, the authority, then Apply. Each standalone
  host has its own token and its own authority (`/etc/pve/pve-root-ca.pem`
  on that host). The single server of plugin 0_4 and 0_5 is moved into the
  list when the new plugin is installed.
- **Settings page** (Windows, Linux, FreeBSD): Settings > **Proxmox** >
  Add a Proxmox server, fill it in, tick Read Proxmox VE and Save settings.
  The same page shows when each server was last read, how many nodes and
  guests it had, and what went wrong; **Read now** reads them straight away.
- **Config file:**

  ```toml
  [proxmox]
  enabled = true
  poll_minutes = 10

  [[proxmox.servers]]
  url = "https://pve1.example.net:8006"
  token_id = "ono@pve!observatory"
  token_secret_file = "/usr/local/etc/ono/proxmox-token"   # or token_secret = "..."
  ca_file = "/usr/local/etc/ono/pve-root-ca.pem"
  ```

One entry covers a whole cluster: any node lists all of them. Separate,
standalone hosts each need their own entry, token and authority (up to 32
entries). To check: `pvecm nodes` on a host lists every node of its cluster;
on a standalone host it reports no cluster. ONO reads them shortly after it
starts and then every `poll_minutes`.

## What ONO reads

| Request | For |
| --- | --- |
| `/cluster/status` (`/nodes` if refused) | the cluster name and its nodes |
| `/nodes/{node}/network` | bridges and their ports, the host's addresses, and its NIC MACs |
| `/nodes/{node}/qemu`, `/nodes/{node}/lxc` | the guests, their names and state (templates are left out) |
| `.../{vmid}/config` | each guest's NICs: MAC, bridge, VLAN tag (and a container's static address) |
| `.../{vmid}/agent/network-get-interfaces` | a running VM's addresses, when its guest agent is on |
| `.../lxc/{vmid}/interfaces` | a running container's addresses |

Host NIC MACs come from the `enx…` alternative names systemd gives each NIC
(the Alternative Names column of the node's System > Network page, where your
Proxmox version shows it); the API has no other MAC field. A host
whose NICs have no such names is still found by its addresses and name.

## Good to know

- A stopped guest that ONO has never seen is not added: it has never been on
  the network. One ONO already knows keeps its place and shows as stopped.
- A guest that is deleted or moved loses its line at the next read; a moved
  one gets a line to its new host. The device itself stays, with its history.
- When a server cannot be read (down, token refused, certificate not
  trusted), guests keep the place the API gave them for 6 hours before
  switch port tables may place them again.
- Nodes that are offline or refuse a request are listed as warnings on the
  settings page; the other nodes are still read.
- An entry without a token ID or secret is skipped, and the dashboard's
  Settings > Proxmox page says which is missing. On OPNsense that page only
  shows what the firewall applied: change the entry in the plugin.
