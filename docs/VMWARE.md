# VMware vSphere

ONO can read your ESXi hosts and their virtual machines from the vSphere
API, from a vCenter Server or straight from a standalone ESXi host
(including the free one). Discovery alone only sees MAC addresses. It can
tell that a VM is somewhere behind a host's switch port. It can't tell which
host, which port group or which physical NICs the VM uses, or what the VM is
called. With the API it knows, so:

- **VMs hang off their host and port group.** Each VM gets a line to its
  host, labelled with the port group, the host NICs behind it and the VLAN:
  `Servers (vmnic1, vmnic2) VLAN 30`. Switch port tables no longer move a VM
  onto a switch port.
- **A host is one device.** The MACs of all its NICs and VMkernel ports, and
  every address on its VMkernel ports, belong to it, so the copies discovery
  made (one per NIC or address) are folded together.
- **VMs have names**, even without DNS: the name in vSphere. A name you give
  the device in ONO still wins.
- **VMs ONO cannot scan are known.** VMs on port groups ONO can't reach
  (another VLAN, a storage or vMotion network) are listed with their MACs,
  and with their addresses when VMware Tools reports them.
- **The device page** shows a VM's host, cluster, ID, state and each NIC's
  port group, host NICs and VLAN. A host's page lists its port groups
  (standard and distributed) and its VMs.

Nothing is changed in vSphere: ONO logs in, reads properties and logs out.

## 1. Create a read-only account

**vCenter Server:** in the vSphere Client:

1. Administration > Single Sign On > Users and Groups: add a user to
   `vsphere.local` (or use a directory account), for example `ono`.
2. Inventory: select the vCenter at the top of the tree, then Permissions >
   Add.
3. Pick the user, the role **Read-only** and tick **Propagate to children**.

**Standalone ESXi host:** in the Host Client (https://the-host/ui):

1. Manage > Security & users > Users: add a user, for example `ono`.
2. Host > Actions > Permissions > Add user: pick the user and the role
   **Read-only**.

The Read-only role is enough for everything ONO reads. VM addresses come
from VMware Tools (or open-vm-tools) in the guest. A VM without Tools is
still placed on its host and port group; only its addresses are missing.

## 2. Trust the certificate

- **vCenter Server:** its certificates are signed by its own authority
  (VMCA). Download `https://your-vcenter/certs/download.zip` and use the root
  certificate inside (the `.0` file in `certs/lin`, a PEM file).
- **ESXi host:** each host has its own self-signed certificate, unless you
  replaced it. Copy `/etc/vmware/ssl/rui.crt` from the host, or save it from
  the browser.

Then:

- **OPNsense:** System > Trust > Authorities > Add, "Import an existing
  Certificate Authority", paste the PEM. Then pick it under VMware >
  Certificate authority.
- **Windows, Linux, FreeBSD:** copy the PEM file to the ONO machine and
  enter its path as the CA certificate file.

"Check the certificate" can be turned off for a quick test. Then the password
is sent to whatever answers at that address.

## 3. Tell ONO

- **OPNsense:** Services > Network Observatory > Settings > **VMware**: tick
  Read VMware vSphere, then **+** under the server list for each vCenter or
  standalone host. Enter the address (`https://vcenter.example.net`), user
  name, password and authority, then Apply.
- **Settings page** (Windows, Linux, FreeBSD): Settings > **VMware** > Add a
  vCenter or ESXi host, fill it in, tick Read VMware vSphere and Save
  settings. The same page shows:
  - when each server was last read
  - the product and version that answered
  - how many clusters, hosts and VMs it had
  - what went wrong, if anything

  **Read now** reads them straight away.
- **Config file:**

  ```toml
  [vmware]
  enabled = true
  poll_minutes = 10

  [[vmware.servers]]
  url = "https://vcenter.example.net"
  username = "ono@vsphere.local"
  password_file = "/usr/local/etc/ono/vmware-password"   # or password = "..."
  ca_file = "/usr/local/etc/ono/vcenter-root.pem"
  ```

One entry for a vCenter covers every host it manages; don't add those hosts
again. Each standalone host needs its own entry (up to 32 entries). ONO
reads them shortly after it starts and then every `poll_minutes`.

## What ONO reads

All through the SOAP API at `https://server/sdk`, one session per read:

| Call | For |
| --- | --- |
| `vimServiceVersions.xml` | the newest API version the server speaks |
| `RetrieveServiceContent`, `Login`, `Logout` | the session (always logged out, so vCenter session limits aren't used up) |
| `CreateContainerView` | a view over the whole inventory: hosts, VMs, distributed port groups, clusters |
| `RetrievePropertiesEx` | a host's name, cluster, connection state and network configuration (NICs and MACs, switches, port groups and VLANs, VMkernel ports and addresses, distributed switches); a VM's name, host, power state, template flag, virtual NICs and the addresses VMware Tools reports; a distributed port group's name and VLAN |

## Good to know

- Templates are left out. A powered-off VM that ONO has never seen is not
  added: it has never been on the network. One ONO already knows keeps its
  place and shows as stopped.
- A VM that is deleted loses its line at the next read. A VM moved by
  vMotion gets a line to its new host.
- A host that is disconnected or not responding in vCenter is listed as a
  warning on the settings page; its VMs keep their place for 6 hours before
  switch port tables may place them again. The same applies when a server
  can't be read at all (down, password refused, certificate not trusted).
- A port group with VLAN 4095 (standard) or a VLAN trunk (distributed) is
  shown as a trunk: the VMs on it tag their own traffic, so it has no
  single VLAN.
- NSX segments show their segment ID in place of a port group name.
- An entry without a user name or password is skipped, and Settings >
  VMware says which is missing. On OPNsense that page only shows what the
  firewall applied: change the entry in the plugin.
