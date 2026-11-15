# Importing devices from a CSV file

Devices > **Import CSV** creates or updates devices from a spreadsheet: an
address plan, an asset list, or an edited **Export CSV**. Use it to give
devices names, types, sites, tags and notes that discovery cannot work out.
Devices > **CSV template** downloads a file with the header row and two
example rows to start from.

## The file

- Plain CSV, UTF-8, comma separated, first row the column names. From Excel:
  File > Save As > **CSV UTF-8 (Comma delimited)**. From Google Sheets:
  File > Download > Comma-separated values.
- A cell holding a comma, quote or line break must be in double quotes, with
  quotes inside doubled (`"Rack 2, shelf ""B"""`). Spreadsheet programs do
  this for you.
- Column names are not case-sensitive and can be in any order. Columns ONO
  does not know are ignored, so you can keep your own columns (location,
  speed, owner) in the same sheet.
- At most 10,000 rows per file.

## Columns

Only `ip` is required. Every other column is optional, and an **empty cell
leaves that setting as it is**, so a file can fill in just the labels, or just
the tags.

| Column | Also accepted as | What it holds | Rules |
| --- | --- | --- | --- |
| `ip` | `address` | The device's IPv4 or IPv6 address | Required on every row. One address per row; a unicast host address. |
| `label` | `name` | The name ONO shows for the device | Up to 128 characters. Replaces the name from DNS, SNMP or LLDP. When both columns are present, `label` is used. |
| `kind` | | The device type | One of `router`, `firewall`, `switch`, `access_point`, `server`, `workstation`, `printer`, `phone`, `iot`, `unknown` (lower case, underscore in `access_point`). Setting it **locks** the type: discovery no longer changes it. |
| `site` | | The site the device belongs to | 1-64 printable characters. Sites group devices on the map and the Devices page, and limit what site-limited accounts see. Leave it empty if you have one site. |
| `tags` | | Free tags | Separated by spaces, `;` or `,`. Each tag 1-32 letters, digits, `-`, `_`, `.` or `:`; stored in lower case; at most 16 per device. **Replaces** the device's tags. |
| `notes` | | Free text | Up to 2,000 characters. Shown on the device page. |
| `monitored` | | Whether ONO pings the device and alerts when it goes down | `yes`, `no` (also `true`/`false`, `1`/`0`, `on`/`off`, `y`/`n`). Empty keeps the current setting (automatic by type). |
| `mac` | | The device's MAC address | `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff` or `aabb.ccdd.eeff`. Finds the device when the address is new to ONO, and lets a row for an unseen address create a device. |
| `hostname` | `fqdn` | The device's DNS name | Up to 253 characters. Shown when there is no label; lets a row for an unseen address create a device. |

## How rows are matched

Each row is matched by its address to the device that holds that address now.

- **Address known**: that device is updated, whatever its MAC or name.
- **Address not known, `mac` known**: the device with that MAC is updated and
  gets the address.
- **Address not known, row has a `mac` or `hostname`**: a new device is
  created with that address, as if you had added it by hand. Discovery fills
  in its vendor and services when it finds it.
- **Address not known, no `mac` and no `hostname`**: the row is **skipped**.
  An address plan lists every address of a subnet, most of them unused or
  reserved; those rows do not become devices that are never seen. The
  result says how many rows were skipped. To add such an address anyway,
  give it a `hostname`.

The whole file is checked before anything is written. If any row is wrong
(no address, an unknown kind, a tag with a space in it), nothing is imported
and the error names the row, counting the header as row 1.

## Example

```csv
ip,label,kind,site,tags,notes,monitored,mac,hostname
192.168.2.96,pve1,server,,hypervisor,"Proxmox host, server room",yes,,pve1.example.net
192.168.2.100,Downstairs AP,access_point,,wifi,"BPi R4, downstairs",yes,,
192.168.2.41,C200 camera (Dining Room),iot,,camera,TP-Link C200,,a4:2b:b0:12:34:56,
192.168.2.110,pve-nas IPMI,server,,ipmi,Supermicro BMC,no,,
```

If ONO has not seen 192.168.2.100 or 192.168.2.110 yet, those two rows are
skipped (no `mac`, no `hostname`); the other two create devices.

## Editing an export and importing it back

**Export CSV** writes every device matching the current search, site and tag
filters, with more columns than the import reads (`id`, `mac`, `vendor`,
`status`, `first_seen` and so on, which are ignored on import). To edit in a
spreadsheet and bring the changes back:

1. Export, edit the `label`, `kind`, `site` or `tags` cells you want to change.
2. Delete the rows you did not change, or at least clear their `kind` cells:
   a `kind` on a row locks that device's type to the exported value.
3. Import the file.

The export's `name` column is the name ONO currently shows (a label, or the
DNS or SNMP name, or the address). The import reads it only when there is no
`label` column; exports include `label`, holding only names you set, so an
exported file imported back does not turn every displayed name into a label.

## Removing devices, and undoing an import

Devices > select devices with the check boxes > **Remove**, or **Remove** at
the top of a device's panel. Removing takes the device's addresses, MACs,
links, services and interfaces with it (events, logs, checks and backups
stay, without the device). A device that is still on the network is found
again at the next discovery run (or press **Scan now**), from scratch: use
this to re-discover a device ONO got wrong.

To undo an import that created devices for unused addresses: Devices > set
the status filter to **Not discovered** (no MAC, no name, no SNMP: added by
hand or by an import and never found), check the box in the table header to
select all shown, then **Remove**.

## From a script

The same import is `POST /api/v1/devices/import` with the CSV as the body and
`Content-Type: text/csv`, using an administrator's session or API token. The
answer is `{"created": n, "updated": n, "skipped": n}`. Removing is
`POST /api/v1/devices/delete` with `{"ids": [...]}`. See [API.md](API.md).
