# Configuration compliance

Compliance rules check the configurations ONO backs up (see [BACKUPS.md](BACKUPS.md)). A rule says
what a configuration must contain or must not contain, for example:

- "must have an NTP server"
- "no Telnet on VTY lines"
- "no default SNMP communities"
- "every active interface has a description"

Each rule is checked against the **newest stored configuration** of every backup job it covers:

- when a backup stores a new version
- when a rule is added or changed
- when an administrator presses **Check now**

Status: implemented and tested against synthetic configurations (unit, store and API tests) and in
`ono demo`. It has not been run against configurations from real devices yet.

## Rules

| Field | Meaning |
| --- | --- |
| Rule | **Require**: at least one line must match. **Forbid**: no line may match |
| Lines | One or more patterns; any of them counts |
| Inside blocks | Optional. Check each block instead of the whole configuration (below) |
| Skip blocks with | Optional, with blocks. A block that has a matching line is not checked |
| Ignore case | Match regardless of upper and lower case |
| Severity | info, warning or critical: the severity of the alert |
| Only profile / site / tag / backups named | Which backup jobs the rule covers. Site and tag are those of the job's device; the name is a pattern on the job name. Empty = every job |

### Patterns

- A pattern matches a whole line, after leading and trailing spaces are removed.
- `*` matches any run of characters and `?` matches one character. Everything else is literal,
  including a `*` that appears in the configuration (for example in a masked secret).
- Examples:
  - `ntp server *` matches `ntp server 10.0.0.1`.
  - `*telnet*` matches any line that mentions telnet.
  - `snmp-server community * RW*` matches read-write communities.

### Blocks

A block is a line that matches **Inside blocks**, plus the lines after it that are indented further.
This fits Cisco IOS and NX-OS, Arista, Aruba and VyOS configurations, and Junos in curly-brace
format; the closing `}` belongs to its block. Junos in `set` format and OPNsense `config.xml` have
no blocks, so use whole-configuration rules for them.

How blocks are checked:

- **Require:** every block (except the skipped ones) needs a matching line. The finding is the block's
  first line, for example `interface GigabitEthernet0/2`.
- **Forbid:** no line inside a block may match. The findings are those lines.
- **No matching blocks:** a rule whose block pattern matches nothing passes, because there is
  nothing to check. The rule editor's **Test** says so when it happens.

Example: every Ethernet interface that is not shut down needs a description.

| Field | Value |
| --- | --- |
| Rule | Require |
| Lines | `description *` |
| Inside blocks | `interface *Ethernet*` |
| Skip blocks with | `shutdown` |

## Templates

**Add rule** offers starter rules. Each fills in the form, and you can change any field before
saving:

- **Cisco IOS:**
  - No Telnet on VTY lines
  - SSH version 2 only
  - Password encryption on
  - No read-write SNMP communities
  - Login banner set
  - No plain HTTP management
- **Cisco IOS, NX-OS and Arista:**
  - NTP server configured
  - Remote syslog configured
  - Active interfaces have a description
- **Cisco, Arista and Aruba:** no default SNMP communities.
- **Junos (`set` format):** no Telnet service; NTP server configured.
- **OPNsense:** SSH root login disabled.

The templates are written from vendor documentation. Use **Test** against one of your own backups
before relying on one.

## Results, alerts and where they show

- **Results.** There is one result per rule and backup job:
  - It records pass or fail, and when that state began.
  - It keeps up to 20 offending lines with their line numbers, and counts the rest.
- **Alerts.** A job that starts breaking a rule raises **Compliance rule broken** (`compliance_failed`)
  at the rule's severity. A job that is fixed raises **Compliance rule met** (`compliance_passed`, info).
  - Only a check of a **new configuration** raises these.
  - Adding or editing a rule, or **Check now**, updates the results quietly, so a new rule does not
    flood your alert channels with problems that already existed.
- **Alert text.** Alert messages give the rule and the number of offending lines, never the lines
  themselves.
- **Where results show:**
  - the Compliance page (rules with pass and fail counts; **Results** lists every job)
  - each device's panel
  - an overview tile
  - the summary report
  - the `ono_compliance_failing{rule,id,severity}` Prometheus metric.

## Who sees what

- Everyone can see the rules and whether each job passes.
- The offending lines are configuration text, which can contain secrets such as SNMP communities and
  password hashes. Only administrators see them, and only administrators can use **Test**.
- Creating, changing, deleting and checking rules needs an administrator, and each action is in the
  audit log.

## Limits

- At most 200 rules.
- Each rule has at most 20 patterns and 20 skip patterns, each at most 300 characters.
- Up to 20 offending lines are kept per result.
- Checks run on the ONO machine and read each configuration once per check. Rules are evaluated
  without holding the database, and the results are written in one transaction.
