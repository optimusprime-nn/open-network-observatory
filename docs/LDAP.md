# Directory sign-in (LDAP and Active Directory)

People can sign in on ONO's normal sign-in form with their directory user name and password:

- Active Directory
- OpenLDAP
- FreeIPA / 389 Directory Server
- Samba AD
- other LDAP v3 directories

Their groups decide whether they get in, as administrators or viewers, and optionally which
sites they see. Local ONO accounts keep working alongside, as the emergency way in when the
directory is unreachable.

Status: implemented. It is tested against an in-process fake directory on loopback:

- plain, ldaps:// and StartTLS
- Active Directory and OpenLDAP layouts
- nested groups
- the sign-in API and the settings test

It has not been run against a real Active Directory or OpenLDAP server yet. Run **Test sign-in**
(below) against yours before relying on it.

## How a sign-in works

1. A local account with a password answers for its own name: `admin` signs in with ONO's
   password even when the directory has an `admin` too. Every other name goes to the directory.
2. ONO connects over TLS (ldaps://, or ldap:// upgraded with StartTLS) and checks the
   certificate.
3. ONO finds the user's entry. With a service account (`bind_dn`), it binds as that account
   and searches `user_base` with `user_filter`. Without one, it binds as the user through
   `bind_template` and then reads the user's own entry. The filter must find exactly one entry.
   No match, or more than one, is refused.
4. ONO reads the user's groups:
   - always: `group_attribute` (`memberOf`) on the entry
   - with `group_base` set: a search for groups that list the user (`member`, `uniqueMember`,
     `memberUid`)
   - with `nested_groups` (Active Directory): the groups the user is in through other groups
5. With a service account, ONO now binds as the user's entry to check the password. This comes
   after everything else is read, so the user's own rights do not matter.
6. The groups decide the role and sites (below). The first sign-in creates an ONO account,
   named after `sAMAccountName` or `uid`; later sign-ins use the same account.

An account is bound to the directory entry's stable id, never to a user name, so renaming
someone in the directory keeps their ONO account. The id is `objectGUID` in Active Directory,
`entryUUID` in OpenLDAP, `nsUniqueId` or `ipaUniqueID` in 389/FreeIPA, and otherwise the entry's
DN. A directory user called `admin` gets a new account (`admin-2`) and cannot take over the
local `admin`.

## Who gets in, as what

- `admin_groups` members are administrators. `viewer_groups` members are read-only viewers.
  Everyone else is refused, even with the right password.
- A group can be given as its name (the CN, such as `NetOps`) or as its full DN. Case and the
  spaces after commas do not matter. A name matches a group with that CN anywhere in the
  directory; use the full DN when names repeat.
- The role is set from the groups at every sign-in. A role changed in Settings → Accounts is
  set back at the next sign-in.
- A disabled ONO account cannot sign in, whatever the directory says. Locked, disabled and
  expired directory accounts are refused by the directory itself.
- Removing someone from the groups takes effect at their next sign-in, or when their ONO
  session ends (`session_hours`, 8 by default).
- Directory accounts have no ONO password. If an administrator sets one in Settings →
  Accounts, that name signs in with the ONO password from then on (step 1).

## Sites from groups

Both directory sign-in and single sign-on ([SSO.md](SSO.md)) can set an account's sites from
its groups, using these settings:

```toml
[ldap.site_groups]                     # or [oidc.site_groups]
"CN=Paris NetOps,OU=Groups,DC=corp,DC=example" = ["paris"]
"Lyon NetOps" = ["lyon", "lyon-dc"]

[ldap]
all_sites_groups = ["NetOps HQ"]       # these see every site
```

- A member of an `all_sites_groups` group sees every site.
- Otherwise the account is limited to the sites of all its site groups together.
- When either setting is used, a user in **no** site group and no all-sites group is refused.
  A missing group membership never quietly gives someone every site.
- With neither setting, sign-in leaves the account's sites alone: set them in Settings →
  Accounts.
- Sites are set at every sign-in, so a change in Settings → Accounts lasts only until then.
- For single sign-on the group names must match the token's groups exactly. For the
  directory, names or DNs match as described above.

What a site-limited account can see and do is in [SECURITY.md](SECURITY.md).

## Setting it up

The directory's address, its CA file and the service account password file can only be set
in the config file: they decide where people's passwords are sent. Everything else can also
be changed in Settings → Directory.

### Active Directory

```toml
[ldap]
enabled = true
url = "ldaps://dc1.corp.example"          # port 636; or "ldap://dc1.corp.example" with starttls = true
bind_dn = "CN=ono-svc,OU=Service Accounts,DC=corp,DC=example"
bind_password_file = "C:/ProgramData/ONO/secrets/ldap-bind.txt"
user_base = "DC=corp,DC=example"
nested_groups = true
admin_groups = ["ONO Admins"]
viewer_groups = ["ONO Viewers", "Helpdesk"]
```

- The service account needs only to read users and groups, which every domain user can do by
  default. Without a service account, set `bind_template = "{user}@corp.example"` and leave
  `bind_dn` empty.
- People can type their `sAMAccountName` (`alice`) or their user principal name
  (`alice@corp.example`). `DOMAIN\alice` is not accepted.
- Domain controllers present a certificate from your enterprise CA. A Windows machine that is a
  domain member usually trusts it already (it is in the Windows certificate store). On other machines, export the CA certificate as PEM and set
  `ca_file`.

### OpenLDAP

```toml
[ldap]
enabled = true
url = "ldap://ldap.example.org"
starttls = true
bind_template = "uid={user},ou=people,dc=example,dc=org"
user_base = "dc=example,dc=org"
group_base = "ou=groups,dc=example,dc=org"   # groupOfNames / groupOfUniqueNames / posixGroup
admin_groups = ["noc"]
viewer_groups = ["staff"]
ca_file = "/usr/local/etc/ono/ldap-ca.pem"
```

With the `memberof` overlay, `memberOf` is read too, and `group_base` can stay empty.

### Test sign-in

Settings → Directory → **Test sign-in** checks a user name and password against the saved
settings. It shows each step: connected, service account, the entry found, the groups, password
accepted. It then gives the role and sites the person would get. It does not sign anyone in or
create an account. Only administrators of all sites can use it, and each test is in the audit log.

## Settings

| Key | Default | Meaning |
| --- | --- | --- |
| `enabled` | false | Turn directory sign-in on |
| `url` | | `ldaps://host[:port]`, or `ldap://host[:port]` with `starttls`. Plain `ldap://` without StartTLS only to loopback. Config file only |
| `starttls` | false | Upgrade an `ldap://` connection before anything is sent |
| `ca_file` | | PEM file the directory's certificate must chain to; empty = this machine's trusted CAs. Config file only |
| `bind_dn`, `bind_password`, `bind_password_file` | | Service account. The file is preferred and is config file only |
| `bind_template` | | Without a service account: what to bind as, with `{user}` |
| `user_base` | | Where users are searched (required) |
| `user_filter` | `(&(objectClass=person)(\|(sAMAccountName={user})(userPrincipalName={user})(uid={user})))` | Must find exactly one entry |
| `group_attribute` | `memberOf` | Attribute of the user that lists groups; empty = none |
| `group_base` | | Also search for groups listing the user, here |
| `group_filter` | `(\|(member={dn})(uniqueMember={dn})(memberUid={user}))` | `{dn}` is the user's DN, `{user}` the typed name |
| `nested_groups` | false | Active Directory: groups through other groups (searches `group_base`, else `user_base`) |
| `admin_groups`, `viewer_groups` | | Group names or DNs; at least one is required |
| `site_groups`, `all_sites_groups` | | Sites from groups (above) |
| `create_users` | true | Create an account at the first sign-in; off = only people who signed in before |
| `session_hours` | 8 | 1-168 |
| `timeout_seconds` | 10 | For connecting and each request (2-60); a whole sign-in has at most 8 times this |

## Security notes

- **Passwords:**
  - Sent only over TLS: ldaps://, or StartTLS before anything else. Plain LDAP only to
    loopback, for testing.
  - The certificate is always checked.
  - Never logged and never stored by ONO.
- **Empty passwords** are refused before anything is sent. Directories accept an empty password
  as an "unauthenticated bind", which would otherwise let anyone in.
- **User names** may contain only letters, digits and `. _ - @`, at most 128 characters. They
  are also escaped in filters, so a name cannot change a filter or a bind DN.
- **Unknown user and wrong password** look the same to the person signing in: "wrong user name
  or password". The audit log says which it was, including Active Directory's reason code (for
  example `data 52e` wrong password, `data 775` locked).
- **When the directory is unreachable** or the service account is refused, people are told the
  directory could not be reached (HTTP 503) and can use a local account. The ONO log has the
  details.
- **Failed sign-ins** count toward the same per-address and per-name limits as local accounts.
- **Directory connections** are closed after each sign-in. Nothing is cached.

## Not yet

- Testing against a real Active Directory, OpenLDAP or FreeIPA server.
- Kerberos / Windows integrated sign-in (SPNEGO) and LDAP signing without TLS.
- Several directories, or fallback to a second server URL.
- Following referrals to other domains; search a global catalog (`ldaps://dc:3269`) for a
  forest.
- Creating ONO accounts for directory users before their first sign-in.
