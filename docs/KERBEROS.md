# Windows sign-in (Kerberos)

People on domain-joined Windows PCs sign in to ONO with **Sign in with Windows**, without typing
a password: the browser proves who they are with Kerberos (HTTP Negotiate / SPNEGO), ONO reads
their Windows groups and gives them a role and sites from those groups, as for
[directory sign-in](LDAP.md) and [single sign-on](SSO.md). Local ONO accounts keep working
alongside, as the emergency way in.

**Needs ONO running on Windows** (it uses the Windows security support provider interface).
On Linux, FreeBSD and OPNsense, `kerberos.enabled = true` is refused when the config is checked.

## Setting it up

1. **Run ONO on a domain member**, normally as the Windows service (`ono service install`),
   which runs as LocalSystem and so as the computer's domain account.
2. **Give it a name in DNS** and use that name in the browser, e.g.
   `https://ono.corp.example:8787`. Kerberos needs a service principal name (SPN) for that name:
   - Opened by the computer's own name (`https://ono-server.corp.example:8787`): nothing to do;
     the computer account's `HOST/` SPN covers HTTP.
   - Opened by an alias (`ono.corp.example` as a CNAME or A record): register it once, as a
     domain administrator: `setspn -S HTTP/ono.corp.example CORP\ONO-SERVER$` (the computer
     account running ONO, or the service account if you run the service as one).
   - Opened by IP address: Kerberos is not possible; Windows falls back to NTLM (below).
3. **Let browsers sign in to it automatically.** Edge and Chrome on Windows do so for sites in
   the Local intranet zone, or for the names in the `AuthServerAllowlist` policy (Group Policy
   or Intune), e.g. `ono.corp.example`. Firefox needs `network.negotiate-auth.trusted-uris`.
   A browser that is not allowed shows "Windows sign-in did not complete" and offers the normal
   sign-in page.
4. **Turn it on** in Settings → Windows sign-in, or in the config file (no restart needed):

   ```toml
   [kerberos]
   enabled = true
   admin_groups = ['CORP\ONO Admins']        # or just "ONO Admins", or a SID "S-1-5-21-...-1107"
   viewer_groups = ['CORP\Domain Users']
   # site_groups = { "Branch" = ['CORP\Branch IT'] }
   # all_sites_groups = ['CORP\ONO Admins']
   # create_users = true                     # create an ONO account at the first sign-in
   # session_hours = 8
   # allow_ntlm = false                      # also accept NTLM (weaker); see below
   # button_label = "Sign in with Windows"
   ```

   Use single quotes (TOML literal strings) for names with a backslash.

5. **Use HTTPS** (`[server] tls = true`, or a reverse proxy): the session cookie that sign-in
   sets is then marked Secure.

## Groups, roles and sites

- Groups are the user's enabled groups in their Windows logon token, nested groups included,
  each as `DOMAIN\Group` and as its SID. A configured entry matches by SID (`S-1-5-...`), by
  `DOMAIN\Group`, or by the group name alone; case is ignored. SIDs are safest: they survive
  renames and are the same in every Windows language.
- Members of an admin group are administrators; otherwise members of a viewer group are viewers;
  anyone else is refused ("not in a group that may use ONO").
- Sites from groups work as for directory sign-in: `site_groups` limits a user to those sites,
  `all_sites_groups` lifts the limit, and a user in neither is refused when site groups are set.
- The ONO account is bound to the user's SID. The account name is the Windows user name
  (`alice`), or `alice@corp` when that is taken. The role (and sites) follow the groups at every
  sign-in. Disabling the ONO account locks the user out.

## NTLM

When Kerberos is not possible (ONO opened by IP address, no matching SPN, a PC outside the
domain), Windows offers NTLM instead. NTLM is weaker (no mutual authentication, open to relay
attacks), so ONO refuses it unless `allow_ntlm = true`; the user is told to open ONO by its DNS
name. ONO handles NTLM's two round trips on the same browser connection.

## What is logged

Every Windows sign-in is in the audit log: `login` with "Windows sign-in (Kerberos)" or
"(NTLM)", the role and any change of role or sites, or `login_failed` with the reason (no group,
NTLM refused, an invalid token).

## Limits

- At most 1,024 handshakes in progress at once, 60 seconds each; tokens up to 64 KiB; the first
  1,024 groups of a user are looked at.
- Repeated failures from one address are rate-limited like password sign-ins.

## Not yet

- Windows sign-in when ONO runs on Linux or FreeBSD (it would need the system Kerberos
  libraries and a keytab).
- Tested on a stand-alone Windows PC, where Windows negotiates NTLM: the server side, the
  two-step handshake over HTTP, groups by SID, roles, refusals, and a real browser signing in at
  `localhost`. Not yet tested in an Active Directory domain with real Kerberos tickets.
