# Single sign-on (OpenID Connect)

ONO can sign people in through an OpenID Connect provider: authentik, Keycloak,
Microsoft Entra ID, Okta, Google Workspace, Authelia and others. It uses the authorization code
flow with PKCE as a confidential client. Roles come from the provider's groups. Local accounts
keep working alongside it as the emergency way in when the provider is unreachable.

## How it behaves

- **Who gets in:** only members of the groups you list. `admin_groups` members are
  administrators, `viewer_groups` members are read-only viewers, and everyone else is refused.
  Group names must match exactly (case-sensitive). When someone is in both kinds of group, the
  administrator role wins.
- **Accounts:** the first sign-in creates an ONO account named after `preferred_username`
  (then `email`, then `name`), adding `-2`, `-3` and so on if the name is taken. Turn
  `create_users` off to allow only people who have signed in before.
- **Identity:** an account is bound to the provider's issuer plus its stable `sub`, never to a
  user name or email. A provider user called `admin` therefore gets a new account (`admin-2`)
  and cannot take over the local `admin`.
- **Roles follow the provider:** the role is set from the groups at every sign-in. A change
  applies to all of that user's open sessions straight away. If you change the role in
  Settings → Accounts, the next sign-in sets it back.
- **Sites:** `site_groups` and `all_sites_groups` can set each account's sites from its groups
  at every sign-in; when they are used, people in no site group are refused. See "Sites from
  groups" in [LDAP.md](LDAP.md).
- **Disabling:** a disabled ONO account cannot sign in even when the provider allows it, and
  disabling it ends its sessions at once. Removing someone from the provider's groups takes
  effect at their next sign-in, or when their ONO session ends (`session_hours`, 8 by
  default).
- **Password sign-in:** accounts created by sign-on have no password, so they cannot sign in
  with one unless an administrator sets a password for them.
- **Signing out:** this ends the ONO session only. The provider's own session stays open, so the
  next "Sign in with ..." may go straight through without a prompt. Back-channel and
  RP-initiated logout are not implemented.
- **Audit:** every sign-in, refusal and role change is recorded in the audit log. The ONO log
  explains each refusal, for example: wrong issuer, signature, nonce, missing group or a
  disabled account.

## Checks ONO makes

- **Discovery:** the discovery document is read from `<issuer>/.well-known/openid-configuration`.
  Its `issuer` must equal the configured issuer exactly, and the authorization, token and JWKS
  endpoints must be on the issuer's scheme, host and port.
- **Connections:** HTTPS is required (plain HTTP only to a loopback issuer, for testing). ONO
  never follows redirects, answers are size-limited, and calls time out after 10 s.
- **Certificates:** the provider's certificate must chain to a public root (Mozilla's set). A
  private CA is not supported yet.
- **ID token signature:** it must be RS256 or ES256, signed by a key from the issuer's JWKS.
  `none`, HMAC and other algorithms are refused. A token signed with an unknown key ID makes ONO
  fetch the JWKS once more, so key rotation is handled.
- **ID token claims:** `iss` must match, `aud` must contain the client ID, and `azp` (required
  when `aud` lists several clients) must be the client ID. `exp`, `iat` and `nbf` are checked
  allowing 60 s of clock difference, and `nonce` must belong to this sign-in.
- **The sign-in itself:** `state` is single-use, expires after 5 minutes and is tied to the
  browser that started it by an HttpOnly cookie, so a callback link sent to someone else does
  nothing. It is also tied to the issuer, client and redirect URL, so changing the settings
  cancels sign-ins already in progress.
- **The client secret:** it goes to the token endpoint only, using HTTP Basic. Prefer
  `client_secret_file`. Over the API, that path can only be changed in the config file: its
  contents are sent to the provider, so an editable path could be used to read other files.

## authentik

The steps follow the per-application pattern: one provider and one application for ONO, with
explicit groups.

1. **Groups:** create `ono-admins` and `ono-viewers`, or reuse existing groups such as
   `infrastructure-admins` and `infrastructure-viewers`. Do not let users change their own
   group membership.
2. **Scope mapping (optional, recommended):** under Customization → Property Mappings, create a
   *Scope Mapping* named `ono_roles` with scope name `ono_roles`. It sends only the groups ONO
   cares about:

   ```python
   names = ["ono-admins", "ono-viewers"]
   return {"groups": [g.name for g in request.user.groups.filter(name__in=names)]}
   ```

   Without it, authentik's built-in `profile` scope already includes every group name.
3. **Provider:** under Applications → Providers, create an *OAuth2/OpenID Provider*:
   - Client type: **Confidential**
   - Redirect URIs: **strict**, `https://<ono address>/api/v1/auth/oidc/callback`
   - Signing key: choose a certificate (RSA or EC). Without one, authentik signs with the
     client secret (HS256), which ONO refuses.
   - Scopes: `openid`, `profile`, `email`, and `ono_roles` if you created it.
   - Subject mode: the default (hashed user ID) or user UUID. Either is stable.
   - Token lifetimes: short is fine. ONO uses the ID token only once, at sign-in.
4. **Application:** slug e.g. `network-observatory`, linked to the provider. Bind a policy
   or group so only `ono-admins` and `ono-viewers` can use it. ONO refuses everyone else too,
   but denying at the provider gives a clearer message.
5. **Client secret:** copy it into a file only the ONO service can read:
   - Windows: `%ProgramData%\ONO\oidc.secret`
   - FreeBSD: `/usr/local/etc/ono/oidc.secret`, owned by `root:ono`, mode 0640
6. **ONO config** (`ono.toml`; the issuer is shown on the provider's page):

   ```toml
   [oidc]
   enabled = true
   issuer = "https://sso.example.com/application/o/network-observatory/"
   client_id = "…from the provider…"
   client_secret_file = 'C:\ProgramData\ONO\oidc.secret'
   redirect_url = "https://ono.example.com/api/v1/auth/oidc/callback"
   scopes = ["openid", "profile", "email", "ono_roles"]
   admin_groups = ["ono-admins"]
   viewer_groups = ["ono-viewers"]
   button_label = "Sign in with authentik"
   ```

   The other settings can be edited later in Settings → Single sign-on, and changes apply
   without a restart. The exception is the secret file path, which can only be changed in the
   config file.

`redirect_url` must be the address people open ONO at, normally the HTTPS name served by your
reverse proxy. If someone opens ONO under another name, for example its IP address, the sign-in
button first moves them to the `redirect_url` host so the browser-binding cookie is set there.
Add that name to `[server] allowed_hosts`.

## Other providers

| Provider | Issuer | Groups |
| --- | --- | --- |
| Keycloak | `https://<host>/realms/<realm>` | Add a "Group Membership" mapper (claim `groups`, full path off) to the client's dedicated scope |
| Entra ID | `https://login.microsoftonline.com/<tenant-id>/v2.0` | Enable the groups claim; Entra sends group object IDs, so list those IDs in `admin_groups`/`viewer_groups`, or use app roles with `groups_claim = "roles"` |
| Okta | `https://<org>.okta.com/oauth2/default` | Add a `groups` claim to the ID token in the authorization server |
| Authelia | `https://<auth host>` | `groups` is included with the `groups` scope; add it to `scopes` |

## Try it without a provider

A fake provider runs on loopback for development. It approves every request as one user,
with the claims you give it:

```sh
ONO_FAKE_IDP_PORT=9400 ONO_FAKE_IDP_CLAIMS='{"groups":["ono-admins"]}' \
  cargo test -p ono --bin ono fake_provider_for_manual_testing -- --ignored --nocapture
```

Point ONO at it with:

- `issuer = "http://127.0.0.1:9400/application/o/ono/"`
- `client_id = "ono-client"`
- `client_secret = "s3cret/value"`
- a loopback `redirect_url`

Never use this outside a test machine.
