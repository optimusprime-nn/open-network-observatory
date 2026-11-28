# Package repository

ONO's FreeBSD packages (`ono`, the daemon, and `os-ono`, the OPNsense
plugin) are published as a signed pkg(8) repository on GitHub Pages:

    https://optimusprime-nn.github.io/open-network-observatory/

An OPNsense firewall that knows this repository lists **os-ono** under
System > Firmware > Plugins like any other plugin, installs `ono` with it
(os-ono depends on it), and updates both with the regular firmware updates.
Without it, packages installed with `pkg add` show as "orphaned" and are never
updated.

The packages and the setup page are public, even though the source
repository is private. Anyone with the URL can download them.

## Add the repository (each firewall or FreeBSD host, once)

As root:

```sh
mkdir -p /usr/local/etc/pkg/keys
fetch -o /usr/local/etc/pkg/keys/ono.pub https://optimusprime-nn.github.io/open-network-observatory/ono.pub
fetch -o /usr/local/etc/pkg/repos/ONO.conf https://optimusprime-nn.github.io/open-network-observatory/ONO.conf
pkg update -f
```

- **OPNsense:** System > Firmware > Plugins, install `os-ono`.
- **FreeBSD:** `pkg install ono`.
- **Installed by hand before:** `pkg install -f ono os-ono` once, so pkg
  records this repository as their origin.

`ONO.conf` points at `.../${ABI}`, so a FreeBSD 14 firewall (OPNsense 25.x)
gets the FreeBSD 14 build and a FreeBSD 15 one the FreeBSD 15 build. Only amd64
is published. pkg checks every catalogue against `ono.pub`; a catalogue signed
with another key is refused.

## How it is published

`.github/workflows/pkg-repo.yml`, called by the release workflow after it
publishes a tag:

1. Downloads the release's `ono-*-freebsdN.pkg` and `os-ono-*-freebsdN.pkg`
   (N = 14, 15) into `FreeBSD:N:amd64/All/`, dropping the `-freebsdN` suffix.
2. Boots a FreeBSD VM and runs `pkg repo` on each folder with the private
   key. The key reaches the VM over ssh's stdin and is removed right after.
3. Adds `ONO.conf`, `ono.pub`, the setup page and `release.txt` (the tag).
4. Deploys the result to GitHub Pages. Each release replaces the previous
   one: the repository holds only the newest packages.

To publish an existing release again (for example after changing the key):
Actions > Package repository > Run workflow, with the tag.

## One-time setup (repository owner)

1. **Signing key.** Generate an RSA key and keep a copy offline:

   ```sh
   openssl genrsa -out ono-repo.key 4096
   openssl rsa -in ono-repo.key -pubout -out opnsense/repo/ono.pub
   ```

   Store the private key as the repository secret `PKG_REPO_KEY`
   (Settings > Secrets and variables > Actions, or
   `gh secret set PKG_REPO_KEY < ono-repo.key`), commit
   `opnsense/repo/ono.pub`, and do not commit the private key.
2. **GitHub Pages.** Settings > Pages > Build and deployment > Source:
   **GitHub Actions**.
3. **Tags may deploy.** Settings > Environments > `github-pages` >
   Deployment branches and tags: add the tag rule `v*` (the release runs on
   the tag, not on main).

## Changing the key

Firewalls trust the key in their `/usr/local/etc/pkg/keys/ono.pub`. After a
key change they refuse the new catalogue until that file is replaced (the
`fetch` line for `ono.pub` above, then `pkg update -f`). Change it only if the
private key is lost or exposed.
