//! `ono.toml`: every key optional, defaults documented in docs/CONFIG.md.

use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub server: Server,
    pub storage: Storage,
    pub netflow: Netflow,
    pub discovery: Discovery,
    pub snmp: Snmp,
    pub proxmox: Proxmox,
    pub vmware: Vmware,
    pub geo: Geo,
    pub monitor: Monitor,
    pub alerts: Alerts,
    pub syslog: Syslog,
    pub traps: Traps,
    pub reports: Reports,
    pub oidc: Oidc,
    pub ldap: Ldap,
    pub kerberos: Kerberos,
    pub backups: Backups,
    pub federation: Federation,
}

/// Federation, remote side: report this ONO's devices and events to a
/// central ONO. (A central needs no settings: collectors are registered in
/// its dashboard.) Config file only: these decide where data is sent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Federation {
    /// The central ONO, e.g. "https://ono.example:8443". Empty = off.
    pub central_url: String,
    /// The collector token the central issued (or `token_file`).
    pub token: String,
    pub token_file: String,
    /// Seconds between reports (15-3600).
    pub interval_seconds: u64,
    /// PEM file with the certificate (or its CA) that the central's HTTPS
    /// must chain to, for a self-signed central. Empty = public CAs.
    pub ca_file: String,
    /// Central side: minutes without a report before a collector counts
    /// as silent and an alert is raised (2-1440).
    pub silent_after_minutes: u64,
    /// Remote side: this ONO's dashboard address, shown on the central as a
    /// link (e.g. "https://ono.branch.example:8787"). Empty = none.
    pub dashboard_url: String,
    /// Remote side: answer flow searches from the central (raw flow records
    /// stay here; the central asks when someone searches).
    pub answer_flow_searches: bool,
}

impl Default for Federation {
    fn default() -> Self {
        Self {
            central_url: String::new(),
            token: String::new(),
            token_file: String::new(),
            interval_seconds: 60,
            ca_file: String::new(),
            silent_after_minutes: 5,
            dashboard_url: String::new(),
            answer_flow_searches: true,
        }
    }
}

impl Federation {
    pub fn enabled(&self) -> bool {
        !self.central_url.trim().is_empty()
    }

    pub fn token(&self) -> Result<String, String> {
        if self.token_file.is_empty() {
            Ok(self.token.clone())
        } else {
            read_secret_file(&self.token_file)
        }
    }

    fn validate(&self, errors: &mut Vec<String>) {
        if !(15..=3600).contains(&self.interval_seconds) {
            errors.push("federation.interval_seconds: 15-3600".into());
        }
        if !(2..=1440).contains(&self.silent_after_minutes) {
            errors.push("federation.silent_after_minutes: 2-1440".into());
        }
        if !self.dashboard_url.trim().is_empty()
            && let Err(e) = crate::federation::check_dashboard_url(&self.dashboard_url)
        {
            errors.push(format!("federation.dashboard_url: {e}"));
        }
        for (key, path) in [
            ("federation.token_file", &self.token_file),
            ("federation.ca_file", &self.ca_file),
        ] {
            if path.starts_with("\\\\") || path.starts_with("//") {
                errors.push(format!("{key}: network (UNC) paths are not allowed"));
            }
        }
        if !self.enabled() {
            return;
        }
        if let Err(e) = crate::federation::check_central_url(&self.central_url) {
            errors.push(format!("federation.central_url: {e}"));
        }
        if self.token.is_empty() == self.token_file.is_empty() {
            errors.push("federation: set token or token_file (one of them)".into());
        }
    }
}

/// Single sign-on with an OpenID Connect provider (authentik, Keycloak,
/// Entra ID, ...). Local accounts keep working as the emergency path.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Oidc {
    pub enabled: bool,
    /// Exact issuer, e.g. "https://sso.example/application/o/ono/".
    pub issuer: String,
    pub client_id: String,
    /// File holding the client secret (preferred over `client_secret`).
    pub client_secret_file: String,
    pub client_secret: String,
    /// This server's callback as registered with the provider:
    /// "https://<ono host>/api/v1/auth/oidc/callback".
    pub redirect_url: String,
    pub scopes: Vec<String>,
    /// ID token claim listing the user's groups.
    pub groups_claim: String,
    /// Members of any of these groups sign in as administrators.
    pub admin_groups: Vec<String>,
    /// Members of any of these (and no admin group) sign in as viewers.
    /// Users in none of the groups are refused.
    pub viewer_groups: Vec<String>,
    /// Group -> sites: members are limited to those sites (see
    /// docs/LDAP.md, "Sites from groups"). Empty with `all_sites_groups`
    /// empty = sites are not set from groups.
    pub site_groups: BTreeMap<String, Vec<String>>,
    /// Members see every site, whatever their site groups.
    pub all_sites_groups: Vec<String>,
    /// Create an account on a user's first sign-in.
    pub create_users: bool,
    /// Sign-on session length.
    pub session_hours: u64,
    /// Text of the sign-in button.
    pub button_label: String,
}

impl Default for Oidc {
    fn default() -> Self {
        Self {
            enabled: false,
            issuer: String::new(),
            client_id: String::new(),
            client_secret_file: String::new(),
            client_secret: String::new(),
            redirect_url: String::new(),
            scopes: vec!["openid".into(), "profile".into(), "email".into()],
            groups_claim: "groups".into(),
            admin_groups: Vec::new(),
            viewer_groups: Vec::new(),
            site_groups: BTreeMap::new(),
            all_sites_groups: Vec::new(),
            create_users: true,
            session_hours: 8,
            button_label: "Sign in with single sign-on".into(),
        }
    }
}

impl Oidc {
    /// The client secret, from the file when one is set (at most 4 KiB,
    /// surrounding whitespace removed).
    pub fn client_secret(&self) -> Result<String, String> {
        if self.client_secret_file.is_empty() {
            if self.client_secret.is_empty() {
                return Err("set client_secret_file or client_secret".into());
            }
            return Ok(self.client_secret.clone());
        }
        read_secret_file(&self.client_secret_file)
    }

    pub fn session_ms(&self) -> i64 {
        (self.session_hours.clamp(1, 168) * 3_600_000) as i64
    }

    fn validate(&self, errors: &mut Vec<String>) {
        if !self.enabled {
            return;
        }
        let mut e = |m: String| errors.push(format!("oidc.{m}"));
        match crate::oidc::check_url(&self.issuer) {
            Err(x) => e(format!("issuer: {x}")),
            Ok(_) if self.issuer.contains(['?', '#']) => {
                e("issuer: must not contain a query or fragment".into())
            }
            Ok(_) => {}
        }
        if self.client_id.is_empty() || self.client_id.len() > 255 {
            e("client_id: required".into());
        }
        if self.client_secret_file.is_empty() && self.client_secret.is_empty() {
            e("client_secret_file: required (or client_secret)".into());
        }
        match crate::oidc::check_url(&self.redirect_url) {
            Err(x) => e(format!("redirect_url: {x}")),
            Ok(_) if !self.redirect_url.ends_with(crate::oidc::CALLBACK_PATH) => e(format!(
                "redirect_url: must end with {}",
                crate::oidc::CALLBACK_PATH
            )),
            Ok(_) => {}
        }
        if !self.scopes.iter().any(|s| s == "openid") {
            e("scopes: must include openid".into());
        }
        if self.scopes.iter().any(|s| {
            s.is_empty()
                || !s
                    .chars()
                    .all(|c| c.is_ascii_graphic() && c != '"' && c != '\\')
        }) {
            e("scopes: one word each".into());
        }
        if self.groups_claim.is_empty() {
            e("groups_claim: required".into());
        }
        if self.admin_groups.is_empty() && self.viewer_groups.is_empty() {
            e("admin_groups / viewer_groups: name at least one group; users in no listed group are refused".into());
        }
        if !(1..=168).contains(&self.session_hours) {
            e("session_hours: 1..=168".into());
        }
        if self.button_label.chars().count() > 60 {
            e("button_label: at most 60 characters".into());
        }
        check_site_groups(&self.site_groups, &mut e);
    }
}

/// Shared checks for `site_groups`: at most 200 groups, each naming 1-100
/// valid site names.
fn check_site_groups(map: &BTreeMap<String, Vec<String>>, e: &mut impl FnMut(String)) {
    if map.len() > 200 {
        e("site_groups: at most 200 groups".into());
    }
    for (group, sites) in map {
        if group.trim().is_empty() || group.len() > 1024 {
            e("site_groups: group names must be 1-1024 characters".into());
        }
        if sites.is_empty() || sites.len() > 100 {
            e(format!("site_groups.{group}: name 1-100 sites"));
        }
        for site in sites {
            if let Err(x) = ono_store::check_site(site) {
                e(format!("site_groups.{group}: {site}: {x}"));
            }
        }
    }
}

/// Sign-in with a directory account (Active Directory, OpenLDAP, FreeIPA,
/// Samba, ...) on the normal sign-in form. Local accounts keep working as the
/// emergency path. `url`, `ca_file` and `bind_password_file` are config file
/// only: they decide where passwords are sent.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Ldap {
    pub enabled: bool,
    /// "ldaps://dc1.corp.example" (port 636) or "ldap://dc1.corp.example"
    /// with `starttls`. Plain ldap:// without StartTLS only to loopback.
    pub url: String,
    /// Upgrade an ldap:// connection with StartTLS.
    pub starttls: bool,
    /// PEM file with the CA (or certificate) the directory's certificate
    /// must chain to. Empty = the operating system's trusted CAs.
    pub ca_file: String,
    /// Service account used to find users, e.g.
    /// "CN=ono-svc,OU=Service,DC=corp,DC=example". Empty = bind as the user
    /// with `bind_template` instead.
    pub bind_dn: String,
    pub bind_password: String,
    /// File holding the service account password (preferred).
    pub bind_password_file: String,
    /// Without a service account: the name to bind as, with {user} for the
    /// typed user name, e.g. "{user}@corp.example" (Active Directory) or
    /// "uid={user},ou=people,dc=example,dc=org".
    pub bind_template: String,
    /// Where users are searched, e.g. "DC=corp,DC=example".
    pub user_base: String,
    /// Filter that finds exactly one user; {user} is the typed name.
    pub user_filter: String,
    /// Attribute of the user entry that lists its groups.
    pub group_attribute: String,
    /// Also search for groups that list the user, under this base.
    /// Empty = only `group_attribute`.
    pub group_base: String,
    /// Filter for that search; {dn} is the user's DN, {user} the typed name.
    pub group_filter: String,
    /// Active Directory: include groups the user is in through other
    /// groups (searches `group_base`, or `user_base` when it is empty).
    pub nested_groups: bool,
    /// Groups, as full DNs or just their name (the CN), compared without
    /// regard to case. Members of any admin group are administrators.
    pub admin_groups: Vec<String>,
    /// Members of any of these (and no admin group) are viewers. Users in
    /// none of the groups are refused.
    pub viewer_groups: Vec<String>,
    pub site_groups: BTreeMap<String, Vec<String>>,
    pub all_sites_groups: Vec<String>,
    /// Create an account on a user's first sign-in.
    pub create_users: bool,
    pub session_hours: u64,
    /// Seconds for connecting and for each directory request (2-60).
    pub timeout_seconds: u64,
}

impl Default for Ldap {
    fn default() -> Self {
        Self {
            enabled: false,
            url: String::new(),
            starttls: false,
            ca_file: String::new(),
            bind_dn: String::new(),
            bind_password: String::new(),
            bind_password_file: String::new(),
            bind_template: String::new(),
            user_base: String::new(),
            user_filter: crate::ldap::DEFAULT_USER_FILTER.into(),
            group_attribute: "memberOf".into(),
            group_base: String::new(),
            group_filter: crate::ldap::DEFAULT_GROUP_FILTER.into(),
            nested_groups: false,
            admin_groups: Vec::new(),
            viewer_groups: Vec::new(),
            site_groups: BTreeMap::new(),
            all_sites_groups: Vec::new(),
            create_users: true,
            session_hours: 8,
            timeout_seconds: 10,
        }
    }
}

impl Ldap {
    /// The service account password, from the file when one is set.
    pub fn bind_password(&self) -> Result<String, String> {
        if self.bind_password_file.is_empty() {
            Ok(self.bind_password.clone())
        } else {
            read_secret_file(&self.bind_password_file)
        }
    }

    pub fn session_ms(&self) -> i64 {
        (self.session_hours.clamp(1, 168) * 3_600_000) as i64
    }

    fn validate(&self, errors: &mut Vec<String>) {
        if !self.enabled {
            return;
        }
        let mut e = |m: String| errors.push(format!("ldap.{m}"));
        if let Err(x) = crate::ldap::check_url(&self.url, self.starttls) {
            e(format!("url: {x}"));
        }
        let dn_ok = |v: &str| v.len() <= 1024 && !v.contains(['\0', '\n', '\r']);
        if self.bind_dn.is_empty() {
            if !self.bind_template.contains("{user}") {
                e("bind_template: needs {user}, or set bind_dn for a service account".into());
            }
            if !self.bind_password.is_empty() || !self.bind_password_file.is_empty() {
                e("bind_password: set only with bind_dn".into());
            }
        } else if self.bind_password.is_empty() && self.bind_password_file.is_empty() {
            e("bind_password_file: required with bind_dn (or bind_password)".into());
        }
        for (k, v) in [
            ("bind_dn", &self.bind_dn),
            ("bind_template", &self.bind_template),
            ("user_base", &self.user_base),
            ("group_base", &self.group_base),
        ] {
            if !dn_ok(v) {
                e(format!("{k}: at most 1024 characters on one line"));
            }
        }
        if self.user_base.trim().is_empty() {
            e("user_base: required, e.g. DC=corp,DC=example".into());
        }
        if let Err(x) = crate::ldap::check_filter(&self.user_filter, &["user"]) {
            e(format!("user_filter: {x}"));
        }
        if !self.group_base.is_empty()
            && let Err(x) = crate::ldap::check_filter(&self.group_filter, &["user", "dn"])
        {
            e(format!("group_filter: {x}"));
        }
        if !self.group_attribute.is_empty()
            && !self
                .group_attribute
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        {
            e("group_attribute: an attribute name".into());
        }
        if self.admin_groups.is_empty() && self.viewer_groups.is_empty() {
            e("admin_groups / viewer_groups: name at least one group; users in no listed group are refused".into());
        }
        if !(1..=168).contains(&self.session_hours) {
            e("session_hours: 1..=168".into());
        }
        if !(2..=60).contains(&self.timeout_seconds) {
            e("timeout_seconds: 2..=60".into());
        }
        check_site_groups(&self.site_groups, &mut e);
    }
}

/// Windows integrated sign-in (Kerberos through HTTP Negotiate): browsers
/// on domain-joined PCs sign in without a password. Needs ONO running on
/// Windows; see docs/KERBEROS.md.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Kerberos {
    pub enabled: bool,
    /// Text of the sign-in page's button.
    pub button_label: String,
    /// Windows groups, as "DOMAIN\Group", just the group name or a SID
    /// ("S-1-5-21-..."), compared without regard to case. Members of any
    /// admin group are administrators.
    pub admin_groups: Vec<String>,
    /// Members of any of these (and no admin group) are viewers. Users in
    /// none of the groups are refused.
    pub viewer_groups: Vec<String>,
    pub site_groups: BTreeMap<String, Vec<String>>,
    pub all_sites_groups: Vec<String>,
    /// Create an account on a user's first sign-in.
    pub create_users: bool,
    pub session_hours: u64,
    /// Also accept NTLM when Kerberos is not possible (the browser reached
    /// ONO by IP address, or no service principal name matches). Weaker
    /// than Kerberos; off by default.
    pub allow_ntlm: bool,
}

impl Default for Kerberos {
    fn default() -> Self {
        Self {
            enabled: false,
            button_label: "Sign in with Windows".into(),
            admin_groups: Vec::new(),
            viewer_groups: Vec::new(),
            site_groups: BTreeMap::new(),
            all_sites_groups: Vec::new(),
            create_users: true,
            session_hours: 8,
            allow_ntlm: false,
        }
    }
}

impl Kerberos {
    pub fn session_ms(&self) -> i64 {
        (self.session_hours.clamp(1, 168) * 3_600_000) as i64
    }

    fn validate(&self, errors: &mut Vec<String>) {
        if !self.enabled {
            return;
        }
        let mut e = |m: String| errors.push(format!("kerberos.{m}"));
        if !crate::negotiate::available() {
            e("enabled: Windows sign-in needs ONO running on Windows".into());
        }
        if self.admin_groups.is_empty() && self.viewer_groups.is_empty() {
            e("admin_groups / viewer_groups: name at least one group; users in no listed group are refused".into());
        }
        if !(1..=168).contains(&self.session_hours) {
            e("session_hours: 1..=168".into());
        }
        let label = self.button_label.trim();
        if label.is_empty() || label.chars().count() > 60 {
            e("button_label: 1 to 60 characters".into());
        }
        check_site_groups(&self.site_groups, &mut e);
    }
}
/// Configuration backups. Profiles hold credentials and are edited in the
/// config file only; backup jobs (in the database) name a profile.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Backups {
    /// Fetch due backups (jobs can still be run by hand when off).
    pub enabled: bool,
    /// Versions kept per job (1-10000); unchanged fetches add none.
    pub keep_versions: usize,
    /// OpenSSH client used for `ssh` profiles.
    pub ssh_program: String,
    /// Host keys of backed-up devices (trust on first use); empty = next to
    /// the database as `backup_known_hosts`.
    pub known_hosts: String,
    pub profiles: Vec<BackupProfile>,
}

impl Default for Backups {
    fn default() -> Self {
        Self {
            enabled: true,
            keep_versions: 100,
            ssh_program: "ssh".into(),
            known_hosts: String::new(),
            profiles: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default, deny_unknown_fields)]
pub struct BackupProfile {
    /// What jobs refer to.
    pub name: String,
    /// `ssh`, `opnsense` (HTTPS API), `http` (GET a URL) or `opnsense-local`
    /// (this machine's /conf/config.xml).
    pub kind: String,
    /// ssh: device type for the default command and volatile lines (see
    /// docs/BACKUPS.md); empty = `command` must be set.
    pub preset: String,
    /// ssh: command run on the device, instead of the preset's.
    pub command: String,
    /// ssh login, opnsense API key, or http basic-auth user.
    pub username: String,
    /// ssh password, opnsense API secret, or http basic-auth password.
    pub password: String,
    /// Read the password from this file instead.
    pub password_file: String,
    /// ssh private key (no passphrase); used before the password.
    pub key_file: String,
    /// ssh port when the job's target has none; 0 = 22.
    pub port: u16,
    /// ssh: also offer ssh-rsa and SHA-1 key exchange for old devices.
    pub legacy_algorithms: bool,
    /// opnsense/http: accept an untrusted HTTPS certificate.
    pub insecure: bool,
    /// Lines to leave out before comparing (`*` matches anything), on top
    /// of the preset's.
    pub ignore_lines: Vec<String>,
    /// Per fetch; 0 = 60.
    pub timeout_seconds: u64,
    /// ssh: `exec` (run one command), `shell` (an interactive session with
    /// a terminal, for devices that page output or need `enable`), or
    /// empty for the preset's choice.
    pub session: String,
    /// ssh shell: run `enable` when the prompt ends with `>`.
    pub enable: bool,
    /// ssh shell: the enable password (empty = none is asked).
    pub enable_password: String,
    /// Read the enable password from this file instead.
    pub enable_password_file: String,
    /// ssh shell: commands run before the main one, instead of the preset's
    /// (they turn paging off).
    pub setup_commands: Vec<String>,
    /// ssh shell: the device's prompt (`*` matches anything); empty = found
    /// from the first prompt the device shows.
    pub prompt: String,
}

impl Backups {
    fn validate(&self, errors: &mut Vec<String>) {
        if !(1..=10_000).contains(&self.keep_versions) {
            errors.push("backups.keep_versions: 1-10000".into());
        }
        if self.ssh_program.trim().is_empty() {
            errors.push("backups.ssh_program: must not be empty".into());
        }
        for (key, path) in [
            ("backups.ssh_program", &self.ssh_program),
            ("backups.known_hosts", &self.known_hosts),
        ] {
            if path.starts_with("\\\\") || path.starts_with("//") {
                errors.push(format!("{key}: network (UNC) paths are not allowed"));
            }
        }
        let mut names = std::collections::HashSet::new();
        for p in &self.profiles {
            let e = |m: &str| format!("backups.profiles \"{}\": {m}", p.name);
            if p.name.is_empty() || p.name.len() > 100 {
                errors.push("backups.profiles.name: 1-100 characters".into());
            }
            if !names.insert(p.name.as_str()) {
                errors.push(e("duplicate name"));
            }
            if !BACKUP_KINDS.contains(&p.kind.as_str()) {
                errors.push(e("kind must be ssh, opnsense, http or opnsense-local"));
            }
            if p.kind == "ssh" {
                if p.username.is_empty() {
                    errors.push(e("username is required for ssh"));
                }
                if p.command.is_empty() && p.preset.is_empty() {
                    errors.push(e("set preset or command"));
                }
                if !p.preset.is_empty()
                    && !crate::backups::PRESETS.iter().any(|x| x.name == p.preset)
                {
                    errors.push(e(&format!("unknown preset {}", p.preset)));
                }
                if p.username.starts_with('-') || p.username.contains(char::is_whitespace) {
                    errors.push(e("username must not start with - or contain spaces"));
                }
            }
            if p.kind == "opnsense"
                && (p.username.is_empty() || (p.password.is_empty() && p.password_file.is_empty()))
            {
                errors.push(e(
                    "opnsense needs the API key as username and the secret as password",
                ));
            }
            if !p.password.is_empty() && !p.password_file.is_empty() {
                errors.push(e("set password or password_file, not both"));
            }
            for path in [&p.password_file, &p.key_file] {
                if path.starts_with("\\\\") || path.starts_with("//") {
                    errors.push(e("network (UNC) paths are not allowed"));
                }
            }
            if p.timeout_seconds > 3600 {
                errors.push(e("timeout_seconds: at most 3600"));
            }
            if p.ignore_lines.len() > 100 {
                errors.push(e("at most 100 ignore_lines"));
            }
            if !["", "exec", "shell"].contains(&p.session.as_str()) {
                errors.push(e("session must be exec or shell"));
            }
            let interactive = p.kind == "ssh" && p.shell();
            if !interactive
                && (p.enable
                    || !p.enable_password.is_empty()
                    || !p.enable_password_file.is_empty()
                    || !p.setup_commands.is_empty()
                    || !p.prompt.is_empty())
            {
                errors.push(e(
                    "enable, setup_commands and prompt need kind = \"ssh\" and session = \"shell\"",
                ));
            }
            if (!p.enable_password.is_empty() || !p.enable_password_file.is_empty()) && !p.enable {
                errors.push(e("enable_password is set but enable is false"));
            }
            if !p.enable_password.is_empty() && !p.enable_password_file.is_empty() {
                errors.push(e("set enable_password or enable_password_file, not both"));
            }
            if p.enable_password_file.starts_with("\\\\")
                || p.enable_password_file.starts_with("//")
            {
                errors.push(e("network (UNC) paths are not allowed"));
            }
            if p.setup_commands.len() > 20 {
                errors.push(e("at most 20 setup_commands"));
            }
            if p.setup_commands
                .iter()
                .chain([&p.command, &p.prompt])
                .any(|c| c.contains(['\r', '\n']) || c.len() > 500)
            {
                errors.push(e(
                    "commands and prompt: one line each, at most 500 characters",
                ));
            }
        }
    }

    pub fn profile(&self, name: &str) -> Option<&BackupProfile> {
        self.profiles.iter().find(|p| p.name == name)
    }
}

pub const BACKUP_KINDS: [&str; 4] = ["ssh", "opnsense", "http", "opnsense-local"];

impl BackupProfile {
    pub fn secret(&self) -> Result<String, String> {
        if self.password_file.is_empty() {
            return Ok(self.password.clone());
        }
        read_secret_file(&self.password_file)
    }

    pub fn enable_secret(&self) -> Result<String, String> {
        if self.enable_password_file.is_empty() {
            return Ok(self.enable_password.clone());
        }
        read_secret_file(&self.enable_password_file)
    }

    /// An ssh profile that uses an interactive session.
    pub fn shell(&self) -> bool {
        match self.session.as_str() {
            "shell" => true,
            "exec" => false,
            _ => crate::backups::preset(&self.preset).is_some_and(|x| x.shell),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Reports {
    /// When to send a summary report, local time: "daily 08:00",
    /// "mon 07:30", "weekdays 18:00". Empty = no scheduled reports.
    pub schedules: Vec<String>,
    /// Send to the alert email recipients (needs [alerts.email]).
    pub email: bool,
    /// Post a JSON summary to the alert webhooks.
    pub webhooks: bool,
    /// Push a short summary to the alert ntfy topic.
    pub ntfy: bool,
}

impl Default for Reports {
    fn default() -> Self {
        Self {
            schedules: Vec::new(),
            email: true,
            webhooks: false,
            ntfy: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Traps {
    /// Receive SNMPv1/v2c/v3 traps and informs.
    pub enabled: bool,
    /// UDP address; 162 needs privileges on Linux/FreeBSD, and on Windows the
    /// built-in "SNMP Trap" service may already hold it.
    pub listen: String,
    /// Accepted v1/v2c communities; empty = any.
    pub communities: Vec<String>,
    /// Accepted SNMPv3 users; empty = SNMPv3 notifications are rejected.
    pub v3: Vec<TrapV3>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default, deny_unknown_fields)]
pub struct TrapV3 {
    pub user: String,
    pub auth_protocol: String,
    pub auth_password: String,
    pub priv_protocol: String,
    pub priv_password: String,
    /// Hex authoritative engine ID the sender's traps must carry; empty = any.
    pub engine_id: String,
}

impl Default for Traps {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: "0.0.0.0:162".into(),
            communities: Vec::new(),
            v3: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Syslog {
    pub enabled: bool,
    /// UDP address. Port 514 needs privileges on Linux/FreeBSD; devices can
    /// usually be pointed at another port.
    pub listen: String,
    /// Senders allowed; empty = any.
    pub allow: Vec<String>,
    /// Messages at this syslog severity or worse become events
    /// (0 emergency, 1 alert, 2 critical, 3 error, 4 warning).
    pub event_severity: u8,
    /// At most one event per sender per this many minutes.
    pub event_cooldown_minutes: u64,
}

impl Default for Syslog {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: "0.0.0.0:514".into(),
            allow: Vec::new(),
            event_severity: 3,
            event_cooldown_minutes: 10,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Monitor {
    /// Check monitored devices (infrastructure by default) for reachability.
    pub enabled: bool,
    pub interval_seconds: u64,
    /// Consecutive failed checks before a device is reported down.
    pub fail_threshold: u32,
    pub timeout_ms: u64,
}

impl Default for Monitor {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_seconds: 60,
            fail_threshold: 3,
            timeout_ms: 1000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Alerts {
    /// Lowest severity that is sent: info | warning | critical.
    pub min_severity: String,
    /// Incoming-webhook URLs (Slack, Microsoft Teams, Discord, Mattermost,
    /// Rocket.Chat or any endpoint accepting JSON).
    pub webhooks: Vec<String>,
    /// ntfy topic URL for phone push, e.g. https://ntfy.sh/my-network.
    pub ntfy: String,
    /// Report a NetFlow exporter that sends nothing for this long; 0 = off.
    pub exporter_silent_minutes: u64,
    pub email: Email,
    /// Allow webhook/ntfy destinations on loopback or link-local addresses
    /// (refused by default so an edited config cannot reach local services
    /// or cloud metadata endpoints).
    pub allow_local_destinations: bool,
    /// Alert when a monitored device's interface reaches this percentage of
    /// its speed (SNMP polling or sFlow counters); 0 = off.
    pub interface_utilization_percent: u64,
    /// Alert when a monitored device averages more than this over 5 minutes
    /// (flow data); 0 = off.
    pub traffic_threshold_mbps: u64,
    /// Recurring quiet periods in local time, e.g. "sun 02:00-04:00",
    /// "daily 23:30-00:30", "mon-fri 12:00-13:00". Events are recorded but
    /// not sent.
    pub maintenance: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Email {
    /// SMTP server; empty = email off.
    pub smtp_host: String,
    pub smtp_port: u16,
    /// starttls (port 587), tls (implicit, port 465) or none (local relays only).
    pub security: String,
    pub username: String,
    pub password: String,
    pub from: String,
    pub to: Vec<String>,
}

impl Default for Email {
    fn default() -> Self {
        Self {
            smtp_host: String::new(),
            smtp_port: 587,
            security: "starttls".into(),
            username: String::new(),
            password: String::new(),
            from: String::new(),
            to: Vec::new(),
        }
    }
}

impl Email {
    pub fn configured(&self) -> bool {
        !self.smtp_host.is_empty() && !self.to.is_empty()
    }
}

impl Default for Alerts {
    fn default() -> Self {
        Self {
            min_severity: "warning".into(),
            webhooks: Vec::new(),
            ntfy: String::new(),
            exporter_silent_minutes: 15,
            email: Email::default(),
            allow_local_destinations: false,
            interface_utilization_percent: 90,
            traffic_threshold_mbps: 0,
            maintenance: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Server {
    pub listen: String,
    pub token: String,
    /// Serve the dashboard over HTTPS.
    pub tls: bool,
    /// PEM certificate chain and private key; empty = generate a
    /// self-signed pair next to the config file.
    pub cert: String,
    pub key: String,
    /// Extra host names the dashboard may be reached by (e.g. a DNS name).
    /// Requests with any other Host header are refused, which blocks DNS
    /// rebinding. Loopback, the listen address, local addresses (when
    /// listening on all interfaces) and the machine name are always allowed.
    pub allowed_hosts: Vec<String>,
    /// Who may embed the dashboard in a frame (CSP frame-ancestors sources,
    /// e.g. "https://firewall.example"); empty = nobody.
    pub frame_ancestors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Storage {
    pub path: String,
    pub raw_retention_hours: u64,
    pub aggregate_retention_days: u64,
    pub max_db_mb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Netflow {
    pub enabled: bool,
    pub listen: String,
    pub allow: Vec<String>,
    pub queue: usize,
    /// Additional UDP ports on the same address. Any port accepts NetFlow
    /// v5/v9, IPFIX and sFlow; these are the protocols' customary ports.
    pub extra_ports: Vec<u16>,
    /// UDP receive buffer per socket in KiB (OS limits may cap it).
    pub receive_buffer_kb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Discovery {
    pub enabled: bool,
    pub networks: Vec<String>,
    pub exclude: Vec<String>,
    pub interval_minutes: u64,
    pub max_hosts: usize,
    pub icmp: bool,
    pub tcp_ports: Vec<u16>,
    pub timeout_ms: u64,
    pub workers: usize,
    pub reverse_dns: bool,
    pub arp: bool,
    /// Fingerprint hosts at all; false turns every method below off.
    pub identify: bool,
    /// MAC vendor lookup (local, sends nothing).
    pub mac_vendor: bool,
    /// NetBIOS node status query to each host (UDP 137).
    pub netbios: bool,
    /// NTP query to each host (UDP 123): recognises stratum 1 time servers.
    pub ntp: bool,
    /// mDNS: a multicast browse on every local interface, then a unicast
    /// query to hosts that did not answer it.
    pub mdns: bool,
    /// UPnP: an SSDP multicast search on every local interface and the
    /// device descriptions it points to.
    pub ssdp: bool,
    /// SSH and HTTP banners from hosts with those ports open.
    pub banners: bool,
    /// Attach IPv6 addresses from the neighbor cache to devices (by MAC).
    pub ipv6: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Snmp {
    pub enabled: bool,
    pub timeout_ms: u64,
    pub retries: u32,
    pub max_repetitions: u32,
    pub communities: Vec<String>,
    pub v3: Vec<SnmpV3>,
    /// Minutes between interface-counter polls of SNMP devices.
    pub poll_minutes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default, deny_unknown_fields)]
pub struct SnmpV3 {
    pub user: String,
    pub auth_protocol: String,
    pub auth_password: String,
    pub priv_protocol: String,
    pub priv_password: String,
}

/// Proxmox VE: hosts, bridges and guests read from the API with a read-only
/// token (the PVEAuditor role). One server entry per cluster or standalone
/// host; any node of a cluster answers for all of it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Proxmox {
    pub enabled: bool,
    /// Minutes between reads.
    pub poll_minutes: u64,
    /// Timeout of each API request.
    pub timeout_ms: u64,
    pub servers: Vec<ProxmoxServer>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ProxmoxServer {
    /// `https://pve1.example.net:8006`.
    pub url: String,
    /// API token id: `user@realm!tokenname`.
    pub token_id: String,
    pub token_secret: String,
    /// A file holding only the token secret (preferred over token_secret).
    pub token_secret_file: String,
    /// PEM file of the certificate authority to trust: the cluster's
    /// /etc/pve/pve-root-ca.pem. Empty = the system's trusted authorities.
    pub ca_file: String,
    /// Check the server's certificate. Off only for a lab: the token is then
    /// sent to whoever answers at the URL.
    pub verify_tls: bool,
    /// Ask the QEMU guest agent of running VMs for their addresses.
    pub guest_agent: bool,
}

impl Default for Proxmox {
    fn default() -> Self {
        Self {
            enabled: false,
            poll_minutes: 10,
            timeout_ms: 10_000,
            servers: Vec::new(),
        }
    }
}

impl Default for ProxmoxServer {
    fn default() -> Self {
        Self {
            url: String::new(),
            token_id: String::new(),
            token_secret: String::new(),
            token_secret_file: String::new(),
            ca_file: String::new(),
            verify_tls: true,
            guest_agent: true,
        }
    }
}

impl ProxmoxServer {
    pub fn token_secret(&self) -> Result<String, String> {
        if !self.token_secret_file.is_empty() {
            return read_secret_file(&self.token_secret_file);
        }
        Ok(self.token_secret.clone())
    }
}

impl Proxmox {
    fn validate(&self, errors: &mut Vec<String>) {
        if self.enabled && !(1..=1440).contains(&self.poll_minutes) {
            errors.push("proxmox.poll_minutes: 1 to 1440".into());
        }
        if !(1000..=120_000).contains(&self.timeout_ms) {
            errors.push("proxmox.timeout_ms: 1000 to 120000".into());
        }
        if self.servers.len() > 32 {
            errors.push("proxmox.servers: at most 32".into());
        }
        for s in &self.servers {
            let url = s.url.trim();
            let rest = url
                .strip_prefix("https://")
                .or_else(|| url.strip_prefix("http://"));
            match rest {
                Some(r) if !r.is_empty() && !r.contains(['?', '#', ' ']) => {}
                _ => errors.push(format!(
                    "proxmox.servers.url: must be https://host:8006: {url}"
                )),
            }
            let id_ok = s
                .token_id
                .split_once('!')
                .is_some_and(|(user, name)| user.contains('@') && !name.is_empty())
                && !s.token_id.contains(char::is_whitespace);
            // An empty token id or secret is allowed: the entry is skipped and the
            // settings page says what is missing, rather than ONO not starting
            // (the OPNsense plugin passes an entry on as soon as it has a URL).
            if !id_ok && !s.token_id.is_empty() {
                errors.push(format!(
                    "proxmox.servers.token_id: must be user@realm!tokenname: {}",
                    s.token_id
                ));
            }
            for (key, path) in [
                ("proxmox.servers.token_secret_file", &s.token_secret_file),
                ("proxmox.servers.ca_file", &s.ca_file),
            ] {
                if path.starts_with("\\\\") || path.starts_with("//") {
                    errors.push(format!("{key}: network (UNC) paths are not allowed"));
                }
            }
        }
    }
}

/// VMware vSphere: ESXi hosts, their port groups and VMs, read through the
/// vSphere API of a vCenter Server or a standalone ESXi host with an account
/// that has the Read-only role.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Vmware {
    pub enabled: bool,
    /// Minutes between reads.
    pub poll_minutes: u64,
    /// Timeout of each API request.
    pub timeout_ms: u64,
    pub servers: Vec<VmwareServer>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct VmwareServer {
    /// `https://vcenter.example.net` or `https://esxi1.example.net`.
    pub url: String,
    /// `ono@vsphere.local`, or `ono` on a standalone ESXi host.
    pub username: String,
    pub password: String,
    /// A file holding only the password (preferred over password).
    pub password_file: String,
    /// PEM file of the certificate authority to trust (the vCenter's VMCA
    /// root, or the ESXi host's own certificate). Empty = the system's
    /// trusted authorities.
    pub ca_file: String,
    /// Check the server's certificate. Off only for a lab: the password is
    /// then sent to whoever answers at the URL.
    pub verify_tls: bool,
}

impl Default for Vmware {
    fn default() -> Self {
        Self {
            enabled: false,
            poll_minutes: 10,
            timeout_ms: 20_000,
            servers: Vec::new(),
        }
    }
}

impl Default for VmwareServer {
    fn default() -> Self {
        Self {
            url: String::new(),
            username: String::new(),
            password: String::new(),
            password_file: String::new(),
            ca_file: String::new(),
            verify_tls: true,
        }
    }
}

impl VmwareServer {
    pub fn password(&self) -> Result<String, String> {
        if !self.password_file.is_empty() {
            return read_secret_file(&self.password_file);
        }
        Ok(self.password.clone())
    }
}

impl Vmware {
    fn validate(&self, errors: &mut Vec<String>) {
        if self.enabled && !(1..=1440).contains(&self.poll_minutes) {
            errors.push("vmware.poll_minutes: 1 to 1440".into());
        }
        if !(1000..=120_000).contains(&self.timeout_ms) {
            errors.push("vmware.timeout_ms: 1000 to 120000".into());
        }
        if self.servers.len() > 32 {
            errors.push("vmware.servers: at most 32".into());
        }
        for s in &self.servers {
            let url = s.url.trim();
            let rest = url
                .strip_prefix("https://")
                .or_else(|| url.strip_prefix("http://"));
            match rest {
                Some(r) if !r.is_empty() && !r.contains(['?', '#', ' ']) => {}
                _ => errors.push(format!(
                    "vmware.servers.url: must be https://vcenter-or-esxi-host: {url}"
                )),
            }
            // An empty user name or password is allowed: the entry is skipped
            // and the settings page says what is missing.
            if s.username.chars().any(char::is_control) || s.username.len() > 256 {
                errors.push("vmware.servers.username: not a user name".into());
            }
            for (key, path) in [
                ("vmware.servers.password_file", &s.password_file),
                ("vmware.servers.ca_file", &s.ca_file),
            ] {
                if path.starts_with("\\\\") || path.starts_with("//") {
                    errors.push(format!("{key}: network (UNC) paths are not allowed"));
                }
            }
        }
    }
}

/// Countries, networks and names of public addresses (traffic analysis).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Geo {
    pub enabled: bool,
    /// Download DB-IP's free IP-to-Country Lite and IP-to-ASN Lite databases
    /// (CC BY 4.0) once a month into the state directory. Each is used when
    /// its own file setting is empty.
    pub auto_download: bool,
    /// A country database to use instead (`.mmdb`: MaxMind GeoLite2-Country
    /// or DB-IP). Empty = the downloaded one.
    pub file: String,
    /// An ASN database to use instead (`.mmdb`: MaxMind GeoLite2-ASN or
    /// DB-IP ASN Lite). Empty = the downloaded one.
    pub asn_file: String,
    /// Look up the reverse DNS names of outside addresses for the Analysis
    /// page, through this machine's resolver.
    pub reverse_dns: bool,
}

impl Default for Geo {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_download: true,
            file: String::new(),
            asn_file: String::new(),
            reverse_dns: true,
        }
    }
}

impl Default for Server {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:8787".into(),
            token: String::new(),
            tls: false,
            cert: String::new(),
            key: String::new(),
            allowed_hosts: Vec::new(),
            frame_ancestors: Vec::new(),
        }
    }
}

impl Default for Storage {
    fn default() -> Self {
        Self {
            path: String::new(),
            raw_retention_hours: 48,
            aggregate_retention_days: 30,
            max_db_mb: 2048,
        }
    }
}

impl Default for Netflow {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: "0.0.0.0:2055".into(),
            allow: Vec::new(),
            queue: 8192,
            extra_ports: vec![4739, 6343],
            receive_buffer_kb: 4096,
        }
    }
}

impl Default for Discovery {
    fn default() -> Self {
        Self {
            enabled: true,
            networks: Vec::new(),
            exclude: Vec::new(),
            interval_minutes: 30,
            max_hosts: 4096,
            icmp: true,
            tcp_ports: vec![
                22, 23, 53, 80, 135, 139, 161, 443, 445, 3389, 5900, 8006, 8080, 8443, 9100,
            ],
            timeout_ms: 400,
            workers: 128,
            reverse_dns: true,
            arp: true,
            identify: true,
            mac_vendor: true,
            netbios: true,
            ntp: true,
            mdns: true,
            ssdp: true,
            banners: true,
            ipv6: true,
        }
    }
}

impl Default for Snmp {
    fn default() -> Self {
        Self {
            enabled: true,
            timeout_ms: 1500,
            retries: 1,
            max_repetitions: 20,
            communities: vec!["public".into()],
            v3: Vec::new(),
            poll_minutes: 5,
        }
    }
}

pub const REDACTED: &str = "********";

impl Config {
    pub fn parse(text: &str) -> Result<Self, String> {
        let c: Config = toml::from_str(text).map_err(|e| e.to_string())?;
        c.validate()?;
        Ok(c)
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text).map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        self.validate()?;
        let text = toml::to_string_pretty(self).map_err(|e| e.to_string())?;
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let tmp = path.with_extension("toml.tmp");
        write_private(
            &tmp,
            format!("# Written by ono. See docs/CONFIG.md.\n{text}").as_bytes(),
        )
        .and_then(|()| std::fs::rename(&tmp, path))
        .map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Devices seen within this window count as up (unless monitored):
    /// two discovery intervals, at least an hour.
    pub fn online_window_ms(&self) -> i64 {
        ((self.discovery.interval_minutes.max(30) * 2 * 60_000) as i64).max(3_600_000)
    }

    pub fn validate(&self) -> Result<(), String> {
        let mut errors = Vec::new();
        if self.server.listen.parse::<SocketAddr>().is_err() {
            errors.push(format!(
                "server.listen: not an address:port: {}",
                self.server.listen
            ));
        } else if let Ok(a) = self.server.listen.parse::<SocketAddr>()
            && !a.ip().is_loopback()
            && self.server.token.is_empty()
        {
            errors
                .push("server.token: required when server.listen is not a loopback address".into());
        }
        if self.netflow.listen.parse::<SocketAddr>().is_err() {
            errors.push(format!(
                "netflow.listen: not an address:port: {}",
                self.netflow.listen
            ));
        }
        for a in &self.netflow.allow {
            if a.parse::<IpAddr>().is_err() {
                errors.push(format!("netflow.allow: not an IP address: {a}"));
            }
        }
        for n in self
            .discovery
            .networks
            .iter()
            .chain(&self.discovery.exclude)
        {
            if crate::net::parse_target(n).is_err() {
                errors.push(format!(
                    "discovery: not an IPv4 or IPv6 address or CIDR: {n}"
                ));
            }
        }
        if self.discovery.workers == 0 || self.discovery.workers > 1024 {
            errors.push("discovery.workers: must be 1..=1024".into());
        }
        if ono_store::Severity::parse(&self.alerts.min_severity).is_none() {
            errors.push(format!(
                "alerts.min_severity: {} (info, warning or critical)",
                self.alerts.min_severity
            ));
        }
        for u in self
            .alerts
            .webhooks
            .iter()
            .chain(std::iter::once(&self.alerts.ntfy).filter(|u| !u.is_empty()))
        {
            if !(u.starts_with("https://") || u.starts_with("http://")) {
                errors.push(format!("alerts: not an http(s) URL: {u}"));
            }
        }
        if self.syslog.listen.parse::<SocketAddr>().is_err() {
            errors.push(format!(
                "syslog.listen: not an address:port: {}",
                self.syslog.listen
            ));
        }
        if self.traps.listen.parse::<SocketAddr>().is_err() {
            errors.push(format!(
                "traps.listen: not an address:port: {}",
                self.traps.listen
            ));
        }
        for (i, u) in self.traps.v3.iter().enumerate() {
            if u.user.is_empty() || u.user.len() > 32 {
                errors.push("traps.v3.user: 1 to 32 bytes".into());
            }
            if !["", "md5", "sha", "sha256"].contains(&u.auth_protocol.as_str()) {
                errors.push(format!("traps.v3.auth_protocol: {}", u.auth_protocol));
            }
            if !["", "des", "aes"].contains(&u.priv_protocol.as_str()) {
                errors.push(format!("traps.v3.priv_protocol: {}", u.priv_protocol));
            }
            if !u.priv_protocol.is_empty() && u.auth_protocol.is_empty() {
                errors.push(format!("traps.v3 {}: privacy needs auth_protocol", u.user));
            }
            for (proto, pw) in [
                (&u.auth_protocol, &u.auth_password),
                (&u.priv_protocol, &u.priv_password),
            ] {
                if !proto.is_empty() && pw.len() < 8 {
                    errors.push(format!("traps.v3 {}: passwords need 8+ characters", u.user));
                }
            }
            if !u.engine_id.is_empty() && crate::traps::parse_engine_id(&u.engine_id).is_none() {
                errors.push(format!(
                    "traps.v3.engine_id: 5 to 32 bytes of hex: {}",
                    u.engine_id
                ));
            }
            if self.traps.v3[..i]
                .iter()
                .any(|o| o.user == u.user && o.engine_id == u.engine_id)
            {
                errors.push(format!("traps.v3: duplicate user {}", u.user));
            }
        }
        if self.syslog.event_severity > 7 {
            errors.push("syslog.event_severity: 0..=7".into());
        }
        for a in &self.syslog.allow {
            if a.parse::<IpAddr>().is_err() {
                errors.push(format!("syslog.allow: not an IP address: {a}"));
            }
        }
        let e = &self.alerts.email;
        if !["starttls", "tls", "none"].contains(&e.security.as_str()) {
            errors.push(format!(
                "alerts.email.security: {} (starttls, tls or none)",
                e.security
            ));
        }
        if e.configured() {
            for a in e.to.iter().chain(std::iter::once(&e.from)) {
                if a.parse::<lettre::message::Mailbox>().is_err() {
                    errors.push(format!("alerts.email: not an email address: {a}"));
                }
            }
        }
        for w in &self.reports.schedules {
            if let Err(e) = crate::reports::Schedule::parse(w) {
                errors.push(format!("reports.schedules: {w}: {e}"));
            }
        }
        self.oidc.validate(&mut errors);
        self.ldap.validate(&mut errors);
        self.kerberos.validate(&mut errors);
        if self.reports.schedules.len() > 16 {
            errors.push("reports.schedules: at most 16".into());
        }
        for w in &self.alerts.maintenance {
            if let Err(e) = crate::monitor::Window::parse(w) {
                errors.push(format!("alerts.maintenance: {w}: {e}"));
            }
        }
        if self.alerts.interface_utilization_percent > 100 {
            errors.push("alerts.interface_utilization_percent: 0..=100".into());
        }
        if self.monitor.interval_seconds < 10 {
            errors.push("monitor.interval_seconds: must be at least 10".into());
        }
        for src in &self.server.frame_ancestors {
            let ok = src == "'self'"
                || src == "https:"
                || src == "http:"
                || ((src.starts_with("https://") || src.starts_with("http://"))
                    && !src.contains(|c: char| c.is_whitespace() || c == ';' || c == ','));
            if !ok {
                errors.push(format!("server.frame_ancestors: not a CSP source: {src}"));
            }
        }
        for (key, path) in [
            ("storage.path", &self.storage.path),
            ("server.cert", &self.server.cert),
            ("server.key", &self.server.key),
        ] {
            // Network paths would make the service (LocalSystem on Windows)
            // authenticate to, and write to, another machine.
            if path.starts_with("\\\\") || path.starts_with("//") {
                errors.push(format!("{key}: network (UNC) paths are not allowed"));
            }
        }
        if self.storage.max_db_mb > 1_048_576 {
            errors.push("storage.max_db_mb: at most 1048576 (1 TiB)".into());
        }
        if self.discovery.max_hosts > 65_536 {
            errors.push("discovery.max_hosts: at most 65536".into());
        }
        if self.netflow.queue > 1_000_000 {
            errors.push("netflow.queue: at most 1000000".into());
        }
        if self.netflow.queue == 0 {
            errors.push("netflow.queue: must be at least 1".into());
        }
        for u in &self.snmp.v3 {
            if u.user.is_empty() {
                errors.push("snmp.v3.user: must not be empty".into());
            }
            if !["", "md5", "sha", "sha256"].contains(&u.auth_protocol.as_str()) {
                errors.push(format!("snmp.v3.auth_protocol: {}", u.auth_protocol));
            }
            if !["", "des", "aes"].contains(&u.priv_protocol.as_str()) {
                errors.push(format!("snmp.v3.priv_protocol: {}", u.priv_protocol));
            }
        }
        self.backups.validate(&mut errors);
        self.proxmox.validate(&mut errors);
        self.vmware.validate(&mut errors);
        for (key, path) in [
            ("geo.file", &self.geo.file),
            ("geo.asn_file", &self.geo.asn_file),
        ] {
            if path.starts_with("\\\\") || path.starts_with("//") {
                errors.push(format!("{key}: network (UNC) paths are not allowed"));
            }
        }
        self.federation.validate(&mut errors);
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    /// Copy with secrets replaced, for the API.
    pub fn redacted(&self) -> Self {
        let mut c = self.clone();
        let hide = |s: &mut String| {
            if !s.is_empty() {
                *s = REDACTED.into();
            }
        };
        hide(&mut c.server.token);
        c.alerts.webhooks.iter_mut().for_each(hide);
        hide(&mut c.alerts.ntfy);
        hide(&mut c.alerts.email.password);
        hide(&mut c.oidc.client_secret);
        hide(&mut c.ldap.bind_password);
        c.snmp.communities.iter_mut().for_each(hide);
        c.traps.communities.iter_mut().for_each(hide);
        for u in &mut c.traps.v3 {
            hide(&mut u.auth_password);
            hide(&mut u.priv_password);
        }
        for u in &mut c.snmp.v3 {
            hide(&mut u.auth_password);
            hide(&mut u.priv_password);
        }
        for p in &mut c.backups.profiles {
            hide(&mut p.password);
            hide(&mut p.enable_password);
        }
        hide(&mut c.federation.token);
        for s in &mut c.proxmox.servers {
            hide(&mut s.token_secret);
        }
        for s in &mut c.vmware.servers {
            hide(&mut s.password);
        }
        c
    }

    /// Apply an edited config from the API, keeping secrets the UI left redacted.
    pub fn merge_secrets(mut self, current: &Config) -> Self {
        // Profiles are not editable over the API; an unchanged (redacted)
        // copy stands for the stored one.
        if self.backups.profiles == current.redacted().backups.profiles {
            self.backups.profiles = current.backups.profiles.clone();
        }
        let keep = |new: &mut String, old: &str| {
            if new == REDACTED {
                *new = old.to_string();
            }
        };
        keep(&mut self.server.token, &current.server.token);
        keep(&mut self.alerts.ntfy, &current.alerts.ntfy);
        keep(
            &mut self.alerts.email.password,
            &current.alerts.email.password,
        );
        keep(&mut self.oidc.client_secret, &current.oidc.client_secret);
        keep(&mut self.ldap.bind_password, &current.ldap.bind_password);
        keep(&mut self.federation.token, &current.federation.token);
        for (i, c) in self.traps.communities.iter_mut().enumerate() {
            if let Some(old) = current.traps.communities.get(i) {
                keep(c, old);
            }
        }
        for u in &mut self.traps.v3 {
            if let Some(old) = current
                .traps
                .v3
                .iter()
                .find(|o| o.user == u.user && o.engine_id == u.engine_id)
            {
                keep(&mut u.auth_password, &old.auth_password);
                keep(&mut u.priv_password, &old.priv_password);
            }
        }
        for (i, w) in self.alerts.webhooks.iter_mut().enumerate() {
            if let Some(old) = current.alerts.webhooks.get(i) {
                keep(w, old);
            }
        }
        for (i, c) in self.snmp.communities.iter_mut().enumerate() {
            if let Some(old) = current.snmp.communities.get(i) {
                keep(c, old);
            }
        }
        for u in &mut self.snmp.v3 {
            if let Some(old) = current.snmp.v3.iter().find(|o| o.user == u.user) {
                keep(&mut u.auth_password, &old.auth_password);
                keep(&mut u.priv_password, &old.priv_password);
            }
        }
        // A stored token secret stays only with the server and token it was
        // entered for: pointing an entry at another URL needs the secret
        // typed again, so the page cannot send it somewhere new.
        for s in &mut self.proxmox.servers {
            match current
                .proxmox
                .servers
                .iter()
                .find(|o| o.url == s.url && o.token_id == s.token_id)
            {
                Some(old) => keep(&mut s.token_secret, &old.token_secret),
                None if s.token_secret == REDACTED => s.token_secret.clear(),
                None => {}
            }
            // The secret file is a config-file setting: the page must not be
            // able to send any file's contents to a URL it chooses.
            s.token_secret_file = current
                .proxmox
                .servers
                .iter()
                .find(|o| o.url == s.url && o.token_id == s.token_id)
                .map(|o| o.token_secret_file.clone())
                .unwrap_or_default();
        }
        // The same for VMware: a stored password stays with its server and
        // user, and the password file is a config-file setting.
        for s in &mut self.vmware.servers {
            let old = current
                .vmware
                .servers
                .iter()
                .find(|o| o.url == s.url && o.username == s.username);
            match old {
                Some(old) => keep(&mut s.password, &old.password),
                None if s.password == REDACTED => s.password.clear(),
                None => {}
            }
            s.password_file = old.map(|o| o.password_file.clone()).unwrap_or_default();
        }
        self
    }

    pub fn db_path(&self, config_path: &Path) -> PathBuf {
        if !self.storage.path.is_empty() {
            return PathBuf::from(&self.storage.path);
        }
        config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map_or_else(|| PathBuf::from("ono.db"), |p| p.join("ono.db"))
    }
}

/// A secret kept in its own file: at most 4 KiB, surrounding whitespace
/// removed, not empty.
pub fn read_secret_file(path: &str) -> Result<String, String> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let mut s = String::new();
    f.take(4097)
        .read_to_string(&mut s)
        .map_err(|e| format!("{path}: {e}"))?;
    if s.len() > 4096 {
        return Err(format!("{path}: larger than 4 KiB"));
    }
    let s = s.trim().to_string();
    if s.is_empty() {
        return Err(format!("{path} is empty"));
    }
    Ok(s)
}

/// Write a file readable by its owner only on Unix (the config holds the API
/// token and SNMP/alert secrets). On Windows the state directory ACL applies.
fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(data)
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, data)
    }
}

/// Platform default config location (see docs/CONFIG.md).
pub fn default_path() -> PathBuf {
    if let Ok(p) = std::env::var("ONO_CONFIG") {
        return PathBuf::from(p);
    }
    let system = if cfg!(windows) {
        std::env::var("ProgramData")
            .map(|d| PathBuf::from(d).join("ONO").join("ono.toml"))
            .ok()
    } else if cfg!(target_os = "freebsd") {
        Some(PathBuf::from("/usr/local/etc/ono/ono.toml"))
    } else {
        Some(PathBuf::from("/etc/ono/ono.toml"))
    };
    match system {
        Some(p) if p.exists() || writable_dir(p.parent()) => p,
        _ => PathBuf::from("ono.toml"),
    }
}

fn writable_dir(dir: Option<&Path>) -> bool {
    let Some(dir) = dir else { return false };
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    let probe = dir.join(".ono-write-test");
    let ok = std::fs::write(&probe, b"").is_ok();
    let _ = std::fs::remove_file(probe);
    ok
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_file_is_defaults() {
        assert_eq!(Config::parse("").unwrap(), Config::default());
    }

    #[test]
    fn docs_example_parses() {
        let doc = include_str!("../../../docs/CONFIG.md");
        let start = doc.find("```toml").unwrap() + 7;
        let end = start + doc[start..].find("```").unwrap();
        Config::parse(&doc[start..end]).unwrap();
    }

    #[test]
    fn rejects_bad_values_and_unknown_keys() {
        assert!(Config::parse("[server]\nlisten = 'nope'").is_err());
        assert!(
            Config::parse("[server]\nlisten = '0.0.0.0:8787'").is_err(),
            "token required"
        );
        assert!(Config::parse("[server]\nlisten = '0.0.0.0:8787'\ntoken = 'x'").is_ok());
        assert!(Config::parse("[discovery]\nnetworks = ['10.0.0.0/33']").is_err());
        assert!(Config::parse("[netflow]\nbogus = 1").is_err());
    }

    #[test]
    fn proxmox_servers_are_checked_and_their_secrets_kept() {
        let ok = "[proxmox]\nenabled = true\n[[proxmox.servers]]\nurl = 'https://pve.example:8006'\ntoken_id = 'ono@pve!obs'\ntoken_secret = 's3cret-uuid'\n";
        let c = Config::parse(ok).unwrap();
        // Incomplete entries load (skipped when read, with the reason shown).
        assert!(Config::parse(&ok.replace("token_secret = 's3cret-uuid'", "")).is_ok());
        assert!(Config::parse(&ok.replace("ono@pve!obs", "")).is_ok());
        assert!(c.proxmox.servers[0].verify_tls, "on unless turned off");
        assert!(c.proxmox.servers[0].guest_agent);
        for bad in [
            ok.replace("https://pve.example:8006", "ftp://pve"),
            ok.replace("ono@pve!obs", "ono@pve"),
            format!("{ok}ca_file = '//attacker/share/ca.pem'\n"),
            ok.replace("enabled = true", "enabled = true\npoll_minutes = 0"),
        ] {
            assert!(Config::parse(&bad).is_err(), "{bad}");
        }

        let shown = c.redacted();
        assert_eq!(shown.proxmox.servers[0].token_secret, REDACTED);
        // Unchanged entry: the stored secret stays.
        let kept = shown.clone().merge_secrets(&c);
        assert_eq!(kept.proxmox.servers[0].token_secret, "s3cret-uuid");
        // Pointed elsewhere: the secret is not sent there.
        let mut moved = shown.clone();
        moved.proxmox.servers[0].url = "https://evil.example".into();
        assert_eq!(moved.merge_secrets(&c).proxmox.servers[0].token_secret, "");
        // The secret file cannot be set over the API.
        let mut file = shown;
        file.proxmox.servers[0].token_secret_file = "/etc/master.passwd".into();
        assert_eq!(
            file.merge_secrets(&c).proxmox.servers[0].token_secret_file,
            ""
        );
    }

    #[test]
    fn vmware_servers_are_checked_and_their_passwords_kept() {
        let ok = "[vmware]\nenabled = true\n[[vmware.servers]]\nurl = 'https://vc.example'\nusername = 'ono@vsphere.local'\npassword = 'pw'\n";
        let c = Config::parse(ok).unwrap();
        assert!(c.vmware.servers[0].verify_tls, "on unless turned off");
        assert!(Config::parse(&ok.replace("password = 'pw'", "")).is_ok());
        for bad in [
            ok.replace("https://vc.example", "vc.example"),
            format!("{ok}password_file = '//attacker/share/pw'\n"),
            ok.replace("enabled = true", "enabled = true\npoll_minutes = 0"),
            ok.replace("'ono@vsphere.local'", "\"ono\\u0000\""),
        ] {
            assert!(Config::parse(&bad).is_err(), "{bad}");
        }
        let shown = c.redacted();
        assert_eq!(shown.vmware.servers[0].password, REDACTED);
        let kept = shown.clone().merge_secrets(&c);
        assert_eq!(kept.vmware.servers[0].password, "pw");
        let mut moved = shown.clone();
        moved.vmware.servers[0].url = "https://evil.example".into();
        assert_eq!(moved.merge_secrets(&c).vmware.servers[0].password, "");
        let mut other_user = shown.clone();
        other_user.vmware.servers[0].username = "root".into();
        assert_eq!(other_user.merge_secrets(&c).vmware.servers[0].password, "");
        let mut file = shown;
        file.vmware.servers[0].password_file = "/etc/master.passwd".into();
        assert_eq!(file.merge_secrets(&c).vmware.servers[0].password_file, "");
    }

    #[test]
    fn rejects_network_paths_and_huge_limits() {
        // TOML literal string '\\attacker\share\ono.db' is a UNC path.
        assert!(Config::parse("[storage]\npath = '\\\\attacker\\share\\ono.db'").is_err());
        assert!(Config::parse("[server]\ncert = '//attacker/share/c.pem'").is_err());
        assert!(Config::parse("[storage]\nmax_db_mb = 99999999").is_err());
        assert!(Config::parse("[discovery]\nmax_hosts = 4000000000").is_err());
        assert!(
            Config::parse("[server]\nframe_ancestors = ['https://fw.example', \"'self'\"]").is_ok()
        );
        assert!(Config::parse("[server]\nframe_ancestors = ['* ; script-src *']").is_err());
    }

    #[test]
    fn redaction_round_trip_keeps_secrets() {
        let mut c = Config::default();
        c.server.token = "secret".into();
        c.snmp.communities = vec!["private".into()];
        let shown = c.redacted();
        assert_eq!(shown.server.token, REDACTED);
        assert_eq!(shown.snmp.communities, vec![REDACTED]);
        let mut edited = shown.clone();
        edited.discovery.interval_minutes = 5;
        let merged = edited.merge_secrets(&c);
        assert_eq!(merged.server.token, "secret");
        assert_eq!(merged.snmp.communities, vec!["private"]);
        assert_eq!(merged.discovery.interval_minutes, 5);
    }

    #[test]
    fn save_and_load() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("ono.toml");
        let mut c = Config::default();
        c.discovery.networks = vec!["192.168.1.0/24".into()];
        c.save(&p).unwrap();
        assert_eq!(Config::load(&p).unwrap(), c);
        assert_eq!(c.db_path(&p), dir.path().join("ono.db"));
    }
}
