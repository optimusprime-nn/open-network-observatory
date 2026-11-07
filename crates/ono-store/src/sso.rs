//! Accounts owned by a single sign-on identity provider.
//!
//! An identity is the provider's issuer plus its stable subject. It is
//! bound to exactly one account when that account is created by a sign-in,
//! and never linked to an existing account by user name or email, so a
//! provider user cannot take over a local administrator.

use crate::{Result, Store, UserRow, now_ms};
use rusqlite::{OptionalExtension, params};
use std::collections::HashSet;

/// Password hash stored for accounts created by sign-on. It is not a valid
/// PHC string, so password sign-in for them always fails.
pub const SSO_PASSWORD_HASH: &str = "!sso";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsoOutcome {
    /// Signed in. `created` when the account was made by this sign-in;
    /// `previous_role` when the provider's groups changed the role.
    SignedIn {
        user: UserRow,
        created: bool,
        previous_role: Option<String>,
    },
    /// The bound account is disabled in ONO.
    Disabled(String),
    /// No account is bound and automatic creation is off.
    NotProvisioned,
}

impl Store {
    /// Sign in the account bound to (`issuer`, `subject`), creating it when
    /// `create` is set. The role is set from the provider on every sign-in.
    /// `names` are user names to try, in order, for a new account; a numeric
    /// suffix is added when they are taken.
    pub fn sso_sign_in(
        &self,
        issuer: &str,
        subject: &str,
        names: &[String],
        role: &str,
        create: bool,
    ) -> Result<SsoOutcome> {
        if issuer.is_empty() || subject.is_empty() || subject.len() > 255 {
            return Err(crate::err(
                "identity provider returned an unusable subject".into(),
            ));
        }
        let now = now_ms();
        self.write_now(|c| {
            c.execute_batch("BEGIN IMMEDIATE")?;
            let run = || -> Result<SsoOutcome> {
                let bound: Option<i64> = c
                    .query_row(
                        "SELECT user_id FROM user_identities WHERE issuer = ?1 AND subject = ?2",
                        params![issuer, subject],
                        |r| r.get(0),
                    )
                    .optional()?;
                let (id, created) = match bound {
                    Some(id) => (id, false),
                    None if !create => return Ok(SsoOutcome::NotProvisioned),
                    None => {
                        let name = free_name(c, names)?;
                        c.execute(
                            "INSERT INTO users(username, password_hash, role, created_ms) VALUES (?1, ?2, ?3, ?4)",
                            params![name, SSO_PASSWORD_HASH, role, now],
                        )?;
                        let id = c.last_insert_rowid();
                        c.execute(
                            "INSERT INTO user_identities(issuer, subject, user_id, created_ms) VALUES (?1, ?2, ?3, ?4)",
                            params![issuer, subject, id, now],
                        )?;
                        (id, true)
                    }
                };
                let (name, old_role, disabled): (String, String, bool) = c.query_row(
                    "SELECT username, role, disabled FROM users WHERE id = ?1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?;
                if disabled {
                    return Ok(SsoOutcome::Disabled(name));
                }
                if old_role != role {
                    c.execute(
                        "UPDATE users SET role = ?2 WHERE id = ?1",
                        params![id, role],
                    )?;
                }
                c.execute(
                    "UPDATE users SET last_login_ms = ?2 WHERE id = ?1",
                    params![id, now],
                )?;
                c.execute(
                    "UPDATE user_identities SET last_login_ms = ?3 WHERE issuer = ?1 AND subject = ?2",
                    params![issuer, subject, now],
                )?;
                let user = c.query_row(
                    &format!("SELECT {} FROM users WHERE id = ?1", crate::accounts::USER_COLS),
                    [id],
                    crate::accounts::user,
                )?;
                Ok(SsoOutcome::SignedIn {
                    user,
                    created,
                    previous_role: (!created && old_role != role).then_some(old_role),
                })
            };
            match run() {
                Ok(v) => {
                    c.execute_batch("COMMIT")?;
                    Ok(v)
                }
                Err(e) => {
                    let _ = c.execute_batch("ROLLBACK");
                    Err(e)
                }
            }
        })
    }

    /// Account id -> issuer ("ldap" for directory accounts) of accounts
    /// bound to a sign-on identity.
    pub fn sso_issuers(&self) -> Result<std::collections::HashMap<i64, String>> {
        self.read(|c| {
            c.prepare_cached("SELECT user_id, issuer FROM user_identities ORDER BY created_ms")?
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect()
        })
    }

    /// Ids of accounts bound to a sign-on identity.
    pub fn sso_user_ids(&self) -> Result<HashSet<i64>> {
        self.read(|c| {
            c.prepare_cached("SELECT DISTINCT user_id FROM user_identities")?
                .query_map([], |r| r.get(0))?
                .collect()
        })
    }
}

/// First of `names` (then `name-2`, `name-3`, ...) that is a valid, unused
/// user name; "sso-user" when none is given.
fn free_name(c: &rusqlite::Connection, names: &[String]) -> Result<String> {
    let taken = |n: &str| -> Result<bool> {
        Ok(
            c.query_row("SELECT 1 FROM users WHERE username = ?1", [n], |_| Ok(()))
                .optional()?
                .is_some(),
        )
    };
    let mut bases: Vec<String> = names
        .iter()
        .map(|n| clean_name(n))
        .filter(|n| !n.is_empty())
        .collect();
    if bases.is_empty() {
        bases.push("sso-user".into());
    }
    for base in &bases {
        if !taken(base)? {
            return Ok(base.clone());
        }
    }
    let base = &bases[0];
    for i in 2..10_000 {
        let n = format!("{}-{i}", &base[..base.len().min(56)]);
        if !taken(&n)? {
            return Ok(n);
        }
    }
    Err(crate::err("no free user name for the new account".into()))
}

/// Keep the characters local user names allow (letters, digits, . _ - @),
/// at most 60 of them.
pub fn clean_name(name: &str) -> String {
    let s: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || "._-@".contains(*c))
        .take(60)
        .collect();
    s.trim_matches(|c| c == '.' || c == '-').to_string()
}
