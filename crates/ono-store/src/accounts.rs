//! Users, sessions, API tokens and the audit log.
//!
//! Only hashes are stored: password hashes are produced by the caller
//! (argon2), session and API tokens are stored as SHA-256 hex digests.

use crate::{Result, Store, now_ms};
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UserRow {
    pub id: i64,
    pub username: String,
    #[serde(skip)]
    pub password_hash: String,
    pub role: String,
    pub disabled: bool,
    pub created_ms: i64,
    pub last_login_ms: Option<i64>,
    /// The sites this user may see; `None` = every site.
    pub sites: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct TokenRow {
    pub id: i64,
    pub user_id: i64,
    pub username: String,
    pub name: String,
    /// First characters of the token, to recognise it; never the token.
    pub prefix: String,
    pub created_ms: i64,
    pub last_used_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AuditRow {
    pub id: i64,
    pub ts: i64,
    pub actor: String,
    pub action: String,
    pub detail: String,
    pub source_ip: Option<String>,
}

pub(crate) const USER_COLS: &str =
    "id, username, password_hash, role, disabled, created_ms, last_login_ms, sites";

pub(crate) fn user(r: &rusqlite::Row) -> rusqlite::Result<UserRow> {
    Ok(UserRow {
        id: r.get(0)?,
        username: r.get(1)?,
        password_hash: r.get(2)?,
        role: r.get(3)?,
        disabled: r.get(4)?,
        created_ms: r.get(5)?,
        last_login_ms: r.get(6)?,
        sites: r
            .get::<_, Option<String>>(7)?
            .map(|s| s.lines().map(String::from).collect()),
    })
}

impl Store {
    pub fn user_count(&self) -> Result<i64> {
        self.read(|c| c.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0)))
    }

    pub fn admin_count(&self) -> Result<i64> {
        self.read(|c| {
            c.query_row(
                // Site-limited administrators cannot manage settings or
                // accounts, so they do not count.
                "SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled = 0 AND sites IS NULL",
                [],
                |r| r.get(0),
            )
        })
    }

    pub fn users(&self) -> Result<Vec<UserRow>> {
        self.read(|c| {
            c.prepare_cached(&format!("SELECT {USER_COLS} FROM users ORDER BY username"))?
                .query_map([], user)?
                .collect()
        })
    }

    pub fn user_by_name(&self, name: &str) -> Result<Option<UserRow>> {
        self.read(|c| {
            c.query_row(
                &format!("SELECT {USER_COLS} FROM users WHERE username = ?1"),
                [name],
                user,
            )
            .optional()
        })
    }

    pub fn user_by_id(&self, id: i64) -> Result<Option<UserRow>> {
        self.read(|c| {
            c.query_row(
                &format!("SELECT {USER_COLS} FROM users WHERE id = ?1"),
                [id],
                user,
            )
            .optional()
        })
    }

    pub fn create_user(&self, username: &str, password_hash: &str, role: &str) -> Result<i64> {
        self.write_now(|c| {
            c.execute(
                "INSERT INTO users(username, password_hash, role, created_ms) VALUES (?1, ?2, ?3, ?4)",
                params![username, password_hash, role, now_ms()],
            )?;
            Ok(c.last_insert_rowid())
        })
    }

    /// Change role, disabled flag and/or password hash. Disabling a user or
    /// changing their password ends their sessions.
    pub fn update_user(
        &self,
        id: i64,
        role: Option<&str>,
        disabled: Option<bool>,
        password_hash: Option<&str>,
    ) -> Result<bool> {
        self.write_now(|c| {
            let n = c.execute(
                "UPDATE users SET role = COALESCE(?2, role), disabled = COALESCE(?3, disabled),
                    password_hash = COALESCE(?4, password_hash) WHERE id = ?1",
                params![id, role, disabled, password_hash],
            )?;
            if disabled == Some(true) || password_hash.is_some() {
                c.execute("DELETE FROM sessions WHERE user_id = ?1", [id])?;
            }
            if disabled == Some(true) {
                c.execute("DELETE FROM api_tokens WHERE user_id = ?1", [id])?;
            }
            Ok(n > 0)
        })
    }

    /// Limit a user to some sites (`None` = every site). Each name must be a
    /// valid site; an empty list is refused (it would show nothing).
    pub fn set_user_sites(&self, id: i64, sites: Option<&[String]>) -> Result<bool> {
        let stored = match sites {
            None => None,
            Some(list) => {
                let mut clean: Vec<String> = Vec::new();
                for s in list {
                    let s = crate::check_site(s).map_err(crate::err)?.to_string();
                    if !clean.iter().any(|c| c.eq_ignore_ascii_case(&s)) {
                        clean.push(s);
                    }
                }
                if clean.is_empty() {
                    return Err(crate::err(
                        "a site-limited user needs at least one site".into(),
                    ));
                }
                if clean.len() > 100 {
                    return Err(crate::err("at most 100 sites per user".into()));
                }
                Some(clean.join("\n"))
            }
        };
        self.write_now(|c| {
            let n = c.execute(
                "UPDATE users SET sites = ?2 WHERE id = ?1",
                params![id, stored],
            )?;
            // Sessions and tokens carry no copy of the sites: the next
            // request sees the change.
            Ok(n > 0)
        })
    }

    pub fn delete_user(&self, id: i64) -> Result<bool> {
        self.write_now(|c| Ok(c.execute("DELETE FROM users WHERE id = ?1", [id])? > 0))
    }

    pub fn record_login(&self, id: i64) -> Result<()> {
        self.write_now(|c| {
            c.execute(
                "UPDATE users SET last_login_ms = ?2 WHERE id = ?1",
                params![id, now_ms()],
            )?;
            Ok(())
        })
    }

    pub fn create_session(&self, token_hash: &str, user_id: i64, ttl_ms: i64) -> Result<()> {
        let now = now_ms();
        self.write_now(|c| {
            c.execute("DELETE FROM sessions WHERE expires_ms < ?1", [now])?;
            c.execute(
                "INSERT INTO sessions(token_hash, user_id, created_ms, expires_ms, last_seen_ms) VALUES (?1, ?2, ?3, ?4, ?3)",
                params![token_hash, user_id, now, now + ttl_ms],
            )?;
            Ok(())
        })
    }

    /// The enabled user owning an unexpired session; refreshes last-seen.
    pub fn session_user(&self, token_hash: &str) -> Result<Option<UserRow>> {
        let now = now_ms();
        let found = self.read(|c| {
            c.query_row(
                &format!(
                    "SELECT {} FROM sessions s JOIN users u ON u.id = s.user_id
                     WHERE s.token_hash = ?1 AND s.expires_ms > ?2 AND u.disabled = 0",
                    USER_COLS
                        .split(", ")
                        .map(|c| format!("u.{c}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                params![token_hash, now],
                user,
            )
            .optional()
        })?;
        if found.is_some() {
            // At most once a minute, to keep writes rare.
            let _ = self.write_now(|c| {
                c.execute(
                    "UPDATE sessions SET last_seen_ms = ?2 WHERE token_hash = ?1 AND last_seen_ms < ?2 - 60000",
                    params![token_hash, now],
                )
            });
        }
        Ok(found)
    }

    pub fn delete_session(&self, token_hash: &str) -> Result<()> {
        self.write_now(|c| {
            c.execute("DELETE FROM sessions WHERE token_hash = ?1", [token_hash])?;
            Ok(())
        })
    }

    pub fn create_token(
        &self,
        user_id: i64,
        name: &str,
        token_hash: &str,
        prefix: &str,
    ) -> Result<i64> {
        self.write_now(|c| {
            c.execute(
                "INSERT INTO api_tokens(user_id, name, token_hash, prefix, created_ms) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![user_id, name, token_hash, prefix, now_ms()],
            )?;
            Ok(c.last_insert_rowid())
        })
    }

    /// The enabled user owning an API token; records its use.
    pub fn token_user(&self, token_hash: &str) -> Result<Option<UserRow>> {
        let found: Option<(UserRow, i64)> = self.read(|c| {
            c.query_row(
                &format!(
                    "SELECT {}, t.id FROM api_tokens t JOIN users u ON u.id = t.user_id
                     WHERE t.token_hash = ?1 AND u.disabled = 0",
                    USER_COLS
                        .split(", ")
                        .map(|c| format!("u.{c}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                [token_hash],
                |r| Ok((user(r)?, r.get(8)?)),
            )
            .optional()
        })?;
        if let Some((_, id)) = &found {
            let _ = self.write_now(|c| {
                c.execute(
                    "UPDATE api_tokens SET last_used_ms = ?2 WHERE id = ?1 AND COALESCE(last_used_ms, 0) < ?2 - 60000",
                    params![id, now_ms()],
                )
            });
        }
        Ok(found.map(|(u, _)| u))
    }

    /// Tokens of one user, or of everyone when `user_id` is `None`.
    pub fn tokens(&self, user_id: Option<i64>) -> Result<Vec<TokenRow>> {
        self.read(|c| {
            c.prepare_cached(
                "SELECT t.id, t.user_id, u.username, t.name, t.prefix, t.created_ms, t.last_used_ms
                 FROM api_tokens t JOIN users u ON u.id = t.user_id
                 WHERE ?1 IS NULL OR t.user_id = ?1 ORDER BY t.id",
            )?
            .query_map([user_id], |r| {
                Ok(TokenRow {
                    id: r.get(0)?,
                    user_id: r.get(1)?,
                    username: r.get(2)?,
                    name: r.get(3)?,
                    prefix: r.get(4)?,
                    created_ms: r.get(5)?,
                    last_used_ms: r.get(6)?,
                })
            })?
            .collect()
        })
    }

    /// Delete a token; restricted to `owner` unless it is `None` (admin).
    pub fn delete_token(&self, id: i64, owner: Option<i64>) -> Result<bool> {
        self.write_now(|c| {
            Ok(c.execute(
                "DELETE FROM api_tokens WHERE id = ?1 AND (?2 IS NULL OR user_id = ?2)",
                params![id, owner],
            )? > 0)
        })
    }

    pub fn audit(&self, actor: &str, action: &str, detail: &str, source_ip: Option<&str>) {
        let _ = self.write_now(|c| {
            c.execute(
                "INSERT INTO audit_log(ts, actor, action, detail, source_ip) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![now_ms(), actor, action, detail, source_ip],
            )?;
            // Keep the most recent 50k entries.
            c.execute(
                "DELETE FROM audit_log WHERE id <= (SELECT MAX(id) FROM audit_log) - 50000",
                [],
            )
        });
    }

    pub fn audit_log(&self, limit: i64) -> Result<Vec<AuditRow>> {
        self.read(|c| {
            c.prepare_cached("SELECT id, ts, actor, action, detail, source_ip FROM audit_log ORDER BY id DESC LIMIT ?1")?
                .query_map([limit.clamp(1, 5000)], |r| {
                    Ok(AuditRow {
                        id: r.get(0)?,
                        ts: r.get(1)?,
                        actor: r.get(2)?,
                        action: r.get(3)?,
                        detail: r.get(4)?,
                        source_ip: r.get(5)?,
                    })
                })?
                .collect()
        })
    }
}
