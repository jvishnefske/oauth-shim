//! SQLite persistence: users and sessions.
//!
//! Session tokens are never stored in plaintext — only their SHA-256 hash.

use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SESSION_TTL_SECS: i64 = 8 * 60 * 60; // 8 hours

#[derive(Debug, Clone)]
pub struct User {
    pub id: i64,
    pub provider: String,
    pub email: Option<String>,
    pub name: Option<String>,
    pub is_admin: bool,
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock before epoch")
        .as_secs() as i64
}

pub fn open(path: &str) -> rusqlite::Result<Connection> {
    let conn = Connection::open(path)?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "busy_timeout", 5000)?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS users (
            id         INTEGER PRIMARY KEY,
            provider   TEXT NOT NULL,
            subject    TEXT NOT NULL,
            email      TEXT,
            name       TEXT,
            is_admin   INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL,
            last_login INTEGER NOT NULL,
            UNIQUE (provider, subject)
        );
        CREATE TABLE IF NOT EXISTS sessions (
            token_hash TEXT PRIMARY KEY,
            user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);",
    )?;
    Ok(conn)
}

fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// Insert or update a user after a successful OAuth login. Returns the user row.
pub fn upsert_user(
    conn: &Connection,
    provider: &str,
    subject: &str,
    email: Option<&str>,
    name: Option<&str>,
    is_admin: bool,
) -> rusqlite::Result<User> {
    let t = now();
    conn.execute(
        "INSERT INTO users (provider, subject, email, name, is_admin, created_at, last_login)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)
         ON CONFLICT(provider, subject) DO UPDATE SET
            email = excluded.email,
            name = excluded.name,
            is_admin = excluded.is_admin,
            last_login = excluded.last_login",
        params![provider, subject, email, name, is_admin as i64, t],
    )?;
    let user = conn.query_row(
        "SELECT id, provider, email, name, is_admin FROM users WHERE provider = ?1 AND subject = ?2",
        params![provider, subject],
        |r| {
            Ok(User {
                id: r.get(0)?,
                provider: r.get(1)?,
                email: r.get(2)?,
                name: r.get(3)?,
                is_admin: r.get::<_, i64>(4)? != 0,
            })
        },
    )?;
    Ok(user)
}

/// Create a session for `user_id`; stores only the hash of `token`.
pub fn create_session(conn: &Connection, user_id: i64, token: &str) -> rusqlite::Result<()> {
    let t = now();
    conn.execute(
        "INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?1, ?2, ?3, ?4)",
        params![hash_token(token), user_id, t, t + SESSION_TTL_SECS],
    )?;
    // Opportunistic cleanup of expired sessions.
    conn.execute("DELETE FROM sessions WHERE expires_at < ?1", params![t])?;
    Ok(())
}

/// Resolve a session token to its user, if the session exists and is unexpired.
pub fn user_for_token(conn: &Connection, token: &str) -> rusqlite::Result<Option<User>> {
    conn.query_row(
        "SELECT u.id, u.provider, u.email, u.name, u.is_admin
         FROM sessions s JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = ?1 AND s.expires_at >= ?2",
        params![hash_token(token), now()],
        |r| {
            Ok(User {
                id: r.get(0)?,
                provider: r.get(1)?,
                email: r.get(2)?,
                name: r.get(3)?,
                is_admin: r.get::<_, i64>(4)? != 0,
            })
        },
    )
    .optional()
}

pub fn delete_session(conn: &Connection, token: &str) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM sessions WHERE token_hash = ?1",
        params![hash_token(token)],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mem() -> Connection {
        open(":memory:").expect("open in-memory database")
    }

    fn session_count(conn: &Connection) -> i64 {
        conn.query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))
            .expect("count sessions")
    }

    #[test]
    fn open_creates_schema_and_is_idempotent() {
        let dir = std::env::temp_dir().join(format!("oauth-shim-db-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("shim.db");
        let path = path.to_str().expect("utf-8 path");
        let conn = open(path).expect("first open");
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .expect("journal mode");
        assert_eq!(mode, "wal");
        let fk: i64 = conn
            .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
            .expect("foreign keys");
        assert_eq!(fk, 1);
        upsert_user(&conn, "google", "s", None, None, false).expect("insert");
        drop(conn);
        // A second open keeps the existing rows (CREATE ... IF NOT EXISTS).
        let conn = open(path).expect("second open");
        let users: i64 = conn
            .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
            .expect("count users");
        assert_eq!(users, 1);
        drop(conn);
        std::fs::remove_dir_all(&dir).expect("clean up temp dir");
    }

    #[test]
    fn upsert_inserts_then_updates_the_same_row() {
        let conn = mem();
        let first = upsert_user(
            &conn,
            "github",
            "42",
            Some("a@example.com"),
            Some("A"),
            false,
        )
        .expect("insert");
        assert_eq!(first.provider, "github");
        assert_eq!(first.email.as_deref(), Some("a@example.com"));
        assert_eq!(first.name.as_deref(), Some("A"));
        assert!(!first.is_admin);

        let second =
            upsert_user(&conn, "github", "42", Some("b@example.com"), None, true).expect("update");
        assert_eq!(
            second.id, first.id,
            "same provider+subject is the same user"
        );
        assert_eq!(second.email.as_deref(), Some("b@example.com"));
        assert_eq!(second.name, None);
        assert!(second.is_admin);
    }

    #[test]
    fn same_subject_at_another_provider_is_another_user() {
        let conn = mem();
        let g = upsert_user(&conn, "google", "1", None, None, false).expect("google");
        let m = upsert_user(&conn, "microsoft", "1", None, None, false).expect("microsoft");
        assert_ne!(g.id, m.id);
    }

    #[test]
    fn session_resolves_to_its_user_and_stores_only_a_hash() {
        let conn = mem();
        let user =
            upsert_user(&conn, "google", "s1", Some("u@example.com"), None, true).expect("user");
        create_session(&conn, user.id, "secret-token").expect("session");

        let found = user_for_token(&conn, "secret-token")
            .expect("query")
            .expect("session exists");
        assert_eq!(found.id, user.id);
        assert_eq!(found.email.as_deref(), Some("u@example.com"));
        assert!(found.is_admin);

        let (stored, created, expires): (String, i64, i64) = conn
            .query_row(
                "SELECT token_hash, created_at, expires_at FROM sessions",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("session row");
        assert_ne!(stored, "secret-token");
        assert_eq!(stored, hash_token("secret-token"));
        assert_eq!(stored.len(), 64, "hex-encoded SHA-256");
        assert_eq!(expires - created, SESSION_TTL_SECS);

        assert!(user_for_token(&conn, "other-token")
            .expect("query")
            .is_none());
    }

    #[test]
    fn expired_sessions_do_not_resolve_and_are_cleaned_up() {
        let conn = mem();
        let user = upsert_user(&conn, "google", "s1", None, None, false).expect("user");
        conn.execute(
            "INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?1, ?2, 0, ?3)",
            params![hash_token("old"), user.id, now() - 1],
        )
        .expect("expired session");
        assert!(user_for_token(&conn, "old").expect("query").is_none());

        create_session(&conn, user.id, "new").expect("new session");
        assert_eq!(session_count(&conn), 1, "the expired row was removed");
        assert!(user_for_token(&conn, "new").expect("query").is_some());
    }

    #[test]
    fn delete_session_logs_out_only_that_token() {
        let conn = mem();
        let user = upsert_user(&conn, "google", "s1", None, None, false).expect("user");
        create_session(&conn, user.id, "one").expect("one");
        create_session(&conn, user.id, "two").expect("two");
        delete_session(&conn, "one").expect("delete");
        assert!(user_for_token(&conn, "one").expect("query").is_none());
        assert!(user_for_token(&conn, "two").expect("query").is_some());
        delete_session(&conn, "never-existed").expect("deleting a missing token is fine");
    }

    #[test]
    fn deleting_a_user_cascades_to_its_sessions() {
        let conn = mem();
        let user = upsert_user(&conn, "google", "s1", None, None, false).expect("user");
        create_session(&conn, user.id, "tok").expect("session");
        conn.execute("DELETE FROM users WHERE id = ?1", params![user.id])
            .expect("delete user");
        assert_eq!(session_count(&conn), 0);
    }

    #[test]
    fn session_needs_an_existing_user() {
        let conn = mem();
        assert!(create_session(&conn, 999, "tok").is_err());
    }
}
