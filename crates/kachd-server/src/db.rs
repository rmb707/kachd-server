//! PostgreSQL pool, embedded migrations and operator metadata.

use std::{str::FromStr, time::Duration};

use anyhow::Context;
use serde_json::{json, Value};
use sqlx::{
    migrate::Migrator,
    postgres::{PgConnectOptions, PgPoolOptions},
    PgPool, Row,
};

/// Embedded SQLx migrations from `crates/kachd-server/migrations/`.
pub static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

/// Every application table, in dependency order (used by `backup-meta`).
pub const TABLES: &[&str] = &[
    "users",
    "user_sessions",
    "account_settings",
    "native_auth_attempts",
    "oidc_states",
    "communities",
    "community_roles",
    "community_members",
    "member_roles",
    "channels",
    "channel_permission_overrides",
    "invites",
    "community_bans",
    "audit_logs",
    "custom_emojis",
    "webhooks",
    "automod_rules",
    "content_reports",
    "messages",
    "threads",
    "message_reactions",
    "polls",
    "poll_options",
    "poll_votes",
    "channel_reads",
    "friendships",
    "user_blocks",
    "dm_conversations",
    "dm_participants",
    "dm_messages",
    "dm_message_reactions",
    "dm_reads",
    "attachments",
    "secure_devices",
    "secure_enrollments",
    "secure_device_challenges",
    "secure_device_lists",
    "secure_identities",
    "secure_key_packages",
    "secure_key_reservations",
    "secure_dm_groups",
    "secure_dm_group_proofs",
    "secure_mls_log",
    "secure_mls_welcomes",
    "secure_mls_blobs",
    "secure_recovery_backups",
    "secure_ordered_admissions",
    "secure_ordered_proposals",
    "vault_files",
    "vault_purchases",
    "voice_participants",
    "dm_calls",
    "notifications",
    "push_devices",
    "push_outbox",
    "pending_object_deletions",
];

/// Connects a pool. `search_path` pins every connection to one schema (tests).
pub async fn connect(url: &str, max_connections: u32, search_path: Option<&str>) -> anyhow::Result<PgPool> {
    let mut opts = PgConnectOptions::from_str(url).context("DATABASE_URL is not a valid PostgreSQL URL")?;
    if let Some(sp) = search_path {
        opts = opts.options([("search_path", sp)]);
    }
    PgPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(Duration::from_secs(10))
        .connect_with(opts)
        .await
        .context("failed to connect to PostgreSQL")
}

pub async fn migrate(pool: &PgPool) -> anyhow::Result<()> {
    MIGRATOR.run(pool).await.context("database migration failed")
}

/// Latest applied migration version, if any.
pub async fn schema_version(pool: &PgPool) -> anyhow::Result<Option<i64>> {
    let exists: bool = sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
        .fetch_one(pool)
        .await?;
    if !exists {
        return Ok(None);
    }
    Ok(sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations WHERE success")
        .fetch_one(pool)
        .await?)
}

/// Schema version + table row counts, as printed by `kachd-server backup-meta`.
pub async fn backup_meta(pool: &PgPool) -> anyhow::Result<Value> {
    let version = schema_version(pool).await?;
    let applied: Vec<(i64, String)> = if version.is_some() {
        sqlx::query("SELECT version, description FROM _sqlx_migrations WHERE success ORDER BY version")
            .fetch_all(pool)
            .await?
            .into_iter()
            .map(|r| (r.get(0), r.get(1)))
            .collect()
    } else {
        vec![]
    };
    let embedded_latest = MIGRATOR.iter().map(|m| m.version).max();
    let mut tables = serde_json::Map::new();
    for t in TABLES {
        let exists: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL").bind(*t).fetch_one(pool).await?;
        let count = if exists {
            // Table names come from the static allow-list above, never from input.
            json!(sqlx::query_scalar::<_, i64>(&format!("SELECT count(*) FROM {t}")).fetch_one(pool).await?)
        } else {
            Value::Null
        };
        tables.insert((*t).to_string(), count);
    }
    Ok(json!({
        "product": "kachd-server",
        "serverVersion": env!("CARGO_PKG_VERSION"),
        "schemaVersion": version,
        "embeddedSchemaVersion": embedded_latest,
        "upToDate": version.is_some() && version == embedded_latest,
        "appliedMigrations": applied.iter().map(|(v, d)| json!({"version": v, "description": d})).collect::<Vec<_>>(),
        "tables": tables,
        "generatedAt": chrono::Utc::now(),
    }))
}
