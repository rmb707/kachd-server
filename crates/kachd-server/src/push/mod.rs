//! Durable, at-least-once native alerts. Provider I/O never runs on the message path.
mod budget;
mod providers;
mod relay;

pub(crate) fn configured(
    get: impl Fn(&str) -> Option<String>,
) -> anyhow::Result<std::sync::Arc<dyn Transport>> {
    let direct = Providers::from_lookup(&get)?;
    if let Some(relay) = relay::Relay::from_lookup(get)? {
        anyhow::ensure!(
            !["ios", "macos", "android"]
                .iter()
                .any(|platform| direct.supports(platform) && relay.supports(platform)),
            "a platform cannot have both direct and relay push delivery"
        );
        return Ok(std::sync::Arc::new(Routes { direct, relay }));
    }
    Ok(std::sync::Arc::new(direct))
}

use std::time::Duration;

use futures_util::{future::BoxFuture, stream, StreamExt};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{perms, AppState};
pub use providers::{Outcome, Providers};

// No notification body, actor, address or conversation data crosses this boundary.
pub struct Delivery {
    pub device_id: Uuid,
    pub notification_id: Uuid,
    pub platform: String,
    pub environment: String,
    pub token: String,
}

pub trait Transport: std::fmt::Debug + Send + Sync {
    fn supports(&self, platform: &str) -> bool;
    fn deliver<'a>(&'a self, job: &'a Delivery) -> BoxFuture<'a, Outcome>;
}

// The selected route is exclusive. Never fall back after a rejection or send
// a token to a relay that was not granted its platform.
#[derive(Debug)]
struct Routes {
    direct: Providers,
    relay: relay::Relay,
}

impl Transport for Routes {
    fn supports(&self, platform: &str) -> bool {
        self.relay.supports(platform) || self.direct.supports(platform)
    }

    fn deliver<'a>(&'a self, job: &'a Delivery) -> BoxFuture<'a, Outcome> {
        if self.relay.supports(&job.platform) {
            self.relay.deliver(job)
        } else {
            self.direct.deliver(job)
        }
    }
}

impl Transport for Providers {
    fn supports(&self, platform: &str) -> bool {
        Providers::supports(self, platform)
    }

    fn deliver<'a>(&'a self, job: &'a Delivery) -> BoxFuture<'a, Outcome> {
        Box::pin(self.send(
            &job.platform,
            &job.environment,
            &job.token,
            job.device_id,
            job.notification_id,
        ))
    }
}

pub fn spawn(state: AppState) {
    if !state.config.push_configured() {
        return;
    }
    tokio::spawn(async move {
        loop {
            match dispatch_batch(&state).await {
                Ok(0) => tokio::time::sleep(Duration::from_secs(1)).await,
                Ok(_) => (),
                Err(_) => {
                    tracing::warn!("push dispatch database error; retrying");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    });
}

#[derive(sqlx::FromRow)]
struct Lease {
    notification_id: Uuid,
    device_id: Uuid,
    session_id: Uuid,
    attempts: i32,
}

/// Claims at most one concurrent wave per worker. A crashed worker's lease
/// becomes available again. No transaction or pool connection spans an HTTP call.
pub async fn dispatch_batch(state: &AppState) -> Result<usize, sqlx::Error> {
    let leases: Vec<Lease> = sqlx::query_as(
        "WITH ready AS (
            SELECT notification_id, device_id FROM push_outbox WHERE due_at <= now()
            ORDER BY due_at LIMIT 8 FOR UPDATE SKIP LOCKED
         ) UPDATE push_outbox p SET due_at = now() + interval '90 seconds', attempts = attempts + 1
         FROM ready r WHERE p.notification_id = r.notification_id AND p.device_id = r.device_id
         RETURNING p.notification_id,p.device_id,p.session_id,p.attempts",
    )
    .fetch_all(&state.db)
    .await?;
    let count = leases.len();
    let results = stream::iter(leases)
        .map(|lease| dispatch(state, lease))
        .buffer_unordered(8)
        .collect::<Vec<_>>()
        .await;
    for result in results {
        result?;
    }
    Ok(count)
}

#[derive(sqlx::FromRow)]
struct Target {
    user_id: Uuid,
    channel_id: Option<Uuid>,
    platform: String,
    environment: String,
    token: String,
}

impl Lease {
    async fn target(&self, db: &PgPool) -> Result<Option<Target>, sqlx::Error> {
        // Re-evaluate recipient preferences, membership and session at dispatch,
        // not just at enqueue. PostgreSQL converts both instants using the device's
        // IANA time zone, including DST transitions and overnight quiet hours.
        sqlx::query_as(include_str!("target.sql"))
            .bind(self.notification_id)
            .bind(self.device_id)
            .bind(self.attempts)
            .bind(crate::routes::calls::RING_TIMEOUT_SECS as f64)
            .fetch_optional(db)
            .await
    }

    async fn finish(&self, db: &PgPool, outcome: Outcome) -> Result<(), sqlx::Error> {
        if matches!(outcome, Outcome::InvalidToken) {
            // A later binding of the same token may already belong to someone else.
            sqlx::query("DELETE FROM push_devices WHERE id=$1 AND session_id=$2")
                .bind(self.device_id)
                .bind(self.session_id)
                .execute(db)
                .await?;
        }
        let retry = matches!(outcome, Outcome::Retry) && self.attempts < 5;
        let sql = if retry {
            "UPDATE push_outbox SET due_at=now() + (interval '60 seconds' * power(2, attempts-1))
             WHERE notification_id=$1 AND device_id=$2 AND attempts=$3"
        } else {
            "DELETE FROM push_outbox WHERE notification_id=$1 AND device_id=$2 AND attempts=$3"
        };
        sqlx::query(sql)
            .bind(self.notification_id)
            .bind(self.device_id)
            .bind(self.attempts)
            .execute(db)
            .await?;
        Ok(())
    }
}

async fn dispatch(state: &AppState, lease: Lease) -> Result<(), sqlx::Error> {
    let db = &state.db;
    let Some(target) = lease.target(db).await? else {
        return lease.finish(db, Outcome::Rejected).await;
    };
    if !state
        .config
        .push_supports(&target.platform, &target.environment)
    {
        return lease.finish(db, Outcome::Rejected).await;
    }
    if let Some(id) = target.channel_id {
        if perms::channel_access(db, id, target.user_id).await.is_err() {
            return lease.finish(db, Outcome::Rejected).await;
        }
    }
    let delivery = Delivery {
        notification_id: lease.notification_id,
        device_id: lease.device_id,
        platform: target.platform,
        environment: target.environment,
        token: target.token,
    };
    let outcome = tokio::time::timeout(
        Duration::from_secs(45),
        state.config.push.deliver(&delivery),
    )
    .await
    .unwrap_or(Outcome::Retry);
    match &outcome {
        Outcome::Retry => {
            tracing::warn!(platform=%delivery.platform, attempt=lease.attempts, "temporary push failure")
        }
        Outcome::Rejected => {
            tracing::warn!(platform=%delivery.platform, "push rejected; check provider settings")
        }
        _ => (),
    }
    lease.finish(db, outcome).await
}
