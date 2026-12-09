//! Instance discovery, liveness/readiness and version endpoints.

use axum::{extract::State, http::StatusCode, routing::get, Json, Router};
use kachd_protocol::{discovery::InstanceDescriptor, ApiEnvelope};
use serde_json::{json, Value};

use crate::{
    db,
    error::{ok, Reply},
    state::AppState,
};

pub const PROTOCOL_VERSION: u32 = 1;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/.well-known/kachd-instance", get(instance))
        .route("/api/health", get(health))
        .route("/api/health/db", get(health_db))
        .route("/api/version", get(version))
}

pub fn descriptor(state: &AppState) -> InstanceDescriptor {
    let c = &state.config;
    InstanceDescriptor {
        product: "kachd".into(),
        protocol_version: PROTOCOL_VERSION,
        server_version: env!("CARGO_PKG_VERSION").into(),
        instance_name: c.instance_name.clone(),
        canonical_origin: c.public_url.clone(),
        auth_mode: if c.oidc_configured() { "local+oidc".into() } else { "local".into() },
        local_auth_enabled: true,
        registration_mode: c.registration_mode.as_str().into(),
        oidc_enabled: c.oidc_configured(),
        private_instance_native_login: true,
        websocket_path: "/api/v1/ws".into(),
        features: c.capabilities(),
    }
}

async fn instance(State(state): State<AppState>) -> Reply<InstanceDescriptor> {
    ok(descriptor(&state))
}

async fn health() -> Reply<Value> {
    ok(json!({ "status": "ok", "version": env!("CARGO_PKG_VERSION") }))
}

async fn health_db(State(state): State<AppState>) -> (StatusCode, Json<ApiEnvelope<Value>>) {
    let probe: Result<i32, _> = sqlx::query_scalar("SELECT 1").fetch_one(&state.db).await;
    match probe {
        Ok(_) => {
            let version = db::schema_version(&state.db).await.ok().flatten();
            let latest = db::MIGRATOR.iter().map(|m| m.version).max();
            (
                StatusCode::OK,
                Json(ApiEnvelope::ok(json!({
                    "status": "ok",
                    "schemaVersion": version,
                    "upToDate": version.is_some() && version == latest,
                }))),
            )
        }
        Err(e) => {
            tracing::warn!(error = %e, "database health probe failed");
            (StatusCode::SERVICE_UNAVAILABLE, Json(ApiEnvelope::err("db_unavailable", "Database is unreachable")))
        }
    }
}

async fn version(State(state): State<AppState>) -> Reply<Value> {
    let schema = db::schema_version(&state.db).await.ok().flatten();
    ok(json!({
        "product": "kachd-server",
        "version": env!("CARGO_PKG_VERSION"),
        "protocolVersion": PROTOCOL_VERSION,
        "schemaVersion": schema,
    }))
}
