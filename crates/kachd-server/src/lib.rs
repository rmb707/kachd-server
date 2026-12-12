//! Kachd open-source, self-hostable server.
//!
//! Axum + Tokio + SQLx (PostgreSQL) + Argon2id local auth (+ optional OIDC),
//! built-in WebSocket realtime, local-disk or S3 file storage, optional LiveKit
//! voice, optional Stripe commerce and a full OpenMLS Delivery Service.

// sqlx row tuples and audit helpers are clearer inline than behind type aliases.
#![allow(clippy::type_complexity, clippy::too_many_arguments)]

pub mod auth;
pub mod cli;
pub mod config;
pub mod db;
pub mod domain;
pub mod error;
pub mod extract;
pub mod livekit;
pub mod perms;
pub mod push;
pub mod realtime;
pub mod routes;
pub mod state;
pub mod storage;
pub mod util;

use std::time::Duration;

use axum::{
    extract::{DefaultBodyLimit, Request},
    http::{header, HeaderName, HeaderValue, Method},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use tower_http::{
    cors::{AllowOrigin, CorsLayer},
    trace::TraceLayer,
};

pub use config::Config;
pub use error::{ApiError, ApiResult};
pub use state::AppState;

/// JSON request bodies are capped at 2 MiB (uploads stream separately).
pub const JSON_BODY_LIMIT: usize = 2 * 1024 * 1024;

/// Builds the complete HTTP + WebSocket application.
pub fn build_app(state: AppState) -> Router {
    let cors = cors_layer(&state.config);
    Router::new()
        .merge(routes::router())
        .route("/api/v1/ws", get(realtime::ws::ws_handler))
        .fallback(not_found)
        .layer(DefaultBodyLimit::max(JSON_BODY_LIMIT))
        .layer(middleware::from_fn(security_headers))
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn not_found() -> Response {
    ApiError::new(axum::http::StatusCode::NOT_FOUND, "not_found", "No such route").into_response()
}

fn cors_layer(config: &Config) -> CorsLayer {
    let origin = if config.cors_origins.is_empty() {
        // Bearer-token API without cookies: any origin may call it.
        AllowOrigin::any()
    } else {
        AllowOrigin::list(config.cors_origins.iter().filter_map(|o| HeaderValue::from_str(o).ok()))
    };
    CorsLayer::new()
        .allow_origin(origin)
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::PATCH, Method::DELETE, Method::OPTIONS])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE, HeaderName::from_static("x-kachd-client")])
        .max_age(Duration::from_secs(600))
}

/// Baseline security headers; private API responses are never cached.
async fn security_headers(req: Request, next: Next) -> Response {
    let path = req.uri().path();
    let private = path.starts_with("/api/v1/") || path.starts_with("/api/secure/");
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    if private {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    res
}

/// Connects, migrates and serves until shutdown (SIGINT/SIGTERM).
pub async fn serve(config: Config) -> anyhow::Result<()> {
    let pool = db::connect(&config.database_url, config.db_max_connections, None).await?;
    db::migrate(&pool).await?;
    let bind = config.bind;
    let state = AppState::new(config, pool);
    state.storage.ensure_ready().await?;
    routes::spawn_maintenance(state.clone());
    push::spawn(state.clone());
    let app = build_app(state.clone());
    let listener = tokio::net::TcpListener::bind(bind).await?;
    tracing::info!(
        bind = %bind,
        public_url = %state.config.public_url,
        storage = %state.storage.describe(),
        registration = state.config.registration_mode.as_str(),
        "kachd-server listening"
    );
    axum::serve(listener, app).with_graceful_shutdown(shutdown_signal()).await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            s.recv().await;
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = term => {},
    }
    tracing::info!("shutdown signal received");
}
