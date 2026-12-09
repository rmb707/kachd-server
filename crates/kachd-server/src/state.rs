//! Shared application state.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use sqlx::PgPool;

use crate::{config::Config, realtime::Hub, storage::Storage};

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub db: PgPool,
    pub hub: Hub,
    pub storage: Storage,
    pub http: reqwest::Client,
    pub limiter: RateLimiter,
}

impl AppState {
    pub fn new(config: Config, db: PgPool) -> Self {
        let storage = Storage::from_config(&config);
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .user_agent(concat!("kachd-server/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("reqwest client");
        Self { config: Arc::new(config), db, hub: Hub::new(), storage, http, limiter: RateLimiter::default() }
    }
}

/// Fixed-window in-memory rate limiter (per key), used for auth endpoints.
#[derive(Clone, Default)]
pub struct RateLimiter {
    inner: Arc<Mutex<HashMap<String, (Instant, u32)>>>,
}

impl RateLimiter {
    /// Records a hit; returns `false` once `max` hits occurred within `window`.
    pub fn check(&self, key: &str, max: u32, window: Duration) -> bool {
        let mut map = self.inner.lock().expect("limiter lock");
        let now = Instant::now();
        if map.len() > 50_000 {
            map.retain(|_, (start, _)| now.duration_since(*start) < window);
        }
        let entry = map.entry(key.to_string()).or_insert((now, 0));
        if now.duration_since(entry.0) >= window {
            *entry = (now, 0);
        }
        entry.1 += 1;
        entry.1 <= max
    }

    pub fn reset(&self, key: &str) {
        self.inner.lock().expect("limiter lock").remove(key);
    }
}
