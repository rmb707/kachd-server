//! Shared real-PostgreSQL integration test harness.
//!
//! `kachd_test` (override with `KACHD_TEST_DATABASE_URL`) is the coordination
//! database. The embedded migrations are applied **for real** once into a
//! template database named after a hash of the migration set
//! (`kachd_tmpl_<hash>`); every `TestApp` then gets its own throw-away database
//! cloned from that template (`CREATE DATABASE … TEMPLATE … STRATEGY wal_log`,
//! ~0.3 s instead of re-running all DDL). Tests are fully isolated and run in
//! parallel. Databases older than 15 minutes are garbage-collected by later runs
//! (teardown never blocks the test runtime).
#![allow(dead_code)]

use std::{net::SocketAddr, path::PathBuf};

use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use kachd_server::{build_app, config::Config, db, AppState};
use serde_json::{json, Value};
use tokio::sync::OnceCell;
use tower::ServiceExt;
use uuid::Uuid;

pub const DEFAULT_TEST_DB: &str = "postgres://postgres:kachd_dev@127.0.0.1:5432/kachd_test";

/// `KACHD_TEST_DATABASE_URL`, then `DATABASE_URL`, then the local default.
pub fn test_db_url() -> String {
    std::env::var("KACHD_TEST_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .unwrap_or_else(|_| DEFAULT_TEST_DB.to_string())
}

/// `url` with its database name replaced.
fn url_for_db(url: &str, dbname: &str) -> String {
    let mut u = url::Url::parse(url).expect("valid test database URL");
    u.set_path(&format!("/{dbname}"));
    u.to_string()
}

static TEMPLATE: OnceCell<String> = OnceCell::const_new();

/// Ensures the migrated template database for the current migration set exists.
async fn template_db() -> &'static str {
    TEMPLATE
        .get_or_init(|| async {
            let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
            for m in db::MIGRATOR.iter() {
                sha2::Digest::update(&mut hasher, m.version.to_le_bytes());
                sha2::Digest::update(&mut hasher, &*m.checksum);
            }
            let hash = hex::encode(sha2::Digest::finalize(hasher));
            let name = format!("kachd_tmpl_{}", &hash[..16]);
            let url = test_db_url();
            let admin = db::connect(&url, 1, None).await.expect("connect to kachd_test (createdb kachd_test?)");
            let mut conn = admin.acquire().await.unwrap();
            sqlx::query("SELECT pg_advisory_lock(727274001)").execute(&mut *conn).await.unwrap();
            let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname = $1)")
                .bind(&name)
                .fetch_one(&mut *conn)
                .await
                .unwrap();
            if !exists {
                let building = format!("{name}_build");
                let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS {building} WITH (FORCE)")).execute(&mut *conn).await;
                sqlx::query(&format!("CREATE DATABASE {building}")).execute(&mut *conn).await.unwrap();
                let pool = db::connect(&url_for_db(&url, &building), 1, None).await.unwrap();
                db::migrate(&pool).await.expect("migrations apply cleanly on a fresh database");
                pool.close().await;
                sqlx::query(&format!("ALTER DATABASE {building} RENAME TO {name}")).execute(&mut *conn).await.unwrap();
            }
            sqlx::query("SELECT pg_advisory_unlock(727274001)").execute(&mut *conn).await.unwrap();
            drop(conn);
            admin.close().await;
            name
        })
        .await
}

pub struct TestApp {
    pub state: AppState,
    pub app: Router,
    pub database: String,
    pub storage_dir: PathBuf,
}

#[derive(Debug, Clone)]
pub struct TestUser {
    pub id: Uuid,
    pub token: String,
    pub username: String,
    pub session_id: Uuid,
}

impl TestApp {
    pub async fn new() -> Self {
        Self::with_config(|_| {}).await
    }

    pub async fn with_config(f: impl FnOnce(&mut Config)) -> Self {
        let url = test_db_url();
        let template = template_db().await;
        let database = format!("kachd_t_{}_{}", chrono::Utc::now().timestamp(), &Uuid::new_v4().simple().to_string()[..12]);
        let admin = db::connect(&url, 1, None).await.expect("connect to kachd_test");
        gc_stale_databases(&admin).await;
        sqlx::query(&format!("CREATE DATABASE {database} TEMPLATE {template} STRATEGY wal_log"))
            .execute(&admin)
            .await
            .expect("clone template database");
        admin.close().await;
        let db_url = url_for_db(&url, &database);
        let pool = db::connect(&db_url, 6, None).await.expect("connect test database");
        // Idempotent: proves the embedded migrator sees the clone as fully migrated.
        db::migrate(&pool).await.expect("migrations up to date");
        let storage_dir = std::env::temp_dir().join(format!("kachd-test-{database}"));
        let mut config = Config::for_tests(&db_url, storage_dir.clone());
        f(&mut config);
        let state = AppState::new(config, pool);
        state.storage.ensure_ready().await.expect("storage ready");
        let app = build_app(state.clone());
        Self { state, app, database, storage_dir }
    }

    /// Sends a raw request through the router.
    pub async fn raw(&self, req: Request<Body>) -> axum::response::Response {
        self.app.clone().oneshot(req).await.expect("infallible router")
    }

    /// JSON request helper → `(status, parsed body)`.
    pub async fn call(&self, method: Method, path: &str, token: Option<&str>, body: Option<Value>) -> (StatusCode, Value) {
        let mut b = Request::builder().method(method).uri(path);
        if let Some(t) = token {
            b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        let req = match body {
            Some(v) => b.header(header::CONTENT_TYPE, "application/json").body(Body::from(v.to_string())).unwrap(),
            None => b.body(Body::empty()).unwrap(),
        };
        let res = self.raw(req).await;
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let v = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, v)
    }

    pub async fn get(&self, path: &str, token: &str) -> (StatusCode, Value) {
        self.call(Method::GET, path, Some(token), None).await
    }
    pub async fn post(&self, path: &str, token: &str, body: Value) -> (StatusCode, Value) {
        self.call(Method::POST, path, Some(token), Some(body)).await
    }
    pub async fn patch(&self, path: &str, token: &str, body: Value) -> (StatusCode, Value) {
        self.call(Method::PATCH, path, Some(token), Some(body)).await
    }
    pub async fn put(&self, path: &str, token: &str, body: Value) -> (StatusCode, Value) {
        self.call(Method::PUT, path, Some(token), Some(body)).await
    }
    pub async fn delete(&self, path: &str, token: &str) -> (StatusCode, Value) {
        self.call(Method::DELETE, path, Some(token), None).await
    }

    /// Asserts a success envelope and returns `data`.
    pub async fn ok(&self, method: Method, path: &str, token: &str, body: Option<Value>) -> Value {
        let (s, v) = self.call(method.clone(), path, Some(token), body).await;
        assert!(s.is_success() && v["ok"] == true, "{method} {path} → {s}: {v}");
        v["data"].clone()
    }

    /// PUTs raw bytes (uploads) → `(status, parsed body)`.
    pub async fn put_bytes(&self, url_or_path: &str, bytes: Vec<u8>) -> (StatusCode, Value) {
        let path = url_or_path.strip_prefix(&self.state.config.public_url).unwrap_or(url_or_path);
        let req = Request::builder()
            .method(Method::PUT)
            .uri(path)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(Body::from(bytes))
            .unwrap();
        let res = self.raw(req).await;
        let status = res.status();
        let b = res.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&b).unwrap_or(Value::Null))
    }

    /// GETs raw bytes (downloads) → `(status, headers, bytes)`.
    pub async fn get_bytes(&self, url_or_path: &str, token: &str) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let path = url_or_path.strip_prefix(&self.state.config.public_url).unwrap_or(url_or_path);
        let req = Request::builder()
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let res = self.raw(req).await;
        let status = res.status();
        let headers = res.headers().clone();
        (status, headers, res.into_body().collect().await.unwrap().to_bytes().to_vec())
    }

    /// Registers `username` (password `password123`) and returns its session.
    pub async fn register(&self, username: &str) -> TestUser {
        let (s, v) = self
            .call(
                Method::POST,
                "/api/v1/auth/register",
                None,
                Some(json!({
                    "email": format!("{username}@example.test"),
                    "username": username,
                    "password": "password123",
                    "deviceName": "test",
                    "platform": "test"
                })),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "register {username}: {v}");
        TestUser {
            id: v["data"]["user"]["id"].as_str().unwrap().parse().unwrap(),
            token: v["data"]["token"].as_str().unwrap().to_string(),
            username: username.to_string(),
            session_id: v["data"]["sessionId"].as_str().unwrap().parse().unwrap(),
        }
    }

    /// Creates a community owned by `owner` via the domain layer → `(community_id, general_channel_id)`.
    pub async fn community(&self, owner: &TestUser, name: &str) -> (Uuid, Uuid) {
        let req = kachd_protocol::community::CreateCommunityRequest {
            name: name.into(),
            slug: None,
            description: None,
            visibility: Some("public".into()),
            topic: None,
        };
        let (c, general) = kachd_server::domain::community::create_community(&self.state.db, owner.id, &req)
            .await
            .expect("create community");
        (c.id, general)
    }

    /// Adds `user` to a community via the domain layer.
    pub async fn join(&self, user: &TestUser, community_id: Uuid) {
        kachd_server::domain::community::add_member(&self.state.db, community_id, user.id, "member")
            .await
            .expect("join community");
    }

    /// Opens (or returns) the 1:1 conversation between two users via the domain layer.
    pub async fn direct(&self, a: &TestUser, b: &TestUser) -> Uuid {
        kachd_server::domain::dm::get_or_create_direct(&self.state.db, a.id, b.id).await.expect("direct dm")
    }

    /// Serves the app on an ephemeral port (for WebSocket / real HTTP tests).
    pub async fn serve(&self) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = self.app.clone();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        addr
    }
}

impl Drop for TestApp {
    fn drop(&mut self) {
        // Never block here: the test runtime may still need to run sqlx's queued
        // ROLLBACKs. Schemas are garbage-collected by later runs instead.
        let _ = std::fs::remove_dir_all(&self.storage_dir);
    }
}

/// Drops per-test databases created more than 15 minutes ago.
async fn gc_stale_databases(admin: &sqlx::PgPool) {
    let cutoff = chrono::Utc::now().timestamp() - 15 * 60;
    let names: Vec<String> = sqlx::query_scalar("SELECT datname::text FROM pg_database WHERE datname ~ '^kachd_t_[0-9]+_'")
        .fetch_all(admin)
        .await
        .unwrap_or_default();
    for n in names {
        let ts = n.split('_').nth(2).and_then(|p| p.parse::<i64>().ok());
        if ts.is_some_and(|ts| ts < cutoff) {
            let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS {n} WITH (FORCE)")).execute(admin).await;
        }
    }
}

pub fn uuid(v: &Value) -> Uuid {
    v.as_str().unwrap_or_else(|| panic!("expected uuid string, got {v}")).parse().unwrap()
}
