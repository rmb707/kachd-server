//! `kachd-server` command line: `serve` (default), `migrate`, `doctor`, `backup-meta`.

use std::time::Duration;

use clap::{Parser, Subcommand};
use serde_json::{json, Value};

use crate::{config::Config, db, storage::Storage};

#[derive(Debug, Parser)]
#[command(name = "kachd-server", version, about = "Open-source self-hostable Kachd server")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Apply migrations and serve HTTP + WebSocket (default).
    Serve,
    /// Apply embedded database migrations and exit.
    Migrate,
    /// Check database, storage and optional integrations; prints a JSON report.
    Doctor,
    /// Print schema version and per-table row counts as JSON (run before/after backups).
    BackupMeta,
    /// Probe the local `/api/health` endpoint (container HEALTHCHECK); exit 0 if healthy.
    Healthcheck {
        /// Base URL to probe (defaults to http://127.0.0.1:<port of KACHD_BIND>).
        #[arg(long)]
        url: Option<String>,
    },
}

/// Runs the CLI; returns the process exit code.
pub async fn run(cli: Cli) -> anyhow::Result<i32> {
    match cli.command.unwrap_or(Command::Serve) {
        Command::Serve => {
            crate::serve(Config::from_env()?).await?;
            Ok(0)
        }
        Command::Migrate => {
            let config = Config::from_env()?;
            let pool = db::connect(&config.database_url, 2, None).await?;
            let before = db::schema_version(&pool).await?;
            db::migrate(&pool).await?;
            let after = db::schema_version(&pool).await?;
            println!("{}", json!({ "migrated": true, "from": before, "to": after }));
            Ok(0)
        }
        Command::BackupMeta => {
            let config = Config::from_env()?;
            let pool = db::connect(&config.database_url, 2, None).await?;
            println!("{}", serde_json::to_string_pretty(&db::backup_meta(&pool).await?)?);
            Ok(0)
        }
        Command::Healthcheck { url } => {
            let base = match url {
                Some(u) => u.trim_end_matches('/').to_string(),
                None => {
                    let port = Config::from_env().map(|c| c.bind.port()).unwrap_or(8080);
                    format!("http://127.0.0.1:{port}")
                }
            };
            let client = reqwest::Client::builder().timeout(Duration::from_secs(4)).build()?;
            match client.get(format!("{base}/api/health")).send().await {
                Ok(r) if r.status().is_success() => Ok(0),
                Ok(r) => {
                    eprintln!("unhealthy: HTTP {}", r.status());
                    Ok(1)
                }
                Err(e) => {
                    eprintln!("unhealthy: {e}");
                    Ok(1)
                }
            }
        }
        Command::Doctor => {
            let report = doctor().await;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(if report["ok"].as_bool() == Some(true) { 0 } else { 1 })
        }
    }
}

fn check(name: &str, status: &str, detail: impl Into<String>) -> Value {
    json!({ "name": name, "status": status, "detail": detail.into() })
}

/// Runs every health check. `status` is one of `ok`, `warn`, `fail`, `skip`.
pub async fn doctor() -> Value {
    let mut checks = Vec::new();
    let config = match Config::from_env() {
        Ok(c) => {
            checks.push(check("config", "ok", format!("instance {:?}, registration {}", c.instance_name, c.registration_mode.as_str())));
            c
        }
        Err(e) => {
            checks.push(check("config", "fail", format!("{e:#}")));
            return json!({ "ok": false, "checks": checks });
        }
    };
    checks.extend(doctor_checks(&config).await);
    let ok = !checks.iter().any(|c| c["status"] == "fail");
    json!({ "ok": ok, "version": env!("CARGO_PKG_VERSION"), "checks": checks })
}

pub async fn doctor_checks(config: &Config) -> Vec<Value> {
    let mut checks = Vec::new();
    let http = reqwest::Client::builder().timeout(Duration::from_secs(8)).build().unwrap_or_default();

    // Public URL
    let public = url::Url::parse(&config.public_url).ok();
    let local = public.as_ref().and_then(|u| u.host_str()).is_some_and(|h| matches!(h, "127.0.0.1" | "localhost" | "::1"));
    if config.public_url.starts_with("https://") || local {
        checks.push(check("public_url", "ok", config.public_url.clone()));
    } else {
        checks.push(check("public_url", "warn", format!("{} is not HTTPS; put a TLS proxy (Caddy) in front for production", config.public_url)));
    }

    // Database
    match db::connect(&config.database_url, 1, None).await {
        Err(e) => checks.push(check("database", "fail", format!("{e:#}"))),
        Ok(pool) => {
            let version: Result<String, _> = sqlx::query_scalar("SHOW server_version").fetch_one(&pool).await;
            match version {
                Ok(v) => checks.push(check("database", "ok", format!("PostgreSQL {v}"))),
                Err(e) => checks.push(check("database", "fail", e.to_string())),
            }
            let latest = db::MIGRATOR.iter().map(|m| m.version).max();
            match db::schema_version(&pool).await {
                Ok(v) if v == latest => checks.push(check("migrations", "ok", format!("schema version {}", v.unwrap_or(0)))),
                Ok(v) => checks.push(check(
                    "migrations",
                    "warn",
                    format!("schema version {:?}, binary expects {:?}; run `kachd-server migrate` (serve migrates automatically)", v, latest),
                )),
                Err(e) => checks.push(check("migrations", "fail", e.to_string())),
            }
        }
    }

    // Storage
    let storage = Storage::from_config(config);
    match &storage {
        Storage::Local { root } => match storage.ensure_ready().await {
            Ok(()) => checks.push(check("storage", "ok", format!("local directory {} is writable", root.display()))),
            Err(e) => checks.push(check("storage", "fail", format!("{}: {e}", root.display()))),
        },
        Storage::S3(c) => {
            let url = crate::storage::presign(c, "HEAD", &Storage::new_key("attachments"), 60, chrono::Utc::now());
            match http.head(url).send().await {
                Ok(r) if r.status() == reqwest::StatusCode::NOT_FOUND || r.status().is_success() => {
                    checks.push(check("storage", "ok", format!("s3 bucket {} reachable at {}", c.bucket, c.endpoint)))
                }
                Ok(r) => checks.push(check("storage", "fail", format!("s3 returned {} (check credentials/bucket)", r.status()))),
                Err(e) => checks.push(check("storage", "fail", format!("s3 unreachable: {e}"))),
            }
        }
    }

    // LiveKit
    match &config.livekit {
        None => checks.push(check("livekit", "skip", "LIVEKIT_* not set; voice/video disabled")),
        Some(lk) => {
            let scheme_ok = url::Url::parse(&lk.url).is_ok_and(|u| matches!(u.scheme(), "ws" | "wss" | "http" | "https"));
            if !scheme_ok {
                checks.push(check("livekit", "fail", "LIVEKIT_URL must be a ws(s):// or http(s):// URL"));
            } else if lk.api_secret.len() < 32 {
                checks.push(check("livekit", "warn", "LIVEKIT_API_SECRET is shorter than 32 characters"));
            } else {
                checks.push(check("livekit", "ok", format!("tokens minted for {}", lk.url)));
            }
        }
    }

    // OIDC
    match &config.oidc {
        None => checks.push(check("oidc", "skip", "KACHD_OIDC_* not set; local accounts only")),
        Some(o) => {
            let url = format!("{}/.well-known/openid-configuration", o.issuer);
            match http.get(&url).send().await.and_then(|r| r.error_for_status()) {
                Ok(r) => match r.json::<Value>().await {
                    Ok(v) if v["issuer"].as_str().map(|s| s.trim_end_matches('/')) == Some(o.issuer.as_str()) => {
                        checks.push(check("oidc", "ok", format!("discovered {}", o.issuer)))
                    }
                    Ok(_) => checks.push(check("oidc", "fail", "discovery issuer does not match KACHD_OIDC_ISSUER")),
                    Err(e) => checks.push(check("oidc", "fail", format!("invalid discovery document: {e}"))),
                },
                Err(e) => checks.push(check("oidc", "fail", format!("{url}: {e}"))),
            }
        }
    }

    // Stripe
    match &config.stripe {
        None => checks.push(check("stripe", "skip", "STRIPE_SECRET_KEY not set; paid vault offers disabled (free claims work)")),
        Some(s) if !(s.secret_key.starts_with("sk_") || s.secret_key.starts_with("rk_")) => {
            checks.push(check("stripe", "fail", "STRIPE_SECRET_KEY must start with sk_ or rk_"))
        }
        Some(s) => match http.get(format!("{}/v1/balance", s.api_base)).bearer_auth(&s.secret_key).send().await {
            Ok(r) if r.status().is_success() => checks.push(check("stripe", "ok", "API key accepted")),
            Ok(r) => checks.push(check("stripe", "fail", format!("Stripe returned {}", r.status()))),
            Err(e) => checks.push(check("stripe", "warn", format!("Stripe unreachable: {e}"))),
        },
    }

    // Local configuration only. Doctor never sends a test alert.
    let enabled: Vec<_> = ["ios", "macos", "android"].into_iter().filter(|p| config.push.supports(p)).collect();
    if enabled.is_empty() {
        checks.push(check("native_push", "skip", "No native providers configured; inbox only"));
    } else {
        checks.push(check("native_push", "ok", format!("Configured (delivery untested): {}", enabled.join(", "))));
    }
    // Web push
    match &config.vapid_public_key {
        None => checks.push(check("push", "skip", "VAPID_PUBLIC_KEY not set; web push disabled")),
        Some(k) => match crate::util::b64_decode(k) {
            Some(b) if b.len() == 65 && b[0] == 4 => checks.push(check("push", "ok", "VAPID public key is a valid P-256 point")),
            _ => checks.push(check("push", "warn", "VAPID_PUBLIC_KEY is not a 65-byte uncompressed P-256 key")),
        },
    }
    checks
}
