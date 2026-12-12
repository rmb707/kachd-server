//! Environment configuration with clean self-host defaults.

use std::{net::SocketAddr, path::PathBuf};

use anyhow::{bail, Context};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationMode {
    Open,
    InviteOnly,
    Closed,
}

impl RegistrationMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::InviteOnly => "invite_only",
            Self::Closed => "closed",
        }
    }

    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "open" => Ok(Self::Open),
            "invite_only" | "invite-only" | "invite" => Ok(Self::InviteOnly),
            "closed" => Ok(Self::Closed),
            other => bail!("KACHD_REGISTRATION_MODE must be open|invite_only|closed (got {other:?})"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct LiveKitConfig {
    pub url: String,
    pub api_key: String,
    pub api_secret: String,
}

#[derive(Debug, Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub scopes: String,
    pub display_name: String,
}

#[derive(Debug, Clone)]
pub struct StripeConfig {
    pub secret_key: String,
    pub webhook_secret: Option<String>,
    pub api_base: String,
}

#[derive(Debug, Clone)]
pub struct S3Config {
    pub bucket: String,
    pub region: String,
    /// e.g. `https://s3.us-east-1.amazonaws.com` or `http://minio:9000`.
    pub endpoint: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub path_style: bool,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub bind: SocketAddr,
    pub database_url: String,
    pub db_max_connections: u32,
    pub public_url: String,
    pub instance_name: String,
    pub registration_mode: RegistrationMode,
    pub owner_email: Option<String>,
    pub storage_dir: PathBuf,
    pub max_upload_bytes: i64,
    pub session_ttl_days: i64,
    pub cors_origins: Vec<String>,
    pub livekit: Option<LiveKitConfig>,
    pub oidc: Option<OidcConfig>,
    pub stripe: Option<StripeConfig>,
    pub s3: Option<S3Config>,
    pub vapid_public_key: Option<String>,
    pub apns_environment: String,
    pub push: std::sync::Arc<dyn crate::push::Transport>,
}

pub const DEFAULT_BIND: &str = "0.0.0.0:8080";
pub const DEFAULT_PUBLIC_URL: &str = "http://127.0.0.1:8080";
pub const DEFAULT_DATABASE_URL: &str = "postgres://kachd:kachd@127.0.0.1:5432/kachd";

impl Config {
    /// Loads configuration from the process environment.
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Loads configuration from an arbitrary key lookup (used by tests).
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let var = |k: &str| get(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());

        let bind: SocketAddr = var("KACHD_BIND")
            .unwrap_or_else(|| DEFAULT_BIND.into())
            .parse()
            .context("KACHD_BIND must be host:port")?;
        let public_url = normalize_origin(&var("KACHD_PUBLIC_URL").unwrap_or_else(|| DEFAULT_PUBLIC_URL.into()))?;
        let registration_mode =
            RegistrationMode::parse(&var("KACHD_REGISTRATION_MODE").unwrap_or_else(|| "open".into()))?;

        let livekit = match (var("LIVEKIT_URL"), var("LIVEKIT_API_KEY"), var("LIVEKIT_API_SECRET")) {
            (Some(url), Some(api_key), Some(api_secret)) => Some(LiveKitConfig { url, api_key, api_secret }),
            (None, None, None) => None,
            _ => bail!("LIVEKIT_URL, LIVEKIT_API_KEY and LIVEKIT_API_SECRET must be set together"),
        };

        let oidc = match (var("KACHD_OIDC_ISSUER"), var("KACHD_OIDC_CLIENT_ID")) {
            (Some(issuer), Some(client_id)) => Some(OidcConfig {
                issuer: issuer.trim_end_matches('/').to_string(),
                client_id,
                client_secret: var("KACHD_OIDC_CLIENT_SECRET"),
                scopes: var("KACHD_OIDC_SCOPES").unwrap_or_else(|| "openid email profile".into()),
                display_name: var("KACHD_OIDC_DISPLAY_NAME").unwrap_or_else(|| "Single sign-on".into()),
            }),
            (None, None) => None,
            _ => bail!("KACHD_OIDC_ISSUER and KACHD_OIDC_CLIENT_ID must be set together"),
        };

        let stripe = var("STRIPE_SECRET_KEY").map(|secret_key| StripeConfig {
            secret_key,
            webhook_secret: var("STRIPE_WEBHOOK_SECRET"),
            api_base: var("STRIPE_API_BASE").unwrap_or_else(|| "https://api.stripe.com".into()),
        });

        let s3 = match var("KACHD_S3_BUCKET") {
            None => None,
            Some(bucket) => {
                let region = var("KACHD_S3_REGION").unwrap_or_else(|| "us-east-1".into());
                Some(S3Config {
                    endpoint: var("KACHD_S3_ENDPOINT")
                        .unwrap_or_else(|| format!("https://s3.{region}.amazonaws.com"))
                        .trim_end_matches('/')
                        .to_string(),
                    region,
                    bucket,
                    access_key_id: var("KACHD_S3_ACCESS_KEY_ID")
                        .context("KACHD_S3_ACCESS_KEY_ID is required when KACHD_S3_BUCKET is set")?,
                    secret_access_key: var("KACHD_S3_SECRET_ACCESS_KEY")
                        .context("KACHD_S3_SECRET_ACCESS_KEY is required when KACHD_S3_BUCKET is set")?,
                    path_style: parse_bool(var("KACHD_S3_PATH_STYLE").as_deref(), true),
                })
            }
        };

        // Restrict newly registered AND previously queued tokens to the operator's key scope.
        let apns_environment = var("KACHD_APNS_ENVIRONMENT").unwrap_or_else(|| "production".into());
        if !matches!(apns_environment.as_str(), "production" | "sandbox" | "both") {
            bail!("KACHD_APNS_ENVIRONMENT must be production, sandbox or both");
        }
        Ok(Self {
            bind,
            database_url: var("DATABASE_URL").unwrap_or_else(|| DEFAULT_DATABASE_URL.into()),
            db_max_connections: parse_num(var("KACHD_DB_MAX_CONNECTIONS"), 20)?,
            public_url,
            instance_name: var("KACHD_INSTANCE_NAME").unwrap_or_else(|| "Kachd".into()),
            registration_mode,
            owner_email: var("KACHD_OWNER_EMAIL").map(|e| e.to_ascii_lowercase()),
            storage_dir: PathBuf::from(var("KACHD_STORAGE_DIR").unwrap_or_else(|| "./data/uploads".into())),
            max_upload_bytes: parse_num(var("KACHD_MAX_UPLOAD_BYTES"), 100 * 1024 * 1024)?,
            session_ttl_days: parse_num(var("KACHD_SESSION_TTL_DAYS"), 30)?,
            cors_origins: var("KACHD_CORS_ORIGINS")
                .map(|v| {
                    v.split(',')
                        .map(|s| s.trim().trim_end_matches('/').to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default(),
            livekit,
            oidc,
            stripe,
            s3,
            vapid_public_key: var("VAPID_PUBLIC_KEY"),
            apns_environment,
            push: crate::push::configured(var)?,
        })
    }

    /// A self-contained configuration for integration tests.
    pub fn for_tests(database_url: &str, storage_dir: PathBuf) -> Self {
        let mut c = Self::from_lookup(|_| None).expect("default config is valid");
        c.database_url = database_url.to_string();
        c.storage_dir = storage_dir;
        c.db_max_connections = 5;
        c
    }

    pub fn livekit_configured(&self) -> bool {
        self.livekit.is_some()
    }
    pub fn stripe_configured(&self) -> bool {
        self.stripe.is_some()
    }
    pub fn oidc_configured(&self) -> bool {
        self.oidc.is_some()
    }
    pub fn push_supports(&self, platform: &str, environment: &str) -> bool {
        self.push.supports(platform) && match platform {
            "ios" | "macos" => matches!(environment, "sandbox" | "production")
                && (self.apns_environment == "both" || self.apns_environment == environment),
            "android" => environment == "production",
            _ => false,
        }
    }
    pub fn push_configured(&self) -> bool {
        ["ios", "macos", "android"].iter().any(|platform| self.push.supports(platform))
    }

    pub fn capabilities(&self) -> kachd_protocol::discovery::ServerCapabilities {
        kachd_protocol::discovery::ServerCapabilities::full_self_host(
            self.livekit_configured(),
            self.stripe_configured(),
            self.oidc_configured(),
            self.push_configured(),
        )
    }
}

fn normalize_origin(raw: &str) -> anyhow::Result<String> {
    let url = url::Url::parse(raw).with_context(|| format!("KACHD_PUBLIC_URL is not a valid URL: {raw:?}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        bail!("KACHD_PUBLIC_URL must be http(s)");
    }
    Ok(raw.trim_end_matches('/').to_string())
}

fn parse_bool(v: Option<&str>, default: bool) -> bool {
    match v.map(|s| s.to_ascii_lowercase()) {
        Some(s) if matches!(s.as_str(), "1" | "true" | "yes" | "on") => true,
        Some(s) if matches!(s.as_str(), "0" | "false" | "no" | "off") => false,
        _ => default,
    }
}

fn parse_num<T: std::str::FromStr>(v: Option<String>, default: T) -> anyhow::Result<T> {
    match v {
        None => Ok(default),
        Some(s) => s.parse().map_err(|_| anyhow::anyhow!("invalid numeric configuration value {s:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_clean() {
        let c = Config::from_lookup(|_| None).unwrap();
        assert_eq!(c.bind.to_string(), "0.0.0.0:8080");
        assert_eq!(c.public_url, "http://127.0.0.1:8080");
        assert_eq!(c.instance_name, "Kachd");
        assert_eq!(c.registration_mode, RegistrationMode::Open);
        assert_eq!(c.storage_dir, PathBuf::from("./data/uploads"));
        assert!(c.livekit.is_none() && c.oidc.is_none() && c.stripe.is_none() && c.s3.is_none());
    }

    #[test]
    fn partial_livekit_is_rejected() {
        let r = Config::from_lookup(|k| (k == "LIVEKIT_URL").then(|| "wss://lk".to_string()));
        assert!(r.is_err());
    }

    #[test]
    fn registration_modes_parse() {
        assert_eq!(RegistrationMode::parse("invite_only").unwrap(), RegistrationMode::InviteOnly);
        assert_eq!(RegistrationMode::parse("CLOSED").unwrap(), RegistrationMode::Closed);
        assert!(RegistrationMode::parse("maybe").is_err());
    }
}
