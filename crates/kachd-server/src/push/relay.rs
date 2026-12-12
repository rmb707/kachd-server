//! Optional first-party HTTPS transport. The app operator keeps APNs and FCM
//! credentials on its own delivery service. No default relay, client input or
//! fallback to another provider; the outbox still owns all policy and retries.
use super::{budget::Budget, Delivery, Outcome, Transport};
use anyhow::{anyhow, ensure, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signer, SigningKey};
use futures_util::future::BoxFuture;
use reqwest::{Client, Url};
use serde_json::json;
use std::{fmt, fs, time::Duration};
use zeroize::Zeroizing;

pub(super) struct Relay {
    client: Client,
    url: Url,
    key: SigningKey,
    platforms: Vec<String>,
    budget: Option<Budget>,
}

impl fmt::Debug for Relay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Relay")
            .field("platforms", &self.platforms)
            .finish_non_exhaustive()
    }
}

fn endpoint(origin: &str) -> Result<Url> {
    let mut url = Url::parse(origin).map_err(|_| anyhow!("invalid push relay origin"))?;
    ensure!(
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.origin().ascii_serialization() == origin,
        "push relay must be a canonical HTTPS origin, without a path"
    );
    url.set_path("/api/internal/native-alert");
    Ok(url)
}

impl Relay {
    pub(super) fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Option<Self>> {
        let origin = get("KACHD_PUSH_RELAY_ORIGIN");
        let path = get("KACHD_PUSH_RELAY_SEED_FILE");
        let platforms = get("KACHD_PUSH_RELAY_PLATFORMS");
        let budget = Budget::from_lookup(&get)?;
        if origin.is_none() && path.is_none() && platforms.is_none() && budget.is_none() {
            return Ok(None);
        }
        let (Some(origin), Some(path), Some(platforms)) = (origin, path, platforms) else {
            anyhow::bail!("push relay requires origin, seed file and platforms")
        };
        let url = endpoint(&origin)?;
        let platforms: Vec<_> = platforms.split(',').map(|s| s.trim().to_owned()).collect();
        ensure!(
            platforms
                .iter()
                .all(|p| matches!(p.as_str(), "ios" | "macos" | "android")),
            "invalid push relay platform"
        );
        let seed =
            Zeroizing::new(fs::read(path).map_err(|_| anyhow!("cannot read push relay seed"))?);
        let key = SigningKey::from_bytes(
            seed.as_slice()
                .try_into()
                .map_err(|_| anyhow!("expected a 32-byte Ed25519 seed"))?,
        );
        let client = Client::builder()
            .https_only(true)
            .no_proxy()
            .retry(reqwest::retry::never())
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(4))
            .timeout(Duration::from_secs(25))
            .build()?;
        Ok(Some(Self {
            client,
            url,
            key,
            platforms,
            budget,
        }))
    }

    async fn send(&self, job: &Delivery) -> Outcome {
        if let Some(budget) = &self.budget {
            if !budget.reserve().await {
                tracing::warn!("push relay budget unavailable or exhausted; inbox only");
                return Outcome::Rejected;
            }
        }
        let body = json!({"platform":job.platform,"environment":job.environment,"token":job.token,
            "deviceId":job.device_id,"notificationId":job.notification_id})
        .to_string();
        let timestamp = chrono::Utc::now().timestamp();
        let input = format!("Kachd-Push-v1\n{}\n{timestamp}\n{body}", self.url);
        let signature = URL_SAFE_NO_PAD.encode(self.key.sign(input.as_bytes()).to_bytes());
        let Ok(response) = self
            .client
            .post(self.url.clone())
            .header("content-type", "application/json")
            .header("x-kachd-issued", timestamp.to_string())
            .header("x-kachd-signature", signature)
            .body(body)
            .send()
            .await
        else {
            return Outcome::Retry;
        };
        let status = response.status().as_u16();
        let result = response
            .headers()
            .get("x-kachd-push-result")
            .and_then(|s| s.to_str().ok());
        let outcome = classify(status, result);
        // A provider can accept a message that never reaches a device.
        tracing::info!(platform=%job.platform, status, accepted=outcome == Outcome::Delivered, "push relay result");
        outcome
    }
}

fn classify(status: u16, result: Option<&str>) -> Outcome {
    match (status, result) {
        (204, Some("accepted")) => Outcome::Delivered,
        (410, Some("unregistered")) => Outcome::InvalidToken,
        (408 | 429 | 500..=599, _) => Outcome::Retry,
        _ => Outcome::Rejected,
    }
}
impl Transport for Relay {
    fn supports(&self, platform: &str) -> bool {
        self.platforms.iter().any(|p| p == platform)
    }
    fn deliver<'a>(&'a self, job: &'a Delivery) -> BoxFuture<'a, Outcome> {
        Box::pin(async move {
            if self.supports(&job.platform) {
                self.send(job).await
            } else {
                Outcome::Rejected
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn requires_explicit_canonical_origin_and_full_configuration() {
        assert!(Relay::from_lookup(|_| None).unwrap().is_none());
        assert!(Relay::from_lookup(
            |n| (n == "KACHD_PUSH_RELAY_ORIGIN").then(|| "https://alerts.example.org".into())
        )
        .is_err());
        for bad in [
            "http://example.org",
            "https://example.org/send",
            "https://user@example.org",
            "https://example.org?query",
            "https://example.org#test",
        ] {
            assert!(endpoint(bad).is_err());
        }
        assert_eq!(
            endpoint("https://alerts.example.org").unwrap().as_str(),
            "https://alerts.example.org/api/internal/native-alert"
        );
    }
    #[test]
    fn config_limits_delivery_to_the_operator_selection() {
        use crate::config::Config;
        let tmp = std::env::temp_dir().join(format!("push-{}", uuid::Uuid::new_v4()));
        fs::write(&tmp, [1; 32]).unwrap(); // synthetic test fixture only
        let build = |scope: &str, platforms: &str| {
            Config::from_lookup(|name| match name {
                "KACHD_APNS_ENVIRONMENT" => Some(scope.into()),
                "KACHD_PUSH_RELAY_ORIGIN" => Some("https://alerts.example.org".into()),
                "KACHD_PUSH_RELAY_SEED_FILE" => Some(tmp.to_string_lossy().into_owned()),
                "KACHD_PUSH_RELAY_PLATFORMS" => Some(platforms.into()),
                _ => None,
            })
        };
        let c = build("sandbox", "ios, android").unwrap();
        assert!(c.push_supports("ios", "sandbox"));
        assert!(!c.push_supports("ios", "production"));
        assert!(!c.push_supports("macos", "sandbox"));
        assert!(c.push_supports("android", "production"));
        assert!(!c.push_supports("android", "sandbox"));
        assert!(!format!("{:?}", c.push).contains("example.org"));
        assert!(build("development", "ios").is_err());
        assert!(build("sandbox", "web").is_err());
        fs::write(&tmp, [1; 31]).unwrap();
        assert!(build("production", "android").is_err());
        fs::remove_file(tmp).unwrap();
    }
    #[test]
    fn disjoint_routes_are_allowed_but_overlaps_are_not() {
        use ring::{rand::SystemRandom, signature};
        let dir = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
        fs::create_dir(&dir).unwrap();
        let key = signature::EcdsaKeyPair::generate_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &SystemRandom::new(),
        )
        .unwrap();
        let pem =
            pem_rfc7468::encode_string("PRIVATE KEY", pem_rfc7468::LineEnding::LF, key.as_ref())
                .unwrap();
        fs::write(dir.join("token"), pem).unwrap();
        fs::write(dir.join("seed"), [1; 32]).unwrap();
        let build = |platforms: &str, mixed: bool| {
            super::super::configured(|name| match name {
                "KACHD_APNS_TEAM_ID" => Some("TEAM000001".into()),
                "KACHD_APNS_KEY_ID" => Some("TEST000001".into()),
                "KACHD_APNS_KEY_FILE" => Some(dir.join("token").to_string_lossy().into_owned()),
                "KACHD_APNS_IDENTITY_FILE" if mixed => Some("unused".into()),
                "KACHD_APNS_IOS_TOPIC" => Some("org.example.ios".into()),
                "KACHD_PUSH_RELAY_ORIGIN" => Some("https://alerts.example.org".into()),
                "KACHD_PUSH_RELAY_SEED_FILE" => {
                    Some(dir.join("seed").to_string_lossy().into_owned())
                }
                "KACHD_PUSH_RELAY_PLATFORMS" => Some(platforms.into()),
                _ => None,
            })
        };
        let routes = build("android", false).unwrap();
        assert!(routes.supports("ios") && routes.supports("android"));
        assert!(!routes.supports("macos"));
        assert!(build("ios,android", false).is_err());
        assert!(build("android", true).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn rejects_unrelated_success_and_error_pages() {
        assert_eq!(classify(204, Some("accepted")), Outcome::Delivered);
        assert_eq!(classify(410, Some("unregistered")), Outcome::InvalidToken);
        for code in [200, 204, 301, 403, 404, 410] {
            assert_eq!(classify(code, None), Outcome::Rejected);
        }
        for code in [408, 429, 502] {
            assert_eq!(classify(code, None), Outcome::Retry);
        }
    }
}
