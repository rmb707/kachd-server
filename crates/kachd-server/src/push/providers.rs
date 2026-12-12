use std::{
    fmt, fs,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{anyhow, ensure, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use reqwest::{Client, Response};
use ring::{
    rand::SystemRandom,
    signature::{self, EcdsaKeyPair, RsaKeyPair},
};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::Mutex;
use uuid::Uuid;
use zeroize::Zeroizing;

const OAUTH: &str = "https://oauth2.googleapis.com/token";
const SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Delivered,
    InvalidToken,
    Retry,
    Rejected,
}

#[derive(Clone, Default)]
pub struct Providers {
    apple: Option<Arc<Apple>>,
    google: Option<Arc<Google>>,
}

impl fmt::Debug for Providers {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Providers").finish_non_exhaustive()
    }
}

struct Apple {
    client: Client,
    token: Option<AppleToken>,
    ios: Option<String>,
    macos: Option<String>,
}

struct AppleToken {
    team: String,
    kid: String,
    key: EcdsaKeyPair,
    cache: Cache,
}

struct Google {
    client: Client,
    project: String,
    email: String,
    key: RsaKeyPair,
    cache: Cache,
}

struct Bearer {
    value: String,
    refresh: Instant,
}

type Cache = Mutex<Option<Arc<Bearer>>>;

async fn invalidate(cache: &Cache, used: &Arc<Bearer>) {
    let mut current = cache.lock().await;
    if current.as_ref().is_some_and(|item| Arc::ptr_eq(item, used)) {
        *current = None;
    }
}

fn client(identity: Option<reqwest::Identity>) -> Result<Client> {
    let mut builder = Client::builder();
    if let Some(identity) = identity {
        builder = builder.identity(identity);
    }
    builder
        .https_only(true)
        .http2_prior_knowledge()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(4))
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|_| anyhow!("cannot initialize push transport"))
}

fn pkcs8(pem: &str) -> Result<Zeroizing<Vec<u8>>> {
    let (label, bytes) = pem_rfc7468::decode_vec(pem.trim().as_bytes())
        .map_err(|_| anyhow!("invalid push private key PEM"))?;
    let bytes = Zeroizing::new(bytes);
    ensure!(
        label == "PRIVATE KEY" && !bytes.is_empty(),
        "expected a PKCS#8 private key"
    );
    Ok(bytes)
}

fn valid_topic(topic: &str) -> bool {
    (1..=255).contains(&topic.len())
        && topic.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

impl Providers {
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let team = get("KACHD_APNS_TEAM_ID");
        let kid = get("KACHD_APNS_KEY_ID");
        let file = get("KACHD_APNS_KEY_FILE");
        let ios = get("KACHD_APNS_IOS_TOPIC");
        let macos = get("KACHD_APNS_MACOS_TOPIC");
        let identity = get("KACHD_APNS_IDENTITY_FILE");
        let apple = if ios.is_none() && macos.is_none() {
            ensure!(
                team.is_none() && kid.is_none() && file.is_none() && identity.is_none(),
                "APNs requires at least one topic"
            );
            None
        } else {
            ensure!(
                ios.iter().chain(&macos).all(|topic| valid_topic(topic)),
                "invalid APNs topic"
            );
            let (identity, token) = match (identity, team, kid, file) {
                (Some(path), None, None, None) => {
                    ensure!(
                        ios.is_none() || macos.is_none() || ios == macos,
                        "a certificate can serve only one APNs topic"
                    );
                    let pem = Zeroizing::new(
                        fs::read(path).map_err(|_| anyhow!("cannot read APNs identity"))?,
                    );
                    let id = reqwest::Identity::from_pem(&pem)
                        .map_err(|_| anyhow!("invalid APNs certificate or private key"))?;
                    (Some(id), None)
                }
                (None, Some(team), Some(kid), Some(path)) => {
                    for id in [&team, &kid] {
                        ensure!(
                            id.len() == 10
                                && id
                                    .bytes()
                                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()),
                            "invalid APNs team or key ID"
                        );
                    }
                    let pem = Zeroizing::new(
                        fs::read_to_string(path)
                            .map_err(|_| anyhow!("cannot read APNs key file"))?,
                    );
                    let key = EcdsaKeyPair::from_pkcs8(
                        &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                        &pkcs8(&pem)?,
                        &SystemRandom::new(),
                    )
                    .map_err(|_| anyhow!("invalid APNs P-256 key"))?;
                    (
                        None,
                        Some(AppleToken {
                            team,
                            kid,
                            key,
                            cache: Cache::default(),
                        }),
                    )
                }
                _ => anyhow::bail!(
                    "APNs requires either a certificate identity or team ID, key ID and key file"
                ),
            };
            Some(Arc::new(Apple {
                client: client(identity)?,
                token,
                ios,
                macos,
            }))
        };
        let google = get("KACHD_FCM_SERVICE_ACCOUNT_FILE")
            .map(Google::load)
            .transpose()?
            .map(Arc::new);
        Ok(Self { apple, google })
    }

    pub fn supports(&self, platform: &str) -> bool {
        if platform == "android" {
            return self.google.is_some();
        }
        self.apple
            .as_ref()
            .and_then(|apple| apple.topic(platform))
            .is_some()
    }

    pub async fn send(
        &self,
        platform: &str,
        environment: &str,
        token: &str,
        device_id: Uuid,
        notification_id: Uuid,
    ) -> Outcome {
        let data = identifiers(device_id, notification_id);
        let delivery = async {
            if token.is_empty() {
                return Err(Outcome::Rejected);
            }
            if platform == "android" {
                self.google
                    .as_ref()
                    .ok_or(Outcome::Rejected)?
                    .send(token, data)
                    .await
            } else {
                let apple = self.apple.as_ref().ok_or(Outcome::Rejected)?;
                let topic = apple.topic(platform).ok_or(Outcome::Rejected)?;
                apple.send(environment, topic, token, data).await
            }
        };
        match tokio::time::timeout(Duration::from_secs(22), delivery).await {
            Ok(Ok(())) => Outcome::Delivered,
            Ok(Err(outcome)) => outcome,
            Err(_) => Outcome::Retry,
        }
    }
}

fn now() -> Result<u64, Outcome> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(|_| Outcome::Rejected)
}

fn jwt_input(header: Value, claims: Value) -> String {
    format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    )
}

async fn body(mut response: Response) -> Result<Value, Outcome> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| Outcome::Retry)? {
        if bytes.len() + chunk.len() > 65536 {
            return Err(Outcome::Rejected);
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| Outcome::Rejected)
}

fn transient(status: u16) -> bool {
    matches!(status, 408 | 429 | 500..=599)
}

fn identifiers(device_id: Uuid, notification_id: Uuid) -> Value {
    json!({"notificationId":notification_id,"deviceId":device_id})
}

fn apple_payload(mut data: Value) -> Value {
    data["aps"] = json!({"alert":{"title":"Kachd","body":"New activity. Open Kachd to view it."}});
    data
}

fn apple_error(status: u16, reason: &str) -> Outcome {
    match (status, reason) {
        (410, "Unregistered" | "ExpiredToken") | (400, "BadDeviceToken") => Outcome::InvalidToken,
        (403, "ExpiredProviderToken") => Outcome::Retry,
        _ if transient(status) => Outcome::Retry,
        _ => Outcome::Rejected,
    }
}

impl Apple {
    fn topic(&self, platform: &str) -> Option<&str> {
        match platform {
            "ios" => self.ios.as_deref(),
            "macos" => self.macos.as_deref(),
            _ => None,
        }
    }
}

impl AppleToken {
    async fn bearer(&self) -> Result<Arc<Bearer>, Outcome> {
        let mut cache = self.cache.lock().await;
        if let Some(auth) = cache.as_ref().filter(|auth| auth.refresh > Instant::now()) {
            return Ok(auth.clone());
        }
        let input = jwt_input(
            json!({"alg":"ES256","kid":self.kid}),
            json!({"iss":self.team,"iat":now()?}),
        );
        let signature = self
            .key
            .sign(&SystemRandom::new(), input.as_bytes())
            .map_err(|_| Outcome::Rejected)?;
        let auth = Arc::new(Bearer {
            value: format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref())),
            refresh: Instant::now() + Duration::from_secs(3000),
        });
        *cache = Some(auth.clone());
        Ok(auth)
    }
}

impl Apple {
    async fn send(
        &self,
        environment: &str,
        topic: &str,
        token: &str,
        data: Value,
    ) -> Result<(), Outcome> {
        let host = match environment {
            "sandbox" => "https://api.sandbox.push.apple.com",
            "production" => "https://api.push.apple.com",
            _ => return Err(Outcome::Rejected),
        };
        if !token.bytes().all(|byte| byte.is_ascii_hexdigit()) || token.len() % 2 != 0 {
            return Err(Outcome::Rejected);
        }
        let mut request = self
            .client
            .post(format!("{host}/3/device/{token}"))
            .version(reqwest::Version::HTTP_2);
        let bearer = if let Some(key) = &self.token {
            let auth = key.bearer().await?;
            request = request.bearer_auth(&auth.value);
            Some((&key.cache, auth))
        } else {
            None
        };
        let response = request
            .header("apns-topic", topic)
            .header("apns-push-type", "alert")
            .header("apns-priority", "10")
            .header("apns-expiration", (now()? + 300).to_string())
            .header(
                "apns-collapse-id",
                data["notificationId"].as_str().ok_or(Outcome::Rejected)?,
            )
            .json(&apple_payload(data))
            .send()
            .await
            .map_err(|_| Outcome::Retry)?;
        let status = response.status().as_u16();
        tracing::info!(status, accepted = status == 200, "APNs provider result");
        if status == 200 {
            return Ok(());
        }
        if transient(status) {
            return Err(Outcome::Retry);
        }
        let error = body(response).await?;
        let reason = error["reason"].as_str().unwrap_or_default();
        if let Some((cache, auth)) =
            bearer.filter(|_| status == 403 && reason == "ExpiredProviderToken")
        {
            invalidate(cache, &auth).await;
        }
        Err(apple_error(status, reason))
    }
}

fn google_payload(token: &str, data: Value) -> Value {
    let mut message = json!({"android":{"priority":"HIGH","ttl":"300s"},"data":data});
    if let Some(fid) = token.strip_prefix("fid:") {
        message["fid"] = Value::String(fid.to_owned());
    } else {
        message["token"] = Value::String(token.to_owned());
    }
    json!({"message":message})
}

fn google_error(status: u16, error: &Value) -> Outcome {
    let code = error
        .pointer("/error/details")
        .and_then(Value::as_array)
        .and_then(|details| {
            details.iter().find(|detail| {
                detail["@type"] == "type.googleapis.com/google.firebase.fcm.v1.FcmError"
            })
        })
        .and_then(|detail| detail["errorCode"].as_str());
    match (status, code) {
        (404, Some("UNREGISTERED")) => Outcome::InvalidToken,
        _ if transient(status) => Outcome::Retry,
        _ => Outcome::Rejected,
    }
}

impl Google {
    fn load(file: String) -> Result<Self> {
        #[derive(Deserialize)]
        struct Account {
            r#type: String,
            project_id: String,
            client_email: String,
            private_key: String,
        }
        let bytes = Zeroizing::new(
            fs::read(file).map_err(|_| anyhow!("cannot read FCM service account file"))?,
        );
        let account: Account = serde_json::from_slice(&bytes)
            .map_err(|_| anyhow!("invalid FCM service account JSON"))?;
        let private_key = Zeroizing::new(account.private_key);
        let project = account.project_id;
        let email = account.client_email;
        ensure!(
            account.r#type == "service_account"
                && (6..=30).contains(&project.len())
                && project.as_bytes()[0].is_ascii_lowercase()
                && !project.ends_with('-')
                && project
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'),
            "invalid FCM service account or project ID"
        );
        ensure!(
            email
                .split_once('@')
                .is_some_and(|(name, domain)| !name.is_empty()
                    && domain.ends_with(".gserviceaccount.com")
                    && !domain.contains('@'))
                && email.bytes().all(|byte| byte.is_ascii_graphic()),
            "invalid FCM client email"
        );
        let key = RsaKeyPair::from_pkcs8(&pkcs8(&private_key)?)
            .map_err(|_| anyhow!("invalid FCM RSA key"))?;
        Ok(Self {
            client: client(None)?,
            project,
            email,
            key,
            cache: Cache::default(),
        })
    }

    fn assertion(&self) -> Result<String, Outcome> {
        let issued = now()?;
        let input = jwt_input(
            json!({"alg":"RS256","typ":"JWT"}),
            json!({"iss":self.email,"scope":SCOPE,"aud":OAUTH,"iat":issued,"exp":issued+3600}),
        );
        let mut signature = vec![0; self.key.public().modulus_len()];
        self.key
            .sign(
                &signature::RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                input.as_bytes(),
                &mut signature,
            )
            .map_err(|_| Outcome::Rejected)?;
        Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature)))
    }

    async fn bearer(&self) -> Result<Arc<Bearer>, Outcome> {
        let mut cache = self.cache.lock().await;
        if let Some(auth) = cache.as_ref().filter(|auth| auth.refresh > Instant::now()) {
            return Ok(auth.clone());
        }
        let response = self
            .client
            .post(OAUTH)
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("assertion", &self.assertion()?),
            ])
            .send()
            .await
            .map_err(|_| Outcome::Retry)?;
        let status = response.status().as_u16();
        if transient(status) {
            return Err(Outcome::Retry);
        }
        if status != 200 {
            return Err(Outcome::Rejected);
        }
        let result = body(response).await?;
        let value = result["access_token"]
            .as_str()
            .filter(|token| !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_graphic()))
            .ok_or(Outcome::Rejected)?;
        let lifetime = result["expires_in"]
            .as_u64()
            .filter(|seconds| *seconds > 0)
            .ok_or(Outcome::Rejected)?
            .min(3600);
        let auth = Arc::new(Bearer {
            value: value.to_owned(),
            refresh: Instant::now() + Duration::from_secs(lifetime - 60.min(lifetime / 2)),
        });
        *cache = Some(auth.clone());
        Ok(auth)
    }

    async fn send(&self, token: &str, data: Value) -> Result<(), Outcome> {
        let auth = self.bearer().await?;
        let response = self
            .client
            .post(format!(
                "https://fcm.googleapis.com/v1/projects/{}/messages:send",
                self.project
            ))
            .bearer_auth(&auth.value)
            .json(&google_payload(token, data))
            .send()
            .await
            .map_err(|_| Outcome::Retry)?;
        let status = response.status().as_u16();
        if status == 200 {
            return Ok(());
        }
        if transient(status) {
            return Err(Outcome::Retry);
        }
        if status == 401 {
            invalidate(&self.cache, &auth).await;
        }
        Err(google_error(status, &body(response).await?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::KeyPair;

    #[test]
    fn configuration_is_optional_but_never_partial() {
        let disabled = Providers::from_lookup(|_| None).unwrap();
        for platform in ["ios", "macos", "android", "unknown"] {
            assert!(!disabled.supports(platform));
        }
        for variable in [
            "KACHD_APNS_IDENTITY_FILE",
            "KACHD_APNS_TEAM_ID",
            "KACHD_APNS_IOS_TOPIC",
            "KACHD_FCM_SERVICE_ACCOUNT_FILE",
        ] {
            let error = Providers::from_lookup(|name| {
                (name == variable).then(|| "private-value".to_owned())
            })
            .unwrap_err();
            assert!(!format!("{error:?}").contains("private-value"));
        }
        assert!(!valid_topic("com.example\r\nother"));
        assert!(!valid_topic("com..example"));
        assert!(pkcs8("not a key").is_err());
    }

    #[test]
    fn payloads_contain_only_identifiers_and_generic_apple_alert() {
        let device = Uuid::new_v4();
        let notification = Uuid::new_v4();
        let data = identifiers(device, notification);
        let expected =
            json!({"deviceId":device.to_string(),"notificationId":notification.to_string()});
        assert_eq!(
            google_payload("test", data.clone()),
            json!({"message":{"token":"test","android":{"priority":"HIGH","ttl":"300s"},"data":expected}})
        );
        assert_eq!(
            google_payload("fid:installation", data.clone()),
            json!({"message":{"fid":"installation","android":{"priority":"HIGH","ttl":"300s"},"data":expected}})
        );
        let mut apple = apple_payload(data);
        assert_eq!(
            apple.as_object_mut().unwrap().remove("aps").unwrap(),
            json!({"alert":{"title":"Kachd","body":"New activity. Open Kachd to view it."}})
        );
        assert_eq!(apple, expected);
    }

    #[test]
    fn only_device_failures_invalidate_registrations() {
        assert_eq!(apple_error(410, "Unregistered"), Outcome::InvalidToken);
        assert_eq!(apple_error(400, "BadDeviceToken"), Outcome::InvalidToken);
        assert_eq!(
            apple_error(400, "DeviceTokenNotForTopic"),
            Outcome::Rejected
        );
        assert_eq!(apple_error(403, "ExpiredProviderToken"), Outcome::Retry);
        assert_eq!(apple_error(403, "InvalidProviderToken"), Outcome::Rejected);
        let error = json!({"error":{"details":[{"@type":"type.googleapis.com/google.firebase.fcm.v1.FcmError","errorCode":"UNREGISTERED"}]}});
        assert_eq!(google_error(404, &error), Outcome::InvalidToken);
        assert_eq!(google_error(404, &Value::Null), Outcome::Rejected);
        assert_eq!(google_error(403, &error), Outcome::Rejected);
        assert_eq!(google_error(401, &Value::Null), Outcome::Rejected);
        for status in [408, 429, 500, 503] {
            assert_eq!(google_error(status, &Value::Null), Outcome::Retry);
            assert_eq!(apple_error(status, ""), Outcome::Retry);
        }
    }

    #[tokio::test]
    async fn apple_signs_raw_es256_and_shares_refresh_across_clones() {
        let algorithm = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
        let random = SystemRandom::new();
        let document = EcdsaKeyPair::generate_pkcs8(algorithm, &random).unwrap();
        let pem = Zeroizing::new(
            pem_rfc7468::encode_string(
                "PRIVATE KEY",
                pem_rfc7468::LineEnding::LF,
                document.as_ref(),
            )
            .unwrap(),
        );
        let wrong =
            pem_rfc7468::encode_string("PUBLIC KEY", pem_rfc7468::LineEnding::LF, b"fixture")
                .unwrap();
        assert!(pkcs8(&wrong).is_err());
        let crlf = Zeroizing::new(pem.replace('\n', "\r\n"));
        assert!(pkcs8(&crlf).unwrap().as_slice() == document.as_ref());
        let key = EcdsaKeyPair::from_pkcs8(algorithm, &pkcs8(&pem).unwrap(), &random).unwrap();
        let apple = Arc::new(Apple {
            client: client(None).unwrap(),
            token: Some(AppleToken {
                team: "TEAM000001".into(),
                kid: "TEST000001".into(),
                key,
                cache: Cache::default(),
            }),
            ios: Some("com.example.test".into()),
            macos: None,
        });
        let providers = Providers {
            apple: Some(apple.clone()),
            google: None,
        };
        assert!(providers.supports("ios"));
        assert!(!providers.supports("macos"));
        assert!(!format!("{providers:?}").contains("TEAM000001"));
        let apple = apple.token.as_ref().unwrap();
        let first = apple.bearer().await.unwrap();
        let (input, encoded) = first.value.rsplit_once('.').unwrap();
        let signature = URL_SAFE_NO_PAD.decode(encoded).unwrap();
        signature::UnparsedPublicKey::new(
            &signature::ECDSA_P256_SHA256_FIXED,
            apple.key.public_key().as_ref(),
        )
        .verify(input.as_bytes(), &signature)
        .unwrap();
        let cloned = providers.clone().apple.unwrap();
        let cloned = cloned.token.as_ref().unwrap();
        assert!(Arc::ptr_eq(&first, &cloned.bearer().await.unwrap()));
        invalidate(&apple.cache, &first).await;
        let second = cloned.bearer().await.unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        invalidate(&apple.cache, &first).await;
        assert!(Arc::ptr_eq(&second, &apple.bearer().await.unwrap()));
    }
}
