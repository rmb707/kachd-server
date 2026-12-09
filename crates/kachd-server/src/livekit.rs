//! Pure-Rust LiveKit access-token minting (JWT, HS256).
//!
//! Matches the LiveKit server SDK claim layout: `iss` = API key, `sub` =
//! participant identity, `nbf`/`exp`, display `name`, and a `video` grant.

use hmac::{Hmac, Mac};
use serde::Serialize;
use serde_json::json;
use sha2::Sha256;

use crate::util::b64url;

/// Default token lifetime: 6 hours.
pub const DEFAULT_TTL_SECS: i64 = 6 * 3600;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VideoGrant {
    pub room: String,
    pub room_join: bool,
    pub can_publish: bool,
    pub can_subscribe: bool,
    pub can_publish_data: bool,
}

/// Mints a signed LiveKit access token valid from `now` for `ttl_secs`.
pub fn mint_token(
    api_key: &str,
    api_secret: &str,
    identity: &str,
    name: &str,
    grant: &VideoGrant,
    now: i64,
    ttl_secs: i64,
) -> String {
    let header = json!({ "alg": "HS256", "typ": "JWT" });
    let claims = json!({
        "iss": api_key,
        "sub": identity,
        "name": name,
        "nbf": now,
        "iat": now,
        "exp": now + ttl_secs,
        "jti": format!("{identity}-{now}"),
        "video": grant,
    });
    let signing_input = format!("{}.{}", b64url(header.to_string()), b64url(claims.to_string()));
    let mut mac = Hmac::<Sha256>::new_from_slice(api_secret.as_bytes()).expect("hmac accepts any key length");
    mac.update(signing_input.as_bytes());
    format!("{signing_input}.{}", b64url(mac.finalize().into_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::b64_decode;

    #[test]
    fn token_verifies_independently() {
        let grant = VideoGrant {
            room: "kachd-ch-1".into(),
            room_join: true,
            can_publish: false,
            can_subscribe: true,
            can_publish_data: false,
        };
        let token = mint_token("APIkey", "a-very-long-livekit-secret-value-123456", "user-1", "Alice", &grant, 1_700_000_000, 60);
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        let mut mac = Hmac::<Sha256>::new_from_slice(b"a-very-long-livekit-secret-value-123456").unwrap();
        mac.update(format!("{}.{}", parts[0], parts[1]).as_bytes());
        mac.verify_slice(&b64_decode(parts[2]).unwrap()).expect("signature verifies");
        let mut bad = Hmac::<Sha256>::new_from_slice(b"wrong").unwrap();
        bad.update(format!("{}.{}", parts[0], parts[1]).as_bytes());
        assert!(bad.verify_slice(&b64_decode(parts[2]).unwrap()).is_err());

        let header: serde_json::Value = serde_json::from_slice(&b64_decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header["alg"], "HS256");
        let claims: serde_json::Value = serde_json::from_slice(&b64_decode(parts[1]).unwrap()).unwrap();
        assert_eq!(claims["iss"], "APIkey");
        assert_eq!(claims["sub"], "user-1");
        assert_eq!(claims["exp"].as_i64().unwrap() - claims["nbf"].as_i64().unwrap(), 60);
        assert_eq!(claims["video"]["room"], "kachd-ch-1");
        assert_eq!(claims["video"]["roomJoin"], true);
        assert_eq!(claims["video"]["canPublish"], false);
    }
}
