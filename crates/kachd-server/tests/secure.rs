//! OpenMLS Delivery Service (`/api/secure/v1/*`) against real PostgreSQL, with
//! real Ed25519 device keys.

mod common;

use std::collections::HashSet;
use std::time::Duration;

use axum::http::{Method, StatusCode};
use common::{uuid, TestApp, TestUser};
use ed25519_dalek::{Signer, SigningKey};
use futures_util::{future::join_all, StreamExt};
use kachd_server::{
    routes::secure::{DEVICE_LIST_CONTEXT, ENROLL_CONTEXT, ORDERED_CONTEXT, PROVE_CONTEXT},
    util::{b64, b64_decode, sha256},
};
use serde_json::{json, Value};

const POST: Method = Method::POST;
const GET: Method = Method::GET;

struct Dev {
    id: String,
    sk: SigningKey,
}

impl Dev {
    fn new(tag: &str) -> Self {
        Self { id: format!("dev-{tag}-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]), sk: SigningKey::generate(&mut rand::rngs::OsRng) }
    }
    fn pk(&self) -> String {
        b64(self.sk.verifying_key().as_bytes())
    }
    fn sign(&self, msg: &[u8]) -> String {
        b64(self.sk.sign(msg).to_bytes())
    }
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

async fn enroll_start(t: &TestApp, u: &TestUser, dev: &Dev) -> Value {
    t.ok(
        POST,
        "/api/secure/v1/enroll/start",
        &u.token,
        Some(json!({
            "deviceId": dev.id, "platform": "test", "deviceName": "Test device",
            "signingPublicKeyB64": dev.pk(), "credentialB64": b64(format!("credential:{}", dev.id))
        })),
    )
    .await
}

async fn enroll(t: &TestApp, u: &TestUser, dev: &Dev) -> Value {
    let st = enroll_start(t, u, dev).await;
    let challenge = b64_decode(st["challengeB64"].as_str().unwrap()).unwrap();
    t.ok(
        POST,
        "/api/secure/v1/enroll/verify",
        &u.token,
        Some(json!({"enrollmentId": st["enrollmentId"], "signatureB64": dev.sign(&cat(&[ENROLL_CONTEXT, &challenge]))})),
    )
    .await
}

async fn publish_kps(t: &TestApp, u: &TestUser, dev: &Dev, n: usize) -> Value {
    let kps: Vec<String> = (0..n).map(|i| b64(format!("keypackage:{}:{i}:{}", dev.id, uuid::Uuid::new_v4()))).collect();
    t.ok(POST, "/api/secure/v1/key-packages/publish", &u.token, Some(json!({"deviceId": dev.id, "keyPackagesB64": kps}))).await
}

fn env(conv: uuid::Uuid, gid: &str, epoch: i64, dev: &Dev, kind: &str, payload: &str, nonce: Option<&str>) -> Value {
    json!({
        "conversationId": conv, "mlsGroupId": gid, "epoch": epoch, "senderDeviceId": dev.id,
        "kind": kind, "payloadB64": b64(payload), "clientNonce": nonce
    })
}

/// Logs `user` in again → a fresh session that is not bound to any device.
async fn new_session(t: &TestApp, u: &TestUser) -> String {
    let (s, v) = t
        .call(POST, "/api/v1/auth/login", None, Some(json!({"identifier": u.username, "password": "password123"})))
        .await;
    assert_eq!(s, StatusCode::OK);
    v["data"]["token"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn enrollment_challenges_and_device_binding() {
    let t = TestApp::new().await;
    let alice = t.register("alice").await;
    let bob = t.register("bob").await;
    let realm = t.ok(GET, "/api/secure/v1/realm", &alice.token, None).await;
    assert_eq!(realm["mlsEnabled"], true);
    assert_eq!(realm["cipherSuite"], "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519");

    let dev = Dev::new("a1");
    // Unbound session cannot publish.
    let (s, v) = t
        .post("/api/secure/v1/key-packages/publish", &alice.token, json!({"deviceId": dev.id, "keyPackagesB64": [b64("kp")]}))
        .await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::FORBIDDEN, json!("device_not_bound")));

    // Invalid key / device id.
    let (s, _) = t
        .post("/api/secure/v1/enroll/start", &alice.token, json!({"deviceId": dev.id, "platform":"t","deviceName":"d","signingPublicKeyB64": b64("short"),"credentialB64": b64("c")}))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = t
        .post("/api/secure/v1/enroll/start", &alice.token, json!({"deviceId": "bad id!","platform":"t","deviceName":"d","signingPublicKeyB64": dev.pk(),"credentialB64": b64("c")}))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Bad signature burns the enrollment.
    let st = enroll_start(&t, &alice, &dev).await;
    let challenge = b64_decode(st["challengeB64"].as_str().unwrap()).unwrap();
    let wrong = Dev::new("x");
    let (s, v) = t
        .post("/api/secure/v1/enroll/verify", &alice.token, json!({"enrollmentId": st["enrollmentId"], "signatureB64": wrong.sign(&cat(&[ENROLL_CONTEXT, &challenge]))}))
        .await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::BAD_REQUEST, json!("invalid_signature")));
    let (s, _) = t
        .post("/api/secure/v1/enroll/verify", &alice.token, json!({"enrollmentId": st["enrollmentId"], "signatureB64": dev.sign(&cat(&[ENROLL_CONTEXT, &challenge]))}))
        .await;
    assert_eq!(s, StatusCode::GONE);
    // Signature without the domain-separation context is rejected.
    let st = enroll_start(&t, &alice, &dev).await;
    let challenge = b64_decode(st["challengeB64"].as_str().unwrap()).unwrap();
    let (s, _) = t
        .post("/api/secure/v1/enroll/verify", &alice.token, json!({"enrollmentId": st["enrollmentId"], "signatureB64": dev.sign(&challenge)}))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Expired enrollment.
    let st = enroll_start(&t, &alice, &dev).await;
    sqlx::query("UPDATE secure_enrollments SET expires_at = now() - interval '1 minute' WHERE id = $1")
        .bind(uuid(&st["enrollmentId"]))
        .execute(&t.state.db)
        .await
        .unwrap();
    let challenge = b64_decode(st["challengeB64"].as_str().unwrap()).unwrap();
    let (s, _) = t
        .post("/api/secure/v1/enroll/verify", &alice.token, json!({"enrollmentId": st["enrollmentId"], "signatureB64": dev.sign(&cat(&[ENROLL_CONTEXT, &challenge]))}))
        .await;
    assert_eq!(s, StatusCode::GONE);

    // Enrollment is bound to the session that started it.
    let other_session = new_session(&t, &alice).await;
    let st = enroll_start(&t, &alice, &dev).await;
    let challenge = b64_decode(st["challengeB64"].as_str().unwrap()).unwrap();
    let (s, _) = t
        .post("/api/secure/v1/enroll/verify", &other_session, json!({"enrollmentId": st["enrollmentId"], "signatureB64": dev.sign(&cat(&[ENROLL_CONTEXT, &challenge]))}))
        .await;
    assert_eq!(s, StatusCode::GONE);

    // Success, then reuse refused.
    let rec = enroll(&t, &alice, &dev).await;
    assert_eq!((rec["deviceId"].clone(), rec["status"].clone()), (json!(dev.id), json!("active")));
    assert_eq!(rec["userId"], alice.id.to_string());
    let sess = t.ok(GET, "/api/secure/v1/devices/session", &alice.token, None).await;
    assert_eq!(sess["deviceId"], dev.id.as_str());
    let sess = t.ok(GET, "/api/secure/v1/devices/session", &other_session, None).await;
    assert_eq!(sess["deviceId"], Value::Null);

    // Another account cannot take over the device id.
    let (s, v) = t
        .post("/api/secure/v1/enroll/start", &bob.token, json!({"deviceId": dev.id,"platform":"t","deviceName":"d","signingPublicKeyB64": dev.pk(),"credentialB64": b64("c")}))
        .await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::CONFLICT, json!("device_conflict")));

    // Challenge/prove binds a second session to the existing device.
    let ch = t.ok(POST, "/api/secure/v1/devices/challenge", &other_session, Some(json!({"deviceId": dev.id}))).await;
    let c = b64_decode(ch["challengeB64"].as_str().unwrap()).unwrap();
    let (s, _) = t
        .post("/api/secure/v1/devices/prove", &other_session, json!({"challengeId": ch["challengeId"], "signatureB64": wrong.sign(&cat(&[PROVE_CONTEXT, &c]))}))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = t
        .post("/api/secure/v1/devices/prove", &other_session, json!({"challengeId": ch["challengeId"], "signatureB64": dev.sign(&cat(&[PROVE_CONTEXT, &c]))}))
        .await;
    assert_eq!(s, StatusCode::GONE, "a failed proof consumes the challenge");
    let ch = t.ok(POST, "/api/secure/v1/devices/challenge", &other_session, Some(json!({"deviceId": dev.id}))).await;
    let c = b64_decode(ch["challengeB64"].as_str().unwrap()).unwrap();
    let proved = t
        .ok(POST, "/api/secure/v1/devices/prove", &other_session, Some(json!({"challengeId": ch["challengeId"], "signatureB64": dev.sign(&cat(&[PROVE_CONTEXT, &c]))})))
        .await;
    assert_eq!(proved["deviceId"], dev.id.as_str());
    let (s, _) = t.post("/api/secure/v1/devices/challenge", &bob.token, json!({"deviceId": dev.id})).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "cannot challenge someone else's device");

    // Revocation unbinds every session.
    t.ok(POST, "/api/secure/v1/devices/revoke", &alice.token, Some(json!({"deviceId": dev.id}))).await;
    let sess = t.ok(GET, "/api/secure/v1/devices/session", &other_session, None).await;
    assert_eq!(sess["deviceId"], Value::Null);
    let (s, _) = t.post("/api/secure/v1/key-packages/publish", &alice.token, json!({"deviceId": dev.id, "keyPackagesB64": [b64("kp")]})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn device_lists_identity_and_recovery() {
    let t = TestApp::new().await;
    let alice = t.register("alice").await;
    let bob = t.register("bob").await;
    let dev = Dev::new("a");
    let st = enroll_start(&t, &alice, &dev).await;
    let challenge = b64_decode(st["challengeB64"].as_str().unwrap()).unwrap();
    // Enrollment may carry the first device list and recovery backup.
    t.ok(
        POST,
        "/api/secure/v1/enroll/verify",
        &alice.token,
        Some(json!({"enrollmentId": st["enrollmentId"], "signatureB64": dev.sign(&cat(&[ENROLL_CONTEXT, &challenge])),
                    "deviceListB64": b64("list-v1"), "recoveryBackupB64": b64("backup-v1")})),
    )
    .await;
    let mine = t.ok(GET, "/api/secure/v1/device-lists", &alice.token, None).await;
    assert_eq!(mine["version"], 1);
    assert_eq!(mine["devices"].as_array().unwrap().len(), 1);

    let sign_list = |v: i64, list: &[u8]| {
        dev.sign(&cat(&[DEVICE_LIST_CONTEXT, alice.id.as_bytes(), &(v as u64).to_be_bytes(), &sha256(list)]))
    };
    let (s, v) = t
        .post("/api/secure/v1/device-lists", &alice.token, json!({"version": 1, "deviceListB64": b64("x"), "signatureB64": sign_list(1, b"x")}))
        .await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::CONFLICT, json!("stale_version")));
    let (s, _) = t
        .post("/api/secure/v1/device-lists", &alice.token, json!({"version": 3, "deviceListB64": b64("list-v3"), "signatureB64": sign_list(2, b"list-v3")}))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "signature must cover the version");
    let pubd = t
        .ok(POST, "/api/secure/v1/device-lists", &alice.token, Some(json!({"version": 3, "deviceListB64": b64("list-v3"), "signatureB64": sign_list(3, b"list-v3")})))
        .await;
    assert_eq!(pubd["version"], 3);
    let theirs = t.ok(GET, &format!("/api/secure/v1/users/{}/device-lists", alice.id), &bob.token, None).await;
    assert_eq!((theirs["version"].clone(), theirs["signerDeviceId"].clone()), (json!(3), json!(dev.id)));
    assert_eq!(theirs["devices"][0]["signingPublicKeyB64"], dev.pk());

    // Identity.
    let (s, _) = t.get(&format!("/api/secure/v1/identity?userId={}", alice.id), &bob.token).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let id1 = t.ok(POST, "/api/secure/v1/identity", &alice.token, Some(json!({"aikPublicKeyB64": b64("aik-1"), "identityB64": b64("id-1")}))).await;
    assert_eq!(id1["generation"], 1);
    let id1b = t.ok(POST, "/api/secure/v1/identity", &alice.token, Some(json!({"aikPublicKeyB64": b64("aik-1"), "identityB64": b64("id-1b")}))).await;
    assert_eq!((id1b["generation"].clone(), id1b["identityB64"].clone()), (json!(1), json!(b64("id-1b"))));
    let (s, v) = t.post("/api/secure/v1/identity", &alice.token, json!({"aikPublicKeyB64": b64("aik-2"), "identityB64": b64("id-2")})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::CONFLICT, json!("generation_mismatch")));
    let id2 = t
        .ok(POST, "/api/secure/v1/identity", &alice.token, Some(json!({"aikPublicKeyB64": b64("aik-2"), "identityB64": b64("id-2"), "expectedGeneration": 1})))
        .await;
    assert_eq!(id2["generation"], 2);
    let seen = t.ok(GET, &format!("/api/secure/v1/identity?userId={}", alice.id), &bob.token, None).await;
    assert_eq!(seen["aikPublicKeyB64"], b64("aik-2"));
    let me = t.ok(GET, "/api/secure/v1/identity/me", &alice.token, None).await;
    assert_eq!(me["generation"], 2);
    let (s, _) = t.post("/api/secure/v1/identity", &bob.token, json!({"aikPublicKeyB64": b64("k"), "identityB64": b64("i")})).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "identity publish requires a bound device");

    // Recovery backups.
    let r = t.ok(GET, "/api/secure/v1/identity/recovery", &alice.token, None).await;
    assert_eq!((r["version"].clone(), r["backupB64"].clone()), (json!(1), json!(b64("backup-v1"))));
    let (s, _) = t.post("/api/secure/v1/identity/recovery", &alice.token, json!({"backupB64": b64("b"), "version": 5})).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let r2 = t.ok(POST, "/api/secure/v1/identity/recovery", &alice.token, Some(json!({"backupB64": b64("backup-v2"), "version": 2}))).await;
    assert_eq!(r2["version"], 2);
    let adm = t.ok(POST, "/api/secure/v1/identity/recovery-admission", &alice.token, Some(json!({}))).await;
    assert_eq!(adm["backup"]["version"], 2);
    assert_eq!((adm["base"]["seq"].clone(), adm["base"]["headHex"].clone()), (json!(0), json!("0".repeat(64))));

    // Blocking hides device lists / identity.
    sqlx::query("INSERT INTO user_blocks (blocker_id, blocked_id) VALUES ($1, $2)").bind(alice.id).bind(bob.id).execute(&t.state.db).await.unwrap();
    let (s, _) = t.get(&format!("/api/secure/v1/users/{}/device-lists", alice.id), &bob.token).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

fn head(prev: &[u8], seq: i64, kind: &str, subject: &str, payload: &[u8]) -> Vec<u8> {
    sha256(cat(&[prev, &(seq as u64).to_be_bytes(), kind.as_bytes(), &[0], subject.as_bytes(), &[0], payload]))
}

#[tokio::test]
async fn ordered_admission_chain() {
    let t = TestApp::new().await;
    let alice = t.register("alice").await;
    let bob = t.register("bob").await;
    let d1 = Dev::new("a1");
    enroll(&t, &alice, &d1).await;
    let base = t.ok(GET, "/api/secure/v1/ordered-admissions/base", &alice.token, None).await;
    assert_eq!(base["seq"], 0);
    let zero = "0".repeat(64);

    let prep = t
        .ok(POST, "/api/secure/v1/ordered-proposals/prepare", &alice.token, Some(json!({"kind":"admit","subjectDeviceId": d1.id,"payloadB64": b64("admit-1"),"baseSeq":0,"baseHeadHex": zero})))
        .await;
    let pid = uuid(&prep["proposalId"]);
    let h1 = head(&[0u8; 32], 1, "admit", &d1.id, b"admit-1");
    assert_eq!(prep["headHex"], hex::encode(&h1));
    let expected = cat(&[ORDERED_CONTEXT, pid.as_bytes(), alice.id.as_bytes(), &1u64.to_be_bytes(), &[0u8; 32], &h1]);
    assert_eq!(b64_decode(prep["signingPayloadB64"].as_str().unwrap()).unwrap(), expected, "documented canonical bytes");

    let (s, _) = t.post("/api/secure/v1/ordered-proposals/publish", &alice.token, json!({"proposalId": pid, "signatureB64": Dev::new("x").sign(&expected)})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let pubd = t.ok(POST, "/api/secure/v1/ordered-proposals/publish", &alice.token, Some(json!({"proposalId": pid, "signatureB64": d1.sign(&expected)}))).await;
    assert_eq!((pubd["entry"]["seq"].clone(), pubd["entry"]["headHex"].clone()), (json!(1), json!(hex::encode(&h1))));
    assert_eq!(pubd["entry"]["prevHeadHex"], zero);
    // Idempotent republish.
    let again = t.ok(POST, "/api/secure/v1/ordered-proposals/publish", &alice.token, Some(json!({"proposalId": pid, "signatureB64": d1.sign(&expected)}))).await;
    assert_eq!(again["entry"]["seq"], 1);

    // Stale base at prepare time.
    let (s, v) = t
        .post("/api/secure/v1/ordered-proposals/prepare", &alice.token, json!({"kind":"admit","subjectDeviceId": d1.id,"payloadB64": b64("x"),"baseSeq":0,"baseHeadHex": zero}))
        .await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::CONFLICT, json!("stale_base")));

    // Second device; two racing proposals from the same base: the loser is superseded.
    let d2 = Dev::new("a2");
    enroll(&t, &alice, &d2).await; // this session is now bound to d2
    let h1hex = hex::encode(&h1);
    let p_a = t
        .ok(POST, "/api/secure/v1/ordered-proposals/prepare", &alice.token, Some(json!({"kind":"admit","subjectDeviceId": d2.id,"payloadB64": b64("admit-2"),"baseSeq":1,"baseHeadHex": h1hex})))
        .await;
    let p_b = t
        .ok(POST, "/api/secure/v1/ordered-proposals/prepare", &alice.token, Some(json!({"kind":"rotate","subjectDeviceId": d2.id,"payloadB64": b64("rot"),"baseSeq":1,"baseHeadHex": h1hex})))
        .await;
    let sig = |p: &Value| d2.sign(&b64_decode(p["signingPayloadB64"].as_str().unwrap()).unwrap());
    let a = t.ok(POST, "/api/secure/v1/ordered-proposals/publish", &alice.token, Some(json!({"proposalId": p_a["proposalId"], "signatureB64": sig(&p_a)}))).await;
    assert_eq!(a["entry"]["seq"], 2);
    let (s, v) = t.post("/api/secure/v1/ordered-proposals/publish", &alice.token, json!({"proposalId": p_b["proposalId"], "signatureB64": sig(&p_b)})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::CONFLICT, json!("stale_base")));
    let rec = t.ok(GET, &format!("/api/secure/v1/ordered-proposals/recover?proposalId={}", p_b["proposalId"].as_str().unwrap()), &alice.token, None).await;
    assert_eq!(rec["proposal"]["status"], "superseded");
    let rec = t.ok(GET, &format!("/api/secure/v1/ordered-proposals/recover?proposalId={}", p_a["proposalId"].as_str().unwrap()), &alice.token, None).await;
    assert_eq!((rec["proposal"]["status"].clone(), rec["entry"]["seq"].clone()), (json!("published"), json!(2)));

    // A `remove` entry revokes the subject device.
    let base = t.ok(GET, "/api/secure/v1/ordered-admissions/base", &alice.token, None).await;
    let p_r = t
        .ok(POST, "/api/secure/v1/ordered-proposals/prepare", &alice.token, Some(json!({"kind":"remove","subjectDeviceId": d1.id,"payloadB64": b64("rm"),"baseSeq": base["seq"],"baseHeadHex": base["headHex"]})))
        .await;
    t.ok(POST, "/api/secure/v1/ordered-proposals/publish", &alice.token, Some(json!({"proposalId": p_r["proposalId"], "signatureB64": sig(&p_r)}))).await;
    let status: String = sqlx::query_scalar("SELECT status FROM secure_devices WHERE device_id = $1").bind(&d1.id).fetch_one(&t.state.db).await.unwrap();
    assert_eq!(status, "revoked");

    // Anyone (not blocked) can audit the chain; it links prev → head.
    let list = t.ok(GET, &format!("/api/secure/v1/ordered-admissions?userId={}", alice.id), &bob.token, None).await;
    let entries = list.as_array().unwrap();
    assert_eq!(entries.len(), 3);
    for w in entries.windows(2) {
        assert_eq!(w[1]["prevHeadHex"], w[0]["headHex"]);
    }
    let after = t.ok(GET, &format!("/api/secure/v1/ordered-admissions?userId={}&after=2", alice.id), &bob.token, None).await;
    assert_eq!(after.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn key_packages_and_single_consumption_reservations() {
    let t = TestApp::new().await;
    let alice = t.register("alice").await;
    let bob = t.register("bob").await;
    let carol = t.register("carol").await;
    let dave = t.register("dave").await;
    let mallory = t.register("mallory").await;
    let da = Dev::new("a");
    enroll(&t, &alice, &da).await;

    let first = b64("kp-dup");
    let r = t
        .ok(POST, "/api/secure/v1/key-packages/publish", &alice.token, Some(json!({"deviceId": da.id, "keyPackagesB64": [first, b64("kp-2"), b64("kp-3")]})))
        .await;
    assert_eq!((r["published"].clone(), r["available"].clone()), (json!(3), json!(3)));
    let r = t.ok(POST, "/api/secure/v1/key-packages/publish", &alice.token, Some(json!({"deviceId": da.id, "keyPackagesB64": [b64("kp-dup")]}))).await;
    assert_eq!((r["published"].clone(), r["duplicates"].clone()), (json!(0), json!(1)));
    let (s, _) = t.post("/api/secure/v1/key-packages/publish", &alice.token, json!({"deviceId": da.id, "keyPackagesB64": ["***"]})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let inv = t.ok(GET, "/api/secure/v1/key-packages/inventory", &alice.token, None).await;
    assert_eq!((inv[0]["deviceId"].clone(), inv[0]["available"].clone()), (json!(da.id), json!(3)));
    let own = t.ok(GET, "/api/secure/v1/key-packages/recover", &alice.token, None).await;
    assert_eq!(own.as_array().unwrap().len(), 3);

    // Bob reserves; idempotent per reservationKey.
    let res = t.ok(POST, "/api/secure/v1/dm-key-reservations/reserve", &bob.token, Some(json!({"targetUserIds": [alice.id], "reservationKey": "k1"}))).await;
    assert_eq!(res["created"], true);
    let list = res["reservations"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["targetDeviceId"], da.id.as_str());
    let kp1 = list[0]["keyPackage"]["id"].clone();
    let again = t.ok(POST, "/api/secure/v1/dm-key-reservations/reserve", &bob.token, Some(json!({"targetUserIds": [alice.id], "reservationKey": "k1"}))).await;
    assert_eq!((again["created"].clone(), again["reservations"][0]["keyPackage"]["id"].clone()), (json!(false), kp1.clone()));
    let rec = t.ok(GET, "/api/secure/v1/dm-key-reservations/recover?reservationKey=k1", &bob.token, None).await;
    assert_eq!(rec["reservations"][0]["keyPackage"]["id"], kp1);
    let (s, _) = t.get("/api/secure/v1/dm-key-reservations/recover?reservationKey=nope", &bob.token).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Concurrent reservers never share a package.
    let (c, d) = tokio::join!(
        t.post("/api/secure/v1/dm-key-reservations/reserve", &carol.token, json!({"targetUserIds": [alice.id], "reservationKey": "kc"})),
        t.post("/api/secure/v1/dm-key-reservations/reserve", &dave.token, json!({"targetUserIds": [alice.id], "reservationKey": "kd"})),
    );
    assert_eq!((c.0, d.0), (StatusCode::OK, StatusCode::OK));
    let kc = c.1["data"]["reservations"][0]["keyPackage"]["id"].clone();
    let kd = d.1["data"]["reservations"][0]["keyPackage"]["id"].clone();
    assert!(kc.is_string() && kd.is_string());
    let ids: HashSet<String> = [&kp1, &kc, &kd].iter().map(|v| v.as_str().unwrap().to_string()).collect();
    assert_eq!(ids.len(), 3, "each package handed out exactly once");

    // Exhausted inventory → reported as missing.
    let res = t.ok(POST, "/api/secure/v1/dm-key-reservations/reserve", &mallory.token, Some(json!({"targetUserIds": [alice.id], "reservationKey": "km"}))).await;
    assert_eq!(res["reservations"].as_array().unwrap().len(), 0);
    assert_eq!(res["missingDevices"][0]["deviceId"], da.id.as_str());
    let dup: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM (SELECT key_package_id FROM secure_key_reservations GROUP BY key_package_id HAVING count(*) > 1) x",
    )
    .fetch_one(&t.state.db)
    .await
    .unwrap();
    assert_eq!(dup, 0);
    let inv = t.ok(GET, "/api/secure/v1/key-packages/inventory", &alice.token, None).await;
    assert_eq!((inv[0]["available"].clone(), inv[0]["reserved"].clone()), (json!(0), json!(3)));

    // Many concurrent reservers over a larger pool: still no double handout.
    publish_kps(&t, &alice, &da, 8).await;
    let users = [&bob, &carol, &dave, &mallory];
    let futs = users
        .iter()
        .enumerate()
        .map(|(i, u)| t.post("/api/secure/v1/dm-key-reservations/reserve", &u.token, json!({"targetUserIds": [alice.id], "reservationKey": format!("burst-{i}")})));
    let results = join_all(futs).await;
    let ids: Vec<String> = results.iter().map(|(s, v)| {
        assert_eq!(*s, StatusCode::OK, "{v}");
        v["data"]["reservations"][0]["keyPackage"]["id"].as_str().unwrap().to_string()
    }).collect();
    assert_eq!(ids.iter().collect::<HashSet<_>>().len(), ids.len());

    // Blocked users cannot reserve.
    sqlx::query("INSERT INTO user_blocks (blocker_id, blocked_id) VALUES ($1, $2)").bind(alice.id).bind(mallory.id).execute(&t.state.db).await.unwrap();
    let (s, _) = t.post("/api/secure/v1/dm-key-reservations/reserve", &mallory.token, json!({"targetUserIds": [alice.id], "reservationKey": "kb"})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn dm_group_full_roundtrip_with_ordering() {
    let t = TestApp::new().await;
    let alice = t.register("alice").await;
    let bob = t.register("bob").await;
    let carol = t.register("carol").await;
    let (da, db_) = (Dev::new("a"), Dev::new("b"));
    enroll(&t, &alice, &da).await;
    enroll(&t, &bob, &db_).await;
    publish_kps(&t, &bob, &db_, 2).await;
    let conv = t.direct(&alice, &bob).await;

    // Outsider sees nothing.
    let (s, _) = t.post("/api/secure/v1/dm-groups/accept", &carol.token, json!({"conversationId": conv, "mlsGroupId": "g-1"})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = t.post("/api/secure/v1/dm-groups/resolve", &alice.token, json!({"conversationId": conv})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let acc = t.ok(POST, "/api/secure/v1/dm-groups/accept", &alice.token, Some(json!({"conversationId": conv, "mlsGroupId": "g-1"}))).await;
    assert_eq!((acc["created"].clone(), acc["group"]["epoch"].clone()), (json!(true), json!(0)));
    let (s, v) = t.post("/api/secure/v1/dm-groups/accept", &bob.token, json!({"conversationId": conv, "mlsGroupId": "g-2"})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::CONFLICT, json!("group_conflict")));
    let acc = t.ok(POST, "/api/secure/v1/dm-groups/accept", &bob.token, Some(json!({"conversationId": conv, "mlsGroupId": "g-1"}))).await;
    assert_eq!(acc["created"], false);
    let g = t.ok(POST, "/api/secure/v1/dm-groups/resolve", &bob.token, Some(json!({"conversationId": conv}))).await;
    assert_eq!((g["mlsGroupId"].clone(), g["creatorDeviceId"].clone()), (json!("g-1"), json!(da.id)));
    let mode: String = sqlx::query_scalar("SELECT encryption_mode FROM dm_conversations WHERE id = $1").bind(conv).fetch_one(&t.state.db).await.unwrap();
    assert_eq!(mode, "openmls-v1");

    // Membership state + packages for adding Bob.
    let ms = t.ok(GET, &format!("/api/secure/v1/dm-groups/members/state?conversationId={conv}"), &alice.token, None).await;
    assert_eq!(ms["members"].as_array().unwrap().len(), 2);
    let pk = t
        .ok(POST, "/api/secure/v1/dm-groups/members/packages", &alice.token, Some(json!({"conversationId": conv, "userIds": [bob.id], "reservationKey": "add-bob"})))
        .await;
    assert_eq!(pk["reservations"][0]["targetDeviceId"], db_.id.as_str());
    let (s, _) = t
        .post("/api/secure/v1/dm-groups/members/packages", &alice.token, json!({"conversationId": conv, "userIds": [carol.id], "reservationKey": "x"}))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Commit with a welcome for Bob's device → epoch 1.
    let mut commit = env(conv, "g-1", 0, &da, "commit", "commit-0", Some("c0"));
    commit["welcomeTargets"] = json!([{"recipientUserId": bob.id, "recipientDeviceId": db_.id, "welcomeB64": b64("welcome-for-bob")}]);
    let c = t.ok(POST, "/api/secure/v1/dm-groups/members/publish", &alice.token, Some(commit.clone())).await;
    assert_eq!((c["envelope"]["seq"].clone(), c["envelope"]["epoch"].clone(), c["epoch"].clone()), (json!(1), json!(0), json!(1)));
    let mut bad = env(conv, "g-1", 1, &da, "commit", "c", None);
    bad["welcomeTargets"] = json!([{"recipientUserId": carol.id, "recipientDeviceId": "dev-carol-xxxx", "welcomeB64": b64("w")}]);
    let (s, _) = t.post("/api/secure/v1/dm-groups/members/publish", &alice.token, bad).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "welcomes only for participant devices");
    let w = t.ok(GET, "/api/secure/v1/dm-groups/members/welcome", &bob.token, None).await;
    assert_eq!(w.as_array().unwrap().len(), 1);
    assert_eq!((w[0]["welcomeB64"].clone(), w[0]["epoch"].clone(), w[0]["logSeq"].clone()), (json!(b64("welcome-for-bob")), json!(1), json!(1)));
    let (s, _) = t.get(&format!("/api/secure/v1/dm-groups/members/welcome?deviceId={}", db_.id), &alice.token).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Epoch enforcement and idempotency.
    let (s, v) = t.post("/api/secure/v1/dm-groups/text/publish", &alice.token, env(conv, "g-1", 0, &da, "application", "old", None)).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::CONFLICT, json!("epoch_mismatch")));
    let (s, v) = t.post("/api/secure/v1/dm-groups/text/publish", &alice.token, env(conv, "g-9", 1, &da, "application", "x", None)).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::CONFLICT, json!("group_mismatch")));
    let (s, _) = t.post("/api/secure/v1/dm-groups/text/publish", &alice.token, env(conv, "g-1", 1, &da, "commit", "x", None)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "text/publish only accepts application envelopes");
    let m1 = t.ok(POST, "/api/secure/v1/dm-groups/text/publish", &alice.token, Some(env(conv, "g-1", 1, &da, "application", "hello bob", Some("n1")))).await;
    assert_eq!((m1["envelope"]["seq"].clone(), m1["created"].clone()), (json!(2), json!(true)));
    let replay = t.ok(POST, "/api/secure/v1/dm-groups/text/publish", &alice.token, Some(env(conv, "g-1", 1, &da, "application", "hello bob", Some("n1")))).await;
    assert_eq!((replay["envelope"]["seq"].clone(), replay["created"].clone()), (json!(2), json!(false)));
    let rec = t.ok(GET, &format!("/api/secure/v1/dm-groups/text/recover?conversationId={conv}&clientNonce=n1"), &alice.token, None).await;
    assert_eq!(rec["seq"], 2);
    // Replaying the commit nonce is also idempotent even though the epoch moved on.
    let c2 = t.ok(POST, "/api/secure/v1/dm-groups/members/publish", &alice.token, Some(commit)).await;
    assert_eq!((c2["envelope"]["seq"].clone(), c2["created"].clone()), (json!(1), json!(false)));

    // Device binding: Bob cannot send as Alice's device; an unbound session cannot send.
    let (s, v) = t.post("/api/secure/v1/dm-groups/text/publish", &bob.token, env(conv, "g-1", 1, &da, "application", "spoof", None)).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::FORBIDDEN, json!("device_not_bound")));
    let unbound = new_session(&t, &bob).await;
    let (s, _) = t.post("/api/secure/v1/dm-groups/text/publish", &unbound, env(conv, "g-1", 1, &db_, "application", "x", None)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = t.get(&format!("/api/secure/v1/dm-groups/receive?conversationId={conv}"), &carol.token).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Concurrent publishers → strictly monotonic, gap-free seq.
    let mut futs = Vec::new();
    for i in 0..10 {
        futs.push(t.post("/api/secure/v1/dm-groups/text/publish", &alice.token, env(conv, "g-1", 1, &da, "application", &format!("a{i}"), Some(&format!("a{i}")))));
        futs.push(t.post("/api/secure/v1/dm-groups/text/publish", &bob.token, env(conv, "g-1", 1, &db_, "application", &format!("b{i}"), Some(&format!("b{i}")))));
    }
    let results = join_all(futs).await;
    let mut seqs: Vec<i64> = results
        .iter()
        .map(|(s, v)| {
            assert_eq!(*s, StatusCode::OK, "{v}");
            v["data"]["envelope"]["seq"].as_i64().unwrap()
        })
        .collect();
    seqs.sort();
    assert_eq!(seqs, (3..=22).collect::<Vec<i64>>());

    let all = t.ok(GET, &format!("/api/secure/v1/dm-groups/receive?conversationId={conv}&limit=500"), &bob.token, None).await;
    let entries = all["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 22);
    for (i, e) in entries.iter().enumerate() {
        assert_eq!(e["seq"], json!(i as i64 + 1));
    }
    assert_eq!((all["lastSeq"].clone(), all["epoch"].clone()), (json!(22), json!(1)));
    let text = t.ok(GET, &format!("/api/secure/v1/dm-groups/text/read?conversationId={conv}&after=0&limit=5"), &bob.token, None).await;
    assert_eq!(text["entries"][0]["seq"], 2, "commits are excluded from text/read");
    assert_eq!(text["entries"].as_array().unwrap().len(), 5);
    assert_eq!(text["hasMore"], true);
    assert_eq!(text["entries"][0]["payloadB64"], b64("hello bob"));

    // Epoch proofs.
    let (s, _) = t.post("/api/secure/v1/dm-groups/proof/publish", &bob.token, json!({"conversationId": conv, "epoch": 0, "proofB64": b64("p0")})).await;
    assert_eq!(s, StatusCode::CONFLICT);
    let p = t.ok(POST, "/api/secure/v1/dm-groups/proof/publish", &bob.token, Some(json!({"conversationId": conv, "epoch": 1, "proofB64": b64("p1")}))).await;
    assert_eq!(p["publisherDeviceId"], db_.id.as_str());
    t.ok(POST, "/api/secure/v1/dm-groups/proof/publish", &alice.token, Some(json!({"conversationId": conv, "epoch": 1, "proofB64": b64("p1")}))).await;
    let (s, v) = t.post("/api/secure/v1/dm-groups/proof/publish", &alice.token, json!({"conversationId": conv, "epoch": 1, "proofB64": b64("other")})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::CONFLICT, json!("proof_conflict")));
    let pr = t.ok(GET, &format!("/api/secure/v1/dm-groups/proof/recover?conversationId={conv}"), &alice.token, None).await;
    assert_eq!(pr["proofB64"], b64("p1"));

    let rv = t.ok(GET, &format!("/api/secure/v1/dm-groups/recover?conversationId={conv}"), &bob.token, None).await;
    assert_eq!((rv["group"]["lastSeq"].clone(), rv["proof"]["epoch"].clone()), (json!(22), json!(1)));
    assert_eq!(rv["welcomes"].as_array().unwrap().len(), 1);

    // Blocking stops further publishing in the 1:1 conversation.
    sqlx::query("INSERT INTO user_blocks (blocker_id, blocked_id) VALUES ($1, $2)").bind(bob.id).bind(alice.id).execute(&t.state.db).await.unwrap();
    let (s, v) = t.post("/api/secure/v1/dm-groups/text/publish", &alice.token, env(conv, "g-1", 1, &da, "application", "x", None)).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::FORBIDDEN, json!("blocked")));
}

#[tokio::test]
async fn encrypted_blobs_presign_upload_confirm_fetch() {
    let t = TestApp::new().await;
    let alice = t.register("alice").await;
    let bob = t.register("bob").await;
    let carol = t.register("carol").await;
    let da = Dev::new("a");
    enroll(&t, &alice, &da).await;
    let conv = t.direct(&alice, &bob).await;
    let blob = b"\x00\x01ciphertext-bytes\xff".to_vec();
    let sha = kachd_server::util::sha256_hex(&blob);

    let (s, _) = t.post("/api/secure/v1/dm-groups/blobs/presign", &alice.token, json!({"conversationId": conv, "sizeBytes": blob.len(), "sha256Hex": ""})).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = t.post("/api/secure/v1/dm-groups/blobs/presign", &carol.token, json!({"conversationId": conv, "sizeBytes": blob.len(), "sha256Hex": sha})).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let p = t.ok(POST, "/api/secure/v1/dm-groups/blobs/presign", &alice.token, Some(json!({"conversationId": conv, "sizeBytes": blob.len(), "sha256Hex": sha}))).await;
    let blob_id = p["blobId"].as_str().unwrap().to_string();
    let (s, v) = t.post("/api/secure/v1/dm-groups/blobs/confirm", &alice.token, json!({"blobId": blob_id})).await;
    assert_eq!((s, v["error"]["code"].clone()), (StatusCode::CONFLICT, json!("not_uploaded")));
    let (s, _, _) = t.get_bytes(&format!("/api/secure/v1/dm-groups/blobs/fetch?blobId={blob_id}"), &bob.token).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "unconfirmed blobs are not fetchable");

    let (s, v) = t.put_bytes(p["uploadUrl"].as_str().unwrap(), blob.clone()).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["data"]["kind"], "mls_blob");
    let (s, _) = t.post("/api/secure/v1/dm-groups/blobs/confirm", &bob.token, json!({"blobId": blob_id})).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "only the uploader confirms");
    let c = t.ok(POST, "/api/secure/v1/dm-groups/blobs/confirm", &alice.token, Some(json!({"blobId": blob_id}))).await;
    assert_eq!((c["status"].clone(), c["sha256Hex"].clone()), (json!("confirmed"), json!(sha)));

    let (s, headers, bytes) = t.get_bytes(&format!("/api/secure/v1/dm-groups/blobs/fetch?blobId={blob_id}"), &bob.token).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(bytes, blob);
    assert_eq!(headers["x-kachd-sha256"], sha.as_str());
    assert_eq!(headers["content-type"], "application/octet-stream");
    let (s, _, _) = t.get_bytes(&format!("/api/secure/v1/dm-groups/blobs/fetch?blobId={blob_id}"), &carol.token).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn websocket_receives_mls_envelopes() {
    let t = TestApp::new().await;
    let alice = t.register("alice").await;
    let bob = t.register("bob").await;
    let da = Dev::new("a");
    enroll(&t, &alice, &da).await;
    let conv = t.direct(&alice, &bob).await;
    t.ok(POST, "/api/secure/v1/dm-groups/accept", &alice.token, Some(json!({"conversationId": conv, "mlsGroupId": "ws-g"}))).await;
    let addr = t.serve().await;
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/api/v1/ws?token={}", bob.token)).await.unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    // Wait for `ready` so the connection is registered before publishing.
    loop {
        let m = tokio::time::timeout_at(deadline, ws.next()).await.unwrap().unwrap().unwrap();
        if let tokio_tungstenite::tungstenite::Message::Text(txt) = m {
            if serde_json::from_str::<Value>(&txt).unwrap()["type"] == "ready" {
                break;
            }
        }
    }
    let sent = t.ok(POST, "/api/secure/v1/dm-groups/text/publish", &alice.token, Some(env(conv, "ws-g", 0, &da, "application", "ciphertext", Some("w1")))).await;
    loop {
        let m = tokio::time::timeout_at(deadline, ws.next()).await.expect("mls envelope over websocket").unwrap().unwrap();
        if let tokio_tungstenite::tungstenite::Message::Text(txt) = m {
            let v: Value = serde_json::from_str(&txt).unwrap();
            if v["type"] == "mls_envelope_received" {
                assert_eq!(v["envelope"]["seq"], sent["envelope"]["seq"]);
                assert_eq!(v["envelope"]["payloadB64"], b64("ciphertext"));
                assert_eq!(v["envelope"]["senderDeviceId"], da.id.as_str());
                break;
            }
        }
    }
}
