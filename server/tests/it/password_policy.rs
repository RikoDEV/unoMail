//! The password rules administrators set in Server settings, and where they apply.

use crate::common;

use axum::http::StatusCode;
use common::{Api, PASSWORD, TestEnv};
use serde_json::json;
use unomail::auth::Role;

#[tokio::test]
async fn new_passwords_follow_the_settings() {
    let env = TestEnv::start().await;
    env.domain("example.org").await;
    env.account("bob@example.org").await;
    env.account_with("admin@example.org", Role::SuperAdmin, None).await;
    let bob = Api::logged_in(&env, "bob@example.org").await;
    let admin = Api::logged_in(&env, "admin@example.org").await;

    // The defaults: ten characters, nothing about kinds, weak passwords refused.
    let policy = bob.get("/api/me/password-policy").await.body;
    assert_eq!((policy["min_length"].clone(), policy["reject_weak"].clone(), policy["digit"].clone()), (json!(10), json!(true), json!(false)));
    let create = |email: &str, password: &str| json!({ "email": email, "password": password });
    for weak in ["password123", "qwertyuiop", "aaaaaaaaaaaa", "carolcarol-2024"] {
        let refused = admin.post("/api/accounts", create("carol@example.org", weak)).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{weak}");
        assert!(refused.text.contains("too easy to guess"), "{}", refused.text);
    }
    assert_eq!(admin.post("/api/accounts", create("carol@example.org", "tulip-Harbor-47")).await.status, StatusCode::OK);

    // Stricter rules apply to creating, resetting and changing alike.
    let strict = json!({ "password_min_length": 14, "password_require_uppercase": true, "password_require_digit": true, "password_require_symbol": true, "password_require_lowercase": true });
    assert_eq!(admin.patch("/api/settings", strict).await.status, StatusCode::OK);
    let policy = bob.get("/api/me/password-policy").await.body;
    assert_eq!((policy["min_length"].clone(), policy["symbol"].clone(), policy["uppercase"].clone()), (json!(14), json!(true), json!(true)));
    for (password, why) in [("Tulip-Har-47", "at least 14"), ("tulip-harbor-field-47", "uppercase"), ("Tulip-Harbor-Field", "digit"), ("TulipHarborField47", "symbol")] {
        let refused = admin.post("/api/accounts", create("dave@example.org", password)).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{password}");
        assert!(refused.text.contains(why), "{password}: {}", refused.text);
    }
    let changed = bob.post("/api/auth/password", json!({ "current_password": PASSWORD, "new_password": "tulip-harbor-field-47" })).await;
    assert_eq!(changed.status, StatusCode::BAD_REQUEST, "{}", changed.text);
    let changed = bob.post("/api/auth/password", json!({ "current_password": PASSWORD, "new_password": "Tulip-Harbor-Field-47!" })).await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.text);
    let carol_id = admin.get("/api/accounts?q=carol").await.body["items"][0]["id"].clone();
    assert_eq!(admin.patch(&format!("/api/accounts/{carol_id}"), json!({ "password": "short" })).await.status, StatusCode::BAD_REQUEST);

    // The weak-password check can be switched off; the rest stays.
    assert_eq!(admin.patch("/api/settings", json!({ "password_reject_weak": false })).await.status, StatusCode::OK);
    assert_eq!(admin.post("/api/accounts", create("erin@example.org", "Password-1234!")).await.status, StatusCode::OK);
    assert_eq!(admin.patch("/api/settings", json!({ "password_min_length": 3 })).await.status, StatusCode::BAD_REQUEST, "below the floor");
}
