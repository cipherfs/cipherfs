//! Authenticated retention settings, explicit purges and cancellation.
#![allow(clippy::unwrap_used)]
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use cipherfs::core::Vault;
use cipherfs::serve::{
    AppState,
    api::sync::InternalSyncState,
    auth::jwt::{self, JWTClaims},
    create_router,
};
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::sync::Mutex;
use tower::ServiceExt;
async fn call(
    app: &Router,
    token: &str,
    method: Method,
    uri: &str,
    body: Value,
) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}
#[tokio::test]
async fn retention_routes_preserve_current_and_tombstone_and_cancel_pending_proposals() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault");
    let v = Vault::create(&path, "pw").unwrap();
    v.write_file("f", b"old").unwrap();
    v.write_file("f", b"new").unwrap();
    let current = v.head("f").unwrap().version.to_string();
    v.flush_pending_records().unwrap();
    let own = v.device_id().unwrap();
    let seq = v
        .local_frontier()
        .unwrap()
        .iter()
        .find(|f| f.device == own)
        .unwrap()
        .seq;
    v.mark_published(seq).unwrap();
    let observer = v.clone();
    let secret = "retention-test-secret-with-at-least-thirty-two-bytes";
    let token = jwt::encode(
        &JWTClaims {
            sub: "session".into(),
            exp: (jiff::Timestamp::now().as_second() + 3600) as usize,
        },
        secret,
    )
    .unwrap();
    let app = create_router(AppState {
        vault_path: path,
        vault: Arc::new(Mutex::new(Some(v))),
        jwt_secret: agent_first_data::secret::SecretString::new(secret),
        auth_session: Arc::new(Mutex::new(Some("session".into()))),
        auth_lifecycle: Default::default(),
        local_api: Default::default(),
        uploads: Default::default(),
        sync_state: Arc::new(Mutex::new(InternalSyncState::new())),
    });
    assert_eq!(
        call(
            &app,
            "invalid",
            Method::GET,
            "/api/v1/retention",
            Value::Null
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let (status, policy) = call(&app, &token, Method::GET, "/api/v1/retention", Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(policy["grace_ms"], 30 * 86_400_000u64);
    let policy = json!({"version_max_age_ms":500u64 * 86_400_000,"trash_max_age_ms":600u64 * 86_400_000,"min_versions_per_file":2,"grace_ms":30u64 * 86_400_000,"local_drop_margin_ms":86_400_000u64,"store_gc_delay_ms":7u64 * 86_400_000});
    assert_eq!(
        call(
            &app,
            &token,
            Method::PUT,
            "/api/v1/retention",
            policy.clone()
        )
        .await
        .1,
        policy
    );
    assert_eq!(
        call(
            &app,
            &token,
            Method::POST,
            "/api/v1/retention/version/purge",
            json!({"target":current})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let (status, purge) = call(
        &app,
        &token,
        Method::POST,
        "/api/v1/retention/history/purge",
        json!({"target":"f"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let id = purge["retirement_id"].as_str().unwrap();
    assert_eq!(
        id.parse::<cipherfs::core::RetirementId>()
            .unwrap()
            .to_string(),
        id
    );
    let (_, list) = call(
        &app,
        &token,
        Method::GET,
        "/api/v1/retention/retirements",
        Value::Null,
    )
    .await;
    assert_eq!(list[0]["state"], "pending");
    // Grace starts at the first anchor that confirms the proposal; until one
    // does, the route reports both its start and its end as open.
    assert_eq!(list[0]["pending_since_epoch_ms"].as_u64(), Some(u64::MAX));
    assert_eq!(list[0]["effect_epoch_ms"].as_u64(), Some(u64::MAX));
    assert!(list[0]["rejected_targets"].as_array().unwrap().is_empty());
    assert_eq!(
        call(
            &app,
            &token,
            Method::POST,
            "/api/v1/retention/retirements/cancel",
            json!({"id":id})
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &app,
            &token,
            Method::GET,
            "/api/v1/retention/retirements",
            Value::Null
        )
        .await
        .1[0]["state"],
        "cancelled"
    );
    observer.delete_file("f").unwrap();
    observer.flush_pending_records().unwrap();
    let seq = observer
        .local_frontier()
        .unwrap()
        .iter()
        .find(|f| f.device == own)
        .unwrap()
        .seq;
    observer.mark_published(seq).unwrap();
    assert_eq!(
        call(
            &app,
            &token,
            Method::POST,
            "/api/v1/retention/trash/purge",
            json!({"target":"f"})
        )
        .await
        .0,
        StatusCode::OK
    );
    assert!(
        observer
            .file_history("f")
            .unwrap()
            .iter()
            .any(|v| v.is_current && v.is_tombstone)
    );
}

#[tokio::test]
async fn management_policy_routes_require_auth_and_validate_before_publication() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault");
    let vault = Vault::create(&path, "pw").unwrap();
    let observer = vault.clone();
    let secret = "policy-test-secret-with-at-least-thirty-two-bytes";
    let token = jwt::encode(
        &JWTClaims {
            sub: "session".into(),
            exp: (jiff::Timestamp::now().as_second() + 3600) as usize,
        },
        secret,
    )
    .unwrap();
    let app = create_router(AppState {
        vault_path: path,
        vault: Arc::new(Mutex::new(Some(vault))),
        jwt_secret: agent_first_data::secret::SecretString::new(secret),
        auth_session: Arc::new(Mutex::new(Some("session".into()))),
        auth_lifecycle: Default::default(),
        local_api: Default::default(),
        uploads: Default::default(),
        sync_state: Arc::new(Mutex::new(InternalSyncState::new())),
    });
    assert_eq!(
        call(&app, "bad", Method::GET, "/api/v1/policy", Value::Null)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let (status, policy) = call(&app, &token, Method::GET, "/api/v1/policy", Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        policy,
        json!({"key_epoch_rotation_ms": 0, "recovery_notice_ms": 604800000u64,
            "time_epoch_ms": 0,
            "local_only_patterns": [], "local_only_rule_files": []})
    );
    let (status, policy) = call(
        &app,
        &token,
        Method::PUT,
        "/api/v1/policy",
        json!({"key_epoch_rotation_ms": 7776000000u64, "recovery_notice_ms": 604800000u64}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(policy["key_epoch_rotation_ms"], 90 * cipherfs::core::DAY_MS);
    let stored = observer.vault_policy().unwrap();
    assert_eq!(
        policy,
        json!({
            "key_epoch_rotation_ms": stored.key_epoch_rotation_ms,
            "recovery_notice_ms": stored.recovery_notice_ms,
            "time_epoch_ms": 0,
            "local_only_patterns": stored.local_only_patterns,
            "local_only_rule_files": stored.local_only_rule_files,
        })
    );
    assert_eq!(
        call(
            &app,
            &token,
            Method::PUT,
            "/api/v1/policy",
            json!({"key_epoch_rotation_ms": 86400000u64, "recovery_notice_ms": 0})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(
            &app,
            &token,
            Method::PUT,
            "/api/v1/policy",
            json!({"key_epoch_rotation_ms": 86400000u64, "recovery_notice_ms": 604800000u64, "time_epoch_ms": 1})
        )
        .await
        .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    assert_eq!(observer.vault_policy().unwrap(), stored);
}

#[tokio::test]
async fn recovery_notice_routes_preserve_local_decision_and_explicit_objection() {
    use cipherfs::core::{index::ImportOutcome, vault::Clock};
    use std::sync::atomic::{AtomicU64, Ordering};
    struct TestClock(AtomicU64);
    impl Clock for TestClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }
    fn pull(from: &Vault, to: &Vault) {
        let mut pending = from
            .export_segments_since(&[])
            .unwrap()
            .into_iter()
            .map(|(_, bytes)| bytes)
            .collect::<Vec<_>>();
        for _ in 0..20 {
            let before = pending.len();
            pending.retain(|bytes| {
                matches!(
                    to.import_segment(bytes).unwrap(),
                    ImportOutcome::Deferred { .. }
                )
            });
            if pending.len() == before {
                break;
            }
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let start_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(1_700_000_000_000, |d| d.as_millis() as u64);
    let clock = Arc::new(TestClock(AtomicU64::new(start_ms)));
    let a = Vault::create_with_clock(dir.path().join("a"), "pw", clock.clone()).unwrap();
    let key = a.set_up_recovery_key().unwrap();
    let r = Vault::join_with_recovery_key(
        dir.path().join("r"),
        "pw",
        "r",
        &a.init_info().unwrap(),
        &key,
        &a.recovery_join_objects(cipherfs::core::LogicalArtifactLimits::default())
            .unwrap(),
        cipherfs::core::LogicalArtifactLimits::default(),
    )
    .unwrap();
    r.set_clock(clock.clone()).unwrap();
    let secret = "recovery-test-secret-with-at-least-thirty-two-bytes";
    let token = jwt::encode(
        &JWTClaims {
            sub: "session".into(),
            exp: (jiff::Timestamp::now().as_second() + 3600) as usize,
        },
        secret,
    )
    .unwrap();
    let router = |vault: Vault| {
        create_router(AppState {
            vault_path: vault.info().path.clone(),
            vault: Arc::new(Mutex::new(Some(vault))),
            jwt_secret: agent_first_data::secret::SecretString::new(secret),
            auth_session: Arc::new(Mutex::new(Some("session".into()))),
            auth_lifecycle: Default::default(),
            local_api: Default::default(),
            uploads: Default::default(),
            sync_state: Arc::new(Mutex::new(InternalSyncState::new())),
        })
    };
    let owner = router(a.clone());
    let recovered = router(r.clone());
    assert_eq!(
        call(
            &owner,
            "bad",
            Method::GET,
            "/api/v1/recovery/claims",
            Value::Null
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let (status, claim) = call(
        &recovered,
        &token,
        Method::POST,
        "/api/v1/recovery/claim",
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        call(
            &recovered,
            &token,
            Method::POST,
            "/api/v1/recovery/activate",
            json!({})
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    pull(&r, &a);
    let (status, claims) = call(
        &owner,
        &token,
        Method::GET,
        "/api/v1/recovery/claims",
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(claims[0]["claim"], claim);
    assert_eq!(claims[0]["notice_ms"], 7 * cipherfs::core::DAY_MS);
    assert_eq!(claims[0]["status"], "notice");
    assert_eq!(
        call(&owner, "", Method::GET, "/health", Value::Null)
            .await
            .1["recovery_pending_count"],
        1
    );
    clock.0.fetch_add(7 * 86_400_000, Ordering::SeqCst);
    assert_eq!(
        call(
            &recovered,
            &token,
            Method::POST,
            "/api/v1/recovery/activate",
            json!({})
        )
        .await
        .1["activated"],
        true
    );
    pull(&r, &a);
    assert!(a.recovery_claims().unwrap()[0].paused_at.is_some());
    assert_eq!(
        call(
            &owner,
            &token,
            Method::PUT,
            "/api/v1/recovery/notice-mode",
            json!({"auto_accept": false})
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &owner,
            &token,
            Method::POST,
            "/api/v1/recovery/object",
            json!({"claim": claim})
        )
        .await
        .0,
        StatusCode::OK
    );
    pull(&a, &r);
    assert_eq!(
        call(&owner, "", Method::GET, "/health", Value::Null)
            .await
            .1["recovery_pending_count"],
        0
    );
    let (_, claims) = call(
        &recovered,
        &token,
        Method::GET,
        "/api/v1/recovery/claims",
        Value::Null,
    )
    .await;
    assert_eq!(claims[0]["objected"], true);
    assert_eq!(claims[0]["status"], "invalidated");
    assert_eq!(
        call(
            &recovered,
            &token,
            Method::POST,
            "/api/v1/recovery/claim",
            json!({})
        )
        .await
        .0,
        StatusCode::OK
    );
    pull(&r, &a);
    let second = a
        .recovery_claims()
        .unwrap()
        .into_iter()
        .max_by_key(|claim| claim.claim.seq)
        .unwrap()
        .claim;
    assert_eq!(
        call(
            &owner,
            &token,
            Method::POST,
            "/api/v1/recovery/accept",
            json!({"claim": second})
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        a.recovery_claims()
            .unwrap()
            .iter()
            .find(|info| info.claim == second)
            .unwrap()
            .decision,
        cipherfs::core::RecoveryDecision::Accepted
    );
}
