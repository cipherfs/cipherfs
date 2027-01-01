use super::*;
use axum::{
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use std::{collections::BTreeSet, sync::Arc};
use tokio::sync::Mutex;
use tower::ServiceExt;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Fixture {
    vault: Vault,
    state: AppState,
    // Release every Core/owner handle before removing the temporary tree.
    root: tempfile::TempDir,
}

impl Fixture {
    fn new() -> TestResult<Self> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("vault");
        let vault = Vault::create(&path, "synthetic-page-password")?;
        let state = AppState {
            vault_path: path,
            vault: Arc::new(Mutex::new(Some(vault.clone()))),
            jwt_secret: agent_first_data::secret::SecretString::new(
                "synthetic-page-test-signing-material",
            ),
            auth_session: Arc::new(Mutex::new(Some("page-test-session".into()))),
            auth_lifecycle: Default::default(),
            local_api: Default::default(),
            uploads: Default::default(),
            sync_state: Default::default(),
        };
        Ok(Self { vault, state, root })
    }

    async fn call(
        &self,
        request: Value,
        local: bool,
        session: Option<&str>,
    ) -> TestResult<(StatusCode, Value)> {
        let router = register_routes(Router::<AppState>::new()).with_state(self.state.clone());
        let mut request = Request::builder()
            .method(Method::POST)
            .uri("/local/page")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&request)?))?;
        if local {
            request.extensions_mut().insert(AuthenticatedLocal);
        }
        if let Some(session) = session {
            request.extensions_mut().insert(SessionId(session.into()));
        }
        let response = router.oneshot(request).await?;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024).await?;
        let reply = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Ok((status, reply))
    }

    async fn first(&self, request: Value) -> TestResult<Value> {
        let operation = request["op"].as_str().unwrap_or_default().to_owned();
        let (status, reply) = self.call(request, true, Some("page-test-session")).await?;
        assert_eq!(status, StatusCode::OK, "{operation}: {reply}");
        Ok(reply)
    }

    async fn all(&self, mut request: Value) -> TestResult<Vec<Value>> {
        let limit = request["limit"]
            .as_u64()
            .ok_or("Missing fixture page limit")? as usize;
        let mut entries = Vec::new();
        let mut previous = None;
        loop {
            let page = self.first(request.clone()).await?;
            let values = page["entries"].as_array().ok_or("Page entries missing")?;
            assert!(values.len() <= limit);
            entries.extend(values.iter().cloned());
            if page["continuation"].is_null() {
                return Ok(entries);
            }
            let token = page["continuation"]
                .as_str()
                .ok_or("Page cursor missing")?
                .to_owned();
            assert!(previous.as_ref().is_none_or(|old| old != &token));
            previous = Some(token.clone());
            request["continuation"] = Value::String(token);
        }
    }
}

#[tokio::test]
async fn directory_recursive_file_and_history_pages_cover_real_core_views() -> TestResult {
    let fixture = Fixture::new()?;
    for index in 0..13 {
        fixture.vault.write_file(
            &format!("tree/branch-{index:02}/file"),
            b"public page fixture",
        )?;
    }
    fixture.vault.write_file("tree-a", b"adjacent name")?;
    fixture.vault.create_directory("empty")?;
    for index in 0..9 {
        fixture
            .vault
            .write_file("history", format!("revision-{index}").as_bytes())?;
    }
    let frontier = fixture.vault.local_frontier()?;
    let directory = fixture
        .all(json!({"op":"directory","directory":"/","limit":2,"continuation":null}))
        .await?;
    assert_eq!(
        directory,
        serde_json::to_value(fixture.vault.list("/")?)?
            .as_array()
            .ok_or("Core directory value missing")?
            .clone()
    );
    let recursive = fixture
        .all(json!({"op":"entries","path":"/","limit":3,"continuation":null}))
        .await?;
    let mut expected = fixture.vault.list_entries_in_subtree("/")?;
    expected.sort_by(|left, right| (&left.path, left.kind).cmp(&(&right.path, right.kind)));
    assert_eq!(
        recursive,
        serde_json::to_value(expected)?
            .as_array()
            .ok_or("Core recursive value missing")?
            .clone()
    );
    let identities = recursive
        .iter()
        .map(|entry| {
            (
                entry["path"].as_str().unwrap_or_default(),
                entry["kind"].as_str().unwrap_or_default(),
            )
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(identities.len(), recursive.len());
    let files = fixture
        .all(json!({"op":"files","prefix":"tree/","limit":2,"continuation":null}))
        .await?;
    assert_eq!(
        files,
        serde_json::to_value(fixture.vault.list_file_entries("tree/")?)?
            .as_array()
            .ok_or("Core file value missing")?
            .clone()
    );
    assert_eq!(files.len(), 13);
    let history = fixture
        .all(json!({"op":"history","path":"history","limit":2,"continuation":null}))
        .await?;
    let expected = fixture
        .vault
        .file_history("history")?
        .into_iter()
        .map(super::super::versions::version_info)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        history,
        serde_json::to_value(expected)?
            .as_array()
            .ok_or("Core history value missing")?
            .clone()
    );
    assert_eq!(history.len(), 9);
    assert_eq!(fixture.vault.local_frontier()?, frontier);
    Ok(())
}

#[tokio::test]
async fn signed_continuations_reject_tampering_scope_limit_owner_and_session_changes() -> TestResult
{
    let fixture = Fixture::new()?;
    for index in 0..5 {
        fixture
            .vault
            .write_file(&format!("tree/file-{index}"), b"public cursor fixture")?;
    }
    let frontier = fixture.vault.local_frontier()?;
    let request = json!({"op":"entries","path":"tree","limit":2,"continuation":null});
    let first = fixture.first(request.clone()).await?;
    let cursor = first["continuation"]
        .as_str()
        .ok_or("Fixture must exceed a page")?;
    let (prefix, signature) = cursor
        .rsplit_once('.')
        .ok_or("Signed cursor is malformed")?;
    let mut signature = signature.as_bytes().to_vec();
    let first_byte = signature
        .first_mut()
        .ok_or("Signed cursor has no signature")?;
    *first_byte = if *first_byte == b'A' { b'B' } else { b'A' };
    let changed = format!("{prefix}.{}", String::from_utf8(signature)?);
    for bad in [
        json!({"op":"entries","path":"tree","limit":2,"continuation":changed}),
        json!({"op":"entries","path":"other","limit":2,"continuation":cursor}),
        json!({"op":"entries","path":"tree","limit":3,"continuation":cursor}),
        json!({"op":"files","prefix":"tree","limit":2,"continuation":cursor}),
    ] {
        let (status, _) = fixture.call(bad, true, Some("page-test-session")).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let mut continued = request.clone();
    continued["continuation"] = Value::String(cursor.into());
    let other_owner = Fixture::new()?;
    let (status, _) = other_owner
        .call(continued.clone(), true, Some("page-test-session"))
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    *fixture.state.auth_session.lock().await = Some("replacement-session".into());
    let (status, _) = fixture
        .call(continued.clone(), true, Some("page-test-session"))
        .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = fixture
        .call(continued, true, Some("replacement-session"))
        .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(fixture.vault.local_frontier()?, frontier);
    Ok(())
}

#[tokio::test]
async fn local_pages_require_ipc_active_session_and_closed_schema_before_core_reads() -> TestResult
{
    let fixture = Fixture::new()?;
    let query = json!({"op":"directory","directory":"/","limit":2,"continuation":null});
    let frontier = fixture.vault.local_frontier()?;
    let (status, _) = fixture
        .call(query.clone(), false, Some("page-test-session"))
        .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = fixture.call(query.clone(), true, None).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    for limit in [0, MAX_PAGE_ENTRIES + 1] {
        let (status, _) = fixture
            .call(
                json!({"op":"directory","directory":"/","limit":limit,"continuation":null}),
                true,
                Some("page-test-session"),
            )
            .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    for request in [
        json!({"op":"execute","limit":2}),
        json!({"op":"retirements","limit":2,"continuation":null,"command":"unexpected"}),
    ] {
        let (status, _) = fixture
            .call(request, true, Some("page-test-session"))
            .await?;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }
    *fixture.state.auth_session.lock().await = None;
    let (status, _) = fixture
        .call(query.clone(), true, Some("page-test-session"))
        .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    *fixture.state.auth_session.lock().await = Some("page-test-session".into());
    fixture.state.vault.lock().await.take();
    let (status, _) = fixture.call(query, true, Some("page-test-session")).await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(fixture.vault.local_frontier()?, frontier);
    assert!(!fixture.root.path().join("unexpected").exists());
    Ok(())
}

#[tokio::test]
async fn trash_retirement_and_local_holder_pages_preserve_complete_projections() -> TestResult {
    let fixture = Fixture::new()?;
    for group in 0..7 {
        for file in 0..3 {
            let path = format!("trash/group-{group}/file-{file}");
            fixture
                .vault
                .write_file(&path, b"public deleted page fixture")?;
            fixture.vault.delete_file(&path)?;
        }
        let path = format!("history-{group}");
        fixture.vault.write_file(&path, b"old retained version")?;
        let old = fixture
            .vault
            .file_history(&path)?
            .first()
            .ok_or("History fixture empty")?
            .version;
        fixture.vault.write_file(&path, b"new shown version")?;
        // Seal the pending tail before acknowledging its signed sequence.
        fixture.vault.flush_pending_records()?;
        let device = fixture.vault.device_id()?;
        let published_seq = fixture
            .vault
            .local_frontier()?
            .into_iter()
            .find(|segment| segment.device == device)
            .ok_or("History fixture has no local publication")?
            .seq;
        fixture.vault.mark_published(published_seq)?;
        assert_eq!(fixture.vault.unpublished_count()?, 0);
        let _ = fixture.vault.purge_version(&old)?;
    }
    let frontier = fixture.vault.local_frontier()?;
    let trash = fixture
        .all(json!({"op":"trash","prefix":"trash","limit":2,"continuation":null}))
        .await?;
    let expected = fixture.vault.list_trash("trash")?;
    assert_eq!(trash.len(), expected.len());
    assert_eq!(trash.len(), 7);
    for (actual, expected) in trash.iter().zip(expected) {
        assert_eq!(actual["path"], expected.path);
        assert_eq!(actual["file_count"], expected.file_count);
        assert_eq!(actual["size_bytes"], expected.size_bytes);
        assert_eq!(actual["deleted_at_epoch_ms"], expected.deleted_ms);
    }
    let retirements = fixture
        .all(json!({"op":"retirements","limit":2,"continuation":null}))
        .await?;
    let expected = fixture.vault.retirements()?;
    assert_eq!(retirements.len(), expected.len());
    assert_eq!(retirements.len(), 7);
    for (actual, expected) in retirements.iter().zip(expected) {
        assert_eq!(actual["id"], expected.id.to_string());
        assert_eq!(actual["target_count"], expected.targets.len());
        assert_eq!(
            actual["rejected_target_count"],
            expected.rejected_targets.len()
        );
        assert_eq!(actual["effect_epoch_ms"], expected.effect_epoch_ms);
        assert!(actual.get("targets").is_none());
    }
    let first = fixture
        .first(json!({"op":"only_local","limit":2,"continuation":null}))
        .await?;
    let mut expected = fixture.vault.only_local_versions()?;
    expected.sort();
    assert_eq!(first["total_count"], expected.len());
    assert_eq!(first["safe"], expected.is_empty());
    let local = fixture
        .all(json!({"op":"only_local","limit":2,"continuation":null}))
        .await?;
    assert_eq!(
        local
            .iter()
            .map(|value| value["version"].as_str().unwrap_or_default())
            .collect::<Vec<_>>(),
        expected.iter().map(ToString::to_string).collect::<Vec<_>>()
    );
    assert_eq!(fixture.vault.local_frontier()?, frontier);
    Ok(())
}

fn exchange(left: &Vault, right: &Vault) -> TestResult {
    for _ in 0..8 {
        let mut progress = false;
        for (from, to) in [(left, right), (right, left)] {
            let frontier = to
                .local_frontier()?
                .into_iter()
                .map(|row| (row.device, row.seq))
                .collect::<Vec<_>>();
            for (_, bytes) in from.export_segments_since(&frontier)? {
                if to.import_segment(&bytes)? == cipherfs::core::ImportOutcome::Imported {
                    progress = true;
                }
            }
        }
        if !progress {
            return Ok(());
        }
    }
    Err("Metadata fixture did not converge".into())
}

#[tokio::test]
async fn conflict_pages_keep_all_content_and_deletion_heads_from_real_devices() -> TestResult {
    let fixture = Fixture::new()?;
    let pending = cipherfs::core::vault::PendingDevice::new("public-page-peer")?;
    let enrollment = fixture.vault.enroll_device(&pending.request()?)?;
    let peer = pending.complete(
        fixture.root.path().join("peer"),
        "synthetic-page-password",
        &enrollment,
        cipherfs::core::LogicalArtifactLimits::default(),
    )?;
    for index in 0..5 {
        fixture
            .vault
            .write_file(&format!("conflicts/file-{index}"), b"shared base")?;
    }
    exchange(&fixture.vault, &peer)?;
    for index in 0..5 {
        let path = format!("conflicts/file-{index}");
        fixture
            .vault
            .write_file(&path, b"concurrent retained content")?;
        peer.delete_file(&path)?;
    }
    exchange(&fixture.vault, &peer)?;
    let frontier = fixture.vault.local_frontier()?;
    let expected = fixture.vault.conflicts("conflicts")?;
    assert_eq!(expected.len(), 5);
    for group in &expected {
        assert_eq!(group.heads.len(), 2);
        assert!(group.heads.iter().any(|head| head.is_tombstone));
        assert!(group.heads.iter().any(|head| !head.is_tombstone));
    }
    let response = fixture
        .all(json!({"op":"conflicts","prefix":"conflicts","limit":2,"continuation":null}))
        .await?;
    let expected = expected
        .into_iter()
        .map(super::super::conflicts::conflict_info)
        .collect::<Vec<_>>();
    assert_eq!(
        response,
        serde_json::to_value(expected)?
            .as_array()
            .ok_or("Core conflict view missing")?
            .clone()
    );
    assert_eq!(fixture.vault.local_frontier()?, frontier);
    Ok(())
}
