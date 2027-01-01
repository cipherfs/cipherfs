use super::*;
use cipherfs::core::storage::CiphertextSource;

#[derive(Default)]
struct CommitClock(std::sync::Mutex<Option<ClockGate>>);

struct ClockGate {
    owner: std::thread::ThreadId,
    entered: tokio::sync::oneshot::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

impl cipherfs::core::Clock for CommitClock {
    fn now_ms(&self) -> u64 {
        // Audit workers share this clock; only the armed business writer may
        // consume the gate used to hold the business mutex.
        let gate = self
            .0
            .lock()
            .unwrap()
            .take_if(|gate| gate.owner == std::thread::current().id());
        if let Some(gate) = gate {
            let _ = gate.entered.send(());
            // Keep failure cleanup bounded even if a regression breaks the reader.
            let _ = gate.release.recv_timeout(Duration::from_secs(5));
        }
        cipherfs::core::Clock::now_ms(&cipherfs::core::SystemClock)
    }
}

#[test]
fn commit_clock_gate_is_reserved_for_the_business_writer_thread() {
    let clock = Arc::new(CommitClock::default());
    let (entered, mut waiting) = tokio::sync::oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    *clock.0.lock().unwrap() = Some(ClockGate {
        owner: std::thread::current().id(),
        entered,
        release: released,
    });
    let (finished, done) = std::sync::mpsc::channel();
    let other_clock = clock.clone();
    let other = std::thread::spawn(move || {
        cipherfs::core::Clock::now_ms(&*other_clock);
        finished.send(()).unwrap();
    });
    let other_finished = done.recv_timeout(Duration::from_secs(1)).is_ok();
    // Release before asserting so a red run never strands the other thread.
    release.send(()).unwrap();
    other.join().unwrap();
    assert!(
        other_finished,
        "an unrelated clock reader consumed the writer gate"
    );
    assert!(waiting.try_recv().is_err());
    cipherfs::core::Clock::now_ms(&*clock);
    assert_eq!(waiting.try_recv(), Ok(()));
}

async fn read_while_directory_commit_is_held(batch: bool, peers: usize, required: bool) {
    let directory = tempfile::tempdir().unwrap();
    let clock = Arc::new(CommitClock::default());
    let a = Arc::new(
        Vault::create_with_clock(directory.path().join("a"), "pw", clock.clone()).unwrap(),
    );
    a.write_file("content", b"cached ciphertext stays independently readable")
        .unwrap();
    let peers: Vec<_> = (0..peers)
        .map(|index| enroll(directory.path(), &format!("b-{index}"), &a))
        .collect();
    let hash = a.content_units("content").unwrap()[0];
    let expected = a.get_cached_ciphertext(&hash).unwrap().unwrap();
    if required {
        let mut config = a.audit_config().unwrap();
        config.mode_overrides.insert(
            cipherfs::core::audit::AuditEntryPoint::DaemonBackground,
            cipherfs::core::audit::AuditMode::Required,
        );
        a.set_audit_config(config).unwrap();
    }
    // Exercise the CLI daemon's default BestEffort policy, rather than the
    // embedded Background entry point whose default is Off.
    let a_node = P2pSyncNode::bind_with_audit(
        a.clone(),
        RelayConfig::no_relay(),
        0,
        cipherfs::core::LogicalArtifactLimits::default(),
        true,
    )
    .await
    .unwrap();
    let mut peer_nodes = Vec::new();
    let mut sources = Vec::new();
    for peer in &peers {
        let peer_node = node(peer).await;
        let source = peer_node.link(direct_addr(&a_node)).await.unwrap();
        notify(&source.store.connection).await.unwrap();
        sources.push(source);
        peer_nodes.push(peer_node);
    }
    let audit_before = required.then(|| a.audit_status().unwrap().last_durable_event_sequence);
    let (entered, waiting) = tokio::sync::oneshot::channel();
    let (release, released) = std::sync::mpsc::channel();
    let writing = a.clone();
    let writer = spawn_core_worker(move || {
        *clock.0.lock().unwrap() = Some(ClockGate {
            owner: std::thread::current().id(),
            entered,
            release: released,
        });
        writing.create_directory("unrelated")
    });
    tokio::time::timeout(Duration::from_secs(2), waiting)
        .await
        .unwrap()
        .unwrap();
    // Let each connection's periodic check queue behind the held Core lock.
    tokio::time::sleep(Duration::from_millis(250)).await;
    let mut readers = Vec::new();
    for source in sources {
        readers.push(spawn_core_worker(move || {
            if batch {
                source
                    .fetch_units(&[hash])
                    .map(|mut units| units.pop().map(|(_, bytes)| bytes))
            } else {
                source.fetch_ciphertext(&hash)
            }
        }));
    }
    let mut results = Vec::new();
    for reader in readers {
        results.push(reader.await);
    }
    let writer_still_held = !writer.is_finished();
    let _ = release.send(());
    writer.await.unwrap().unwrap();
    for peer in peer_nodes {
        peer.shutdown().await.unwrap();
    }
    a_node.shutdown().await.unwrap();
    assert!(
        writer_still_held,
        "fixture released the business mutex too early"
    );
    for result in results {
        assert_eq!(result.unwrap().unwrap(), Some(expected.clone()));
    }
    if let Some(before) = audit_before {
        use cipherfs::core::audit::{
            AuditEventKind, AuditIdentitySource, AuditOperation, AuditResult,
        };
        let events: Vec<_> = a
            .local_audit_query_objects()
            .unwrap()
            .into_iter()
            .flat_map(|(_, bytes)| a.decode_audit_segment(&bytes).unwrap().events)
            .collect();
        let finished: Vec<_> = events
            .iter()
            .filter(|event| {
                event.sequence > before
                    && event.operation == AuditOperation::SyncPublish
                    && event.event_kind == AuditEventKind::OperationFinished
                    && event.result == AuditResult::Succeeded
                    && event.actor.identity_source == AuditIdentitySource::SystemTask
            })
            .collect();
        assert!(
            finished.len() >= peers.len(),
            "cached bodies bypassed the daemon's Required audit policy"
        );
        for finish in finished {
            assert!(events.iter().any(|event| {
                event.operation_id == finish.operation_id
                    && event.event_kind == AuditEventKind::OperationStarted
                    && event.sequence < finish.sequence
            }));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn held_directory_commit_does_not_block_an_authorized_cached_body() {
    read_while_directory_commit_is_held(false, 1, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn held_directory_commit_does_not_block_an_authorized_cached_batch() {
    read_while_directory_commit_is_held(true, 1, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocked_control_queries_leave_capacity_for_cached_content() {
    read_while_directory_commit_is_held(false, 4, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn required_daemon_audit_admits_cached_content_without_the_business_mutex() {
    read_while_directory_commit_is_held(false, 1, true).await;
}
