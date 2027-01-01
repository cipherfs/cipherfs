use super::*;
use cipherfs::core::storage::CiphertextSource;
use std::sync::atomic::AtomicUsize;

#[derive(Default)]
struct SlowAuditClock {
    armed: AtomicBool,
    entered: AtomicUsize,
}

impl cipherfs::core::Clock for SlowAuditClock {
    fn now_ms(&self) -> u64 {
        if self.armed.load(Ordering::Acquire) {
            self.entered.fetch_add(1, Ordering::Release);
            // Three audited membership queries take longer than the 100ms
            // periodic authorization interval, without stalling any one query.
            std::thread::sleep(Duration::from_millis(50));
        }
        cipherfs::core::Clock::now_ms(&cipherfs::core::SystemClock)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overdue_authorization_checks_do_not_starve_content_requests() {
    let directory = tempfile::tempdir().unwrap();
    let clock = Arc::new(SlowAuditClock::default());
    let a = Arc::new(
        Vault::create_with_clock(directory.path().join("a"), "pw", clock.clone()).unwrap(),
    );
    a.write_file("content", b"locally held ciphertext").unwrap();
    let b = enroll(directory.path(), "b", &a);
    let hash = a.content_units("content").unwrap()[0];
    let expected = a.get_cached_ciphertext(&hash).unwrap().unwrap();
    let a_node = P2pSyncNode::bind_with_audit(
        a.clone(),
        RelayConfig::no_relay(),
        0,
        cipherfs::core::LogicalArtifactLimits::default(),
        true,
    )
    .await
    .unwrap();
    let b_node = node(&b).await;
    let source = b_node.link(direct_addr(&a_node)).await.unwrap();
    notify(&source.store.connection).await.unwrap();
    clock.armed.store(true, Ordering::Release);
    tokio::time::timeout(Duration::from_secs(2), async {
        while clock.entered.load(Ordering::Acquire) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    let result = spawn_core_worker(move || source.fetch_ciphertext(&hash)).await;
    clock.armed.store(false, Ordering::Release);
    b_node.shutdown().await.unwrap();
    a_node.shutdown().await.unwrap();
    assert_eq!(result.unwrap().unwrap(), Some(expected));
}
