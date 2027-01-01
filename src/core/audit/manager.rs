//! Lazy per-owner worker initialization and explicit sealed-generation fencing.
use super::{AuditConfig, hub::AuditHub};
use crate::core::storage::{
    MetadataStore,
    metadata_store::{Table, TxRead},
};
use crate::core::{Clock, Error, Result};
use std::sync::{
    Arc, Mutex, RwLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
pub(in crate::core) const CONFIG_KEY: &[u8] =
    crate::core::format::labels::ACCESS_AUDIT_SETTING.as_bytes();
#[derive(Clone)]
struct DenialWindow {
    id: super::AuditId,
    count: u64,
    first_ms: u64,
    last_ms: u64,
}
#[derive(Default)]
struct Denials {
    live: Option<(u64, u64, u64)>,
    pending: Option<DenialWindow>,
    acknowledgement: Option<std::sync::mpsc::Receiver<Result<()>>>,
}
pub(in crate::core) struct AuditManager {
    pub(in crate::core) transition: Mutex<()>,
    pub(in crate::core) config_loaded: AtomicBool,
    shutdown_failed: AtomicBool,
    initialization_failed: AtomicBool,
    last_status: Mutex<Option<super::AuditStatus>>,
    denials: Mutex<Denials>,
    startup_gaps: Mutex<Denials>,
    startup_lost: AtomicU64,
    prior_lost: AtomicU64,
    last_initialization_failure: Mutex<Option<std::time::Instant>>,
    pub(in crate::core) config: RwLock<AuditConfig>,
    pub(in crate::core) hub: Mutex<Option<Arc<AuditHub>>>,
    pub(in crate::core) blocked: AtomicBool,
    pub(in crate::core) database_identity: usize,
}
impl AuditManager {
    pub(in crate::core) fn load(db: &MetadataStore) -> Result<Arc<Self>> {
        let config = db
            .read()?
            .get_sealed(Table::Settings, CONFIG_KEY)?
            .unwrap_or_default();
        Ok(Arc::new(Self {
            transition: Mutex::new(()),
            config_loaded: AtomicBool::new(true),
            shutdown_failed: AtomicBool::new(false),
            initialization_failed: AtomicBool::new(false),
            last_status: Mutex::new(None),
            denials: Mutex::default(),
            startup_gaps: Mutex::default(),
            startup_lost: AtomicU64::new(0),
            prior_lost: AtomicU64::new(0),
            last_initialization_failure: Mutex::new(None),
            config: RwLock::new(config),
            hub: Mutex::new(None),
            blocked: AtomicBool::new(false),
            database_identity: Arc::as_ptr(&db.db) as usize,
        }))
    }
    pub(in crate::core) fn sealed(database_identity: usize) -> Arc<Self> {
        Arc::new(Self {
            transition: Mutex::new(()),
            config_loaded: AtomicBool::new(false),
            shutdown_failed: AtomicBool::new(false),
            initialization_failed: AtomicBool::new(false),
            last_status: Mutex::new(None),
            denials: Mutex::default(),
            startup_gaps: Mutex::default(),
            startup_lost: AtomicU64::new(0),
            prior_lost: AtomicU64::new(0),
            last_initialization_failure: Mutex::new(None),
            config: RwLock::new(AuditConfig::default()),
            hub: Mutex::new(None),
            blocked: AtomicBool::new(true),
            database_identity,
        })
    }
    pub(in crate::core) fn note_sealed_denial(&self) {
        let now = crate::core::SystemClock.now_ms();
        let mut d = self.denials.lock().unwrap_or_else(|p| p.into_inner());
        match d.live.as_mut() {
            Some((count, _, last)) => {
                *count = count.saturating_add(1);
                *last = now;
            }
            None => d.live = Some((1, now, now)),
        }
    }
    pub(in crate::core) fn has_denials(&self) -> bool {
        let d = self.denials.lock().unwrap_or_else(|p| p.into_inner());
        d.live.is_some() || d.pending.is_some()
    }
    pub(in crate::core) fn note_initialization_failure(&self) {
        self.initialization_failed.store(true, Ordering::Release);
        *self
            .last_initialization_failure
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(std::time::Instant::now());
    }
    pub(in crate::core) fn note_startup_loss(&self) {
        let now = crate::core::SystemClock.now_ms();
        let _ = self
            .startup_lost
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                Some(n.saturating_add(2))
            });
        let mut d = self.startup_gaps.lock().unwrap_or_else(|p| p.into_inner());
        match d.live.as_mut() {
            Some((count, _, last)) => {
                *count = count.saturating_add(2);
                *last = now;
            }
            None => d.live = Some((2, now, now)),
        }
    }
    pub(in crate::core) fn flush_denials(
        &self,
        hub: &AuditHub,
        device: crate::core::DeviceId,
    ) -> Result<()> {
        self.flush_summary(hub, device, &self.startup_gaps, true, true)?;
        self.flush_summary(hub, device, &self.denials, false, true)
    }
    pub(in crate::core) fn flush_best_effort(
        &self,
        hub: &AuditHub,
        device: crate::core::DeviceId,
    ) -> Result<()> {
        self.flush_summary(hub, device, &self.startup_gaps, true, false)?;
        self.flush_summary(hub, device, &self.denials, false, false)
    }
    fn flush_summary(
        &self,
        hub: &AuditHub,
        device: crate::core::DeviceId,
        windows: &Mutex<Denials>,
        gap: bool,
        required: bool,
    ) -> Result<()> {
        let snapshot = {
            let mut d = windows.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(acknowledgement) = &d.acknowledgement {
                match acknowledgement.try_recv() {
                    Ok(Ok(())) => {
                        d.pending = None;
                        d.acknowledgement = None;
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) if !required => return Ok(()),
                    _ => d.acknowledgement = None,
                }
            }
            if d.pending.is_none() {
                if let Some((count, first_ms, last_ms)) = d.live {
                    let id = super::AuditId::random()?;
                    d.pending = Some(DenialWindow {
                        id,
                        count,
                        first_ms,
                        last_ms,
                    });
                    d.live = None;
                }
            }
            d.pending.clone()
        };
        let Some(window) = snapshot else {
            return Ok(());
        };
        let mut event = super::AuditEvent::started(
            super::AuditContext::background(false).actor(device),
            if gap {
                super::AuditOperation::AuditControl
            } else {
                super::AuditOperation::Unlock
            },
            window.first_ms,
        )?;
        event.event_id = window.id;
        event.event_kind = if gap {
            super::AuditEventKind::Gap
        } else {
            super::AuditEventKind::SealedDenials
        };
        event.recorded_at_epoch_ms = window.last_ms;
        event.result = if gap {
            super::AuditResult::InterruptedUnknown
        } else {
            super::AuditResult::Denied
        };
        event.purpose = super::AuditPurpose::AuditManagement;
        event.result_count = Some(window.count);
        event.count_accuracy = if gap {
            super::AuditCountAccuracy::LowerBound
        } else {
            super::AuditCountAccuracy::ExactAtBoundary
        };
        if required {
            hub.sealed_denials(event)?;
            let mut d = windows.lock().unwrap_or_else(|p| p.into_inner());
            if d.pending.as_ref().is_some_and(|p| p.id == window.id) {
                d.pending = None;
                d.acknowledgement = None;
            }
        } else {
            let acknowledgement = hub.summary_async(event)?;
            let mut d = windows.lock().unwrap_or_else(|p| p.into_inner());
            if d.pending.as_ref().is_some_and(|p| p.id == window.id) && d.acknowledgement.is_none()
            {
                d.acknowledgement = Some(acknowledgement);
            }
        }
        Ok(())
    }
    pub(in crate::core) fn config(&self) -> AuditConfig {
        self.config
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
    pub(in crate::core) fn admissions_blocked(&self) -> bool {
        self.blocked.load(Ordering::Acquire)
    }

    pub(in crate::core) fn get_or_init(
        &self,
        init: impl FnOnce() -> Result<Arc<AuditHub>>,
    ) -> Result<Arc<AuditHub>> {
        let mut hub = self
            .hub
            .lock()
            .map_err(|_| super::persistence::unavailable(None, None))?;
        if self.blocked.load(Ordering::Acquire) {
            return Err(Error::Sealed);
        }
        if let Some(hub) = hub.as_ref() {
            return Ok(hub.clone());
        }
        if self
            .last_initialization_failure
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some_and(|time| time.elapsed() < std::time::Duration::from_secs(1))
        {
            return Err(super::persistence::unavailable(None, None));
        }
        let created = init().map_err(|error| {
            self.note_initialization_failure();
            error
        })?;
        *self
            .last_initialization_failure
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = None;
        self.initialization_failed.store(false, Ordering::Release);
        self.shutdown_failed.store(false, Ordering::Release);
        *hub = Some(created.clone());
        Ok(created)
    }
    pub(in crate::core) fn recovered_generation(&self) {
        self.shutdown_failed.store(false, Ordering::Release);
        self.initialization_failed.store(false, Ordering::Release);
    }
    pub(in crate::core) fn operational_status(
        &self,
        unlocked: Option<bool>,
    ) -> super::AuditOperationalStatus {
        use super::{AuditCoverageBoundary as B, AuditEntryPoint as E};
        let config = self
            .config_loaded
            .load(Ordering::Acquire)
            .then(|| self.config());
        let failed = self.shutdown_failed.load(Ordering::Acquire);
        let live_lost = self
            .hub
            .try_lock()
            .ok()
            .and_then(|h| h.as_ref().map(|h| h.lost_count()))
            .unwrap_or(0);
        let lost_events_count = self
            .startup_lost
            .load(Ordering::Acquire)
            .saturating_add(self.prior_lost.load(Ordering::Acquire))
            .saturating_add(live_lost);
        let (accepting, live_fault, snapshot) = self
            .hub
            .try_lock()
            .ok()
            .and_then(|h| h.as_ref().map(|h| h.operational_snapshot()))
            .unwrap_or((false, false, None));
        let last_known = snapshot.or_else(|| {
            self.last_status
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
        });
        let audit_pending = if failed {
            Some(true)
        } else {
            last_known
                .as_ref()
                .map(|s| s.pending_operations_count != 0 || s.outbox_length_bytes != 0)
        };
        let coverage = config
            .as_ref()
            .map(|config| {
                [
                    E::Core,
                    E::Rust,
                    E::Cli,
                    E::Bindings,
                    E::Desktop,
                    E::Fuse,
                    E::DaemonMount,
                    E::Http,
                    E::S3,
                    E::LocalApi,
                    E::Background,
                    E::DaemonBackground,
                ]
                .into_iter()
                .map(|entry| super::AuditEntryCoverage {
                    entry_point: entry,
                    mode: config.mode(entry),
                    boundary: match entry {
                        E::Http | E::LocalApi | E::S3 | E::Fuse | E::DaemonMount => {
                            B::CoreAndTransport
                        }
                        E::Background | E::DaemonBackground => B::Maintenance,
                        _ => B::Core,
                    },
                })
                .collect()
            })
            .unwrap_or_default();
        super::AuditOperationalStatus {
            unlocked,
            config,
            accepting: accepting && !self.blocked.load(Ordering::Acquire),
            degraded: failed || live_fault || self.initialization_failed.load(Ordering::Acquire),
            audit_pending,
            lost_events_count,
            last_known,
            coverage,
        }
    }
    pub(in crate::core) fn block_admissions(&self) -> Result<()> {
        let hub = self
            .hub
            .lock()
            .map_err(|_| super::persistence::unavailable(None, None))?;
        self.blocked.store(true, Ordering::Release);
        if let Some(hub) = hub.as_ref() {
            hub.stop_admissions();
        }
        Ok(())
    }
    pub(in crate::core) fn shutdown(&self) -> Result<()> {
        let hub = {
            let mut guard = self
                .hub
                .lock()
                .map_err(|_| super::persistence::unavailable(None, None))?;
            self.blocked.store(true, Ordering::Release);
            guard.take()
        };
        match hub {
            Some(hub) => {
                let result = hub.shutdown();
                let _ = self
                    .prior_lost
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                        Some(n.saturating_add(hub.lost_count()))
                    });
                self.shutdown_failed
                    .store(result.is_err(), Ordering::Release);
                *self.last_status.lock().unwrap_or_else(|p| p.into_inner()) =
                    hub.operational_snapshot().2;
                result
            }
            None => Ok(()),
        }
    }
}
impl Drop for AuditManager {
    fn drop(&mut self) {
        if let Some(hub) = self.hub.get_mut().unwrap_or_else(|p| p.into_inner()).take() {
            // Last-owner Drop must finish the healthy worker before releasing its
            // process lease. The configured deadline still bounds a stuck disk.
            let _ = hub.shutdown();
        }
    }
}
