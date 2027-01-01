//! Audit admission happens before acquiring the business mutex.
use super::*;
use crate::core::audit::{
    self, AuditConfig, AuditMode, AuditOperation, AuditOperationLayer, AuditStatus,
};
use crate::core::audit::{
    hub::AuditHub,
    manager::CONFIG_KEY,
    persistence::AuditDatabase,
    scope::{AuditScope, ScopeOptions},
    spool::AuditSigner,
};
use std::sync::Weak;

const FRONTEND_SCOPE_OPTIONS: ScopeOptions = ScopeOptions {
    absorbs_core: true,
    deferred: false,
};

/// A denial-only adapter capability. It retains no database, keys or owner lease.
#[derive(Clone)]
pub struct AuditDenialObserver {
    inner: Weak<Mutex<VaultInner>>,
    manager: Weak<crate::core::audit::manager::AuditManager>,
    path: PathBuf,
}
impl std::fmt::Debug for AuditDenialObserver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuditDenialObserver(<private>)")
    }
}
impl AuditDenialObserver {
    /// Record only a fixed denial with no claimed identity, file, data or commit.
    /// A gone owner has no signing authority. Sealed Core password failures can
    /// be marked already counted to avoid duplicating their bounded summary.
    pub fn record_denial(
        &self,
        operation: AuditOperation,
        sealed_already_counted: bool,
    ) -> Result<()> {
        let (Some(inner), Some(manager)) = (self.inner.upgrade(), self.manager.upgrade()) else {
            return Ok(());
        };
        {
            let state = inner
                .lock()
                .map_err(|_| audit::persistence::unavailable(None, None))?;
            if (!state.unlocked && !state.sealed) || (state.sealed && sealed_already_counted) {
                return Ok(());
            }
        }
        let scope = match scope_for(
            &inner,
            &manager,
            &self.path,
            operation,
            false,
            AuditOperationLayer::Frontend,
        ) {
            Ok(scope) => scope,
            Err(Error::Sealed) => return Ok(()),
            Err(error) => return denial_result(&manager, Err(error)),
        };
        finish_denial(scope, &manager)
    }
}

fn denial_result(manager: &audit::manager::AuditManager, result: Result<()>) -> Result<()> {
    // A lifecycle transition may revoke the signing owner after denial admission.
    // Preserve the rejection and its bounded summary while that owner closes.
    if matches!(&result, Err(Error::AuditUnavailable(_))) && manager.admissions_blocked() {
        manager.note_sealed_denial();
        return Ok(());
    }
    result
}

fn finish_denial(mut scope: AuditScope, manager: &audit::manager::AuditManager) -> Result<()> {
    denial_result(
        manager,
        scope.finish_boundary(audit::AuditCompletion {
            result: audit::AuditResult::Denied,
            error_code: Some(audit::AuditErrorCode::Unauthorized),
            delivery_state: audit::AuditDeliveryState::NotStarted,
            input_bytes: None,
            output_bytes: None,
            result_count: None,
            count_accuracy: audit::AuditCountAccuracy::Unknown,
        }),
    )
}

/// Weak admission capability for trusted transport adapters. It owns no keys,
/// database or owner lease and cannot keep a closed owner alive.
#[derive(Clone)]
pub struct AuditFrontendObserver {
    inner: Weak<Mutex<VaultInner>>,
    manager: Weak<crate::core::audit::manager::AuditManager>,
    path: PathBuf,
}
impl std::fmt::Debug for AuditFrontendObserver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuditFrontendObserver(<private>)")
    }
}
impl AuditFrontendObserver {
    pub(super) fn core_scope(
        &self,
        operation: AuditOperation,
        device: DeviceId,
        clock: &Weak<dyn Clock>,
    ) -> Result<AuditScope> {
        let inner = self
            .inner
            .upgrade()
            .ok_or_else(|| Error::Locked("Vault is closed".into()))?;
        let manager = self
            .manager
            .upgrade()
            .ok_or_else(|| Error::Locked("Vault is closed".into()))?;
        scope_for_identity(
            &manager,
            operation,
            false,
            AuditOperationLayer::Core,
            ScopeOptions::default(),
            || hub_for(&inner, &manager, &self.path),
            || {
                let clock = clock
                    .upgrade()
                    .ok_or_else(|| Error::Locked("Vault is closed".into()))?;
                Ok((device, clock.now_ms()))
            },
        )
    }

    /// Admit against the live signing owner independently of an adapter's
    /// outer business slot. Identity and mode still come from AuditContext.
    /// A gone or closed owner has no authority and returns no attempt.
    pub fn begin(
        &self,
        operation: AuditOperation,
    ) -> Result<Option<crate::core::audit::AuditAttempt>> {
        let (Some(inner), Some(manager)) = (self.inner.upgrade(), self.manager.upgrade()) else {
            return Ok(None);
        };
        {
            let state = inner
                .lock()
                .map_err(|_| audit::persistence::unavailable(None, None))?;
            if !state.unlocked && !state.sealed {
                return Ok(None);
            }
        }
        let scope = scope_for_with(
            &inner,
            &manager,
            &self.path,
            operation,
            false,
            AuditOperationLayer::Frontend,
            FRONTEND_SCOPE_OPTIONS,
        )?;
        Ok(Some(crate::core::audit::AuditAttempt::new(scope)))
    }
}
fn lock_shared(shared: &Arc<Mutex<VaultInner>>) -> Result<MutexGuard<'_, VaultInner>> {
    let inner = shared
        .lock()
        .map_err(|_| Error::Locked("Vault lock poisoned".into()))?;
    inner.check()?;
    Ok(inner)
}
fn hub_for(
    shared: &Arc<Mutex<VaultInner>>,
    manager: &Arc<crate::core::audit::manager::AuditManager>,
    path: &std::path::Path,
) -> Result<Arc<AuditHub>> {
    manager.get_or_init(|| start_hub(shared, manager, path, false))
}
fn start_hub(
    shared: &Arc<Mutex<VaultInner>>,
    manager: &Arc<crate::core::audit::manager::AuditManager>,
    path: &std::path::Path,
    unlocking: bool,
) -> Result<Arc<AuditHub>> {
    let (database, signer, clock, owner) = {
        let inner = shared
            .lock()
            .map_err(|_| Error::Locked("Vault lock poisoned".into()))?;
        if !unlocking {
            inner.check()?;
        }
        let epoch = inner.current_epoch;
        let key = inner
            .epoch_keys
            .get(&epoch)
            .ok_or_else(|| Error::Corrupted("Missing current audit epoch".into()))?;
        (
            AuditDatabase::new(inner.db.db.clone(), &inner.local_key)?,
            AuditSigner::new(inner.vault_id, inner.device()?, epoch, key)?,
            inner.clock.clone(),
            inner.owner.clone(),
        )
    };
    let hub = AuditHub::open(path, database, signer, manager.config(), clock, Some(owner))?;
    shared
        .lock()
        .map_err(|_| Error::Locked("Vault lock poisoned".into()))?
        .audit_generation = Some(Arc::downgrade(&hub));
    Ok(hub)
}

fn scope_for(
    shared: &Arc<Mutex<VaultInner>>,
    manager: &Arc<crate::core::audit::manager::AuditManager>,
    path: &std::path::Path,
    operation: AuditOperation,
    force: bool,
    layer: AuditOperationLayer,
) -> Result<AuditScope> {
    scope_for_with(
        shared,
        manager,
        path,
        operation,
        force,
        layer,
        ScopeOptions::default(),
    )
}

fn scope_for_with(
    shared: &Arc<Mutex<VaultInner>>,
    manager: &Arc<crate::core::audit::manager::AuditManager>,
    path: &std::path::Path,
    operation: AuditOperation,
    force: bool,
    layer: AuditOperationLayer,
    options: ScopeOptions,
) -> Result<AuditScope> {
    scope_for_identity(
        manager,
        operation,
        force,
        layer,
        options,
        || hub_for(shared, manager, path),
        || {
            let inner = lock_shared(shared)?;
            Ok((inner.device_id, inner.clock.now_ms()))
        },
    )
}

fn scope_for_identity(
    manager: &Arc<crate::core::audit::manager::AuditManager>,
    operation: AuditOperation,
    force: bool,
    layer: AuditOperationLayer,
    options: ScopeOptions,
    hub: impl FnOnce() -> Result<Arc<AuditHub>>,
    identity: impl FnOnce() -> Result<(DeviceId, u64)>,
) -> Result<AuditScope> {
    // A mount callback records its Core work itself: one event per user-visible
    // operation, with this call's observations and commit facts on it.
    if layer == AuditOperationLayer::Core && !force {
        if let Some(parent) = audit::scope::absorbing_parent(manager.database_identity) {
            return Ok(AuditScope::absorbed(parent, operation));
        }
    }
    let config = manager.config();
    let mode = if force {
        AuditMode::Required
    } else {
        config.mode(audit::context::current().entry)
    };
    if mode == AuditMode::Off {
        return Ok(AuditScope::off(manager.database_identity));
    }
    if !force
        && mode == AuditMode::BestEffort
        && !audit::scope::callback()
        && audit::scope::captured_loss() == Some(manager.database_identity)
    {
        return Ok(AuditScope::disabled());
    }
    let hub = match hub() {
        Ok(hub) => hub,
        Err(error) if matches!(error, Error::Sealed) => {
            manager.note_sealed_denial();
            return Err(error);
        }
        Err(_) if mode == AuditMode::BestEffort => {
            manager.note_startup_loss();
            return Ok(AuditScope::startup_lost(manager.database_identity));
        }
        Err(error) => return Err(error),
    };
    let (device, now_ms) = identity()?;
    let summaries = if mode == AuditMode::BestEffort {
        manager.flush_best_effort(&hub, device)
    } else {
        manager.flush_denials(&hub, device)
    };
    if let Err(error) = summaries {
        if mode != AuditMode::BestEffort {
            return Err(error);
        }
        manager.note_startup_loss();
        return Ok(AuditScope::startup_lost(manager.database_identity));
    }
    let result = AuditScope::begin_with(
        hub.clone(),
        manager.database_identity,
        device,
        config,
        mode,
        operation,
        layer,
        now_ms,
        options,
    );
    if result.is_err() && mode == AuditMode::BestEffort && hub.operational_snapshot().0 {
        manager.note_startup_loss();
        return Ok(AuditScope::startup_lost(manager.database_identity));
    }
    result
}
pub(super) fn handle_scope(
    shared: &Arc<Mutex<VaultInner>>,
    operation: AuditOperation,
) -> Result<AuditScope> {
    let (manager, path) = {
        let inner = lock_shared(shared)?;
        let path = inner.owner_lease()?.vault_path().to_path_buf();
        (inner.audit_manager.clone(), path)
    };
    scope_for(
        shared,
        &manager,
        &path,
        operation,
        false,
        AuditOperationLayer::Core,
    )
}
impl Vault {
    /// A weak admission view for a trusted transport's delivery boundary.
    pub fn audit_frontend_observer(&self) -> AuditFrontendObserver {
        AuditFrontendObserver {
            inner: Arc::downgrade(&self.inner),
            manager: Arc::downgrade(&self.audit),
            path: self.path.clone(),
        }
    }
    /// A weak, denial-only view for adapters that must reject before waiting on an owner slot.
    pub fn audit_denial_observer(&self) -> AuditDenialObserver {
        AuditDenialObserver {
            inner: Arc::downgrade(&self.inner),
            manager: Arc::downgrade(&self.audit),
            path: self.path.clone(),
        }
    }
    /// Keys remain inaccessible to every public operation until this barrier succeeds.
    pub(super) fn audit_unlock_barrier(&self) -> Result<()> {
        let config = self.audit.config();
        let mode = config.mode(audit::context::current().entry);
        if mode == AuditMode::Off && !self.audit.has_denials() {
            return Ok(());
        }
        let hub = match start_hub(&self.inner, &self.audit, &self.path, true) {
            Ok(hub) => hub,
            Err(error) => {
                self.audit.note_initialization_failure();
                if mode != AuditMode::Required {
                    if mode == AuditMode::BestEffort {
                        self.audit.note_startup_loss();
                    }
                    return Ok(());
                }
                return Err(error);
            }
        };
        *self
            .audit
            .hub
            .lock()
            .map_err(|_| Error::Locked("Audit owner unavailable".into()))? = Some(hub.clone());
        let (device, now) = {
            let inner = self
                .inner
                .lock()
                .map_err(|_| Error::Locked("Vault lock poisoned".into()))?;
            (inner.device_id, inner.clock.now_ms())
        };
        if let Err(error) = self.audit.flush_denials(&hub, device) {
            if mode == AuditMode::Required {
                return Err(error);
            }
            if mode == AuditMode::BestEffort {
                self.audit.note_startup_loss();
            }
            return Ok(());
        }
        if mode != AuditMode::Off {
            let mut scope = AuditScope::begin(
                hub,
                self.audit.database_identity,
                device,
                config,
                mode,
                AuditOperation::Unlock,
                AuditOperationLayer::Core,
                now,
            )?;
            scope.finish(&Ok(()))?;
        }
        self.audit.recovered_generation();
        Ok(())
    }
    pub(super) fn audit_hub(&self) -> Result<Arc<AuditHub>> {
        hub_for(&self.inner, &self.audit, &self.path)
    }
    pub(super) fn audit_scope(&self, operation: AuditOperation, force: bool) -> Result<AuditScope> {
        scope_for(
            &self.inner,
            &self.audit,
            &self.path,
            operation,
            force,
            AuditOperationLayer::Core,
        )
    }
    /// Admit a trusted adapter's own delivery boundary. Actor identity and mode
    /// come from AuditContext, never from request-supplied audit fields.
    pub fn begin_audit_frontend(
        &self,
        operation: AuditOperation,
    ) -> Result<crate::core::audit::AuditAttempt> {
        let scope = scope_for_with(
            &self.inner,
            &self.audit,
            &self.path,
            operation,
            false,
            AuditOperationLayer::Frontend,
            FRONTEND_SCOPE_OPTIONS,
        )?;
        Ok(crate::core::audit::AuditAttempt::new(scope))
    }
    /// Admit an internal background exchange, deferring only best-effort intent
    /// until actual work is known. It cannot suppress a committed or failed attempt.
    pub fn begin_audit_maintenance_poll(&self) -> Result<crate::core::audit::AuditAttempt> {
        if !matches!(
            audit::context::current().entry,
            crate::core::audit::AuditEntryPoint::Background
                | crate::core::audit::AuditEntryPoint::DaemonBackground
        ) {
            return Err(Error::InvalidConfig(
                "Maintenance polls require a background context".into(),
            ));
        }
        let scope = scope_for_with(
            &self.inner,
            &self.audit,
            &self.path,
            AuditOperation::SyncPublish,
            false,
            AuditOperationLayer::Maintenance,
            ScopeOptions {
                absorbs_core: true,
                deferred: true,
            },
        )?;
        Ok(crate::core::audit::AuditAttempt::new(scope).maintenance_poll())
    }
    /// Admit one operating-system mount callback as a single user-visible
    /// operation: Core calls inside it record on this attempt, not as children.
    /// With a coalescer, a best-effort callback that succeeds without a commit
    /// fact joins that adapter's bounded summary instead of recording a start.
    /// `handle` groups summaries per open adapter handle; zero means none.
    pub fn begin_audit_callback(
        &self,
        operation: AuditOperation,
        coalescer: Option<(&crate::core::audit::AuditCoalescer, u64)>,
    ) -> Result<crate::core::audit::AuditAttempt> {
        let scope = scope_for_with(
            &self.inner,
            &self.audit,
            &self.path,
            operation,
            false,
            AuditOperationLayer::Frontend,
            ScopeOptions {
                absorbs_core: true,
                deferred: coalescer.is_some(),
            },
        )?;
        let attempt = crate::core::audit::AuditAttempt::new(scope);
        Ok(match coalescer {
            Some((coalescer, handle)) => attempt.coalesced(coalescer.clone(), handle),
            None => attempt,
        })
    }
    pub(super) fn audited<T>(
        &self,
        operation: AuditOperation,
        work: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let mut scope = self.audit_scope(operation, false)?;
        let result = scope.run(work);
        scope.finish(&result)?;
        result
    }
    /// Audit work that background tasks repeat on a timer. A best-effort
    /// background round leaves no event when it succeeds without calling
    /// `audit::scope::work_found` or committing a fact. Failures, required
    /// mode and every other entry are recorded as [`Self::audited`] does.
    pub(super) fn audited_round<T>(
        &self,
        operation: AuditOperation,
        work: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        let deferred = matches!(
            audit::context::current().entry,
            crate::core::audit::AuditEntryPoint::Background
                | crate::core::audit::AuditEntryPoint::DaemonBackground
        );
        let mut scope = scope_for_with(
            &self.inner,
            &self.audit,
            &self.path,
            operation,
            false,
            AuditOperationLayer::Core,
            ScopeOptions {
                absorbs_core: false,
                deferred,
            },
        )?;
        let result = scope.run(work);
        let idle = crate::core::audit::AuditCompletion {
            result: crate::core::audit::AuditResult::Succeeded,
            error_code: None,
            delivery_state: crate::core::audit::AuditDeliveryState::Unknown,
            input_bytes: None,
            output_bytes: None,
            result_count: None,
            count_accuracy: crate::core::audit::AuditCountAccuracy::Unknown,
        };
        if result.is_err() || scope.park(&idle).is_none() {
            scope.finish(&result)?;
        }
        result
    }
    pub(super) fn audited_vec_read(
        &self,
        work: impl FnOnce() -> Result<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        let mut scope = self.audit_scope(AuditOperation::Read, false)?;
        let result = scope.run(work);
        scope.finish_vec(&result)?;
        result
    }
    /// Device-local effective modes and budgets, independent of shared file retention.
    pub fn audit_config(&self) -> Result<AuditConfig> {
        self.lock_inner()?.check()?;
        Ok(self.audit.config())
    }
    /// Persist a control event before changing the audit mode or budget.
    /// Retry if another audited attempt is still active; existing barriers are never weakened.
    pub fn set_audit_config(&self, config: AuditConfig) -> Result<()> {
        config.validate()?;
        let mut scope = self.audit_scope(AuditOperation::AuditControl, true)?;
        let hub = self.audit_hub()?;
        hub.stop_admissions();
        let result = scope.run(|| {
            let (own_attempts, minimum_budget) = scope.control_boundary();
            if config.event_max_bytes < minimum_budget {
                return Err(Error::InvalidConfig(
                    "Audit event budget cannot fit this control context".into(),
                ));
            }
            if hub.active_attempts() != own_attempts {
                return Err(Error::ConflictError(
                    "Audit configuration requires an idle boundary".into(),
                ));
            }
            let status = hub.status()?;
            if status.pending_operations_count != own_attempts {
                return Err(Error::ConflictError(
                    "Audit recovery or active attempts are pending".into(),
                ));
            }
            hub.persist_barrier()?;
            let inner = self.lock_inner()?;
            let tx = inner.db.write()?;
            let c = crate::core::audit::persistence::cursor(&tx)?;
            if c.outbox_length_bytes
                .saturating_add(c.spool_length_bytes)
                .saturating_add(c.reserved_length_bytes)
                .saturating_add(2 * config.segment_max_bytes)
                > config.spool_max_bytes
            {
                return Err(crate::core::audit::persistence::unavailable(None, None));
            }
            tx.put_sealed(Table::Settings, CONFIG_KEY, &config)?;
            tx.commit()?;
            Ok(())
        });
        let finished = scope.finish(&result);
        if result.is_ok() {
            *self.audit.config.write().unwrap_or_else(|p| p.into_inner()) = config.clone();
            hub.set_config(config);
            // A failed durable barrier leaves admission stopped until recovery.
            finished?;
            hub.persist_barrier()?;
            hub.resume_admissions();
            Ok(())
        } else {
            hub.resume_admissions();
            finished?;
            result
        }
    }
    /// Required persistence health; this initializes and recovers the audit writer.
    pub fn audit_status(&self) -> Result<AuditStatus> {
        self.audit_hub()?.status()
    }
    /// Key-free operational status, retaining explicit unknowns after a cold sealed open.
    pub fn audit_operational_status(&self) -> crate::core::audit::AuditOperationalStatus {
        self.audit.operational_status(self.try_is_unlocked())
    }
    /// Public front doors requiring durable intent are ready only with a healthy writer.
    pub fn audit_frontdoors_ready(&self) -> bool {
        let config = self.audit.config();
        if ![
            crate::core::audit::AuditEntryPoint::Http,
            crate::core::audit::AuditEntryPoint::S3,
        ]
        .into_iter()
        .any(|entry| config.mode(entry) == AuditMode::Required)
        {
            return true;
        }
        self.audit_status()
            .is_ok_and(|status| status.accepting && !status.degraded)
    }
    /// Close current outbox records into immutable encrypted spool objects.
    pub fn flush_audit(&self) -> Result<()> {
        self.audit_hub()?.flush()
    }
    /// Whether this owner has initialized an audit stream; does not create one.
    pub fn audit_writer_initialized(&self) -> bool {
        self.audit.hub.lock().map(|h| h.is_some()).unwrap_or(false)
    }
    /// Confirm only after the transport positively observed exact immutable bytes remotely.
    /// The configured store set is captured in Core, not supplied by an HTTP caller.
    pub fn acknowledge_audit_object(
        &self,
        name: ObjectName,
        store: crate::core::StoreId,
    ) -> Result<()> {
        let mut required = {
            let inner = self.lock_inner()?;
            inner
                .db
                .local_stores()?
                .into_iter()
                .map(|s| s.id)
                .collect::<Vec<_>>()
        };
        required.push(store);
        self.audit_hub()?.acknowledge(name, store, required)
    }
    /// Authenticate and decrypt a known member's independent audit segment.
    /// Revoked authors remain queryable; an unavailable new epoch still fails closed.
    pub fn decode_audit_segment(&self, bytes: &[u8]) -> Result<crate::core::audit::AuditSegment> {
        let mut scope = self.audit_scope(AuditOperation::AuditQuery, true)?;
        let result = scope.run(|| self.decode_audit_segment_inner(bytes));
        if scope.is_enabled() {
            if let Ok(segment) = &result {
                scope.run(|| crate::core::audit::scope::results(segment.events.len() as u64));
            }
        }
        scope.finish(&result)?;
        result
    }
    fn decode_audit_segment_inner(&self, bytes: &[u8]) -> Result<crate::core::audit::AuditSegment> {
        let header = crate::core::audit::AuditSegment::verify_signature(bytes)?;
        let (key, vault_id) = {
            let inner = self.lock_inner()?;
            if !inner.membership.is_member(&header.device) {
                return Err(Error::PermissionDenied(
                    "Audit author is not an admitted device".into(),
                ));
            }
            (
                inner
                    .epoch_keys
                    .get(&header.epoch)
                    .ok_or_else(|| {
                        Error::PermissionDenied("Audit epoch key is unavailable".into())
                    })?
                    .snapshot(),
                inner.vault_id,
            )
        };
        let segment = crate::core::audit::AuditSegment::decode(bytes, &key)?;
        if segment.vault_id != vault_id {
            return Err(Error::Corrupted(
                "Audit segment belongs to another vault".into(),
            ));
        }
        Ok(segment)
    }
    /// Return a read-only verification witness after membership and vault-domain checks.
    pub fn verify_audit_segment(
        &self,
        bytes: &[u8],
    ) -> Result<crate::core::audit::VerifiedAuditSegment> {
        let segment = self.decode_audit_segment(bytes)?;
        Ok(crate::core::audit::VerifiedAuditSegment::new(
            segment, bytes,
        ))
    }
    /// Complete bounded local ciphertext query snapshot; budget overflow is explicit.
    pub fn local_audit_query_objects(&self) -> Result<Vec<(ObjectName, Vec<u8>)>> {
        self.audit_hub()?.query_objects()
    }
    /// Bounded ciphertext publication page; never exposes audit plaintext to a store.
    pub fn pending_audit_objects(&self, limit: usize) -> Result<Vec<(ObjectName, Vec<u8>)>> {
        self.audit_hub()?.pending(limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::audit::{
        AuditChain, AuditCommitState, AuditEntryPoint, AuditEvent, AuditEventKind, AuditResult,
    };
    #[test]
    fn audit_configuration_is_durable_without_sealing_small_export_objects() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let vault = Vault::create(tmp.path().join("vault"), "pw")?;
        let mut config = AuditConfig::default();
        config
            .mode_overrides
            .insert(AuditEntryPoint::Core, AuditMode::BestEffort);
        vault.set_audit_config(config.clone())?;
        assert_eq!(vault.audit_config()?, config);
        assert!(vault.audit_status()?.last_durable_event_sequence >= 3);
        assert!(vault.pending_audit_objects(128)?.is_empty());
        vault.close()?;
        let reopened = Vault::open(tmp.path().join("vault"), "pw")?;
        assert_eq!(reopened.audit_config()?, config);
        reopened.close()?;
        Ok(())
    }

    #[test]
    fn denial_racing_owner_close_preserves_the_unauthorized_response() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let vault = Vault::create(tmp.path().join("v"), "pw")?;
        let mut config = AuditConfig {
            shutdown_timeout_ms: 100,
            ..AuditConfig::default()
        };
        config
            .mode_overrides
            .insert(AuditEntryPoint::Http, AuditMode::Required);
        vault.set_audit_config(config)?;
        let context = audit::AuditContext::authenticated_http(b"public-denial-race-fixture");
        let scope = context.run(|| {
            scope_for(
                &vault.inner,
                &vault.audit,
                &vault.path,
                AuditOperation::Lookup,
                false,
                AuditOperationLayer::Frontend,
            )
        })?;
        // A real outstanding Required denial races the key-wiping transition.
        assert!(matches!(
            vault.clone().close(),
            Err(Error::AuditUnavailable(_))
        ));
        assert_eq!(vault.try_is_unlocked(), Some(false));
        assert!(finish_denial(scope, &vault.audit).is_ok());
        Ok(())
    }

    #[test]
    fn denial_with_a_live_owner_keeps_required_audit_failure() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let vault = Vault::create(tmp.path().join("v"), "pw")?;
        let mut config = AuditConfig::default();
        config
            .mode_overrides
            .insert(AuditEntryPoint::Http, AuditMode::Required);
        vault.set_audit_config(config)?;
        let observer = vault.audit_denial_observer();
        hub_for(&vault.inner, &vault.audit, &vault.path)?.shutdown()?;
        let result = audit::AuditContext::authenticated_http(b"public-live-denial-fixture")
            .run(|| observer.record_denial(AuditOperation::Lookup, false));
        assert!(matches!(result, Err(Error::AuditUnavailable(_))));
        assert_eq!(vault.try_is_unlocked(), Some(true));
        Ok(())
    }

    fn events(vault: &Vault) -> Result<Vec<AuditEvent>> {
        vault.flush_audit()?;
        let objects = vault.pending_audit_objects(128)?;
        let (vault_id, device) = {
            let inner = vault.lock_inner()?;
            (inner.vault_id, inner.device_id)
        };
        let mut chain = AuditChain::new(vault_id, device, 10000)?;
        let mut events = Vec::new();
        for (_, bytes) in objects {
            let header = crate::core::audit::AuditSegment::verify_signature(&bytes)?;
            let key = {
                let inner = vault.lock_inner()?;
                inner
                    .epoch_keys
                    .get(&header.epoch)
                    .ok_or(Error::Aborted)?
                    .snapshot()
            };
            events.extend(chain.accept(&bytes, &key)?.events);
        }
        Ok(events)
    }
    #[test]
    fn frontend_observer_has_no_owner_lease_and_cannot_revive_a_closed_owner() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("v");
        let vault = Vault::create(&path, "pw")?;
        let observer = vault.audit_frontend_observer();
        let context = crate::core::audit::AuditContext::authenticated_http(b"public-session");
        let attempt = context
            .run(|| observer.begin(AuditOperation::Lookup))?
            .ok_or(Error::Aborted)?;
        attempt.finish(crate::core::audit::AuditCompletion {
            result: AuditResult::Succeeded,
            error_code: None,
            delivery_state: crate::core::audit::AuditDeliveryState::NotStarted,
            input_bytes: None,
            output_bytes: None,
            result_count: None,
            count_accuracy: crate::core::audit::AuditCountAccuracy::Unknown,
        })?;
        vault.close()?;
        assert!(
            context
                .run(|| observer.begin(AuditOperation::Lookup))?
                .is_none()
        );
        assert!(!format!("{observer:?}").contains(path.to_str().ok_or(Error::Aborted)?));
        let reopened = Vault::open(&path, "pw")?;
        assert!(
            context
                .run(|| observer.begin(AuditOperation::Lookup))?
                .is_none()
        );
        reopened.close()?;
        Ok(())
    }

    #[test]
    fn required_core_read_write_have_one_logical_attempt_and_exact_committed_identity() -> Result<()>
    {
        let tmp = tempfile::tempdir()?;
        let vault = Vault::create(tmp.path().join("v"), "pw")?;
        let mut config = AuditConfig::default();
        config
            .mode_overrides
            .insert(AuditEntryPoint::Core, AuditMode::Required);
        vault.set_audit_config(config.clone())?;
        vault.write_file("PRIVATE_NAME_CANARY", b"PRIVATE_CONTENT_CANARY")?;
        assert_eq!(
            vault.read_file("PRIVATE_NAME_CANARY")?,
            b"PRIVATE_CONTENT_CANARY"
        );
        let all = events(&vault)?;
        let writes: Vec<_> = all
            .iter()
            .filter(|e| e.operation == AuditOperation::Write)
            .collect();
        assert_eq!(writes.len(), 3);
        assert_eq!(writes[0].event_kind, AuditEventKind::OperationStarted);
        assert_eq!(writes[1].event_kind, AuditEventKind::OperationCommitted);
        assert!(writes[1].file_id.is_some());
        assert!(writes[1].version_id.is_some());
        assert_eq!(writes[2].file_id, writes[1].file_id);
        assert_eq!(writes[2].version_id, writes[1].version_id);
        assert_eq!(writes[2].commit_state, AuditCommitState::Committed);
        assert_eq!(writes[2].input_bytes, Some(22));
        let reads: Vec<_> = all
            .iter()
            .filter(|e| e.operation == AuditOperation::Read)
            .collect();
        assert_eq!(reads.len(), 3);
        assert_eq!(reads[1].event_kind, AuditEventKind::OperationFinished);
        assert_eq!(reads[1].output_bytes, None);
        assert_eq!(reads[2].event_kind, AuditEventKind::OperationProgress);
        assert_eq!(reads[2].file_id, writes[1].file_id);
        assert_eq!(reads[2].version_id, writes[1].version_id);
        assert_eq!(reads[2].output_bytes, Some(22));
        let json = serde_json::to_vec(&all).map_err(|_| Error::Aborted)?;
        assert!(!json.windows(6).any(|w| w == b"CANARY"));
        config
            .mode_overrides
            .insert(AuditEntryPoint::Core, AuditMode::Off);
        vault.set_audit_config(config)?;
        let before = events(&vault)?.len();
        vault.read_file("PRIVATE_NAME_CANARY")?;
        assert_eq!(events(&vault)?.len(), before);
        vault.close()?;
        Ok(())
    }
    #[test]
    fn failed_writer_keeps_accepted_prefix_and_failed_reader_never_creates_a_commit() -> Result<()>
    {
        struct ShortWriter {
            left: usize,
        }
        impl std::io::Write for ShortWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if self.left == 0 {
                    return Err(std::io::Error::other("PRIVATE_ERROR_CANARY"));
                }
                let n = bytes.len().min(self.left);
                self.left -= n;
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        struct FailedReader {
            first: bool,
        }
        impl std::io::Read for FailedReader {
            fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
                if !self.first {
                    return Err(std::io::Error::other("PRIVATE_ERROR_CANARY"));
                }
                self.first = false;
                bytes[..3].copy_from_slice(b"abc");
                Ok(3)
            }
        }
        let tmp = tempfile::tempdir()?;
        let vault = Vault::create(tmp.path().join("v"), "pw")?;
        vault.write_file("source", b"123456789")?;
        let mut config = AuditConfig::default();
        config
            .mode_overrides
            .insert(AuditEntryPoint::Core, AuditMode::Required);
        vault.set_audit_config(config)?;
        assert!(
            vault
                .read_to_writer("source", ShortWriter { left: 3 })
                .is_err()
        );
        assert!(
            vault
                .write_from_reader("PRIVATE_NAME_CANARY", FailedReader { first: true })
                .is_err()
        );
        let all = events(&vault)?;
        let read = all
            .iter()
            .find(|e| {
                e.operation == AuditOperation::Read
                    && e.event_kind == AuditEventKind::OperationFinished
            })
            .ok_or(Error::Aborted)?;
        assert_eq!(read.result, AuditResult::Failed);
        assert_eq!(read.output_bytes, Some(3));
        let write: Vec<_> = all
            .iter()
            .filter(|e| e.operation == AuditOperation::Write)
            .collect();
        assert_eq!(write.len(), 2);
        assert_eq!(write[1].input_bytes, Some(3));
        assert_eq!(write[1].commit_state, AuditCommitState::None);
        assert!(
            !String::from_utf8_lossy(&serde_json::to_vec(&all).map_err(|_| Error::Aborted)?)
                .contains("CANARY")
        );
        vault.close()?;
        Ok(())
    }
    #[test]
    fn detached_handle_reads_name_the_actual_body_and_orphan_writes_have_no_version() -> Result<()>
    {
        let tmp = tempfile::tempdir()?;
        let vault = Vault::create(tmp.path().join("v"), "pw")?;
        vault.write_file("f", b"original")?;
        let original = vault.get_file_info("f")?;
        let mut config = AuditConfig::default();
        config
            .mode_overrides
            .insert(AuditEntryPoint::Core, AuditMode::Required);
        vault.set_audit_config(config)?;
        let handle = vault.open_file_handle("f")?;
        vault.delete_file("f")?;
        vault.write_file("f", b"replacement")?;
        let mut out = Vec::new();
        handle.read_to_writer(&mut out)?;
        assert_eq!(out, b"original");
        let all = events(&vault)?;
        let read = all
            .iter()
            .find(|e| {
                e.operation == AuditOperation::Read
                    && e.event_kind == AuditEventKind::OperationFinished
            })
            .ok_or(Error::Aborted)?;
        assert_eq!(read.file_id, Some(original.file));
        assert_eq!(read.version_id, Some(original.version));
        assert!(read.handle_id.is_some());
        handle.write_range(0, b"private")?;
        let mut out = Vec::new();
        handle.read_to_writer(&mut out)?;
        let all = events(&vault)?;
        let last = all
            .iter()
            .rev()
            .find(|e| {
                e.operation == AuditOperation::Read
                    && e.event_kind == AuditEventKind::OperationFinished
            })
            .ok_or(Error::Aborted)?;
        assert_eq!(last.file_id, Some(original.file));
        assert_eq!(last.version_id, None);
        drop(handle);
        vault.close()?;
        Ok(())
    }
    #[test]
    fn writer_callback_reentry_has_child_attempts_without_changing_outer_snapshot() -> Result<()> {
        struct Reentrant {
            vault: Vault,
            once: bool,
            bytes: Vec<u8>,
        }
        impl std::io::Write for Reentrant {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if !self.once {
                    self.once = true;
                    self.vault
                        .write_file("f", b"new body")
                        .map_err(|_| std::io::Error::other("callback failed"))?;
                    self.vault
                        .get_file_info("f")
                        .map_err(|_| std::io::Error::other("callback failed"))?;
                }
                self.bytes.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let tmp = tempfile::tempdir()?;
        let vault = Vault::create(tmp.path().join("v"), "pw")?;
        vault.write_file("f", b"old body")?;
        let old = vault.get_file_info("f")?;
        let mut config = AuditConfig::default();
        config
            .mode_overrides
            .insert(AuditEntryPoint::Core, AuditMode::Required);
        vault.set_audit_config(config)?;
        let mut writer = Reentrant {
            vault: vault.clone(),
            once: false,
            bytes: Vec::new(),
        };
        vault.read_to_writer("f", &mut writer)?;
        assert_eq!(writer.bytes, b"old body");
        drop(writer);
        let all = events(&vault)?;
        let read = all
            .iter()
            .find(|e| {
                e.operation == AuditOperation::Read
                    && e.event_kind == AuditEventKind::OperationFinished
            })
            .ok_or(Error::Aborted)?;
        assert_eq!(read.version_id, Some(old.version));
        assert_eq!(read.output_bytes, Some(8));
        let writes: Vec<_> = all
            .iter()
            .filter(|e| e.operation == AuditOperation::Write)
            .collect();
        assert_eq!(writes.len(), 3);
        assert!(
            writes
                .iter()
                .all(|e| e.parent_operation_id == Some(read.operation_id))
        );
        assert_ne!(writes[2].version_id, read.version_id);
        let lookups: Vec<_> = all
            .iter()
            .filter(|e| e.operation == AuditOperation::Lookup)
            .collect();
        assert_eq!(lookups.len(), 2);
        assert!(
            lookups
                .iter()
                .all(|e| e.parent_operation_id == Some(read.operation_id))
        );
        vault.close()?;
        Ok(())
    }
    #[test]
    fn off_foreign_vault_callback_does_not_pollute_the_audited_vault() -> Result<()> {
        struct Foreign {
            vault: Vault,
            first: bool,
        }
        impl std::io::Read for Foreign {
            fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
                if !self.first {
                    return Ok(0);
                }
                self.first = false;
                self.vault
                    .read_file("PRIVATE_FOREIGN_CANARY")
                    .map_err(|_| std::io::Error::other("callback failed"))?;
                bytes[..3].copy_from_slice(b"abc");
                Ok(3)
            }
        }
        let tmp = tempfile::tempdir()?;
        let a = Vault::create(tmp.path().join("a"), "pw")?;
        let b = Vault::create(tmp.path().join("b"), "pw")?;
        a.write_file("PRIVATE_FOREIGN_CANARY", b"foreign content")?;
        let mut config = AuditConfig::default();
        config
            .mode_overrides
            .insert(AuditEntryPoint::Core, AuditMode::Required);
        b.set_audit_config(config)?;
        b.write_from_reader(
            "target",
            Foreign {
                vault: a.clone(),
                first: true,
            },
        )?;
        let all = events(&b)?;
        let write = all
            .iter()
            .find(|e| {
                e.operation == AuditOperation::Write
                    && e.event_kind == AuditEventKind::OperationFinished
            })
            .ok_or(Error::Aborted)?;
        assert_eq!(write.input_bytes, Some(3));
        assert_eq!(write.output_bytes, None);
        assert!(write.file_id.is_some());
        assert!(!a.audit_writer_initialized());
        assert!(
            !String::from_utf8_lossy(&serde_json::to_vec(&all).map_err(|_| Error::Aborted)?)
                .contains("CANARY")
        );
        a.close()?;
        b.close()?;
        Ok(())
    }
    #[test]
    fn split_staging_records_one_attempt_across_threads_and_cancellation() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let vault = Vault::create(tmp.path().join("v"), "pw")?;
        let mut config = AuditConfig::default();
        config
            .mode_overrides
            .insert(AuditEntryPoint::Core, AuditMode::Required);
        vault.set_audit_config(config)?;
        let staged = vault.prepare_write("f")?;
        let staged = std::thread::spawn(move || staged.read_from_reader(&b"staged body"[..]))
            .join()
            .map_err(|_| Error::Aborted)??;
        let receipt = vault.commit_write_receipt(staged)?;
        let canceled = vault
            .prepare_write("canceled")?
            .read_from_reader(&b"discard"[..])?;
        drop(canceled);
        vault.flush_audit()?;
        let all = events(&vault)?;
        let writes: Vec<_> = all
            .iter()
            .filter(|e| e.operation == AuditOperation::Write)
            .collect();
        assert_eq!(writes.len(), 5);
        let committed: Vec<_> = writes
            .iter()
            .filter(|e| e.event_kind == AuditEventKind::OperationCommitted)
            .collect();
        assert_eq!(committed.len(), 1);
        let finished = writes
            .iter()
            .find(|e| {
                e.event_kind == AuditEventKind::OperationFinished
                    && e.result == AuditResult::Succeeded
            })
            .ok_or(Error::Aborted)?;
        assert_eq!(finished.file_id, Some(receipt.file));
        assert_eq!(finished.version_id, Some(receipt.version));
        assert_eq!(finished.version_size_bytes, Some(11));
        assert_eq!(finished.input_bytes, Some(11));
        assert_eq!(finished.operation_id, committed[0].operation_id);
        let canceled = writes
            .iter()
            .find(|e| e.result == AuditResult::Cancelled)
            .ok_or(Error::Aborted)?;
        assert_eq!(canceled.input_bytes, Some(7));
        assert_eq!(canceled.commit_state, AuditCommitState::None);
        assert_eq!(vault.audit_status()?.pending_operations_count, 0);
        assert!(vault.get_file_info("canceled").is_err());
        vault.close()?;
        Ok(())
    }

    #[test]
    fn sealed_denials_survive_until_unlock_and_old_stages_cannot_enter_a_new_generation()
    -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let vault = Vault::create(tmp.path().join("v"), "pw")?;
        vault.write_file("f", b"body")?;
        let mut config = AuditConfig {
            shutdown_timeout_ms: 2000,
            ..AuditConfig::default()
        };
        config
            .mode_overrides
            .insert(AuditEntryPoint::Core, AuditMode::Required);
        vault.set_audit_config(config)?;
        let staged = vault.prepare_write("old")?;
        assert!(matches!(vault.seal(), Err(Error::AuditUnavailable(_))));
        assert!(vault.is_sealed());
        assert!(matches!(vault.read_file("f"), Err(Error::Sealed)));
        assert!(matches!(vault.get_file_info("f"), Err(Error::Sealed)));
        // The timed-out seal leaves the old audit worker to finish its last flush
        // and release the writer lease. Until then a new generation is fenced, as
        // the hub tests pin, and the failed unseal leaves the vault sealed, so it
        // is retried within a bound.
        let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            match vault.unseal_with_password("pw") {
                Ok(unsealed) => {
                    assert!(unsealed);
                    break;
                }
                Err(Error::AuditUnavailable(_)) if std::time::Instant::now() < until => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(error) => return Err(error),
            }
        }
        assert!(staged.read_from_reader(&b"revoked"[..]).is_err());
        assert_eq!(vault.read_file("f")?, b"body");
        let all = events(&vault)?;
        let denials: Vec<_> = all
            .iter()
            .filter(|e| e.event_kind == AuditEventKind::SealedDenials)
            .collect();
        assert_eq!(denials.len(), 1);
        assert_eq!(denials[0].result_count, Some(2));
        assert!(all.iter().any(|e| e.operation == AuditOperation::Unlock
            && e.event_kind == AuditEventKind::OperationFinished
            && e.result == AuditResult::Succeeded));
        // The held stage above never releases, so the seal waits out the budget
        // and fails; the budget is long enough that unseal and the assertions
        // after it succeed on a loaded machine. Cleanup uses the normal
        // shutdown budget after every lifecycle assertion has passed.
        let mut cleanup = vault.audit_config()?;
        cleanup.shutdown_timeout_ms = AuditConfig::default().shutdown_timeout_ms;
        vault.set_audit_config(cleanup)?;
        vault.close()?;
        Ok(())
    }
    #[test]
    fn frontend_delivery_failure_keeps_absorbed_commit_and_control_accepts_only_own_ancestors()
    -> Result<()> {
        use crate::core::audit::{
            AuditCompletion, AuditCountAccuracy, AuditDeliveryState, AuditErrorCode,
            AuditOperationLayer,
        };
        let tmp = tempfile::tempdir()?;
        let vault = Vault::create(tmp.path().join("v"), "pw")?;
        let context =
            crate::core::audit::AuditContext::authenticated_http(b"PRIVATE_FRONTEND_TOKEN_CANARY");
        let frontend = context.run(|| vault.begin_audit_frontend(AuditOperation::Write))?;
        frontend
            .context()
            .run(|| vault.write_file("PRIVATE_FRONTEND_NAME_CANARY", b"body"))?;
        frontend.finish(AuditCompletion {
            result: AuditResult::Failed,
            error_code: Some(AuditErrorCode::Io),
            delivery_state: AuditDeliveryState::Failed,
            input_bytes: Some(4),
            output_bytes: Some(0),
            result_count: None,
            count_accuracy: AuditCountAccuracy::ExactAtBoundary,
        })?;
        let parent = context.run(|| vault.begin_audit_frontend(AuditOperation::AuditControl))?;
        let mut config = vault.audit_config()?;
        config
            .mode_overrides
            .insert(AuditEntryPoint::Http, AuditMode::Off);
        parent.context().run(|| vault.set_audit_config(config))?;
        parent.finish(AuditCompletion {
            result: AuditResult::Succeeded,
            error_code: None,
            delivery_state: AuditDeliveryState::Completed,
            input_bytes: None,
            output_bytes: None,
            result_count: None,
            count_accuracy: AuditCountAccuracy::Unknown,
        })?;
        let all = events(&vault)?;
        let committed = all
            .iter()
            .find(|e| {
                e.operation == AuditOperation::Write
                    && e.event_kind == AuditEventKind::OperationCommitted
            })
            .ok_or(Error::Aborted)?;
        let frontend = all
            .iter()
            .find(|e| {
                e.operation == AuditOperation::Write
                    && e.operation_layer == AuditOperationLayer::Frontend
                    && e.event_kind == AuditEventKind::OperationFinished
            })
            .ok_or(Error::Aborted)?;
        assert_eq!(frontend.result, AuditResult::Failed);
        assert_eq!(frontend.commit_state, AuditCommitState::Committed);
        assert_eq!(frontend.file_id, committed.file_id);
        assert_eq!(frontend.version_id, committed.version_id);
        assert_eq!(committed.operation_id, frontend.operation_id);
        assert_eq!(committed.operation_layer, AuditOperationLayer::Frontend);
        assert_eq!(committed.parent_operation_id, frontend.parent_operation_id);
        assert!(
            !all.iter()
                .any(|event| event.operation == AuditOperation::Write
                    && event.operation_layer == AuditOperationLayer::Core)
        );
        assert_eq!(frontend.input_bytes, Some(4));
        assert_eq!(frontend.output_bytes, Some(0));
        assert_eq!(
            frontend.actor.identity_assurance,
            crate::core::audit::AuditIdentityAssurance::Authenticated
        );
        assert!(
            !String::from_utf8_lossy(&serde_json::to_vec(&all).map_err(|_| Error::Aborted)?)
                .contains("CANARY")
        );
        vault.close()?;
        Ok(())
    }
    #[test]
    fn forced_publication_keeps_the_created_version_after_local_entry_cleanup() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let vault = Vault::create(tmp.path().join("v"), "pw")?;
        vault.set_local_only_patterns(&["*.tmp".to_owned()])?;
        vault.write_file("f.tmp", b"old private body")?;
        let old = vault.get_file_info("f.tmp")?;
        assert!(old.local_only);
        let mut config = AuditConfig::default();
        config
            .mode_overrides
            .insert(AuditEntryPoint::Core, AuditMode::Required);
        vault.set_audit_config(config)?;
        vault.write_file_with(
            "f.tmp",
            b"new shared body",
            ContentType::Detect,
            Publish::Force,
        )?;
        let current = vault.get_file_info("f.tmp")?;
        assert!(!current.local_only);
        assert_ne!(old.file, current.file);
        let all = events(&vault)?;
        let finish = all
            .iter()
            .find(|e| {
                e.operation == AuditOperation::Write
                    && e.event_kind == AuditEventKind::OperationFinished
            })
            .ok_or(Error::Aborted)?;
        assert_eq!(finish.file_id, Some(current.file));
        assert_eq!(finish.version_id, Some(current.version));
        assert_eq!(finish.version_size_bytes, Some(15));
        assert_eq!(finish.input_bytes, Some(15));
        assert_eq!(finish.commit_state, AuditCommitState::Committed);
        let commits: Vec<_> = all
            .iter()
            .filter(|e| {
                e.operation_id == finish.operation_id
                    && e.event_kind == AuditEventKind::OperationCommitted
            })
            .collect();
        assert!(
            commits
                .iter()
                .any(|e| e.version_id == Some(current.version))
        );
        vault.close()?;
        Ok(())
    }
    #[test]
    fn best_effort_startup_failure_keeps_business_live_and_recovery_records_a_bounded_gap()
    -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("v");
        let vault = Vault::create(&path, "pw")?;
        vault.write_file("f", b"old")?;
        let mut config = AuditConfig::default();
        config
            .mode_overrides
            .insert(AuditEntryPoint::Core, AuditMode::BestEffort);
        config
            .mode_overrides
            .insert(AuditEntryPoint::Http, AuditMode::Required);
        vault.set_audit_config(config)?;
        assert!(vault.seal()?);
        std::fs::rename(path.join("audit"), path.join("audit-saved"))?;
        std::fs::write(path.join("audit"), b"block writer initialization")?;
        assert!(vault.unseal_with_password("pw")?);
        assert_eq!(vault.read_file("f")?, b"old");
        vault.write_file("f", b"new")?;
        let status = vault.audit_operational_status();
        assert!(status.degraded);
        assert!(status.lost_events_count >= 6);
        let http = crate::core::audit::AuditContext::authenticated_http(
            b"PRIVATE_FAILED_WRITER_TOKEN_CANARY",
        );
        assert!(matches!(
            http.run(|| vault.read_file("f")),
            Err(Error::AuditUnavailable(_))
        ));
        std::fs::remove_file(path.join("audit"))?;
        std::fs::rename(path.join("audit-saved"), path.join("audit"))?;
        std::thread::sleep(std::time::Duration::from_millis(1050));
        assert_eq!(http.run(|| vault.read_file("f"))?, b"new");
        let all = events(&vault)?;
        let gap = all
            .iter()
            .find(|e| e.event_kind == AuditEventKind::Gap)
            .ok_or(Error::Aborted)?;
        assert!(gap.result_count.is_some_and(|n| n >= 6));
        assert_eq!(
            gap.count_accuracy,
            crate::core::audit::AuditCountAccuracy::LowerBound
        );
        assert_eq!(gap.file_id, None);
        assert_eq!(gap.version_id, None);
        assert!(vault.audit_operational_status().lost_events_count >= 6);
        vault.close()?;
        Ok(())
    }
    #[test]
    fn export_records_each_actual_version_and_independent_total_without_plaintext_on_disk()
    -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("v");
        let vault = Vault::create(&path, "PRIVATE_AUDIT_PASSWORD_CANARY")?;
        vault.write_file("PRIVATE_AUDIT_PATH_CANARY", b"PRIVATE_AUDIT_BODY_CANARY")?;
        let first = vault.get_file_info("PRIVATE_AUDIT_PATH_CANARY")?;
        vault.write_file("other", b"two")?;
        let second = vault.get_file_info("other")?;
        let mut config = AuditConfig::default();
        config
            .mode_overrides
            .insert(AuditEntryPoint::Core, AuditMode::Required);
        vault.set_audit_config(config)?;
        let report = vault.export_plaintext(
            tmp.path().canonicalize()?.join("export"),
            crate::core::ExportOptions::default(),
        )?;
        assert_eq!(report.files, 2);
        let all = events(&vault)?;
        let export = all
            .iter()
            .find(|e| {
                e.operation == AuditOperation::Export
                    && e.event_kind == AuditEventKind::OperationFinished
            })
            .ok_or(Error::Aborted)?;
        assert_eq!(export.result_count, Some(2));
        assert_eq!(export.output_bytes, Some(first.size + second.size));
        assert!(export.file_id.is_none());
        assert!(export.version_id.is_none());
        let reads: Vec<_> = all
            .iter()
            .filter(|e| {
                e.operation == AuditOperation::Read
                    && e.event_kind == AuditEventKind::OperationFinished
                    && e.parent_operation_id == Some(export.operation_id)
            })
            .collect();
        assert_eq!(reads.len(), 2);
        for info in [first, second] {
            let read = reads
                .iter()
                .find(|e| e.file_id == Some(info.file))
                .ok_or(Error::Aborted)?;
            assert_eq!(read.version_id, Some(info.version));
            assert_eq!(read.output_bytes, Some(info.size));
        }
        assert!(
            !serde_json::to_string(&all)
                .map_err(|_| Error::Aborted)?
                .contains("CANARY")
        );
        vault.close()?;
        fn scan(path: &std::path::Path) -> Result<()> {
            for entry in std::fs::read_dir(path)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    scan(&entry.path())?;
                } else {
                    let bytes = std::fs::read(entry.path())?;
                    for canary in [
                        b"PRIVATE_AUDIT_PASSWORD_CANARY".as_slice(),
                        b"PRIVATE_AUDIT_PATH_CANARY",
                        b"PRIVATE_AUDIT_BODY_CANARY",
                    ] {
                        assert!(
                            !bytes.windows(canary.len()).any(|w| w == canary),
                            "plaintext canary in vault persistence"
                        );
                    }
                }
            }
            Ok(())
        }
        scan(&path)?;
        Ok(())
    }
    #[test]
    fn audit_history_remains_readable_after_author_revocation_but_new_epoch_is_private()
    -> Result<()> {
        fn enroll(root: &std::path::Path, name: &str, source: &Vault) -> Result<Vault> {
            let pending = crate::core::vault::PendingDevice::new(name)?;
            let bundle = source.enroll_device(&pending.request()?)?;
            pending.complete(
                root.join(name),
                "pw",
                &bundle,
                crate::core::LogicalArtifactLimits::default(),
            )
        }
        fn exchange(from: &Vault, to: &Vault) -> Result<()> {
            let mut pending: Vec<_> = from
                .export_segments_since(&[])?
                .into_iter()
                .map(|(_, b)| b)
                .collect();
            for _ in 0..20 {
                let before = pending.len();
                let mut deferred = Vec::new();
                for bytes in pending {
                    if matches!(
                        to.import_segment(&bytes)?,
                        crate::core::index::ImportOutcome::Deferred { .. }
                    ) {
                        deferred.push(bytes);
                    }
                }
                pending = deferred;
                if pending.is_empty() {
                    return Ok(());
                }
                if pending.len() == before {
                    break;
                }
            }
            Err(Error::Aborted)
        }
        let tmp = tempfile::tempdir()?;
        let (a, recovery) = Vault::create_with_recovery_key(tmp.path().join("a"), "pw")?;
        let b = enroll(tmp.path(), "b", &a)?;
        let c = enroll(tmp.path(), "c", &a)?;
        exchange(&a, &b)?;
        let mut config = AuditConfig::default();
        config
            .mode_overrides
            .insert(AuditEntryPoint::Core, AuditMode::Required);
        b.set_audit_config(config.clone())?;
        b.write_file("PRIVATE_REVOKED_AUTHOR_CANARY", b"before revoke")?;
        let old = b.pending_audit_objects(128)?;
        exchange(&b, &a)?;
        exchange(&b, &c)?;
        a.revoke_device(b.device_id()?)?;
        exchange(&a, &c)?;
        for (_, bytes) in &old {
            a.decode_audit_segment(bytes)?;
            c.decode_audit_segment(bytes)?;
        }
        a.set_audit_config(config)?;
        a.write_file("PRIVATE_NEW_EPOCH_CANARY", b"after revoke")?;
        a.flush_audit()?;
        let new = a.pending_audit_objects(128)?;
        let current = a.current_epoch()?;
        let new: Vec<_> = new
            .into_iter()
            .filter(|(_, bytes)| {
                crate::core::audit::AuditSegment::verify_signature(bytes)
                    .is_ok_and(|h| h.epoch == current)
            })
            .collect();
        assert!(!new.is_empty());
        for (_, bytes) in &new {
            c.decode_audit_segment(bytes)?;
            assert!(b.decode_audit_segment(bytes).is_err());
        }
        let info = a.init_info()?;
        let recovery_objects =
            a.recovery_join_objects(crate::core::LogicalArtifactLimits::default())?;
        let recovered = Vault::join_with_recovery_key(
            tmp.path().join("recovered"),
            "pw",
            "recovered",
            &info,
            &recovery,
            &recovery_objects,
            crate::core::LogicalArtifactLimits::default(),
        )?;
        for (_, bytes) in old.iter().chain(new.iter()) {
            recovered.decode_audit_segment(bytes)?;
        }
        Ok(())
    }
    #[test]
    fn concurrent_required_ranges_stay_bounded_and_preserve_each_actual_return() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let vault = Vault::create(tmp.path().join("v"), "pw")?;
        vault.write_file("f", &[0x61; 8192])?;
        let info = vault.get_file_info("f")?;
        let mut config = AuditConfig::default();
        config
            .mode_overrides
            .insert(AuditEntryPoint::Core, AuditMode::Required);
        vault.set_audit_config(config.clone())?;
        let workers: Vec<_> = (0..4)
            .map(|worker| {
                let vault = vault.clone();
                std::thread::spawn(move || -> Result<()> {
                    for n in 0..32 {
                        assert_eq!(vault.read_range("f", worker * 32 + n, 64)?, [0x61; 64]);
                    }
                    Ok(())
                })
            })
            .collect();
        for worker in workers {
            worker.join().map_err(|_| Error::Aborted)??;
        }
        let all = events(&vault)?;
        let reads: Vec<_> = all
            .iter()
            .filter(|e| {
                e.operation == AuditOperation::Read
                    && e.event_kind == AuditEventKind::OperationProgress
            })
            .collect();
        assert_eq!(reads.len(), 128);
        assert_eq!(
            reads
                .iter()
                .map(|e| e.operation_id)
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            128
        );
        for read in reads {
            assert_eq!(read.file_id, Some(info.file));
            assert_eq!(read.version_id, Some(info.version));
            assert_eq!(read.output_bytes, Some(64));
            assert_eq!(read.requested_length_bytes, Some(64));
        }
        let status = vault.audit_status()?;
        assert_eq!(status.pending_operations_count, 0);
        assert_eq!(status.lost_events_count, 0);
        assert!(status.queued_length_bytes <= config.queue_max_bytes);
        assert!(
            status.spool_length_bytes + status.outbox_length_bytes + status.reserved_length_bytes
                <= config.spool_max_bytes
        );
        vault.close()?;
        Ok(())
    }

    #[test]
    fn move_facts_capture_each_actual_parent_and_mixed_summaries_have_no_single_target()
    -> Result<()> {
        fn directory(vault: &Vault, path: &str) -> Result<FileId> {
            let inner = vault.lock_inner()?;
            let tx = inner.db.read()?;
            super::super::directories::shown_directory(&tx, path)?
                .map(|(id, _, _)| id)
                .ok_or(Error::Aborted)
        }
        let tmp = tempfile::tempdir()?;
        let v = Vault::create(tmp.path().join("v"), "pw")?;
        for name in ["source-a", "source-b", "target-a", "target-b"] {
            v.create_directory(name)?;
        }
        v.write_file("source-a/one", b"one")?;
        v.write_file("source-b/two", b"two")?;
        let one = v.get_file_info("source-a/one")?;
        let two = v.get_file_info("source-b/two")?;
        let from_a = directory(&v, "source-a")?;
        let from_b = directory(&v, "source-b")?;
        let to_a = directory(&v, "target-a")?;
        let to_b = directory(&v, "target-b")?;
        let mut config = AuditConfig::default();
        config
            .mode_overrides
            .insert(AuditEntryPoint::Core, AuditMode::Required);
        v.set_audit_config(config)?;
        assert_eq!(
            v.move_files_batch(&[
                ("source-a/one", "target-a/one"),
                ("source-b/two", "target-b/two")
            ])?,
            2
        );
        let all = events(&v)?;
        let commits: Vec<_> = all
            .iter()
            .filter(|e| {
                e.operation == AuditOperation::Move
                    && e.event_kind == AuditEventKind::OperationCommitted
            })
            .collect();
        for (file, source, destination) in [(one.file, from_a, to_a), (two.file, from_b, to_b)] {
            let fact = commits
                .iter()
                .find(|e| e.file_id == Some(file))
                .ok_or(Error::Aborted)?;
            assert_eq!(fact.source_scope_file_id, Some(source));
            assert_eq!(fact.destination_scope_file_id, Some(destination));
        }
        let summary = all
            .iter()
            .find(|e| {
                e.operation == AuditOperation::Move
                    && e.event_kind == AuditEventKind::OperationFinished
            })
            .ok_or(Error::Aborted)?;
        assert!(summary.file_id.is_none() && summary.version_id.is_none());
        assert!(
            summary.source_scope_file_id.is_none() && summary.destination_scope_file_id.is_none()
        );
        v.move_file("target-a/one", "source-a/again")?;
        let all = events(&v)?;
        let single = all
            .iter()
            .rev()
            .find(|e| {
                e.operation == AuditOperation::Move
                    && e.event_kind == AuditEventKind::OperationFinished
            })
            .ok_or(Error::Aborted)?;
        assert_eq!(single.file_id, Some(one.file));
        assert_eq!(single.source_scope_file_id, Some(to_a));
        assert_eq!(single.destination_scope_file_id, Some(from_a));
        let query = crate::core::audit::AuditQuery {
            file_id: Some(from_a),
            device_id: None,
            from_epoch_ms: None,
            through_epoch_ms: None,
            result: None,
            limit_count: 100,
        };
        let objects = v
            .local_audit_query_objects()?
            .into_iter()
            .map(|(_, bytes)| bytes)
            .collect();
        let page = v.query_audit_objects(query, objects)?;
        assert!(
            page.events
                .iter()
                .any(|e| e.file_id == Some(one.file) && e.source_scope_file_id == Some(from_a))
        );
        assert!(page
            .events
            .iter()
            .any(|e| e.file_id == Some(one.file) && e.destination_scope_file_id == Some(from_a)));
        Ok(())
    }
    #[test]
    fn subtree_moves_keep_shared_and_local_parent_identities_from_the_original_snapshot()
    -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let v = Vault::create(tmp.path().join("v"), "pw")?;
        v.set_local_only_patterns(&["*.tmp".to_owned()])?;
        v.create_directory("tree")?;
        v.create_directory("tree/sub")?;
        v.create_directory("destination")?;
        v.write_file("tree/sub/shared", b"shared")?;
        v.write_file("tree/sub/local.tmp", b"local")?;
        let shared = v.get_file_info("tree/sub/shared")?.file;
        let local = v.get_file_info("tree/sub/local.tmp")?;
        assert!(local.local_only);
        let sub = {
            let inner = v.lock_inner()?;
            let tx = inner.db.read()?;
            super::super::directories::shown_directory(&tx, "tree/sub")?
                .ok_or(Error::Aborted)?
                .0
        };
        let mut config = AuditConfig::default();
        config
            .mode_overrides
            .insert(AuditEntryPoint::Core, AuditMode::Required);
        v.set_audit_config(config)?;
        v.rename_directory("tree", "destination/moved", false)?;
        assert_eq!(v.read_file("destination/moved/sub/shared")?, b"shared");
        assert_eq!(v.read_file("destination/moved/sub/local.tmp")?, b"local");
        let all = events(&v)?;
        for file in [shared, local.file] {
            let facts: Vec<_> = all
                .iter()
                .filter(|e| {
                    e.operation == AuditOperation::Move
                        && e.event_kind == AuditEventKind::OperationCommitted
                        && e.file_id == Some(file)
                })
                .collect();
            assert!(!facts.is_empty());
            for fact in facts {
                assert_eq!(fact.source_scope_file_id, Some(sub));
                assert_eq!(fact.destination_scope_file_id, Some(sub));
            }
        }
        v.close()?;
        Ok(())
    }

    #[test]
    fn transaction_fact_budget_rolls_required_back_and_marks_best_effort_loss() -> Result<()> {
        let root = tempfile::tempdir()?;
        for (index, mode) in [AuditMode::Required, AuditMode::BestEffort]
            .into_iter()
            .enumerate()
        {
            let vault = Vault::create(root.path().join(index.to_string()), "pw")?;
            let names: Vec<_> = (0..9).map(|n| format!("file-{n}")).collect();
            for name in &names {
                vault.write_file(name, b"body")?;
            }
            let mut config = AuditConfig {
                event_max_bytes: 1024,
                queue_max_bytes: 2048,
                shutdown_timeout_ms: 2000,
                ..AuditConfig::default()
            };
            config.mode_overrides.insert(AuditEntryPoint::Core, mode);
            vault.set_audit_config(config)?;
            let refs: Vec<_> = names.iter().map(String::as_str).collect();
            let result = vault.delete_files_batch(&refs);
            if mode == AuditMode::Required {
                assert!(matches!(result, Err(Error::AuditUnavailable(_))));
                for name in &names {
                    let mut bytes = Vec::new();
                    vault
                        .read_to_writer(name, &mut bytes)
                        .expect("required rollback source remains readable");
                    assert_eq!(bytes, b"body");
                }
            } else {
                assert_eq!(
                    result.expect("best effort budget does not reject the batch"),
                    9
                );
                for name in &names {
                    assert!(!vault.exists(name)?);
                }
                vault
                    .flush_audit()
                    .expect("flush bounded best effort observations");
                assert!(vault.audit_status()?.lost_events_count > 0);
                let all = events(&vault).expect("decode bounded best effort observations");
                let facts: Vec<_> = all
                    .iter()
                    .filter(|e| {
                        e.operation == AuditOperation::Delete
                            && e.event_kind == AuditEventKind::OperationCommitted
                    })
                    .collect();
                assert!(!facts.is_empty() && facts.len() <= 8);
                for summary in all.iter().filter(|e| {
                    e.operation == AuditOperation::Delete
                        && e.event_kind == AuditEventKind::OperationFinished
                }) {
                    assert!(
                        summary.file_id.is_none()
                            && summary.version_id.is_none()
                            && summary.version_size_bytes.is_none()
                    );
                }
            }
            if mode == AuditMode::Required {
                // Segments close by age only once a minute; seal them before the
                // deliberately short shutdown budget instead of inside it.
                vault.flush_audit()?;
            }
            let pending = vault.audit_status()?.pending_operations_count;
            let closed = vault.close();
            if mode == AuditMode::BestEffort && pending > 0 {
                // Deliberate queue loss can leave durable starts without a
                // finish. Shutdown must report pending work, not fake success.
                assert!(matches!(closed, Err(Error::AuditUnavailable(_))));
            } else {
                closed.expect("close owner without unfinished observations");
            }
        }
        Ok(())
    }

    #[test]
    fn required_move_observation_budget_rejects_before_any_batch_mutation() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let v = Vault::create(tmp.path().join("v"), "pw")?;
        for n in 0..9 {
            v.write_file(&format!("old-{n}"), b"body")?;
        }
        let mut config = AuditConfig {
            event_max_bytes: 1024,
            queue_max_bytes: 2048,
            ..AuditConfig::default()
        };
        config
            .mode_overrides
            .insert(AuditEntryPoint::Core, AuditMode::Required);
        v.set_audit_config(config)
            .expect("configure finite move budget");
        let names: Vec<_> = (0..9)
            .map(|n| (format!("old-{n}"), format!("new-{n}")))
            .collect();
        let operations: Vec<_> = names
            .iter()
            .map(|(a, b)| (a.as_str(), b.as_str()))
            .collect();
        assert!(matches!(
            v.move_files_batch(&operations),
            Err(Error::AuditUnavailable(_))
        ));
        for (old, new) in names {
            let mut bytes = Vec::new();
            v.read_to_writer(&old, &mut bytes)
                .expect("read unchanged source after rejected batch");
            assert_eq!(bytes, b"body");
            assert!(
                !v.exists(&new)
                    .expect("query unchanged destination after rejected batch")
            );
        }
        let all = events(&v)?;
        assert!(!all.iter().any(|e| e.operation == AuditOperation::Move
            && e.event_kind == AuditEventKind::OperationCommitted));
        Ok(())
    }

    #[test]
    fn prefetch_observes_each_captured_version_without_claiming_application_plaintext() -> Result<()>
    {
        use crate::core::audit::{AuditContext, AuditIdentitySource, AuditPurpose};
        let tmp = tempfile::tempdir()?;
        let a = Vault::create(tmp.path().join("a"), "pw")?;
        let pending = crate::core::vault::PendingDevice::new("b")?;
        let bundle = a.enroll_device(&pending.request()?)?;
        let b = pending.complete(
            tmp.path().join("b"),
            "pw",
            &bundle,
            crate::core::LogicalArtifactLimits::default(),
        )?;
        a.write_file(
            "PRIVATE_PREFETCH_PATH_CANARY",
            b"PRIVATE_PREFETCH_BODY_CANARY",
        )?;
        for (_, bytes) in a.export_segments_since(&[])? {
            b.import_segment(&bytes)?;
        }
        let info = b.get_file_info("PRIVATE_PREFETCH_PATH_CANARY")?;
        let mut config = AuditConfig::default();
        config
            .mode_overrides
            .insert(AuditEntryPoint::DaemonBackground, AuditMode::Required);
        b.set_audit_config(config)?;
        let background = AuditContext::background(true);
        let missing = background.run(|| b.fetch_missing_content())?;
        assert!(missing.missing_units > 0);
        b.add_content_source(a.cached_ciphertext_source()?)?;
        let complete = background.run(|| b.fetch_missing_content())?;
        assert_eq!(complete.missing_units, 0);
        assert!(complete.fetched_units > 0);
        let all = events(&b)?;
        let fills: Vec<_> = all
            .iter()
            .filter(|e| {
                e.operation == AuditOperation::Prefetch
                    && e.event_kind == AuditEventKind::OperationFinished
                    && e.file_id == Some(info.file)
            })
            .collect();
        // The sourceless attempt filled nothing, so only the actual fill has a
        // per-version observation; repeated idle wakes add no per-file events.
        assert_eq!(fills.len(), 1);
        assert_eq!(fills[0].result, AuditResult::Succeeded);
        for event in fills {
            assert_eq!(event.version_id, Some(info.version));
            assert_eq!(event.version_size_bytes, Some(info.size));
            assert_eq!(event.purpose, AuditPurpose::CacheFill);
            assert_eq!(event.actor.identity_source, AuditIdentitySource::SystemTask);
            assert!(event.input_bytes.is_none() && event.output_bytes.is_none());
            assert!(event.parent_operation_id.is_some());
        }
        assert!(!all.iter().any(|e| e.operation == AuditOperation::Read));
        assert!(
            !serde_json::to_string(&all)
                .map_err(|_| Error::Aborted)?
                .contains("CANARY")
        );
        Ok(())
    }

    fn prefetch_events(vault: &Vault) -> Result<Vec<AuditEvent>> {
        Ok(events(vault)?
            .into_iter()
            .filter(|event| event.operation == AuditOperation::Prefetch)
            .collect())
    }

    #[test]
    fn idle_background_prefetch_is_audited_only_in_required_mode() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let v = Vault::create(tmp.path().join("v"), "pw")?;
        let background = crate::core::audit::AuditContext::background(true);
        // The first round commits this device's initial position, a recorded fact.
        background.run(|| v.fetch_missing_content())?;
        let settled = prefetch_events(&v)?.len();
        for _ in 0..3 {
            background.run(|| v.fetch_missing_content())?;
            background.run(|| v.fetch_missing_content_with(&Default::default()))?;
        }
        assert_eq!(prefetch_events(&v)?.len(), settled);
        let failed: Result<()> =
            background.run(|| v.audited_round(AuditOperation::Prefetch, || Err(Error::Aborted)));
        assert!(failed.is_err());
        let recorded = prefetch_events(&v)?;
        assert_eq!(recorded.len(), settled + 2);
        assert_ne!(
            recorded.last().ok_or(Error::Aborted)?.result,
            AuditResult::Succeeded
        );
        let mut config = AuditConfig::default();
        config
            .mode_overrides
            .insert(AuditEntryPoint::DaemonBackground, AuditMode::Required);
        v.set_audit_config(config)?;
        background.run(|| v.fetch_missing_content())?;
        assert_eq!(prefetch_events(&v)?.len(), recorded.len() + 2);
        Ok(())
    }

    #[test]
    fn background_prefetch_with_content_to_fetch_is_audited() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let a = Vault::create(tmp.path().join("a"), "pw")?;
        let pending = crate::core::vault::PendingDevice::new("b")?;
        let bundle = a.enroll_device(&pending.request()?)?;
        let b = pending.complete(
            tmp.path().join("b"),
            "pw",
            &bundle,
            crate::core::LogicalArtifactLimits::default(),
        )?;
        a.write_file("fixture", b"content held by another device")?;
        for (_, bytes) in a.export_segments_since(&[])? {
            b.import_segment(&bytes)?;
        }
        let background = crate::core::audit::AuditContext::background(true);
        let kinds = |events: &[AuditEvent]| {
            events
                .iter()
                .filter(|event| event.event_kind != AuditEventKind::OperationCommitted)
                .map(|event| (event.event_kind, event.parent_operation_id.is_some()))
                .collect::<Vec<_>>()
        };
        let started = (AuditEventKind::OperationStarted, false);
        let finished = (AuditEventKind::OperationFinished, false);
        // No source holds the content: the attempt failed to fetch anything.
        let missing = background.run(|| b.fetch_missing_content())?;
        assert!(missing.missing_units > 0);
        assert_eq!(kinds(&prefetch_events(&b)?), [started, finished]);
        b.add_content_source(a.cached_ciphertext_source()?)?;
        let complete = background.run(|| b.fetch_missing_content())?;
        assert!(complete.fetched_units > 0);
        let all = prefetch_events(&b)?;
        let fetched: Vec<_> = kinds(&all).into_iter().skip(2).collect();
        // The round's intent precedes the observation of the version it filled.
        assert_eq!(
            fetched,
            [
                started,
                (AuditEventKind::OperationStarted, true),
                (AuditEventKind::OperationFinished, true),
                finished,
            ]
        );
        assert_eq!(
            all.last().ok_or(Error::Aborted)?.result,
            AuditResult::Succeeded
        );
        Ok(())
    }

    #[test]
    fn metadata_identity_lookups_and_aggregate_pin_configuration_keep_distinct_targets()
    -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let v = Vault::create(tmp.path().join("v"), "pw")?;
        v.create_directory("directory")?;
        v.write_file("directory/one", b"one")?;
        v.write_file("directory/two", b"two")?;
        let one = v.get_file_info("directory/one")?;
        let two = v.get_file_info("directory/two")?;
        let directory = {
            let inner = v.lock_inner()?;
            let tx = inner.db.read()?;
            super::super::directories::shown_directory(&tx, "directory")?
                .ok_or(Error::Aborted)?
                .0
        };
        let mut config = AuditConfig::default();
        config
            .mode_overrides
            .insert(AuditEntryPoint::Core, AuditMode::Required);
        v.set_audit_config(config)?;
        v.pin_file(&one.file)?;
        assert_eq!(v.version_content_type(&one.version)?, one.content_type);
        assert_eq!(v.list_files_with_prefix("directory/")?.len(), 2);
        assert!(v.attributes("directory")?.is_empty());
        let mut policy = v.server_cache_policy()?;
        policy.pinned_files = vec![one.file, two.file];
        policy.pinned_files.sort();
        v.set_server_cache_policy(&policy)?;
        let all = events(&v)?;
        assert!(all.iter().any(|e| e.operation == AuditOperation::Policy
            && e.event_kind == AuditEventKind::OperationFinished
            && e.file_id == Some(one.file)));
        assert!(all.iter().any(|e| e.operation == AuditOperation::Lookup
            && e.event_kind == AuditEventKind::OperationFinished
            && e.file_id == Some(one.file)
            && e.version_id == Some(one.version)));
        for operation in [AuditOperation::List, AuditOperation::Attributes] {
            assert!(all.iter().any(|e| e.operation == operation
                && e.event_kind == AuditEventKind::OperationFinished
                && e.scope_file_id == Some(directory)));
        }
        let aggregate = all
            .iter()
            .find(|e| {
                e.operation == AuditOperation::Policy
                    && e.event_kind == AuditEventKind::OperationFinished
                    && e.result_count == Some(2)
            })
            .ok_or(Error::Aborted)?;
        assert!(aggregate.file_id.is_none() && aggregate.version_id.is_none());
        Ok(())
    }

    #[test]
    fn direct_vault_audit_decryption_records_a_management_query_even_with_file_audit_off()
    -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let v = Vault::create(tmp.path().join("v"), "pw")?;
        v.set_audit_config(AuditConfig::default())?;
        v.flush_audit()?;
        let objects = v.pending_audit_objects(128)?;
        let bytes = &objects.first().ok_or(Error::Aborted)?.1;
        let count = v.decode_audit_segment(bytes)?.events.len();
        let all = events(&v)?;
        let query = all
            .iter()
            .find(|e| {
                e.operation == AuditOperation::AuditQuery
                    && e.event_kind == AuditEventKind::OperationFinished
            })
            .ok_or(Error::Aborted)?;
        assert_eq!(query.result_count, Some(count as u64));
        assert_eq!(
            query.purpose,
            crate::core::audit::AuditPurpose::AuditManagement
        );
        assert!(!all.iter().any(|e| e.operation == AuditOperation::Read));
        Ok(())
    }

    #[test]
    fn background_future_polls_never_inherit_or_mutate_an_ambient_http_attempt() -> Result<()> {
        use crate::core::audit::*;
        use std::future::Future;
        let tmp = tempfile::tempdir()?;
        let v = Vault::create(tmp.path().join("v"), "pw")?;
        let mut config = AuditConfig::default();
        config
            .mode_overrides
            .insert(AuditEntryPoint::DaemonBackground, AuditMode::Required);
        v.set_audit_config(config)?;
        let http = AuditContext::authenticated_http(b"PRIVATE_BACKGROUND_SESSION_CANARY");
        let parent = http.run(|| v.begin_audit_frontend(AuditOperation::Lookup))?;
        let mut first = true;
        let mut background = Box::pin(AuditContext::background(true).scope(std::future::poll_fn(
            |cx| {
                if first {
                    first = false;
                    cx.waker().wake_by_ref();
                    return std::task::Poll::Pending;
                }
                std::task::Poll::Ready(
                    v.write_file("PRIVATE_BACKGROUND_PATH_CANARY", b"maintenance"),
                )
            },
        )));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        parent.context().run(|| {
            assert!(background.as_mut().poll(&mut cx).is_pending());
            assert_eq!(AuditContext::current().entry_point(), AuditEntryPoint::Http);
            let std::task::Poll::Ready(result) = background.as_mut().poll(&mut cx) else {
                return Err(Error::Aborted);
            };
            result?;
            assert_eq!(AuditContext::current().entry_point(), AuditEntryPoint::Http);
            Ok(())
        })?;
        parent.finish(AuditCompletion {
            result: AuditResult::Succeeded,
            error_code: None,
            delivery_state: AuditDeliveryState::Completed,
            input_bytes: None,
            output_bytes: None,
            result_count: None,
            count_accuracy: AuditCountAccuracy::Unknown,
        })?;
        let all = events(&v)?;
        let parent = all
            .iter()
            .find(|e| {
                e.operation_layer == AuditOperationLayer::Frontend
                    && e.operation == AuditOperation::Lookup
                    && e.event_kind == AuditEventKind::OperationFinished
            })
            .ok_or(Error::Aborted)?;
        assert_eq!(parent.commit_state, AuditCommitState::None);
        assert!(parent.file_id.is_none());
        let maintenance = all
            .iter()
            .find(|e| {
                e.operation == AuditOperation::Write
                    && e.event_kind == AuditEventKind::OperationCommitted
            })
            .ok_or(Error::Aborted)?;
        assert_eq!(
            maintenance.operation_layer,
            AuditOperationLayer::Maintenance
        );
        assert_eq!(
            maintenance.actor.identity_source,
            AuditIdentitySource::SystemTask
        );
        assert!(maintenance.parent_operation_id.is_none());
        assert!(
            !serde_json::to_string(&all)
                .map_err(|_| Error::Aborted)?
                .contains("CANARY")
        );
        Ok(())
    }

    #[test]
    fn required_frontend_crash_child() -> Result<()> {
        let Some(path) = std::env::var_os("CIPHERFS_FRONTEND_CRASH_PATH") else {
            return Ok(());
        };
        let vault = Vault::open(path, "pw")?;
        let context = crate::core::audit::AuditContext::authenticated_http(b"frontend-fixture");
        let attempt = context.run(|| {
            if std::env::var("CIPHERFS_FRONTEND_OBSERVER").as_deref() == Ok("1") {
                vault
                    .audit_frontend_observer()
                    .begin(AuditOperation::Write)?
                    .ok_or(Error::Aborted)
            } else {
                vault.begin_audit_frontend(AuditOperation::Write)
            }
        })?;
        struct Body<'a>(&'a Vault, std::io::Cursor<&'static [u8]>);
        impl std::io::Read for Body<'_> {
            fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
                let events = events(self.0).expect("read durable intent before polling the body");
                let writes: Vec<_> = events
                    .iter()
                    .filter(|e| e.operation == AuditOperation::Write)
                    .collect();
                assert_eq!(writes.len(), 1);
                assert_eq!(
                    writes[0].operation_layer,
                    crate::core::audit::AuditOperationLayer::Frontend
                );
                assert_eq!(writes[0].event_kind, AuditEventKind::OperationStarted);
                std::io::Read::read(&mut self.1, bytes)
            }
        }
        attempt.context().run(|| -> Result<()> {
            let staged = vault
                .prepare_write("frontend")?
                .read_from_reader(Body(&vault, std::io::Cursor::new(b"body")))?;
            vault.commit_write_deferred(staged).map(drop)
        })?;
        crate::core::audit::fault::stop("before_frontend_finish");
        attempt.finish(crate::core::audit::AuditCompletion {
            result: AuditResult::Succeeded,
            error_code: None,
            delivery_state: crate::core::audit::AuditDeliveryState::Completed,
            input_bytes: Some(4),
            output_bytes: Some(0),
            result_count: None,
            count_accuracy: crate::core::audit::AuditCountAccuracy::ExactAtBoundary,
        })?;
        crate::core::audit::fault::stop("frontend_finish_returned");
        panic!("Frontend crash point was not reached");
    }

    #[test]
    fn required_frontend_absorption_preserves_durable_boundaries_after_crashes() -> Result<()> {
        for observer in ["0", "1"] {
            for stage in [
                "before_start",
                "after_start",
                "before_business_commit",
                "after_business_commit",
                "before_frontend_finish",
                "frontend_finish_returned",
            ] {
                let root = tempfile::tempdir()?;
                let vault = Vault::create(root.path().join("vault"), "pw")?;
                let mut config = vault.audit_config()?;
                config
                    .mode_overrides
                    .insert(AuditEntryPoint::Http, AuditMode::Required);
                vault.set_audit_config(config)?;
                vault.close()?;
                let output = std::process::Command::new(std::env::current_exe()?)
                    .args([
                        "--exact",
                        "core::vault::audit::tests::required_frontend_crash_child",
                        "--test-threads=1",
                    ])
                    .env("CIPHERFS_FRONTEND_CRASH_PATH", root.path().join("vault"))
                    .env("CIPHERFS_FRONTEND_OBSERVER", observer)
                    .env("CIPHERFS_AUDIT_CRASH_CHILD", "1")
                    .env("CIPHERFS_AUDIT_CRASH_STAGE", stage)
                    .output()?;
                assert_eq!(
                    output.status.code(),
                    Some(99),
                    "{stage}: {}\n{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                let vault = Vault::open(root.path().join("vault"), "pw")?;
                let all = events(&vault)?;
                let writes: Vec<_> = all
                    .iter()
                    .filter(|e| e.operation == AuditOperation::Write)
                    .collect();
                assert!(writes.iter().all(
                    |e| e.operation_layer == crate::core::audit::AuditOperationLayer::Frontend
                ));
                let committed = matches!(
                    stage,
                    "after_business_commit" | "before_frontend_finish" | "frontend_finish_returned"
                );
                assert_eq!(vault.exists("frontend")?, committed, "{stage}");
                assert_eq!(
                    writes
                        .iter()
                        .filter(|e| e.event_kind == AuditEventKind::OperationCommitted)
                        .count(),
                    usize::from(committed),
                    "{stage}"
                );
                assert_eq!(
                    writes
                        .iter()
                        .filter(|e| e.event_kind == AuditEventKind::OperationFinished)
                        .count(),
                    usize::from(stage == "frontend_finish_returned"),
                    "{stage}"
                );
                if stage != "before_start" {
                    let id = writes[0].operation_id;
                    assert!(writes.iter().all(|e| e.operation_id == id));
                }
                vault.close()?;
            }
        }
        Ok(())
    }

    #[test]
    fn audit_crash_child() {
        let Some(path) = std::env::var_os("CIPHERFS_AUDIT_CRASH_VAULT_PATH") else {
            return;
        };
        let vault = Vault::open(path, "pw").expect("Crash fixture must reopen");
        vault
            .write_file("PRIVATE_CRASH_NAME_CANARY", b"PRIVATE_CRASH_BODY_CANARY")
            .expect("Crash fixture write must reach its selected boundary");
        vault
            .flush_audit()
            .expect("Crash fixture spool must reach its selected boundary");
        panic!("Crash injection did not run");
    }
    #[test]
    fn real_process_crashes_preserve_atomic_business_facts_and_exact_spool_chains() -> Result<()> {
        for stage in [
            "before_start",
            "after_start",
            "before_business_commit",
            "after_business_commit",
            "after_prepare",
            "after_spool_fsync",
            "after_spool_commit",
        ] {
            let tmp = tempfile::tempdir()?;
            let path = tmp.path().join("v");
            let vault = Vault::create(&path, "pw")?;
            let mut config = AuditConfig {
                segment_max_age_ms: 60000,
                ..AuditConfig::default()
            };
            config
                .mode_overrides
                .insert(AuditEntryPoint::Core, AuditMode::Required);
            vault.set_audit_config(config)?;
            vault.close()?;
            let output = std::process::Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "core::vault::audit::tests::audit_crash_child",
                    "--nocapture",
                ])
                .env("CIPHERFS_AUDIT_CRASH_CHILD", "1")
                .env("CIPHERFS_AUDIT_CRASH_STAGE", stage)
                .env("CIPHERFS_AUDIT_CRASH_VAULT_PATH", &path)
                .output()?;
            assert_eq!(
                output.status.code(),
                Some(99),
                "Crash helper failed at {stage}"
            );
            assert!(!String::from_utf8_lossy(&output.stdout).contains("CANARY"));
            assert!(!String::from_utf8_lossy(&output.stderr).contains("CANARY"));
            let reopened = Vault::open(&path, "pw")?;
            let actual = reopened.read_file("PRIVATE_CRASH_NAME_CANARY");
            let all = events(&reopened)?;
            let commits: Vec<_> = all
                .iter()
                .filter(|e| {
                    e.operation == AuditOperation::Write
                        && e.event_kind == AuditEventKind::OperationCommitted
                })
                .collect();
            let should_commit = matches!(
                stage,
                "after_business_commit"
                    | "after_prepare"
                    | "after_spool_fsync"
                    | "after_spool_commit"
            );
            assert_eq!(
                actual.is_ok(),
                should_commit,
                "Unexpected business state at {stage}"
            );
            assert_eq!(
                commits.len(),
                usize::from(should_commit),
                "Unexpected commit fact at {stage}"
            );
            if should_commit {
                assert_eq!(actual?, b"PRIVATE_CRASH_BODY_CANARY");
                let info = reopened.get_file_info("PRIVATE_CRASH_NAME_CANARY")?;
                assert_eq!(commits[0].file_id, Some(info.file));
                assert_eq!(commits[0].version_id, Some(info.version));
            }
            if matches!(
                stage,
                "after_start" | "before_business_commit" | "after_business_commit"
            ) {
                let recovered = all
                    .iter()
                    .find(|e| {
                        e.operation == AuditOperation::Write
                            && e.event_kind == AuditEventKind::OperationRecovered
                    })
                    .ok_or(Error::Aborted)?;
                assert_eq!(recovered.result, AuditResult::InterruptedUnknown);
                assert_eq!(recovered.output_bytes, None);
                assert_eq!(recovered.input_bytes, None);
                assert_eq!(
                    recovered.commit_state,
                    if should_commit {
                        AuditCommitState::Committed
                    } else {
                        AuditCommitState::Unknown
                    }
                );
            }
            assert!(
                !String::from_utf8_lossy(&serde_json::to_vec(&all).map_err(|_| Error::Aborted)?)
                    .contains("CANARY")
            );
            reopened.close()?;
        }
        Ok(())
    }
}
