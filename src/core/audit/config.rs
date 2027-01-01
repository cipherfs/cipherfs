//! Explicit audit modes and finite per-vault budgets.
use crate::core::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The persistence guarantee selected for an entry point.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditMode {
    /// Explicitly disabled; no file-access audit guarantee.
    #[default]
    Off,
    /// Attempt every event, exposing loss counts and recovery gaps.
    BestEffort,
    /// Require durable intent and atomic commit facts before allowing access.
    Required,
}
/// A trusted adapter selects this value; request fields cannot select it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEntryPoint {
    /// Direct embedded Core calls.
    Core,
    /// Rust application facade.
    Rust,
    /// Command-line calls in their own owner.
    Cli,
    /// C, Python or Go calls through the common facade.
    Bindings,
    /// Native desktop owner calls.
    Desktop,
    /// A standalone mount owner.
    Fuse,
    /// A mount provided by a configured daemon.
    DaemonMount,
    /// Authenticated public JSON service.
    Http,
    /// Verified S3 signature adapter.
    S3,
    /// Authenticated private local owner transport.
    LocalApi,
    /// Embedded synchronization and maintenance.
    Background,
    /// Configured daemon synchronization and maintenance.
    DaemonBackground,
}
/// Bounded device-local policy, separate from file retention and shared index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    /// Explicit entry overrides; omitted entries use documented defaults.
    pub mode_overrides: BTreeMap<AuditEntryPoint, AuditMode>,
    /// Largest encoded event, at most 8 KiB.
    pub event_max_bytes: u64,
    /// In-memory queued event bytes, at most 8 MiB.
    pub queue_max_bytes: u64,
    /// Combined persistent outbox and encrypted spool budget.
    pub spool_max_bytes: u64,
    /// Degraded-space warning threshold, never above the spool limit.
    pub spool_warn_bytes: u64,
    /// Largest physical signed audit segment, at most 32 MiB.
    pub segment_max_bytes: u64,
    /// Age that closes a non-empty segment.
    pub segment_max_age_ms: u64,
    /// Bound for a caller's durable persistence barrier.
    pub flush_timeout_ms: u64,
    /// Bound for an orderly audit shutdown.
    pub shutdown_timeout_ms: u64,
    /// Minimum retention of published audit segments, independent of file history.
    pub audit_retention_ms: u64,
}
impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            mode_overrides: BTreeMap::new(),
            event_max_bytes: 8192,
            queue_max_bytes: 8 * 1024 * 1024,
            spool_max_bytes: 256 * 1024 * 1024,
            spool_warn_bytes: 192 * 1024 * 1024,
            // Size-bounded export with a one-hour freshness bound for a nonempty tail.
            segment_max_bytes: 4 * 1024 * 1024,
            segment_max_age_ms: 3_600_000,
            flush_timeout_ms: 5000,
            shutdown_timeout_ms: 10000,
            audit_retention_ms: 365 * crate::core::DAY_MS,
        }
    }
}
impl AuditConfig {
    /// Defaults keep embedded/personal access off and daemon entry points explicit.
    pub fn mode(&self, entry: AuditEntryPoint) -> AuditMode {
        self.mode_overrides
            .get(&entry)
            .copied()
            .unwrap_or(match entry {
                AuditEntryPoint::Http | AuditEntryPoint::S3 => AuditMode::BestEffort,
                AuditEntryPoint::DaemonMount | AuditEntryPoint::DaemonBackground => {
                    AuditMode::BestEffort
                }
                _ => AuditMode::Off,
            })
    }
    /// Refuse zero, unbounded or contradictory budgets before creating a writer.
    pub fn validate(&self) -> Result<()> {
        let valid = (256..=8192).contains(&self.event_max_bytes)
            && (self.event_max_bytes + 1024..=8 * 1024 * 1024).contains(&self.queue_max_bytes)
            && (self.event_max_bytes + 512..=32 * 1024 * 1024).contains(&self.segment_max_bytes)
            && ((2 * self.segment_max_bytes + 4 * (self.event_max_bytes + 512))
                ..=16 * 1024 * 1024 * 1024)
                .contains(&self.spool_max_bytes)
            && self.spool_warn_bytes > 0
            && self.spool_warn_bytes <= self.spool_max_bytes
            && (1..=3_600_000).contains(&self.segment_max_age_ms)
            && (1..=60000).contains(&self.flush_timeout_ms)
            && (1..=60000).contains(&self.shutdown_timeout_ms)
            && (crate::core::DAY_MS..=36_500 * crate::core::DAY_MS)
                .contains(&self.audit_retention_ms);
        if !valid {
            return Err(Error::InvalidConfig("Invalid access audit budget".into()));
        }
        Ok(())
    }
}

use crate::core::wire::{WireValue, metadata_generated as pb};
use prost::Message;
impl AuditEntryPoint {
    pub(in crate::core) fn id(self) -> u32 {
        match self {
            Self::Core => 1,
            Self::Rust => 2,
            Self::Cli => 3,
            Self::Bindings => 4,
            Self::Desktop => 5,
            Self::Fuse => 6,
            Self::DaemonMount => 7,
            Self::Http => 8,
            Self::S3 => 9,
            Self::LocalApi => 10,
            Self::Background => 11,
            Self::DaemonBackground => 12,
        }
    }
    pub(in crate::core) fn from_id(id: u32) -> Result<Self> {
        match id {
            1 => Ok(Self::Core),
            2 => Ok(Self::Rust),
            3 => Ok(Self::Cli),
            4 => Ok(Self::Bindings),
            5 => Ok(Self::Desktop),
            6 => Ok(Self::Fuse),
            7 => Ok(Self::DaemonMount),
            8 => Ok(Self::Http),
            9 => Ok(Self::S3),
            10 => Ok(Self::LocalApi),
            11 => Ok(Self::Background),
            12 => Ok(Self::DaemonBackground),
            _ => Err(Error::Corrupted("Unknown audit entry identifier".into())),
        }
    }
}
impl WireValue for AuditConfig {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        self.validate()?;
        Ok(pb::LocalAuditConfig {
            modes: self
                .mode_overrides
                .iter()
                .map(|(entry, mode)| pb::LocalAuditMode {
                    entry: entry.id() as i32,
                    mode: match mode {
                        AuditMode::Off => 1,
                        AuditMode::BestEffort => 2,
                        AuditMode::Required => 3,
                    },
                })
                .collect(),
            event_max_bytes: self.event_max_bytes,
            queue_max_bytes: self.queue_max_bytes,
            spool_max_bytes: self.spool_max_bytes,
            spool_warn_bytes: self.spool_warn_bytes,
            segment_max_bytes: self.segment_max_bytes,
            segment_max_age_ms: self.segment_max_age_ms,
            flush_timeout_ms: self.flush_timeout_ms,
            shutdown_timeout_ms: self.shutdown_timeout_ms,
            audit_retention_ms: self.audit_retention_ms,
        }
        .encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let p: pb::LocalAuditConfig = crate::core::wire::decode_message(bytes)?;
        if p.encode_to_vec() != bytes {
            return Err(Error::Corrupted("Noncanonical local audit policy".into()));
        }
        let mut overrides = BTreeMap::new();
        let mut last = 0;
        for mode in p.modes {
            if mode.entry <= last {
                return Err(Error::Corrupted(
                    "Unordered or repeated audit mode override".into(),
                ));
            }
            last = mode.entry;
            overrides.insert(
                AuditEntryPoint::from_id(
                    u32::try_from(mode.entry)
                        .map_err(|_| Error::Corrupted("Invalid audit entry point".into()))?,
                )?,
                match mode.mode {
                    1 => AuditMode::Off,
                    2 => AuditMode::BestEffort,
                    3 => AuditMode::Required,
                    _ => return Err(Error::Corrupted("Unknown audit mode".into())),
                },
            );
        }
        let config = Self {
            mode_overrides: overrides,
            event_max_bytes: p.event_max_bytes,
            queue_max_bytes: p.queue_max_bytes,
            spool_max_bytes: p.spool_max_bytes,
            spool_warn_bytes: p.spool_warn_bytes,
            segment_max_bytes: p.segment_max_bytes,
            segment_max_age_ms: p.segment_max_age_ms,
            flush_timeout_ms: p.flush_timeout_ms,
            shutdown_timeout_ms: p.shutdown_timeout_ms,
            audit_retention_ms: p.audit_retention_ms,
        };
        config.validate()?;
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn daemon_front_doors_default_to_best_effort_and_allow_required() {
        let mut config = AuditConfig::default();
        for entry in [AuditEntryPoint::Http, AuditEntryPoint::S3] {
            assert_eq!(config.mode(entry), AuditMode::BestEffort);
            config.mode_overrides.insert(entry, AuditMode::Required);
            assert_eq!(config.mode(entry), AuditMode::Required);
        }
    }

    #[test]
    fn defaults_close_segments_by_hour_and_fit_the_queue_and_spool() {
        let config = AuditConfig::default();
        config.validate().unwrap();
        assert_eq!(config.segment_max_age_ms, 3_600_000);
        assert_eq!(config.segment_max_bytes, 4 * 1024 * 1024);
        assert!(config.segment_max_bytes <= config.queue_max_bytes);
        assert!(2 * config.segment_max_bytes < config.spool_warn_bytes);
    }
}
