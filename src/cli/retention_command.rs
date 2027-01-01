//! Retention policy and cancellable shared retirement commands.

use cipherfs::core::{RetentionPolicy, RetirementId, Vault, VersionId};
use clap::Subcommand;
use std::path::PathBuf;

type CommandResult = Result<(), Box<dyn std::error::Error>>;

#[derive(Subcommand)]
pub(crate) enum RetentionAction {
    /// Show the vault's shared retention policy
    Show {
        #[arg(long)]
        vault: PathBuf,
    },
    /// Set the shared policy; omitted fields keep their current values
    Set {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        version_max_age_days: Option<u32>,
        #[arg(long)]
        trash_max_age_days: Option<u32>,
        #[arg(long)]
        min_versions_per_file: Option<u32>,
        #[arg(long)]
        grace_days: Option<u32>,
    },
}

#[derive(Subcommand)]
pub(crate) enum RetirementsAction {
    /// List pending, effective and revoked retirement records
    List {
        #[arg(long)]
        vault: PathBuf,
    },
    /// Revoke a retirement within its grace period
    Cancel {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        id: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum HistoryAction {
    /// Purge old versions; current versions and conflict heads are always kept
    Purge {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long, required_unless_present = "version", conflicts_with = "version")]
        path: Option<String>,
        #[arg(long, required_unless_present = "path")]
        version: Option<String>,
    },
}

fn open(path: PathBuf) -> Result<Vault, Box<dyn std::error::Error>> {
    Ok(Vault::open(
        path,
        crate::resolve_password()?.expose_secret(),
    )?)
}

pub(crate) fn print_proposal(id: Option<RetirementId>) {
    if crate::reporting::enabled() {
        crate::reporting::data(
            serde_json::json!({"retirement_count":usize::from(id.is_some()),"retirement_id":id.map(|v|v.to_string())}),
        );
        return;
    }
    if let Some(id) = id {
        report!("retirement_id={id} state=pending");
    } else {
        report!("retirement_count=0");
    }
}

pub(crate) fn history(action: HistoryAction) -> CommandResult {
    match action {
        HistoryAction::Purge {
            vault,
            path,
            version,
        } => {
            let vault = open(vault)?;
            let id = if let Some(version) = version {
                vault.purge_version(
                    &cipherfs::core::normalize_id_input(&version).parse::<VersionId>()?,
                )?
            } else {
                vault.purge_history(&path.ok_or("Missing path")?)?
            };
            print_proposal(id);
        }
    }
    Ok(())
}

pub(crate) fn retention(action: RetentionAction) -> CommandResult {
    let policy = match action {
        RetentionAction::Show { vault } => open(vault)?.retention_policy()?,
        RetentionAction::Set {
            vault,
            version_max_age_days,
            trash_max_age_days,
            min_versions_per_file,
            grace_days,
        } => {
            let vault = open(vault)?;
            let old = vault.retention_policy()?;
            let day = cipherfs::core::index::retirement::DAY_MS;
            let policy = RetentionPolicy {
                version_max_age_ms: version_max_age_days
                    .map_or(old.version_max_age_ms, |v| u64::from(v) * day),
                trash_max_age_ms: trash_max_age_days
                    .map_or(old.trash_max_age_ms, |v| u64::from(v) * day),
                min_versions_per_file: min_versions_per_file.unwrap_or(old.min_versions_per_file),
                grace_ms: grace_days.map_or(old.grace_ms, |v| u64::from(v) * day),
                local_drop_margin_ms: old.local_drop_margin_ms,
                store_gc_delay_ms: old.store_gc_delay_ms,
            };
            vault.set_retention_policy(policy.clone())?;
            policy
        }
    };
    crate::reporting::data(serde_json::to_value(&policy)?);
    Ok(())
}

pub(crate) fn retirements(action: RetirementsAction) -> CommandResult {
    match action {
        RetirementsAction::List { vault } => {
            for r in open(vault)?.retirements()? {
                report!(
                    "retirement_id={} state={:?} reason={:?} target_count={} pending_since_epoch_ms={} effect_epoch_ms={} local_drop_epoch_ms={} store_gc_epoch_ms={}",
                    r.id,
                    r.state,
                    r.reason,
                    r.targets.len(),
                    r.pending_since_epoch_ms,
                    r.effect_epoch_ms,
                    r.local_drop_epoch_ms,
                    r.store_gc_epoch_ms
                );
            }
        }
        RetirementsAction::Cancel { vault, id } => {
            let id = cipherfs::core::normalize_id_input(&id).parse::<RetirementId>()?;
            open(vault)?.cancel_retirement(&id)?;
            report!("retirement_id={id} state=cancelled");
        }
    }
    Ok(())
}
