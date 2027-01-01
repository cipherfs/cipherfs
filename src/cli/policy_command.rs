//! Shared management policy commands.

use cipherfs::core::Vault;
use clap::{Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Subcommand)]
pub(crate) enum PolicyAction {
    /// Show the effective shared policy; with no record, rotation is off, the recovery notice period is 7 days and no entry is local-only
    Show {
        #[arg(long)]
        vault: PathBuf,
    },
    /// Set one shared policy field. An epoch rotation of 0 turns it off. The two local-only fields take any number of values (none clears the list): gitignore patterns, or rule file names
    Set {
        field: PolicyField,
        #[arg(num_args = 0..)]
        values: Vec<String>,
        #[arg(long)]
        vault: PathBuf,
    },
}

#[derive(Clone, ValueEnum)]
pub(crate) enum PolicyField {
    KeyEpochRotationDays,
    RecoveryNoticeDays,
    LocalOnlyPatterns,
    LocalOnlyRuleFiles,
}

/// The single whole number of days of a day-valued field, in milliseconds.
pub(crate) fn days(values: &[String]) -> Result<u64, Box<dyn std::error::Error>> {
    match values {
        [value] => value
            .parse::<u64>()?
            .checked_mul(cipherfs::core::DAY_MS)
            .ok_or_else(|| "This number of days is too large".into()),
        _ => Err("This policy field takes exactly one whole number of days".into()),
    }
}

pub(crate) fn run(action: PolicyAction) -> Result<(), Box<dyn std::error::Error>> {
    let policy = match action {
        PolicyAction::Show { vault } => {
            Vault::open(vault, crate::resolve_password()?.expose_secret())?.vault_policy()?
        }
        PolicyAction::Set {
            field,
            values,
            vault,
        } => {
            let vault = Vault::open(vault, crate::resolve_password()?.expose_secret())?;
            let mut policy = vault.vault_policy()?;
            match field {
                PolicyField::KeyEpochRotationDays => policy.key_epoch_rotation_ms = days(&values)?,
                PolicyField::RecoveryNoticeDays => policy.recovery_notice_ms = days(&values)?,
                PolicyField::LocalOnlyPatterns => policy.local_only_patterns = values,
                PolicyField::LocalOnlyRuleFiles => policy.local_only_rule_files = values,
            }
            vault.set_vault_policy(policy)?;
            vault.vault_policy()?
        }
    };
    crate::reporting::data(serde_json::to_value(&policy)?);
    Ok(())
}

#[derive(Subcommand)]
pub(crate) enum LocalOnlyAction {
    /// Show this device's local-only patterns (never synchronized)
    Show {
        #[arg(long)]
        vault: PathBuf,
    },
    /// Replace this device's gitignore-syntax local-only patterns; none clears them. They apply after the shared patterns and before the rule files, to entries created afterwards
    Set {
        #[arg(num_args = 0..)]
        patterns: Vec<String>,
        #[arg(long)]
        vault: PathBuf,
    },
}

pub(crate) fn run_local_only(action: LocalOnlyAction) -> Result<(), Box<dyn std::error::Error>> {
    let patterns = match action {
        LocalOnlyAction::Show { vault } => {
            Vault::open(vault, crate::resolve_password()?.expose_secret())?.local_only_patterns()?
        }
        LocalOnlyAction::Set { patterns, vault } => {
            let vault = Vault::open(vault, crate::resolve_password()?.expose_secret())?;
            vault.set_local_only_patterns(&patterns)?;
            vault.local_only_patterns()?
        }
    };
    crate::reporting::data(serde_json::to_value(
        &serde_json::json!({ "local_only_patterns": patterns }),
    )?);
    Ok(())
}
