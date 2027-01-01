//! Shared conflict heads and explicit resolution.

use cipherfs::core::{ConflictKind, HeadInfo, Vault, VersionId};
use clap::Subcommand;
use std::{
    io::{self, Write},
    path::PathBuf,
};

#[derive(Subcommand)]
pub(crate) enum ConflictsAction {
    /// List shared conflicts with each head's origin device and time
    List {
        #[arg(long)]
        vault: PathBuf,
        /// Directory prefix; defaults to the whole vault
        #[arg(long, default_value = "")]
        prefix: String,
    },
    /// Show the heads of a path; --version writes the raw content of that head to standard output
    Show {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        path: String,
        #[arg(long)]
        version: Option<String>,
    },
    /// Keep the given head; the other heads move into shared history
    Resolve {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        path: String,
        /// Version ID of the head to keep (hex)
        #[arg(long)]
        keep: String,
    },
}

fn print_head(head: &HeadInfo) {
    report!(
        "  {}  file={}  {}  device={}  {}  {}",
        head.version,
        head.file,
        crate::format_time_ms(head.time_ms),
        head.origin_device,
        head.origin_name.as_deref().unwrap_or("unknown"),
        if head.is_tombstone {
            "deleted"
        } else {
            "content"
        }
    );
}

pub(crate) async fn run(action: ConflictsAction) -> Result<(), Box<dyn std::error::Error>> {
    match action {
        ConflictsAction::List { vault, prefix } => {
            let vault = Vault::open(vault, crate::resolve_password()?.expose_secret())?;
            for conflict in vault.conflicts(&prefix)? {
                let kind = match conflict.kind {
                    ConflictKind::Version => "version",
                    ConflictKind::Path => "path",
                };
                report!(
                    "{}  {}  {} heads",
                    conflict.path,
                    kind,
                    conflict.heads.len()
                );
                for head in &conflict.heads {
                    print_head(head);
                }
            }
        }
        ConflictsAction::Show {
            vault,
            path,
            version,
        } => {
            let vault = Vault::open(vault, crate::resolve_password()?.expose_secret())?;
            if let Some(version) = version {
                let version = cipherfs::core::normalize_id_input(&version).parse::<VersionId>()?;
                #[cfg(feature = "sync")]
                let credentials = crate::credential_owner::OwnedCredentials::environment_default();
                crate::spawn_audit_worker(move || -> cipherfs::core::Result<()> {
                    #[cfg(feature = "sync")]
                    let credentials = credentials;
                    #[cfg(feature = "sync")]
                    cipherfs::sync::register_configured_stores_with_context(
                        &vault,
                        credentials.context(),
                    )?;
                    let mut stdout = io::stdout().lock();
                    vault.read_head_to_writer(&path, &version, &mut stdout)?;
                    stdout.flush()?;
                    Ok(())
                })
                .await??;
            } else {
                let groups: Vec<_> = vault
                    .conflicts(&path)?
                    .into_iter()
                    .filter(|conflict| conflict.path == path.trim_start_matches('/'))
                    .collect();
                if groups.is_empty() {
                    let info = vault.head(&path)?;
                    report!("{}  {} conflicts", info.path, info.conflict_count());
                    for head in &info.heads {
                        print_head(head);
                    }
                } else {
                    for group in groups {
                        let count = if group.heads.iter().any(|head| !head.is_tombstone) {
                            vault.head(&group.path)?.conflict_count()
                        } else {
                            group.heads.len().saturating_sub(1)
                        };
                        report!("{}  {} conflicts", group.path, count);
                        for head in &group.heads {
                            print_head(head);
                        }
                    }
                }
            }
        }
        ConflictsAction::Resolve { vault, path, keep } => {
            let vault = Vault::open(vault, crate::resolve_password()?.expose_secret())?;
            let keep = cipherfs::core::normalize_id_input(&keep).parse::<VersionId>()?;
            let resolved = vault.resolve_conflict(&path, &keep)?;
            report!("✅ Resolved as new version: {resolved}");
        }
    }
    Ok(())
}
