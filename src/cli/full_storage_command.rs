use cipherfs::core::Vault;
use clap::Subcommand;
use std::path::PathBuf;

#[derive(Subcommand)]
pub enum Action {
    /// Create a new Full device identity with the recovery key and surviving volumes
    #[cfg(feature = "sync")]
    Rebuild {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        init_info: PathBuf,
        /// Recovery key file, or - for standard input
        #[arg(long, value_name="PATH",value_parser=crate::file_source)]
        recovery_key_path: Option<agent_first_data::cli::ValueSource>,
        #[arg(long, required = true)]
        volume: Vec<PathBuf>,
        #[arg(long, default_value = "recovered-full-device")]
        name: String,
    },
    /// Add a dedicated volume and copy the recovery log to it
    Add {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        volume: PathBuf,
    },
    /// Relocate live ranges and detach a volume
    Drain {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        volume: PathBuf,
    },
    /// Repair missing ranges from surviving replicas
    Repair {
        #[arg(long)]
        vault: PathBuf,
    },
}

pub fn execute(action: Action) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(feature = "sync")]
    if let Action::Rebuild {
        vault,
        init_info,
        recovery_key_path,
        volume,
        name,
    } = action
    {
        let info = crate::pairing_command::read_init_info(&init_info)?;
        let recovery = if let Some(source) = recovery_key_path {
            let secret = source.read_secret()?;
            cipherfs::core::RecoveryKey::parse(secret.expose_secret().trim())?
        } else {
            crate::resolve_recovery_key()?
        };
        let rebuilt = Vault::rebuild_from_full_storage(
            &vault,
            crate::resolve_new_password()?.expose_secret(),
            name,
            &info,
            &recovery,
            &volume,
            crate::artifact_options::current().logical_limits(),
        )?;
        crate::pairing_command::write_init_info(&rebuilt)?;
        let device_id = rebuilt.device_id()?;
        rebuilt.close()?;
        crate::reporting::result(
            serde_json::json!({"code":"full_storage_rebuilt","device_id":device_id.to_string()}),
        );
        return Ok(());
    }
    let path = match &action {
        Action::Add { vault, .. } | Action::Drain { vault, .. } | Action::Repair { vault } => vault,
        #[cfg(feature = "sync")]
        Action::Rebuild { .. } => unreachable!(),
    };
    let vault = Vault::open(path, crate::resolve_password()?.expose_secret())?;
    let result = match action {
        Action::Add { volume, .. } => vault.add_full_storage_volume(&volume),
        Action::Drain { volume, .. } => vault.drain_full_storage_volume(&volume),
        Action::Repair { .. } => vault.repair_full_storage(),
        #[cfg(feature = "sync")]
        Action::Rebuild { .. } => unreachable!(),
    };
    let close = vault.close();
    result?;
    close?;
    Ok(())
}
