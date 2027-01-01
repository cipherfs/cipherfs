//! Device pairing and recovery enrollment adapters.
use cipherfs::core::Vault;
use clap::Subcommand;
use std::path::PathBuf;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const INIT_INFO_FILE_FORMAT: &str = "cipherfs-init-info";
const INIT_INFO_FILE_VERSION: u32 = 1;
#[cfg(any(feature = "sync", test))]
const MAX_INIT_INFO_FILE_BYTES: usize = 65536;

#[derive(serde::Serialize, serde::Deserialize)]
struct InitInfoFile {
    format: String,
    version: u32,
    #[serde(flatten)]
    init_info: cipherfs::core::vault::InitInfo,
}

pub(crate) fn init_info_file_bytes(info: &cipherfs::core::vault::InitInfo) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec_pretty(&InitInfoFile {
        format: INIT_INFO_FILE_FORMAT.into(),
        version: INIT_INFO_FILE_VERSION,
        init_info: info.clone(),
    })?)
}

#[cfg(feature = "sync")]
pub(crate) fn read_init_info(path: &std::path::Path) -> Result<cipherfs::core::vault::InitInfo> {
    // This versioned artifact has its own schema and recursive duplicate checks.
    let input = agent_first_data::cli::ValueSource::File(path.to_owned())
        .read_capped("init-info", MAX_INIT_INFO_FILE_BYTES as u64)?;
    parse_init_info_file(input.as_bytes())
}

#[cfg(any(feature = "sync", test))]
pub(crate) fn parse_init_info_file(bytes: &[u8]) -> Result<cipherfs::core::vault::InitInfo> {
    if bytes.len() > MAX_INIT_INFO_FILE_BYTES {
        return Err("init-info.json exceeds 65536 bytes".into());
    }
    cipherfs::core::format::validate_unique_json(bytes)
        .map_err(|_| "init-info.json has invalid or duplicate JSON members")?;
    let document: InitInfoFile = serde_json::from_slice(bytes)?;
    if document.format != INIT_INFO_FILE_FORMAT {
        return Err("init-info.json has an unsupported format".into());
    }
    if document.version != INIT_INFO_FILE_VERSION {
        return Err("init-info.json has an unsupported version".into());
    }
    let anchor = &document.init_info.trust_anchor;
    if anchor.genesis_hash == [0; 32] {
        return Err("init-info.json has an invalid trust anchor".into());
    }
    Ok(document.init_info)
}

#[derive(Subcommand)]
pub enum PairAction {
    /// On the new device: generate a one-time pairing ticket, show the SAS and wait for an existing device to confirm
    ShowTicket {
        #[arg(long)]
        path: PathBuf,
        #[arg(long, default_value = "new-device")]
        name: String,
        #[arg(long)]
        direct: bool,
        /// Local UDP port; zero lets the operating system choose.
        #[arg(long, default_value = "0")]
        port: u16,
    },
    /// On an existing device: connect to the ticket; the SAS on both sides must be compared and confirmed interactively
    Accept {
        /// Read the one-time ticket from a file or from standard input (-)
        #[arg(long, default_value = "-", value_name = "PATH",value_parser = crate::file_source)]
        ticket_secret_file: agent_first_data::cli::ValueSource,
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        direct: bool,
    },
}
#[derive(Subcommand)]
pub enum RecoveryAction {
    /// Publish a management recovery notice from the recovering device
    Claim {
        #[arg(long)]
        vault: PathBuf,
    },
    /// List recovery notices and this device's decisions; claim.hash is used by accept/object
    Claims {
        #[arg(long)]
        vault: PathBuf,
    },
    /// Accept a recovery notice and continue applying its activation and later segments
    Accept {
        claim: String,
        #[arg(long)]
        vault: PathBuf,
    },
    /// Object explicitly before accepting its activation, permanently voiding the recovery notice
    Object {
        claim: String,
        #[arg(long)]
        vault: PathBuf,
    },
    /// Activate management rights after the recovery notice period ends
    Activate {
        #[arg(long)]
        vault: PathBuf,
    },
    /// When unattended, accept after this device's observation period; false only warns
    AutoAccept {
        #[arg(action = clap::ArgAction::Set)]
        enabled: bool,
        #[arg(long)]
        vault: PathBuf,
    },
    /// Rotate the recovery key and current key epoch; the new recovery key is shown only once
    Rotate {
        #[arg(long)]
        vault: PathBuf,
    },
    /// Export the public bootstrap info needed for recovery join (includes stores and the genesis anchor)
    InitInfo {
        #[arg(long)]
        vault: PathBuf,
    },
}

pub(crate) fn find_claim(
    claims: &[cipherfs::core::RecoveryClaimInfo],
    text: &str,
) -> Result<cipherfs::core::index::SegmentRef> {
    let hash = text.parse::<cipherfs::core::index::KeyEpoch>()?;
    claims
        .iter()
        .find(|info| info.claim.hash == hash.0)
        .map(|info| info.claim)
        .ok_or_else(|| "Unknown recovery claim hash".into())
}

pub fn write_init_info(vault: &Vault) -> Result<()> {
    let destination = vault.info().path.join("init-info.json");
    let temporary = vault.info().path.join(format!(
        ".init-info-{}.tmp",
        cipherfs::core::FileId::random().to_string()
    ));
    let bytes = init_info_file_bytes(&vault.init_info()?)?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    std::io::Write::write_all(&mut file, &bytes)?;
    file.sync_all()?;
    std::fs::rename(&temporary, &destination)?;
    cipherfs::core::storage::sync_directory(&vault.info().path)?;
    Ok(())
}

pub fn recovery(action: RecoveryAction) -> Result<()> {
    let object = matches!(&action, RecoveryAction::Object { .. });
    match action {
        RecoveryAction::Claim { vault } => {
            let vault = Vault::open(vault, crate::resolve_password()?.expose_secret())?;
            crate::reporting::data(serde_json::to_value(&vault.recovery_claim()?)?);
        }
        RecoveryAction::Claims { vault } => {
            let vault = Vault::open(vault, crate::resolve_password()?.expose_secret())?;
            crate::reporting::data(serde_json::to_value(&vault.recovery_claims()?)?);
        }
        RecoveryAction::Accept { claim, vault } | RecoveryAction::Object { claim, vault } => {
            let vault = Vault::open(vault, crate::resolve_password()?.expose_secret())?;
            let reference = find_claim(&vault.recovery_claims()?, &claim)?;
            // Dispatch is captured before consuming the action below.
            if object {
                vault.object_recovery_claim(&reference)?;
            } else {
                vault.accept_recovery_claim(&reference)?;
            }
            crate::reporting::data(serde_json::json!({"ok": true}));
        }
        RecoveryAction::Activate { vault } => {
            let vault = Vault::open(vault, crate::resolve_password()?.expose_secret())?;
            crate::reporting::data(
                serde_json::json!({"activated": vault.activate_recovery_claim()?}),
            );
        }
        RecoveryAction::AutoAccept { enabled, vault } => {
            let vault = Vault::open(vault, crate::resolve_password()?.expose_secret())?;
            vault.set_recovery_auto_accept(enabled)?;
            crate::reporting::data(serde_json::json!({"auto_accept": enabled}));
        }
        RecoveryAction::Rotate { vault } => {
            let vault = Vault::open(vault, crate::resolve_password()?.expose_secret())?;
            let key = vault.rotate_recovery_key()?;
            crate::print_recovery_key(&key);
            vault.confirm_recovery_key_delivered(&key)?;
            write_init_info(&vault)?;
        }
        RecoveryAction::InitInfo { vault } => {
            let vault = Vault::open(vault, crate::resolve_password()?.expose_secret())?;
            report!(
                "{}",
                String::from_utf8(init_info_file_bytes(&vault.init_info()?)?)?
            );
        }
    }
    Ok(())
}

#[cfg(feature = "sync")]
pub fn join(path: PathBuf, info: PathBuf, name: String, anchor: Option<String>) -> Result<()> {
    let recovery = crate::resolve_recovery_key()?;
    let password = crate::resolve_new_password()?;
    let init_info = read_init_info(&info)?;
    let credentials = crate::credential_owner::OwnedCredentials::environment_default();
    let selected = anchor
        .map(|value| {
            let mut id = [0; 32];
            hex::decode_to_slice(value, &mut id).map(|()| id)
        })
        .transpose()?;
    let vault = cipherfs::sync::stores::join_with_recovery_anchor(
        &path,
        password.expose_secret(),
        name,
        &init_info,
        &recovery,
        credentials.context(),
        crate::artifact_options::current().logical_limits(),
        Default::default(),
        selected,
    )?;
    write_init_info(&vault)?;
    report!(
        "✅ New device joined with the recovery key: {}",
        path.display()
    );
    if vault
        .list_devices()?
        .iter()
        .any(|device| device.is_self && device.recovery_pending)
    {
        report!(
            "Read-write; device management awaits sync confirmation from an existing device; or run recovery claim to publish a recovery notice"
        );
    }
    report!("   Device ID: {}", vault.device_id()?);
    credentials.close();
    Ok(())
}

#[cfg(test)]
mod init_info_file_tests {
    use super::*;

    fn sample() -> cipherfs::core::vault::InitInfo {
        cipherfs::core::vault::InitInfo {
            trust_anchor: cipherfs::core::index::TrustAnchor {
                vault_id: cipherfs::core::index::VaultId([1; 16]),
                genesis_device: cipherfs::core::index::DeviceId([2; 32]),
                genesis_hash: [3; 32],
            },
            stores: Vec::new(),
        }
    }

    #[test]
    fn versioned_init_info_round_trips_and_checks_recursive_duplicates_and_version() -> Result<()> {
        let info = sample();
        let bytes = init_info_file_bytes(&info)?;
        assert_eq!(parse_init_info_file(&bytes)?, info);
        let text = String::from_utf8(bytes).map_err(|error| error.to_string())?;
        for value in ["true", "1.0", "2"] {
            let invalid = text.replace("\"version\": 1", &format!("\"version\": {value}"));
            assert!(parse_init_info_file(invalid.as_bytes()).is_err());
        }
        let duplicate = text.replace(
            "\"trust_anchor\": {",
            "\"trust_anchor\": {\n    \"unknown\": 1,\n    \"unknown\": 2,",
        );
        assert!(parse_init_info_file(duplicate.as_bytes()).is_err());
        let mut incorrect_anchor = info.clone();
        incorrect_anchor.trust_anchor.genesis_hash = [0; 32];
        let invalid_anchor = init_info_file_bytes(&incorrect_anchor)?;
        assert!(parse_init_info_file(&invalid_anchor).is_err());
        assert!(parse_init_info_file(&vec![b' '; MAX_INIT_INFO_FILE_BYTES + 1]).is_err());
        Ok(())
    }
}
#[cfg(not(feature = "sync"))]
pub fn join(_path: PathBuf, _info: PathBuf, _name: String, _anchor: Option<String>) -> Result<()> {
    Err("Recovery join requires the sync feature".into())
}

#[cfg(feature = "iroh-p2p")]
pub async fn pair(action: PairAction) -> Result<()> {
    use cipherfs::sync::iroh_p2p::RelayConfig;
    use cipherfs::sync::pairing::{PairTicket, PairingAcceptance, PairingListener};
    match action {
        PairAction::ShowTicket {
            path,
            name,
            direct,
            port,
        } => {
            if path.join("metadata.redb").exists() {
                return Err("Vault already exists".into());
            }
            let password = crate::resolve_new_password()?;
            let relay = if direct {
                RelayConfig::no_relay()
            } else {
                RelayConfig::default()
            };
            let listener = PairingListener::new_with_port(
                name,
                relay,
                port,
                crate::artifact_options::current().logical_limits(),
            )
            .await?;
            report!(
                "One-time pairing ticket (run pair accept on an existing device; do not save or log it):"
            );
            report!("{}", listener.ticket_text()?.expose_secret());
            let receiver = listener.incoming().await?;
            report!(
                "SAS: {} — compare and confirm these six digits on the existing device",
                receiver.sas()
            );
            let vault = receiver.complete(&path, password.expose_secret()).await?;
            write_init_info(&vault)?;
            report!("✅ Pairing complete: {}", path.display());
        }
        PairAction::Accept {
            ticket_secret_file,
            vault,
            direct,
        } => {
            let ticket_secret = ticket_secret_file.read_secret()?;
            let vault = std::sync::Arc::new(Vault::open(
                vault,
                crate::resolve_password()?.expose_secret(),
            )?);
            let relay = if direct {
                RelayConfig::no_relay()
            } else {
                RelayConfig::default()
            };
            let ticket = PairTicket::parse(ticket_secret.expose_secret().trim())?;
            let acceptance = PairingAcceptance::connect(
                vault.clone(),
                ticket,
                relay,
                crate::artifact_options::current().logical_limits(),
            )
            .await?;
            report!("SAS: {}", acceptance.sas());
            let confirmed = rpassword::prompt_password(
                "Compare the SAS on the new device; if it matches exactly, enter the six digits to confirm (any other input rejects): ",
            )?;
            let device = acceptance.confirm(confirmed.trim()).await?;
            write_init_info(&vault)?;
            report!("✅ Joined device {device}");
        }
    }
    Ok(())
}
#[cfg(not(feature = "iroh-p2p"))]
pub async fn pair(_action: PairAction) -> Result<()> {
    Err("Pairing requires the iroh-p2p feature".into())
}
