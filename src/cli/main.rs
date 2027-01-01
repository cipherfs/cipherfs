//! CipherFS CLI tool
//!
//! Command-line interface for file management, sync, mounting and more.

// The CLI's output is its interface: commands print results to stdout and
// diagnostics to stderr.
#![deny(clippy::print_stderr)]

#[cfg(all(feature = "mimalloc", not(test)))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod discovery;
mod reporting;

macro_rules! report {
    () => { crate::reporting::line(format_args!(""), false) };
    ($($arg:tt)*) => { crate::reporting::line(format_args!($($arg)*), false) };
}
macro_rules! diagnostic {
    ($($arg:tt)*) => { crate::reporting::line(format_args!($($arg)*), true) };
}

use agent_first_data::secret::SecretString;
use cipherfs::core::{CipherFSInfo, ExportOptions, Vault};
#[cfg(feature = "sync")]
use cipherfs::sync::{DirectoryObjectStore, ObjectStoreLimits};
use clap::{Parser, Subcommand};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// CipherFS - a modern encrypted file system
#[derive(Parser)]
#[cfg_attr(target_os = "macos", command(name = "CipherFS"))]
#[cfg_attr(not(target_os = "macos"), command(name = "cipherfs"))]
#[command(author = "CipherFS Team")]
#[command(version = "0.1.0")]
#[command(about = "Client-encrypted files with automatic storage and reliable synchronization", long_about = None)]
struct Cli {
    /// Emit AFDATA events (json, yaml or plain)
    #[arg(long, global = true, value_name = "FORMAT")]
    output: Option<agent_first_data::OutputFormat>,
    /// Route events to split streams (default), stdout or stderr
    #[arg(long, global = true, value_name = "DESTINATION")]
    output_to: Option<agent_first_data::cli::OutputTo>,
    /// Read the password verbatim from a UTF-8 file instead of CIPHERFS_PASSWORD_SECRET or a prompt
    #[arg(long, global = true, value_name = "PATH")]
    password_secret_file: Option<PathBuf>,
    /// Read the replacement password verbatim instead of CIPHERFS_NEW_PASSWORD_SECRET
    #[arg(long, global = true, value_name = "PATH")]
    new_password_secret_file: Option<PathBuf>,
    /// Read the recovery key instead of CIPHERFS_RECOVERY_KEY_SECRET or a prompt
    #[arg(long, global = true, value_name = "PATH")]
    recovery_key_secret_file: Option<PathBuf>,
    /// Aggregate byte budget for this process (default 32 MiB); never read from a peer
    #[arg(long, global = true)]
    artifact_max_wire_size_bytes: Option<u64>,
    /// Aggregate entry limit for this process, validated by Core
    #[arg(long, global = true)]
    artifact_max_entries_count: Option<u32>,
    #[command(subcommand)]
    command: Commands,
}

#[cfg(all(feature = "fuse", feature = "serve"))]
mod mount_command;
#[cfg(feature = "iroh-p2p")]
mod p2p_command;

mod artifact_options;
mod attr_command;
mod audit_command;
mod conflicts_command;
mod content_runtime;
#[cfg(feature = "sync")]
mod credential_owner;
mod devices_command;
mod full_storage_command;
mod local_client;
mod local_output;
mod object_command;
mod pairing_command;
mod policy_command;
mod retention_command;
#[cfg(feature = "serve")]
mod serve_command;
mod stats_command;

static PASSWORD_INPUT: Mutex<Option<SecretString>> = Mutex::new(None);
static RECOVERY_KEY_INPUT: Mutex<Option<SecretString>> = Mutex::new(None);
static NEW_PASSWORD_INPUT: Mutex<Option<SecretString>> = Mutex::new(None);

#[derive(Subcommand)]
enum Commands {
    /// Refresh the bundled format files for an existing vault or directory store
    RefreshDescription {
        /// Vault root
        #[arg(long, required_unless_present = "store", conflicts_with = "store")]
        vault: Option<PathBuf>,
        /// Directory store root
        #[arg(long, required_unless_present = "vault", conflicts_with = "vault")]
        store: Option<PathBuf>,
    },
    /// Raw binary-key objects, separate from the file namespace
    Object {
        #[command(subcommand)]
        action: object_command::ObjectAction,
    },
    /// Encrypted, signed file/device access views and local audit controls
    Audit {
        #[command(subcommand)]
        action: audit_command::AuditAction,
    },
    /// Clear keys while retaining the running owner's private endpoint and lease
    Seal {
        #[arg(long)]
        vault: PathBuf,
    },
    /// Authenticate to the running owner and reload its keys
    Unseal {
        #[arg(long)]
        vault: PathBuf,
        /// Resolve the owner's configured source over its private transport
        #[arg(long)]
        configured: bool,
    },
    /// Serve vaults over private local APIs and optional TCP/TLS listeners
    Serve {
        #[arg(long, required_unless_present = "config", conflicts_with = "config")]
        vault: Option<PathBuf>,
        /// JSON, YAML or TOML configuration with vault aliases, paths and unlock source references
        #[arg(long, conflicts_with_all = ["vault", "listen_address", "tls_certificate", "tls_private_key"])]
        config: Option<PathBuf>,
        /// TCP IP:port; non-loopback addresses require TLS
        #[arg(long)]
        listen_address: Option<std::net::SocketAddr>,
        /// PEM certificate chain; requires a TCP listener and private key
        #[arg(long, requires_all = ["listen_address", "tls_private_key"])]
        tls_certificate: Option<PathBuf>,
        /// PEM private key file
        #[arg(long, requires_all = ["listen_address", "tls_certificate"])]
        tls_private_key: Option<PathBuf>,
    },
    /// Shared conflicts: list, read heads and resolve explicitly
    Conflicts {
        #[command(subcommand)]
        action: conflicts_command::ConflictsAction,
    },
    /// Devices: list devices and sync positions
    Devices {
        #[command(subcommand)]
        action: devices_command::DevicesAction,
    },
    /// Local role: full keeps all content, partial keeps only pinned directories and content already read
    Role {
        #[command(subcommand)]
        action: devices_command::RoleAction,
    },
    /// Pinned directories: partial devices fetch and retain their content
    Pin {
        #[command(subcommand)]
        action: devices_command::PinAction,
    },
    /// List versions held only by this device; exit non-zero if any exist
    SafeToRemove {
        #[arg(long)]
        vault: PathBuf,
    },
    /// Stores configured on this device (used automatically for reads and background sync)
    Store {
        #[command(subcommand)]
        action: devices_command::StoreAction,
    },
    /// Maintain the local Full device's dedicated storage volumes
    FullStorage {
        #[command(subcommand)]
        action: full_storage_command::Action,
    },
    /// Initialize a new encrypted vault
    Init {
        /// Vault path
        #[arg(short, long, default_value = "./cipher-vault")]
        path: PathBuf,
        /// Initialize a named vault from its serve configuration
        #[cfg(feature = "serve")]
        #[arg(long, requires = "vault_name", conflicts_with_all = ["path", "full_storage_volumes", "copies"])]
        config: Option<PathBuf>,
        #[cfg(feature = "serve")]
        #[arg(long, requires = "config")]
        vault_name: Option<String>,
        /// Write the new recovery key into a new private file
        #[arg(long)]
        recovery_key_path: Option<PathBuf>,
        /// Do not write the format specification, test vectors and reference decryptor to the vault root
        #[arg(long)]
        no_format_files: bool,
        /// Dedicated directory on a Full storage volume (repeat for each volume)
        #[arg(long = "full-storage-volume")]
        full_storage_volumes: Vec<PathBuf>,
        /// Number of HDD copies for each pack; defaults to one
        #[arg(long = "copies-count", requires = "full_storage_volumes")]
        copies: Option<u8>,
    },

    /// Join a vault using the public init info and a recovery key (secret read from the environment or interactively)
    Join {
        #[arg(long)]
        path: PathBuf,
        #[arg(long)]
        init_info: PathBuf,
        #[arg(long, required = true)]
        recovery_key: bool,
        /// Verified anchor identity (64 hex digits) selecting a recovery branch
        #[arg(long)]
        recovery_anchor: Option<String>,
        #[arg(long, default_value = "recovered-device")]
        name: String,
    },
    /// One-time pairing ticket and SAS confirmation on an existing device
    Pair {
        #[command(subcommand)]
        action: pairing_command::PairAction,
    },
    /// Recovery notices, decisions, activation and recovery key rotation
    Recovery {
        #[command(subcommand)]
        action: pairing_command::RecoveryAction,
    },

    /// Reset this device's forgotten password with the recovery key; does not re-encrypt files or affect other clients
    ResetPassword {
        /// Vault path
        #[arg(long)]
        vault: PathBuf,
    },

    /// Generate a recovery key for this device (when it has none yet)
    SetUpRecoveryKey {
        /// Vault path
        #[arg(long)]
        vault: PathBuf,
    },

    /// Open and unlock the vault
    Open {
        /// Vault path
        #[arg(short, long)]
        vault: PathBuf,
    },

    /// Unlock the vault
    Unlock {
        /// Vault path
        #[arg(short, long)]
        vault: PathBuf,
    },

    /// Write a file
    Write {
        /// Vault path
        #[arg(long)]
        vault: PathBuf,

        /// File path
        #[arg(short, long)]
        path: String,

        /// File content; read from stdin when omitted
        #[arg(short, long)]
        content: Option<String>,
    },

    /// Read a file
    Read {
        /// Vault path
        #[arg(long)]
        vault: PathBuf,

        /// File path
        #[arg(short, long)]
        path: String,
        /// NodeAddr JSON of a content source node; opens a read-only connection. Stores configured on this device are used as content sources automatically
        #[arg(long)]
        peer: Option<String>,
        /// Byte offset to start reading from
        #[arg(long, default_value_t = 0)]
        offset_bytes: u64,
        /// Number of bytes to read; reads to end of file when omitted
        #[arg(long)]
        length_bytes: Option<u64>,
    },

    /// List files and directories (with conflict counts)
    List {
        /// Vault path
        #[arg(long)]
        vault: PathBuf,

        /// Directory path
        #[arg(short, long, default_value = "/")]
        path: String,

        /// Long listing: content type and size of each file
        #[arg(short, long)]
        long: bool,
    },

    /// Open attributes of a file or directory (get, set, remove, list)
    Attr {
        #[command(subcommand)]
        action: attr_command::AttrAction,
    },

    /// Create an empty directory that syncs (parent must exist)
    Mkdir {
        #[arg(long)]
        vault: PathBuf,
        #[arg(short, long)]
        path: String,
    },

    /// Remove an empty directory
    Rmdir {
        #[arg(long)]
        vault: PathBuf,
        #[arg(short, long)]
        path: String,
    },

    /// Delete a file or directory (moved to the shared trash, restorable)
    Delete {
        /// Vault path
        #[arg(long)]
        vault: PathBuf,

        /// File or directory path; every file under a directory goes to the trash
        #[arg(short, long)]
        path: String,
    },

    /// Import a file into the vault (put)
    Put {
        /// Local file path; use - to read from stdin
        #[arg(short, long)]
        source: PathBuf,

        /// Target path in the vault
        #[arg(short, long)]
        target: String,

        /// Vault path
        #[arg(long)]
        vault: PathBuf,
    },

    /// Export a file from the vault (get)
    Get {
        /// Source path in the vault
        #[arg(short, long)]
        source: String,

        /// Local target path; exported files are private (Unix 0600); use - to write to stdout
        #[arg(short, long)]
        target: PathBuf,

        /// Vault path
        #[arg(long)]
        vault: PathBuf,
    },

    /// Export the whole vault to a new private plaintext directory (preserving modification times and executable bits)
    Export {
        /// Target directory that does not exist yet; its parent must exist and the path must not contain symlinks
        #[arg(long)]
        target: PathBuf,

        /// Also export unretired history and conflict content to .cipherfs-history
        #[arg(long)]
        history: bool,

        /// Additionally export only conflict content (can be combined with --history)
        #[arg(long)]
        conflicts: bool,

        /// Also export local-only files and directories, which stay on this device and are left out by default
        #[arg(long)]
        include_local_only: bool,

        /// Vault path
        #[arg(long)]
        vault: PathBuf,
    },

    /// Copy a file within the vault (cp)
    Copy {
        /// Source file path
        #[arg(short, long)]
        source: String,

        /// Target file path
        #[arg(short, long)]
        target: String,

        /// Vault path
        #[arg(long)]
        vault: PathBuf,
    },

    /// Move/rename a file within the vault (mv)
    Move {
        /// Source file path
        #[arg(short, long)]
        source: String,

        /// Target file path
        #[arg(short, long)]
        target: String,

        /// Vault path
        #[arg(long)]
        vault: PathBuf,
    },

    /// Find files
    Find {
        /// Vault path
        #[arg(long)]
        vault: PathBuf,

        /// Search pattern
        #[arg(long)]
        pattern: String,

        /// Search path
        #[arg(short, long, default_value = "/")]
        path: String,

        /// Show file names only
        #[arg(long)]
        name_only: bool,
    },

    /// Disk usage
    Du {
        /// Vault path
        #[arg(long)]
        vault: PathBuf,

        /// Path
        #[arg(short, long, default_value = "/")]
        path: String,

        /// Human-readable format
        #[arg(long)]
        human_readable: bool,

        /// Recursion depth
        #[arg(short, long, default_value = "10")]
        depth: usize,

        /// Show total only
        #[arg(long)]
        total: bool,
    },

    /// Compare two files
    Diff {
        /// Vault path
        #[arg(long)]
        vault: PathBuf,

        /// Source file path
        #[arg(long)]
        source: String,

        /// Target file path
        #[arg(long)]
        target: String,
    },

    /// Show vault status
    Status {
        /// Vault path
        #[arg(long)]
        vault: PathBuf,
        /// Emit JSON including store object size distributions
        #[arg(long)]
        json: bool,
    },

    /// Read bounded performance counters from the running owner; never opens the vault
    Stats {
        #[arg(long)]
        vault: PathBuf,
        /// Window length (1..3600 seconds); defaults to 5 unless --cumulative is used
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=3600))]
        interval_s: Option<u64>,
        /// Emit consecutive windows as text blocks or one JSON object per line
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=3600))]
        samples_count: u32,
        /// Immediate lifetime snapshot instead of the default recent window
        #[arg(long, conflicts_with_all = ["interval_s", "samples_count"])]
        cumulative: bool,
    },

    /// Show or restore shared history; history purge removes old versions
    #[command(subcommand_negates_reqs = true, args_conflicts_with_subcommands = true)]
    History {
        #[command(subcommand)]
        history_cmd: Option<retention_command::HistoryAction>,
        /// Vault path
        #[arg(long, required = true)]
        vault: Option<PathBuf>,

        /// File path
        #[arg(short, long, required = true)]
        path: Option<String>,

        /// Version ID to restore (b3-<base32>)
        #[arg(long)]
        restore: Option<String>,
    },

    /// Show or set the shared epoch rotation and recovery notice policy
    Policy {
        #[command(subcommand)]
        action: policy_command::PolicyAction,
    },
    /// This device's own local-only patterns: new matching entries stay on this device
    LocalOnly {
        #[command(subcommand)]
        action: policy_command::LocalOnlyAction,
    },
    /// Shared retention policy of the vault
    Retention {
        #[command(subcommand)]
        action: retention_command::RetentionAction,
    },
    /// Retirement records: list and revoke
    Retirements {
        #[command(subcommand)]
        action: retention_command::RetirementsAction,
    },
    /// Shared trash
    Trash {
        #[command(subcommand)]
        trash_cmd: TrashCommand,
    },

    /// Maintenance operations
    Maintenance {
        #[command(subcommand)]
        maintenance_cmd: MaintenanceCommand,
    },

    /// Sync operations
    Sync {
        #[command(subcommand)]
        sync_cmd: SyncCommand,
    },

    /// Mount the file system (FUSE)
    Mount {
        /// Vault path
        #[arg(long)]
        vault: PathBuf,

        /// Mount point
        #[arg(short, long)]
        mount_point: PathBuf,

        /// Read-only mode
        #[arg(short, long)]
        readonly: bool,

        /// Run in the background
        #[arg(short, long)]
        background: bool,

        /// Unmount the file system
        #[arg(long)]
        unmount: bool,

        /// Mount backend; defaults to FUSE-T on macOS.
        #[arg(long, default_value = "auto", value_parser = ["auto", "fuse-t", "kernel"])]
        backend: String,

        /// Private readiness notification path for the background child process.
        #[arg(long, hide = true)]
        mount_child_ready: Option<PathBuf>,
    },

    /// Show information
    Info {
        /// Vault path (optional)
        #[arg(short, long)]
        vault: Option<PathBuf>,
    },

    /// Stream an explicit local metadata and reference integrity check
    Fsck {
        #[arg(long)]
        vault: PathBuf,
        /// Hash all locally cached referenced ciphertext without fetching missing units
        #[arg(long)]
        verify_data: bool,
        /// Resume an authenticated reference/protection count repair
        #[arg(long, conflicts_with = "verify_data")]
        repair_references: bool,
        /// Occurrences to authenticate in this repair step (1..=4096)
        #[arg(
            long = "max-occurrences-count",
            default_value_t = 512,
            requires = "repair_references"
        )]
        max_occurrences: u32,
        /// Discard an existing repair checkpoint and start a fresh source pass
        #[arg(long, requires = "repair_references")]
        restart: bool,
    },

    /// Generate shell completion scripts
    Completion {
        /// Shell type
        #[arg(short, long)]
        shell: String,
    },

    /// Change password
    ChangePassword {
        /// Vault path
        #[arg(long)]
        vault: PathBuf,
    },
}

/// Trash commands
#[derive(Subcommand)]
enum TrashCommand {
    /// Purge old content under a prefix, keeping current tombstones; revocable within the grace period
    Purge {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long, default_value = "")]
        prefix: String,
    },
    /// List deleted files, collapsed to the next level below the prefix
    List {
        /// Vault path
        #[arg(long)]
        vault: PathBuf,

        /// Prefix directory; defaults to the whole vault
        #[arg(long, default_value = "")]
        prefix: String,
    },
    /// Restore all deleted files under a prefix (file or directory)
    Restore {
        /// Vault path
        #[arg(long)]
        vault: PathBuf,

        /// File or directory to restore
        #[arg(long)]
        prefix: String,
    },
}

/// Maintenance commands
#[derive(Subcommand)]
enum MaintenanceCommand {
    /// Check vault integrity
    Check {
        /// Vault path
        #[arg(long)]
        vault: PathBuf,

        /// Deep check
        #[arg(long)]
        deep: bool,
    },
}

/// Sync commands
#[derive(Subcommand)]
enum SyncCommand {
    /// Synchronize a WebDAV collection using the owner provider/guarded prompt.
    #[command(name = "webdav")]
    WebDav {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        endpoint_url: String,
    },
    /// Exchange index segments with a store directory (a local directory or a cloud drive sync folder)
    #[cfg(feature = "sync")]
    Directory {
        /// Local vault path
        #[arg(long)]
        vault: PathBuf,

        /// Existing dedicated object directory; must not point at any client's vault directory
        #[arg(long)]
        store_dir: PathBuf,
    },

    /// P2P sync
    P2P {
        /// Vault path
        #[arg(long)]
        vault: PathBuf,

        /// Run mode: server (share) or client (sync)
        #[arg(short, long, default_value = "client", value_parser = ["server", "client"])]
        mode: String,

        /// Full NodeAddr JSON printed by the server (required in client mode)
        #[arg(long)]
        peer: Option<String>,

        /// Local UDP port; 0 lets the OS choose
        #[arg(short, long, default_value = "0")]
        port: u16,

        /// Disable relays and connect only via direct UDP paths in the address
        #[arg(long)]
        direct: bool,

        /// Download timeout in seconds (optional in client mode, default 300)
        #[arg(long = "timeout-s", default_value = "300")]
        timeout: u64,
    },

    /// Publish local changes and fetch remote changes via S3-compatible object storage
    S3 {
        /// Vault path
        #[arg(long)]
        vault: PathBuf,

        /// S3 bucket
        #[arg(long)]
        bucket: String,

        /// S3 region
        #[arg(long, default_value = "us-east-1")]
        region: String,

        /// S3 endpoint (for S3-compatible services like MinIO)
        #[arg(long = "endpoint-url")]
        endpoint: Option<String>,

        /// S3 prefix (folder path within bucket)
        #[arg(long)]
        prefix: Option<String>,
    },

    /// Connect to the node given by NodeAddr JSON and sync the vault
    Connect {
        /// Vault path
        #[arg(long)]
        vault: PathBuf,

        /// Peer address
        #[arg(long)]
        peer: String,

        #[arg(long)]
        direct: bool,

        #[arg(long = "timeout-s", default_value = "300")]
        timeout: u64,
    },
}

fn spawn_audit_worker<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> tokio::task::JoinHandle<T> {
    let context = cipherfs::core::audit::CapturedAuditContext::capture();
    tokio::task::spawn_blocking(move || context.run(work))
}

/// Remove a secret from this process's environment so native helpers started
/// later do not inherit it.
#[allow(unsafe_code)]
fn clear_environment_secret(name: &str) {
    // SAFETY: called only at the start of `main`, before any thread exists, so
    // nothing reads or writes the environment concurrently.
    unsafe { std::env::remove_var(name) };
}

fn main() -> std::process::ExitCode {
    use agent_first_data::{OutputFormat, cli::OutputTo, json_result};
    use clap::{FromArgMatches, error::ErrorKind};
    use serde_json::json;
    let matches = match discovery::command().try_get_matches() {
        Ok(matches) => matches,
        Err(error)
            if error.kind() == ErrorKind::DisplayHelp
                && std::env::args_os().nth(1).as_deref()
                    == Some(std::ffi::OsStr::new("--docs")) =>
        {
            return if std::env::args_os().len() != 2 {
                reporting::failure("invalid_argument", "Use --docs without other options", 2)
            } else if discovery::docs().is_ok() {
                0
            } else {
                1
            }
            .into();
        }
        Err(error)
            if error.kind() == ErrorKind::DisplayHelp
                && std::env::args_os().any(|arg| arg == "--help") =>
        {
            return discovery::requested_help().into();
        }
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
            ) =>
        {
            error.exit()
        }
        Err(error) if error.kind() == ErrorKind::DisplayVersion => {
            return reporting::terminal(
                json_result(
                    json!({"code":"version","name":"cipherfs","version":env!("CARGO_PKG_VERSION")}),
                )
                .build(),
            )
            .into();
        }
        Err(error) => {
            // Clap's formatted diagnostics can echo untrusted argv including secrets.
            let message = match error.kind() {
                ErrorKind::MissingRequiredArgument => "Required argument missing",
                ErrorKind::ArgumentConflict => "Conflicting arguments",
                ErrorKind::InvalidSubcommand => "Unknown command",
                ErrorKind::UnknownArgument => "Unknown argument",
                _ => "Invalid invocation",
            };
            return reporting::failure(
                "invalid_argument",
                &format!("{message}. Use cipherfs help <command>."),
                2,
            )
            .into();
        }
    };
    let format = matches.get_one::<OutputFormat>("output").copied();
    let destination = matches.get_one::<OutputTo>("output_to").copied();
    let mut cursor = &matches;
    let mut path = Vec::new();
    while let Some((name, child)) = cursor.subcommand() {
        path.push(name);
        cursor = child;
    }
    if format.is_some() || destination.is_some() || path == ["help"] {
        reporting::start(
            format.unwrap_or(OutputFormat::Json),
            destination.unwrap_or(OutputTo::Split),
            path.join("."),
        );
    }
    if let Some(help) = matches.subcommand_matches("help") {
        let args = help
            .get_many::<String>("path")
            .unwrap_or_default()
            .cloned()
            .collect::<Vec<_>>();
        return discovery::emit_help(&args).into();
    }
    let Ok(cli) = Cli::from_arg_matches(discovery::invocation(&matches)) else {
        return reporting::failure("invalid_argument", "Invalid command arguments", 2).into();
    };
    if reporting::enabled() && raw_action(&cli.command) {
        return reporting::failure("raw_output", "Omit output options for raw or interactive actions. For init, specify --recovery-key-path.", 2).into();
    }
    match execute(cli) {
        Ok(status) => status.into(),
        Err(error) => reporting::failure("command_failed", &error.to_string(), 1).into(),
    }
}

fn raw_action(command: &Commands) -> bool {
    match command {
        Commands::Read { .. }
        | Commands::Completion { .. }
        | Commands::Pair { .. }
        | Commands::SetUpRecoveryKey { .. }
        | Commands::Init {
            recovery_key_path: None,
            ..
        }
        | Commands::Recovery {
            action: pairing_command::RecoveryAction::Rotate { .. },
        }
        | Commands::Object {
            action: object_command::ObjectAction::Get { .. },
        }
        | Commands::Attr {
            action: attr_command::AttrAction::Get { .. },
        }
        | Commands::Conflicts {
            action:
                conflicts_command::ConflictsAction::Show {
                    version: Some(_), ..
                },
        } => true,
        Commands::Get { target, .. } => target == Path::new("-"),
        _ => false,
    }
}

/// Resolve the AFDATA file channel without opening the file during parsing.
fn file_source(value: &str) -> Result<agent_first_data::cli::ValueSource, &'static str> {
    agent_first_data::cli::ValueSource::from_channel(
        agent_first_data::cli::SourceChannel::File,
        Some(value),
    )
}

fn capture_secret(
    file: Option<PathBuf>,
    env: &str,
) -> Result<Option<SecretString>, Box<dyn std::error::Error>> {
    use agent_first_data::cli::ValueSource;
    let source = match file {
        Some(path) => ValueSource::File(path),
        None if std::env::var_os(env).is_some() => ValueSource::Env(env.to_owned()),
        None => return Ok(None),
    };
    let value = source.read_secret();
    clear_environment_secret(env);
    Ok(Some(value?))
}

fn execute(mut cli: Cli) -> Result<u8, Box<dyn std::error::Error>> {
    // glibc gives each new thread its own arena and keeps freed pages there, so
    // a long-running daemon's RSS ratchets upward under page-sized metadata churn
    // even though live heap stays flat. Bound arenas before any thread exists.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[allow(unsafe_code)]
    // SAFETY: mallopt takes plain integers and runs before any other thread
    // can allocate concurrently.
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 1);
    }
    // Capture credentials before creating runtime threads. Native mount helpers
    // inherit the environment, so plaintext passwords must leave it first.
    let password = capture_secret(cli.password_secret_file.take(), "CIPHERFS_PASSWORD_SECRET")?;
    let new_password = capture_secret(
        cli.new_password_secret_file.take(),
        "CIPHERFS_NEW_PASSWORD_SECRET",
    )?;
    *NEW_PASSWORD_INPUT
        .lock()
        .map_err(|_| "New password input lock failed")? = new_password;
    clear_environment_secret("PASSWORD");
    *PASSWORD_INPUT
        .lock()
        .map_err(|_| "Password input lock failed")? = password;
    let recovery_key = capture_secret(
        cli.recovery_key_secret_file.take(),
        "CIPHERFS_RECOVERY_KEY_SECRET",
    )?;
    *RECOVERY_KEY_INPUT
        .lock()
        .map_err(|_| "Recovery key input lock failed")? = recovery_key;
    // The command future is large and the main thread's default stack is only
    // 1 MiB on Windows, so run it on a thread with an explicit stack size.
    let worker = std::thread::Builder::new()
        .name("cipherfs-main".into())
        .stack_size(MAIN_STACK_BYTES)
        .spawn(move || {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|error| error.to_string())
                .and_then(|runtime| {
                    cipherfs::core::audit::AuditContext::local(
                        cipherfs::core::audit::AuditEntryPoint::Cli,
                    )
                    .run(|| runtime.block_on(run(cli)))
                    .map(|_| reporting::finish())
                    .or_else(|error| Ok(reporting::domain_failure(error.as_ref())))
                })
        })?;
    worker
        .join()
        .map_err(|_| "command thread panicked")?
        .map_err(|message: String| -> Box<dyn std::error::Error> { message.into() })
}

/// Stack for the command thread; the main thread's platform default is too
/// small for the command future on Windows.
const MAIN_STACK_BYTES: usize = 32 * 1024 * 1024;

async fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    let artifact_options = cipherfs::core::LocalArtifactOptions::new(
        cli.artifact_max_wire_size_bytes,
        cli.artifact_max_entries_count,
    )?;
    artifact_options::initialize(
        artifact_options,
        cli.artifact_max_wire_size_bytes.is_some() || cli.artifact_max_entries_count.is_some(),
    )?;

    reporting::init_logging()?;
    reporting::progress(serde_json::json!({"message":"started"}));

    if local_client::run(&cli.command).await? {
        return Ok(());
    }

    match cli.command {
        Commands::RefreshDescription { vault, store } => match (vault, store) {
            (Some(vault), None) => cipherfs::core::format::refresh_vault_description(&vault)?,
            (None, Some(store)) => cipherfs::core::format::refresh_store_description(&store)?,
            _ => return Err("Select exactly one vault or store".into()),
        },
        Commands::Object { action } => object_command::execute(action).await?,
        Commands::Audit { action } => audit_command::execute(action)?,
        Commands::Seal { .. } | Commands::Unseal { .. } | Commands::Stats { .. } => {
            return Err("A running vault owner is required; start cipherfs serve".into());
        }
        Commands::Serve {
            vault,
            config,
            listen_address,
            tls_certificate,
            tls_private_key,
        } => {
            #[cfg(feature = "serve")]
            serve_command::run(
                vault,
                config,
                listen_address,
                tls_certificate,
                tls_private_key,
                artifact_options,
            )
            .await?;
            #[cfg(not(feature = "serve"))]
            {
                let _ = (
                    vault,
                    config,
                    listen_address,
                    tls_certificate,
                    tls_private_key,
                    artifact_options,
                );
                unsupported("Serving requires the serve feature at build time")?;
            }
        }
        Commands::Conflicts { action } => conflicts_command::run(action).await?,
        Commands::Devices { action } => devices_command::devices(action)?,
        Commands::Role { action } => devices_command::role(action)?,
        Commands::Pin { action } => devices_command::pin(action)?,
        Commands::SafeToRemove { vault } => devices_command::safe_to_remove(vault)?,
        Commands::Store { action } => {
            tokio::task::block_in_place(|| devices_command::store(action))?
        }
        Commands::FullStorage { action } => full_storage_command::execute(action)?,
        Commands::Init {
            path,
            #[cfg(feature = "serve")]
            config,
            #[cfg(feature = "serve")]
            vault_name,
            recovery_key_path,
            no_format_files,
            full_storage_volumes,
            copies,
        } => {
            let layout = (path, full_storage_volumes, copies.unwrap_or(1));
            #[cfg(feature = "serve")]
            let layout = if let Some(config) = config {
                let config = cipherfs::serve::daemon::ServeConfig::read(&config)?;
                let vault = config
                    .vaults
                    .into_iter()
                    .find(|vault| Some(&vault.name) == vault_name.as_ref())
                    .ok_or("Unknown configured vault")?;
                let (volumes, copies) = vault.full_storage.map_or((Vec::new(), 1), |storage| {
                    (storage.volume_paths, storage.copies_count)
                });
                (vault.vault_path, volumes, copies)
            } else {
                layout
            };
            cmd_init(
                layout.0,
                !no_format_files,
                &layout.1,
                layout.2,
                recovery_key_path,
            )?;
        }
        Commands::Join {
            path,
            init_info,
            recovery_key: _,
            recovery_anchor,
            name,
        } => tokio::task::block_in_place(|| {
            pairing_command::join(path, init_info, name, recovery_anchor)
        })?,
        Commands::Pair { action } => pairing_command::pair(action).await?,
        Commands::Recovery { action } => pairing_command::recovery(action)?,
        Commands::ResetPassword { vault } => {
            cmd_reset_password(vault)?;
        }
        Commands::SetUpRecoveryKey { vault } => {
            cmd_set_up_recovery_key(vault)?;
        }
        Commands::Open { vault } => {
            cmd_open(vault)?;
        }
        Commands::Unlock { vault } => {
            cmd_unlock(vault)?;
        }
        Commands::Write {
            vault,
            path,
            content,
        } => {
            cmd_write(vault, path, content)?;
        }
        Commands::Read {
            vault,
            path,
            peer,
            offset_bytes,
            length_bytes,
        } => {
            cmd_read(vault, path, peer, offset_bytes, length_bytes).await?;
        }
        Commands::List { vault, path, long } => {
            cmd_list(vault, path, long)?;
        }
        Commands::Attr { action } => attr_command::attr(action)?,
        Commands::Mkdir { vault, path } => cmd_directory(vault, path, true)?,
        Commands::Rmdir { vault, path } => cmd_directory(vault, path, false)?,
        Commands::Delete { vault, path } => {
            cmd_delete(vault, path)?;
        }
        Commands::Put {
            source,
            target,
            vault,
        } => {
            cmd_put(source, target, vault)?;
        }
        Commands::Get {
            source,
            target,
            vault,
        } => {
            cmd_get(source, target, vault)?;
        }
        Commands::Export {
            target,
            history,
            conflicts,
            include_local_only,
            vault,
        } => {
            tokio::task::block_in_place(|| {
                cmd_export(target, history, conflicts, include_local_only, vault)
            })?;
        }
        Commands::Copy {
            source,
            target,
            vault,
        } => {
            cmd_copy(source, target, vault)?;
        }
        Commands::Move {
            source,
            target,
            vault,
        } => {
            cmd_move(source, target, vault)?;
        }
        Commands::Find {
            vault,
            pattern,
            path,
            name_only,
        } => {
            cmd_find(vault, pattern, path, name_only)?;
        }
        Commands::Du {
            vault,
            path,
            human_readable,
            depth,
            total,
        } => {
            cmd_du(vault, path, human_readable, depth, total)?;
        }
        Commands::Diff {
            vault,
            source,
            target,
        } => {
            cmd_diff(vault, source, target)?;
        }
        Commands::Status { vault, json } => {
            cmd_status(vault, json || reporting::enabled())?;
        }
        Commands::History {
            vault,
            path,
            restore,
            history_cmd,
        } => {
            if let Some(action) = history_cmd {
                retention_command::history(action)?;
            } else {
                cmd_history(
                    vault.ok_or("Missing vault")?,
                    path.ok_or("Missing path")?,
                    restore,
                )?;
            }
        }
        Commands::Policy { action } => policy_command::run(action)?,
        Commands::LocalOnly { action } => policy_command::run_local_only(action)?,
        Commands::Retention { action } => retention_command::retention(action)?,
        Commands::Retirements { action } => retention_command::retirements(action)?,
        Commands::Trash { trash_cmd } => {
            cmd_trash(trash_cmd)?;
        }
        Commands::Maintenance { maintenance_cmd } => {
            cmd_maintenance(maintenance_cmd)?;
        }
        Commands::Sync { sync_cmd } => {
            cmd_sync(sync_cmd).await?;
        }
        Commands::Mount {
            vault,
            mount_point,
            readonly,
            background,
            unmount,
            backend,
            mount_child_ready,
        } => {
            cmd_mount(
                vault,
                mount_point,
                readonly,
                background,
                unmount,
                &backend,
                mount_child_ready,
            )
            .await?;
        }
        Commands::Info { vault } => {
            cmd_info(vault)?;
        }
        Commands::Fsck {
            vault,
            verify_data,
            repair_references,
            max_occurrences,
            restart,
        } => {
            let vault = Vault::open(vault, resolve_password()?.expose_secret())?;
            if repair_references {
                let progress = vault.rebuild_content_references_step(max_occurrences, restart)?;
                crate::reporting::result(
                    serde_json::json!({"code":"reference_repair_progress","progress":progress}),
                );
            } else {
                let report = vault.fsck(verify_data)?;
                crate::reporting::result(
                    serde_json::json!({"code":"fsck_verified","report":report}),
                );
            }
            vault.close()?;
        }
        Commands::Completion { shell } => {
            cmd_completion(&shell)?;
        }
        Commands::ChangePassword { vault } => {
            cmd_change_password(vault)?;
        }
    }

    Ok(())
}

/// Initialize a new encrypted vault
fn cmd_init(
    path: PathBuf,
    format_files: bool,
    full_storage_volumes: &[PathBuf],
    copies: u8,
    recovery_key_path: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    if !full_storage_volumes.is_empty()
        && (copies == 0 || usize::from(copies) > full_storage_volumes.len())
    {
        return Err("Copies must be between one and the number of Full storage volumes".into());
    }
    tracing::info!("Initializing CipherFS vault");

    let password = resolve_password()?;

    // Create the vault
    let options = cipherfs::core::VaultCreateOptions {
        recovery_key: true,
        description: cipherfs::core::format::DescriptionOptions {
            write_description: format_files,
        },
    };
    let (vault, recovery_key) =
        Vault::create_with_options(&path, password.expose_secret(), options)?;
    if !full_storage_volumes.is_empty() {
        vault.configure_full_storage(full_storage_volumes, copies)?;
    }
    vault.publish_factory_policy()?;
    if !full_storage_volumes.is_empty() {
        vault.flush_pending_records()?;
        vault.flush_full_storage()?;
    }
    let recovery_key = recovery_key.ok_or("Recovery key was not created")?;

    if reporting::enabled() {
        reporting::data(serde_json::json!({"path":path,"version":vault.info().version}));
    }
    report!("✅ Vault created: {}", path.display());
    report!("📊 Version: {}", vault.info().version);
    report!();
    if let Some(path) = recovery_key_path {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        file.write_all(recovery_key.to_text().expose_secret().as_bytes())?;
        file.sync_all()?;
    } else {
        print_recovery_key(&recovery_key);
    }
    vault.confirm_recovery_key_delivered(&recovery_key)?;
    pairing_command::write_init_info(&vault)?;
    vault.close()?;
    if reporting::enabled() {
        return Ok(());
    }
    report!("🎯 Next steps:");
    report!("  1. List files:");
    report!("     cipherfs file list --vault {}", path.display());
    report!("  2. Import a local file:");
    report!(
        "     cipherfs file put --vault {} --source ./notes.txt --target /notes.txt",
        path.display()
    );

    Ok(())
}

/// Resolve the password (environment variable first, otherwise interactive prompt)
fn resolve_password() -> Result<SecretString, Box<dyn std::error::Error>> {
    if let Some(password) = PASSWORD_INPUT
        .lock()
        .map_err(|_| "Password input lock failed")?
        .take()
    {
        return Ok(password);
    }
    // Priority 2: interactive prompt
    prompt_secret("Enter password: ")
}

/// Read one line from the terminal straight into a `SecretString`.
fn prompt_secret(prompt: &str) -> Result<SecretString, Box<dyn std::error::Error>> {
    Ok(SecretString::new(rpassword::prompt_password(prompt)?))
}

fn print_recovery_key(recovery_key: &cipherfs::core::RecoveryKey) {
    report!("🔑 Recovery key (shown only once; store it safely offline):");
    report!("   {}", recovery_key.to_text().expose_secret());
    report!(
        "   If you forget this device's password, use it to reset the password; the device identity stays the same."
    );
    report!();
}

/// Resolve the recovery key (CIPHERFS_RECOVERY_KEY_SECRET first, otherwise interactive prompt)
fn resolve_recovery_key() -> Result<cipherfs::core::RecoveryKey, Box<dyn std::error::Error>> {
    let text = match RECOVERY_KEY_INPUT
        .lock()
        .map_err(|_| "Recovery key input lock failed")?
        .take()
    {
        Some(text) => text,
        None => prompt_secret("Enter recovery key: ")?,
    };
    Ok(cipherfs::core::RecoveryKey::parse(text.expose_secret())?)
}

/// New password: CIPHERFS_PASSWORD_SECRET first, otherwise prompt twice to confirm
fn resolve_new_password() -> Result<SecretString, Box<dyn std::error::Error>> {
    if let Some(password) = PASSWORD_INPUT
        .lock()
        .map_err(|_| "Password input lock failed")?
        .take()
    {
        return Ok(password);
    }
    let password = prompt_secret("Enter new password: ")?;
    let confirm = prompt_secret("Re-enter new password: ")?;
    if !password.ct_eq(&confirm) {
        return Err("Passwords do not match".into());
    }
    if password.is_empty() {
        return Err("New password must not be empty".into());
    }
    Ok(password)
}

/// Reset this device's password with the recovery key
fn cmd_reset_password(vault_path: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    let recovery_key = resolve_recovery_key()?;
    let new_password = resolve_new_password()?;
    Vault::reset_password_with_recovery_key(
        &vault_path,
        &recovery_key,
        new_password.expose_secret(),
    )?;
    report!("✅ Device password reset: {}", vault_path.display());
    Ok(())
}

/// Generate a recovery key for a vault created without one
fn cmd_set_up_recovery_key(vault_path: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    let vault = Vault::open(&vault_path, resolve_password()?.expose_secret())?;
    let recovery_key = vault.set_up_recovery_key()?;
    print_recovery_key(&recovery_key);
    vault.confirm_recovery_key_delivered(&recovery_key)?;
    Ok(())
}

/// Open and unlock the vault
fn cmd_open(vault_path: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    let password = resolve_password()?;
    let vault = Vault::open(&vault_path, password.expose_secret())?;
    if reporting::enabled() {
        reporting::data(
            serde_json::json!({"path":vault.info().path,"files_count":vault.list_files()?.len(),"unlocked":true}),
        );
        return Ok(());
    }
    report!("✅ Vault unlocked: {}", vault.info().path.display());
    report!("   Files: {}", vault.list_files()?.len());
    Ok(())
}

/// Unlock the vault
fn cmd_unlock(vault_path: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    let _vault = Vault::open(&vault_path, resolve_password()?.expose_secret())?;
    // Vault is unlocked and dropped - this is just for verification in test scripts
    Ok(())
}

/// Write a file
fn cmd_write(
    vault_path: PathBuf,
    path: String,
    content: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let password = resolve_password()?;
    let vault = Vault::open(&vault_path, password.expose_secret())?;
    if let Some(content) = content {
        vault.write_file(&path, content.as_bytes())?;
    } else {
        vault.write_from_reader(&path, io::stdin().lock())?;
    }
    if reporting::enabled() {
        reporting::data(serde_json::json!({"path":path}));
    } else {
        report!("✅ File written: {}", path);
    }
    Ok(())
}

/// Read raw file content to stdout
async fn cmd_read(
    vault_path: PathBuf,
    path: String,
    peer: Option<String>,
    offset_bytes: u64,
    length_bytes: Option<u64>,
) -> Result<(), Box<dyn std::error::Error>> {
    let password = resolve_password()?;
    let runtime =
        content_runtime::ContentRuntime::open(&vault_path, password.expose_secret(), peer).await?;
    let vault = runtime.vault();
    let read = crate::spawn_audit_worker(move || -> cipherfs::core::Result<()> {
        let mut stdout = io::stdout().lock();
        if offset_bytes == 0 && length_bytes.is_none() {
            vault.read_to_writer(&path, &mut stdout)?;
        } else {
            let size_bytes = vault.get_file_info(&path)?.size;
            vault.read_range_to_writer(
                &path,
                offset_bytes,
                length_bytes.unwrap_or(size_bytes.saturating_sub(offset_bytes)),
                &mut stdout,
            )?;
        }
        stdout.flush()?;
        Ok(())
    })
    .await;
    let shutdown = runtime.shutdown().await;
    read??;
    shutdown?;
    Ok(())
}

/// List files and directories under a directory
/// One line of a listing; `long` adds the content type and size of a file.
pub(crate) fn listing_line(
    icon: &str,
    path: &str,
    local: &str,
    conflicts: u64,
    long: Option<(&str, u64)>,
) -> String {
    let mut line = format!("   {icon} {path}{local}");
    if let Some((content_type, size_bytes)) = long {
        line.push_str(&if content_type.is_empty() {
            "  directory".to_owned()
        } else {
            format!("  {content_type}  {size_bytes} bytes")
        });
    }
    if conflicts > 0 {
        line.push_str(&format!(" (conflicts: {conflicts})"));
    }
    line
}

fn cmd_list(
    vault_path: PathBuf,
    path: String,
    long: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let password = resolve_password()?;
    let vault = Vault::open(&vault_path, password.expose_secret())?;

    report!("📁 Directory contents: {}", path);

    let directory = path.trim_matches('/');
    let files: Vec<_> = vault
        .list_entries_in_subtree(directory)?
        .into_iter()
        .filter(|entry| entry.path != directory)
        .collect();

    if reporting::enabled() {
        let entries = files.iter().map(|file| serde_json::json!({
            "path":file.path, "kind":if file.kind == cipherfs::core::EntryKind::Directory {"directory"} else {"file"},
            "local_only":file.local_only, "conflict_count":file.conflict_count,
            "content_type":file.content_type, "size_bytes":file.size_bytes
        })).collect::<Vec<_>>();
        reporting::data(serde_json::json!({"entries":entries,"entries_count":entries.len()}));
        return Ok(());
    }
    if files.is_empty() {
        report!("   (empty)");
    } else {
        for file in &files {
            let icon = if file.kind == cipherfs::core::EntryKind::Directory {
                "📁"
            } else {
                "📄"
            };
            let local = if file.local_only { " (local only)" } else { "" };
            report!(
                "{}",
                listing_line(
                    icon,
                    &file.path,
                    local,
                    u64::from(file.conflict_count),
                    long.then_some((file.content_type.as_str(), file.size_bytes)),
                )
            );
        }
    }

    report!("   Total: {} entries", files.len());

    Ok(())
}

fn cmd_directory(
    vault_path: PathBuf,
    path: String,
    create: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let password = resolve_password()?;
    let vault = Vault::open(&vault_path, password.expose_secret())?;
    if create {
        vault.create_directory(&path)?;
        report!(
            "✅ Directory created (this device only; syncs once a file is written): {}",
            path
        );
    } else {
        if !vault.list_directory(&path)?.is_empty() {
            return Err(Box::new(cipherfs::core::Error::DirectoryNotEmpty));
        }
        vault.remove_directory(&path)?;
        report!("✅ Empty directory removed: {}", path);
    }
    Ok(())
}

/// Delete a file or directory: each file under a directory gets a deletion version and goes to the shared trash
fn cmd_delete(vault_path: PathBuf, path: String) -> Result<(), Box<dyn std::error::Error>> {
    let password = resolve_password()?;
    let vault = Vault::open(&vault_path, password.expose_secret())?;
    report!("🗑️  Deleting: {}", path);
    match vault.get_entry_info(&path)?.kind {
        cipherfs::core::EntryKind::File => vault.delete_file(&path)?,
        cipherfs::core::EntryKind::Directory => vault.remove_directory(&path)?,
    }
    report!("✅ Deleted; restore with trash restore");
    Ok(())
}

pub(crate) fn format_time_ms(time_ms: u64) -> String {
    i64::try_from(time_ms)
        .ok()
        .and_then(cipherfs::timestamp::cli_millis)
        .unwrap_or_else(|| "unknown".to_string())
}

/// Show a file's shared history, or restore one of its versions
fn cmd_history(
    vault_path: PathBuf,
    path: String,
    restore: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault = Vault::open(&vault_path, resolve_password()?.expose_secret())?;
    if let Some(version) = restore {
        let version =
            cipherfs::core::normalize_id_input(&version).parse::<cipherfs::core::VersionId>()?;
        let restored = vault.restore_version(&version)?;
        report!("✅ Restored as new version: {}", restored);
        return Ok(());
    }
    report!("📜 File history: {}", path);
    let history = vault.file_history(&path)?;
    if reporting::enabled() {
        let entries = history.iter().map(|v|serde_json::json!({
            "version":v.version.to_string(),"origin_device":v.origin_device.to_string(),"origin_name":v.origin_name,
            "path":v.path,"size_bytes":v.size_bytes,"timestamp_epoch_ms":v.time_ms,
            "is_current":v.is_current,"is_tombstone":v.is_tombstone
        })).collect::<Vec<_>>();
        reporting::data(serde_json::json!({"entries":entries}));
        return Ok(());
    }
    for version in history {
        let marker = if version.is_current { "*" } else { " " };
        let kind = if version.is_tombstone {
            "deleted".to_string()
        } else {
            format!("{} bytes", version.size_bytes)
        };
        report!(
            "  {} {}  {}  {}  {}  {}",
            marker,
            version.version,
            format_time_ms(version.time_ms),
            version
                .origin_name
                .clone()
                .unwrap_or_else(|| version.origin_device.to_string()),
            version.path,
            kind
        );
    }
    Ok(())
}

/// Trash commands
fn cmd_trash(cmd: TrashCommand) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        TrashCommand::Purge { vault, prefix } => {
            let vault = Vault::open(vault, resolve_password()?.expose_secret())?;
            retention_command::print_proposal(vault.purge_trash(&prefix)?);
        }
        TrashCommand::List { vault, prefix } => {
            let vault = Vault::open(&vault, resolve_password()?.expose_secret())?;
            let entries = vault.list_trash(&prefix)?;
            if reporting::enabled() {
                let entries = entries
                    .iter()
                    .map(|e| {
                        serde_json::json!({
                            "path":e.path,"file_count":e.file_count,"size_bytes":e.size_bytes,
                            "deleted_at_epoch_ms":e.deleted_ms,"kind":e.kind
                        })
                    })
                    .collect::<Vec<_>>();
                reporting::data(serde_json::json!({"entries":entries}));
                return Ok(());
            }
            if entries.is_empty() {
                report!("   (trash is empty)");
            }
            for entry in entries {
                let icon = if entry.kind == cipherfs::core::EntryKind::Directory {
                    "📁"
                } else {
                    "📄"
                };
                report!(
                    "   {} {}  {} file(s)  {} bytes  deleted at {}",
                    icon,
                    entry.path,
                    entry.file_count,
                    entry.size_bytes,
                    format_time_ms(entry.deleted_ms)
                );
            }
        }
        TrashCommand::Restore { vault, prefix } => {
            let vault = Vault::open(&vault, resolve_password()?.expose_secret())?;
            let report = vault.restore_trash_prefix(&prefix)?;
            if reporting::enabled() {
                reporting::data(serde_json::json!({
                    "restored_count":report.restored,
                    "skipped_occupied_count":report.skipped_occupied
                }));
                return Ok(());
            }
            report!("✅ Restored {} file(s)", report.restored);
            if report.skipped_occupied > 0 {
                report!(
                    "   {} files left in the trash because their paths are occupied by other files",
                    report.skipped_occupied
                );
            }
        }
    }
    Ok(())
}

/// Maintenance commands
fn cmd_maintenance(cmd: MaintenanceCommand) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        MaintenanceCommand::Check { vault, deep } => {
            cmd_maintenance_check(vault, deep)?;
        }
    }
    Ok(())
}

/// Check vault integrity
fn cmd_maintenance_check(
    vault_path: PathBuf,
    deep: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let password = resolve_password()?;
    let vault = Vault::open(&vault_path, password.expose_secret())?;

    tracing::info!(deep, "Checking vault integrity");
    if !reporting::enabled() {
        report!("   Vault: {}", vault_path.display());
        if deep {
            report!("   Mode: deep check");
        } else {
            report!("   Mode: quick check");
        }
        report!();
    }

    // Get the file list
    let files = vault.list_files()?;

    let mut error_count = 0;
    for file in &files {
        // Every entry in the list is a file; a trailing slash is no reason to skip authentication.
        if let Err(error) = vault.read_to_writer(&file.path, io::sink()) {
            error_count += 1;
            tracing::error!(
                error_code = error.diagnostic_code(), file_path_secret = %file.path,
                "File failed integrity check"
            );
        }
    }

    report!();
    if error_count == 0 {
        if reporting::enabled() {
            reporting::data(serde_json::json!({"checked_files_count": files.len(), "errors":[]}));
            return Ok(());
        }
        report!("✅ Vault check complete, no problems found");
        report!("   Files checked: {}", files.len());
    } else {
        return Err(format!(
            "Vault integrity check failed: {} problems found",
            error_count
        )
        .into());
    }

    Ok(())
}

/// Sync commands
async fn cmd_sync(cmd: SyncCommand) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        SyncCommand::WebDav {
            vault,
            endpoint_url,
        } => {
            #[cfg(feature = "webdav")]
            tokio::task::block_in_place(|| cmd_sync_webdav(vault, endpoint_url))?;
            #[cfg(not(feature = "webdav"))]
            {
                let _ = (vault, endpoint_url);
                return Err("WebDAV synchronization needs the webdav feature".into());
            }
        }
        #[cfg(feature = "sync")]
        SyncCommand::Directory { vault, store_dir } => {
            tokio::task::block_in_place(|| cmd_sync_directory(vault, store_dir))?;
        }
        SyncCommand::P2P {
            vault,
            mode,
            peer,
            port,
            direct,
            timeout,
        } => {
            cmd_sync_p2p(vault, mode, peer, port, direct, timeout).await?;
        }
        SyncCommand::S3 {
            vault,
            bucket,
            region,
            endpoint,
            prefix,
        } => {
            tokio::task::block_in_place(|| cmd_sync_s3(vault, bucket, region, endpoint, prefix))?;
        }
        SyncCommand::Connect {
            vault,
            peer,
            direct,
            timeout,
        } => {
            cmd_sync_p2p(vault, "client".into(), Some(peer), 0, direct, timeout).await?;
        }
    }
    Ok(())
}

/// Exchange signed index segments and content packs with a store directory; content is uploaded before the index segments that reference it.
#[cfg(feature = "sync")]
fn cmd_sync_directory(
    vault_path: PathBuf,
    store_dir: PathBuf,
) -> Result<(), Box<dyn std::error::Error>> {
    let vault = Vault::open(&vault_path, resolve_password()?.expose_secret())?;
    let credentials = credential_owner::OwnedCredentials::environment_default();
    let store = std::sync::Arc::new(sync_directory_store(&vault_path, &store_dir)?);
    let engine = artifact_options::engine(&vault, store.as_ref());
    cipherfs::sync::configure_exchange_store(
        &vault,
        cipherfs::core::storage::StoreConfig::new(
            engine.store_id()?,
            cipherfs::core::storage::StoreLocation::Directory {
                cloud_folder: false,
                path: store.root().to_path_buf(),
            },
        ),
    )?;
    crate::pairing_command::write_init_info(&vault)?;
    let report = engine.synchronize()?;
    let content = fetch_content_from(&vault, store, credentials.context())?;
    if reporting::enabled() {
        reporting::data(serde_json::json!({
            "uploaded_segments_count":report.uploaded_segments, "applied_segments_count":report.applied_segments,
            "uploaded_packs_count":report.uploaded_packs,"uploaded_size_bytes":report.uploaded_size_bytes,
            "pending_segments_count":report.pending_segments,"waiting_for_content_segments_count":report.waiting_for_content_segments,
            "staging_at_reserve":report.gc.staging_at_reserve,"recovery_proof_deferred":report.recovery_proof_deferred,
            "fetched_units_count":content.fetched_units,"missing_units_count":content.missing_units,
        }));
        return Ok(());
    }
    report!("✅ Sync complete: {}", store_dir.display());
    report!("   Uploaded index segments: {}", report.uploaded_segments);
    report!("   Uploaded content packs: {}", report.uploaded_packs);
    report!("   Uploaded size: {} bytes", report.uploaded_size_bytes);
    report!("   Applied index segments: {}", report.applied_segments);
    report!("   Pending for a later sync: {}", report.pending_segments);
    for device in &report.dormant_declared_devices {
        report!("   Declared dormant: {device}");
    }
    if report.recovery_proof_deferred {
        report!(
            "   Recovery proof exceeds the store's per-object limit and was deferred; content and index sync completed"
        );
    }
    if report.waiting_for_content_segments > 0 {
        report!(
            "   Index segments not yet uploaded (missing content): {}",
            report.waiting_for_content_segments
        );
    }
    if report.gc.staging_at_reserve {
        report!("   Reclamation deferred because staging is at its reserve");
    }
    report!("   Fetched content units: {}", content.fetched_units);
    if content.missing_units > 0 {
        report!(
            "   Content units currently unavailable: {}",
            content.missing_units
        );
    }
    Ok(())
}

/// After an exchange, fetch what this device should hold (everything on a
/// full device, pinned directories on a partial one) from the store and
/// the other configured stores.
#[cfg(feature = "sync")]
fn fetch_content_from(
    vault: &Vault,
    store: std::sync::Arc<dyn cipherfs::sync::ObjectStore>,
    credentials: cipherfs::sync::CredentialContext,
) -> Result<cipherfs::core::ContentFetchReport, Box<dyn std::error::Error>> {
    cipherfs::sync::register_store_content_source(vault, store)?;
    cipherfs::sync::register_configured_stores_with_context(vault, credentials)?;
    Ok(vault.fetch_missing_content()?)
}

#[cfg(feature = "sync")]
pub(crate) fn sync_directory_store(
    vault_path: &Path,
    store_dir: &Path,
) -> Result<DirectoryObjectStore, Box<dyn std::error::Error>> {
    let location = cipherfs::core::storage::StoreLocation::Directory {
        cloud_folder: false,
        path: store_dir.to_path_buf(),
    };
    match cipherfs::sync::validate_store_location(vault_path, &location) {
        Err(cipherfs::sync::ObjectStoreError::InvalidConfiguration(_)) => {
            return Err(
                "The object directory must be separate from client vault directories".into(),
            );
        }
        Err(cipherfs::sync::ObjectStoreError::AuthorizationRequired { program }) => {
            return Err(format!(
                "Access to directory denied by macOS system privacy controls (TCC): Authorize {program} in System Settings > Privacy & Security > Files and Folders (or Full Disk Access), or run CipherFS as a managed LaunchAgent service."
            ).into());
        }
        result => result?,
    }
    let store_directory = fs::canonicalize(store_dir).map_err(|e| {
        if cfg!(target_os = "macos")
            && (e.kind() == std::io::ErrorKind::PermissionDenied || e.raw_os_error() == Some(1))
        {
            Box::<dyn std::error::Error>::from(cipherfs::sync::directory_authorization_message())
        } else {
            Box::<dyn std::error::Error>::from(e)
        }
    })?;
    Ok(DirectoryObjectStore::open(
        &store_directory,
        ObjectStoreLimits::default(),
    )?)
}

/// Features not compiled in must return an error and never report sync or persistence success.
#[cfg(not(all(feature = "iroh-p2p", feature = "s3", feature = "fuse")))]
fn unsupported(operation: &str) -> Result<(), Box<dyn std::error::Error>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!(
            "{} is not available; the operation was not performed",
            operation
        ),
    )
    .into())
}

/// P2P sync
async fn cmd_sync_p2p(
    vault_path: PathBuf,
    mode: String,
    peer: Option<String>,
    port: u16,
    direct: bool,
    timeout: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    if !vault_path.exists() {
        return Err(format!("Vault path does not exist: {}", vault_path.display()).into());
    }
    match mode.as_str() {
        "server" if peer.is_none() => {}
        "server" => return Err("Server mode does not accept --peer".into()),
        "client" if peer.is_some() => {}
        "client" => return Err("Client mode requires the --peer argument".into()),
        _ => return Err("Invalid mode: must be 'server' or 'client'".into()),
    }
    #[cfg(feature = "iroh-p2p")]
    {
        p2p_command::run(&vault_path, peer, port, direct, timeout).await
    }
    #[cfg(not(feature = "iroh-p2p"))]
    {
        let _ = (peer, port, direct, timeout);
        unsupported("P2P vault sync (requires the iroh-p2p feature at build time)")
    }
}

/// S3 and directory stores share the core authenticated log and idempotent object transfer.
fn cmd_sync_s3(
    vault_path: PathBuf,
    bucket: String,
    region: String,
    endpoint: Option<String>,
    prefix: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(feature = "s3")]
    {
        let vault = Vault::open(&vault_path, resolve_password()?.expose_secret())?;
        let credentials = credential_owner::OwnedCredentials::environment_default();
        let location = cipherfs::core::storage::StoreLocation::S3 {
            bucket,
            region,
            endpoint,
            prefix,
        };
        let store = cipherfs::sync::open_store_for_vault_with_credential_context(
            &vault,
            &location,
            None,
            credentials.context(),
        )?;
        let engine = artifact_options::engine(&vault, store.as_ref());
        cipherfs::sync::configure_exchange_store(
            &vault,
            cipherfs::core::storage::StoreConfig::new(engine.store_id()?, location),
        )?;
        crate::pairing_command::write_init_info(&vault)?;
        let report = engine.synchronize()?;
        let content = fetch_content_from(&vault, store, credentials.context())?;
        crate::reporting::data(serde_json::json!({
            "uploaded_segments_count": report.uploaded_segments,
            "uploaded_packs_count": report.uploaded_packs,
            "uploaded_size_bytes": report.uploaded_size_bytes,
            "waiting_for_content_segments_count": report.waiting_for_content_segments,
            "staging_at_reserve": report.gc.staging_at_reserve,
            "applied_segments_count": report.applied_segments,
            "pending_segments_count": report.pending_segments,
            "recovery_proof_deferred": report.recovery_proof_deferred,
            "fetched_units_count": content.fetched_units,
            "missing_units_count": content.missing_units,
        }));
        Ok(())
    }
    #[cfg(not(feature = "s3"))]
    {
        let _ = (vault_path, bucket, region, endpoint, prefix);
        unsupported("S3 vault sync (requires the s3 feature at build time)")
    }
}

/// Mount the file system
async fn cmd_mount(
    vault_path: PathBuf,
    mount_point: PathBuf,
    readonly: bool,
    background: bool,
    unmount: bool,
    backend: &str,
    child_ready: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(all(feature = "fuse", feature = "serve"))]
    {
        mount_command::run(
            &vault_path,
            &mount_point,
            readonly,
            background,
            unmount,
            backend,
            child_ready,
        )
        .await
    }
    #[cfg(not(all(feature = "fuse", feature = "serve")))]
    {
        let _ = (
            vault_path,
            mount_point,
            readonly,
            background,
            unmount,
            backend,
            child_ready,
        );
        unsupported("CLI FUSE mount requires serve and fuse (or fuse-t) features at build time")
    }
}

/// Show information
fn cmd_info(vault_path: Option<PathBuf>) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(path) = vault_path {
        // Show vault information
        report!("📊 Vault info: {}", path.display());

        let password = resolve_password()?;
        let vault = Vault::open(&path, password.expose_secret())?;

        let info = vault.info();
        if reporting::enabled() {
            reporting::data(
                serde_json::json!({"path":info.path,"version":info.version,"unlocked":info.unlocked,"format":vault.format_info()?,"stores":vault.stores()?}),
            );
            return Ok(());
        }
        report!("   Path: {}", info.path.display());
        report!("   Version: {}", info.version);
        report!(
            "   Status: {}",
            if info.unlocked { "unlocked" } else { "locked" }
        );
        print_vault_format(&serde_json::to_value(vault.format_info()?)?)?;
        let stores = vault.stores()?;
        if !stores.is_empty() {
            report!("   Stores:");
            for store in stores {
                report!("     {}", devices_command::store_line(&store));
            }
        }
    } else {
        // Show CipherFS information
        if reporting::enabled() {
            reporting::data(
                serde_json::json!({"name":"cipherfs","version":env!("CARGO_PKG_VERSION"),"features":CipherFSInfo::info().features}),
            );
        } else {
            report!("{}", CipherFSInfo::info());
        }
    }

    Ok(())
}

/// Print the formats, encodings and algorithms of a vault (JSON of
/// [`cipherfs::core::vault::VaultFormatInfo`]).
pub(crate) fn print_vault_format(
    format: &serde_json::Value,
) -> Result<(), Box<dyn std::error::Error>> {
    let text = |value: &serde_json::Value| -> Result<String, Box<dyn std::error::Error>> {
        Ok(match value {
            serde_json::Value::String(text) => text.clone(),
            serde_json::Value::Number(number) => number.to_string(),
            serde_json::Value::Array(items) => items
                .iter()
                .map(|item| item.as_str().unwrap_or_default())
                .collect::<Vec<_>>()
                .join(", "),
            _ => return Err("Invalid vault format response".into()),
        })
    };
    let allowed = &format["allowed"];
    let in_use = &format["in_use"];
    let kdf = &in_use["kdf"];
    let chunking = &in_use["chunking"];
    report!("   Wire format: {}", text(&format["wire_format"])?);
    report!(
        "   Local database schema: {}",
        text(&format["database_schema"])?
    );
    report!(
        "   ID text encoding: {}",
        text(&format["id_text_encoding"])?
    );
    report!(
        "   Allowed: hash {}, signature {}, KDF {}, AEAD {}",
        text(&allowed["hash"])?,
        text(&allowed["signature"])?,
        text(&allowed["kdf"])?,
        text(&allowed["aead"])?
    );
    report!(
        "   In use: hash {}, signature {}, index AEAD {}, local AEAD {}, content AEAD {}",
        text(&in_use["hash"])?,
        text(&in_use["signature"])?,
        text(&in_use["index_aead"])?,
        text(&in_use["local_aead"])?,
        text(&in_use["content_aead"])?
    );
    report!(
        "   KDF: {} memory {} KiB, iterations {}, parallelism {}",
        text(&kdf["algorithm"])?,
        text(&kdf["memory_kib"])?,
        text(&kdf["iterations"])?,
        text(&kdf["parallelism"])?
    );
    let sizes = if chunking.get("chunk_size_bytes").is_some() {
        format!("chunk {} bytes", text(&chunking["chunk_size_bytes"])?)
    } else {
        format!(
            "min {} / average {} / max {} bytes",
            text(&chunking["min_size_bytes"])?,
            text(&chunking["average_size_bytes"])?,
            text(&chunking["max_size_bytes"])?
        )
    };
    report!("   Chunking: {} {sizes}", text(&chunking["algorithm"])?);
    Ok(())
}

/// Open bounded regular-file input, rejecting special files that could block or produce unbounded data.
fn open_regular_input(path: &Path) -> io::Result<File> {
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A named pipe without a writer must not block before its type can be checked.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let input = options.open(path)?;
    if !input.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Source path must be a regular file",
        ));
    }
    Ok(input)
}

/// Import a file into the vault
/// A target ending in `/` names a directory: keep the source's file name.
fn into_directory(target: String, source_name: Option<&str>) -> String {
    match (target.ends_with('/'), source_name) {
        (true, Some(name)) if !name.is_empty() => format!("{target}{name}"),
        _ => target,
    }
}

fn cmd_put(
    source: PathBuf,
    target: String,
    vault_path: PathBuf,
) -> Result<(), Box<dyn std::error::Error>> {
    let password = resolve_password()?;
    let vault = Vault::open(&vault_path, password.expose_secret())?;
    let target = into_directory(target, source.file_name().and_then(|name| name.to_str()));
    if source == Path::new("-") {
        vault.write_from_reader(&target, io::stdin().lock())?;
    } else {
        let input = open_regular_input(&source)?;
        let size_hint_bytes = Some(input.metadata()?.len());
        vault.write_from_reader_with_size_hint(&target, input, size_hint_bytes)?;
    }
    report!("✅ Imported: {} -> {}", source.display(), target);
    Ok(())
}

/// Check overwrite permission, but never truncate or write plaintext into an existing file or symlink.
fn ensure_export_destination_writable(
    destination: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    match fs::symlink_metadata(destination) {
        Ok(metadata) => {
            if !metadata.is_file() || metadata.file_type().is_symlink() {
                return Err("Target path must be a regular file, not a symlink".into());
            }
            if metadata.permissions().readonly() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Target file is read-only; refusing to overwrite",
                )
                .into());
            }
            // Atomic replacement must also honor the original file's actual write permission.
            File::options().write(true).open(destination)?;
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Stream the export into a private temporary file in the same directory; atomically replace the target only after authentication and flushing to disk.
fn export_to_path<F>(target: &Path, write_content: F) -> Result<u64, Box<dyn std::error::Error>>
where
    F: FnOnce(&mut File) -> Result<u64, Box<dyn std::error::Error>>,
{
    let parent = target
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    // Pin the target directory so path aliasing cannot place the temporary file and the target in different directories.
    let parent = fs::canonicalize(parent)?;
    // Acquire the sync handle before committing, so a directory read-permission failure leaves the old target unchanged.
    #[cfg(unix)]
    let parent_directory = File::open(&parent)?;
    let name = target
        .file_name()
        .ok_or("Target path must include a file name")?;
    let destination = parent.join(name);
    ensure_export_destination_writable(&destination)?;
    // tempfile uses create_new; on Unix it always stays 0600 and never copies the old mode, gid or ACL.
    // The original file's shared permissions must not be granted by mistake to the temporary file's new owner/group.
    let mut temporary = tempfile::Builder::new()
        .prefix(".cipherfs-export-")
        .tempfile_in(&parent)?;
    let size_bytes = write_content(temporary.as_file_mut())?;
    temporary.as_file().sync_all()?;
    // Permissions or the target type may change during the streamed export; verify again before committing.
    ensure_export_destination_writable(&destination)?;
    temporary
        .persist(&destination)
        .map_err(|error| error.error)?;
    #[cfg(unix)]
    parent_directory.sync_all().map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("Exported file was atomically replaced, but persisting the target directory failed: {}", error),
        )
    })?;
    Ok(size_bytes)
}

/// Export a file from the vault, or stream it to stdout
fn cmd_get(
    source: String,
    mut target: PathBuf,
    vault_path: PathBuf,
) -> Result<(), Box<dyn std::error::Error>> {
    let password = resolve_password()?;
    let vault = Vault::open(&vault_path, password.expose_secret())?;
    #[cfg(feature = "sync")]
    let credentials = credential_owner::OwnedCredentials::environment_default();
    #[cfg(feature = "sync")]
    cipherfs::sync::register_configured_stores_with_context(&vault, credentials.context())?;
    if target == Path::new("-") {
        let mut stdout = io::stdout().lock();
        vault.read_to_writer(&source, &mut stdout)?;
        stdout.flush()?;
        return Ok(());
    }
    if let Ok(metadata) = fs::symlink_metadata(&target) {
        if metadata.file_type().is_symlink() {
            return Err("Export target must not be a symlink".into());
        }
        if metadata.is_dir() {
            let name = Path::new(&source)
                .file_name()
                .ok_or("Source path has no file name to export")?;
            target.push(name);
        }
    }
    let size_bytes = export_to_path(&target, |file| Ok(vault.read_to_writer(&source, file)?))?;
    report!(
        "✅ Exported: {} -> {} ({} bytes)",
        source,
        target.display(),
        size_bytes
    );
    Ok(())
}

/// Export the whole vault; if some content is missing, list the paths and exit non-zero.
fn cmd_export(
    target: PathBuf,
    history: bool,
    conflicts: bool,
    include_local_only: bool,
    vault_path: PathBuf,
) -> Result<(), Box<dyn std::error::Error>> {
    let password = resolve_password()?;
    let vault = Vault::open(&vault_path, password.expose_secret())?;
    #[cfg(feature = "sync")]
    let credentials = credential_owner::OwnedCredentials::environment_default();
    #[cfg(feature = "sync")]
    cipherfs::sync::register_configured_stores_with_context(&vault, credentials.context())?;
    let report = vault.export_plaintext(
        &target,
        ExportOptions {
            include_history: history,
            include_conflicts: history || conflicts,
            include_local_only,
        },
    )?;
    report!(
        "Exported {} complete file(s): {}",
        report.files,
        target.display()
    );
    for path in &report.missing_content {
        diagnostic!("Missing content: {path}");
    }
    report.ensure_complete()?;
    if reporting::enabled() {
        reporting::data(
            serde_json::json!({"files_count":report.files,"missing_content":report.missing_content}),
        );
    }
    Ok(())
}

/// Copy a file within the vault; storage strategy and object references are managed by the core.
fn cmd_copy(
    source: String,
    target: String,
    vault_path: PathBuf,
) -> Result<(), Box<dyn std::error::Error>> {
    let password = resolve_password()?;
    let vault = Vault::open(&vault_path, password.expose_secret())?;
    let target = into_directory(target, source.rsplit('/').next());
    vault.copy_file(&source, &target)?;
    report!("✅ Copied: {} -> {}", source, target);
    Ok(())
}

/// Move a file within the vault; storage strategy and object references are managed by the core.
fn cmd_move(
    source: String,
    target: String,
    vault_path: PathBuf,
) -> Result<(), Box<dyn std::error::Error>> {
    let password = resolve_password()?;
    let vault = Vault::open(&vault_path, password.expose_secret())?;
    let target = into_directory(target, source.trim_end_matches('/').rsplit('/').next());
    match vault.get_entry_info(&source)?.kind {
        cipherfs::core::EntryKind::File => vault.move_file(&source, &target)?,
        cipherfs::core::EntryKind::Directory => vault.rename_directory(&source, &target, false)?,
    }
    report!("✅ Moved: {} -> {}", source, target);
    Ok(())
}

/// Find files
fn cmd_find(
    vault_path: PathBuf,
    pattern: String,
    path: String,
    name_only: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let password = resolve_password()?;
    let vault = Vault::open(&vault_path, password.expose_secret())?;

    // Get all files under the given path
    let files = vault.list_files_with_prefix(&path)?;

    // Wildcard match on file names: `*` matches any characters, `?` a single character, everything else literally
    let regex = glob_regex(&pattern)?;

    if reporting::enabled() {
        let paths = files
            .iter()
            .filter(|file| regex.is_match(file.path.rsplit('/').next().unwrap_or(&file.path)))
            .map(|f| &f.path)
            .collect::<Vec<_>>();
        reporting::data(serde_json::json!({"paths":paths,"files_count":paths.len()}));
        return Ok(());
    }
    let mut found = false;
    for file in &files {
        let name = file.path.rsplit('/').next().unwrap_or(&file.path);
        if regex.is_match(name) {
            found = true;
            if name_only {
                report!("{}", file.path);
            } else {
                report!("📄 {}", file.path);
            }
        }
    }

    if !found {
        report!("No matching files found");
    }

    Ok(())
}

fn glob_regex(pattern: &str) -> Result<regex::Regex, regex::Error> {
    let escaped = regex::escape(pattern)
        .replace(r"\*", ".*")
        .replace(r"\?", ".");
    regex::Regex::new(&format!("^{escaped}$"))
}

/// Disk usage
fn cmd_du(
    vault_path: PathBuf,
    path: String,
    human_readable: bool,
    _depth: usize,
    total: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let password = resolve_password()?;
    let vault = Vault::open(&vault_path, password.expose_secret())?;

    // Get all files under the given path
    let files = vault.list_files_with_prefix(&path)?;

    let total_size = files.iter().try_fold(0u64, |total, file| {
        total
            .checked_add(file.size)
            .ok_or("Total file size exceeds the supported range")
    })?;

    if reporting::enabled() {
        reporting::data(serde_json::json!({"size_bytes":total_size,"files_count":files.len()}));
        return Ok(());
    }
    if human_readable {
        let size = if total_size < 1024 {
            format!("{} B", total_size)
        } else if total_size < 1024 * 1024 {
            format!("{:.2} KB", total_size as f64 / 1024.0)
        } else if total_size < 1024 * 1024 * 1024 {
            format!("{:.2} MB", total_size as f64 / (1024.0 * 1024.0))
        } else {
            format!("{:.2} GB", total_size as f64 / (1024.0 * 1024.0 * 1024.0))
        };
        report!("Total size: {}", size);
    } else {
        report!("Total size: {} bytes", total_size);
    }

    if !total {
        report!("Files: {}", files.len());
    }

    Ok(())
}

/// Compare two files
fn cmd_diff(
    vault_path: PathBuf,
    source: String,
    target: String,
) -> Result<(), Box<dyn std::error::Error>> {
    struct DigestWriter(blake3::Hasher);
    impl Write for DigestWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.update(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let password = resolve_password()?;
    let vault = Vault::open(&vault_path, password.expose_secret())?;
    let mut source_digest = DigestWriter(blake3::Hasher::new());
    let mut target_digest = DigestWriter(blake3::Hasher::new());
    let source_size_bytes = vault.read_to_writer(&source, &mut source_digest)?;
    let target_size_bytes = vault.read_to_writer(&target, &mut target_digest)?;
    let identical = source_size_bytes == target_size_bytes
        && source_digest.0.finalize() == target_digest.0.finalize();
    if reporting::enabled() {
        reporting::data(
            serde_json::json!({"identical":identical,"source_size_bytes":source_size_bytes,"target_size_bytes":target_size_bytes}),
        );
        return Ok(());
    }
    if identical {
        report!("✅ File contents are identical");
    } else {
        report!("❌ File contents differ");
    }
    report!(
        "   Source file: {} (size: {} bytes)",
        source,
        source_size_bytes
    );
    report!(
        "   Target file: {} (size: {} bytes)",
        target,
        target_size_bytes
    );
    Ok(())
}

fn finality_blockers(vault: &Vault) -> cipherfs::core::Result<Vec<serde_json::Value>> {
    let members = vault.members()?;
    Ok(vault
        .finality_blocking_devices()?
        .into_iter()
        .map(|device| {
            let name = members
                .iter()
                .find(|member| member.device == device)
                .map(|member| member.name.as_str())
                .unwrap_or("");
            serde_json::json!({"device": device, "name": name,
            "remedy": "Bring it online, wait for automatic dormancy if eligible, or revoke it."})
        })
        .collect())
}

fn reclamation_plans(vault: &Vault) -> cipherfs::core::Result<Vec<serde_json::Value>> {
    Ok(vault
        .reclamation_status()?
        .iter()
        .map(cipherfs::core::vault::PlanStatus::to_json)
        .collect())
}

/// One status line for a plan, from its JSON status.
pub(crate) fn reclamation_plan_line(plan: &serde_json::Value) -> String {
    let count = |key: &str| plan[key].as_u64().unwrap_or(0);
    let mut line = format!(
        "   Reclamation plan {} for store {}: {} of {} packs deleted, {} bytes",
        plan["plan"].as_str().unwrap_or("").get(..8).unwrap_or(""),
        plan["store"].as_str().unwrap_or(""),
        count("cursor"),
        count("delete_count"),
        count("delete_bytes")
    );
    match (&plan["completion"], plan["phase"].as_str()) {
        (completion, _) if completion.is_object() => line.push_str(&format!(
            "; completed by {}",
            completion["executor"].as_str().unwrap_or("")
        )),
        (_, Some(phase)) => {
            line.push_str(&format!("; {phase}"));
            if let Some(ms) = plan["executable_epoch_ms"].as_u64() {
                line.push_str(&format!(", deletes from {ms} (Unix epoch ms)"));
            }
        }
        _ => line.push_str("; not ready on this device"),
    }
    if let Some(refusal) = plan["last_refused_delete"].as_str() {
        line.push_str(&format!("; last refused delete: {refusal}"));
    }
    line
}

fn pending_reclamation_fences(vault: &Vault) -> cipherfs::core::Result<Vec<serde_json::Value>> {
    Ok(vault
        .pending_reclamation_fences()?
        .into_iter()
        .map(|fence| {
            serde_json::json!({"plan": blake3::Hash::from(fence.plan).to_hex().to_string(),
            "page": fence.page.map(|page| page.to_string())})
        })
        .collect())
}

/// Show vault status
fn cmd_status(vault_path: PathBuf, json: bool) -> Result<(), Box<dyn std::error::Error>> {
    if !json {
        report!("📊 Vault status: {}", vault_path.display());
    }

    // Open the vault
    let password = resolve_password()?;
    let vault = Vault::open(&vault_path, password.expose_secret())?;
    let (expired_return_versions, not_carried_over, displaced_return_versions) =
        vault.return_journal_status()?;

    if json {
        #[cfg_attr(not(feature = "sync"), allow(unused_mut))]
        let mut store_objects = serde_json::Map::new();
        #[cfg(feature = "sync")]
        for config in vault.stores()? {
            let store = cipherfs::sync::open_store_for_vault_with_credential_context(
                &vault,
                &config.location,
                Some(config.id),
                cipherfs::sync::credentials::CredentialContext::environment_default(),
            )?;
            store_objects.insert(
                config.id.to_string(),
                serde_json::to_value(cipherfs::sync::object_statistics::store_objects(
                    store.as_ref(),
                )?)?,
            );
        }
        let files = vault.list_files()?;
        let total_size = files
            .iter()
            .try_fold(0u64, |total, file| total.checked_add(file.size))
            .ok_or("File size statistics overflow")?;
        crate::reporting::data(serde_json::json!({
            "version": cipherfs::core::VERSION,
            "path": vault_path.to_string_lossy(),
            "files_count": files.len(), "size_bytes": total_size,
            "encrypted": true, "unlocked": true,
            "algorithm": "XChaCha20-Poly1305", "hash_algorithm": "Blake3",
            "store_objects": store_objects,
            "finality_halt": vault.finality_halt_reason()?,
            "finality_blockers": finality_blockers(&vault)?,
            "reclamation_plans": reclamation_plans(&vault)?,
            "store_reclaimers": vault.stores()?.into_iter().map(|store| {
                let access = vault.store_reclaimer(&store.id)?.as_ref().map(|setting| setting.access_kind());
                Ok::<_, cipherfs::core::Error>(serde_json::json!({"store": store.id, "access": access}))
            }).collect::<cipherfs::core::Result<Vec<_>>>()?,
            "pending_reclamation_fences": pending_reclamation_fences(&vault)?,
            "reclamation_deletion_executed": false,
            "enrollment_anchor_pending": vault.enrollment_anchor_pending()?.map(|head| blake3::Hash::from(head).to_hex().to_string()),
            "device_dormant": vault.own_dormant()?,
            "expired_during_dormancy": expired_return_versions.iter().map(|(path, version_id)| serde_json::json!({"path": path, "version_id": version_id})).collect::<Vec<_>>(),
            "not_carried_over": not_carried_over.iter().map(|(kind, target)| serde_json::json!({"kind": kind, "target": target})).collect::<Vec<_>>(),
            "return_conflicts": displaced_return_versions.iter().map(|(path, replayed_version_id, other_version_id)| serde_json::json!({"path": path, "replayed_version_id": replayed_version_id, "other_version_id": other_version_id})).collect::<Vec<_>>(),
            "abandoned_source_writes": vault.abandoned_source_writes()?.into_iter()
                .map(|(device, first_sequence)| serde_json::json!({"device": device, "first_sequence": first_sequence}))
                .collect::<Vec<_>>()
        }));
        return Ok(());
    }
    // Get info
    let info = vault.info();

    report!();
    report!("📁 Basic info:");
    report!("   Path: {}", info.path.display());
    report!("   Version: {}", info.version);
    report!(
        "   Status: {}",
        if info.unlocked {
            "✅ Unlocked"
        } else {
            "🔒 Locked"
        }
    );

    report!();
    report!("📦 Features:");
    report!("   ✓ End-to-end encryption (XChaCha20-Poly1305)");
    report!("   ✓ Streaming reads and writes for large files");
    report!("   ✓ Automatic inline, packed or chunked storage");
    report!("   ✓ Smart chunking");
    report!("   ✓ Content-addressed encrypted objects");
    #[cfg(feature = "sync")]
    report!("   ✓ Encrypted object directory sync (authenticated change log)");
    #[cfg(not(feature = "sync"))]
    report!("   - Object directory sync is not enabled in this build");
    report!("   ✓ Per-file versioning");
    report!("   ✓ Soft delete and restore (retention period per configuration)");

    // List files
    let files = vault.list_files()?;
    report!();
    report!("📄 File Statistics:");
    report!("   Total: {}", files.len());

    report!("   Files: {}", files.len());
    for store in vault.stores()? {
        let setting = vault.store_reclaimer(&store.id)?;
        report!(
            "   Store {} reclaimer access: {}",
            store.id,
            setting
                .as_ref()
                .map_or("none", |setting| setting.access_kind())
        );
    }
    if let Some(reason) = vault.finality_halt_reason()? {
        report!("   {reason}");
    }
    for blocker in finality_blockers(&vault)? {
        report!(
            "   Anchor blocked by {} ({}): {}",
            blocker["name"].as_str().unwrap_or(""),
            blocker["device"].as_str().unwrap_or(""),
            blocker["remedy"].as_str().unwrap_or("")
        );
    }
    for plan in reclamation_plans(&vault)? {
        report!("{}", reclamation_plan_line(&plan));
    }
    for fence in pending_reclamation_fences(&vault)? {
        match fence["page"].as_str() {
            Some(page) => report!(
                "   Reclamation plan {} waits for page {}; no version is published until it is held.",
                fence["plan"].as_str().unwrap_or(""),
                page
            ),
            None => report!(
                "   Reclamation plan {} waits for its record; no version is published until it is applied.",
                fence["plan"].as_str().unwrap_or("")
            ),
        }
    }
    for (device, first_sequence) in vault.abandoned_source_writes()? {
        report!(
            "   Writes from sequence {first_sequence} depend on abandoned sources of {device}; publishing is stopped."
        );
    }
    if let Some(head) = vault.enrollment_anchor_pending()? {
        report!(
            "   Receive-only until enrollment anchor {} is admitted.",
            blake3::Hash::from(head)
        );
    }
    if vault.own_dormant()? {
        report!("   This device is dormant; publishing is stopped until member return.");
    }
    for (path, version_id) in expired_return_versions {
        report!("   Expired during dormancy: {path} ({version_id})");
    }
    for (kind, target) in not_carried_over {
        report!("   Not carried over: {kind} {target}");
    }
    for (path, replayed, other) in displaced_return_versions {
        report!("   Return conflict: {path} shows {replayed}; {other} remains available.");
    }
    report!();
    report!("✅ Status check complete");

    Ok(())
}

/// Generate shell completion scripts
fn cmd_completion(shell: &str) -> Result<(), Box<dyn std::error::Error>> {
    use clap_complete::{generate, shells};

    let mut cli = discovery::command();
    let bin_name = cli.get_name().to_string();

    match shell {
        "bash" => {
            generate(shells::Bash, &mut cli, &bin_name, &mut std::io::stdout());
            report!();
            report!("# Installation:");
            report!(
                "# Save the output above to ~/.local/share/bash-completion/completions/cipherfs"
            );
            report!("# Or run:");
            report!("#   cipherfs completion bash > /tmp/cipherfs-completion.bash");
            report!("#   source /tmp/cipherfs-completion.bash");
        }
        "zsh" => {
            generate(shells::Zsh, &mut cli, &bin_name, &mut std::io::stdout());
            report!();
            report!("# Installation:");
            report!("# Save the output above to ~/.zfunc/_cipherfs");
            report!("# Then add to ~/.zshrc:");
            report!("#   fpath=(~/.zfunc $fpath)");
            report!("#   autoload -U compinit && compinit");
        }
        "fish" => {
            generate(shells::Fish, &mut cli, &bin_name, &mut std::io::stdout());
            report!();
            report!("# Installation:");
            report!("# Save the output above to ~/.config/fish/completions/cipherfs.fish");
            report!("# Or run:");
            report!("#   cipherfs completion fish > ~/.config/fish/completions/cipherfs.fish");
        }
        "elvish" => {
            generate(shells::Elvish, &mut cli, &bin_name, &mut std::io::stdout());
            report!();
            report!("# Installation:");
            report!("# Append the output above to ~/.elvish/rc.elv");
        }
        "powershell" | "pwsh" => {
            generate(
                shells::PowerShell,
                &mut cli,
                &bin_name,
                &mut std::io::stdout(),
            );
            report!();
            report!("# Installation:");
            report!("# Save the output above to cipherfs.ps1");
            report!("# Then source it from your PowerShell profile:");
            report!("#   . cipherfs.ps1");
        }
        _ => {
            diagnostic!("Unsupported shell type");
            diagnostic!("Supported types: bash, zsh, fish, elvish, powershell");
            return Err("Unsupported completion shell".into());
        }
    }

    Ok(())
}

/// Change password
fn cmd_change_password(vault_path: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    password_change_intro(&vault_path);
    let old_password = resolve_password()?;
    let new_password = resolve_changed_password(old_password.expose_secret())?;
    report!();
    tracing::info!("Changing password");
    let mut vault = Vault::open(&vault_path, old_password.expose_secret())?;
    vault.change_password(old_password.expose_secret(), new_password.expose_secret())?;
    password_change_complete();
    Ok(())
}

pub(crate) fn password_change_intro(vault_path: &Path) {
    report!("🔐 Change password");
    report!("   Vault: {}", vault_path.display());
    report!();
}

pub(crate) fn resolve_changed_password(
    old_password: &str,
) -> Result<SecretString, Box<dyn std::error::Error>> {
    let new_password = match NEW_PASSWORD_INPUT
        .lock()
        .map_err(|_| "New password input lock failed")?
        .take()
    {
        Some(new) => new,
        _ => {
            let new = prompt_secret("Enter new password: ")?;
            let confirm = prompt_secret("Re-enter new password: ")?;
            if !new.ct_eq(&confirm) {
                return Err("Passwords do not match".into());
            }
            new
        }
    };
    if new_password.is_empty() {
        return Err("New password must not be empty".into());
    }

    if old_password == new_password.expose_secret() {
        return Err("New password must differ from the old password".into());
    }

    Ok(new_password)
}

pub(crate) fn password_change_complete() {
    report!("✅ Password changed");
    report!();
    report!("📝 Important:");
    report!("   - Keep your new password safe");
    report!(
        "   - A forgotten password can only be reset with the recovery key (cipherfs reset-password)"
    );
    report!("   - Back up important data regularly");
}

#[cfg(test)]
mod export_tests {
    use super::*;

    #[test]
    fn find_globs_match_whole_names_literally() {
        let pdf = glob_regex("*.pdf").unwrap();
        assert!(pdf.is_match("report.pdf"));
        assert!(!pdf.is_match("report.pdf.txt"));
        assert!(!pdf.is_match("reportxpdf"));
        let one = glob_regex("file(?).txt").unwrap();
        assert!(one.is_match("file(1).txt"));
        assert!(!one.is_match("file(12).txt"));
    }

    #[test]
    fn command_definitions_are_unambiguous() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }

    #[test]
    fn reclaimer_commands_parse_their_explicit_options() {
        assert!(
            Cli::try_parse_from([
                "cipherfs",
                "store",
                "set-credentials",
                "--id",
                "abc",
                "--vault",
                "/tmp/vault",
                "--role",
                "reclaimer",
                "--credential-source",
                "files",
                "--credential-name",
                "reclaimer"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "cipherfs",
                "store",
                "reclaim",
                "--id",
                "abc",
                "--vault",
                "/tmp/vault",
                "--apply"
            ])
            .is_ok()
        );
    }

    #[test]
    fn read_parses_explicit_peer_and_byte_range_without_transforming_the_path() {
        let cli = Cli::try_parse_from([
            "cipherfs",
            "read",
            "--vault",
            "/tmp/vault",
            "--path",
            "docs/binary",
            "--peer",
            "{}",
            "--offset-bytes",
            "253",
            "--length-bytes",
            "11",
        ])
        .unwrap();
        let Commands::Read {
            path,
            peer,
            offset_bytes,
            length_bytes,
            ..
        } = cli.command
        else {
            panic!("read command parsed as a different action");
        };
        assert_eq!(path, "docs/binary");
        assert_eq!(peer.as_deref(), Some("{}"));
        assert_eq!(offset_bytes, 253);
        assert_eq!(length_bytes, Some(11));
        assert!(
            Cli::try_parse_from([
                "cipherfs",
                "read",
                "--vault",
                "/tmp/vault",
                "--path",
                "docs/binary",
                "--offset-bytes",
                "-1",
            ])
            .is_err()
        );
    }

    #[test]
    fn late_stream_failure_keeps_previous_destination_and_cleans_private_temp() {
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("export.bin");
        fs::write(&destination, b"previous content").unwrap();
        let error = export_to_path(&destination, |file| {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(file.metadata()?.permissions().mode() & 0o777, 0o600);
            }
            file.write_all(b"authenticated prefix")?;
            assert_eq!(fs::read(&destination)?, b"previous content");
            Err(io::Error::other("injected late authentication failure").into())
        })
        .unwrap_err();
        assert!(error.to_string().contains("late authentication failure"));
        assert_eq!(fs::read(&destination).unwrap(), b"previous content");
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn export_rechecks_permissions_before_publishing() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("export.bin");
        fs::write(&destination, b"previous content").unwrap();
        let result = export_to_path(&destination, |file| {
            file.write_all(b"new plaintext")?;
            fs::set_permissions(&destination, fs::Permissions::from_mode(0o400))?;
            Ok(13)
        });
        assert!(result.is_err());
        assert_eq!(fs::read(&destination).unwrap(), b"previous content");
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn failed_export_does_not_create_destination() {
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("export.bin");
        assert!(
            export_to_path(&destination, |file| {
                file.write_all(b"partial plaintext")?;
                Err(io::Error::other("injected writer failure").into())
            })
            .is_err()
        );
        assert!(!destination.exists());
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
    }
}

#[cfg(feature = "webdav")]
fn cmd_sync_webdav(
    vault_path: PathBuf,
    endpoint_url: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let location = cipherfs::sync::WebDavLocation::new(endpoint_url)?;
    let vault = cipherfs::core::Vault::open(&vault_path, resolve_password()?.expose_secret())?;
    let owner = credential_owner::OwnedCredentials::environment_default();
    let input = credential_owner::prompt_webdav()?;
    let id = cipherfs::sync::store_id_for_location(&vault, &location.store_location())?;
    let context = owner.context().with_static_webdav_credentials_override(
        cipherfs::sync::WebDavCredentialRequest::new(id, location.clone()),
        input.credentials()?,
    )?;
    let store = cipherfs::sync::open_store_for_vault_with_credential_context(
        &vault,
        &location.store_location(),
        id,
        context.clone(),
    )?;
    let report = artifact_options::engine(&vault, store.as_ref()).synchronize()?;
    let fetched = fetch_content_from(&vault, store, context)?;
    crate::reporting::data(
        serde_json::json!({"uploaded_segments_count":report.uploaded_segments,"applied_segments_count":report.applied_segments,
        "pending_segments_count":report.pending_segments,"uploaded_size_bytes":report.uploaded_size_bytes,
        "uploaded_packs_count":report.uploaded_packs,"waiting_for_content_segments_count":report.waiting_for_content_segments,
        "staging_at_reserve":report.gc.staging_at_reserve,
        "recovery_proof_deferred":report.recovery_proof_deferred,"fetched_units_count":fetched.fetched_units,"missing_units_count":fetched.missing_units}),
    );
    Ok(())
}

#[cfg(test)]
#[path = "artifact_options_tests.rs"]
mod artifact_options_tests;

#[cfg(test)]
mod reclamation_status_tests {
    use super::reclamation_plan_line;
    use cipherfs::core::vault::{PlanCompletion, PlanStatus, ReclaimPhase};
    use cipherfs::core::{StoreId, index::DeviceId};

    fn status() -> PlanStatus {
        PlanStatus {
            plan: [3; 32],
            store: StoreId([4; 16]),
            delete_count: 9,
            delete_bytes: 4096,
            not_before_epoch_ms: 1_000,
            executable_epoch_ms: Some(2_000),
            cursor: 4,
            phase: Some(ReclaimPhase::Deleting),
            last_refusal: Some("object store I/O failed".into()),
            completion: None,
        }
    }

    #[test]
    fn a_plan_line_names_the_wait_the_cursor_the_refusal_and_the_executor() {
        let mut plan = status();
        let line = reclamation_plan_line(&plan.to_json());
        assert!(line.contains("4 of 9 packs deleted, 4096 bytes"), "{line}");
        assert!(line.contains("deleting, deletes from 2000"), "{line}");
        assert!(
            line.contains("last refused delete: object store I/O failed"),
            "{line}"
        );
        plan.phase = Some(ReclaimPhase::Completed);
        plan.last_refusal = None;
        plan.completion = Some((
            DeviceId([5; 32]),
            PlanCompletion {
                deleted_count: 9,
                deleted_bytes: 4096,
            },
        ));
        let line = reclamation_plan_line(&plan.to_json());
        assert!(line.contains("completed by "), "{line}");
        assert!(!line.contains("refused"), "{line}");
        plan.phase = None;
        plan.completion = None;
        plan.executable_epoch_ms = None;
        assert!(reclamation_plan_line(&plan.to_json()).contains("not ready on this device"));
    }
}
