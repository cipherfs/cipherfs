//! Binary object identifiers are transported as canonical standard base64.

use base64::{Engine, engine::general_purpose::STANDARD};
use cipherfs::core::{ObjectInfo, Vault, WriteReceipt};
use clap::Subcommand;
use serde_json::{Value, json};
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// One validated raw key; never interpreted as a vault path.
#[derive(Clone)]
pub struct ObjectKey(Vec<u8>);

fn parse_key(value: &str) -> std::result::Result<ObjectKey, String> {
    if value.is_empty() || value.len() > cipherfs::core::index::MAX_OBJECT_KEY_BYTES.div_ceil(3) * 4
    {
        return Err("expected a canonical standard-base64 key containing 1–1024 bytes".into());
    }
    let bytes = STANDARD
        .decode(value)
        .map_err(|_| "expected canonical standard base64")?;
    if bytes.is_empty()
        || bytes.len() > cipherfs::core::index::MAX_OBJECT_KEY_BYTES
        || STANDARD.encode(&bytes) != value
    {
        return Err("expected a canonical standard-base64 key containing 1–1024 bytes".into());
    }
    Ok(ObjectKey(bytes))
}

/// Raw-key object operations using a directly opened local vault.
#[derive(Subcommand)]
pub enum ObjectAction {
    /// Write one object from a regular file, or from stdin with --source -
    Put {
        #[arg(long)]
        vault: PathBuf,
        /// Canonical standard base64 of the exact 1–1024 byte key
        #[arg(long, value_parser = parse_key)]
        key_base64: ObjectKey,
        /// Plaintext source; the default is stdin, larger bodies stream into units
        #[arg(long, default_value = "-")]
        source: PathBuf,
    },
    /// Write the selected object's authenticated bytes to stdout
    Get {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long, value_parser = parse_key)]
        key_base64: ObjectKey,
    },
    /// Print selected metadata and concurrent heads as JSON
    Head {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long, value_parser = parse_key)]
        key_base64: ObjectKey,
    },
    /// Delete every observed head; a later PUT keeps the same identity
    Delete {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long, value_parser = parse_key)]
        key_base64: ObjectKey,
    },
    /// Print all live objects as a JSON array, ordered by FileId
    List {
        #[arg(long)]
        vault: PathBuf,
    },
}

impl ObjectAction {
    pub fn vault(&self) -> &Path {
        match self {
            Self::Put { vault, .. }
            | Self::Get { vault, .. }
            | Self::Head { vault, .. }
            | Self::Delete { vault, .. }
            | Self::List { vault } => vault,
        }
    }
}

fn receipt(value: WriteReceipt) -> Value {
    json!({"file_id":value.file.to_string(), "version_id":value.version.to_string(), "local_only":value.local_only})
}

fn metadata(value: ObjectInfo) -> Value {
    json!({"key_base64":STANDARD.encode(&value.key), "file_id":value.file.to_string(),
        "version_id":value.version.to_string(), "size_bytes":value.size_bytes,
        "content_type":value.content_type, "mtime_epoch_ns":value.mtime_ns.to_string(),
        "head_version_ids":value.heads.into_iter().map(|id| id.to_string()).collect::<Vec<_>>()})
}

pub async fn execute(action: ObjectAction) -> Result<()> {
    let password = crate::resolve_password()?;
    if let ObjectAction::Get { vault, key_base64 } = action {
        let runtime =
            crate::content_runtime::ContentRuntime::open(&vault, password.expose_secret(), None)
                .await?;
        let vault = runtime.vault();
        let read = crate::spawn_audit_worker(move || -> cipherfs::core::Result<()> {
            let mut output = io::stdout().lock();
            vault.get_object_to_writer(&key_base64.0, &mut output)?;
            output.flush()?;
            Ok(())
        })
        .await;
        let shutdown = runtime.shutdown().await;
        read??;
        shutdown?;
        return Ok(());
    }
    let vault = Vault::open(action.vault(), password.expose_secret())?;
    let result: Result<Value> = (|| {
        Ok(match action {
            ObjectAction::Put {
                key_base64, source, ..
            } => {
                let written = if source == Path::new("-") {
                    vault.put_object_from_reader(&key_base64.0, io::stdin().lock())?
                } else {
                    let input = crate::open_regular_input(&source)?;
                    let size_hint_bytes = Some(input.metadata()?.len());
                    vault.put_object_from_reader_with_size_hint(
                        &key_base64.0,
                        input,
                        size_hint_bytes,
                    )?
                };
                receipt(written)
            }
            ObjectAction::Head { key_base64, .. } => metadata(vault.head_object(&key_base64.0)?),
            ObjectAction::Delete { key_base64, .. } => receipt(vault.delete_object(&key_base64.0)?),
            ObjectAction::List { .. } => {
                Value::Array(vault.list_objects()?.into_iter().map(metadata).collect())
            }
            ObjectAction::Get { .. } => return Err("Object read dispatch mismatch".into()),
        })
    })();
    let closed = vault.close();
    let result = result?;
    closed?;
    crate::reporting::data(result);
    Ok(())
}
