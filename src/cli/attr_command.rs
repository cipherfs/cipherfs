//! Open attributes of files and directories: `attr get|set|remove|list`.

use cipherfs::core::{Attribute, Vault};
use clap::Subcommand;
use std::io::Write;
use std::path::PathBuf;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Open key-value attributes of a file or directory
///
/// Keys contain a dot, like `org.example.tag`. The `cipherfs` namespace is
/// derived from content (image size, embedded preview) and cannot be changed.
/// Each change publishes a new version of the entry and leaves its content alone.
#[derive(Subcommand)]
pub enum AttrAction {
    /// Print one attribute's value as raw bytes
    Get {
        #[arg(long)]
        vault: PathBuf,
        /// File or directory path
        #[arg(short, long)]
        path: String,
        #[arg(short, long)]
        key: String,
    },
    /// Set an attribute
    Set {
        #[arg(long)]
        vault: PathBuf,
        /// File or directory path
        #[arg(short, long)]
        path: String,
        #[arg(short, long)]
        key: String,
        /// Value as UTF-8 text
        #[arg(
            long,
            conflicts_with = "value_hex",
            required_unless_present = "value_hex"
        )]
        value: Option<String>,
        /// Value as hexadecimal bytes
        #[arg(long)]
        value_hex: Option<String>,
    },
    /// Remove an attribute
    Remove {
        #[arg(long)]
        vault: PathBuf,
        /// File or directory path
        #[arg(short, long)]
        path: String,
        #[arg(short, long)]
        key: String,
    },
    /// List the attributes of an entry
    List {
        #[arg(long)]
        vault: PathBuf,
        /// File or directory path
        #[arg(short, long)]
        path: String,
    },
}

impl AttrAction {
    pub fn vault(&self) -> &std::path::Path {
        match self {
            Self::Get { vault, .. }
            | Self::Set { vault, .. }
            | Self::Remove { vault, .. }
            | Self::List { vault, .. } => vault,
        }
    }
}

/// An attribute value as text when it is printable UTF-8, else `0x` and hex.
pub fn display_value(value: &[u8]) -> String {
    match std::str::from_utf8(value) {
        Ok(text) if text.chars().all(|c| !c.is_control()) => text.to_owned(),
        _ => format!("0x{}", hex_string(value)),
    }
}

fn hex_string(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The bytes of a `--value` or `--value-hex` argument.
pub fn value_bytes(value: &Option<String>, value_hex: &Option<String>) -> Result<Vec<u8>> {
    if let Some(text) = value {
        return Ok(text.clone().into_bytes());
    }
    let text = value_hex.as_deref().ok_or("A value is required")?;
    if text.len() % 2 != 0 || !text.is_ascii() {
        return Err("The hexadecimal value must have an even number of hex digits".into());
    }
    (0..text.len() / 2)
        .map(|index| {
            u8::from_str_radix(&text[2 * index..2 * index + 2], 16)
                .map_err(|_| "The hexadecimal value has a non-hex digit".into())
        })
        .collect()
}

pub fn print_list(attributes: &[Attribute]) {
    if crate::reporting::enabled() {
        let values = attributes
            .iter()
            .map(|a| {
                (
                    a.key.clone(),
                    serde_json::Value::String(display_value(&a.value)),
                )
            })
            .collect();
        crate::reporting::data(serde_json::Value::Object(values));
        return;
    }
    for attribute in attributes {
        report!("{}={}", attribute.key, display_value(&attribute.value));
    }
}

/// Print one value as raw bytes; a missing key is an error.
pub fn print_value(path: &str, key: &str, value: Option<&[u8]>) -> Result<()> {
    let value = value.ok_or_else(|| format!("No attribute {key} on {path}"))?;
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(value)?;
    stdout.flush()?;
    Ok(())
}

pub fn print_set(path: &str, key: &str) {
    report!("✅ Set {key} on {}", path.trim_matches('/'));
}

pub fn print_remove(path: &str, key: &str, removed: bool) -> Result<()> {
    if !removed {
        return Err(format!("No attribute {key} on {path}").into());
    }
    report!("✅ Removed {key} from {}", path.trim_matches('/'));
    Ok(())
}

pub fn attr(action: AttrAction) -> Result<()> {
    let vault = Vault::open(action.vault(), crate::resolve_password()?.expose_secret())?;
    match action {
        AttrAction::Get { path, key, .. } => {
            print_value(&path, &key, vault.attribute(&path, &key)?.as_deref())?;
        }
        AttrAction::Set {
            path,
            key,
            value,
            value_hex,
            ..
        } => {
            vault.set_attribute(&path, &key, &value_bytes(&value, &value_hex)?)?;
            print_set(&path, &key);
        }
        AttrAction::Remove { path, key, .. } => {
            print_remove(&path, &key, vault.remove_attribute(&path, &key)?)?;
        }
        AttrAction::List { path, .. } => print_list(&vault.attributes(&path)?),
    }
    Ok(())
}
