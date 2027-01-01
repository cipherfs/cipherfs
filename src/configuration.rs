//! One bounded document boundary for user-supplied configuration.
use agent_first_data::document::{DocumentFile, Format, OpenOptions};
use serde::de::DeserializeOwned;
use std::path::Path;

const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// Parse a regular file through AFDATA. Keep raw document errors (including
/// unknown keys and invalid values) out of diagnostics. Validate domain rules
/// on the decoded type, independently of the input format.
pub fn read<T: DeserializeOwned>(path: &Path, kind: &'static str) -> anyhow::Result<T> {
    let format = match Format::detect(path) {
        Some(Format::Toml) => Format::Toml,
        Some(Format::Yaml) => Format::Yaml,
        _ => Format::Json,
    };
    DocumentFile::open(
        path,
        OpenOptions::default()
            .format(format)
            .max_bytes(MAX_CONFIG_BYTES),
    )
    .and_then(|file| file.decode())
    .map_err(|_| anyhow::anyhow!("Invalid {kind} configuration"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize, Debug)]
    #[serde(deny_unknown_fields)]
    struct Config {
        limit_bytes: u64,
    }

    #[test]
    fn afdata_documents_have_one_typed_and_bounded_contract() {
        let root = tempfile::tempdir().unwrap();
        for (name, input) in [
            ("config", r#"{"limit_bytes":123}"#),
            ("config.toml", "limit_bytes = 123"),
            ("config.yaml", "limit_bytes: 123"),
        ] {
            let path = root.path().join(name);
            std::fs::write(&path, input).unwrap();
            assert_eq!(read::<Config>(&path, "test").unwrap().limit_bytes, 123);
        }
        let path = root.path().join("config.json");
        for invalid in [
            r#"{"limit_bytes":1,"limit_bytes":2}"#,
            r#"{"limit_bytes":1,"canary_secret":"canary"}"#,
        ] {
            std::fs::write(&path, invalid).unwrap();
            assert_eq!(
                read::<Config>(&path, "test").unwrap_err().to_string(),
                "Invalid test configuration"
            );
        }
        std::fs::write(
            &path,
            format!(
                r#"{{"limit_bytes":1}}{}"#,
                " ".repeat(MAX_CONFIG_BYTES as usize)
            ),
        )
        .unwrap();
        assert!(read::<Config>(&path, "test").is_err());
        assert!(read::<Config>(root.path(), "test").is_err());
    }
}
