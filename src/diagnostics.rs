//! Common diagnostic policy. Never apply display redaction to stored vault data.
use agent_first_data::{Event, Names, Redactor, build_cli_error, json_error, redact_urls_in_text};

const PRIVATE_FIELDS: &[&str] = &[
    "password",
    "old_password",
    "new_password",
    "token",
    "recovery_key",
    "pairing_ticket",
    "ticket",
    "sas",
    "confirmed_sas",
    "secret_access_key",
    "authorization",
    "cookie",
    "set_cookie",
];

/// Also protect third-party and legacy field names.
pub fn redactor() -> Redactor {
    Redactor::new().names(
        Names::new()
            .secret_names(PRIVATE_FIELDS.iter().copied())
            .url_names(["endpoint", "relay", "url"]),
    )
}

/// Arbitrary error display strings can include paths and credentials.
/// Retain structured error codes and context without exposing those strings.
pub fn log_redactor() -> Redactor {
    Redactor::new().names(
        Names::new()
            .secret_names(
                PRIVATE_FIELDS
                    .iter()
                    .copied()
                    .chain(["error", "err", "source_error"]),
            )
            .url_names(["endpoint", "relay", "url"]),
    )
}

/// Strict error event shared by the CLI and HTTP adapters.
pub fn error(code: &str, message: &str, retryable: bool) -> Event {
    let message = redact_urls_in_text(message);
    let message = if message.trim().is_empty() {
        "Operation failed"
    } else {
        &message
    };
    // Only an empty code can fail to build; never panic while reporting.
    json_error(code, message)
        .retryable(retryable)
        .build()
        .unwrap_or_else(|_| build_cli_error(message, None))
}

/// A completed operation whose observed outcome did not satisfy its contract.
/// Only finite, public metadata crosses the authenticated owner boundary.
#[derive(Debug, thiserror::Error)]
pub enum OutcomeError {
    #[error("Plaintext export incomplete: {missing_count} files missing content")]
    ExportIncomplete {
        files_count: u64,
        missing_count: u64,
    },
    #[error("S3 writer credentials allow deletion")]
    WriterCanDelete,
    #[error("S3 reclaimer credentials cannot delete")]
    ReclaimerCannotDelete,
}

impl OutcomeError {
    pub fn event(&self) -> Event {
        let (code, hint) = match self {
            Self::ExportIncomplete { .. } => (
                "export_incomplete",
                "Retrieve missing content before exporting to a new directory.",
            ),
            Self::WriterCanDelete => (
                "writer_can_delete",
                "Configure a writer without delete permission.",
            ),
            Self::ReclaimerCannotDelete => (
                "reclaimer_cannot_delete",
                "Configure a reclaimer with delete permission.",
            ),
        };
        let message = self.to_string();
        let mut builder = json_error(code, &message).hint(hint);
        if let Self::ExportIncomplete {
            files_count,
            missing_count,
        } = self
        {
            builder = builder
                .field("files_count", (*files_count).into())
                .field("missing_count", (*missing_count).into());
        }
        // The fields above are fixed and unreserved; never panic while reporting.
        builder
            .build()
            .unwrap_or_else(|_| build_cli_error(&self.to_string(), Some(hint)))
    }

    /// Reconstruct only the explicitly supported domain outcomes. Arbitrary
    /// fields from a server never flow back into a CLI event.
    pub fn from_event(error: &agent_first_data::DecodedError) -> Option<Self> {
        match error.code.as_str() {
            "export_incomplete" => Some(Self::ExportIncomplete {
                files_count: error.fields.get("files_count")?.as_u64()?,
                missing_count: error.fields.get("missing_count")?.as_u64()?,
            }),
            "writer_can_delete" => Some(Self::WriterCanDelete),
            "reclaimer_cannot_delete" => Some(Self::ReclaimerCannotDelete),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn afdata_diagnostics_redact_nested_secrets_and_urls() {
        let value = redactor().value(&serde_json::json!({"items":[{
            "password":"canary", "token_secret":"canary",
            "endpoint":"https://user:canary@example.org/?key_secret=canary"
        }]}));
        assert!(!value.to_string().contains("canary"));
        let event = error(
            "invalid_path",
            "bad https://name:canary@example.org/path",
            false,
        );
        assert!(!event.as_value().to_string().contains("canary"));
        agent_first_data::validate_protocol_event(event.as_value()).unwrap();
    }
}

#[cfg(test)]
mod outcome_tests {
    use super::*;
    use crate::core::ExportReport;

    #[test]
    fn afdata_outcomes_survive_owner_transport_without_paths() {
        let mut report = ExportReport::default();
        report.ensure_complete().unwrap();
        report.missing_content.push("private/path".to_owned());
        let event = report.ensure_complete().unwrap_err().event();
        agent_first_data::validate_protocol_event(event.as_value()).unwrap();
        assert_eq!(event.as_value()["error"]["missing_count"], 1);
        assert!(!event.as_value().to_string().contains("private/path"));
        let agent_first_data::DecodedEvent::Error(decoded) =
            agent_first_data::decode_protocol_event(&event.as_value().to_string()).unwrap()
        else {
            unreachable!()
        };
        assert_eq!(OutcomeError::from_event(&decoded).unwrap().event(), event);
    }

    #[cfg(feature = "sync")]
    #[test]
    fn afdata_store_roles_require_opposite_delete_permissions() {
        use crate::sync::WriterPermissionReport;
        for delete_denied in [true, false] {
            let report = WriterPermissionReport { delete_denied };
            assert_eq!(report.require_writer().is_ok(), delete_denied);
            assert_eq!(report.require_reclaimer().is_ok(), !delete_denied);
            let error = if delete_denied {
                report.require_reclaimer()
            } else {
                report.require_writer()
            }
            .unwrap_err();
            agent_first_data::validate_protocol_event(error.event().as_value()).unwrap();
        }
    }
}
