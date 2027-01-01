//! The specification is checked against the code, not copied by hand: every
//! constant, label, algorithm ID and table name it quotes is parsed out of the
//! document and compared with the definitions the implementation uses.

use super::*;
use crate::core::storage::metadata_store::Table;
use std::collections::BTreeMap;
use std::path::PathBuf;

type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

#[test]
fn volume_descriptor_is_an_ignored_local_file_in_the_store_layout() {
    let section = section_in(
        SPECIFICATION,
        "### 4.1 Store descriptor (`cipherfs-store.json`)",
    )
    .join("\n");
    assert!(section.contains(crate::core::storage::volume_descriptor::VOLUME_DESCRIPTOR_NAME));
    assert!(section.contains("core store readers ignore it"));
    let local = include_str!("../../../docs/LOCAL-FORMAT.md");
    let volume_line = local
        .lines()
        .find(|line| line.contains("`cipherfs-volume.json`: compact JSON"))
        .expect("missing cipherfs-volume.json line in LOCAL-FORMAT.md");
    for field in [
        "format",
        "version",
        "vault_id",
        "store_id",
        "volume_id",
        "volumes",
        "detached",
        "copies",
        "written_epoch_ms",
    ] {
        assert!(volume_line.contains(field), "{field}");
    }
}

fn repository_file(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}

/// Lines of the section that starts with `heading`, up to the next heading.
fn section_in<'a>(document: &'a str, heading: &str) -> Vec<&'a str> {
    let mut lines = document.lines().skip_while(|line| *line != heading);
    assert!(lines.next().is_some(), "missing section {heading}");
    lines.take_while(|line| !line.starts_with('#')).collect()
}

/// Body rows of the first Markdown table in a section.
fn rows_in(document: &str, heading: &str) -> Vec<Vec<String>> {
    section_in(document, heading)
        .into_iter()
        .filter_map(table_cells)
        .skip(2)
        .collect()
}

fn rows(heading: &str) -> Vec<Vec<String>> {
    rows_in(SPECIFICATION, heading)
}

fn constants() -> BTreeMap<String, String> {
    rows("## 1. Constants, version numbers and magic registry")
        .into_iter()
        .take_while(|cells| cells.len() == 2)
        .map(|cells| (cells[0].clone(), cells[1].clone()))
        .collect()
}

#[test]
fn core_format_keeps_only_irreplaceable_local_rows() {
    let local = include_str!("../../../docs/LOCAL-FORMAT.md");
    let recovery = [Table::Identity, Table::EpochKeys, Table::UnlockWraps];
    assert_eq!(
        rows_in(local, "### 2.1 Recovery-critical tables")
            .into_iter()
            .map(|cells| cells[0].clone())
            .collect::<Vec<_>>(),
        recovery.map(|table| table.definition().name().to_owned())
    );
    assert_eq!(
        described_database_schema(local),
        Some(crate::core::storage::schema::CURRENT_SCHEMA)
    );
    let local_section = section_in(
        local,
        "## 5. Local originals, compact rows and paged values",
    )
    .join("\n");
    for table in [
        Table::Identity,
        Table::EpochKeys,
        Table::Pending,
        Table::Segments,
        Table::Unpublished,
        Table::ReturnJournal,
        Table::UnpublishedVersions,
        Table::UnlockWraps,
        Table::LocalEntries,
        Table::Entries,
        Table::EntrySources,
        Table::Versions,
        Table::BootstrapSources,
        Table::AuthoritySegments,
        Table::SegmentHashes,
        Table::IndexEvents,
        Table::AuthorIndex,
        Table::CheckpointContributions,
        Table::StoreCredentials,
        Table::RecoveryClaims,
        Table::SeenFrontier,
        Table::LocalValuePages,
        Table::AuditOutbox,
        Table::AuditCursor,
        Table::AuditCache,
        Table::Anchors,
        Table::AnchorHead,
        Table::AnchorLocks,
        Table::Fences,
    ] {
        assert!(
            local_section.contains(table.definition().name()),
            "LOCAL-FORMAT.md §5 missing table {}",
            table.definition().name()
        );
    }
    assert!(!local.contains("### 5.1 redb file layout"));
    assert!(
        include_str!("../../../docs/development/architecture.md")
            .contains("redb file format of this database is 3")
    );
}

#[test]
fn core_record_registry_matches_specification_proto_and_reader() -> TestResult {
    use crate::core::index::{CORE_RECORD_KINDS, EXTENSION_RECORD_KINDS};

    fn documented(text: &str) -> std::result::Result<Vec<u32>, Box<dyn std::error::Error>> {
        let mut kinds = Vec::new();
        for cells in text.lines().filter_map(table_cells) {
            let Some(numbers) = cells.first() else {
                continue;
            };
            if numbers.is_empty()
                || !numbers
                    .chars()
                    .all(|c| c.is_ascii_digit() || c == ',' || c == ' ' || c == '.')
            {
                continue;
            }
            for part in numbers.split(',') {
                let part = part.trim();
                if let Some((start, end)) = part.split_once("..") {
                    let s: u32 = start.trim().parse()?;
                    let e: u32 = end.trim().parse()?;
                    kinds.extend(s..=e);
                } else {
                    kinds.push(part.parse()?);
                }
            }
        }
        Ok(kinds)
    }

    let section = SPECIFICATION
        .split_once("## 7. Records and consensus rules\n")
        .ok_or("missing record section")?
        .1
        .split_once("### 7.1")
        .ok_or("missing version section")?
        .0;
    let reader = REFERENCE_DECRYPTOR
        .split_once("CORE_RECORD_KINDS = frozenset((")
        .ok_or("missing reader core registry")?
        .1
        .split_once("))")
        .ok_or("unterminated reader core registry")?
        .0;
    let reader: Vec<u32> = reader
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::parse)
        .collect::<std::result::Result<_, _>>()?;
    assert_eq!(reader, CORE_RECORD_KINDS);

    let proto = include_str!("../../../proto/cipherfs.proto")
        .split_once("message IndexRecordBody {")
        .ok_or("missing proto record body")?
        .1
        .split_once("\n}\n")
        .ok_or("unterminated proto record body")?
        .0;
    let mut variants: Vec<u32> = proto
        .lines()
        .filter(|line| line.trim_end().ends_with(';'))
        .filter_map(|line| line.split_once('=').map(|(_, number)| number))
        .map(|number| number.trim().trim_end_matches(';').parse())
        .collect::<std::result::Result<_, _>>()?;
    let mut registered = CORE_RECORD_KINDS.to_vec();
    registered.extend(EXTENSION_RECORD_KINDS);
    registered.sort_unstable();
    assert!(registered.windows(2).all(|pair| pair[0] < pair[1]));
    variants.sort_unstable();
    assert_eq!(variants, registered);
    assert_eq!(documented(section)?, registered);
    assert_eq!(registered.len(), 26);
    Ok(())
}

#[test]
fn embedded_files_are_the_repository_files_byte_for_byte() -> TestResult {
    assert_eq!(
        SPECIFICATION.as_bytes(),
        std::fs::read(repository_file("docs/FORMAT.md"))?
    );
    assert_eq!(
        REFERENCE_DECRYPTOR.as_bytes(),
        std::fs::read(repository_file("tools/recover.py"))?
    );
    let mut expected: Vec<String> = std::fs::read_dir(repository_file("tests/core/vectors"))?
        .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
        .collect::<std::io::Result<_>>()?;
    expected.push("manifest.json".into());
    expected.sort();
    let mut embedded: Vec<String> = VECTORS.iter().map(|(name, _)| (*name).into()).collect();
    embedded.sort();
    assert_eq!(embedded, expected);
    for (name, bytes) in VECTORS {
        let path = if *name == "manifest.json" {
            "tests/core/format-vectors/manifest.json".to_owned()
        } else {
            format!("tests/core/vectors/{name}")
        };
        assert_eq!(*bytes, std::fs::read(repository_file(&path))?, "{name}");
    }
    Ok(())
}

#[test]
fn new_vaults_carry_the_description_unless_switched_off() -> TestResult {
    let directory = tempfile::tempdir()?;
    let described = directory.path().join("described");
    crate::core::Vault::create(&described, "pw")?;
    assert_eq!(
        std::fs::read(described.join(SPECIFICATION_FILE))?,
        std::fs::read(repository_file("docs/FORMAT.md"))?
    );
    assert_eq!(
        std::fs::read(described.join(DECRYPTOR_FILE))?,
        REFERENCE_DECRYPTOR.as_bytes()
    );
    assert_eq!(
        std::fs::read(described.join(STREAM_DECRYPTOR_FILE))?,
        std::fs::read(repository_file("tools/recover_stream.py"))?
    );
    #[cfg(unix)]
    for file in [DECRYPTOR_FILE, STREAM_DECRYPTOR_FILE] {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(described.join(file))?
            .permissions()
            .mode();
        assert_eq!(mode & 0o111, 0o111, "{file}");
    }
    let mut names: Vec<String> = std::fs::read_dir(described.join(VECTORS_DIRECTORY))?
        .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
        .collect::<std::io::Result<_>>()?;
    names.sort();
    assert_eq!(names.len(), VECTORS.len());
    for (name, bytes) in VECTORS {
        assert_eq!(
            std::fs::read(described.join(VECTORS_DIRECTORY).join(name))?,
            *bytes
        );
    }
    assert!(
        !std::fs::read_dir(&described)?
            .any(|entry| entry.is_ok_and(|e| e.file_name().to_string_lossy().ends_with(".tmp")))
    );
    assert_eq!(
        std::fs::read_to_string(described.join("local_metadata.proto"))?,
        LOCAL_PROTO
    );
    for (name, source) in SHARED_SCHEMAS {
        assert_eq!(std::fs::read(described.join(name))?, source.as_bytes());
    }

    let plain = directory.path().join("plain");
    let options = crate::core::VaultCreateOptions {
        recovery_key: true,
        description: DescriptionOptions {
            write_description: false,
        },
    };
    crate::core::Vault::create_with_options(&plain, "pw", options)?;
    crate::core::Vault::open(&plain, "pw")?;
    for name in [
        SPECIFICATION_FILE,
        VECTORS_DIRECTORY,
        DECRYPTOR_FILE,
        STREAM_DECRYPTOR_FILE,
        "cipherfs.proto",
        "pairing.proto",
        LOCAL_PROTO_FILE,
    ] {
        assert!(!plain.join(name).exists(), "{name}");
    }
    Ok(())
}

#[test]
fn quoted_constants_match_the_code() {
    use crate::core::index::{self as records, segment};
    let chunking = crate::core::ChunkingConfig::default();
    let id_text: String = (0u8..32)
        .map(|digit| crate::core::crypto::encode_id_text(&[digit << 3]))
        .map(|text| text.chars().next().unwrap_or_default())
        .collect();
    assert_eq!(id_text.as_bytes(), crate::core::ID_TEXT_ALPHABET);
    let actual = constants();
    for (name, value) in [
        (
            "Wire format",
            crate::core::wire::LOCAL_MAX_FORMAT.to_string(),
        ),
        (
            "Store descriptor version",
            super::store_descriptor::STORE_DESCRIPTOR_VERSION.to_string(),
        ),
        (
            "Segment magic",
            segment::SEGMENT_MAGIC.escape_ascii().to_string(),
        ),
        (
            "Segment header bytes",
            segment::SEGMENT_HEADER_BYTES.to_string(),
        ),
        (
            "Container magic",
            crate::core::index::container::CONTAINER_MAGIC
                .escape_ascii()
                .to_string(),
        ),
        (
            "Container header bytes",
            crate::core::index::container::CONTAINER_HEADER_BYTES.to_string(),
        ),
        (
            "Checkpoint manifest magic",
            crate::core::index::checkpoint_manifest::MANIFEST_MAGIC
                .escape_ascii()
                .to_string(),
        ),
        (
            "Unified page magic",
            crate::core::format::page_frame::PAGE_MAGIC
                .escape_ascii()
                .to_string(),
        ),
        (
            "Page header bytes (version 1)",
            crate::core::format::page_frame::HEADER_BYTES.to_string(),
        ),
        (
            "Recovery object magic",
            crate::core::format::signed_header::RECOVERY_MAGIC
                .escape_ascii()
                .to_string(),
        ),
        (
            "Stop notice magic",
            crate::core::format::signed_header::STOP_NOTICE_MAGIC
                .escape_ascii()
                .to_string(),
        ),
        (
            "Maximum segment bytes",
            segment::MAX_SEGMENT_BYTES.to_string(),
        ),
        (
            "Maximum segment container bytes",
            crate::core::index::container::CONTAINER_MAX_BYTES.to_string(),
        ),
        (
            "Maximum segments per container",
            crate::core::index::container::CONTAINER_MAX_SEGMENTS_COUNT.to_string(),
        ),
        (
            "Maximum checkpoint manifest bytes",
            crate::core::index::checkpoint_manifest::MANIFEST_MAX_BYTES.to_string(),
        ),
        (
            "Maximum page bytes",
            crate::core::format::page_frame::PAGE_MAX_BYTES.to_string(),
        ),
        (
            "Maximum descriptor bytes",
            super::store_descriptor::MAX_STORE_DESCRIPTOR_BYTES.to_string(),
        ),
        (
            "Maximum object name bytes",
            crate::core::index::MAX_OBJECT_NAME_BYTES.to_string(),
        ),
        (
            "Maximum unit plaintext bytes",
            records::MAX_UNIT_PLAINTEXT_BYTES.to_string(),
        ),
        ("Maximum path bytes", records::MAX_PATH_BYTES.to_string()),
        (
            "Maximum path component bytes",
            records::MAX_PATH_COMPONENT_BYTES.to_string(),
        ),
        (
            "Directory-store path budget characters",
            crate::core::index::DIRECTORY_STORE_PATH_BUDGET_CHARS.to_string(),
        ),
        (
            "Lifetime vault authors maximum",
            crate::core::index::MAX_VAULT_AUTHORS.to_string(),
        ),
        ("ID text alphabet", id_text),
        (
            "Recovery key alphabet",
            String::from_utf8_lossy(crate::core::crypto::recovery_key::ALPHABET).into_owned(),
        ),
    ] {
        assert_eq!(
            actual.get(name).map(String::as_str),
            Some(value.as_str()),
            "{name}"
        );
    }
    let fastcdc = actual
        .get("FastCDC default minimum / average / maximum bytes")
        .expect("missing FastCDC constant");
    assert!(fastcdc.contains(&chunking.min_size.to_string()));
    assert!(fastcdc.contains(&chunking.avg_size.to_string()));
    assert!(fastcdc.contains(&chunking.max_size.to_string()));
    assert_eq!(
        described_version(SPECIFICATION),
        Some((
            crate::core::wire::LOCAL_MAX_FORMAT,
            crate::core::storage::schema::CURRENT_SCHEMA
        ))
    );
}

#[test]
fn quoted_algorithm_registry_matches_the_code() {
    let documented: Vec<(String, String, String)> = rows("### 3.1 Registry")
        .into_iter()
        .filter(|cells| cells[0] != "signer-id-type")
        .map(|cells| (cells[0].clone(), cells[2].clone(), cells[3].clone()))
        .collect();
    let mut registry: Vec<(String, String, String)> = crate::core::algorithm_registry()
        .iter()
        .filter(|info| info.family.text_id() != "kdf")
        .map(|info| {
            (
                info.family.text_id().to_owned(),
                info.id.to_string(),
                info.text_id.to_owned(),
            )
        })
        .collect();
    let mut sorted = documented.clone();
    sorted.sort();
    registry.sort();
    assert_eq!(sorted, registry);
}

#[test]
fn quoted_labels_match_the_code_and_the_reference_decryptor() {
    let local = include_str!("../../../docs/LOCAL-FORMAT.md");
    let mut documented: Vec<String> = rows("### 3.2 BLAKE3 modes, framing rules and shared labels")
        .into_iter()
        .chain(rows_in(local, "### 3.1 Local labels"))
        .chain(rows_in(local, "### 3.2 Persistent settings keys"))
        .map(|cells| cells[0].clone())
        .filter(|label| label != "schema" && label != "access-audit-policy/v1")
        .collect();
    let mut format_labels: Vec<String> = labels::ALL
        .iter()
        .filter(|label| !label.contains("audit") && !label.contains("access-audit"))
        .map(|label| (*label).to_owned())
        .collect();
    documented.sort();
    format_labels.sort();
    assert_eq!(documented, format_labels);
    assert_eq!(
        labels::ALL
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        labels::ALL.len()
    );
    assert!(
        labels::ALL
            .iter()
            .filter(|label| label.starts_with("cipherfs"))
            .all(|label| label.starts_with("cipherfs ") && label.ends_with(" v1"))
    );
    let audit_specification = include_str!("../../../docs/development/access-audit-format.md");
    for label in labels::ALL.iter().filter(|label| label.contains("audit")) {
        assert!(
            audit_specification.contains(*label),
            "missing audit label {label}"
        );
    }
    let mut used = 0;
    for line in REFERENCE_DECRYPTOR.lines() {
        let Some((name, value)) = line.split_once(" = ") else {
            continue;
        };
        if !name.chars().all(|c| c.is_ascii_uppercase() || c == '_') {
            continue;
        }
        let value = value.trim_start_matches('b');
        if let Some(text) = value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
            if text.starts_with("cipherfs") || text == "subtree" {
                assert!(labels::ALL.contains(&text), "{name} = {text}");
                used += 1;
            }
        }
    }
    assert!(used >= 15);
}

#[test]
fn no_label_literal_bypasses_the_label_constants() -> TestResult {
    const OUTSIDE_FORMAT: [&str; 2] = [
        "cipherfs fixed recovery key 0001",
        "cipherfs local pack catalogue v1",
    ];
    fn visit(directory: &Path, found: &mut Vec<(PathBuf, String)>) -> std::io::Result<()> {
        for entry in std::fs::read_dir(directory)? {
            let path = entry?.path();
            if path.is_dir() {
                visit(&path, found)?;
            } else if path.extension().is_some_and(|e| e == "rs")
                && !path.ends_with("format.rs")
                && !path.to_string_lossy().contains("_generated.rs")
            {
                let text = std::fs::read_to_string(&path)?;
                for literal in text.split('"').skip(1).step_by(2) {
                    let is_label = literal.starts_with("cipherfs ")
                        || literal.starts_with("cipherfs-file")
                        || literal == "subtree";
                    if is_label && literal.chars().last().is_some_and(|c| c.is_ascii_digit()) {
                        found.push((path.clone(), literal.to_owned()));
                    }
                }
            }
        }
        Ok(())
    }
    let mut found = Vec::new();
    visit(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src/core"),
        &mut found,
    )?;
    for (path, literal) in found {
        assert!(
            labels::ALL.contains(&literal.as_str()) || OUTSIDE_FORMAT.contains(&literal.as_str()),
            "{} uses an unlisted label {literal:?}",
            path.display()
        );
    }
    Ok(())
}

#[test]
fn implementation_database_tables_match_the_code() -> TestResult {
    let database = std::fs::read_to_string(repository_file("docs/development/database.md"))?;
    let documented: Vec<String> = rows_in(&database, "### Metadata tables")
        .into_iter()
        .map(|cells| cells[0].clone())
        .collect();
    let mut expected = Table::ALL
        .into_iter()
        .map(|table| table.name().to_owned())
        .collect::<Vec<_>>();
    let pending = expected
        .iter()
        .position(|name| name == Table::Pending.name())
        .ok_or("missing pending table")?;
    assert!(!Table::ALL.contains(&Table::ReturnJournal));
    expected.insert(pending + 1, Table::ReturnJournal.name().to_owned());
    let manifest = expected
        .iter()
        .position(|name| name == Table::ManifestPages.name())
        .ok_or("missing manifest table")?;
    assert!(!Table::ALL.contains(&Table::CarriedPages));
    expected.insert(manifest + 1, Table::CarriedPages.name().to_owned());
    for table in [
        Table::ReclamationPlans,
        Table::ReclamationCompletions,
        Table::AnchorPlans,
        Table::ReclaimTasks,
    ] {
        assert!(!Table::ALL.contains(&table));
        expected.push(table.name().to_owned());
    }
    assert_eq!(documented, expected);
    assert_eq!(crate::core::storage::schema::CURRENT_SCHEMA, 1);
    assert_eq!(
        [
            Table::UnlockWraps.name(),
            Table::StoreCredentials.name(),
            Table::LocalEntries.name(),
            Table::LocalPaths.name(),
            Table::LocalChildren.name()
        ],
        [
            "unlock_sources",
            "store_credentials",
            "local_entries",
            "local_paths",
            "local_children"
        ]
    );
    let documented: Vec<String> = rows_in(&database, "### Content tables")
        .into_iter()
        .map(|cells| cells[0].clone())
        .collect();
    let cas = [
        crate::core::storage::cas::REF_COUNTS_TABLE.name(),
        crate::core::storage::cas::PROTECT_COUNTS_TABLE.name(),
        crate::core::storage::cas::RETIRED_UNITS_TABLE.name(),
        crate::core::storage::cas::CACHE_DISCARD_TABLE.name(),
        crate::core::storage::reference_repair::COUNTS_TABLE.name(),
        crate::core::storage::reference_repair::PROTECTION_TABLE.name(),
    ];
    assert_eq!(documented, cas.map(str::to_owned).to_vec());
    Ok(())
}

#[test]
fn standalone_schemas_match_production_sources_without_inline_appendices() -> TestResult {
    assert!(!SPECIFICATION.contains("## Appendix A:"));
    assert!(!SPECIFICATION.contains("## Appendix B:"));
    assert!(!SPECIFICATION.contains("```proto"));
    let directory = tempfile::tempdir()?;
    write_shared_description(directory.path())?;
    assert_eq!(
        std::fs::read(directory.path().join("cipherfs.proto"))?,
        include_bytes!("../../../proto/cipherfs.proto")
    );
    assert_eq!(
        std::fs::read(directory.path().join("development/format-limits.md"))?,
        include_bytes!("../../../docs/development/format-limits.md")
    );
    for internal in ["pairing.proto", "audit.proto", "internal_finality.proto"] {
        assert!(!directory.path().join(internal).exists(), "{internal}");
    }
    assert!(!directory.path().join("local_metadata.proto").exists());
    assert!(!directory.path().join("LOCAL-FORMAT.md").exists());
    write_description(directory.path())?;
    assert_eq!(
        std::fs::read(directory.path().join("LOCAL-FORMAT.md"))?,
        include_bytes!("../../../docs/LOCAL-FORMAT.md")
    );
    assert_eq!(
        std::fs::read(directory.path().join("local_metadata.proto"))?,
        include_bytes!("../../../proto/local_metadata.proto")
    );
    Ok(())
}

#[test]
fn refresh_description_replaces_stale_files_without_changing_store_roots() -> TestResult {
    let directory = tempfile::tempdir()?;
    let vault = directory.path().join("vault");
    let store = directory.path().join("store");
    std::fs::create_dir(&vault)?;
    std::fs::create_dir(&store)?;
    assert!(refresh_vault_description(&vault).is_err());
    assert!(refresh_store_description(&store).is_err());
    assert!(!vault.join("FORMAT.md").exists());
    assert!(!store.join("FORMAT.md").exists());

    let metadata = vault.join("metadata.redb");
    let descriptor = store.join(STORE_DESCRIPTOR_NAME);
    let description =
        StoreDescriptor::new(crate::core::index::VaultId([7; 16]), Default::default()).to_bytes();
    std::fs::write(&metadata, b"fixture database")?;
    std::fs::write(&descriptor, &description)?;
    std::fs::write(vault.join("LOCAL-FORMAT.md"), b"old local specification")?;
    std::fs::write(store.join("FORMAT.md"), b"old shared specification")?;
    refresh_vault_description(&vault)?;
    refresh_store_description(&store)?;
    assert_eq!(std::fs::read(&metadata)?, b"fixture database");
    assert_eq!(std::fs::read(&descriptor)?, description);
    assert_eq!(
        std::fs::read_to_string(store.join("FORMAT.md"))?,
        SPECIFICATION
    );
    assert_eq!(
        std::fs::read(vault.join("LOCAL-FORMAT.md"))?,
        include_bytes!("../../../docs/LOCAL-FORMAT.md")
    );
    assert!(!store.join("LOCAL-FORMAT.md").exists());
    Ok(())
}

#[test]
fn decryptor_names_the_current_database_schema() {
    let current = crate::core::storage::schema::CURRENT_SCHEMA;
    let decryptor = REFERENCE_DECRYPTOR
        .lines()
        .find_map(|line| line.strip_prefix("DATABASE_SCHEMA = "))
        .and_then(|number| number.trim().parse::<u32>().ok());
    assert_eq!(decryptor, Some(current));
}

#[test]
fn record_tables_name_messages_declared_in_the_schema() -> TestResult {
    let section = SPECIFICATION
        .split_once("## 7. Records and consensus rules\n")
        .ok_or("missing records section")?
        .1
        .split_once("### 7.1")
        .ok_or("missing versions section")?
        .0;
    let schema = include_str!("../../../proto/cipherfs.proto");
    let mut count = 0;
    for line in section.lines().filter(|line| line.starts_with('|')) {
        let column = line.split('|').nth(2).ok_or("missing message column")?;
        for name in column.split('`').skip(1).step_by(2) {
            assert!(schema.contains(&format!("message {name} {{")), "{name}");
            count += 1;
        }
    }
    assert!(count > 0, "record tables contain no message names");
    Ok(())
}

#[test]
fn specification_uses_no_retired_identifier() {
    for retired in [
        "commit_time_ms",
        "`Revoke`",
        "CancelRetirement",
        "prev_key_under_new",
        "`recovery_verify_pk`",
        "`recovery_pk`",
        "accepted_through_seq,",
    ] {
        assert!(
            !SPECIFICATION.contains(retired),
            "retired identifier: {retired}"
        );
    }
}

/// Every relative Markdown link in every `.md` file exported inside both Vault
/// and Store self-description bundles MUST resolve to a real file inside that
/// exported bundle (no 404 out-of-bundle links).
#[test]
fn exported_description_bundles_have_zero_dead_markdown_links() -> TestResult {
    fn collect_markdown_files(root: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
        for entry in std::fs::read_dir(root)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                collect_markdown_files(&path, out)?;
            } else if path.extension().and_then(|ext| ext.to_str()) == Some("md") {
                out.push(path);
            }
        }
        Ok(())
    }

    fn extract_relative_links(markdown: &str) -> Vec<String> {
        let mut links = Vec::new();
        let mut in_fence = false;
        for line in markdown.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("```") {
                in_fence = !in_fence;
                continue;
            }
            if in_fence {
                continue;
            }
            let bytes = line.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'[' {
                    if let Some(close_bracket) = line[i + 1..].find("](") {
                        let target_start = i + 1 + close_bracket + 2;
                        if let Some(close_paren) = line[target_start..].find(')') {
                            let raw = line[target_start..target_start + close_paren].trim();
                            let target = raw
                                .split_whitespace()
                                .next()
                                .unwrap_or("")
                                .trim_matches(|c| c == '<' || c == '>');
                            if !target.is_empty()
                                && !target.starts_with('#')
                                && !target.starts_with("http://")
                                && !target.starts_with("https://")
                                && !target.starts_with("mailto:")
                            {
                                let path_part = target.split('#').next().unwrap_or("");
                                if !path_part.is_empty() {
                                    links.push(path_part.to_owned());
                                }
                            }
                            i = target_start + close_paren + 1;
                            continue;
                        }
                    }
                }
                i += 1;
            }
        }
        links
    }

    let temp = tempfile::tempdir()?;
    let vault = temp.path().join("vault");
    let store = temp.path().join("store");
    std::fs::create_dir(&vault)?;
    std::fs::create_dir(&store)?;
    std::fs::write(vault.join("metadata.redb"), b"fixture")?;
    std::fs::write(
        store.join(STORE_DESCRIPTOR_NAME),
        StoreDescriptor::new(crate::core::index::VaultId([9; 16]), Default::default()).to_bytes(),
    )?;
    refresh_vault_description(&vault)?;
    refresh_store_description(&store)?;

    for (label, bundle_root) in [("vault", &vault), ("store", &store)] {
        let canonical_root = std::fs::canonicalize(bundle_root)?;
        let mut md_files = Vec::new();
        collect_markdown_files(bundle_root, &mut md_files)?;
        assert!(!md_files.is_empty(), "{label} bundle exported no .md files");
        for md in md_files {
            let content = std::fs::read_to_string(&md)?;
            let parent = md.parent().ok_or("markdown file has no parent")?;
            for rel in extract_relative_links(&content) {
                let resolved = parent.join(&rel);
                assert!(
                    resolved.exists(),
                    "{label} bundle dead link in {}: {rel} -> {} does not exist",
                    md.strip_prefix(bundle_root)?.display(),
                    resolved.display()
                );
                let canonical_target = std::fs::canonicalize(&resolved)?;
                assert!(
                    canonical_target.starts_with(&canonical_root),
                    "{label} bundle link escapes bundle root in {}: {rel}",
                    md.strip_prefix(bundle_root)?.display()
                );
            }
        }
    }
    Ok(())
}
