//! Replay exactly the pages read by the independent reader, without its cache.
use super::*;
use std::path::PathBuf;

#[derive(serde::Deserialize)]
struct Case {
    name: String,
    root: String,
    #[serde(default)]
    roots: Vec<String>,
    pages: Vec<String>,
    expected: String,
}

fn read(case: &Case) -> std::result::Result<String, Box<dyn std::error::Error>> {
    let mut source = PageMap::default();
    for page in &case.roots {
        let bytes = hex::decode(page)?;
        let Ok(root) = ManifestPage::decode_root(&bytes) else {
            return Ok("reject".into());
        };
        source.0.insert(root.digest()?, root);
    }
    for page in &case.pages {
        let bytes = hex::decode(page)?;
        let Ok(leaf) = ManifestPage::decode_leaf(&bytes) else {
            return Ok("reject".into());
        };
        source.0.insert(leaf.digest()?, leaf);
    }
    let mut digest = [0; 32];
    hex::decode_to_slice(&case.root, &mut digest)?;
    Ok(match resolve(&ContentRef::Root(digest), &source) {
        Ok(units) => hex::encode(local_units(&units)),
        Err(Error::NotFound(_)) => "pending".into(),
        Err(Error::Corrupted(_)) => "reject".into(),
        Err(other) => return Err(other.into()),
    })
}

#[test]
#[ignore = "generated from the public vectors and the V1 cold store by test-manifest-replay.sh"]
fn manifest_replay_from_both_readers() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let path = PathBuf::from(std::env::var("CIPHERFS_MANIFEST_CASES")?);
    let cases: Vec<Case> = serde_json::from_slice(&std::fs::read(path)?)?;
    for source in ["shared/", "v1/"] {
        assert_eq!(
            cases
                .iter()
                .filter(|case| case.name.starts_with(source) && case.name.contains("/tree/"))
                .count(),
            12
        );
        for change in [
            "original", "truncate", "change", "swap", "repeat", "missing", "minus", "plus",
        ] {
            assert!(cases.iter().any(|case| {
                case.name.starts_with(source) && case.name.ends_with(&format!("/{change}"))
            }));
        }
    }
    for case in cases {
        assert_eq!(read(&case)?, case.expected, "{}", case.name);
    }
    Ok(())
}
