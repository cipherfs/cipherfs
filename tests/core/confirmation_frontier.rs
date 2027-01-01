use cipherfs::core::Vault;
use std::collections::BTreeMap;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn delivery_confirmation_is_a_fixed_causally_closed_prefix() -> TestResult {
    let directory = tempfile::tempdir()?;
    let vault = Vault::create(directory.path().join("owner"), "test-only")?;
    vault.write_file("first", b"one")?;
    vault.flush_pending_records()?;
    let cut = vault
        .local_frontier()?
        .into_iter()
        .map(|entry| (entry.device, entry.seq))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(vault.confirmed_delivery_frontier(&cut)?, cut);
    vault.write_file("second", b"two")?;
    vault.flush_pending_records()?;
    assert_eq!(vault.confirmed_delivery_frontier(&cut)?, cut);
    assert!(
        vault
            .confirmed_delivery_frontier(&BTreeMap::new())?
            .is_empty()
    );
    Ok(())
}
