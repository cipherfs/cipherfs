//! Conflict commands operate on the same shared heads as Core.

use super::{TestVault, assert_failure, assert_output_contains, assert_success};
use cipherfs::core::{ImportOutcome, Vault};

fn exchange(a: &Vault, b: &Vault) {
    a.add_content_source(b.cached_ciphertext_source().unwrap())
        .unwrap();
    b.add_content_source(a.cached_ciphertext_source().unwrap())
        .unwrap();
    for _ in 0..8 {
        let mut progress = false;
        for (from, to) in [(a, b), (b, a)] {
            let frontier = to
                .local_frontier()
                .unwrap()
                .into_iter()
                .map(|reference| (reference.device, reference.seq))
                .collect::<Vec<_>>();
            for (_, bytes) in from.export_segments_since(&frontier).unwrap() {
                progress |= to.import_segment(&bytes).unwrap() == ImportOutcome::Imported;
            }
        }
        if !progress {
            return;
        }
    }
}

#[test]
fn conflict_commands_list_heads_stream_a_loser_and_resolve_it() {
    let fixture = TestVault::new().unwrap();
    let other = tempfile::tempdir().unwrap();
    let a = Vault::open(&fixture.path, &fixture.password).unwrap();
    let b = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&a).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    other.path(),
                    &fixture.password,
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    a.write_file("same", b"from a").unwrap();
    b.write_file("same", b"from b").unwrap();
    a.add_content_source(b.cached_ciphertext_source().unwrap())
        .unwrap();
    for _ in 0..8 {
        let frontier = a
            .local_frontier()
            .unwrap()
            .into_iter()
            .map(|reference| (reference.device, reference.seq))
            .collect::<Vec<_>>();
        let mut progress = false;
        for (_, bytes) in b.export_segments_since(&frontier).unwrap() {
            progress |= a.import_segment(&bytes).unwrap() == ImportOutcome::Imported;
        }
        if !progress {
            break;
        }
    }
    let heads = a.head("same").unwrap().heads;
    let keep = heads[1].version.to_string();
    let mut expected = Vec::new();
    a.read_head_to_writer("same", &heads[1].version, &mut expected)
        .unwrap();
    drop(a);
    let listed = fixture.run(&["conflicts", "list"]).unwrap();
    assert_success(&listed).unwrap();
    assert_output_contains(&listed, "same  path  2 heads").unwrap();
    for head in &heads {
        assert_output_contains(&listed, &head.origin_device.to_string()).unwrap();
    }
    let shown = fixture
        .run(&["conflicts", "show", "--path", "same"])
        .unwrap();
    assert_success(&shown).unwrap();
    assert_output_contains(&shown, "same  1 conflicts").unwrap();
    let content = fixture
        .run(&["conflicts", "show", "--path", "same", "--version", &keep])
        .unwrap();
    assert_success(&content).unwrap();
    assert_eq!(content.stdout, expected);
    assert_failure(
        &fixture
            .run(&[
                "conflicts",
                "resolve",
                "--path",
                "same",
                "--keep",
                "not-a-version",
            ])
            .unwrap(),
    )
    .unwrap();
    let resolved = fixture
        .run(&["conflicts", "resolve", "--path", "same", "--keep", &keep])
        .unwrap();
    assert_success(&resolved).unwrap();
    let empty = fixture.run(&["conflicts", "list"]).unwrap();
    assert_success(&empty).unwrap();
    assert!(empty.stdout.is_empty());
    assert_eq!(
        fixture.run(&["read", "--path", "same"]).unwrap().stdout,
        expected
    );
}

#[test]
fn conflict_show_lists_deleted_and_live_groups_at_the_same_path_and_resolves_only_the_chosen_file()
{
    let fixture = TestVault::new().unwrap();
    let other = tempfile::tempdir().unwrap();
    let a = Vault::open(&fixture.path, &fixture.password).unwrap();
    let b = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&a).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    other.path(),
                    &fixture.password,
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    a.write_file("same", b"base").unwrap();
    exchange(&a, &b);
    a.write_file("same", b"old a").unwrap();
    a.delete_file("same").unwrap();
    b.write_file("same", b"old b").unwrap();
    b.delete_file("same").unwrap();
    exchange(&a, &b);
    a.write_file("same", b"recreated").unwrap();
    exchange(&a, &b);
    a.write_file("same", b"live a").unwrap();
    b.write_file("same", b"live b").unwrap();
    exchange(&a, &b);
    let groups = a.conflicts("same").unwrap();
    assert_eq!(groups.len(), 2);
    let deleted = groups
        .iter()
        .find(|group| group.heads.iter().all(|head| head.is_tombstone))
        .unwrap();
    let keep = deleted.heads[0].version.to_string();
    let live = a.head("same").unwrap();
    let expected = a.read_file("same").unwrap();
    drop(a);
    for args in [
        vec!["conflicts", "list"],
        vec!["conflicts", "show", "--path", "same"],
    ] {
        let output = fixture.run(&args).unwrap();
        assert_success(&output).unwrap();
        for group in &groups {
            for head in &group.heads {
                assert_output_contains(&output, &head.version.to_string()).unwrap();
            }
        }
    }
    let resolved = fixture
        .run(&["conflicts", "resolve", "--path", "same", "--keep", &keep])
        .unwrap();
    assert_success(&resolved).unwrap();
    let reopened = Vault::open(&fixture.path, &fixture.password).unwrap();
    assert_eq!(reopened.head("same").unwrap().version, live.version);
    assert_eq!(reopened.head("same").unwrap().heads, live.heads);
    assert_eq!(reopened.conflicts("same").unwrap().len(), 1);
    assert_eq!(reopened.read_file("same").unwrap(), expected);
}
