//! Pause a public history snapshot to verify foreground writes can still finish.
#![allow(clippy::expect_used)]
use super::*;
use std::cell::RefCell;
use std::sync::{Arc, mpsc};
use std::time::Duration;

thread_local! {
    static SNAPSHOT_HOOK: RefCell<Option<Box<dyn FnOnce()>>> = RefCell::new(None);
}

pub(super) fn after_snapshot() {
    SNAPSHOT_HOOK.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });
}

#[test]
fn history_snapshot_allows_foreground_write() -> Result<()> {
    let root = tempfile::tempdir()?;
    let vault = Arc::new(Vault::create(root.path().join("vault"), "public-fixture")?);
    vault.write_file("history", &[42; 40 * 1024])?;
    vault.write_file("history", &[43; 40 * 1024])?;
    let file = vault.get_file_info("history")?.file;
    let expected = vault.volume_file_units(file)?;
    let (entered, started) = mpsc::channel();
    let (resume, paused) = mpsc::channel();
    let reader = Arc::clone(&vault);
    let scan = std::thread::spawn(move || {
        SNAPSHOT_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                entered.send(()).expect("notify snapshot");
                paused.recv().expect("release snapshot");
            }));
        });
        reader.volume_file_units(file)
    });
    started
        .recv_timeout(Duration::from_secs(5))
        .expect("snapshot started");
    let (completed, completion) = mpsc::channel();
    let writer = Arc::clone(&vault);
    let foreground = std::thread::spawn(move || {
        let result = writer.write_file("foreground", b"public write");
        completed.send(()).expect("notify foreground");
        result
    });
    let progressed = completion.recv_timeout(Duration::from_secs(5)).is_ok();
    resume.send(()).expect("release history reader");
    let units = scan.join().expect("history reader joined")?;
    foreground.join().expect("foreground writer joined")?;
    assert_eq!(units, expected);
    assert_eq!(vault.read_file("foreground")?, b"public write");
    assert!(
        progressed,
        "foreground write waited for the entire paused history scan"
    );
    Ok(())
}

#[test]
fn history_snapshot_excludes_later_versions() -> Result<()> {
    let root = tempfile::tempdir()?;
    let vault = Arc::new(Vault::create(root.path().join("vault"), "public-fixture")?);
    vault.write_file("history", &[42; 40 * 1024])?;
    let file = vault.get_file_info("history")?.file;
    let expected = vault.volume_file_units(file)?;
    let (entered, started) = mpsc::channel();
    let (resume, paused) = mpsc::channel();
    let reader = Arc::clone(&vault);
    let scan = std::thread::spawn(move || {
        SNAPSHOT_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                entered.send(()).expect("notify snapshot");
                paused.recv().expect("release snapshot");
            }));
        });
        reader.volume_file_units(file)
    });
    started
        .recv_timeout(Duration::from_secs(5))
        .expect("snapshot started");
    let (completed, completion) = mpsc::channel();
    let writer = Arc::clone(&vault);
    let foreground = std::thread::spawn(move || {
        let result = writer.write_file("history", &[43; 40 * 1024]);
        completed.send(()).expect("notify foreground");
        result
    });
    let progressed = completion.recv_timeout(Duration::from_secs(5)).is_ok();
    resume.send(()).expect("release history reader");
    foreground.join().expect("foreground writer joined")?;
    assert_eq!(scan.join().expect("history reader joined")?, expected);
    assert!(
        progressed,
        "overwrite waited for the paused history snapshot"
    );
    assert!(vault.volume_file_units(file)?.len() > expected.len());
    Ok(())
}

#[test]
fn seal_and_unseal_do_not_revive_an_old_history_snapshot() -> Result<()> {
    let root = tempfile::tempdir()?;
    let vault = Arc::new(Vault::create(root.path().join("vault"), "public-fixture")?);
    vault.write_file("history", &[42; 40 * 1024])?;
    let file = vault.get_file_info("history")?.file;
    let expected = vault.volume_file_units(file)?;
    let (entered, started) = mpsc::channel();
    let (resume, paused) = mpsc::channel();
    let reader = Arc::clone(&vault);
    let scan = std::thread::spawn(move || {
        SNAPSHOT_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                entered.send(()).expect("notify snapshot");
                paused.recv().expect("release snapshot");
            }));
        });
        reader.volume_file_units(file)
    });
    started
        .recv_timeout(Duration::from_secs(5))
        .expect("snapshot started");
    let (completed, completion) = mpsc::channel();
    let lifecycle = Arc::clone(&vault);
    let transition = std::thread::spawn(move || {
        let sealed = lifecycle.seal();
        let unsealed = lifecycle.unseal_with_password("public-fixture");
        completed.send(()).expect("notify lifecycle transition");
        (sealed, unsealed)
    });
    let progressed = completion.recv_timeout(Duration::from_secs(5)).is_ok();
    resume.send(()).expect("release history reader");
    let (sealed, unsealed) = transition.join().expect("lifecycle transition joined");
    assert!(sealed?);
    assert!(unsealed?);
    assert!(progressed, "seal waited for the paused history snapshot");
    assert!(matches!(
        scan.join().expect("history reader joined"),
        Err(Error::Sealed)
    ));
    assert_eq!(vault.volume_file_units(file)?, expected);
    Ok(())
}
