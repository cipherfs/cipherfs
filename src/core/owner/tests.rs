use super::*;
use crate::core::Vault;
use std::fs;
use std::io;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

#[cfg(target_os = "linux")]
#[test]
fn process_identity_is_unchanged_in_a_later_worker_thread() -> TestResult {
    let process_id = std::process::id();
    let initial = process_started_epoch_s(process_id)
        .ok_or_else(|| io::Error::other("Cannot identify the test process"))?;
    std::thread::sleep(Duration::from_millis(1100));
    let observed = std::thread::spawn(move || process_started_epoch_s(process_id))
        .join()
        .map_err(|_| io::Error::other("Process identity worker panicked"))?;
    assert_eq!(observed, Some(initial));
    Ok(())
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_child(path: &Path) -> TestResult<ChildGuard> {
    let child = Command::new(std::env::current_exe()?)
        .args(["--exact", "core::owner::tests::owner_child", "--nocapture"])
        .env("CIPHERFS_OWNER_TEST_PATH", path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let mut guard = ChildGuard(child);
    let deadline = Instant::now() + Duration::from_secs(30);
    while !path.join("child.ready").exists() {
        if guard.0.try_wait()?.is_some() {
            return Err(io::Error::other("Owner fixture child exited before readiness").into());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Owner fixture readiness timed out",
            )
            .into());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Ok(guard)
}

#[test]
fn owner_child() -> TestResult {
    let Some(path) = std::env::var_os("CIPHERFS_OWNER_TEST_PATH") else {
        return Ok(());
    };
    let path = PathBuf::from(path);
    let vault = Vault::open(&path, "owner-fixture-password")?;
    let path = fs::canonicalize(path)?;
    let token = path.join(PRIVATE_DIRECTORY).join("local-api.token");
    let mut token_file = create_private_file(&token)?;
    token_file.write_all(b"synthetic-owner-token")?;
    token_file.sync_all()?;
    #[cfg(unix)]
    let listener = std::os::unix::net::UnixListener::bind(
        path.join(PRIVATE_DIRECTORY).join("local-api.sock"),
    )?;
    #[cfg(unix)]
    let endpoint = LocalEndpoint::UnixSocket {
        path: path.join(PRIVATE_DIRECTORY).join("local-api.sock"),
    };
    #[cfg(windows)]
    let endpoint = LocalEndpoint::WindowsNamedPipe {
        name: format!(r"\\.\pipe\cipherfs-{}", vault.owner_info()?.lease_id),
    };
    vault.publish_local_endpoint(endpoint, &token)?;
    fs::write(path.join("child.ready"), b"ready")?;
    let mut byte = [0];
    let _ = std::io::stdin().read(&mut byte)?;
    vault.clear_local_endpoint()?;
    #[cfg(unix)]
    drop(listener);
    drop(vault);
    Ok(())
}

fn process_fixture_root() -> io::Result<tempfile::TempDir> {
    let root = tempfile::tempdir()?;
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let socket = fs::canonicalize(root.path())?
            .join("vault")
            .join(PRIVATE_DIRECTORY)
            .join("local-api.sock");
        // Account for the canonical path used by the child and macOS's shorter
        // Unix socket limit, including the terminating zero byte.
        if socket.as_os_str().as_bytes().len() >= 104 {
            return tempfile::Builder::new().prefix("cfo-").tempdir_in("/tmp");
        }
    }
    Ok(root)
}

#[test]
fn real_process_collision_graceful_release_and_crash_takeover() -> TestResult {
    let root = process_fixture_root()?;
    let path = root.path().join("vault");
    let vault = Vault::create(&path, "owner-fixture-password")?;
    vault.write_file("fixture", b"public synthetic fixture")?;
    drop(vault);
    let mut child = start_child(&path)?;
    let owner = read_owner(&path)?.ok_or_else(|| io::Error::other("Live owner not discovered"))?;
    assert_eq!(owner.process_id, child.0.id());
    assert!(owner.endpoint.is_some());
    assert!(owner.token_file_path.is_some());
    let error = match Vault::open(&path, "owner-fixture-password") {
        Ok(_) => return Err(io::Error::other("Two processes acquired one vault").into()),
        Err(error) => error,
    };
    assert_eq!(error.owner_info(), Some(&owner));
    let record = fs::read(path.join(OWNER_FILE))?;
    assert!(!String::from_utf8(record)?.contains("synthetic-owner-token"));
    assert!(!format!("{owner:?}").contains("synthetic-owner-token"));
    assert!(!error.to_string().contains("synthetic-owner-token"));
    let input = child
        .0
        .stdin
        .as_mut()
        .ok_or_else(|| io::Error::other("Child input missing"))?;
    input.write_all(b"q")?;
    assert!(child.0.wait()?.success());
    assert!(!path.join(OWNER_FILE).exists());
    assert!(read_owner(&path)?.is_none());
    let reopened = Vault::open(&path, "owner-fixture-password")?;
    assert_eq!(reopened.read_file("fixture")?, b"public synthetic fixture");
    drop(reopened);
    // Prepare a second real owner, then kill it without letting Drop run.
    fs::remove_file(path.join("child.ready"))?;
    fs::remove_file(path.join(PRIVATE_DIRECTORY).join("local-api.token"))?;
    #[cfg(unix)]
    fs::remove_file(path.join(PRIVATE_DIRECTORY).join("local-api.sock"))?;
    let mut child = start_child(&path)?;
    let previous =
        read_owner(&path)?.ok_or_else(|| io::Error::other("Second owner not discovered"))?;
    child.0.kill()?;
    let _ = child.0.wait()?;
    assert!(path.join(OWNER_FILE).exists());
    assert!(read_owner(&path)?.is_none());
    let takeover = Vault::open(&path, "owner-fixture-password")?;
    let current = takeover.owner_info()?;
    assert_ne!(previous.lease_id, current.lease_id);
    assert_eq!(current.process_id, std::process::id());
    assert!(current.endpoint.is_none());
    assert!(current.token_file_path.is_none());
    assert_eq!(takeover.read_file("fixture")?, b"public synthetic fixture");
    drop(takeover);
    assert!(!path.join(OWNER_FILE).exists());
    assert!(path.join(PRIVATE_DIRECTORY).join(LOCK_FILE).exists());
    Ok(())
}

#[test]
fn clones_and_close_keep_the_lease_until_the_last_database_owner_drops() -> TestResult {
    let root = tempfile::tempdir()?;
    let path = root.path().join("vault");
    let vault = Vault::create(&path, "password")?;
    let clone = vault.clone();
    let owner = vault.owner_info()?;
    vault.close()?;
    assert!(path.join(OWNER_FILE).exists());
    assert_eq!(read_owner(&path)?, Some(owner.clone()));
    assert!(matches!(Vault::open(&path, "password"), Err(Error::Owned(other)) if other == owner));
    assert!(!clone.info().unlocked);
    drop(clone);
    assert!(!path.join(OWNER_FILE).exists());
    assert!(read_owner(&path)?.is_none());
    let reopened = Vault::open(&path, "password")?;
    assert_ne!(reopened.owner_info()?.lease_id, owner.lease_id);
    Ok(())
}

#[test]
fn pid_reuse_metadata_cannot_override_the_kernel_lease() -> TestResult {
    let root = tempfile::tempdir()?;
    let mut owner = OwnerLease::acquire(root.path())?;
    owner.info.process_started_epoch_s += 1;
    owner.publish()?;
    assert!(read_owner(root.path())?.is_none());
    assert!(matches!(
        OwnerLease::acquire(root.path()),
        Err(Error::Locked(_))
    ));
    let stale_info = owner.info();
    let record = serde_json::to_vec(&stale_info)?;
    drop(owner);
    let mut stale = create_private_file(root.path().join(PRIVATE_DIRECTORY).join("stale-record"))?;
    stale.write_all(&record)?;
    drop(stale);
    fs::rename(
        root.path().join(PRIVATE_DIRECTORY).join("stale-record"),
        root.path().join(OWNER_FILE),
    )?;
    // The stale PID is this still-running process, but its identity differs.
    // A free kernel lease permits takeover rather than trusting that PID.
    let mut replacement = OwnerLease::acquire(root.path())?;
    replacement.publish()?;
    assert_ne!(replacement.info().lease_id, stale_info.lease_id);
    assert_eq!(read_owner(root.path())?, Some(replacement.info()));
    Ok(())
}

#[test]
fn concurrent_acquisition_has_exactly_one_winner() -> TestResult {
    let root = tempfile::tempdir()?;
    let start = Arc::new(Barrier::new(8));
    let finish = Arc::new(Barrier::new(8));
    let mut children = Vec::new();
    for _ in 0..8 {
        let path = root.path().to_path_buf();
        let start = start.clone();
        let finish = finish.clone();
        children.push(std::thread::spawn(move || {
            start.wait();
            let lease = OwnerLease::acquire(&path);
            let won = lease.is_ok();
            finish.wait();
            drop(lease);
            won
        }));
    }
    let mut winners = 0;
    for child in children {
        if child
            .join()
            .map_err(|_| io::Error::other("Acquisition worker failed"))?
        {
            winners += 1;
        }
    }
    assert_eq!(winners, 1);
    Ok(())
}

#[test]
fn malformed_crash_record_is_replaced_only_after_acquiring_a_free_lease() -> TestResult {
    let root = tempfile::tempdir()?;
    let lease = OwnerLease::acquire(root.path())?;
    let mut file = lease.directory.create_file("stale-record")?;
    file.write_all(b"{interrupted owner publication")?;
    drop(file);
    fs::rename(
        root.path().join(PRIVATE_DIRECTORY).join("stale-record"),
        root.path().join(OWNER_FILE),
    )?;
    assert!(read_owner(root.path()).is_err());
    assert!(matches!(
        OwnerLease::acquire(root.path()),
        Err(Error::Locked(_))
    ));
    drop(lease);
    let mut successor = OwnerLease::acquire(root.path())?;
    successor.publish()?;
    assert_eq!(read_owner(root.path())?, Some(successor.info()));
    Ok(())
}

#[test]
fn replaced_record_is_neither_updated_nor_deleted_by_an_older_owner() -> TestResult {
    let root = tempfile::tempdir()?;
    let mut owner = OwnerLease::acquire(root.path())?;
    owner.publish()?;
    let bytes = fs::read(root.path().join(OWNER_FILE))?;
    let temporary = "replacement";
    let mut file = owner.directory.create_file(temporary)?;
    file.write_all(&bytes)?;
    drop(file);
    fs::rename(
        root.path().join(PRIVATE_DIRECTORY).join(temporary),
        root.path().join(OWNER_FILE),
    )?;
    assert!(owner.publish().is_err());
    drop(owner);
    assert_eq!(fs::read(root.path().join(OWNER_FILE))?, bytes);
    let mut successor = OwnerLease::acquire(root.path())?;
    successor.publish()?;
    drop(successor);
    assert!(!root.path().join(OWNER_FILE).exists());
    Ok(())
}

#[test]
fn local_token_is_private_bounded_and_not_embedded_in_discovery() -> TestResult {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "password")?;
    let root_path = fs::canonicalize(root.path())?;
    let token_path = root_path.join(PRIVATE_DIRECTORY).join("local-api.token");
    let mut token = create_private_file(&token_path)?;
    token.write_all(b"public-fixture-token")?;
    drop(token);
    assert_eq!(
        &**read_private_file(&token_path, 64)?,
        b"public-fixture-token"
    );
    assert!(read_private_file(&token_path, 2).is_err());
    #[cfg(unix)]
    let _listener = std::os::unix::net::UnixListener::bind(
        root_path.join(PRIVATE_DIRECTORY).join("local-api.sock"),
    )?;
    #[cfg(unix)]
    let endpoint = LocalEndpoint::UnixSocket {
        path: root_path.join(PRIVATE_DIRECTORY).join("local-api.sock"),
    };
    #[cfg(windows)]
    let endpoint = LocalEndpoint::WindowsNamedPipe {
        name: format!(r"\\.\pipe\cipherfs-{}", vault.owner_info()?.lease_id),
    };
    vault.publish_local_endpoint(endpoint.clone(), &token_path)?;
    let published =
        read_owner(&root_path)?.ok_or_else(|| io::Error::other("Published owner missing"))?;
    assert_eq!(published.endpoint, Some(endpoint.clone()));
    assert_eq!(published.token_file_path.as_ref(), Some(&token_path));
    assert!(!serde_json::to_string(&published)?.contains("public-fixture-token"));
    assert!(
        vault
            .publish_local_endpoint(endpoint, root_path.join("other-token"))
            .is_err()
    );
    assert_eq!(read_owner(&root_path)?, Some(published));
    vault.clear_local_endpoint()?;
    assert!(vault.owner_info()?.endpoint.is_none());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(fs::metadata(&token_path)?.mode() & 0o777, 0o600);
        assert_eq!(
            fs::metadata(root_path.join(PRIVATE_DIRECTORY))?.mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(root_path.join(OWNER_FILE))?.mode() & 0o777,
            0o600
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn symlinks_hard_links_and_permissive_owner_files_are_rejected() -> TestResult {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let root = tempfile::tempdir()?;
    let outside = tempfile::tempdir()?;
    let outside_record = outside.path().join("record");
    fs::write(&outside_record, b"untouched")?;
    symlink(&outside_record, root.path().join(OWNER_FILE))?;
    let mut lease = OwnerLease::acquire(root.path())?;
    assert!(lease.publish().is_err());
    drop(lease);
    assert_eq!(fs::read(&outside_record)?, b"untouched");
    fs::remove_file(root.path().join(OWNER_FILE))?;
    let mut lease = OwnerLease::acquire(root.path())?;
    lease.publish()?;
    let token_path = root.path().join(PRIVATE_DIRECTORY).join("local-api.token");
    symlink(&outside_record, &token_path)?;
    assert!(read_private_file(&token_path, 1024).is_err());
    fs::remove_file(&token_path)?;
    let mut token = create_private_file(&token_path)?;
    token.write_all(b"public-fixture")?;
    drop(token);
    fs::hard_link(
        &token_path,
        root.path().join(PRIVATE_DIRECTORY).join("token-alias"),
    )?;
    assert!(read_private_file(&token_path, 1024).is_err());
    fs::remove_file(root.path().join(PRIVATE_DIRECTORY).join("token-alias"))?;
    fs::set_permissions(
        root.path().join(OWNER_FILE),
        fs::Permissions::from_mode(0o644),
    )?;
    assert!(read_owner(root.path()).is_err());
    assert!(lease.publish().is_err());
    fs::set_permissions(
        root.path().join(OWNER_FILE),
        fs::Permissions::from_mode(0o600),
    )?;
    Ok(())
}

#[test]
fn empty_directory_removal_preserves_children_and_recursive_removal() -> TestResult {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "password")?;
    vault.create_directory("empty")?;
    vault.remove_empty_directory("empty")?;
    assert!(matches!(
        vault.list_directory("empty"),
        Err(Error::NotFound(_))
    ));
    vault.create_directory("parent")?;
    vault.create_directory("parent/child")?;
    assert!(matches!(
        vault.remove_empty_directory("parent"),
        Err(Error::DirectoryNotEmpty)
    ));
    vault.write_file("parent/file", b"retained")?;
    assert!(matches!(
        vault.remove_empty_directory("parent"),
        Err(Error::DirectoryNotEmpty)
    ));
    assert_eq!(vault.read_file("parent/file")?, b"retained");
    assert!(vault.list_trash("")?.is_empty());
    vault.remove_directory("parent")?;
    assert!(!vault.exists("parent/file")?);
    assert_eq!(vault.list_trash("")?.len(), 1);
    Ok(())
}

#[cfg(windows)]
#[test]
fn windows_private_token_rejects_hard_links_and_a_public_read_ace() -> TestResult {
    use windows_permissions::constants::{SeObjectType, SecurityInformation};
    use windows_permissions::{LocalBox, SecurityDescriptor};
    let root = tempfile::tempdir()?;
    let lease = OwnerLease::acquire(root.path())?;
    let path = root.path().join(PRIVATE_DIRECTORY).join("local-api.token");
    let alias = root.path().join(PRIVATE_DIRECTORY).join("token-alias");
    let mut file = create_private_file(&path)?;
    file.write_all(b"synthetic-windows-token")?;
    assert_eq!(&**read_private_file(&path, 64)?, b"synthetic-windows-token");
    fs::hard_link(&path, &alias)?;
    assert!(read_private_file(&path, 64).is_err());
    fs::remove_file(&alias)?;
    let current = current_user_sid()?;
    let descriptor: LocalBox<SecurityDescriptor> =
        format!("D:P(A;;FA;;;{current})(A;;FR;;;WD)").parse()?;
    windows_permissions::wrappers::SetSecurityInfo(
        &mut file,
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Dacl | SecurityInformation::ProtectedDacl,
        None,
        None,
        descriptor.dacl(),
        None,
    )?;
    assert!(read_private_file(&path, 64).is_err());
    drop(file);
    drop(lease);
    Ok(())
}

/// A directory that grants OWNER RIGHTS instead of naming the user, as
/// Python 3.13 and later create for mode 0o700, holds a private vault.
#[cfg(windows)]
#[test]
fn windows_owner_rights_directory_holds_a_private_vault() -> TestResult {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_permissions::constants::{SeObjectType, SecurityInformation};
    use windows_permissions::{LocalBox, SecurityDescriptor};
    let parent = tempfile::tempdir()?;
    let root = parent.path().join("owner-rights");
    fs::create_dir(&root)?;
    // READ_CONTROL | WRITE_DAC with FILE_FLAG_BACKUP_SEMANTICS opens a directory.
    let mut directory = fs::OpenOptions::new()
        .access_mode(0x0002_0000 | 0x0004_0000)
        .custom_flags(0x0200_0000)
        .open(&root)?;
    let descriptor: LocalBox<SecurityDescriptor> =
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)".parse()?;
    windows_permissions::wrappers::SetSecurityInfo(
        &mut directory,
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Dacl | SecurityInformation::ProtectedDacl,
        None,
        None,
        descriptor.dacl(),
        None,
    )?;
    drop(directory);
    let lease = OwnerLease::acquire(&root)?;
    let path = root.join(PRIVATE_DIRECTORY).join("local-api.token");
    let mut file = create_private_file(&path)?;
    file.write_all(b"synthetic-windows-token")?;
    assert_eq!(&**read_private_file(&path, 64)?, b"synthetic-windows-token");
    drop(file);
    drop(lease);
    Ok(())
}

#[cfg(unix)]
#[test]
fn dropping_an_owner_releases_its_lock_even_if_a_fork_inherited_the_description() -> TestResult {
    let root = tempfile::tempdir()?;
    let mut first = OwnerLease::acquire(root.path())?;
    first.publish()?;
    // A descriptor inherited across fork shares the same open-file description.
    // Keep that description alive deterministically without scheduling a child.
    let inherited = first.lock.try_clone()?;
    drop(first);
    assert!(!root.path().join(OWNER_FILE).exists());
    let mut next = OwnerLease::acquire(root.path())?;
    next.publish()?;
    let info = next.info();
    drop(inherited);
    assert_eq!(read_owner(root.path())?, Some(info.clone()));
    assert!(matches!(OwnerLease::acquire(root.path()), Err(Error::Owned(owner)) if owner == info));
    drop(next);
    assert!(OwnerLease::acquire(root.path()).is_ok());
    Ok(())
}
