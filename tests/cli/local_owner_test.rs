//! Real processes share one Core owner through its authenticated local transport.

use cipherfs::core::Vault;
use cipherfs::serve::local_api::LocalClient;
use std::{
    io::{BufRead, BufReader},
    path::Path,
    process::{Child, Command, Output, Stdio},
    time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const PASSWORD: &str = "synthetic-local-owner-password";

struct OwnerProcess(Child);

impl Drop for OwnerProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start_owner(path: &Path) -> Result<OwnerProcess> {
    wait_owner_ready(
        Command::new(env!("CARGO_BIN_EXE_cipherfs"))
            .args(["serve", "--vault"])
            .arg(path)
            .env("CIPHERFS_PASSWORD_SECRET", PASSWORD)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .stdin(Stdio::null())
            .spawn()?,
    )
}

fn wait_owner_ready(child: Child) -> Result<OwnerProcess> {
    let mut child = OwnerProcess(child);
    let stdout = child.0.stdout.take().ok_or("Missing owner stdout")?;
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            match line {
                Ok(line) if line == "LOCAL_API_READY" => {
                    let _ = sender.send(true);
                    return;
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        let _ = sender.send(false);
    });
    if !receiver.recv_timeout(Duration::from_secs(60))? {
        return Err("Owner failed before public readiness".into());
    }
    Ok(child)
}

#[cfg(feature = "sync")]
fn start_capacity_owner(
    path: &Path,
    capacities: &[(std::path::PathBuf, u64)],
) -> Result<OwnerProcess> {
    wait_owner_ready(
        Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "volume_capacity_owner_worker",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("CIPHERFS_TEST_OWNER_VAULT", path)
            .env(
                "CIPHERFS_TEST_OWNER_CAPACITIES",
                serde_json::to_string(capacities)?,
            )
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .stdin(Stdio::null())
            .spawn()?,
    )
}

#[cfg(feature = "sync")]
fn capacity_owner_tempdir() -> std::io::Result<tempfile::TempDir> {
    // Keep the private Unix socket below macOS's pathname limit.
    let base = if cfg!(target_os = "macos") {
        std::path::PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    tempfile::tempdir_in(base)
}

#[cfg(feature = "sync")]
#[test]
#[ignore = "Subprocess owner helper; invoked only with explicit synthetic inputs"]
fn volume_capacity_owner_worker() -> Result<()> {
    let path = std::env::var_os("CIPHERFS_TEST_OWNER_VAULT")
        .ok_or("Missing synthetic owner vault path")?;
    let capacities: Vec<(std::path::PathBuf, u64)> =
        serde_json::from_str(&std::env::var("CIPHERFS_TEST_OWNER_CAPACITIES")?)?;
    for (path, capacity) in capacities {
        cipherfs::sync::volumes::set_volume_capacity_for_testing(&path, Some(capacity))?;
    }
    // End the test harness's status prefix so readiness remains its own line.
    std::io::Write::write_all(&mut std::io::stdout(), b"\n")?;
    tokio::runtime::Runtime::new()?.block_on(cipherfs::serve::serve_local_owner(
        path.into(),
        agent_first_data::secret::SecretString::new(PASSWORD),
    ))?;
    Ok(())
}

fn cli(path: &Path, args: &[&str]) -> Result<Output> {
    Ok(Command::new(env!("CARGO_BIN_EXE_cipherfs"))
        .args(args)
        .arg("--vault")
        .arg(path)
        .env("CIPHERFS_PASSWORD_SECRET", PASSWORD)
        .stdin(Stdio::null())
        .output()?)
}

fn successful(output: &Output) -> Result<()> {
    if output.status.success() {
        Ok(())
    } else {
        Err("CLI operation failed".into())
    }
}

async fn wait_exit(child: &mut Child) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = child.try_wait()? {
            if !status.success() {
                return Err("Owner did not exit cleanly".into());
            }
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("Owner shutdown timed out".into());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn statistics_use_live_owner_without_password_and_do_not_open_an_idle_vault() -> Result<()> {
    // macOS's per-user temporary directory can exceed the Unix socket path limit.
    let temp_base = if cfg!(target_os = "macos") {
        std::path::PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let root = tempfile::tempdir_in(temp_base)?;
    let path = root.path().join("vault");
    let vault = Vault::create(&path, PASSWORD)?;
    vault.write_file("statistics-source", b"statistics payload")?;
    vault.close()?;
    let absent = Command::new(env!("CARGO_BIN_EXE_cipherfs"))
        .args(["stats", "--output", "json", "--vault"])
        .arg(&path)
        .env_remove("CIPHERFS_PASSWORD_SECRET")
        .stdin(Stdio::null())
        .output()?;
    assert!(!absent.status.success());
    assert!(absent.stdout.is_empty());
    assert!(cipherfs::core::read_owner(&path)?.is_none());
    let mut owner = start_owner(&path)?;
    let read = cli(&path, &["read", "--path", "statistics-source"])?;
    successful(&read).map_err(|_| {
        format!(
            "statistics fixture read: {}",
            String::from_utf8_lossy(&read.stderr)
        )
    })?;
    let output = Command::new(env!("CARGO_BIN_EXE_cipherfs"))
        .args(["stats", "--output", "json", "--interval-s", "1", "--vault"])
        .arg(&path)
        .env_remove("CIPHERFS_PASSWORD_SECRET")
        .stdin(Stdio::null())
        .output()?;
    successful(&output).map_err(|_| {
        format!(
            "statistics JSON interval: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    })?;
    let value: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    agent_first_data::validate_protocol_event(&value)?;
    let value = &value["result"]["data"];
    assert_eq!(value["snapshot"]["core"]["process_id"], owner.0.id());
    assert!(
        value["snapshot"]["core"]["read"]["processed_length_bytes"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );
    assert_eq!(value["interval"]["read_rate_bytes_per_s"], 0.0);
    assert!(!String::from_utf8_lossy(&output.stdout).contains("statistics-source"));
    let plain = cli(&path, &["stats", "--interval-s", "1"])?;
    successful(&plain).map_err(|_| {
        format!(
            "statistics plain output: {}",
            String::from_utf8_lossy(&plain.stderr)
        )
    })?;
    assert!(String::from_utf8_lossy(&plain.stdout).contains("Process-wide wall times overlap"));
    assert!(String::from_utf8_lossy(&plain.stdout).contains("Window 1"));
    assert!(!String::from_utf8_lossy(&plain.stdout).contains("cumulative counters"));
    let series = cli(
        &path,
        &[
            "stats",
            "--interval-s",
            "1",
            "--samples-count",
            "2",
            "--output",
            "json",
            "--output-to",
            "stdout",
        ],
    )?;
    successful(&series)?;
    let rows = String::from_utf8(series.stdout)?
        .lines()
        .map(serde_json::from_str::<serde_json::Value>)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    agent_first_data::validate_protocol_stream(&rows).map_err(|errors| format!("{errors:?}"))?;
    let samples = rows
        .iter()
        .filter_map(|row| {
            row.pointer("/progress/data")
                .or_else(|| row.pointer("/result/data"))
        })
        .collect::<Vec<_>>();
    assert_eq!(samples.len(), 2);
    assert_eq!(samples[0]["sample_index"], 1);
    assert_eq!(samples[1]["sample_index"], 2);
    assert!(
        samples[1]["sampled_at_epoch_ms"].as_i64() > samples[0]["sampled_at_epoch_ms"].as_i64()
    );
    let cumulative = cli(&path, &["stats", "--cumulative"])?;
    successful(&cumulative)?;
    assert!(String::from_utf8_lossy(&cumulative.stdout).contains("cumulative counters"));
    LocalClient::discover(&path)?
        .ok_or("Missing statistics owner")?
        .json("POST", "/vault/lock", Some(serde_json::json!({})))
        .await?;
    wait_exit(&mut owner.0).await?;
    Ok(())
}

#[cfg(feature = "sync")]
#[tokio::test(flavor = "multi_thread")]
async fn volume_commands_use_the_live_owner_for_conversion_and_registration() -> Result<()> {
    use cipherfs::core::storage::{StoreConfig, StoreLocation};
    let temporary = tempfile::tempdir()?;
    let root = temporary.path();
    let path = root.join("vault");
    let store_path = root.join("directory");
    std::fs::create_dir(&store_path)?;
    let vault = Vault::create(&path, PASSWORD)?;
    let directory = cipherfs::sync::DirectoryObjectStore::open(&store_path, Default::default())?;
    let id = cipherfs::sync::VaultSyncEngine::new(&vault, &directory).store_id()?;
    vault.add_store(StoreConfig::new(
        id,
        StoreLocation::Directory {
            path: store_path.clone(),
            cloud_folder: false,
        },
    ))?;
    vault.close()?;
    let mut owner = start_owner(&path)?;
    let id = id.to_string();
    successful(&cli(&path, &["store", "volume", "convert", &id])?)?;
    let descriptor: serde_json::Value =
        serde_json::from_slice(&std::fs::read(store_path.join("cipherfs-volume.json"))?)?;
    let volume_id = descriptor["volume_id"]
        .as_str()
        .ok_or("Missing volume identity")?;
    let listed = cli(&path, &["store", "volume", "list", &id])?;
    successful(&listed)?;
    assert!(String::from_utf8_lossy(&listed.stdout).contains(volume_id));
    successful(&cli(&path, &["store", "volume", "show", &id, volume_id])?)?;
    let disks = [root.join("disk-a"), root.join("disk-b")];
    for disk in &disks {
        std::fs::create_dir(disk)?;
    }
    successful(&cli(
        &path,
        &[
            "store",
            "add",
            "volumes",
            "--dir",
            disks[0].to_str().ok_or("Invalid disk path")?,
            "--dir",
            disks[1].to_str().ok_or("Invalid disk path")?,
            "--copies-count",
            "2",
        ],
    )?)?;
    let group: serde_json::Value =
        serde_json::from_slice(&std::fs::read(disks[0].join("cipherfs-volume.json"))?)?;
    let group_id = group["store_id"].as_str().ok_or("Missing group identity")?;
    std::fs::rename(&disks[0], root.join("offline"))?;
    let shown = cli(&path, &["store", "show", group_id])?;
    successful(&shown)?;
    assert!(String::from_utf8_lossy(&shown.stdout).contains("online=false"));
    let client = LocalClient::discover(&path)?.ok_or("Owner discovery missing")?;
    client
        .json("POST", "/vault/lock", Some(serde_json::json!({})))
        .await?;
    wait_exit(&mut owner.0).await?;
    let vault = Vault::open(&path, PASSWORD)?;
    assert_eq!(vault.stores()?.len(), 2);
    assert!(
        vault
            .stores()?
            .iter()
            .all(|config| matches!(config.location, StoreLocation::Volumes { .. }))
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn real_owner_serves_cli_then_closes_and_recovers_after_a_crash() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("vault");
    let vault = Vault::create(&path, PASSWORD)?;
    let device_id = vault.device_id()?.to_string();
    vault.close()?;
    let mut owner = start_owner(&path)?;
    assert!(matches!(
        Vault::open(&path, PASSWORD),
        Err(cipherfs::core::Error::Owned(_))
    ));
    let input = root.path().join("input.bin");
    let payload: Vec<u8> = (0..200_000).map(|value| (value % 251) as u8).collect();
    std::fs::write(&input, &payload)?;
    let put = cli(
        &path,
        &[
            "put",
            "--source",
            input.to_str().ok_or("Input path")?,
            "--target",
            "nested/data.bin",
        ],
    )?;
    successful(&put)?;
    let listed = cli(&path, &["list"])?;
    successful(&listed)?;
    assert!(String::from_utf8(listed.stdout)?.contains("nested/data.bin"));
    let devices = cli(&path, &["devices", "list"])?;
    successful(&devices)?;
    assert!(String::from_utf8(devices.stdout)?.contains(&device_id));
    let get = cli(
        &path,
        &["get", "--source", "nested/data.bin", "--target", "-"],
    )?;
    successful(&get)?;
    assert_eq!(get.stdout, payload);
    let ranged = cli(
        &path,
        &[
            "read",
            "--path",
            "nested/data.bin",
            "--offset-bytes",
            "65530",
            "--length-bytes",
            "21",
        ],
    )?;
    successful(&ranged)?;
    assert_eq!(ranged.stdout, payload[65530..65551]);
    let empty = cli(
        &path,
        &[
            "read",
            "--path",
            "nested/data.bin",
            "--offset-bytes",
            "999999",
            "--length-bytes",
            "8",
        ],
    )?;
    successful(&empty)?;
    assert!(empty.stdout.is_empty());
    let overflow = cli(
        &path,
        &[
            "read",
            "--path",
            "nested/data.bin",
            "--offset-bytes",
            "18446744073709551615",
            "--length-bytes",
            "1",
        ],
    )?;
    assert!(!overflow.status.success());
    assert!(overflow.stdout.is_empty());
    let copy = cli(
        &path,
        &[
            "copy",
            "--source",
            "nested/data.bin",
            "--target",
            "copy.bin",
        ],
    )?;
    successful(&copy)?;
    let copy_again = cli(
        &path,
        &[
            "copy",
            "--source",
            "nested/data.bin",
            "--target",
            "copy.bin",
        ],
    )?;
    successful(&copy_again)?;
    let pin = cli(&path, &["pin", "remove", "--path", "not-pinned"])?;
    assert!(!pin.status.success());
    let missing = cli(&path, &["get", "--source", "missing", "--target", "-"])?;
    assert!(!missing.status.success());
    assert!(missing.stdout.is_empty());
    let client = LocalClient::discover(&path)?.ok_or("Missing owner endpoint")?;
    let locked = client
        .json("POST", "/vault/lock", Some(serde_json::json!({})))
        .await?;
    assert_eq!(locked["status"], "logged_out");
    wait_exit(&mut owner.0).await?;
    assert!(!path.join("owner.json").exists());
    assert!(!path.join(".cipherfs-owner/local-api.token").exists());
    #[cfg(unix)]
    assert!(!path.join(".cipherfs-owner/local-api.sock").exists());
    let reopened = cli(&path, &["read", "--path", "nested/data.bin"])?;
    successful(&reopened)?;
    assert_eq!(reopened.stdout, payload);
    let mut crashed = start_owner(&path)?;
    let prior = cipherfs::core::read_owner(&path)?.ok_or("Missing live owner")?;
    crashed.0.kill()?;
    crashed.0.wait()?;
    let recovered = cli(&path, &["list"])?;
    successful(&recovered)?;
    assert!(!path.join("owner.json").exists());
    let recovered_owner = start_owner(&path)?;
    let current = cipherfs::core::read_owner(&path)?.ok_or("Missing replacement owner")?;
    assert_ne!(prior.lease_id, current.lease_id);
    let get = cli(
        &path,
        &["get", "--source", "nested/data.bin", "--target", "-"],
    )?;
    successful(&get)?;
    assert_eq!(get.stdout, payload);
    drop(recovered_owner);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn real_owner_serves_attribute_commands_and_the_long_listing() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("vault");
    let vault = Vault::create(&path, PASSWORD)?;
    vault.write_file("words.png", b"plain words")?;
    vault.create_directory("folder")?;
    vault.close()?;
    let mut owner = start_owner(&path)?;
    let long = cli(&path, &["list", "--long"])?;
    successful(&long)?;
    let text = String::from_utf8(long.stdout)?;
    assert!(
        text.contains("words.png  application/octet-stream  11 bytes"),
        "{text}"
    );
    assert!(text.contains("folder  directory"), "{text}");
    successful(&cli(
        &path,
        &[
            "attr",
            "set",
            "--path",
            "words.png",
            "--key",
            "org.example.tag",
            "--value-hex",
            "00ff",
        ],
    )?)?;
    let get = cli(
        &path,
        &[
            "attr",
            "get",
            "--path",
            "words.png",
            "--key",
            "org.example.tag",
        ],
    )?;
    successful(&get)?;
    assert_eq!(get.stdout, [0, 255]);
    successful(&cli(
        &path,
        &[
            "attr",
            "set",
            "--path",
            "folder",
            "--key",
            "org.example.tag",
            "--value",
            "dir",
        ],
    )?)?;
    let list = cli(&path, &["attr", "list", "--path", "folder"])?;
    assert_eq!(String::from_utf8(list.stdout)?, "org.example.tag=dir\n");
    let rejected = cli(
        &path,
        &[
            "attr",
            "set",
            "--path",
            "words.png",
            "--key",
            "cipherfs.image.width",
            "--value",
            "1",
        ],
    )?;
    assert!(!rejected.status.success());
    let missing = cli(
        &path,
        &[
            "attr",
            "get",
            "--path",
            "words.png",
            "--key",
            "org.example.none",
        ],
    )?;
    assert!(!missing.status.success() && missing.stdout.is_empty());
    successful(&cli(
        &path,
        &[
            "attr",
            "remove",
            "--path",
            "words.png",
            "--key",
            "org.example.tag",
        ],
    )?)?;
    let client = LocalClient::discover(&path)?.ok_or("Missing owner endpoint")?;
    client
        .json("POST", "/vault/lock", Some(serde_json::json!({})))
        .await?;
    wait_exit(&mut owner.0).await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn real_cli_password_change_receives_success_and_releases_the_owner() -> Result<()> {
    let root = tempfile::tempdir()?;
    let path = root.path().join("vault");
    let vault = Vault::create(&path, PASSWORD)?;
    vault.write_file("retained", b"synthetic changed-password content")?;
    vault.close()?;
    let mut owner = start_owner(&path)?;
    let output = Command::new(env!("CARGO_BIN_EXE_cipherfs"))
        .args(["change-password", "--vault"])
        .arg(&path)
        .env("CIPHERFS_PASSWORD_SECRET", PASSWORD)
        .env(
            "CIPHERFS_NEW_PASSWORD_SECRET",
            "synthetic-new-owner-password",
        )
        .stdin(Stdio::null())
        .output()?;
    successful(&output)?;
    assert!(String::from_utf8(output.stdout)?.contains("Password changed"));
    assert!(matches!(
        Vault::open(&path, PASSWORD),
        Err(cipherfs::core::Error::InvalidPassword)
    ));
    let reopened = Vault::open(&path, "synthetic-new-owner-password")?;
    assert_eq!(
        reopened.read_file("retained")?,
        b"synthetic changed-password content"
    );
    reopened.close()?;
    wait_exit(&mut owner.0).await?;
    assert!(!path.join("owner.json").exists());
    assert!(!path.join(".cipherfs-owner/local-api.token").exists());
    Ok(())
}

#[cfg(feature = "iroh-p2p")]
#[tokio::test(flavor = "multi_thread")]
async fn real_owner_peer_commands_exchange_signed_records_and_fetch_content() -> Result<()> {
    let root = tempfile::tempdir()?;
    let source_path = root.path().join("source");
    let replica_path = root.path().join("replica");
    let source = Vault::create(&source_path, PASSWORD)?;
    let pending = cipherfs::core::vault::PendingDevice::new("synthetic local IPC peer")?;
    let bundle = source.enroll_device(&pending.request()?)?;
    pending
        .complete(
            &replica_path,
            PASSWORD,
            &bundle,
            cipherfs::core::LogicalArtifactLimits::default(),
        )?
        .close()?;
    source.write_file("remote-body", b"synthetic local owner QUIC content")?;
    source.close()?;
    let _source_owner = start_owner(&source_path)?;
    let _replica_owner = start_owner(&replica_path)?;
    let client = LocalClient::discover(&source_path)?.ok_or("Missing source owner")?;
    let reply=client.json("POST","/local/command",Some(serde_json::json!({"op":"sync_peer","peer":null,"direct":true,"timeout_s":60,"port":0,"server":true}))).await?;
    let address = serde_json::to_string(&reply["report"]["node_addr"])?;
    let synced = cli(
        &replica_path,
        &[
            "sync",
            "connect",
            "--peer",
            &address,
            "--direct",
            "--timeout-s",
            "60",
        ],
    )?;
    successful(&synced)?;
    let report: serde_json::Value = serde_json::from_slice(&synced.stdout)?;
    assert_eq!(report["event"], "p2p_sync_completed");
    assert!(
        report["report"]["applied_segments_count"]
            .as_u64()
            .is_some_and(|count| count > 0)
    );
    let read = cli(
        &replica_path,
        &["get", "--source", "remote-body", "--target", "-"],
    )?;
    successful(&read)?;
    assert_eq!(read.stdout, b"synthetic local owner QUIC content");
    Ok(())
}

#[tokio::test]
async fn recovery_claim_commands_work_locally_and_through_owner() -> Result<()> {
    for owned in [false, true] {
        let root = tempfile::tempdir()?;
        let path = root.path().join("r");
        let (a, key) = Vault::create_with_recovery_key(root.path().join("a"), PASSWORD)?;
        let r = Vault::join_with_recovery_key(
            &path,
            PASSWORD,
            "r",
            &a.init_info()?,
            &key,
            &a.recovery_join_objects(cipherfs::core::LogicalArtifactLimits::default())?,
            cipherfs::core::LogicalArtifactLimits::default(),
        )?;
        drop(r);
        let owner = if owned {
            Some(start_owner(&path)?)
        } else {
            None
        };
        let output = cli(&path, &["recovery", "claim"])?;
        successful(&output)?;
        let reference: cipherfs::core::index::SegmentRef = serde_json::from_slice(&output.stdout)?;
        let output = cli(&path, &["recovery", "claims"])?;
        successful(&output)?;
        let claims: Vec<cipherfs::core::RecoveryClaimInfo> =
            serde_json::from_slice(&output.stdout)?;
        assert_eq!(claims[0].claim, reference);
        assert_eq!(claims[0].status, "notice");
        successful(&cli(&path, &["recovery", "auto-accept", "false"])?)?;
        assert!(!cli(&path, &["recovery", "activate"])?.status.success());
        let hash = cipherfs::core::index::KeyEpoch(reference.hash).to_string();
        successful(&cli(&path, &["recovery", "accept", &hash])?)?;
        assert!(!cli(&path, &["recovery", "object", &hash])?.status.success());
        drop(owner);
    }
    Ok(())
}

#[cfg(feature = "sync")]
#[tokio::test]
async fn volume_maintenance_commands_copy_verify_and_detach_through_the_live_owner() -> Result<()> {
    let root = capacity_owner_tempdir()?;
    let path = root.path().join("vault");
    let vault = Vault::create(&path, PASSWORD)?;
    let mut volumes = Vec::new();
    for index in 0..6 {
        let disk = root.path().join(format!("disk-{index}"));
        std::fs::create_dir(&disk)?;
        let volume = cipherfs::core::storage::VolumeConfig::new(disk.canonicalize()?);
        cipherfs::sync::volumes::set_volume_capacity_for_testing(
            &volume.path,
            Some(8 * 1024 * 1024),
        )
        .unwrap();
        volumes.push(volume);
    }
    let capacities = volumes
        .iter()
        .map(|volume| (volume.path.clone(), 8 * 1024 * 1024))
        .collect::<Vec<_>>();
    let config = cipherfs::sync::volumes::add_volume_store(
        &vault,
        volumes,
        2,
        cipherfs::core::ObjectNameEncoding::CURRENT,
    )?;
    vault.write_file("retained", b"owner maintenance keeps this body")?;
    let store = cipherfs::sync::open_store_for_vault(&vault, &config.location)?;
    for _ in 0..16 {
        let report = cipherfs::sync::VaultSyncEngine::new(&vault, store.as_ref())
            .with_publication_barrier(true)
            .synchronize()?;
        if report.uploaded_segments == 0
            && report.uploaded_packs == 0
            && report.waiting_for_content_segments == 0
            && !report.position_published
        {
            break;
        }
    }
    let file = vault.head("retained")?.file;
    let drain = vault
        .volume_placement(config.id, file)?
        .ok_or("Missing placement")?
        .volume_ids[0]
        .to_string();
    drop(store);
    vault.close()?;
    let _owner = start_capacity_owner(&path, &capacities)?;
    let id = config.id.to_string();
    let extra = root.path().join("extra");
    std::fs::create_dir(&extra)?;
    let extra = extra.to_str().ok_or("Non-UTF8 path")?;
    for args in [
        vec!["store", "volume", "repair", &id],
        vec!["store", "volume", "add", &id, "--dir", extra],
        vec!["store", "volume", "set-copies", &id, "3"],
        vec!["store", "volume", "drain", &id, &drain],
        vec!["store", "volume", "rebuild-map", &id],
    ] {
        let output = cli(&path, &args)?;
        successful(&output)?;
        let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        assert_eq!(report["complete"], true);
        assert_eq!(report["missing_paths"], serde_json::json!([]));
    }
    let output = cli(&path, &["get", "--source", "retained", "--target", "-"])?;
    successful(&output)?;
    assert_eq!(output.stdout, b"owner maintenance keeps this body");
    let report = cli(&path, &["fsck", "--verify-data"])?;
    successful(&report)?;
    Ok(())
}

#[cfg(feature = "sync")]
#[test]
fn interrupted_volume_drain_resumes_after_a_real_process_kill_without_deleting_objects()
-> Result<()> {
    use cipherfs::core::storage::VolumeConfig;
    use cipherfs::sync::{DirectoryObjectStore, ObjectStore, ObjectStoreLimits};
    let root = capacity_owner_tempdir()?;
    let path = root.path().join("vault");
    let vault = Vault::create(&path, PASSWORD)?;
    let mut volumes = Vec::new();
    for index in 0..6 {
        let disk = root.path().join(format!("disk-{index}"));
        std::fs::create_dir(&disk)?;
        let volume = VolumeConfig::new(disk.canonicalize()?);
        cipherfs::sync::volumes::set_volume_capacity_for_testing(
            &volume.path,
            Some(512 * 1024 * 1024),
        )
        .unwrap();
        volumes.push(volume);
    }
    let config = cipherfs::sync::volumes::add_volume_store(
        &vault,
        volumes.clone(),
        2,
        cipherfs::core::ObjectNameEncoding::CURRENT,
    )?;
    let mut random = 0x7a1b62cf905384d1u64;
    let mut bytes = Vec::with_capacity(64 * 1024 * 1024);
    while bytes.len() < bytes.capacity() {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        bytes.extend_from_slice(&random.to_le_bytes());
    }
    vault.write_file("large-retained", &bytes)?;
    let store = cipherfs::sync::open_store_for_vault(&vault, &config.location)?;
    let mut idle = false;
    for _ in 0..64 {
        let report = cipherfs::sync::VaultSyncEngine::new(&vault, store.as_ref())
            .with_publication_barrier(true)
            .synchronize()?;
        if report.uploaded_segments == 0
            && report.uploaded_packs == 0
            && report.waiting_for_content_segments == 0
            && !report.position_published
        {
            idle = true;
            break;
        }
    }
    assert!(idle);
    assert!(cipherfs::sync::volumes::set_volume_copies(&vault, config.id, 1)?.complete);
    let file = vault.head("large-retained")?.file;
    let volume_id = vault
        .volume_placement(config.id, file)?
        .ok_or("Missing placement")?
        .volume_ids[0];
    let mut source_index = None;
    for (index, volume) in volumes.iter().enumerate() {
        let descriptor = cipherfs::sync::volumes::read_volume_descriptor(&volume.path)?
            .ok_or("Missing descriptor")?;
        if descriptor.volume_id == volume_id {
            source_index = Some(index);
        } else {
            let directory = DirectoryObjectStore::open(&volume.path, ObjectStoreLimits::default())?;
            let page = directory.list("p/", None, 1000)?;
            assert!(page.next_after.is_none());
            for entry in page.entries {
                std::fs::remove_file(volume.path.join(entry.name))?;
            }
        }
    }
    let source_index = source_index.ok_or("Missing source volume")?;
    let before = volumes
        .iter()
        .map(|volume| {
            DirectoryObjectStore::open(&volume.path, ObjectStoreLimits::default())?
                .list("", None, 1000)
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    drop(store);
    vault.close()?;
    let capacities = volumes
        .iter()
        .map(|volume| (volume.path.clone(), 512 * 1024 * 1024))
        .collect::<Vec<_>>();
    let mut owner = start_capacity_owner(&path, &capacities)?;
    let id = config.id.to_string();
    let volume_id_text = volume_id.to_string();
    let mut child = Command::new(env!("CARGO_BIN_EXE_cipherfs"))
        .args(["store", "volume", "drain", &id, &volume_id_text, "--vault"])
        .arg(&path)
        .env("CIPHERFS_PASSWORD_SECRET", PASSWORD)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(60);
    let observed = loop {
        let mut copied = false;
        for (index, volume) in volumes
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != source_index)
        {
            let directory = DirectoryObjectStore::open(&volume.path, ObjectStoreLimits::default())?;
            if !directory.list("p/", None, 1)?.entries.is_empty() {
                copied = true;
                break;
            }
            let _ = index;
        }
        if copied {
            break true;
        }
        if child.try_wait()?.is_some() || Instant::now() > deadline {
            break false;
        }
        std::thread::sleep(Duration::from_millis(2));
    };
    if !observed {
        let _ = child.kill();
        let _ = child.wait();
        return Err("Drain ended before a physical copy could be interrupted".into());
    }
    // The real CLI forwards to this process, so kill the active mutation owner.
    owner.0.kill()?;
    assert!(!owner.0.wait()?.success());
    let _ = child.kill();
    let _ = child.wait();
    let resumed_owner = start_capacity_owner(&path, &capacities)?;
    let output = cli(&path, &["store", "volume", "drain", &id, &volume_id_text])?;
    successful(&output)?;
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report["complete"], true);
    drop(resumed_owner);
    let vault = Vault::open(&path, PASSWORD)?;
    assert_eq!(vault.read_file("large-retained")?, bytes);
    assert!(
        !vault
            .volume_placement(config.id, file)?
            .ok_or("Missing resumed map")?
            .volume_ids
            .contains(&volume_id)
    );
    assert_eq!(vault.fsck(true)?.staged_reference_count, 0);
    for (index, volume) in volumes.iter().enumerate() {
        let directory = DirectoryObjectStore::open(&volume.path, ObjectStoreLimits::default())?;
        let after = directory.list("", None, 1000)?;
        assert!(after.next_after.is_none());
        for old in &before[index].entries {
            assert!(
                after
                    .entries
                    .iter()
                    .any(|entry| entry.name == old.name && entry.size_bytes == old.size_bytes),
                "Interrupted maintenance removed {}",
                old.name
            );
        }
    }
    Ok(())
}
