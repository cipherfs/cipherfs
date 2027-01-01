//! Real kernel acceptance for buffered handles; run in the pinned FUSE container.

// An example reports what it did on the terminal.
#![allow(clippy::print_stdout, clippy::print_stderr)]

#[cfg(all(target_os = "linux", feature = "fuse"))]
mod linux {
    use cipherfs::core::{Vault, audit::*};
    use cipherfs::fuse::{EncryptedFuse, FuseMount, MountBackend};
    use std::{
        fs,
        io::{self, Read, Seek, SeekFrom, Write},
        path::Path,
        process::Command,
        time::{Duration, Instant},
    };
    type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
    const GIB_BYTES: u64 = 1_073_741_824;
    const RSS_LIMIT_BYTES: u64 = 536_870_912;

    struct Source {
        reader: blake3::OutputReader,
        remaining_bytes: u64,
    }
    impl Source {
        fn new(length_bytes: u64) -> Self {
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"cipherfs adaptive handle acceptance source v1");
            Self {
                reader: hasher.finalize_xof(),
                remaining_bytes: length_bytes,
            }
        }
    }
    impl Read for Source {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            let count = output.len().min(self.remaining_bytes as usize);
            self.reader.fill(&mut output[..count]);
            self.remaining_bytes -= count as u64;
            Ok(count)
        }
    }
    struct Verify {
        source: Source,
        verified_bytes: u64,
    }
    impl Write for Verify {
        fn write(&mut self, input: &[u8]) -> io::Result<usize> {
            let mut expected = vec![0; input.len()];
            self.source.read_exact(&mut expected)?;
            assert_eq!(
                input, expected,
                "Plaintext differs at {}",
                self.verified_bytes
            );
            self.verified_bytes += input.len() as u64;
            Ok(input.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    fn rss_bytes() -> Result<u64> {
        let status = fs::read_to_string("/proc/self/status")?;
        let kib = status
            .lines()
            .find(|line| line.starts_with("VmHWM:"))
            .and_then(|line| line.split_whitespace().nth(1))
            .ok_or("Linux peak RSS absent")?
            .parse::<u64>()?;
        Ok(kib * 1024)
    }
    fn copy_read_window(root: &Path) -> Result<std::path::PathBuf> {
        let source = root.join("copy_read_window.c");
        let library = root.join("copy_read_window.so");
        fs::write(&source, include_str!("support/copy_read_window.c"))?;
        assert!(
            Command::new("cc")
                .args([
                    "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC"
                ])
                .arg(&source)
                .arg("-o")
                .arg(&library)
                .arg("-ldl")
                .status()?
                .success()
        );
        Ok(library)
    }
    // Diagnostic only: find the installed cp's request sizes without changing mount options.
    fn cp_profile() -> Result {
        for sparse in ["never", "auto", "always", "windowed"] {
            let root = tempfile::tempdir()?;
            let source_path = root.path().join("source");
            io::copy(
                &mut Source::new(8 * 1024 * 1024),
                &mut fs::File::create(&source_path)?,
            )?;
            let vault = Vault::create(root.path().join("vault"), "public-acceptance-password")?;
            let mut config = vault.audit_config()?;
            config
                .mode_overrides
                .insert(AuditEntryPoint::Fuse, AuditMode::Required);
            vault.set_audit_config(config)?;
            let mountpoint = root.path().join("mount");
            fs::create_dir(&mountpoint)?;
            let session = FuseMount::new(EncryptedFuse::with_vault(vault.clone()))
                .backend(MountBackend::Kernel)
                .mount_point(&mountpoint)?
                .mount()?
                .spawn()?;
            let mut copy = Command::new("cp");
            copy.arg("--reflink=never");
            if sparse == "windowed" {
                copy.arg("--sparse=never")
                    .env("LD_PRELOAD", copy_read_window(root.path())?);
            } else {
                copy.arg(format!("--sparse={sparse}"));
            }
            assert!(
                copy.arg(&source_path)
                    .arg(mountpoint.join("copy"))
                    .status()?
                    .success()
            );
            vault.flush_audit()?;
            let (mut requests_count, mut input_bytes, mut max_write_bytes) = (0u64, 0u64, 0u64);
            for (_, bytes) in vault.local_audit_query_objects()? {
                for event in vault.decode_audit_segment(&bytes)?.events {
                    if event.operation_layer == AuditOperationLayer::Frontend
                        && event.operation == AuditOperation::Write
                        && event.event_kind == AuditEventKind::OperationFinished
                    {
                        if let Some(count) = event.input_bytes.filter(|count| *count != 0) {
                            requests_count += 1;
                            input_bytes += count;
                            max_write_bytes = max_write_bytes.max(count);
                        }
                    }
                }
            }
            println!(
                "{}",
                serde_json::json!({"diagnostic":"cp_profile", "sparse":sparse, "input_bytes":input_bytes, "requests_count":requests_count, "max_write_bytes":max_write_bytes})
            );
            drop(session);
            vault.close()?;
        }
        Ok(())
    }
    fn copy_acceptance(root: &Path) -> Result {
        let source_path = root.join("source");
        let mut source_file = fs::File::create(&source_path)?;
        io::copy(&mut Source::new(GIB_BYTES), &mut source_file)?;
        source_file.sync_all()?;
        drop(source_file);
        let vault = Vault::create(root.join("vault"), "public-acceptance-password")?;
        let mut config = vault.audit_config()?;
        config
            .mode_overrides
            .insert(AuditEntryPoint::Fuse, AuditMode::Required);
        vault.set_audit_config(config)?;
        let mountpoint = root.join("mount");
        fs::create_dir(&mountpoint)?;
        let session = FuseMount::new(EncryptedFuse::with_vault(vault.clone()))
            .backend(MountBackend::Kernel)
            .mount_point(&mountpoint)?
            .mount()?
            .spawn()?;
        let start = Instant::now();
        let status = Command::new("cp")
            .args(["--reflink=never", "--sparse=never"])
            .env("LD_PRELOAD", copy_read_window(root)?)
            .arg(&source_path)
            .arg(mountpoint.join("copied"))
            .status()?;
        assert!(status.success(), "Actual cp failed: {status}");
        vault.flush_pending_records()?;
        assert_eq!(vault.file_history("copied")?.len(), 1);
        let copy_units_count = vault.content_units("copied")?.len();
        let index_segment_bytes: usize = vault
            .export_segments_since(&[])?
            .iter()
            .map(|(_, bytes)| bytes.len())
            .sum();
        assert!((index_segment_bytes as u64) < GIB_BYTES / 100);
        let mut verify = Verify {
            source: Source::new(GIB_BYTES),
            verified_bytes: 0,
        };
        assert_eq!(vault.read_to_writer("copied", &mut verify)?, GIB_BYTES);
        assert_eq!(verify.verified_bytes, GIB_BYTES);
        eprintln!(
            "{}",
            serde_json::json!({"phase":"cp_body_verified", "body_bytes":GIB_BYTES, "versions_count":1, "units_count":copy_units_count, "index_segment_bytes":index_segment_bytes})
        );
        vault.flush_audit()?;
        let (mut write_requests_count, mut input_bytes, mut max_write_bytes) = (0u64, 0u64, 0u64);
        for (_, bytes) in vault.local_audit_query_objects()? {
            for event in vault.decode_audit_segment(&bytes)?.events {
                if event.operation_layer == AuditOperationLayer::Frontend
                    && event.operation == AuditOperation::Write
                    && event.event_kind == AuditEventKind::OperationFinished
                    && event.input_bytes.is_some_and(|count| count != 0)
                {
                    let count = event.input_bytes.ok_or("Write byte count missing")?;
                    assert!(count <= 131_072, "Unexpected kernel write size: {count}");
                    write_requests_count += 1;
                    input_bytes += count;
                    max_write_bytes = max_write_bytes.max(count);
                }
            }
        }
        assert_eq!(input_bytes, GIB_BYTES);
        assert_eq!(max_write_bytes, 131_072);
        assert_eq!(write_requests_count, GIB_BYTES / 131_072);
        drop(session);
        vault.write_from_reader("streamed", Source::new(GIB_BYTES))?;
        assert_eq!(vault.content_units("streamed")?.len(), copy_units_count);
        vault.flush_pending_records()?;
        let report = vault.fsck(true)?;
        assert_eq!(report.staged_reference_count, 0);
        assert_eq!(report.pending_record_count, 0);
        assert_eq!(report.missing_unit_count, 0);
        let peak_rss_bytes = rss_bytes()?;
        assert!(
            peak_rss_bytes <= RSS_LIMIT_BYTES,
            "Client RSS: {peak_rss_bytes}"
        );
        println!(
            "{}",
            serde_json::json!({"scenario":"cp", "body_bytes":GIB_BYTES, "versions_count":1, "units_count":copy_units_count, "index_segment_bytes":index_segment_bytes, "write_requests_count":write_requests_count, "max_write_bytes":max_write_bytes, "input_bytes":input_bytes, "peak_rss_bytes":peak_rss_bytes, "elapsed_ms":start.elapsed().as_millis()})
        );
        vault.close()?;
        Ok(())
    }

    fn random_acceptance(root: &Path) -> Result {
        const BODY_BYTES: usize = 16 * 1024 * 1024;
        let vault = Vault::create(root.join("vault"), "public-acceptance-password")?;
        let mut expected = vec![0; BODY_BYTES];
        Source::new(BODY_BYTES as u64).read_exact(&mut expected)?;
        vault.write_file("random", &expected)?;
        let mountpoint = root.join("mount");
        fs::create_dir(&mountpoint)?;
        let session = FuseMount::new(EncryptedFuse::with_vault(vault.clone()))
            .backend(MountBackend::Kernel)
            .mount_point(&mountpoint)?
            .mount()?
            .spawn()?;
        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(mountpoint.join("random"))?;
        let mut state = 0x374a_32de_1c54_725au64;
        for index in 0..10_000u64 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let offset_bytes = (state as usize % (BODY_BYTES / 4096)) * 4096;
            let patch = vec![(index % 251) as u8; 4096];
            file.seek(SeekFrom::Start(offset_bytes as u64))?;
            file.write_all(&patch)?;
            expected[offset_bytes..offset_bytes + patch.len()].copy_from_slice(&patch);
        }
        file.sync_all()?;
        drop(file);
        let versions_count = vault.file_history("random")?.len();
        assert!(
            versions_count <= 2,
            "Random writes created {versions_count} versions"
        );
        assert_eq!(vault.read_file("random")?, expected);
        assert_eq!(fs::read(mountpoint.join("random"))?, expected);
        drop(session);
        // The final fsck checks a fully published snapshot after local readback.
        vault.flush_pending_records()?;
        let report = vault.fsck(true)?;
        assert_eq!(report.staged_reference_count, 0);
        assert_eq!(report.pending_record_count, 0);
        assert_eq!(report.missing_unit_count, 0);
        let peak_rss_bytes = rss_bytes()?;
        assert!(peak_rss_bytes <= RSS_LIMIT_BYTES);
        println!(
            "{}",
            serde_json::json!({"scenario":"random", "body_bytes":BODY_BYTES, "writes_count":10_000, "write_bytes":4096, "fsync_count":1, "versions_count":versions_count, "peak_rss_bytes":peak_rss_bytes})
        );
        vault.close()?;
        Ok(())
    }

    fn crash_child(root: &Path) -> Result {
        let vault = Vault::create(root.join("vault"), "public-acceptance-password")?;
        let mountpoint = root.join("mount");
        fs::create_dir(&mountpoint)?;
        let _session = FuseMount::new(EncryptedFuse::with_vault(vault.clone()))
            .backend(MountBackend::Kernel)
            .mount_point(&mountpoint)?
            .mount()?
            .spawn()?;
        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(mountpoint.join("crash"))?;
        file.write_all(&vec![31; 131_072])?;
        file.sync_all()?;
        file.seek(SeekFrom::Start(0))?;
        let buffer = vec![73; 131_072];
        for _ in 0..4096 {
            file.write_all(&buffer)?;
        }
        assert_eq!(vault.read_file("crash")?, vec![31; 131_072]);
        let peak_rss_bytes = rss_bytes()?;
        assert!(peak_rss_bytes <= RSS_LIMIT_BYTES);
        fs::write(root.join("ready"), peak_rss_bytes.to_string())?;
        loop {
            std::thread::park();
        }
    }
    fn crash_acceptance(root: &Path) -> Result {
        // Cargo may relink this shared output during a long acceptance run.
        // Re-exec the running inode even if its original pathname was replaced.
        let mut child = Command::new("/proc/self/exe")
            .arg("crash-child")
            .arg(root)
            .spawn()?;
        let deadline = Instant::now() + Duration::from_secs(300);
        while !root.join("ready").exists() {
            assert!(
                child.try_wait()?.is_none(),
                "Crash writer exited before its ready barrier"
            );
            assert!(
                Instant::now() < deadline,
                "Crash writer did not reach its ready barrier"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let child_peak_rss_bytes = fs::read_to_string(root.join("ready"))?.parse::<u64>()?;
        child.kill()?;
        assert!(
            Command::new("umount")
                .args(["-f", "-l"])
                .arg(root.join("mount"))
                .status()?
                .success()
        );
        assert!(!child.wait()?.success());
        let vault = Vault::open(root.join("vault"), "public-acceptance-password")?;
        assert_eq!(vault.read_file("crash")?, vec![31; 131_072]);
        // Check recovered local durability before requesting a published snapshot.
        vault.flush_pending_records()?;
        let report = vault.fsck(true)?;
        assert_eq!(report.staged_reference_count, 0);
        assert_eq!(report.pending_record_count, 0);
        assert_eq!(report.missing_unit_count, 0);
        assert_eq!(vault.file_history("crash")?.len(), 1);
        println!(
            "{}",
            serde_json::json!({"scenario":"kill", "unflushed_bytes":GIB_BYTES / 2, "flushed_bytes":131_072, "versions_count":1, "fsck_staged_count":report.staged_reference_count, "child_peak_rss_bytes":child_peak_rss_bytes})
        );
        vault.close()?;
        Ok(())
    }
    pub(super) fn run() -> Result {
        let args: Vec<_> = std::env::args_os().collect();
        if args.get(1).is_some_and(|value| value == "crash-child") {
            return crash_child(Path::new(args.get(2).ok_or("Crash root missing")?));
        }
        if args.get(1).is_some_and(|value| value == "cp-profile") {
            return cp_profile();
        }
        if args.get(1).is_some_and(|value| value == "crash-only") {
            let root = tempfile::tempdir()?;
            return crash_acceptance(root.path());
        }
        for scenario in [copy_acceptance, random_acceptance, crash_acceptance] {
            let root = tempfile::tempdir()?;
            scenario(root.path())?;
        }
        Ok(())
    }
}

#[cfg(all(target_os = "linux", feature = "fuse"))]
fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    linux::run()
}
#[cfg(not(all(target_os = "linux", feature = "fuse")))]
fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    Err("Requires the pinned Linux FUSE container".into())
}
