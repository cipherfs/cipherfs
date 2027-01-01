//! Copy a staged writer fixture into a new destination.
//! Use `--wide SOURCE TARGET` after generating SOURCE with
//! `CIPHERFS_STORE_EXPORT_WIDE=1` and `CIPHERFS_STORE_EXPORT_FIXTURE_PATH`.
use std::{collections::BTreeMap, path::Path};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if let [flag, fixture] = args.as_slice()
        && flag == "--seal"
    {
        return seal(Path::new(fixture));
    }
    let (wide, args) = if args.first().is_some_and(|arg| arg == "--wide") {
        (true, &args[1..])
    } else {
        (false, args.as_slice())
    };
    if args.len() != 2 {
        return Err("Expected [--wide] SOURCE TARGET".into());
    }
    let source = Path::new(&args[0]);
    let target = Path::new(&args[1]);
    if wide {
        let descriptor: serde_json::Value =
            serde_json::from_slice(&std::fs::read(source.join("store/cipherfs-store.json"))?)?;
        if descriptor["sequence_shard_chars"] != 12 || descriptor["hash_shard_chars"] != 2 {
            return Err("Wide fixture requires sequence width 12 and hash width 2".into());
        }
    }
    if target.starts_with(env!("CARGO_MANIFEST_DIR")) {
        let tracked = std::process::Command::new("git")
            .args(["ls-files", "--"])
            .arg(target)
            .output()?;
        if !tracked.status.success() || !tracked.stdout.is_empty() {
            return Err("Refusing to replace a Git-tracked fixture".into());
        }
    }
    std::fs::create_dir(target)?;
    fn copy(
        source: &Path,
        target: &Path,
        root: &Path,
        hashes: &mut BTreeMap<String, String>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if source.is_dir() {
            std::fs::create_dir_all(target)?;
            for entry in std::fs::read_dir(source)? {
                let entry = entry?;
                copy(&entry.path(), &target.join(entry.file_name()), root, hashes)?;
            }
        } else {
            let bytes = std::fs::read(source)?;
            std::fs::write(target, &bytes)?;
            hashes.insert(
                target
                    .strip_prefix(root)?
                    .to_string_lossy()
                    .replace('\\', "/"),
                blake3::hash(&bytes).to_hex().to_string(),
            );
        }
        Ok(())
    }
    let mut hashes = BTreeMap::new();
    for name in [
        "store",
        "plaintext",
        "recovery-key.txt",
        "init-info.json",
        "empty-directories.txt",
    ] {
        copy(&source.join(name), &target.join(name), target, &mut hashes)?;
    }
    std::fs::write(
        target.join("hashes.json"),
        serde_json::to_vec_pretty(&hashes)?,
    )?;
    Ok(())
}

/// Seal a new staging tree and print the digest used by independent readers.
fn seal(root: &Path) -> Result<(), Box<dyn std::error::Error>> {
    fn visit(
        root: &Path,
        directory: &Path,
        hashes: &mut BTreeMap<String, String>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        for entry in std::fs::read_dir(directory)? {
            let entry = entry?;
            let path = entry.path();
            let kind = entry.file_type()?;
            if kind.is_dir() {
                visit(root, &path, hashes)?;
            } else if kind.is_file() {
                let relative = path
                    .strip_prefix(root)?
                    .to_str()
                    .ok_or("Non-UTF-8 fixture path")?;
                if relative == "hashes.json" {
                    continue;
                }
                hashes.insert(
                    relative.replace('\\', "/"),
                    blake3::hash(&std::fs::read(path)?).to_hex().to_string(),
                );
            } else {
                return Err("Fixture must contain only ordinary files and directories".into());
            }
        }
        Ok(())
    }

    use std::io::Write;
    let mut hashes = BTreeMap::new();
    let manifest = root.join("hashes.json");
    visit(root, root, &mut hashes)?;
    let bytes = serde_json::to_vec_pretty(&hashes)?;
    let digest = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&manifest)
    {
        Ok(mut output) => {
            output.write_all(&bytes)?;
            blake3::hash(&bytes)
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let existing = std::fs::read(&manifest)?;
            let recorded: BTreeMap<String, String> = serde_json::from_slice(&existing)?;
            if recorded != hashes {
                return Err("Existing fixture manifest differs from generated manifest".into());
            }
            blake3::hash(&existing)
        }
        Err(error) => return Err(error.into()),
    };
    writeln!(std::io::stdout().lock(), "{}", digest.to_hex())?;
    Ok(())
}
