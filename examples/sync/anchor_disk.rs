//! Linux-only diagnostics for a disposable synthetic anchor chain.
use serde_json::json;
use std::{
    collections::{BTreeMap, HashSet},
    fs, io,
    os::unix::fs::MetadataExt,
    path::Path,
    sync::mpsc,
    time::Duration,
};

type Sample = BTreeMap<String, u64>;

fn scan(root: &Path) -> io::Result<Sample> {
    let mut totals = Sample::new();
    let mut seen = HashSet::new();
    let mut add = |meta: fs::Metadata, group: String| {
        if meta.is_file() && seen.insert((meta.dev(), meta.ino())) {
            *totals.entry(group).or_default() += meta.blocks() * 512;
        }
    };
    let mut dirs = vec![root.to_owned()];
    while let Some(dir) = dirs.pop() {
        let entries = match fs::read_dir(&dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            other => other?,
        };
        for entry in entries {
            let entry = entry?;
            let meta = match entry.metadata() {
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                other => other?,
            };
            let path = entry.path();
            if meta.is_dir() {
                dirs.push(path);
                continue;
            }
            let relative = path.strip_prefix(root).map_err(io::Error::other)?;
            let mut parts = relative.iter();
            let group = match (
                parts.next().and_then(|s| s.to_str()),
                parts.next().and_then(|s| s.to_str()),
            ) {
                (Some(role @ ("full" | "partial" | "cold")), Some(name)) => {
                    let kind = match name {
                        "metadata.redb" => "primary",
                        "checkpoint-bootstrap" => "bootstrap",
                        "checkpoint-publications" => "publications",
                        _ => "other",
                    };
                    format!("{role}_{kind}")
                }
                (Some(name @ ("volume" | "store")), _) => name.to_owned(),
                _ => "fixture".to_owned(),
            };
            add(meta, group);
        }
    }
    for fd in fs::read_dir("/proc/self/fd")? {
        match fs::metadata(fd?.path()) {
            Ok(meta) if meta.nlink() == 0 => add(meta, "unlinked".to_owned()),
            Ok(_) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
        }
    }
    totals.insert("total".to_owned(), totals.values().sum());
    Ok(totals)
}

pub(super) fn measure(root: &Path, run: impl FnOnce() -> super::Result<()>) -> super::Result<()> {
    std::thread::scope(|scope| {
        let (tx, rx) = mpsc::channel::<()>();
        let sampler = scope.spawn(move || -> io::Result<_> {
            let mut phases = BTreeMap::<String, (usize, Sample)>::new();
            loop {
                let stage = match fs::read_to_string(root.join("phase")) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => "setup".to_owned(),
                    other => other?,
                };
                let (count, maxima) = phases.entry(stage).or_default();
                *count += 1;
                for (key, value) in scan(root)? {
                    let peak = maxima.entry(key).or_default();
                    *peak = (*peak).max(value);
                }
                if !matches!(
                    rx.recv_timeout(Duration::from_millis(5)),
                    Err(mpsc::RecvTimeoutError::Timeout)
                ) {
                    return Ok(phases);
                }
            }
        });
        let result = run();
        drop(tx);
        let peaks = sampler.join().map_err(|_| "Disk sampler panicked")??;
        eprintln!(
            "{}",
            json!({"disk_samples":peaks, "sleep_ms":5, "final":scan(root)?})
        );
        result
    })
}
