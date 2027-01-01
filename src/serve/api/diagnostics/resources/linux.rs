//! Passive procfs/sysfs counters. Never open a business root or device node.
use serde_json::{Value, json};
use std::{collections::BTreeSet, io::Read, path::Path};

fn text(path: &Path) -> Option<String> {
    let mut result = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(16_385)
        .read_to_string(&mut result)
        .ok()?;
    (result.len() <= 16_384).then_some(result)
}

fn field(text: &str, name: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        line.strip_prefix(name)?
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    })
}

fn process() -> Option<Value> {
    let io = text(Path::new("/proc/self/io"))?;
    let status = text(Path::new("/proc/self/status"))?;
    Some(json!({"read_length_bytes":field(&io,"read_bytes:"),
        "written_length_bytes":field(&io,"write_bytes:"),
        "resident_size_bytes":field(&status,"VmRSS:").and_then(|n|n.checked_mul(1024))}))
}

fn statistics(text: &str) -> Option<(u64, u64)> {
    let fields: Vec<_> = text
        .split_whitespace()
        .take(17)
        .map(str::parse::<u64>)
        .collect::<Result<_, _>>()
        .ok()?;
    // Kernel block/stat sectors are always 512 bytes, including 4K-native disks.
    Some((
        fields.get(2)?.checked_mul(512)?,
        fields.get(6)?.checked_mul(512)?,
    ))
}

fn device(path: &Path) -> Option<Value> {
    let numbers = text(&path.join("dev"))?;
    let numbers = numbers.trim();
    let (major, minor) = numbers.split_once(':')?;
    major.parse::<u32>().ok()?;
    minor.parse::<u32>().ok()?;
    let (read, written) = statistics(&text(&path.join("stat"))?)?;
    let canonical = path.canonicalize().ok()?;
    let parent = if path.join("partition").exists() {
        canonical.parent()
    } else {
        None
    };
    let parent_id = parent
        .and_then(|p| text(&p.join("dev")))
        .map(|n| format!("linux:{}", n.trim()));
    let diskseq = text(&path.join("diskseq"))
        .or_else(|| parent.and_then(|p| text(&p.join("diskseq"))))
        .and_then(|n| n.trim().parse::<u64>().ok());
    Some(json!({"device_id":format!("linux:{numbers}"),
        "device_name":canonical.file_name()?.to_str()?, "bsd_name":null,
        "parent_block_device_id":parent_id,"counter_generation_id":diskseq,
        "read_length_bytes":read,"written_length_bytes":written}))
}

pub(super) fn collect() -> Value {
    let mut paths = Vec::new();
    // Prioritize observed volume devices before unrelated loop/virtual devices.
    #[cfg(feature = "sync")]
    {
        let requested: BTreeSet<_> = cipherfs::sync::volumes::performance_snapshot()
            .volumes
            .into_iter()
            .filter_map(|volume| volume.block_device_id)
            .filter_map(|id| id.strip_prefix("linux:").map(str::to_owned))
            .collect();
        paths.extend(
            requested
                .into_iter()
                .map(|id| std::path::PathBuf::from("/sys/dev/block").join(id)),
        );
    }
    let available = std::fs::read_dir("/sys/class/block");
    let accessible = available.is_ok();
    let mut truncated = false;
    if let Ok(entries) = available {
        // The kernel namespace is bounded even if device enumeration is large.
        for (index, entry) in entries.take(257).enumerate() {
            if index == 256 {
                truncated = true;
                break;
            }
            if let Ok(entry) = entry {
                paths.push(entry.path());
            }
        }
    }
    let mut seen = BTreeSet::new();
    let mut devices = Vec::new();
    for path in paths {
        let Some(row) = device(&path) else {
            continue;
        };
        if !seen.insert(row["device_id"].as_str().unwrap_or_default().to_owned()) {
            continue;
        }
        if devices.len() == 64 {
            truncated = true;
            break;
        }
        devices.push(row);
    }
    json!({"status":"observed","source":"linux_procfs_and_sysfs",
        "owner_process":process(),"block_devices_status":if accessible{"observed"}else{"unavailable"},
        "block_devices":devices,"device_list_truncated":truncated})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn kernel_sectors_and_incomplete_or_overflowing_samples() {
        assert_eq!(statistics("1 2 3 4 5 6 7 8 9 10 11"), Some((1536, 3584)));
        assert_eq!(statistics("1 2 3"), None);
        assert_eq!(statistics("1 2 18446744073709551615 4 5 6 7"), None);
        let sample = collect();
        assert_eq!(sample["status"], "observed");
        assert!(
            sample["block_devices"]
                .as_array()
                .is_some_and(|devices| devices.len() <= 64)
        );
    }
}
