//! Where an object lives inside one store.
//!
//! An object name is fixed text: its shard directories are always written
//! with the default widths. A store declares its own widths in
//! `cipherfs-store.json`, and the path of an object in that store is the name
//! with the shard directories rewritten at those widths. Names and paths sort
//! in the same order for every width, so listing pages and cursors carry over.
//!
//! Everything here works on text and knows nothing about a transport.

/// Hex digits of a sequence or slot in a name.
const SEQUENCE_DIGITS: usize = 16;
/// Shard width every name is written with.
pub const DEFAULT_SEQUENCE_SHARD_DIGITS: u8 = 13;
/// Leading hash characters that name the shard of checkpoint data in a name.
pub const DEFAULT_HASH_SHARD_CHARS: u8 = 1;

const NAME_SEQUENCE_SHARD: usize = DEFAULT_SEQUENCE_SHARD_DIGITS as usize;
const NAME_HASH_SHARD: usize = DEFAULT_HASH_SHARD_CHARS as usize;

/// Shard widths of one store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "StoreLayoutWidths")]
pub struct StoreLayout {
    #[serde(rename = "sequence_shard_chars")]
    sequence_shard_chars: u8,
    hash_shard_chars: u8,
}

/// Serialized form; deserialization goes through `StoreLayout::new`.
#[derive(serde::Deserialize)]
struct StoreLayoutWidths {
    #[serde(rename = "sequence_shard_chars")]
    sequence_shard_chars: u64,
    hash_shard_chars: u64,
}

impl TryFrom<StoreLayoutWidths> for StoreLayout {
    type Error = &'static str;

    fn try_from(widths: StoreLayoutWidths) -> Result<Self, Self::Error> {
        Self::new(widths.sequence_shard_chars, widths.hash_shard_chars)
            .ok_or("Store layout widths are outside the supported ranges")
    }
}

impl Default for StoreLayout {
    fn default() -> Self {
        Self {
            sequence_shard_chars: DEFAULT_SEQUENCE_SHARD_DIGITS,
            hash_shard_chars: DEFAULT_HASH_SHARD_CHARS,
        }
    }
}

impl StoreLayout {
    /// Widths a store may declare: 12 to 15 sequence digits (65,536 down to
    /// 16 objects per directory) and 0 to 2 hash characters (flat, 32 or
    /// 1,024 directories). Anything else is `None`.
    pub fn new(sequence_shard_chars: u64, hash_shard_chars: u64) -> Option<Self> {
        if !(12..=15).contains(&sequence_shard_chars) || hash_shard_chars > 2 {
            return None;
        }
        Some(Self {
            sequence_shard_chars: sequence_shard_chars as u8,
            hash_shard_chars: hash_shard_chars as u8,
        })
    }

    /// Hex digits of a sequence that name its shard directory.
    pub fn sequence_shard_digits(&self) -> u8 {
        self.sequence_shard_chars
    }

    /// Hash characters that name the shard directory of checkpoint data.
    pub fn hash_shard_chars(&self) -> u8 {
        self.hash_shard_chars
    }

    /// Path of the object named `name` in a store with this layout. `None`
    /// when a sharded name does not have the shape of a name.
    pub fn path_of(&self, name: &str) -> Option<String> {
        Self::convert(
            name,
            NAME_SEQUENCE_SHARD,
            NAME_HASH_SHARD,
            usize::from(self.sequence_shard_chars),
            usize::from(self.hash_shard_chars),
        )
    }

    /// Name of the object stored at `path`. `None` when a shard directory
    /// does not match the file below it.
    pub fn name_of(&self, path: &str) -> Option<String> {
        Self::convert(
            path,
            usize::from(self.sequence_shard_chars),
            usize::from(self.hash_shard_chars),
            NAME_SEQUENCE_SHARD,
            NAME_HASH_SHARD,
        )
    }

    fn convert(
        text: &str,
        from_digits: usize,
        from_chars: usize,
        to_digits: usize,
        to_chars: usize,
    ) -> Option<String> {
        if !text.is_ascii() {
            return None;
        }
        let parts: Vec<&str> = text.split('/').collect();
        match parts[0] {
            "i" | "a" | "c" | "p" => {
                let [kind, device, shard, file] = parts[..] else {
                    return None;
                };
                let sequence = leading_sequence(file)?;
                if shard != &sequence[..from_digits] {
                    return None;
                }
                Some(format!("{kind}/{device}/{}/{file}", &sequence[..to_digits]))
            }
            "k" | "r" => {
                let kind = parts[0];
                let file = if from_chars == 0 {
                    let [_, file] = parts[..] else {
                        return None;
                    };
                    file
                } else {
                    let [_, shard, file] = parts[..] else {
                        return None;
                    };
                    if shard != hash_text(file)?.get(..from_chars)? {
                        return None;
                    }
                    file
                };
                let hash = hash_text(file)?;
                if to_chars == 0 {
                    Some(format!("{kind}/{file}"))
                } else {
                    Some(format!("{kind}/{}/{file}", hash.get(..to_chars)?))
                }
            }
            _ => Some(text.to_owned()),
        }
    }

    /// Path text for a listing prefix or cursor given as name text. The
    /// input may end anywhere inside a name. For every object name `n`:
    /// `n` starts with `text` exactly when its path starts with the result,
    /// and for a cursor of the forms this crate builds (a whole name, or a
    /// position followed by `~`) `n > text` exactly when its path sorts
    /// after the result.
    ///
    /// Index tail names (`.open-<first>`) are never listed by prefix, so a
    /// truncated tail name is not translated exactly; a whole one is.
    pub fn path_prefix_of(&self, text: &str) -> String {
        if !text.is_ascii() {
            return text.to_owned();
        }
        let digits = usize::from(self.sequence_shard_chars);
        let chars = usize::from(self.hash_shard_chars);
        let Some((kind, rest)) = text.split_once('/') else {
            return text.to_owned();
        };
        match kind {
            "i" | "a" | "c" | "p" => {
                let Some((device, rest)) = rest.split_once('/') else {
                    return text.to_owned();
                };
                let Some((shard, file)) = rest.split_once('/') else {
                    // The text ends inside the shard directory of the name.
                    let run = hex_run(rest);
                    if run.len() <= digits {
                        return text.to_owned();
                    }
                    return format!("{kind}/{device}/{}/{rest}", &run[..digits]);
                };
                if shard.len() != NAME_SEQUENCE_SHARD || hex_run(shard).len() != shard.len() {
                    return text.to_owned();
                }
                let body = file.strip_prefix(".open-").unwrap_or(file);
                let run = hex_run(body);
                let run = &run[..run.len().min(SEQUENCE_DIGITS)];
                let suffix = &body[run.len()..];
                let known = if run.len() >= shard.len() { run } else { shard };
                if known.len() < digits {
                    // The directory needs more digits than the text gives.
                    return format!("{kind}/{device}/{known}{suffix}");
                }
                if run.len() < shard.len() && digits < shard.len() {
                    // The directory is wider than the name's shard; the file
                    // part has to pin the digits the directory no longer does.
                    return format!("{kind}/{device}/{}/{shard}{suffix}", &shard[..digits]);
                }
                format!("{kind}/{device}/{}/{file}", &known[..digits])
            }
            "k" | "r" => {
                let Some((shard, file)) = rest.split_once('/') else {
                    if rest.is_empty() || chars > 0 {
                        return text.to_owned();
                    }
                    return format!("{kind}/b3-{rest}");
                };
                let hash = file
                    .strip_prefix("b3-")
                    .map(|hash| hash.split('-').next().unwrap_or(hash))
                    .filter(|hash| hash.len() >= shard.len())
                    .unwrap_or(shard);
                if chars == 0 {
                    if file.len() < 3 + shard.len() {
                        return format!("{kind}/b3-{shard}");
                    }
                    return format!("{kind}/{file}");
                }
                if hash.len() < chars {
                    return format!("{kind}/{hash}");
                }
                format!("{kind}/{}/{file}", &hash[..chars])
            }
            _ => text.to_owned(),
        }
    }
}

/// Leading lower-case hex characters of `text`.
fn hex_run(text: &str) -> &str {
    let end = text
        .bytes()
        .position(|byte| !(byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
        .unwrap_or(text.len());
    &text[..end]
}

/// The 16 hex digits that start a sharded file name, after `.open-` if present.
fn leading_sequence(file: &str) -> Option<&str> {
    let body = file.strip_prefix(".open-").unwrap_or(file);
    let sequence = body.get(..SEQUENCE_DIGITS)?;
    (hex_run(sequence).len() == SEQUENCE_DIGITS).then_some(sequence)
}

/// Hash text of a `b3-<hash>-<length:08x>` file name.
fn hash_text(file: &str) -> Option<&str> {
    let hash = file.strip_prefix("b3-")?.split('-').next()?;
    (hash.len() >= 2).then_some(hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE32: &[u8] = b"0123456789abcdefghjkmnpqrstvwxyz";

    #[test]
    fn deserialization_refuses_widths_outside_the_ranges() {
        let layout = StoreLayout::new(14, 2).unwrap();
        let text = serde_json::to_string(&layout).unwrap();
        assert_eq!(serde_json::from_str::<StoreLayout>(&text).unwrap(), layout);
        for text in [
            r#"{"sequence_shard_chars":11,"hash_shard_chars":1}"#,
            r#"{"sequence_shard_chars":16,"hash_shard_chars":1}"#,
            r#"{"sequence_shard_chars":13,"hash_shard_chars":3}"#,
        ] {
            assert!(serde_json::from_str::<StoreLayout>(text).is_err());
        }
    }

    struct Generator(u64);
    impl Generator {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0 >> 33
        }
        fn hash(&mut self) -> String {
            (0..52)
                .map(|_| BASE32[(self.next() % 32) as usize] as char)
                .collect()
        }
    }

    fn layouts() -> Vec<StoreLayout> {
        let mut all = Vec::new();
        for digits in 12..=15 {
            for chars in 0..=2 {
                all.push(StoreLayout::new(digits, chars).unwrap());
            }
        }
        all
    }

    /// Names of every kind, with sequences on both sides of every shard
    /// boundary the allowed widths create.
    fn names() -> Vec<String> {
        let mut generator = Generator(7);
        let devices = [generator.hash(), generator.hash()];
        let sequences = [
            0u64,
            1,
            0xf,
            0x10,
            0x11,
            0xff,
            0x100,
            0xfff,
            0x1000,
            0x1001,
            0x1fff,
            0x2000,
            0xffff,
            0x1_0000,
            0x1_0001,
            0x12_3456,
            0xfedc_ba98_7654_3210,
        ];
        let mut names = Vec::new();
        for device in &devices {
            for (index, &seq) in sequences.iter().enumerate() {
                let shard = format!("{:013x}", seq >> 12);
                let hash = generator.hash();
                let kind = ["i", "a", "c", "p"][index % 4];
                names.push(format!(
                    "{kind}/{device}/{shard}/{seq:016x}-b3-{hash}-{index:08x}"
                ));
                let last = seq.saturating_add(3);
                names.push(format!(
                    "i/{device}/{shard}/{seq:016x}-{last:016x}-b3-{hash}-000003e8"
                ));
            }
        }
        for index in 0..40 {
            let mut hash = generator.hash();
            if index % 4 == 0 {
                // Force neighbours that share their first characters.
                hash.replace_range(..2, "7z");
            }
            let kind = if index % 5 == 0 { "r" } else { "k" };
            names.push(format!("{kind}/{}/b3-{hash}-{index:08x}", &hash[..1]));
        }
        names.push(format!("u/b3-{}-000000b8", generator.hash()));
        names.push("s/00000000000000000000000000".into());
        names.sort();
        names
    }

    #[test]
    fn only_the_declared_ranges_are_layouts() {
        assert_eq!(StoreLayout::new(13, 1), Some(StoreLayout::default()));
        for (digits, chars) in [(11, 1), (16, 1), (13, 3), (0, 0), (u64::MAX, 1)] {
            assert_eq!(StoreLayout::new(digits, chars), None);
        }
    }

    #[test]
    fn the_default_layout_changes_no_text() {
        let layout = StoreLayout::default();
        for name in names() {
            assert_eq!(layout.path_of(&name).as_deref(), Some(name.as_str()));
            assert_eq!(layout.name_of(&name).as_deref(), Some(name.as_str()));
            for end in 0..=name.len() {
                assert_eq!(layout.path_prefix_of(&name[..end]), &name[..end]);
            }
            let cursor = format!("{name}~");
            assert_eq!(layout.path_prefix_of(&cursor), cursor);
        }
    }

    #[test]
    fn paths_round_trip_and_keep_the_order_of_names() {
        let names = names();
        for layout in layouts() {
            let paths: Vec<String> = names
                .iter()
                .map(|name| layout.path_of(name).unwrap())
                .collect();
            for (name, path) in names.iter().zip(&paths) {
                assert_eq!(layout.name_of(path).as_deref(), Some(name.as_str()));
            }
            assert!(paths.windows(2).all(|pair| pair[0] < pair[1]), "{layout:?}");
        }
    }

    #[test]
    fn shard_directories_have_the_declared_width() {
        let layout = StoreLayout::new(14, 2).unwrap();
        let device = "0000000000000000000000000000000000000000000000000000";
        let hash = "abcdefghjkmnpqrstvwxyz0123456789abcdefghjkmnpqrstvwx";
        assert_eq!(
            layout
                .path_of(&format!(
                    "p/{device}/0000000000012/0000000000012345-b3-{hash}-00000007"
                ))
                .unwrap(),
            format!("p/{device}/00000000000123/0000000000012345-b3-{hash}-00000007")
        );
        assert_eq!(
            layout
                .path_of(&format!("i/{device}/0000000000012/.open-0000000000012345"))
                .unwrap(),
            format!("i/{device}/00000000000123/.open-0000000000012345")
        );
        for kind in ["k", "r"] {
            assert_eq!(
                layout
                    .path_of(&format!("{kind}/a/b3-{hash}-00000060"))
                    .unwrap(),
                format!("{kind}/ab/b3-{hash}-00000060")
            );
            let flat = StoreLayout::new(12, 0).unwrap();
            assert_eq!(
                flat.path_of(&format!("{kind}/a/b3-{hash}-00000060"))
                    .unwrap(),
                format!("{kind}/b3-{hash}-00000060")
            );
            assert_eq!(
                flat.name_of(&format!("{kind}/b3-{hash}-00000060")).unwrap(),
                format!("{kind}/a/b3-{hash}-00000060")
            );
        }
    }

    #[test]
    fn mismatched_shard_directories_are_rejected() {
        let device = "0000000000000000000000000000000000000000000000000000";
        let hash = "abcdefghjkmnpqrstvwxyz0123456789abcdefghjkmnpqrstvwx";
        let layout = StoreLayout::new(14, 2).unwrap();
        for name in [
            format!("p/{device}/0000000000013/0000000000012345-b3-{hash}-00000007"),
            format!("p/{device}/000000000001/0000000000012345-b3-{hash}-00000007"),
            format!("p/{device}/0000000000012345-b3-{hash}-00000007"),
            format!("k/b/b3-{hash}-00000060"),
            format!("k/b3-{hash}-00000060"),
            format!("r/b/b3-{hash}-00000060"),
            format!("r/b3-{hash}-00000060"),
        ] {
            assert_eq!(layout.path_of(&name), None, "{name}");
        }
        for path in [
            format!("p/{device}/0000000000012/0000000000012345-b3-{hash}-00000007"),
            format!("p/{device}/00000000000124/0000000000012345-b3-{hash}-00000007"),
            format!("k/a/b3-{hash}-00000060"),
            format!("k/ac/b3-{hash}-00000060"),
            format!("r/a/b3-{hash}-00000060"),
            format!("r/ac/b3-{hash}-00000060"),
        ] {
            assert_eq!(layout.name_of(&path), None, "{path}");
        }
    }

    #[test]
    fn every_truncated_name_selects_the_same_objects_as_a_path_prefix() {
        let names = names();
        for layout in layouts() {
            let paths: Vec<String> = names
                .iter()
                .map(|name| layout.path_of(name).unwrap())
                .collect();
            for name in &names {
                for end in 0..=name.len() {
                    let prefix = &name[..end];
                    let path_prefix = layout.path_prefix_of(prefix);
                    for (other, path) in names.iter().zip(&paths) {
                        assert_eq!(
                            other.starts_with(prefix),
                            path.starts_with(&path_prefix),
                            "{layout:?}: prefix {prefix} became {path_prefix}, object {other} at {path}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn cursors_split_names_and_paths_at_the_same_place() {
        let names = names();
        for layout in layouts() {
            let paths: Vec<String> = names
                .iter()
                .map(|name| layout.path_of(name).unwrap())
                .collect();
            let mut cursors: Vec<String> = names.clone();
            for name in &names {
                let parts: Vec<&str> = name.split('/').collect();
                if parts.len() == 4 {
                    // The form of `segment_cursor_after`, and a cursor after a
                    // whole shard.
                    cursors.push(format!(
                        "{}/{}/{}/{}~",
                        parts[0],
                        parts[1],
                        parts[2],
                        &parts[3][..16]
                    ));
                    cursors.push(format!("{}/{}/{}~", parts[0], parts[1], parts[2]));
                    cursors.push(format!("{}/{}/{}/~", parts[0], parts[1], parts[2]));
                }
            }
            for cursor in &cursors {
                let path_cursor = layout.path_prefix_of(cursor);
                for (other, path) in names.iter().zip(&paths) {
                    assert_eq!(
                        other.as_str() > cursor.as_str(),
                        path.as_str() > path_cursor.as_str(),
                        "{layout:?}: cursor {cursor} became {path_cursor}, object {other} at {path}"
                    );
                }
            }
        }
    }
}
