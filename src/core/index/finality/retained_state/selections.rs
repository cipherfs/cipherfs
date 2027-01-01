//! Canonical per-proposal retirement witnesses.
use super::*;

pub(super) const MAGIC: &[u8; 8] = b"CFSRSEL\n";
const CAPACITY: usize = (MAX_BYTES - 12) / 64;
pub(in crate::core) type Selections = Vec<(RetirementId, Vec<VersionId>)>;

fn leaf(pairs: &[(RetirementId, VersionId)]) -> Result<Vec<u8>> {
    if pairs.is_empty() || pairs.len() > CAPACITY || pairs.windows(2).any(|w| w[0] >= w[1]) {
        return Err(invalid("Invalid retirement selection page"));
    }
    let mut out = Vec::with_capacity(12 + pairs.len() * 64);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(pairs.len() as u32).to_be_bytes());
    for (proposal, id) in pairs {
        out.extend_from_slice(&proposal.0);
        out.extend_from_slice(&id.0);
    }
    Ok(out)
}

pub(in crate::core) fn build_selections(
    vault: VaultId,
    epoch: KeyEpoch,
    key: &[u8; 32],
    groups: &Selections,
    mut write: impl FnMut(ObjectName, Vec<u8>) -> Result<()>,
) -> Result<PageList> {
    if groups.windows(2).any(|w| w[0].0 >= w[1].0)
        || groups
            .iter()
            .any(|(_, ids)| ids.is_empty() || ids.windows(2).any(|w| w[0] >= w[1]))
    {
        return Err(invalid("Invalid retained-state selections"));
    }
    let mut names = Vec::new();
    let mut pairs = groups
        .iter()
        .flat_map(|(p, ids)| ids.iter().map(move |id| (*p, *id)))
        .peekable();
    while pairs.peek().is_some() {
        let chunk = pairs.by_ref().take(CAPACITY).collect::<Vec<_>>();
        let (name, bytes) = seal(vault, epoch, key, &leaf(&chunk)?)?;
        write(name, bytes)?;
        names.push(name);
    }
    build_page_list(vault, epoch, key, names, write)
}

fn append(groups: &mut Selections, bytes: &[u8], last: bool) -> Result<()> {
    let mut r = Reader(bytes);
    if r.take::<8>()? != *MAGIC {
        return Err(invalid("Invalid retirement selection magic"));
    }
    let count = r.u32()? as usize;
    if count == 0 || count > CAPACITY || (!last && count != CAPACITY) || r.0.len() != count * 64 {
        return Err(invalid("Invalid retirement selection count"));
    }
    for _ in 0..count {
        let proposal = RetirementId(r.take()?);
        let id = VersionId(r.take()?);
        if let Some((previous, ids)) = groups.last_mut() {
            if proposal < *previous
                || (proposal == *previous && ids.last().is_some_and(|prior| *prior >= id))
            {
                return Err(invalid("Unordered retirement selections"));
            }
            if proposal == *previous {
                ids.push(id);
                continue;
            }
        }
        groups.push((proposal, vec![id]));
    }
    Ok(())
}

pub(in crate::core) fn read_selections(
    root: &Root,
    epoch: KeyEpoch,
    key: &[u8; 32],
    fetch: &mut impl FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
) -> Result<Selections> {
    let pages = page_list_pages(root.vault, epoch, key, &root.selection_pages, fetch)?;
    let mut result = Vec::new();
    for (i, &name) in pages.iter().enumerate() {
        let wire =
            fetch(name)?.ok_or_else(|| Error::NotFound("Selection page is pending".into()))?;
        if !name.matches_payload(&wire) {
            return Err(invalid("Selection page digest mismatch"));
        }
        let bytes = open(root.vault, epoch, key, &wire)?;
        append(&mut result, &bytes, i + 1 == pages.len())?;
        #[cfg(feature = "work-metrics")]
        crate::core::work_metrics::checkpoint::record(
            name,
            "verify",
            "selection",
            0,
            (bytes.len() - 12) / 64,
        );
    }
    Ok(result)
}

#[cfg(test)]
pub(super) fn vector() -> Result<Vec<u8>> {
    leaf(&[
        (RetirementId([0x11; 32]), VersionId([0x22; 32])),
        (RetirementId([0x11; 32]), VersionId([0x33; 32])),
        (RetirementId([0x44; 32]), VersionId([0x55; 32])),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rows(n: usize) -> Selections {
        vec![(
            RetirementId([1; 32]),
            (0..n as u64)
                .map(|i| {
                    let mut id = [0; 32];
                    id[..8].copy_from_slice(&i.to_be_bytes());
                    VersionId(id)
                })
                .collect(),
        )]
    }

    #[test]
    fn selection_boundaries_and_order() -> Result<()> {
        let mut root = super::super::tests::root();
        let epoch = KeyEpoch([1; 32]);
        let key = [2; 32];
        for n in [0, 16382, 16383, 16384, 32757, 32767, 100000] {
            let mut groups = if n == 0 { Vec::new() } else { rows(n) };
            if n > 0 {
                let id = groups[0].1.pop().unwrap();
                groups.push((RetirementId([2; 32]), vec![groups[0].1[0]]));
                assert_ne!(groups[0].1[0], id);
            }
            let mut data = std::collections::BTreeMap::new();
            root.selection_pages = build_selections(root.vault, epoch, &key, &groups, |k, b| {
                data.insert(k, b);
                Ok(())
            })?;
            assert_eq!(
                root.selection_pages.count,
                (n as u64).div_ceil(CAPACITY as u64)
            );
            assert_eq!(
                read_selections(&root, epoch, &key, &mut |name| Ok(data.get(&name).cloned()))?,
                groups
            );
            if n > 0 {
                assert!(read_selections(&root, epoch, &key, &mut |_| Ok(None)).is_err());
            }
        }
        let mut over = MAGIC.to_vec();
        over.extend_from_slice(&16384u32.to_be_bytes());
        for index in 0..16384u64 {
            over.extend_from_slice(&[0; 56]);
            over.extend_from_slice(&index.to_be_bytes());
        }
        assert!(append(&mut vec![], &over, true).is_err());
        let page = vector()?;
        assert!(append(&mut vec![], &page, false).is_err());
        let mut groups = Vec::new();
        append(&mut groups, &page, true)?;
        assert!(append(&mut groups, &page, true).is_err());
        let mut bad = page.clone();
        bad.copy_within(12..76, 76);
        assert!(append(&mut vec![], &bad, true).is_err());
        bad = page.clone();
        bad[12..44].fill(0xff);
        assert!(append(&mut vec![], &bad, true).is_err());
        bad = page;
        bad[8..12].fill(0);
        assert!(append(&mut vec![], &bad, true).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "standalone page tree scale"]
    fn selection_tree_scale() -> Result<()> {
        let count = 12_401_706usize;
        let groups = rows(count);
        let mut root = super::super::tests::root();
        let epoch = KeyEpoch([1; 32]);
        let key = [2; 32];
        let dir = tempfile::tempdir()?;
        let path = |name: ObjectName| {
            dir.path().join(hex::encode(
                blake3::hash(name.to_string().as_bytes()).as_bytes(),
            ))
        };
        let start = std::time::Instant::now();
        let mut written = 0;
        root.selection_pages =
            build_selections(root.vault, epoch, &key, &groups, |name, bytes| {
                written += bytes.len();
                std::fs::write(path(name), bytes)?;
                Ok(())
            })?;
        let elapsed = start.elapsed();
        let decoded = Root::decode(&root.bytes()?)?;
        let actual = read_selections(&decoded, epoch, &key, &mut |name| {
            Ok(Some(std::fs::read(path(name))?))
        })?;
        assert!(actual == groups);
        assert_eq!(
            decoded.selection_pages.count,
            count.div_ceil(CAPACITY) as u64
        );
        eprintln!(
            "selections={count} leaves={} bytes={written} build={elapsed:?} total={:?}",
            decoded.selection_pages.count,
            start.elapsed()
        );
        Ok(())
    }
}
