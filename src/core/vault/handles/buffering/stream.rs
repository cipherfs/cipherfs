//! Streaming-writer unit boundaries for a description written as one
//! contiguous stream, so a file copied through a handle gets the layout a
//! full-file write gives it instead of small mutation units.
use super::*;
use crate::core::attributes::HEAD_WINDOW_BYTES;
use crate::core::chunking::ChunkingStrategy;

/// How sealing lays out the bytes of one open description.
#[derive(Default)]
pub(super) enum Layout {
    /// Nothing written since the description became dirty.
    #[default]
    Unstarted,
    /// Every write so far extended one contiguous stream.
    Stream(Stream),
    /// A write left the stream; new units use the mutation unit size.
    Mutation,
    /// A reordered stream crossed a sealing barrier with gaps; grow its
    /// provisional body in bounded stream-sized units until publication.
    Reordered(usize),
}

#[derive(Clone)]
pub(super) struct Stream {
    /// Where the stream begins: zero, or the end of the appended file.
    origin_bytes: u64,
    /// Merged ranges the stream has written.
    written: std::collections::BTreeMap<u64, u64>,
    /// When appending, the leading units holding the file's earlier bytes;
    /// writes there (an NFS client filling holes after a commit) modify
    /// those units in place while the stream continues after them.
    base_units: Option<usize>,
    /// Boundary strategy, chosen once the leading bytes are known.
    chunker: Option<ChunkingStrategy>,
    /// Leading private units whose boundaries are final.
    final_units: usize,
    /// Byte length of those final units.
    final_end_bytes: u64,
    /// The private units after the final ones hold one provisional chunk
    /// that the next seal reads back and continues.
    tail: bool,
}

/// When a limit seal may cover only the contiguous prefix of the stream.
#[derive(Clone, Copy)]
pub(super) struct PartialSeal {
    /// Seal a prefix only when it holds at least this many new bytes.
    pub(super) min_progress_bytes: u64,
    /// At most this many reordered bytes past a gap stay buffered.
    pub(super) max_remaining_bytes: usize,
    /// Without enough progress, buffer more instead of leaving the stream.
    pub(super) may_defer: bool,
}

/// The outcome of one stream seal attempt.
pub(super) enum StreamBuild {
    Sealed(StreamSeal),
    /// Wait for the missing writes; nothing changed.
    Defer,
    /// The buffered writes do not continue the stream.
    NotStream,
}

/// What a stream seal produced and how far its bytes reach.
pub(super) struct StreamSeal {
    pub(super) mutation: range::Mutation,
    pub(super) stream: Stream,
    /// Patches starting at or after this offset stay buffered.
    pub(super) sealed_end_bytes: u64,
}

fn select_chunker(inner: &VaultInner, content_type: &str) -> ChunkingStrategy {
    if matches!(inner.chunker, ChunkingStrategy::Automatic) {
        // Handles never know the final length, as a size-hint-free full write.
        crate::core::chunking::strategy::select(
            None,
            content_type,
            crate::core::index::NamespaceKind::Path,
        )
    } else {
        inner.chunker.clone()
    }
}

fn overlaps(
    written: &std::collections::BTreeMap<u64, u64>,
    start_bytes: u64,
    end_bytes: u64,
) -> bool {
    written
        .range(..end_bytes)
        .next_back()
        .is_some_and(|(_, end)| *end > start_bytes)
}

impl Layout {
    /// Follow one non-empty write over the current private `body`, whose
    /// visible length is `size_bytes`. Writes may arrive out of order (an
    /// NFS client sends several at once), but rewriting a byte the stream
    /// already wrote, or one before its origin, leaves the stream.
    pub(super) fn note_write(
        &mut self,
        inner: &VaultInner,
        body: &ContentBody,
        size_bytes: u64,
        start_bytes: u64,
        end_bytes: u64,
    ) {
        *self = match std::mem::take(self) {
            Self::Unstarted if start_bytes == 0 || (size_bytes == 0 && body.size == 0) => {
                Self::Stream(Stream {
                    origin_bytes: 0,
                    written: Default::default(),
                    base_units: None,
                    chunker: None,
                    final_units: 0,
                    final_end_bytes: 0,
                    tail: false,
                })
            }
            Self::Unstarted
                if body.size == size_bytes
                    && (start_bytes >= size_bytes
                        || (end_bytes <= size_bytes && size_bytes >= HEAD_WINDOW_BYTES as u64)) =>
            {
                if size_bytes < HEAD_WINDOW_BYTES as u64 {
                    // A short file still decides its type from the whole
                    // head: continue its bytes as one stream from offset zero.
                    Self::Stream(Stream {
                        origin_bytes: size_bytes,
                        written: Default::default(),
                        base_units: None,
                        chunker: None,
                        final_units: 0,
                        final_end_bytes: 0,
                        tail: true,
                    })
                } else {
                    // A short final unit is provisional across handle reopen.
                    // Authenticate it in build() and continue its bytes before
                    // sealing the appended input at the same stream boundary.
                    let chunker = select_chunker(inner, &body.content_type);
                    let resume_tail = body.units.last().is_some_and(|unit| {
                        usize::try_from(unit.plain_len)
                            .is_ok_and(|len| len < chunker.max_chunk_size_bytes())
                    });
                    let final_units = body.units.len() - usize::from(resume_tail);
                    let final_end_bytes = body.units[..final_units]
                        .iter()
                        .map(|unit| u64::from(unit.plain_len))
                        .sum();
                    Self::Stream(Stream {
                        origin_bytes: size_bytes,
                        written: Default::default(),
                        base_units: Some(final_units),
                        chunker: Some(chunker),
                        final_units,
                        final_end_bytes,
                        tail: resume_tail,
                    })
                }
            }
            Self::Stream(stream)
                if (start_bytes >= stream.origin_bytes
                    && !overlaps(&stream.written, start_bytes, end_bytes))
                    || (stream.base_units.is_some() && end_bytes <= stream.origin_bytes) =>
            {
                Self::Stream(stream)
            }
            Self::Reordered(size) => Self::Reordered(size),
            _ => Self::Mutation,
        };
        if let Self::Stream(stream) = self {
            if start_bytes >= stream.origin_bytes {
                super::merge_range(&mut stream.written, start_bytes, end_bytes);
            }
        }
    }

    /// The largest unit this stream's boundary strategy produces.
    pub(super) fn max_unit_size_bytes(&self) -> Option<usize> {
        match self {
            Self::Stream(stream) => stream
                .chunker
                .as_ref()
                .map(ChunkingStrategy::max_chunk_size_bytes),
            _ => None,
        }
    }

    /// The private body already has its final streaming-writer layout.
    pub(super) fn exact(&self) -> bool {
        matches!(self, Self::Stream(stream) if stream.chunker.is_some())
    }

    /// A short provisional head still waits for its boundary strategy.
    pub(super) fn needs_finish(&self) -> bool {
        matches!(self, Self::Stream(stream) if stream.chunker.is_none() && stream.tail)
    }

    /// Seal the stream's new bytes at streaming-writer boundaries.
    /// With `finish`, the last chunk is final; otherwise a short last chunk
    /// stays provisional and the next seal continues from its start.
    /// `partial` allows sealing only the contiguous prefix while earlier
    /// writes are still missing (an NFS client may send the second half of
    /// each megabyte tens of megabytes late).
    pub(super) fn build(
        &self,
        inner: &VaultInner,
        previous: &ContentBody,
        local: bool,
        patches: &[(u64, u64, &[u8])],
        size_bytes: u64,
        finish: bool,
        partial: Option<PartialSeal>,
    ) -> Result<StreamBuild> {
        let Self::Stream(stream) = self else {
            return Ok(StreamBuild::NotStream);
        };
        let Some(final_units) = previous.units.get(..stream.final_units) else {
            return Ok(StreamBuild::NotStream);
        };
        let fresh = stream.final_units == 0 && !stream.tail;
        let final_end_bytes: u64 = final_units
            .iter()
            .map(|unit| u64::from(unit.plain_len))
            .sum();
        if !fresh
            && (final_end_bytes != stream.final_end_bytes
                || (!stream.tail && final_end_bytes != previous.size))
        {
            return Ok(StreamBuild::NotStream);
        }
        // Writes before an appended stream's origin modify the earlier units.
        let (low, high): (Vec<_>, Vec<_>) = patches
            .iter()
            .copied()
            .partition(|(_, end, _)| stream.base_units.is_some() && *end <= stream.origin_bytes);
        if !low.is_empty()
            && stream.base_units.is_some_and(|count| {
                previous.units.get(..count).is_none_or(|units| {
                    units
                        .iter()
                        .map(|unit| u64::from(unit.plain_len))
                        .sum::<u64>()
                        != stream.origin_bytes
                })
            })
        {
            // A resumed old tail belongs to the original append range but is
            // outside the final prefix. Apply these patches to the complete
            // previous body, including that tail, through the mutation path.
            return Ok(StreamBuild::NotStream);
        }
        // A fresh stream replaces everything the body held before.
        let resume_bytes = if fresh { 0 } else { previous.size };
        let mut position_bytes = resume_bytes;
        let mut ordered = high.iter().collect::<Vec<_>>();
        ordered.sort_by_key(|(start_bytes, _, _)| *start_bytes);
        let mut used = 0;
        for (start_bytes, end_bytes, _) in &ordered {
            if *start_bytes > position_bytes {
                break;
            }
            if *start_bytes < position_bytes {
                return Ok(StreamBuild::NotStream);
            }
            position_bytes = *end_bytes;
            used += 1;
        }
        let complete = used == ordered.len() && position_bytes == size_bytes;
        if !complete {
            let remaining_bytes: usize =
                ordered[used..].iter().map(|(_, _, data)| data.len()).sum();
            // A prefix must replace every older byte it drops.
            if position_bytes < previous.size {
                return Ok(StreamBuild::NotStream);
            }
            // A limit seal waits for enough contiguous progress; a barrier
            // seals the prefix and the caller lays out the rest.
            if let Some(partial) = partial {
                if position_bytes - resume_bytes < partial.min_progress_bytes.max(1)
                    || remaining_bytes > partial.max_remaining_bytes
                {
                    return Ok(if partial.may_defer {
                        StreamBuild::Defer
                    } else {
                        StreamBuild::NotStream
                    });
                }
            }
        }
        let size_bytes = position_bytes;
        let ordered = &ordered[..used];
        previous.validate()?;
        let keys = inner.unit_keys(previous)?.for_local(local);
        // Without new stream bytes the provisional tail stays as it is,
        // unless a short head must now choose its boundaries.
        let rechunk = !ordered.is_empty() || (finish && stream.chunker.is_none() && stream.tail);
        let mut tail = Zeroizing::new(Vec::new());
        if stream.tail && rechunk {
            for index in stream.final_units..previous.units.len() {
                tail.extend_from_slice(&super::super::super::read_unit(
                    &inner.cas, previous, index, &keys,
                )?);
            }
        }
        let mut segments = vec![tail.as_slice()];
        segments.extend(ordered.iter().map(|(_, _, data)| *data));

        let mut body = previous.clone();
        body.size = size_bytes;
        body.mtime_ns = inner.clock.now_ns();
        body.units = final_units.to_vec();
        let mut next = Stream {
            origin_bytes: stream.origin_bytes,
            written: stream.written.clone(),
            base_units: stream.base_units,
            chunker: stream.chunker.clone(),
            final_units: stream.final_units,
            final_end_bytes: stream.final_end_bytes,
            tail: false,
        };
        let epoch = inner.current_epoch;
        let mut new_units = Vec::new();
        let build = (|| -> Result<()> {
            if let (Some(base_units), false) = (stream.base_units, low.is_empty()) {
                let mut base = previous.clone();
                base.units = previous
                    .units
                    .get(..base_units)
                    .ok_or(Error::Aborted)?
                    .to_vec();
                base.size = stream.origin_bytes;
                let patched =
                    range::build_mutations(inner, &base, local, &low, stream.origin_bytes)?;
                new_units.extend(patched.new_units);
                body.units.splice(..base_units, patched.body.units);
                body.content_type = patched.body.content_type;
                body.attributes = patched.body.attributes;
            }
            if !rechunk {
                body.units
                    .extend_from_slice(&previous.units[stream.final_units..]);
                next.tail = stream.tail;
                return Ok(());
            }
            let mut reader = Segments::new(&segments);
            let mut first = None;
            if next.chunker.is_none() {
                // The same head and choices as a full-file streaming write.
                let mut head = Zeroizing::new(Vec::new());
                Segments::new(&segments)
                    .take(HEAD_WINDOW_BYTES as u64)
                    .read_to_end(&mut *head)?;
                let analysis = crate::core::attributes::analyze(&head);
                body.apply_analysis(&analysis);
                if size_bytes < HEAD_WINDOW_BYTES as u64 && !finish {
                    // Too short to decide: keep the head as one provisional unit.
                    if !head.is_empty() {
                        let unit = super::super::super::seal_owned_unit(
                            &inner.cas,
                            std::mem::take(&mut *head),
                            &keys,
                            epoch,
                        )?;
                        body.units.push(unit.clone());
                        new_units.push(unit);
                        next.tail = true;
                    }
                    return Ok(());
                }
                let chunker = select_chunker(inner, &analysis.content_type);
                first = analysis
                    .preview
                    .and_then(|preview| usize::try_from(preview.end()).ok())
                    .filter(|end| {
                        (1..=head.len().min(chunker.max_chunk_size_bytes())).contains(end)
                    });
                next.chunker = Some(chunker);
            }
            let chunker = next.chunker.clone().ok_or(Error::Aborted)?;
            let max_chunk_bytes = chunker.max_chunk_size_bytes();
            let mut seal = |body: &mut ContentBody, plaintext: Vec<u8>, provisional: bool| {
                let length_bytes = plaintext.len() as u64;
                let unit =
                    super::super::super::seal_owned_unit(&inner.cas, plaintext, &keys, epoch)?;
                body.units.push(unit.clone());
                new_units.push(unit);
                if provisional {
                    next.tail = true;
                } else {
                    next.final_units += 1;
                    next.final_end_bytes += length_bytes;
                }
                Ok::<_, Error>(())
            };
            if let Some(length_bytes) = first {
                // The embedded preview keeps a small unit of its own.
                let mut preview = vec![0; length_bytes];
                reader.read_exact(&mut preview)?;
                seal(&mut body, preview, false)?;
            }
            let mut chunks = chunker.read_chunks(reader)?.peekable();
            while let Some(chunk) = chunks.next() {
                let chunk = chunk?;
                // Only a forced maximum cut is final before the stream ends.
                let provisional =
                    !finish && chunks.peek().is_none() && chunk.len() < max_chunk_bytes;
                seal(&mut body, chunk, provisional)?;
            }
            Ok(())
        })()
        .and_then(|()| {
            let mut budget = super::super::super::write_options::ContentUnitBudget::new(
                inner.write_options.content_max_units,
            );
            for unit in &body.units {
                budget.push(unit)?;
            }
            body.validate()
        });
        if let Err(error) = build {
            if let Err(_error) = inner
                .cas
                .release_staged_chunks(&new_units.iter().map(|unit| unit.id).collect::<Vec<_>>())
            {
                tracing::warn!(
                    error_code = "handle_stream_cleanup_failed",
                    "Failed to release unpublished stream units"
                );
            }
            if super::super::super::write_options::default_growth_requires_compaction(
                &error,
                inner.write_options.storage.mutation_unit_size_bytes,
            ) {
                // The caller retries all buffered patches against the original
                // body through the default growth/compaction path. The failed
                // stream's newly sealed units have already been released.
                return Ok(StreamBuild::NotStream);
            }
            return Err(error);
        }
        Ok(StreamBuild::Sealed(StreamSeal {
            mutation: range::Mutation { body, new_units },
            stream: next,
            sealed_end_bytes: size_bytes,
        }))
    }
}

/// Read a sequence of borrowed slices as one stream without copying them.
struct Segments<'a> {
    segments: &'a [&'a [u8]],
    index: usize,
    offset: usize,
}

impl<'a> Segments<'a> {
    fn new(segments: &'a [&'a [u8]]) -> Self {
        Self {
            segments,
            index: 0,
            offset: 0,
        }
    }
}

impl Read for Segments<'_> {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        while let Some(segment) = self.segments.get(self.index) {
            let remaining = &segment[self.offset..];
            if remaining.is_empty() {
                self.index += 1;
                self.offset = 0;
                continue;
            }
            let count = remaining.len().min(output.len());
            output[..count].copy_from_slice(&remaining[..count]);
            self.offset += count;
            return Ok(count);
        }
        Ok(0)
    }
}
