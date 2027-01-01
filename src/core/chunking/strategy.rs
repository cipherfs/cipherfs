//! Writer-only streaming boundary strategies; readers follow stored manifests.

use super::{Chunker, ChunkingConfig, FastCDCChunker, ReadChunks};
use crate::core::vault::write_options::FORMAT_MAX_CONTENT_UNIT_SIZE_BYTES;
use crate::core::{Error, Result};
use std::io::{self, Read};
use std::iter::FusedIterator;

/// Boundary strategy for future writes, independent of the stored file layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChunkingStrategy {
    /// Select from input metadata at the writer; standalone chunkers use large().
    Automatic,
    /// FastCDC 2020 content-defined boundaries and its supported size ranges.
    FastCdc(ChunkingConfig),
    /// Fixed boundaries, except for the final partial chunk.
    Fixed {
        /// Maximum plaintext bytes per chunk; between one byte and 16 MiB.
        chunk_size_bytes: usize,
    },
}

impl Default for ChunkingStrategy {
    fn default() -> Self {
        Self::Automatic
    }
}

impl From<FastCDCChunker> for ChunkingStrategy {
    fn from(chunker: FastCDCChunker) -> Self {
        Self::FastCdc(chunker.config().clone())
    }
}

impl ChunkingStrategy {
    /// Validate a writer strategy before consuming input or allocating buffers.
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Automatic => Ok(()),
            Self::FastCdc(config) => {
                config.validate()?;
                if config.max_size > FORMAT_MAX_CONTENT_UNIT_SIZE_BYTES {
                    Err(Error::InvalidConfig(format!(
                        "FastCDC max_size must be <= {FORMAT_MAX_CONTENT_UNIT_SIZE_BYTES}"
                    )))
                } else {
                    Ok(())
                }
            }
            Self::Fixed { chunk_size_bytes } => {
                if !(1..=FORMAT_MAX_CONTENT_UNIT_SIZE_BYTES).contains(chunk_size_bytes) {
                    Err(Error::InvalidConfig(format!(
                        "chunk_size_bytes must be in 1..={FORMAT_MAX_CONTENT_UNIT_SIZE_BYTES}"
                    )))
                } else {
                    Ok(())
                }
            }
        }
    }

    /// The largest chunk this strategy produces, in bytes.
    pub fn max_chunk_size_bytes(&self) -> usize {
        match self {
            Self::Automatic => ChunkingConfig::large().max_size,
            Self::FastCdc(config) => config.max_size,
            Self::Fixed { chunk_size_bytes } => *chunk_size_bytes,
        }
    }

    /// Stream chunks using at most one configured input unit at a time.
    pub fn read_chunks<R: Read>(&self, reader: R) -> Result<ReadStrategyChunks<R>> {
        self.validate()?;
        match self {
            Self::Automatic => Ok(ReadStrategyChunks::FastCdc(
                FastCDCChunker::with_config(ChunkingConfig::large()).read_chunks(reader)?,
            )),
            Self::FastCdc(config) => Ok(ReadStrategyChunks::FastCdc(
                FastCDCChunker::with_config(config.clone()).read_chunks(reader)?,
            )),
            Self::Fixed { chunk_size_bytes } => Ok(ReadStrategyChunks::Fixed(FixedReadChunks {
                reader,
                chunk_size_bytes: *chunk_size_bytes,
                finished: false,
            })),
        }
    }
}

impl Chunker for ChunkingStrategy {
    fn chunk(&self, data: &[u8]) -> Result<Vec<Vec<u8>>> {
        self.validate()?;
        match self {
            Self::Automatic => FastCDCChunker::with_config(ChunkingConfig::large()).chunk(data),
            Self::FastCdc(config) => FastCDCChunker::with_config(config.clone()).chunk(data),
            Self::Fixed { .. } => self.read_chunks(io::Cursor::new(data))?.collect(),
        }
    }
}

/// Resolve automatic writer policy without changing the stored unit format.
pub fn select(
    size_hint_bytes: Option<u64>,
    content_type: &str,
    namespace: crate::core::index::NamespaceKind,
) -> ChunkingStrategy {
    if namespace == crate::core::index::NamespaceKind::Object
        && size_hint_bytes.is_some_and(|size| size <= FORMAT_MAX_CONTENT_UNIT_SIZE_BYTES as u64)
    {
        return ChunkingStrategy::Fixed {
            chunk_size_bytes: FORMAT_MAX_CONTENT_UNIT_SIZE_BYTES,
        };
    }
    if size_hint_bytes.is_some_and(|size| size > 64 * 1024 * 1024 * 1024) {
        return ChunkingStrategy::FastCdc(ChunkingConfig::huge());
    }
    if ["video/", "audio/", "image/"]
        .iter()
        .any(|prefix| content_type.starts_with(prefix))
        || matches!(
            content_type,
            "application/zip"
                | "application/gzip"
                | "application/x-gzip"
                | "application/x-7z-compressed"
                | "application/zstd"
                | "application/x-zstd"
                | "application/x-xz"
                | "application/x-bzip2"
                | "application/x-rar-compressed"
                | "application/vnd.rar"
        )
    {
        return ChunkingStrategy::Fixed {
            chunk_size_bytes: 8 * 1024 * 1024,
        };
    }
    ChunkingStrategy::FastCdc(ChunkingConfig::large())
}

/// Typed iterator for all supported streaming writer boundary strategies.
pub enum ReadStrategyChunks<R: Read> {
    /// FastCDC streaming iterator.
    FastCdc(ReadChunks<R>),
    /// Fixed-size streaming iterator.
    Fixed(FixedReadChunks<R>),
}

impl<R: Read> Iterator for ReadStrategyChunks<R> {
    type Item = Result<Vec<u8>>;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::FastCdc(chunks) => chunks.next(),
            Self::Fixed(chunks) => chunks.next(),
        }
    }
}

impl<R: Read> FusedIterator for ReadStrategyChunks<R> {}

/// Lazy fixed-size chunks with bounded allocation and normal `Read` semantics.
pub struct FixedReadChunks<R: Read> {
    reader: R,
    chunk_size_bytes: usize,
    finished: bool,
}

impl<R: Read> Iterator for FixedReadChunks<R> {
    type Item = Result<Vec<u8>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        let mut data = Vec::new();
        let mut buffer = [0u8; 8192];
        while data.len() < self.chunk_size_bytes {
            let requested = (self.chunk_size_bytes - data.len()).min(buffer.len());
            match self.reader.read(&mut buffer[..requested]) {
                Ok(0) => {
                    self.finished = true;
                    break;
                }
                Ok(read) => {
                    if data.len() + read > data.capacity() {
                        let next_capacity = if data.capacity() == 0 {
                            buffer.len().min(self.chunk_size_bytes)
                        } else {
                            data.capacity().saturating_mul(2).min(self.chunk_size_bytes)
                        };
                        if let Err(error) = data.try_reserve_exact(next_capacity - data.len()) {
                            self.finished = true;
                            return Some(Err(Error::ChunkingError(format!(
                                "Cannot allocate fixed chunk: {error}"
                            ))));
                        }
                    }
                    data.extend_from_slice(&buffer[..read]);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    self.finished = true;
                    return Some(Err(Error::Io(error)));
                }
            }
        }
        if data.is_empty() {
            None
        } else {
            Some(Ok(data))
        }
    }
}

impl<R: Read> FusedIterator for FixedReadChunks<R> {}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::rc::Rc;

    #[test]
    fn automatic_selection_covers_size_boundaries_types_and_namespaces() {
        use crate::core::index::NamespaceKind::{Object, Path};
        const MIB: u64 = 1024 * 1024;
        const HUGE_BYTES: u64 = 64 * 1024 * MIB;
        let large = ChunkingStrategy::FastCdc(ChunkingConfig::new(
            MIB as usize,
            4 * MIB as usize,
            8 * MIB as usize,
        ));
        let huge = ChunkingStrategy::FastCdc(ChunkingConfig::new(
            MIB as usize,
            4 * MIB as usize,
            16 * MIB as usize,
        ));
        let media = ChunkingStrategy::Fixed {
            chunk_size_bytes: 8 * MIB as usize,
        };
        let small_object = ChunkingStrategy::Fixed {
            chunk_size_bytes: 16 * MIB as usize,
        };
        for namespace in [Path, Object] {
            for kind in [
                "",
                "application/octet-stream",
                "text/plain",
                "application/unknown",
            ] {
                for size in [
                    None,
                    Some(16 * MIB + 1),
                    Some(HUGE_BYTES - 1),
                    Some(HUGE_BYTES),
                ] {
                    assert_eq!(
                        select(size, kind, namespace),
                        large,
                        "{size:?} {kind} {namespace:?}"
                    );
                }
                for size in [Some(HUGE_BYTES + 1), Some(u64::MAX)] {
                    assert_eq!(
                        select(size, kind, namespace),
                        huge,
                        "{size:?} {kind} {namespace:?}"
                    );
                }
            }
            for kind in [
                "video/mp4",
                "audio/mpeg",
                "image/png",
                "application/zip",
                "application/gzip",
                "application/x-gzip",
                "application/x-7z-compressed",
                "application/zstd",
                "application/x-zstd",
                "application/x-xz",
                "application/x-bzip2",
                "application/x-rar-compressed",
                "application/vnd.rar",
            ] {
                for size in [None, Some(16 * MIB + 1), Some(HUGE_BYTES)] {
                    assert_eq!(
                        select(size, kind, namespace),
                        media,
                        "{size:?} {kind} {namespace:?}"
                    );
                }
                assert_eq!(select(Some(HUGE_BYTES + 1), kind, namespace), huge);
            }
        }
        for size in [0, 16 * MIB - 1, 16 * MIB] {
            for kind in ["application/octet-stream", "video/mp4"] {
                assert_eq!(select(Some(size), kind, Object), small_object);
            }
            assert_eq!(select(Some(size), "video/mp4", Path), media);
            assert_eq!(select(Some(size), "application/octet-stream", Path), large);
        }
    }

    struct ShortReader {
        bytes: io::Cursor<Vec<u8>>,
        read_bytes: Rc<Cell<usize>>,
        interrupted: bool,
    }

    impl Read for ShortReader {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(io::ErrorKind::Interrupted.into());
            }
            let length = output.len().min(37);
            let read = self.bytes.read(&mut output[..length])?;
            self.read_bytes.set(self.read_bytes.get() + read);
            Ok(read)
        }
    }

    #[test]
    fn each_strategy_preserves_bytes_with_short_streaming_reads() {
        let input: Vec<_> = (0..65539).map(|index| (index * 17 % 251) as u8).collect();
        for strategy in [
            ChunkingStrategy::FastCdc(ChunkingConfig::new(64, 256, 1024)),
            ChunkingStrategy::Fixed {
                chunk_size_bytes: 4096,
            },
            ChunkingStrategy::Fixed {
                chunk_size_bytes: 1,
            },
        ] {
            let consumed = Rc::new(Cell::new(0));
            let reader = ShortReader {
                bytes: io::Cursor::new(input.clone()),
                read_bytes: consumed.clone(),
                interrupted: false,
            };
            let chunks = strategy
                .read_chunks(reader)
                .unwrap()
                .collect::<Result<Vec<_>>>()
                .unwrap();
            assert_eq!(chunks, strategy.chunk(&input).unwrap());
            assert_eq!(chunks.concat(), input);
            assert_eq!(consumed.get(), input.len());
        }
    }

    #[test]
    fn concrete_chunker_conversion_preserves_custom_boundaries() {
        let chunker = FastCDCChunker::with_config(ChunkingConfig::new(64, 256, 1024));
        let input = vec![0x79; 4099];
        let expected = chunker.chunk(&input).unwrap();
        let strategy = ChunkingStrategy::from(chunker);
        assert_eq!(strategy.chunk(&input).unwrap(), expected);
    }

    #[test]
    fn fixed_streaming_is_lazy_bounded_and_keeps_a_partial_tail() {
        let consumed = Rc::new(Cell::new(0));
        let reader = ShortReader {
            bytes: io::Cursor::new(vec![0x51; 8195]),
            read_bytes: consumed.clone(),
            interrupted: false,
        };
        let mut chunks = ChunkingStrategy::Fixed {
            chunk_size_bytes: 4096,
        }
        .read_chunks(reader)
        .unwrap();
        assert_eq!(consumed.get(), 0);
        let first = chunks.next().unwrap().unwrap();
        assert_eq!(first.len(), 4096);
        assert_eq!(first.capacity(), 4096);
        assert_eq!(consumed.get(), 4096);
        assert_eq!(chunks.next().unwrap().unwrap().len(), 4096);
        assert_eq!(chunks.next().unwrap().unwrap(), vec![0x51; 3]);
        assert!(chunks.next().is_none());
        assert!(chunks.next().is_none());
        assert!(
            ChunkingStrategy::Fixed {
                chunk_size_bytes: 4096
            }
            .read_chunks(io::empty())
            .unwrap()
            .next()
            .is_none()
        );
    }

    #[test]
    fn fixed_failure_is_yielded_once_and_invalid_sizes_do_not_read() {
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
        }
        let mut chunks = ChunkingStrategy::Fixed {
            chunk_size_bytes: 4096,
        }
        .read_chunks(Broken)
        .unwrap();
        assert!(
            matches!(chunks.next(), Some(Err(Error::Io(error))) if error.kind() == io::ErrorKind::BrokenPipe)
        );
        assert!(chunks.next().is_none());
        for strategy in [
            ChunkingStrategy::Fixed {
                chunk_size_bytes: 0,
            },
            ChunkingStrategy::Fixed {
                chunk_size_bytes: FORMAT_MAX_CONTENT_UNIT_SIZE_BYTES + 1,
            },
            ChunkingStrategy::FastCdc(ChunkingConfig::new(0, 256, 1024)),
        ] {
            assert!(matches!(
                strategy.read_chunks(Broken),
                Err(Error::InvalidConfig(_))
            ));
        }
        let mut partial_failure = ChunkingStrategy::Fixed {
            chunk_size_bytes: 4,
        }
        .read_chunks(io::Cursor::new(b"abcde").chain(Broken))
        .unwrap();
        assert_eq!(partial_failure.next().unwrap().unwrap(), b"abcd");
        assert!(
            matches!(partial_failure.next(), Some(Err(Error::Io(error))) if error.kind() == io::ErrorKind::BrokenPipe)
        );
        assert!(partial_failure.next().is_none());
    }

    #[test]
    fn fixed_sixteen_mib_units_stream_without_reading_the_entire_source() {
        struct Generated {
            remaining_bytes: usize,
            consumed_bytes: Rc<Cell<usize>>,
        }
        impl Read for Generated {
            fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
                let length = output.len().min(self.remaining_bytes);
                output[..length].fill(0x97);
                self.remaining_bytes -= length;
                self.consumed_bytes.set(self.consumed_bytes.get() + length);
                Ok(length)
            }
        }
        let consumed_bytes = Rc::new(Cell::new(0));
        let mut chunks = ChunkingStrategy::Fixed {
            chunk_size_bytes: FORMAT_MAX_CONTENT_UNIT_SIZE_BYTES,
        }
        .read_chunks(Generated {
            remaining_bytes: 2 * FORMAT_MAX_CONTENT_UNIT_SIZE_BYTES + 3,
            consumed_bytes: consumed_bytes.clone(),
        })
        .unwrap();
        for expected_consumed in [
            FORMAT_MAX_CONTENT_UNIT_SIZE_BYTES,
            2 * FORMAT_MAX_CONTENT_UNIT_SIZE_BYTES,
        ] {
            let chunk = chunks.next().unwrap().unwrap();
            assert_eq!(chunk.len(), FORMAT_MAX_CONTENT_UNIT_SIZE_BYTES);
            assert!(chunk.capacity() <= FORMAT_MAX_CONTENT_UNIT_SIZE_BYTES);
            assert!(chunk.iter().all(|byte| *byte == 0x97));
            assert_eq!(consumed_bytes.get(), expected_consumed);
        }
        assert_eq!(chunks.next().unwrap().unwrap(), vec![0x97; 3]);
        assert!(chunks.next().is_none());
    }
}
