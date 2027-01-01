//! Slice and bounded streaming interfaces to FastCDC 2020.

use std::io::{self, Read};
use std::iter::FusedIterator;

use fastcdc::v2020::FastCDC;

use super::ChunkingConfig;
use crate::core::{Error, Result};

const INITIAL_BUFFER_SIZE_BYTES: usize = 8 * 1024;

/// Content-defined chunking of a complete in-memory slice.
pub trait Chunker: Send + Sync {
    /// Return chunks in input order; empty input produces no chunks.
    fn chunk(&self, data: &[u8]) -> Result<Vec<Vec<u8>>>;
}

/// FastCDC chunker with identical boundaries for slice and streaming inputs.
#[derive(Debug, Clone)]
pub struct FastCDCChunker {
    config: ChunkingConfig,
}

impl FastCDCChunker {
    /// Create a chunker with the default configuration.
    pub fn new() -> Self {
        Self::with_config(ChunkingConfig::default())
    }

    /// Create a chunker; its configuration is validated before processing input.
    pub fn with_config(config: ChunkingConfig) -> Self {
        Self { config }
    }

    /// Create a chunker and validate its configuration immediately.
    pub fn try_with_config(config: ChunkingConfig) -> Result<Self> {
        config.validate()?;
        Ok(Self::with_config(config))
    }

    /// Return the boundary configuration used by this concrete chunker.
    pub fn config(&self) -> &ChunkingConfig {
        &self.config
    }

    /// Take ownership of a reader and return a lazy chunk iterator.
    ///
    /// The input window never exceeds `max_size` bytes and grows only as input
    /// arrives. A yielded chunk owns its bytes independently of that window.
    /// I/O errors are yielded once and then terminate the iterator.
    pub fn read_chunks<R: Read>(&self, reader: R) -> Result<ReadChunks<R>> {
        self.config.validate()?;
        Ok(ReadChunks {
            reader,
            config: self.config.clone(),
            buffer: Vec::new(),
            buffered_len_bytes: 0,
            eof: false,
            finished: false,
        })
    }
}

impl Default for FastCDCChunker {
    fn default() -> Self {
        Self::new()
    }
}

impl Chunker for FastCDCChunker {
    fn chunk(&self, data: &[u8]) -> Result<Vec<Vec<u8>>> {
        self.config.validate()?;
        Ok(FastCDC::new(
            data,
            self.config.min_size,
            self.config.avg_size,
            self.config.max_size,
        )
        .map(|chunk| data[chunk.offset..chunk.offset + chunk.length].to_vec())
        .collect())
    }
}

/// An owning iterator of chunks read with a bounded FastCDC input window.
///
/// The iterator retains at most one `max_size` input window, plus the current
/// independently owned output chunk. Memory is O(`max_size`) when callers
/// process and discard chunks as they arrive.
pub struct ReadChunks<R: Read> {
    reader: R,
    config: ChunkingConfig,
    buffer: Vec<u8>,
    buffered_len_bytes: usize,
    eof: bool,
    finished: bool,
}

impl<R: Read> ReadChunks<R> {
    fn fill_window(&mut self) -> Result<()> {
        while !self.eof && self.buffered_len_bytes < self.config.max_size {
            if self.buffered_len_bytes == self.buffer.len() {
                let initialized_len = self.buffer.len();
                let next_len = initialized_len
                    .saturating_add(initialized_len.max(INITIAL_BUFFER_SIZE_BYTES))
                    .min(self.config.max_size);
                self.buffer
                    .try_reserve_exact(next_len - initialized_len)
                    .map_err(|error| {
                        Error::ChunkingError(format!("Cannot allocate chunk input window: {error}"))
                    })?;
                self.buffer.resize(next_len, 0);
            }
            // Keep initialized spare bytes so short reads do not repeatedly
            // zero the entire unused window. No unsafe uninitialized reads.
            match self
                .reader
                .read(&mut self.buffer[self.buffered_len_bytes..])
            {
                Ok(0) => self.eof = true,
                Ok(length) => self.buffered_len_bytes += length,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(Error::Io(error)),
            }
        }
        Ok(())
    }
}

impl<R: Read> Iterator for ReadChunks<R> {
    type Item = Result<Vec<u8>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        if let Err(error) = self.fill_window() {
            self.finished = true;
            self.buffer.clear();
            self.buffered_len_bytes = 0;
            return Some(Err(error));
        }
        if self.buffered_len_bytes == 0 {
            self.finished = true;
            self.buffer = Vec::new();
            return None;
        }

        // Filling through max_size (or EOF) makes the first boundary independent
        // of the reader's read sizes, including short reads and interruptions.
        let boundary = FastCDC::new(
            &self.buffer[..self.buffered_len_bytes],
            self.config.min_size,
            self.config.avg_size,
            self.config.max_size,
        )
        .next();
        let length = match boundary {
            Some(boundary) if boundary.length > 0 && boundary.length <= self.buffered_len_bytes => {
                boundary.length
            }
            _ => {
                self.finished = true;
                self.buffer.clear();
                self.buffered_len_bytes = 0;
                return Some(Err(Error::ChunkingError(
                    "FastCDC returned an invalid chunk boundary".to_string(),
                )));
            }
        };

        // Hand the initialized window to the consumer, retaining only its
        // unconsumed suffix. In-place consumers can reuse that allocation
        // instead of simultaneously holding a window, chunk and output copy.
        self.buffer.truncate(self.buffered_len_bytes);
        let remaining = self.buffer.split_off(length);
        let chunk = std::mem::replace(&mut self.buffer, remaining);
        self.buffered_len_bytes -= length;
        Some(Ok(chunk))
    }
}

impl<R: Read> FusedIterator for ReadChunks<R> {}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::cell::Cell;
    use std::io::Cursor;
    use std::rc::Rc;

    use super::*;

    fn test_config() -> ChunkingConfig {
        ChunkingConfig::new(64, 256, 1024)
    }

    fn test_data(length: usize) -> Vec<u8> {
        let mut state = 0x1234_5678_u32;
        (0..length)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                state as u8
            })
            .collect()
    }

    fn reference_chunks(data: &[u8], config: &ChunkingConfig) -> Vec<Vec<u8>> {
        FastCDC::new(data, config.min_size, config.avg_size, config.max_size)
            .map(|chunk| data[chunk.offset..chunk.offset + chunk.length].to_vec())
            .collect()
    }

    #[test]
    fn slice_and_stream_match_official_fastcdc_boundaries() {
        let config = test_config();
        let chunker = FastCDCChunker::with_config(config.clone());
        for length in [0, 1, 63, 64, 65, 255, 256, 1023, 1024, 1025, 65539] {
            let data = test_data(length);
            let expected = reference_chunks(&data, &config);
            assert_eq!(chunker.chunk(&data).unwrap(), expected);
            let streamed = chunker
                .read_chunks(Cursor::new(&data))
                .unwrap()
                .collect::<Result<Vec<_>>>()
                .unwrap();
            assert_eq!(streamed, expected);
            assert_eq!(streamed.concat(), data);
        }
    }

    #[test]
    fn retained_slice_chunks_have_compact_allocations() {
        let config = test_config();
        let data = test_data(100_003);
        let chunks = FastCDCChunker::with_config(config).chunk(&data).unwrap();
        assert!(chunks.iter().all(|chunk| chunk.capacity() == chunk.len()));
        assert_eq!(chunks.concat(), data);
    }

    struct ShortReads {
        data: Cursor<Vec<u8>>,
        calls: usize,
    }

    impl Read for ShortReads {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.calls % 5 == 0 {
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            let length = output.len().min(1 + self.calls % 17);
            self.data.read(&mut output[..length])
        }
    }

    #[test]
    fn short_reads_and_interruptions_preserve_boundaries() {
        let data = test_data(100_003);
        let config = test_config();
        let reader = ShortReads {
            data: Cursor::new(data.clone()),
            calls: 0,
        };
        let chunks = FastCDCChunker::with_config(config.clone())
            .read_chunks(reader)
            .unwrap()
            .collect::<Result<Vec<_>>>()
            .unwrap();
        assert_eq!(chunks, reference_chunks(&data, &config));
    }

    #[test]
    fn empty_input_produces_no_chunks_and_iterator_is_fused() {
        let chunker = FastCDCChunker::new();
        assert!(chunker.chunk(&[]).unwrap().is_empty());
        let mut chunks = chunker.read_chunks(Cursor::new(Vec::<u8>::new())).unwrap();
        assert!(chunks.next().is_none());
        assert!(chunks.next().is_none());
    }

    #[test]
    fn small_inputs_do_not_allocate_the_maximum_window() {
        let chunker = FastCDCChunker::new();
        let mut chunks = chunker.read_chunks(Cursor::new(vec![42])).unwrap();
        assert_eq!(chunks.buffer.capacity(), 0);
        assert_eq!(chunks.next().unwrap().unwrap(), vec![42]);
        assert!(chunks.buffer.capacity() <= INITIAL_BUFFER_SIZE_BYTES);
        assert!(chunks.buffer.capacity() < ChunkingConfig::default().max_size);
        assert!(chunks.next().is_none());
    }

    #[test]
    fn input_window_and_chunks_respect_the_maximum_size() {
        let config = test_config();
        let data = test_data(100_003);
        let mut chunks = FastCDCChunker::with_config(config.clone())
            .read_chunks(Cursor::new(&data))
            .unwrap();
        let mut reconstructed = Vec::new();
        let mut lengths = Vec::new();
        while let Some(chunk) = chunks.next() {
            let chunk = chunk.unwrap();
            assert!(chunk.len() <= config.max_size);
            assert!(chunks.buffer.len() <= config.max_size);
            assert!(chunks.buffer.capacity() <= config.max_size);
            assert!(chunks.buffered_len_bytes <= config.max_size);
            lengths.push(chunk.len());
            reconstructed.extend_from_slice(&chunk);
        }
        assert!(
            lengths[..lengths.len() - 1]
                .iter()
                .all(|length| *length >= config.min_size)
        );
        assert_eq!(reconstructed, data);
    }

    struct FailAfter {
        remaining: usize,
        calls: Rc<Cell<usize>>,
    }

    impl Read for FailAfter {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            self.calls.set(self.calls.get() + 1);
            if self.remaining == 0 {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            let length = output.len().min(self.remaining);
            output[..length].fill(42);
            self.remaining -= length;
            Ok(length)
        }
    }

    #[test]
    fn io_errors_are_returned_once_and_do_not_publish_partial_input() {
        for available in [0, 17, 1024, 1041] {
            let calls = Rc::new(Cell::new(0));
            let mut chunks = FastCDCChunker::with_config(test_config())
                .read_chunks(FailAfter {
                    remaining: available,
                    calls: calls.clone(),
                })
                .unwrap();
            let mut yielded_bytes = 0;
            loop {
                match chunks.next().unwrap() {
                    Ok(chunk) => yielded_bytes += chunk.len(),
                    Err(Error::Io(error)) => {
                        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
                        break;
                    }
                    Err(error) => panic!("Unexpected error: {error}"),
                }
            }
            assert!(yielded_bytes <= available);
            if available < test_config().max_size {
                assert_eq!(yielded_bytes, 0);
            }
            let calls_before = calls.get();
            assert!(chunks.next().is_none());
            assert!(chunks.next().is_none());
            assert_eq!(calls.get(), calls_before);
            assert!(chunks.buffer.is_empty());
        }
    }

    #[test]
    fn invalid_configuration_returns_an_error_before_reading() {
        for config in [
            ChunkingConfig::new(0, 0, 0),
            ChunkingConfig::new(64, 255, 1024),
            ChunkingConfig::new(2048, 1024, 4096),
            ChunkingConfig::huge(),
        ] {
            let calls = Rc::new(Cell::new(0));
            let chunker = FastCDCChunker::with_config(config.clone());
            let result = chunker.read_chunks(FailAfter {
                remaining: 0,
                calls: calls.clone(),
            });
            assert_eq!(calls.get(), 0);
            if config == ChunkingConfig::huge() {
                assert!(result.is_ok());
            } else {
                assert!(matches!(result, Err(Error::InvalidConfig(_))));
                assert!(matches!(chunker.chunk(&[]), Err(Error::InvalidConfig(_))));
                assert!(FastCDCChunker::try_with_config(config).is_err());
            }
        }
    }
}
