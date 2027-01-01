//! Content-defined chunking using the FastCDC 2020 algorithm.
//!
//! The streaming interface bounds its input window to the configured maximum
//! chunk size and produces the same boundaries as the slice interface.

pub use self::chunker::{Chunker, FastCDCChunker, ReadChunks};
pub use self::strategy::{ChunkingStrategy, FixedReadChunks, ReadStrategyChunks};

mod chunker;
mod config;
pub mod strategy;

/// FastCDC chunk sizes, in bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkingConfig {
    /// Minimum chunk size in bytes, except for the final chunk.
    pub min_size: usize,

    /// Target average chunk size in bytes.
    pub avg_size: usize,

    /// Maximum chunk size and streaming input window size in bytes.
    pub max_size: usize,
}

impl Default for ChunkingConfig {
    fn default() -> Self {
        Self::large()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_large() {
        let config = ChunkingConfig::default();
        assert_eq!(config, ChunkingConfig::large());
        assert_eq!(config.min_size, 1024 * 1024);
        assert_eq!(config.avg_size, 4 * 1024 * 1024);
        assert_eq!(config.max_size, 8 * 1024 * 1024);
        assert!(config.validate().is_ok());
    }
}
