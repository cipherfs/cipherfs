//! Configuration and validation for the FastCDC 2020 algorithm.

use super::ChunkingConfig;
use crate::core::{Error, Result};

impl ChunkingConfig {
    /// Create a configuration without panicking on invalid sizes.
    ///
    /// Call [`Self::validate`] to check it immediately, or use [`Self::try_new`].
    /// Chunkers validate configurations before reading any input.
    pub fn new(min_size: usize, avg_size: usize, max_size: usize) -> Self {
        Self {
            min_size,
            avg_size,
            max_size,
        }
    }

    /// Create and validate a configuration.
    pub fn try_new(min_size: usize, avg_size: usize, max_size: usize) -> Result<Self> {
        let config = Self::new(min_size, avg_size, max_size);
        config.validate()?;
        Ok(config)
    }

    /// Validate sizes before calling FastCDC, whose constructor asserts limits.
    pub fn validate(&self) -> Result<()> {
        // These are the supported size ranges of fastcdc::v2020::FastCDC.
        let ranges = [
            ("min_size", self.min_size, 64, 1024 * 1024),
            ("avg_size", self.avg_size, 256, 4 * 1024 * 1024),
            ("max_size", self.max_size, 1024, 16 * 1024 * 1024),
        ];
        for (name, size, lower, upper) in ranges {
            if !(lower..=upper).contains(&size) || size % 2 != 0 {
                return Err(Error::InvalidConfig(format!(
                    "{name} must be an even byte count in {lower}..={upper}, received {size}"
                )));
            }
        }
        if self.min_size > self.avg_size || self.avg_size > self.max_size {
            return Err(Error::InvalidConfig(
                "chunk sizes must satisfy min_size <= avg_size <= max_size".to_string(),
            ));
        }
        Ok(())
    }

    /// Configuration for workloads with smaller files.
    pub fn small() -> Self {
        Self::new(64 * 1024, 128 * 1024, 256 * 1024)
    }

    /// Default configuration for large files.
    pub fn large() -> Self {
        Self::new(1024 * 1024, 4 * 1024 * 1024, 8 * 1024 * 1024)
    }

    /// Configuration with a larger maximum window for very large files.
    pub fn huge() -> Self {
        Self::new(1024 * 1024, 4 * 1024 * 1024, 16 * 1024 * 1024)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use fastcdc::v2020::FastCDC;

    use super::*;

    #[test]
    fn presets_are_supported_by_fastcdc() {
        for config in [
            ChunkingConfig::default(),
            ChunkingConfig::small(),
            ChunkingConfig::large(),
            ChunkingConfig::huge(),
        ] {
            config.validate().unwrap();
            assert!(
                FastCDC::new(&[], config.min_size, config.avg_size, config.max_size)
                    .next()
                    .is_none()
            );
        }
        assert_eq!(ChunkingConfig::small().max_size, 256 * 1024);
        assert_eq!(ChunkingConfig::large().max_size, 8 * 1024 * 1024);
        assert_eq!(ChunkingConfig::huge().max_size, 16 * 1024 * 1024);
    }

    #[test]
    fn custom_config_preserves_sizes() {
        let config = ChunkingConfig::try_new(1024, 2048, 4096).unwrap();
        assert_eq!(config.min_size, 1024);
        assert_eq!(config.avg_size, 2048);
        assert_eq!(config.max_size, 4096);
    }

    #[test]
    fn invalid_sizes_return_errors_without_panicking() {
        let invalid_sizes = [
            (0, 0, 0),
            (62, 256, 1024),
            (64, 254, 1024),
            (64, 256, 1022),
            (65, 256, 1024),
            (64, 257, 1024),
            (64, 256, 1025),
            (1024 * 1024 + 2, 4 * 1024 * 1024, 8 * 1024 * 1024),
            (64, 4 * 1024 * 1024 + 2, 8 * 1024 * 1024),
            (64, 256, 16 * 1024 * 1024 + 2),
            (2048, 1024, 4096),
            (1024, 4096, 2048),
            (usize::MAX, usize::MAX, usize::MAX),
        ];
        for (min_size, avg_size, max_size) in invalid_sizes {
            let config = ChunkingConfig::new(min_size, avg_size, max_size);
            assert!(matches!(config.validate(), Err(Error::InvalidConfig(_))));
            assert!(matches!(
                ChunkingConfig::try_new(min_size, avg_size, max_size),
                Err(Error::InvalidConfig(_))
            ));
        }
    }

    #[test]
    fn range_endpoints_are_valid() {
        for config in [
            ChunkingConfig::try_new(64, 256, 1024).unwrap(),
            ChunkingConfig::try_new(1024 * 1024, 4 * 1024 * 1024, 16 * 1024 * 1024).unwrap(),
        ] {
            assert!(
                FastCDC::new(&[], config.min_size, config.avg_size, config.max_size)
                    .next()
                    .is_none()
            );
        }
    }
}
