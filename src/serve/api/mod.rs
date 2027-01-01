//! # API Module

pub mod audit;
pub mod conflicts;
pub mod devices;
pub mod diagnostics;
pub mod files;
pub mod local_commands;
#[cfg(feature = "sync")]
pub(in crate::serve) mod local_credentials;
pub mod local_pages;
pub mod policy;
pub mod recovery;
pub mod retention;
#[cfg(feature = "sync")]
pub mod server_api;
pub mod settings;
pub mod storage;
pub mod sync;
pub mod trash;
pub mod vault;
pub mod versions;

// Shared Rust HTTP contract
pub mod types;

pub use types::*;
