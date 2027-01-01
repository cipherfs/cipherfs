//! CipherFS vault library, shared application services and optional adapters.
//! Build without default features for shared protocol types only.
// Test fixtures emit finite receipts; normal library builds still deny printing.
#![cfg_attr(test, allow(clippy::print_stdout, clippy::print_stderr))]

// Shared paths also compile unchanged in rustdoc examples.
#[allow(unused_extern_crates)]
extern crate self as cipherfs;

#[cfg(feature = "api")]
pub mod api;
#[cfg(feature = "client")]
pub mod client;
#[cfg(any(feature = "cli", feature = "serve"))]
pub mod configuration;
#[cfg(feature = "core")]
pub mod core;
#[cfg(feature = "core")]
pub mod diagnostics;
#[cfg(feature = "fuse")]
pub mod fuse;
pub mod protocol;
#[cfg(feature = "serve")]
pub mod serve;
#[cfg(feature = "sync")]
pub mod sync;
#[cfg(feature = "timestamp")]
#[doc(hidden)]
pub mod timestamp;

#[cfg(feature = "core")]
pub use core::{Error, Result, Vault};
