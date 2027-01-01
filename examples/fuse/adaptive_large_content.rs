//! Real Linux FUSE, raw-object, two-device and independent-reader acceptance.
#[cfg(all(target_os = "linux", feature = "fuse"))]
#[path = "support/adaptive_large.rs"]
mod acceptance;

#[cfg(all(target_os = "linux", feature = "fuse"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    acceptance::run()
}

#[cfg(not(all(target_os = "linux", feature = "fuse")))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    Err("This acceptance example needs Linux and the fuse feature".into())
}
