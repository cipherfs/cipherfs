//! Linux six-volume whole-file acceptance with real FUSE and raw objects.
#[cfg(feature = "fuse")]
#[path = "support/volume_large.rs"]
mod acceptance;
#[cfg(feature = "fuse")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    if !cfg!(target_os = "linux") {
        return Err("This acceptance example needs Linux".into());
    }
    acceptance::run()
}
#[cfg(not(feature = "fuse"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    Err("Enable the fuse feature for this acceptance example".into())
}
