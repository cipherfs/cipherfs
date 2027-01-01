//! Optional platform adapters; disabled adapters run no native build steps.
#![allow(clippy::print_stdout, clippy::print_stderr)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(feature = "fuse-t")]
    build_fuse();
    #[cfg(feature = "cli")]
    build_cli()?;
    Ok(())
}
#[cfg(feature = "fuse-t")]
fn build_fuse() {
    println!("cargo:rerun-if-changed=src/fuse/native/bridge.c");
    println!("cargo:rerun-if-changed=src/fuse/native/bridge.h");
    println!("cargo:rerun-if-changed=src/fuse/native/dispatcher.c");
    println!("cargo:rerun-if-changed=src/fuse/native/dispatcher.h");
    println!("cargo:rerun-if-env-changed=CIPHERFS_FUSE_T_INCLUDE_DIR");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos")
        && std::env::var_os("CARGO_FEATURE_FUSE_T").is_some()
    {
        let include = std::env::var_os("CIPHERFS_FUSE_T_INCLUDE_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| "/Library/Application Support/fuse-t/include/fuse3".into());
        cc::Build::new()
            .file("src/fuse/native/bridge.c")
            .file("src/fuse/native/dispatcher.c")
            .include(include)
            .flag_if_supported("-std=c11")
            .warnings(true)
            .compile("cipherfs_fuset_bridge");
    }
}

#[cfg(feature = "cli")]
fn build_cli() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return Ok(());
    }
    let plist = std::path::PathBuf::from(std::env::var("OUT_DIR")?).join("Info.plist");
    let version = std::env::var("CARGO_PKG_VERSION")?;
    std::fs::write(
        &plist,
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>CipherFS</string>
<key>CFBundleDisplayName</key><string>CipherFS</string>
<key>CFBundleIdentifier</key><string>com.cipherfs.cli</string>
<key>CFBundleExecutable</key><string>CipherFS</string>
<key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
<key>CFBundleVersion</key><string>{version}</string>
<key>CFBundleShortVersionString</key><string>{version}</string>
</dict></plist>
"#
        ),
    )?;
    // Pass paths as individual linker arguments, including paths with spaces.
    for arg in [
        "-Xlinker",
        "-sectcreate",
        "-Xlinker",
        "__TEXT",
        "-Xlinker",
        "__info_plist",
        "-Xlinker",
    ] {
        println!("cargo:rustc-link-arg-bin=cipherfs={arg}");
    }
    println!("cargo:rustc-link-arg-bin=cipherfs={}", plist.display());
    Ok(())
}
