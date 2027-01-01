// An example reports what it did on the terminal.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use cipherfs::core::Vault;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let vault_path = "/tmp/test-vault";
    let password = "test123";

    // Create new vault
    println!("Creating test vault at: {}", vault_path);
    let vault = Vault::create(vault_path, password)?;
    println!("Vault created successfully!");

    // Add test files
    println!("\nAdding test files...");

    vault.write_file("/hello.txt", b"Hello, World! This is a test file.")?;
    println!("✓ Created /hello.txt");

    vault.write_file("/docs/readme.txt", b"# CipherFS\n\nThis is a readme file.")?;
    println!("✓ Created /docs/readme.txt");

    vault.write_file("/docs/guide.txt", b"User guide content goes here.")?;
    println!("✓ Created /docs/guide.txt");

    vault.write_file("/photos/.directory_marker", b"directory marker")?;
    vault.write_file("/photos/vacation.jpg", b"FAKE_IMAGE_DATA")?;
    println!("✓ Created /photos/ directory");

    vault.write_file("/data/binary.dat", b"\x00\x01\x02\x03\x04\x05")?;
    println!("✓ Created /data/binary.dat");

    // List all files
    println!("\nFiles in vault:");
    let files = vault.list_files()?;
    for file in &files {
        println!("  {} ({} bytes)", file.path, file.size);
    }

    println!("\n✅ Test vault created successfully!");
    println!("\nCredentials:");
    println!("  Path: {}", vault_path);
    println!("  Password: use the demonstration password specified in this example.");

    Ok(())
}
