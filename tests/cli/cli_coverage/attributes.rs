//! Content types and open attributes through the real CLI.

use super::{TestVault, assert_failure, assert_output_contains, assert_success};

fn stdout(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn long_listing_shows_the_content_type_taken_from_the_bytes() {
    let vault = TestVault::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let png = dir.path().join("image-bytes");
    std::fs::write(
        &png,
        b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR\0\0\0\x03\0\0\0\x05\x08\x02\0\0\0\0\0\0\0",
    )
    .unwrap();
    assert_success(
        &vault
            .run(&[
                "put",
                "--source",
                png.to_str().unwrap(),
                "--target",
                "named.txt",
            ])
            .unwrap(),
    )
    .unwrap();
    assert_success(
        &vault
            .run(&["write", "--path", "words", "--content", "plain words"])
            .unwrap(),
    )
    .unwrap();
    assert_success(&vault.run(&["mkdir", "--path", "folder"]).unwrap()).unwrap();
    let plain = vault.run(&["list"]).unwrap();
    assert_success(&plain).unwrap();
    assert!(!stdout(&plain).contains("image/png"));
    let long = vault.run(&["list", "--long"]).unwrap();
    assert_success(&long).unwrap();
    let text = stdout(&long);
    assert!(text.contains("named.txt  image/png  33 bytes"), "{text}");
    assert!(
        text.contains("words  application/octet-stream  11 bytes"),
        "{text}"
    );
    assert!(text.contains("folder  directory"), "{text}");
    assert_success(&vault.run(&["list", "-l"]).unwrap()).unwrap();
}

#[test]
fn attr_commands_set_get_list_and_remove() {
    let vault = TestVault::new().unwrap();
    assert_success(
        &vault
            .run(&["write", "--path", "doc.txt", "--content", "text"])
            .unwrap(),
    )
    .unwrap();
    let set = vault
        .run(&[
            "attr",
            "set",
            "--path",
            "doc.txt",
            "--key",
            "org.example.owner",
            "--value",
            "alice",
        ])
        .unwrap();
    assert_success(&set).unwrap();
    assert_success(
        &vault
            .run(&[
                "attr",
                "set",
                "--path",
                "doc.txt",
                "--key",
                "org.example.raw",
                "--value-hex",
                "00ff",
            ])
            .unwrap(),
    )
    .unwrap();
    let get = vault
        .run(&[
            "attr",
            "get",
            "--path",
            "doc.txt",
            "--key",
            "org.example.owner",
        ])
        .unwrap();
    assert_success(&get).unwrap();
    assert_eq!(get.stdout, b"alice");
    let raw = vault
        .run(&[
            "attr",
            "get",
            "--path",
            "doc.txt",
            "--key",
            "org.example.raw",
        ])
        .unwrap();
    assert_eq!(raw.stdout, [0, 255]);
    let list = vault.run(&["attr", "list", "--path", "doc.txt"]).unwrap();
    assert_success(&list).unwrap();
    assert_eq!(
        stdout(&list),
        "org.example.owner=alice\norg.example.raw=0x00ff\n"
    );
    // Directories carry attributes too; an implicit one gets an entry.
    assert_success(
        &vault
            .run(&["write", "--path", "dir/inner", "--content", "x"])
            .unwrap(),
    )
    .unwrap();
    assert_success(
        &vault
            .run(&[
                "attr",
                "set",
                "--path",
                "dir",
                "--key",
                "org.example.color",
                "--value",
                "blue",
            ])
            .unwrap(),
    )
    .unwrap();
    assert_output_contains(
        &vault.run(&["attr", "list", "--path", "dir"]).unwrap(),
        "org.example.color=blue",
    )
    .unwrap();
    // Failures: reserved namespace, key without a dot, missing key, missing path.
    for args in [
        vec![
            "attr",
            "set",
            "--path",
            "doc.txt",
            "--key",
            "cipherfs.x.y",
            "--value",
            "1",
        ],
        vec![
            "attr", "set", "--path", "doc.txt", "--key", "nodot", "--value", "1",
        ],
        vec![
            "attr",
            "get",
            "--path",
            "doc.txt",
            "--key",
            "org.example.none",
        ],
        vec![
            "attr",
            "remove",
            "--path",
            "doc.txt",
            "--key",
            "org.example.none",
        ],
        vec!["attr", "list", "--path", "missing"],
    ] {
        assert_failure(&vault.run(&args).unwrap()).unwrap();
    }
    let removed = vault
        .run(&[
            "attr",
            "remove",
            "--path",
            "doc.txt",
            "--key",
            "org.example.owner",
        ])
        .unwrap();
    assert_success(&removed).unwrap();
    assert_eq!(
        stdout(&vault.run(&["attr", "list", "--path", "doc.txt"]).unwrap()),
        "org.example.raw=0x00ff\n"
    );
}
