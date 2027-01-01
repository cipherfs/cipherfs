//! Optional command parsing and actual shell completion output.

use super::{assert_failure, assert_success, run_cipherfs_command};

#[test]
fn completion_generates_each_supported_shell() {
    for shell in ["bash", "zsh", "fish", "elvish", "powershell"] {
        let output = run_cipherfs_command(&["completion", "--shell", shell], None).unwrap();
        assert_success(&output).unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        for command in ["init", "list", "put", "get", "read", "write"] {
            assert!(stdout.contains(command), "{shell}: missing {command}");
        }
    }
}

#[test]
fn nonexistent_commands_and_options_fail_parsing() {
    for arguments in [
        vec!["serve", "--port", "8080"],
        vec!["pool", "add", "--name", "test-pool"],
        vec!["completion", "--shell", "bash", "--output", "out.bash"],
    ] {
        let output = run_cipherfs_command(&arguments, None).unwrap();
        assert_failure(&output).unwrap();
        assert!(output.stdout.is_empty());
    }
}
