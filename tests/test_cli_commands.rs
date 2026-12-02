#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::process::Command;
use std::sync::Mutex;

static CLI_TEST_LOCK: Mutex<()> = Mutex::new(());

fn krypthor_cmd(bin_path: &str, work_dir: &std::path::Path) -> Command {
    let mut cmd = Command::new(bin_path);
    cmd.current_dir(work_dir);
    cmd
}

#[test]
fn test_cli_vault_workflow() {
    let _lock = CLI_TEST_LOCK.lock().unwrap();
    let bin_path = env!("CARGO_BIN_EXE_krypthor");
    let test_dir = std::env::temp_dir().join("krypthor_cli_integration_test");
    if test_dir.exists() {
        let _ = fs::remove_dir_all(&test_dir);
    }
    fs::create_dir_all(&test_dir).expect("create test_dir");
    let _ = fs::write(test_dir.join("vaults.json"), "[]");

    let vault_path = test_dir.to_string_lossy().to_string();

    // 1. Create vault via CLI
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "create",
            "--name",
            "CliTestVault",
            "--path",
            &vault_path,
            "--password",
            "initial_secret",
        ])
        .output()
        .expect("Failed to execute create command");
    assert!(
        output.status.success(),
        "Vault creation failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // 2. Export recovery key via CLI
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "recovery-key",
            "--path",
            &vault_path,
            "--password",
            "initial_secret",
        ])
        .output()
        .expect("Failed to execute recovery-key command");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Vault Recovery Key:"));

    // Extract recovery key from stdout
    let mut recovery_key = String::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.contains('-') && trimmed.len() >= 64 {
            recovery_key = trimmed.to_string();
            break;
        }
    }
    assert!(
        !recovery_key.is_empty(),
        "Failed to extract recovery key from output: {stdout}"
    );

    // 3. Change password via CLI
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "change-password",
            "--path",
            &vault_path,
            "--old-password",
            "initial_secret",
            "--new-password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute change-password command");
    assert!(output.status.success());

    // 4. Old password should now fail to export recovery key
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "recovery-key",
            "--path",
            &vault_path,
            "--password",
            "initial_secret",
        ])
        .output()
        .expect("Failed to execute recovery-key command with old password");
    assert!(!output.status.success());

    // 5. New password succeeds
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "recovery-key",
            "--path",
            &vault_path,
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute recovery-key command with new password");
    assert!(output.status.success());

    // 6. Recover vault using recovery key
    let output = krypthor_cmd(bin_path, &test_dir)
        .args(["recover", "--path", &vault_path, "--key", &recovery_key])
        .output()
        .expect("Failed to execute recover command");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Vault successfully decrypted using recovery key!"));

    // 7. Store file via CLI (put)
    let tmp_src = std::env::temp_dir().join("krypthor_cli_sample.txt");
    fs::write(&tmp_src, b"Confidential financial data").unwrap();

    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "put",
            "--path",
            &vault_path,
            "--source",
            &tmp_src.to_string_lossy(),
            "--target",
            "finances/report.txt",
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute put command");
    assert!(output.status.success());

    // 8. List files via CLI (ls)
    let output = krypthor_cmd(bin_path, &test_dir)
        .args(["ls", "--path", &vault_path, "--password", "updated_secret"])
        .output()
        .expect("Failed to execute ls command");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("finances/report.txt"));

    // 8b. List files detailed (ls -l)
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "ls",
            "--path",
            &vault_path,
            "--password",
            "updated_secret",
            "-l",
        ])
        .output()
        .expect("Failed to execute ls -l command");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("finances/report.txt"));
    assert!(stdout.contains("202")); // year 202x

    // 8c. List files filtered (ls --pattern)
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "ls",
            "--path",
            &vault_path,
            "--password",
            "updated_secret",
            "--pattern",
            "report",
        ])
        .output()
        .expect("Failed to execute ls --pattern");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("finances/report.txt"));

    // 8d. Find files via CLI (find)
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "find",
            "--path",
            &vault_path,
            "-q",
            "report",
            "--password",
            "updated_secret",
            "-l",
        ])
        .output()
        .expect("Failed to execute find command");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("finances/report.txt"));

    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "find",
            "--path",
            &vault_path,
            "-q",
            "nonexistent_xyz",
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute find command with no match");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("No files matching 'nonexistent_xyz' found."));

    // 8e. List files JSON format (ls --json)
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "ls",
            "--path",
            &vault_path,
            "--password",
            "updated_secret",
            "--json",
        ])
        .output()
        .expect("Failed to execute ls --json");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"path\": \"finances/report.txt\""));

    // 9. Read file content via CLI (cat)
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "cat",
            "--path",
            &vault_path,
            "--file",
            "finances/report.txt",
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute cat command");
    assert!(output.status.success());
    assert_eq!(output.stdout, b"Confidential financial data");

    // 9b. Search file contents via CLI (grep)
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "grep",
            "--path",
            &vault_path,
            "-q",
            "financial",
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute grep command");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Found 1 match(es) across 1 file(s) for 'financial':"));
    assert!(stdout.contains("finances/report.txt"));
    assert!(stdout.contains("Confidential financial data"));

    // 9c. Grep with JSON format
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "grep",
            "--path",
            &vault_path,
            "-q",
            "financial",
            "--password",
            "updated_secret",
            "--json",
        ])
        .output()
        .expect("Failed to execute grep --json command");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"path\": \"finances/report.txt\""));
    assert!(stdout.contains("\"line_number\": 1"));

    // 9d. Grep with no match
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "grep",
            "--path",
            &vault_path,
            "-q",
            "nonexistent_phrase_xyz",
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute grep with no match");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("No matches found for 'nonexistent_phrase_xyz'."));

    // 9e. Test unmount command failure handling on invalid mountpoint
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "unmount",
            "--mountpoint",
            "/tmp/nonexistent_krypthor_mount_point",
        ])
        .output()
        .expect("Failed to execute unmount command");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Error unmounting") || stderr.contains("FUSE unmounting is not enabled")
    );

    // 9f. Test completions generation (Bash)
    let output = krypthor_cmd(bin_path, &test_dir)
        .args(["completions", "--shell", "bash"])
        .output()
        .expect("Failed to execute completions command");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("complete -F _krypthor"));

    // 9g. Test diff between vault file and local file
    let local_diff_file = test_dir.join("local_finances.txt");
    std::fs::write(
        &local_diff_file,
        b"Confidential financial data modified\nNew second line",
    )
    .unwrap();
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "diff",
            "--path",
            &vault_path,
            "--vault-file",
            "finances/report.txt",
            "--local",
            &local_diff_file.to_string_lossy(),
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute diff command");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Diff: finances/report.txt"));
    assert!(stdout.contains("-Confidential financial data"));
    assert!(stdout.contains("+Confidential financial data modified"));

    // 9h. Test diff with JSON format
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "diff",
            "--path",
            &vault_path,
            "--vault-file",
            "finances/report.txt",
            "--local",
            &local_diff_file.to_string_lossy(),
            "--password",
            "updated_secret",
            "--json",
        ])
        .output()
        .expect("Failed to execute diff --json command");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"are_identical\": false"));
    assert!(stdout.contains("\"additions\":"));

    #[cfg(not(feature = "fuse"))]
    {
        // 9i. Test mount command behavior with disabled FUSE feature
        let output = krypthor_cmd(bin_path, &test_dir)
            .args([
                "mount",
                "--path",
                &vault_path,
                "--mountpoint",
                "/tmp/dummy_mount_point",
                "--password",
                "updated_secret",
            ])
            .output()
            .expect("Failed to execute mount command");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert!(stderr.contains("FUSE mounting is not enabled"));
    }

    // 10. Check stats via CLI
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "stats",
            "--path",
            &vault_path,
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute stats command");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Decrypted Files: 1"));

    // 10b. Check stats JSON format
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "stats",
            "--path",
            &vault_path,
            "--password",
            "updated_secret",
            "--json",
        ])
        .output()
        .expect("Failed to execute stats --json");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"total_files\": 1"));

    // 11. Rename/move file via CLI (mv)
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "mv",
            "--path",
            &vault_path,
            "--old-path",
            "finances/report.txt",
            "--new-path",
            "archive/old_report.txt",
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute mv command");
    assert!(output.status.success());

    // 12. Delete file via CLI (rm)
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "rm",
            "--path",
            &vault_path,
            "--file",
            "archive/old_report.txt",
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute rm command");
    assert!(output.status.success());

    // 13. ls now shows empty
    let output = krypthor_cmd(bin_path, &test_dir)
        .args(["ls", "--path", &vault_path, "--password", "updated_secret"])
        .output()
        .expect("Failed to execute ls command");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Vault is empty."));

    // 14. Create folder via CLI (mkdir)
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "mkdir",
            "--path",
            &vault_path,
            "--folder",
            "documents/legal",
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute mkdir command");
    assert!(output.status.success());

    // 15. Import directory via CLI (import)
    let import_src = std::env::temp_dir().join("krypthor_cli_import_source");
    let _ = fs::remove_dir_all(&import_src);
    fs::create_dir_all(import_src.join("sub")).unwrap();
    fs::write(import_src.join("a.txt"), b"File A content").unwrap();
    fs::write(import_src.join("sub/b.txt"), b"File B content").unwrap();

    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "import",
            "--path",
            &vault_path,
            "--source",
            &import_src.to_string_lossy(),
            "--dest",
            "imported",
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute import command");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Successfully imported 2 file(s)"));

    // 16. Export vault via CLI (export)
    let export_dst = std::env::temp_dir().join("krypthor_cli_export_target");
    let _ = fs::remove_dir_all(&export_dst);

    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "export",
            "--path",
            &vault_path,
            "--dest",
            &export_dst.to_string_lossy(),
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute export command");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Successfully exported 2 decrypted file(s)"));

    assert_eq!(
        fs::read(export_dst.join("imported/a.txt")).unwrap(),
        b"File A content"
    );
    assert_eq!(
        fs::read(export_dst.join("imported/sub/b.txt")).unwrap(),
        b"File B content"
    );
    assert!(export_dst.join("documents/legal").is_dir());

    // 16b. Selective subfolder export via CLI (export --subfolder)
    let export_sub_dst = std::env::temp_dir().join("krypthor_cli_export_sub_target");
    let _ = fs::remove_dir_all(&export_sub_dst);

    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "export",
            "--path",
            &vault_path,
            "--dest",
            &export_sub_dst.to_string_lossy(),
            "--subfolder",
            "imported/sub",
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute export subfolder command");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Successfully exported 1 decrypted file(s) from subfolder 'imported/sub'")
    );
    assert_eq!(
        fs::read(export_sub_dst.join("b.txt")).unwrap(),
        b"File B content"
    );
    assert!(!export_sub_dst.join("imported/a.txt").exists());

    // 16c. Copy file and directory via CLI (cp and cp -r)
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "cp",
            "--path",
            &vault_path,
            "--src",
            "imported/a.txt",
            "--dst",
            "imported/a_backup.txt",
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute cp command");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Successfully copied 'imported/a.txt' to 'imported/a_backup.txt'"));

    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "cp",
            "--path",
            &vault_path,
            "--src",
            "imported/sub",
            "--dst",
            "imported/sub_copy",
            "-r",
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute cp -r command");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains(
        "Successfully copied 1 file(s) from directory 'imported/sub' to 'imported/sub_copy'"
    ));

    // 16d. Delete directory recursively via CLI (rm -r)
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "rm",
            "--path",
            &vault_path,
            "--file",
            "imported",
            "-r",
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute rm -r command");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Removed 4 item(s) in 'imported'."));

    // 17. Rename vault via CLI (rename-vault)
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "rename-vault",
            "--path",
            &vault_path,
            "--new-name",
            "SuperVault",
        ])
        .output()
        .expect("Failed to execute rename-vault command");
    assert!(output.status.success());

    // 18. List vaults via CLI and verify renamed name
    let output = krypthor_cmd(bin_path, &test_dir)
        .args(["list"])
        .output()
        .expect("Failed to execute list command");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("SuperVault"));

    // 18b. List vaults via CLI in JSON format
    let output = krypthor_cmd(bin_path, &test_dir)
        .args(["list", "--json"])
        .output()
        .expect("Failed to execute list --json");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"name\": \"SuperVault\""));

    // 19. Remove vault from vaults.json via CLI (remove)
    let output = krypthor_cmd(bin_path, &test_dir)
        .args(["remove", "--path", &vault_path])
        .output()
        .expect("Failed to execute remove command");
    assert!(output.status.success());

    // 20. Re-register vault via CLI (add)
    let output = krypthor_cmd(bin_path, &test_dir)
        .args(["add", "--path", &vault_path, "--name", "ReAddedVault"])
        .output()
        .expect("Failed to execute add command");
    assert!(output.status.success());

    // 21. Verify vault integrity via CLI (verify)
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "verify",
            "--path",
            &vault_path,
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute verify command");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Status:           HEALTHY"));
    assert!(stdout.contains("Valid Files:      1"));

    // 21b. Verify vault integrity in JSON format
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "verify",
            "--path",
            &vault_path,
            "--password",
            "updated_secret",
            "--json",
        ])
        .output()
        .expect("Failed to execute verify --json");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"is_healthy\": true"));

    // 22. Backup masterkey via CLI (backup-key)
    let custom_backup = test_dir.join("explicit_backup.json");
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "backup-key",
            "--path",
            &vault_path,
            "--out",
            &custom_backup.to_string_lossy(),
        ])
        .output()
        .expect("Failed to execute backup-key command");
    assert!(output.status.success());
    assert!(custom_backup.exists());

    // 23. Corrupt primary masterkey.json
    let primary_mk = test_dir.join("masterkey.json");
    fs::write(&primary_mk, b"broken json").unwrap();

    // 24. Restore masterkey via CLI (restore-key)
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "restore-key",
            "--path",
            &vault_path,
            "--from",
            &custom_backup.to_string_lossy(),
        ])
        .output()
        .expect("Failed to execute restore-key command");
    assert!(output.status.success());

    // 25. Verify vault again to confirm healthy restored masterkey
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "verify",
            "--path",
            &vault_path,
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute verify command after restore");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Status:           HEALTHY"));

    // 26. Benchmark command (standard and --json)
    let output = krypthor_cmd(bin_path, &test_dir)
        .args(["benchmark"])
        .output()
        .expect("Failed to execute benchmark command");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Running Cryptographic Performance Benchmark"));
    assert!(stdout.contains("Scrypt"));
    assert!(stdout.contains("AES-256-GCM"));

    let output = krypthor_cmd(bin_path, &test_dir)
        .args(["benchmark", "--json"])
        .output()
        .expect("Failed to execute benchmark --json command");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"scrypt_derivations_per_sec\""));
    assert!(stdout.contains("\"aes_gcm_encrypt_mb_per_sec\""));

    // 27. Doctor command (standard and --json)
    let output = krypthor_cmd(bin_path, &test_dir)
        .args(["doctor"])
        .output()
        .expect("Failed to execute doctor command");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Running Environment & System Diagnostics"));
    assert!(stdout.contains("Crypto: Entropy Source"));

    let output = krypthor_cmd(bin_path, &test_dir)
        .args(["doctor", "--json"])
        .output()
        .expect("Failed to execute doctor --json command");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"is_healthy\""));
    assert!(stdout.contains("\"checks\""));

    // 28. Hash command (standard and --json)
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "hash",
            "--path",
            &vault_path,
            "--file",
            "documents/legal/.keep",
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute hash command");
    assert!(
        output.status.success(),
        "Hash failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("SHA256:"));

    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "hash",
            "--path",
            &vault_path,
            "--file",
            "documents/legal/.keep",
            "--password",
            "updated_secret",
            "--json",
        ])
        .output()
        .expect("Failed to execute hash --json command");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"sha256\""));

    // 29. Prune command (standard and --json)
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "prune",
            "--path",
            &vault_path,
            "--dry-run",
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute prune command");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Pruning Vault"));

    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "prune",
            "--path",
            &vault_path,
            "--password",
            "updated_secret",
            "--json",
        ])
        .output()
        .expect("Failed to execute prune --json command");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"pruned_files\""));
    assert!(stdout.contains("\"bytes_reclaimed\""));

    // 30. Trash commands (list, json, restore, empty, permanent delete)
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "trash",
            "list",
            "--path",
            &vault_path,
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute trash list");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Trash items"));
    assert!(stdout.contains("old_report.txt"));

    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "trash",
            "list",
            "--path",
            &vault_path,
            "--password",
            "updated_secret",
            "--json",
        ])
        .output()
        .expect("Failed to execute trash list --json");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"original_path\": \"archive/old_report.txt\""));
    let trash_items: Vec<serde_json::Value> = serde_json::from_str(&stdout).unwrap();
    let old_report_item = trash_items
        .iter()
        .find(|item| item["original_path"].as_str() == Some("archive/old_report.txt"))
        .expect("archive/old_report.txt in trash");
    let trash_path_str = old_report_item["trash_path"].as_str().unwrap();

    // Restore from trash
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "trash",
            "restore",
            "--path",
            &vault_path,
            "-t",
            trash_path_str,
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute trash restore");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Restored"));

    // Verify restored content
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "cat",
            "--path",
            &vault_path,
            "--file",
            "archive/old_report.txt",
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute cat command on restored file");
    assert!(output.status.success());
    assert_eq!(output.stdout, b"Confidential financial data");

    // Test trash prune (standard and --json)
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "trash",
            "prune",
            "--path",
            &vault_path,
            "--days",
            "30",
            "--password",
            "updated_secret",
            "--json",
        ])
        .output()
        .expect("Failed to execute trash prune --json");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("\"pruned_trash_count\""));
    assert!(stdout.contains("\"retention_days\": 30"));

    // Empty remaining trash
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "trash",
            "empty",
            "--path",
            &vault_path,
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute trash empty");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Trash emptied: purged"));

    // Verify trash is now empty
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "trash",
            "list",
            "--path",
            &vault_path,
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute trash list after empty");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Trash is empty."));

    // Test permanent delete with --permanent
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "rm",
            "--path",
            &vault_path,
            "--file",
            "archive/old_report.txt",
            "--permanent",
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute rm --permanent");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("permanently deleted"));

    // Verify trash remains empty
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "trash",
            "list",
            "--path",
            &vault_path,
            "--password",
            "updated_secret",
        ])
        .output()
        .expect("Failed to execute trash list after permanent rm");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Trash is empty."));

    // Cleanup vault from vaults.json
    let _ = krypthor_cmd(bin_path, &test_dir)
        .args(["remove", "--path", &vault_path])
        .output();

    let _ = fs::remove_file(&tmp_src);
    let _ = fs::remove_dir_all(&import_src);
    let _ = fs::remove_dir_all(&export_dst);
    let _ = fs::remove_dir_all(&export_sub_dst);

    // Cleanup
    let _ = fs::remove_dir_all(&test_dir);
}

#[test]
fn test_cli_keyfile_workflow() {
    let _lock = CLI_TEST_LOCK.lock().unwrap();
    let bin_path = env!("CARGO_BIN_EXE_krypthor");
    let test_dir = std::env::temp_dir().join("krypthor_cli_keyfile_test");
    if test_dir.exists() {
        let _ = fs::remove_dir_all(&test_dir);
    }
    fs::create_dir_all(&test_dir).expect("create test_dir");

    let vault_dir = test_dir.join("vault");
    let vault_path = vault_dir.to_string_lossy().to_string();
    let keyfile_1 = test_dir.join("keyfile1.bin");
    let keyfile_2 = test_dir.join("keyfile2.bin");

    fs::write(&keyfile_1, b"first-super-secret-keyfile-content-32b!").expect("write keyfile1");
    fs::write(&keyfile_2, b"second-super-secret-keyfile-content-32b!").expect("write keyfile2");

    let kf1_path = keyfile_1.to_string_lossy().to_string();
    let kf2_path = keyfile_2.to_string_lossy().to_string();

    // 1. Create vault with keyfile
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "create",
            "--name",
            "KeyfileVault",
            "--path",
            &vault_path,
            "--password",
            "mypassword123",
            "--keyfile",
            &kf1_path,
        ])
        .output()
        .expect("create vault with keyfile");
    assert!(
        output.status.success(),
        "Vault creation failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // 2. Listing files without keyfile must fail
    let output = krypthor_cmd(bin_path, &test_dir)
        .args(["ls", "--path", &vault_path, "--password", "mypassword123"])
        .output()
        .expect("ls without keyfile");
    assert!(
        !output.status.success(),
        "Unlock without keyfile should have failed!"
    );

    // 3. Put a file using keyfile
    let sample_file = test_dir.join("secret_note.txt");
    fs::write(&sample_file, b"Confidential memo").expect("write sample");
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "put",
            "--path",
            &vault_path,
            "--source",
            &sample_file.to_string_lossy(),
            "--target",
            "notes/memo.txt",
            "--password",
            "mypassword123",
            "--keyfile",
            &kf1_path,
        ])
        .output()
        .expect("put with keyfile");
    assert!(
        output.status.success(),
        "Put failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // 4. Cat the file using keyfile
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "cat",
            "--path",
            &vault_path,
            "--file",
            "notes/memo.txt",
            "--password",
            "mypassword123",
            "--keyfile",
            &kf1_path,
        ])
        .output()
        .expect("cat with keyfile");
    assert!(output.status.success());
    assert_eq!(output.stdout, b"Confidential memo");

    // 5. Change password and keyfile via CLI
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "change-password",
            "--path",
            &vault_path,
            "--old-password",
            "mypassword123",
            "--old-keyfile",
            &kf1_path,
            "--new-password",
            "newpassword456",
            "--new-keyfile",
            &kf2_path,
        ])
        .output()
        .expect("change password and keyfile");
    assert!(
        output.status.success(),
        "Change password failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // 6. Old keyfile + old password fails
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "stats",
            "--path",
            &vault_path,
            "--password",
            "mypassword123",
            "--keyfile",
            &kf1_path,
        ])
        .output()
        .expect("stats with old creds");
    assert!(!output.status.success());

    // 7. New keyfile + new password succeeds
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "stats",
            "--path",
            &vault_path,
            "--password",
            "newpassword456",
            "--keyfile",
            &kf2_path,
        ])
        .output()
        .expect("stats with new creds");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Decrypted Files: 1"));

    // 8. Verify vault integrity with new keyfile
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "verify",
            "--path",
            &vault_path,
            "--password",
            "newpassword456",
            "--keyfile",
            &kf2_path,
        ])
        .output()
        .expect("verify with new keyfile");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Status:           HEALTHY"));

    // Cleanup
    let _ = krypthor_cmd(bin_path, &test_dir)
        .args(["remove", "--path", &vault_path])
        .output();
    let _ = fs::remove_dir_all(&test_dir);
}

#[test]
fn test_cli_compression_modes() {
    let _lock = CLI_TEST_LOCK.lock().unwrap();
    let bin_path = env!("CARGO_BIN_EXE_krypthor");
    let test_dir = std::env::temp_dir().join("krypthor_cli_compression_test");
    if test_dir.exists() {
        let _ = fs::remove_dir_all(&test_dir);
    }
    fs::create_dir_all(&test_dir).expect("create test_dir");

    let vault_dir = test_dir.join("vault");
    let vault_path = vault_dir.to_string_lossy().to_string();

    // 1. Create vault
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "create",
            "--name",
            "CompressionVault",
            "--path",
            &vault_path,
            "--password",
            "compress_secret123",
        ])
        .output()
        .expect("create vault");
    assert!(output.status.success());

    // 2. Put text file with --compression auto
    let sample_text = test_dir.join("large_sample.txt");
    let text_bytes = b"Rust 2024 zero-knowledge encrypted vault with zstd compression! ".repeat(50);
    fs::write(&sample_text, &text_bytes).expect("write sample text");

    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "put",
            "--path",
            &vault_path,
            "--source",
            &sample_text.to_string_lossy(),
            "--target",
            "docs/auto_compressed.txt",
            "--password",
            "compress_secret123",
            "--compression",
            "auto",
        ])
        .output()
        .expect("put auto");
    assert!(
        output.status.success(),
        "put auto failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Verify cat restores exact original content
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "cat",
            "--path",
            &vault_path,
            "--file",
            "docs/auto_compressed.txt",
            "--password",
            "compress_secret123",
        ])
        .output()
        .expect("cat auto");
    assert!(output.status.success());
    assert_eq!(output.stdout, text_bytes);

    // 3. Put with --compression never
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "put",
            "--path",
            &vault_path,
            "--source",
            &sample_text.to_string_lossy(),
            "--target",
            "docs/uncompressed.txt",
            "--password",
            "compress_secret123",
            "--compression",
            "never",
        ])
        .output()
        .expect("put never");
    assert!(output.status.success());

    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "cat",
            "--path",
            &vault_path,
            "--file",
            "docs/uncompressed.txt",
            "--password",
            "compress_secret123",
        ])
        .output()
        .expect("cat never");
    assert!(output.status.success());
    assert_eq!(output.stdout, text_bytes);

    // 4. Put with --compression always
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "put",
            "--path",
            &vault_path,
            "--source",
            &sample_text.to_string_lossy(),
            "--target",
            "docs/forced.txt",
            "--password",
            "compress_secret123",
            "--compression",
            "always",
        ])
        .output()
        .expect("put always");
    assert!(output.status.success());

    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "cat",
            "--path",
            &vault_path,
            "--file",
            "docs/forced.txt",
            "--password",
            "compress_secret123",
        ])
        .output()
        .expect("cat always");
    assert!(output.status.success());
    assert_eq!(output.stdout, text_bytes);

    // 5. Test import with --compression auto
    let import_src = test_dir.join("to_import");
    fs::create_dir_all(&import_src).expect("create import src");
    fs::write(
        import_src.join("sample.md"),
        b"# Markdown document\nData line",
    )
    .expect("write md");
    fs::write(import_src.join("photo.jpg"), b"JPEG_FAKE_DATA_123456").expect("write jpg");

    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "import",
            "--path",
            &vault_path,
            "--source",
            &import_src.to_string_lossy(),
            "--dest",
            "imported",
            "--password",
            "compress_secret123",
            "--compression",
            "auto",
        ])
        .output()
        .expect("import with auto compression");
    assert!(
        output.status.success(),
        "import failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Verify imported files
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "cat",
            "--path",
            &vault_path,
            "--file",
            "imported/sample.md",
            "--password",
            "compress_secret123",
        ])
        .output()
        .expect("cat imported sample.md");
    assert!(output.status.success());
    assert_eq!(output.stdout, b"# Markdown document\nData line");

    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "cat",
            "--path",
            &vault_path,
            "--file",
            "imported/photo.jpg",
            "--password",
            "compress_secret123",
        ])
        .output()
        .expect("cat imported photo.jpg");
    assert!(output.status.success());
    assert_eq!(output.stdout, b"JPEG_FAKE_DATA_123456");

    // 6. Verify vault integrity
    let output = krypthor_cmd(bin_path, &test_dir)
        .args([
            "verify",
            "--path",
            &vault_path,
            "--password",
            "compress_secret123",
        ])
        .output()
        .expect("verify vault");
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("HEALTHY"));

    // Cleanup
    let _ = krypthor_cmd(bin_path, &test_dir)
        .args(["remove", "--path", &vault_path])
        .output();
    let _ = fs::remove_dir_all(&test_dir);
}

#[test]
fn test_cli_completions() {
    let bin_path = env!("CARGO_BIN_EXE_krypthor");
    for shell in ["powershell", "bash"] {
        let output = Command::new(bin_path)
            .args(["completions", "--shell", shell])
            .output()
            .expect("Failed to execute completions command");
        assert!(
            output.status.success(),
            "completions for {shell} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("krypthor"),
            "completions output for {shell} missing binary name"
        );
    }
}
