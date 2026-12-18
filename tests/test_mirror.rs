#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use krypthor::mirror::{
    MirrorHealth, change_vault_password_mirrored, copy_dir_mirrored, create_dir_mirrored,
    delete_dir_mirrored, delete_file_mirrored, empty_trash_mirrored, get_vault_stats_mirrored,
    initialize_mirror, list_trash_mirrored, mirror_status, move_dir_to_trash_mirrored,
    read_file_mirrored, rename_dir_mirrored, resilver_vault, restore_trash_item_mirrored,
    unlock_vault_mirrored, write_file_mirrored,
};
use krypthor::vault::{self, CompressionMode};
use krypthor::{SavedVault, vault_replicas_for_path};
use std::fs;
use std::path::{Path, PathBuf};

fn fresh_test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("krypthor_mirror_{name}_{}", std::process::id()));
    if dir.exists() {
        let _ = fs::remove_dir_all(&dir);
    }
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn corrupt_c9r_file(vault_dir: &Path, master_key: &[u8; 32], rel_path: &str) {
    let phys = vault::get_physical_filename(master_key, rel_path);
    let file_path = vault_dir.join("d").join(phys);
    let mut bytes = fs::read(&file_path).unwrap();
    let idx = bytes.len().saturating_sub(1);
    bytes[idx] ^= 0xFF;
    fs::write(&file_path, bytes).unwrap();
}

#[test]
fn test_saved_vault_backward_compatible_deserialization() {
    let legacy_json = r#"[{"name":"Legacy","path":"/tmp/legacy_vault"}]"#;
    let parsed: Vec<SavedVault> = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(parsed.len(), 1);
    assert!(parsed[0].mirrors.is_empty());

    let serialized = serde_json::to_string(&parsed).unwrap();
    assert!(!serialized.contains("mirrors"));

    let with_mirrors = vec![SavedVault {
        name: "Mirrored".to_string(),
        path: "/vault/a".to_string(),
        mirrors: vec![
            "/vault/b".to_string(),
            "/vault/a".to_string(),
            "/vault/b".to_string(),
        ],
    }];
    let replicas = vault_replicas_for_path(Path::new("/vault/a"), &with_mirrors);
    assert_eq!(
        replicas,
        vec![PathBuf::from("/vault/a"), PathBuf::from("/vault/b")]
    );
}

#[test]
fn test_mirror_init_and_replicated_write_read() {
    let root = fresh_test_dir("init_write_read");
    let primary = root.join("primary");
    let mirror_b = root.join("mirror_b");
    let mirror_c = root.join("mirror_c");

    vault::create_vault(&primary, "raid_secret", None).unwrap();
    let key = vault::unlock_vault(&primary, "raid_secret", None).unwrap();

    initialize_mirror(&primary, &mirror_b).unwrap();
    initialize_mirror(&primary, &mirror_c).unwrap();

    let replicas = vec![primary.clone(), mirror_b.clone(), mirror_c.clone()];
    let report = write_file_mirrored(
        &replicas,
        &key,
        "docs/spec.txt",
        b"RAID-1 replicated payload",
        CompressionMode::Auto,
    )
    .unwrap();
    assert!(!report.is_degraded());
    assert_eq!(report.succeeded.len(), 3);

    // Every replica must hold valid, identical plaintext
    for r in &replicas {
        let data = vault::read_file(r, &key, "docs/spec.txt").unwrap();
        assert_eq!(data, b"RAID-1 replicated payload");
    }

    let status = mirror_status(&replicas, Some(&key)).unwrap();
    assert_eq!(status.health, MirrorHealth::Healthy);
    assert_eq!(status.online_replicas, 3);
    assert_eq!(status.total_logical_files, 1);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_degraded_mode_write_and_resilver_catchup() {
    let root = fresh_test_dir("degraded_resilver");
    let primary = root.join("primary");
    let mirror_b = root.join("mirror_b");
    let offline_stash = root.join("mirror_b_offline");

    vault::create_vault(&primary, "raid_secret", None).unwrap();
    let key = vault::unlock_vault(&primary, "raid_secret", None).unwrap();
    initialize_mirror(&primary, &mirror_b).unwrap();

    // Take mirror_b offline
    fs::rename(&mirror_b, &offline_stash).unwrap();

    let replicas = vec![primary.clone(), mirror_b.clone()];
    let write_rep = write_file_mirrored(
        &replicas,
        &key,
        "notes/offline_write.txt",
        b"Written while mirror_b was offline",
        CompressionMode::Auto,
    )
    .unwrap();
    assert!(write_rep.is_degraded());
    assert_eq!(write_rep.succeeded, vec![primary.clone()]);
    assert_eq!(write_rep.failed.len(), 1);

    // Status while offline must be Degraded
    let st_offline = mirror_status(&replicas, Some(&key)).unwrap();
    assert_eq!(st_offline.health, MirrorHealth::Degraded);
    assert_eq!(st_offline.online_replicas, 1);

    // Bring mirror_b back online
    fs::rename(&offline_stash, &mirror_b).unwrap();

    // Still Degraded until resilver runs (1 missing file)
    let st_before = mirror_status(&replicas, Some(&key)).unwrap();
    assert_eq!(st_before.health, MirrorHealth::Degraded);
    assert_eq!(st_before.replicas[1].missing_files, 1);

    // Dry-run must not copy yet
    let dry = resilver_vault(&replicas, Some(&key), true).unwrap();
    assert!(dry.dry_run);
    assert_eq!(dry.files_copied, 1);
    assert!(vault::read_file(&mirror_b, &key, "notes/offline_write.txt").is_err());

    // Actual resilver catches mirror_b up
    let res = resilver_vault(&replicas, Some(&key), false).unwrap();
    assert_eq!(res.files_copied, 1);
    assert_eq!(res.files_deleted, 0);
    assert!(res.unrecoverable_corruptions.is_empty());

    let restored = vault::read_file(&mirror_b, &key, "notes/offline_write.txt").unwrap();
    assert_eq!(restored, b"Written while mirror_b was offline");

    let st_after = mirror_status(&replicas, Some(&key)).unwrap();
    assert_eq!(st_after.health, MirrorHealth::Healthy);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_read_failover_and_self_healing_on_bitrot() {
    let root = fresh_test_dir("bitrot_heal");
    let primary = root.join("primary");
    let mirror_b = root.join("mirror_b");

    vault::create_vault(&primary, "raid_secret", None).unwrap();
    let key = vault::unlock_vault(&primary, "raid_secret", None).unwrap();
    initialize_mirror(&primary, &mirror_b).unwrap();

    let replicas = vec![primary.clone(), mirror_b.clone()];
    write_file_mirrored(
        &replicas,
        &key,
        "important/data.bin",
        b"Zero-knowledge self-healing test content",
        CompressionMode::Auto,
    )
    .unwrap();

    // Corrupt primary ciphertext (simulate bit-rot)
    corrupt_c9r_file(&primary, &key, "important/data.bin");
    assert!(vault::read_file(&primary, &key, "important/data.bin").is_err());

    // Mirrored read must fail over to mirror_b and automatically heal primary
    let read_res = read_file_mirrored(&replicas, &key, "important/data.bin").unwrap();
    assert_eq!(
        read_res.content,
        b"Zero-knowledge self-healing test content"
    );
    assert_eq!(read_res.source_replica, mirror_b);
    assert_eq!(read_res.healed_replicas, vec![primary.clone()]);

    // Direct read on primary must now succeed again!
    let primary_after = vault::read_file(&primary, &key, "important/data.bin").unwrap();
    assert_eq!(primary_after, b"Zero-knowledge self-healing test content");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_failover_when_primary_is_completely_offline() {
    let root = fresh_test_dir("primary_offline");
    let primary = root.join("primary");
    let mirror_b = root.join("mirror_b");

    vault::create_vault(&primary, "raid_secret", None).unwrap();
    let key = vault::unlock_vault(&primary, "raid_secret", None).unwrap();
    initialize_mirror(&primary, &mirror_b).unwrap();

    let replicas = vec![primary.clone(), mirror_b.clone()];
    write_file_mirrored(
        &replicas,
        &key,
        "survive.txt",
        b"Survived total primary disk loss!",
        CompressionMode::Auto,
    )
    .unwrap();

    // Destroy primary completely
    fs::remove_dir_all(&primary).unwrap();

    let (unlocked_key, unlocked_from) =
        unlock_vault_mirrored(&replicas, "raid_secret", None).unwrap();
    assert_eq!(unlocked_key, key);
    assert_eq!(unlocked_from, mirror_b);

    let read_res = read_file_mirrored(&replicas, &unlocked_key, "survive.txt").unwrap();
    assert_eq!(read_res.content, b"Survived total primary disk loss!");
    assert_eq!(read_res.source_replica, mirror_b);
    assert!(read_res.healed_replicas.is_empty());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_tombstone_prevents_zombie_file_on_resilver() {
    let root = fresh_test_dir("tombstone_no_zombie");
    let primary = root.join("primary");
    let mirror_b = root.join("mirror_b");
    let offline_stash = root.join("mirror_b_offline");

    vault::create_vault(&primary, "raid_secret", None).unwrap();
    let key = vault::unlock_vault(&primary, "raid_secret", None).unwrap();
    initialize_mirror(&primary, &mirror_b).unwrap();

    let replicas = vec![primary.clone(), mirror_b.clone()];
    write_file_mirrored(
        &replicas,
        &key,
        "temp/ephemeral.txt",
        b"Delete me cleanly",
        CompressionMode::Auto,
    )
    .unwrap();

    // Mirror B goes offline while holding rev=1 Present
    fs::rename(&mirror_b, &offline_stash).unwrap();

    // Delete file while mirror B is offline -> creates Deleted tombstone rev=2 on primary
    let del_rep = delete_file_mirrored(&replicas, &key, "temp/ephemeral.txt").unwrap();
    assert!(del_rep.is_degraded());
    assert!(vault::read_file(&primary, &key, "temp/ephemeral.txt").is_err());

    // Mirror B returns online with old file
    fs::rename(&offline_stash, &mirror_b).unwrap();
    assert!(vault::read_file(&mirror_b, &key, "temp/ephemeral.txt").is_ok());

    // Resilver must propagate tombstone to mirror_b (NOT resurrect on primary!)
    let res = resilver_vault(&replicas, Some(&key), false).unwrap();
    assert_eq!(res.files_deleted, 1);
    assert_eq!(res.files_copied, 0);
    assert!(vault::read_file(&primary, &key, "temp/ephemeral.txt").is_err());
    assert!(vault::read_file(&mirror_b, &key, "temp/ephemeral.txt").is_err());

    // Re-creating the same path later (rev=3) must sync properly to both replicas
    write_file_mirrored(
        &replicas,
        &key,
        "temp/ephemeral.txt",
        b"Reborn intentionally",
        CompressionMode::Auto,
    )
    .unwrap();
    assert_eq!(
        vault::read_file(&mirror_b, &key, "temp/ephemeral.txt").unwrap(),
        b"Reborn intentionally"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_resilver_heals_corrupted_primary_from_healthy_mirror() {
    let root = fresh_test_dir("resilver_bitrot");
    let primary = root.join("primary");
    let mirror_b = root.join("mirror_b");

    vault::create_vault(&primary, "raid_secret", None).unwrap();
    let key = vault::unlock_vault(&primary, "raid_secret", None).unwrap();
    initialize_mirror(&primary, &mirror_b).unwrap();

    let replicas = vec![primary.clone(), mirror_b.clone()];
    write_file_mirrored(
        &replicas,
        &key,
        "archive/ledger.txt",
        b"Exact ledger contents",
        CompressionMode::Auto,
    )
    .unwrap();

    // Corrupt primary ciphertext
    corrupt_c9r_file(&primary, &key, "archive/ledger.txt");

    let status_before = mirror_status(&replicas, Some(&key)).unwrap();
    assert_eq!(status_before.health, MirrorHealth::Degraded);
    assert_eq!(status_before.replicas[0].corrupted_files, 1);

    let res = resilver_vault(&replicas, Some(&key), false).unwrap();
    assert_eq!(res.files_healed, 1);
    assert!(res.unrecoverable_corruptions.is_empty());

    assert_eq!(
        vault::read_file(&primary, &key, "archive/ledger.txt").unwrap(),
        b"Exact ledger contents"
    );
    let status_after = mirror_status(&replicas, Some(&key)).unwrap();
    assert_eq!(status_after.health, MirrorHealth::Healthy);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_change_password_mirrored_and_resilver_masterkey() {
    let root = fresh_test_dir("change_pw_resilver");
    let primary = root.join("primary");
    let mirror_b = root.join("mirror_b");
    let offline_stash = root.join("mirror_b_offline");

    vault::create_vault(&primary, "old_pass", None).unwrap();
    initialize_mirror(&primary, &mirror_b).unwrap();

    // Take mirror_b offline during password rotation
    fs::rename(&mirror_b, &offline_stash).unwrap();

    let replicas = vec![primary.clone(), mirror_b.clone()];
    let rep =
        change_vault_password_mirrored(&replicas, "old_pass", None, "new_pass", None).unwrap();
    assert!(rep.is_degraded());

    // Bring mirror_b back online (still has old masterkey.json)
    fs::rename(&offline_stash, &mirror_b).unwrap();
    assert!(vault::unlock_vault(&mirror_b, "new_pass", None).is_err());

    let new_key = vault::unlock_vault(&primary, "new_pass", None).unwrap();
    let res = resilver_vault(&replicas, Some(&new_key), false).unwrap();
    assert_eq!(res.masterkeys_synced, 1);

    // Mirror B must now unlock with new_pass!
    let mirror_key = vault::unlock_vault(&mirror_b, "new_pass", None).unwrap();
    assert_eq!(mirror_key, new_key);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_cli_mirror_workflow() {
    use std::process::Command;

    let bin_path = env!("CARGO_BIN_EXE_krypthor");
    let root = fresh_test_dir("cli_workflow");
    let primary = root.join("primary_vault");
    let mirror_b = root.join("mirror_b");
    let offline_stash = root.join("mirror_b_offline");
    let src_file = root.join("sample.txt");
    fs::write(&src_file, b"Mirrored via Krypthor CLI!").unwrap();

    let run_cli = |args: &[&str]| {
        Command::new(bin_path)
            .current_dir(&root)
            .args(args)
            .output()
            .expect("failed to run krypthor CLI")
    };

    let primary_str = primary.to_string_lossy().to_string();
    let mirror_str = mirror_b.to_string_lossy().to_string();
    let src_str = src_file.to_string_lossy().to_string();

    // 1. Create primary vault
    let out = run_cli(&[
        "create",
        "--name",
        "RaidVault",
        "--path",
        &primary_str,
        "--password",
        "cli_raid_pw",
    ]);
    assert!(
        out.status.success(),
        "create failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. Add mirror via CLI
    let out = run_cli(&[
        "mirror",
        "add",
        "--path",
        &primary_str,
        "--mirror",
        &mirror_str,
    ]);
    assert!(
        out.status.success(),
        "mirror add failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 3. List mirrors as JSON
    let out = run_cli(&["mirror", "list", "--path", &primary_str, "--json"]);
    assert!(out.status.success());
    let list_json = String::from_utf8_lossy(&out.stdout);
    assert!(list_json.contains("\"is_primary\": true"));
    assert!(list_json.contains("\"is_primary\": false"));

    // 4. Put file -> replicated to both primary and mirror_b
    let out = run_cli(&[
        "put",
        "--path",
        &primary_str,
        "--source",
        &src_str,
        "--target",
        "docs/mirrored.txt",
        "--password",
        "cli_raid_pw",
    ]);
    assert!(
        out.status.success(),
        "put failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 5. Simulate bit-rot on primary, then `cat` must fail over & self-heal!
    let key = vault::unlock_vault(&primary, "cli_raid_pw", None).unwrap();
    corrupt_c9r_file(&primary, &key, "docs/mirrored.txt");
    let out = run_cli(&[
        "cat",
        "--path",
        &primary_str,
        "--file",
        "docs/mirrored.txt",
        "--password",
        "cli_raid_pw",
    ]);
    assert!(
        out.status.success(),
        "cat failover failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, b"Mirrored via Krypthor CLI!");
    assert!(String::from_utf8_lossy(&out.stderr).contains("Self-healed"));
    assert_eq!(
        vault::read_file(&primary, &key, "docs/mirrored.txt").unwrap(),
        b"Mirrored via Krypthor CLI!"
    );

    // 6. Take mirror_b offline, permanently delete file on primary -> degraded warning
    fs::rename(&mirror_b, &offline_stash).unwrap();
    let out = run_cli(&[
        "rm",
        "--path",
        &primary_str,
        "--file",
        "docs/mirrored.txt",
        "--permanent",
        "--password",
        "cli_raid_pw",
    ]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("DEGRADED"));

    // 7. Bring mirror_b back online -> status shows degraded, resilver deletes stale file
    fs::rename(&offline_stash, &mirror_b).unwrap();
    let out = run_cli(&[
        "mirror",
        "status",
        "--path",
        &primary_str,
        "--password",
        "cli_raid_pw",
        "--json",
    ]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("\"health\": \"degraded\""));

    let out = run_cli(&[
        "mirror",
        "resilver",
        "--path",
        &primary_str,
        "--password",
        "cli_raid_pw",
        "--json",
    ]);
    assert!(out.status.success());
    let resilver_out = String::from_utf8_lossy(&out.stdout);
    assert!(resilver_out.contains("\"files_deleted\": 1"));
    assert!(vault::read_file(&mirror_b, &key, "docs/mirrored.txt").is_err());

    let out = run_cli(&[
        "mirror",
        "status",
        "--path",
        &primary_str,
        "--password",
        "cli_raid_pw",
        "--json",
    ]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("\"health\": \"healthy\""));

    // 8. Remove mirror
    let out = run_cli(&[
        "mirror",
        "remove",
        "--path",
        &primary_str,
        "--mirror",
        &mirror_str,
    ]);
    assert!(out.status.success());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_mirrored_dir_and_trash_operations_with_resilver() {
    let root = fresh_test_dir("dir_and_trash");
    let primary = root.join("primary");
    let mirror_b = root.join("mirror_b");
    let offline_stash = root.join("mirror_b_offline");

    vault::create_vault(&primary, "dir_trash_pw", None).unwrap();
    let key = vault::unlock_vault(&primary, "dir_trash_pw", None).unwrap();
    initialize_mirror(&primary, &mirror_b).unwrap();
    let replicas = vec![primary.clone(), mirror_b.clone()];

    // Create directory and files across both replicas
    create_dir_mirrored(&replicas, &key, "projects/alpha").unwrap();
    write_file_mirrored(
        &replicas,
        &key,
        "projects/alpha/spec.md",
        b"Alpha Spec",
        vault::CompressionMode::Auto,
    )
    .unwrap();
    write_file_mirrored(
        &replicas,
        &key,
        "projects/alpha/notes.txt",
        b"Alpha Notes",
        vault::CompressionMode::Auto,
    )
    .unwrap();

    // Copy directory -> replicated to mirror_b
    let (copied, copy_rep) =
        copy_dir_mirrored(&replicas, &key, "projects/alpha", "projects/beta").unwrap();
    assert_eq!(copied, 2);
    assert!(!copy_rep.is_degraded());
    assert_eq!(
        vault::read_file(&mirror_b, &key, "projects/beta/spec.md").unwrap(),
        b"Alpha Spec"
    );

    // Rename directory -> replicated to mirror_b, old paths tombstoned
    let ren_rep = rename_dir_mirrored(&replicas, &key, "projects/beta", "archive/beta_v2").unwrap();
    assert!(!ren_rep.is_degraded());
    assert_eq!(
        vault::read_file(&mirror_b, &key, "archive/beta_v2/notes.txt").unwrap(),
        b"Alpha Notes"
    );
    assert!(vault::read_file(&mirror_b, &key, "projects/beta/notes.txt").is_err());

    // Take mirror_b offline, move projects/alpha to trash, then bring mirror_b back and resilver
    fs::rename(&mirror_b, &offline_stash).unwrap();
    let (trash_dir, moved, trash_rep) =
        move_dir_to_trash_mirrored(&replicas, &key, "projects/alpha").unwrap();
    assert_eq!(moved, 2);
    assert!(trash_dir.starts_with(".trash/"));
    assert!(trash_rep.is_degraded());

    fs::rename(&offline_stash, &mirror_b).unwrap();
    let res = resilver_vault(&replicas, Some(&key), false).unwrap();
    assert!(res.files_copied >= 2);
    assert!(res.files_deleted >= 2);
    assert!(vault::read_file(&mirror_b, &key, "projects/alpha/spec.md").is_err());

    // Trash listing and restore across both replicas
    let trash_items = list_trash_mirrored(&replicas, &key).unwrap();
    assert_eq!(trash_items.len(), 2);
    let spec_trash = trash_items
        .iter()
        .find(|t| t.original_path == "projects/alpha/spec.md")
        .unwrap()
        .trash_path
        .clone();
    let (restored_to, rest_rep) =
        restore_trash_item_mirrored(&replicas, &key, &spec_trash).unwrap();
    assert_eq!(restored_to, "projects/alpha/spec.md");
    assert!(!rest_rep.is_degraded());
    assert_eq!(
        vault::read_file(&mirror_b, &key, "projects/alpha/spec.md").unwrap(),
        b"Alpha Spec"
    );

    // Empty remaining trash and permanently delete archive/beta_v2
    let (emptied, _) = empty_trash_mirrored(&replicas, &key).unwrap();
    assert!(emptied >= 1);
    assert!(list_trash_mirrored(&replicas, &key).unwrap().is_empty());

    let (del_count, del_rep) = delete_dir_mirrored(&replicas, &key, "archive/beta_v2").unwrap();
    assert!(del_count >= 2);
    assert!(!del_rep.is_degraded());
    assert!(vault::read_file(&mirror_b, &key, "archive/beta_v2/spec.md").is_err());

    // Stats work even when primary is offline (failover to mirror_b)
    fs::rename(&primary, &offline_stash).unwrap();
    let stats = get_vault_stats_mirrored(&replicas, &key).unwrap();
    assert_eq!(stats.total_files, 1);
    assert_eq!(stats.total_size_bytes, b"Alpha Spec".len() as u64);

    let _ = fs::remove_dir_all(&root);
}
