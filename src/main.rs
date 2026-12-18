use clap::Parser;
use krypthor::cli;
#[cfg(feature = "egui-ui")]
use krypthor::egui_ui;
#[cfg(all(unix, feature = "fuse"))]
use krypthor::fs_fuse;
use krypthor::mirror;
#[cfg(feature = "tui")]
use krypthor::tui_app;
use krypthor::vault;
#[cfg(feature = "web")]
use krypthor::web_server;
#[cfg(feature = "web")]
use krypthor::webdav_fs;
use krypthor::{SavedVault, load_saved_vaults, resolve_vault_replicas, save_saved_vaults};
use std::io::Write;
use std::path::{Path, PathBuf};

#[cfg(all(unix, feature = "fuse"))]
static MOUNT_RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

#[cfg(all(unix, feature = "fuse"))]
extern "C" fn sig_unmount_handler(_: libc::c_int) {
    MOUNT_RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
}

// Clap's debug command tree can exceed the default stack of the Windows main thread.
#[cfg(windows)]
fn run_cli_operation<T, F>(operation: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    std::thread::Builder::new()
        .name("krypthor-cli".to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(operation)
        .map_err(|e| format!("Failed to start CLI operation thread: {e}"))?
        .join()
        .map_err(|_| "CLI operation thread terminated unexpectedly".to_string())
}

#[cfg(not(windows))]
fn run_cli_operation<T, F>(operation: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    Ok(operation())
}

fn parse_cli_args() -> Result<cli::CliArgs, String> {
    run_cli_operation(cli::CliArgs::parse)
}

fn generate_completions(shell: clap_complete::Shell) -> Result<(), String> {
    run_cli_operation(move || {
        use clap::CommandFactory;

        let mut command = cli::CliArgs::command();
        clap_complete::generate(shell, &mut command, "krypthor", &mut std::io::stdout());
    })
}

fn main() {
    let args = match parse_cli_args() {
        Ok(args) => args,
        Err(e) => {
            eprintln!("Failed to parse command-line arguments: {e}");
            std::process::exit(1);
        }
    };

    #[cfg(feature = "tui")]
    if args.tui {
        if let Err(e) = tui_app::run_tui() {
            eprintln!("Error running TUI: {e}");
            std::process::exit(1);
        }
        return;
    }

    #[cfg(feature = "web")]
    if args.serve {
        let rt = match tokio::runtime::Runtime::new() {
            Ok(rt) => rt,
            Err(e) => {
                eprintln!("Failed to create tokio runtime: {e}");
                std::process::exit(1);
            }
        };
        if let Err(e) = rt.block_on(web_server::run_server("127.0.0.1", 8080)) {
            eprintln!("Web server error: {e}");
            std::process::exit(1);
        }
        return;
    }

    if let Some(command) = args.command {
        match command {
            cli::Commands::Tui => {
                #[cfg(feature = "tui")]
                {
                    if let Err(e) = tui_app::run_tui() {
                        eprintln!("Error running TUI: {e}");
                        std::process::exit(1);
                    }
                    return;
                }
                #[cfg(not(feature = "tui"))]
                {
                    eprintln!("TUI feature is disabled in this build.");
                    std::process::exit(1);
                }
            }
            cli::Commands::Serve { host, port } => {
                #[cfg(feature = "web")]
                {
                    let rt = match tokio::runtime::Runtime::new() {
                        Ok(rt) => rt,
                        Err(e) => {
                            eprintln!("Failed to create tokio runtime: {e}");
                            std::process::exit(1);
                        }
                    };
                    if let Err(e) = rt.block_on(web_server::run_server(&host, port)) {
                        eprintln!("Web server error: {e}");
                        std::process::exit(1);
                    }
                    return;
                }
                #[cfg(not(feature = "web"))]
                {
                    eprintln!("Web feature is disabled in this build.");
                    std::process::exit(1);
                }
            }
            cli::Commands::Webdav {
                path,
                host,
                port,
                password,
                keyfile,
            } => {
                #[cfg(feature = "web")]
                {
                    let pwd = match password {
                        Some(p) => p,
                        None => {
                            print!("Enter password to unlock vault: ");
                            let _ = std::io::stdout().flush();
                            let mut p = String::new();
                            let _ = std::io::stdin().read_line(&mut p);
                            p.trim().to_string()
                        }
                    };
                    let path_buf = Path::new(&path);
                    match vault::unlock_vault(path_buf, &pwd, keyfile.as_deref().map(Path::new)) {
                        Ok(master_key) => {
                            let rt = match tokio::runtime::Runtime::new() {
                                Ok(rt) => rt,
                                Err(e) => {
                                    eprintln!("Failed to create tokio runtime: {e}");
                                    std::process::exit(1);
                                }
                            };
                            if let Err(e) = rt.block_on(webdav_fs::run_webdav_server(
                                path_buf.to_path_buf(),
                                master_key,
                                &host,
                                port,
                            )) {
                                eprintln!("WebDAV server error: {e}");
                                std::process::exit(1);
                            }
                        }
                        Err(e) => {
                            eprintln!("Unlock failed: {e}");
                            std::process::exit(1);
                        }
                    }
                    return;
                }
                #[cfg(not(feature = "web"))]
                {
                    let _ = (path, host, port, password, keyfile);
                    eprintln!("Web feature is disabled in this build.");
                    std::process::exit(1);
                }
            }
            cli::Commands::List { json } => {
                let vaults = load_saved_vaults();
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&vaults).unwrap_or_else(|_| "[]".into())
                    );
                } else if vaults.is_empty() {
                    println!("No registered vaults found.");
                } else {
                    println!("Registered vaults:");
                    for (i, v) in vaults.iter().enumerate() {
                        if v.mirrors.is_empty() {
                            println!("  [{i}] {} ({})", v.name, v.path);
                        } else {
                            println!(
                                "  [{i}] {} ({}) [{} mirror(s)]",
                                v.name,
                                v.path,
                                v.mirrors.len()
                            );
                        }
                    }
                }
                return;
            }
            cli::Commands::Add { name, path } => {
                let path_buf = Path::new(&path);
                if !path_buf.join("masterkey.json").exists() {
                    eprintln!("Error: Directory '{path}' does not contain masterkey.json");
                    std::process::exit(1);
                }
                let mut vaults = load_saved_vaults();
                if vaults.iter().any(|v| v.path == path) {
                    println!("Vault at '{path}' is already registered.");
                    return;
                }
                let vault_name = name.unwrap_or_else(|| {
                    path_buf
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("vault")
                        .to_string()
                });
                vaults.push(SavedVault {
                    name: vault_name.clone(),
                    path: path.clone(),
                    mirrors: Vec::new(),
                });
                save_saved_vaults(&vaults);
                println!("Vault '{vault_name}' successfully registered ({path}).");
                return;
            }
            cli::Commands::Remove { path } => {
                let mut vaults = load_saved_vaults();
                let initial_len = vaults.len();
                vaults.retain(|v| v.path != path);
                if vaults.len() < initial_len {
                    save_saved_vaults(&vaults);
                    println!("Vault '{path}' unregistered successfully.");
                } else {
                    println!("Vault '{path}' was not found in registered vaults.");
                }
                return;
            }
            cli::Commands::RenameVault { path, new_name } => {
                let mut vaults = load_saved_vaults();
                if let Some(v) = vaults.iter_mut().find(|v| v.path == path) {
                    let old_name = v.name.clone();
                    v.name = new_name.clone();
                    save_saved_vaults(&vaults);
                    println!("Vault '{old_name}' renamed to '{new_name}'.");
                } else {
                    eprintln!("Error: Vault '{path}' not found in registered vaults.");
                    std::process::exit(1);
                }
                return;
            }
            cli::Commands::Create {
                name,
                path,
                password,
                keyfile,
            } => {
                let pwd = match password {
                    Some(p) => p,
                    None => {
                        print!("Enter password for new vault: ");
                        let _ = std::io::stdout().flush();
                        let mut p = String::new();
                        let _ = std::io::stdin().read_line(&mut p);
                        p.trim().to_string()
                    }
                };
                let path_buf = Path::new(&path);
                match vault::create_vault(path_buf, &pwd, keyfile.as_deref().map(Path::new)) {
                    Ok(_) => {
                        println!("Vault '{name}' created successfully at '{path}'!");
                        let mut vaults = load_saved_vaults();
                        vaults.push(SavedVault {
                            name,
                            path,
                            mirrors: Vec::new(),
                        });
                        save_saved_vaults(&vaults);
                    }
                    Err(e) => {
                        eprintln!("Error creating vault: {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            cli::Commands::Mount {
                path,
                mountpoint,
                password,
                keyfile,
            } => {
                #[cfg(all(unix, feature = "fuse"))]
                {
                    let pwd = match password {
                        Some(p) => p,
                        None => {
                            print!("Enter password to unlock vault: ");
                            let _ = std::io::stdout().flush();
                            let mut p = String::new();
                            let _ = std::io::stdin().read_line(&mut p);
                            p.trim().to_string()
                        }
                    };
                    let path_buf = Path::new(&path);
                    match vault::unlock_vault(path_buf, &pwd, keyfile.as_deref().map(Path::new)) {
                        Ok(master_key) => {
                            let mount_dir = Path::new(&mountpoint);
                            if let Err(e) = std::fs::create_dir_all(mount_dir) {
                                eprintln!("Error creating mount directory: {e}");
                                std::process::exit(1);
                            }

                            println!("Spawning FUSE mount at {mount_dir:?}...");
                            let fs_impl =
                                crate::fs_fuse::KrypthorFS::new(path_buf.to_path_buf(), master_key);
                            let mut mount_config = fuser::Config::default();
                            mount_config.mount_options =
                                vec![fuser::MountOption::CUSTOM("fsname=krypthor".to_string())];

                            MOUNT_RUNNING.store(true, std::sync::atomic::Ordering::SeqCst);
                            unsafe {
                                libc::signal(
                                    libc::SIGINT,
                                    sig_unmount_handler as *const () as usize,
                                );
                                libc::signal(
                                    libc::SIGTERM,
                                    sig_unmount_handler as *const () as usize,
                                );
                                libc::signal(
                                    libc::SIGHUP,
                                    sig_unmount_handler as *const () as usize,
                                );
                            }

                            match fuser::spawn_mount(fs_impl, mount_dir, &mount_config) {
                                Ok(session) => {
                                    println!("Vault mounted successfully at {mount_dir:?}.");
                                    println!("Press Ctrl+C to unmount.");
                                    while MOUNT_RUNNING.load(std::sync::atomic::Ordering::SeqCst) {
                                        std::thread::sleep(std::time::Duration::from_millis(200));
                                    }
                                    println!(
                                        "\nReceived termination signal. Unmounting {mount_dir:?} cleanly..."
                                    );
                                    drop(session);
                                    if crate::fs_fuse::is_mountpoint(mount_dir) {
                                        let _ =
                                            crate::fs_fuse::unmount_mountpoint(mount_dir, false);
                                    }
                                    println!("Vault unmounted successfully.");
                                }
                                Err(e) => {
                                    eprintln!("Mount failed: {e}");
                                    std::process::exit(1);
                                }
                            }
                        }
                        Err(e) => {
                            eprintln!("Unlock failed: {e}");
                            std::process::exit(1);
                        }
                    }
                }
                #[cfg(not(all(unix, feature = "fuse")))]
                {
                    let _ = (path, mountpoint, password, keyfile);
                    eprintln!("Error: FUSE mounting is not enabled in this build of krypthor.");
                    eprintln!(
                        "Please recompile with '--features fuse', or use WebDAV for drive access."
                    );
                    std::process::exit(1);
                }
            }
            cli::Commands::ChangePassword {
                path,
                old_password,
                new_password,
                old_keyfile,
                new_keyfile,
            } => {
                let old_pwd = match old_password {
                    Some(p) => p,
                    None => {
                        print!("Enter current password: ");
                        let _ = std::io::stdout().flush();
                        let mut p = String::new();
                        let _ = std::io::stdin().read_line(&mut p);
                        p.trim().to_string()
                    }
                };
                let new_pwd = match new_password {
                    Some(p) => p,
                    None => {
                        print!("Enter new password: ");
                        let _ = std::io::stdout().flush();
                        let mut p = String::new();
                        let _ = std::io::stdin().read_line(&mut p);
                        p.trim().to_string()
                    }
                };
                let path_buf = Path::new(&path);
                let replicas = resolve_vault_replicas(path_buf);
                match mirror::change_vault_password_mirrored(
                    &replicas,
                    &old_pwd,
                    old_keyfile.as_deref().map(Path::new),
                    &new_pwd,
                    new_keyfile.as_deref().map(Path::new),
                ) {
                    Ok(report) => {
                        println!("Vault password changed successfully for '{path}'!");
                        print_degraded_warning(&report);
                    }
                    Err(e) => {
                        eprintln!("Error changing password: {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            cli::Commands::RecoveryKey {
                path,
                password,
                keyfile,
                json,
            } => {
                let pwd = match password {
                    Some(p) => p,
                    None => {
                        print!("Enter vault password: ");
                        let _ = std::io::stdout().flush();
                        let mut p = String::new();
                        let _ = std::io::stdin().read_line(&mut p);
                        p.trim().to_string()
                    }
                };
                let path_buf = Path::new(&path);
                match vault::unlock_vault(path_buf, &pwd, keyfile.as_deref().map(Path::new)) {
                    Ok(master_key) => {
                        let rec_key = vault::export_recovery_key(&master_key);
                        if json {
                            println!(
                                "{}",
                                serde_json::json!({
                                    "path": path,
                                    "recovery_key": rec_key
                                })
                            );
                        } else {
                            println!("Vault Recovery Key:");
                            println!("  {rec_key}");
                            println!(
                                "\nStore this key safely! It can unlock your vault without a password."
                            );
                        }
                    }
                    Err(e) => {
                        eprintln!("Error unlocking vault: {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            cli::Commands::Recover { path, key } => {
                let rec_key = match key {
                    Some(k) => k,
                    None => {
                        print!("Enter recovery key: ");
                        let _ = std::io::stdout().flush();
                        let mut k = String::new();
                        let _ = std::io::stdin().read_line(&mut k);
                        k.trim().to_string()
                    }
                };
                let path_buf = Path::new(&path);
                let replicas = resolve_vault_replicas(path_buf);
                match vault::unlock_vault_with_recovery_key(&rec_key) {
                    Ok(master_key) => {
                        if let Err(e) = mirror::verify_recovery_key_mirrored(&replicas, &master_key)
                        {
                            eprintln!("Recovery key verification failed: {e}");
                            std::process::exit(1);
                        }
                        match mirror::list_files_mirrored(&replicas, &master_key) {
                            Ok(files) => {
                                println!("Vault successfully decrypted using recovery key!");
                                println!("Found {} file(s) in vault:", files.len());
                                for f in files {
                                    println!("  - {f}");
                                }
                            }
                            Err(e) => {
                                eprintln!("Decryption failed with recovery key: {e}");
                                std::process::exit(1);
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("Invalid recovery key: {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            cli::Commands::Ls {
                path,
                password,
                keyfile,
                long,
                pattern,
                json,
            } => {
                let pwd = match password {
                    Some(p) => p,
                    None => {
                        print!("Enter vault password: ");
                        let _ = std::io::stdout().flush();
                        let mut p = String::new();
                        let _ = std::io::stdin().read_line(&mut p);
                        p.trim().to_string()
                    }
                };
                let path_buf = Path::new(&path);
                let replicas = resolve_vault_replicas(path_buf);
                match mirror::unlock_vault_mirrored(
                    &replicas,
                    &pwd,
                    keyfile.as_deref().map(Path::new),
                ) {
                    Ok((master_key, _)) => {
                        match mirror::list_files_with_details_mirrored(&replicas, &master_key) {
                            Ok(items) => {
                                let pattern_lower = pattern.as_deref().map(str::to_lowercase);
                                let visible: Vec<&vault::FileItem> = items
                                    .iter()
                                    .filter(|item| {
                                        !item.path.ends_with("/.keep")
                                            && !item.path.starts_with(".trash/")
                                    })
                                    .filter(|item| {
                                        if let Some(ref pat) = pattern_lower {
                                            item.path.to_lowercase().contains(pat)
                                        } else {
                                            true
                                        }
                                    })
                                    .collect();

                                if json {
                                    println!(
                                        "{}",
                                        serde_json::to_string_pretty(&visible)
                                            .unwrap_or_else(|_| "[]".into())
                                    );
                                } else if visible.is_empty() {
                                    if pattern.is_some() {
                                        println!("No matching files found.");
                                    } else {
                                        println!("Vault is empty.");
                                    }
                                } else {
                                    for item in visible {
                                        if long {
                                            let size_str = format_bytes_cli(item.size);
                                            let date_str = item
                                                .modified
                                                .map(vault::format_timestamp)
                                                .unwrap_or_else(|| "—".into());
                                            println!("{size_str:<10} {date_str:<16} {}", item.path);
                                        } else {
                                            println!("{}", item.path);
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                eprintln!("Error listing files: {e}");
                                std::process::exit(1);
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("Unlock failed: {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            cli::Commands::Find {
                path,
                query,
                password,
                keyfile,
                long,
                json,
            } => {
                let pwd = match password {
                    Some(p) => p,
                    None => {
                        print!("Enter vault password: ");
                        let _ = std::io::stdout().flush();
                        let mut p = String::new();
                        let _ = std::io::stdin().read_line(&mut p);
                        p.trim().to_string()
                    }
                };
                let path_buf = Path::new(&path);
                let replicas = resolve_vault_replicas(path_buf);
                match mirror::unlock_vault_mirrored(
                    &replicas,
                    &pwd,
                    keyfile.as_deref().map(Path::new),
                ) {
                    Ok((master_key, _)) => {
                        match mirror::find_files_mirrored(&replicas, &master_key, &query) {
                            Ok(items) => {
                                if json {
                                    println!(
                                        "{}",
                                        serde_json::to_string_pretty(&items)
                                            .unwrap_or_else(|_| "[]".into())
                                    );
                                } else if items.is_empty() {
                                    println!("No files matching '{query}' found.");
                                } else {
                                    for item in items {
                                        if long {
                                            let size_str = format_bytes_cli(item.size);
                                            let date_str = item
                                                .modified
                                                .map(vault::format_timestamp)
                                                .unwrap_or_else(|| "—".into());
                                            println!("{size_str:<10} {date_str:<16} {}", item.path);
                                        } else {
                                            println!("{}", item.path);
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                eprintln!("Error searching files: {e}");
                                std::process::exit(1);
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("Unlock failed: {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            cli::Commands::Put {
                path,
                source,
                target,
                password,
                keyfile,
                compression,
            } => {
                let pwd = match password {
                    Some(p) => p,
                    None => {
                        print!("Enter vault password: ");
                        let _ = std::io::stdout().flush();
                        let mut p = String::new();
                        let _ = std::io::stdin().read_line(&mut p);
                        p.trim().to_string()
                    }
                };
                let src_file = match std::fs::File::open(&source) {
                    Ok(f) => f,
                    Err(e) => {
                        eprintln!("Failed to open source file '{source}': {e}");
                        std::process::exit(1);
                    }
                };
                let target_path = target.unwrap_or_else(|| {
                    Path::new(&source)
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| "imported_file".to_string())
                });
                let path_buf = Path::new(&path);
                let replicas = resolve_vault_replicas(path_buf);
                match mirror::unlock_vault_mirrored(
                    &replicas,
                    &pwd,
                    keyfile.as_deref().map(Path::new),
                ) {
                    Ok((master_key, _)) => {
                        match mirror::write_file_from_reader_mirrored(
                            &replicas,
                            &master_key,
                            &target_path,
                            src_file,
                            compression,
                        ) {
                            Ok((bytes_written, report)) => {
                                println!(
                                    "File stored as '{target_path}' ({}) in vault.",
                                    format_bytes_cli(bytes_written)
                                );
                                print_degraded_warning(&report);
                            }
                            Err(e) => {
                                eprintln!("Error storing file: {e}");
                                std::process::exit(1);
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("Unlock failed: {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            cli::Commands::Cat {
                path,
                file,
                password,
                keyfile,
            } => {
                let pwd = match password {
                    Some(p) => p,
                    None => {
                        print!("Enter vault password: ");
                        let _ = std::io::stdout().flush();
                        let mut p = String::new();
                        let _ = std::io::stdin().read_line(&mut p);
                        p.trim().to_string()
                    }
                };
                let path_buf = Path::new(&path);
                let replicas = resolve_vault_replicas(path_buf);
                match mirror::unlock_vault_mirrored(
                    &replicas,
                    &pwd,
                    keyfile.as_deref().map(Path::new),
                ) {
                    Ok((master_key, _)) => {
                        match mirror::read_file_mirrored(&replicas, &master_key, &file) {
                            Ok(read_res) => {
                                print_healed_notice(&read_res.healed_replicas);
                                let stdout = std::io::stdout();
                                let mut handle = stdout.lock();
                                if let Err(e) = handle
                                    .write_all(&read_res.content)
                                    .and_then(|()| handle.flush())
                                {
                                    eprintln!("Error writing file '{file}' to stdout: {e}");
                                    std::process::exit(1);
                                }
                            }
                            Err(e) => {
                                eprintln!("Error reading file '{file}': {e}");
                                std::process::exit(1);
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("Unlock failed: {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            cli::Commands::Rm {
                path,
                file,
                recursive,
                permanent,
                password,
                keyfile,
            } => {
                let pwd = match password {
                    Some(p) => p,
                    None => {
                        print!("Enter vault password: ");
                        let _ = std::io::stdout().flush();
                        let mut p = String::new();
                        let _ = std::io::stdin().read_line(&mut p);
                        p.trim().to_string()
                    }
                };
                let path_buf = Path::new(&path);
                let replicas = resolve_vault_replicas(path_buf);
                match mirror::unlock_vault_mirrored(
                    &replicas,
                    &pwd,
                    keyfile.as_deref().map(Path::new),
                ) {
                    Ok((master_key, _)) => {
                        if permanent {
                            if recursive {
                                match mirror::delete_dir_mirrored(&replicas, &master_key, &file) {
                                    Ok((count, report)) => {
                                        println!(
                                            "Permanently removed {count} item(s) in '{file}'."
                                        );
                                        print_degraded_warning(&report);
                                    }
                                    Err(e) => {
                                        eprintln!("Error deleting directory '{file}': {e}");
                                        std::process::exit(1);
                                    }
                                }
                            } else {
                                match mirror::delete_file_mirrored(&replicas, &master_key, &file) {
                                    Ok(report) => {
                                        println!("File '{file}' permanently deleted from vault.");
                                        print_degraded_warning(&report);
                                    }
                                    Err(e) => {
                                        eprintln!("Error deleting file: {e}");
                                        std::process::exit(1);
                                    }
                                }
                            }
                        } else if recursive {
                            match mirror::move_dir_to_trash_mirrored(&replicas, &master_key, &file)
                            {
                                Ok((_trash_dir, count, report)) => {
                                    println!(
                                        "Removed {count} item(s) in '{file}'. Moved to trash. Use 'krypthor trash restore' to recover or '--permanent' to delete without trash."
                                    );
                                    print_degraded_warning(&report);
                                }
                                Err(e) => {
                                    eprintln!("Error moving directory '{file}' to trash: {e}");
                                    std::process::exit(1);
                                }
                            }
                        } else {
                            match mirror::move_to_trash_mirrored(&replicas, &master_key, &file) {
                                Ok((trash_path, report)) => {
                                    println!(
                                        "Moved '{file}' to trash as '{trash_path}'. Use 'krypthor trash restore' to recover or '--permanent' to delete without trash."
                                    );
                                    print_degraded_warning(&report);
                                }
                                Err(e) => {
                                    eprintln!("Error moving file to trash: {e}");
                                    std::process::exit(1);
                                }
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("Unlock failed: {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            cli::Commands::Mv {
                path,
                old_path,
                new_path,
                password,
                keyfile,
            } => {
                let pwd = match password {
                    Some(p) => p,
                    None => {
                        print!("Enter vault password: ");
                        let _ = std::io::stdout().flush();
                        let mut p = String::new();
                        let _ = std::io::stdin().read_line(&mut p);
                        p.trim().to_string()
                    }
                };
                let path_buf = Path::new(&path);
                let replicas = resolve_vault_replicas(path_buf);
                match mirror::unlock_vault_mirrored(
                    &replicas,
                    &pwd,
                    keyfile.as_deref().map(Path::new),
                ) {
                    Ok((master_key, _)) => {
                        let files = match mirror::list_files_mirrored(&replicas, &master_key) {
                            Ok(f) => f,
                            Err(e) => {
                                eprintln!("Error inspecting vault: {e}");
                                std::process::exit(1);
                            }
                        };
                        let is_dir = files
                            .iter()
                            .any(|f| f.starts_with(&format!("{}/", old_path.trim_matches('/'))));
                        let result = if is_dir {
                            mirror::rename_dir_mirrored(
                                &replicas,
                                &master_key,
                                &old_path,
                                &new_path,
                            )
                        } else {
                            mirror::rename_file_mirrored(
                                &replicas,
                                &master_key,
                                &old_path,
                                &new_path,
                            )
                        };
                        match result {
                            Ok(report) => {
                                println!(
                                    "Successfully moved/renamed '{old_path}' to '{new_path}'."
                                );
                                print_degraded_warning(&report);
                            }
                            Err(e) => {
                                eprintln!("Error moving file: {e}");
                                std::process::exit(1);
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("Unlock failed: {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            cli::Commands::Cp {
                path,
                src,
                dst,
                recursive,
                password,
                keyfile,
            } => {
                let pwd = match password {
                    Some(p) => p,
                    None => {
                        print!("Enter vault password: ");
                        let _ = std::io::stdout().flush();
                        let mut p = String::new();
                        let _ = std::io::stdin().read_line(&mut p);
                        p.trim().to_string()
                    }
                };
                let path_buf = Path::new(&path);
                let replicas = resolve_vault_replicas(path_buf);
                match mirror::unlock_vault_mirrored(
                    &replicas,
                    &pwd,
                    keyfile.as_deref().map(Path::new),
                ) {
                    Ok((master_key, _)) => {
                        let files = match mirror::list_files_mirrored(&replicas, &master_key) {
                            Ok(f) => f,
                            Err(e) => {
                                eprintln!("Error listing files: {e}");
                                std::process::exit(1);
                            }
                        };
                        let clean_src = src.trim().trim_matches('/');
                        let is_dir = files
                            .iter()
                            .any(|f| f.starts_with(&format!("{clean_src}/")));

                        if is_dir {
                            if !recursive {
                                eprintln!(
                                    "Omitting directory '{src}'. Use -r or --recursive to copy directories."
                                );
                                std::process::exit(1);
                            }
                            match mirror::copy_dir_mirrored(&replicas, &master_key, &src, &dst) {
                                Ok((count, report)) => {
                                    println!(
                                        "Successfully copied {count} file(s) from directory '{src}' to '{dst}'."
                                    );
                                    print_degraded_warning(&report);
                                }
                                Err(e) => {
                                    eprintln!("Error copying directory: {e}");
                                    std::process::exit(1);
                                }
                            }
                        } else {
                            match mirror::copy_file_mirrored(&replicas, &master_key, &src, &dst) {
                                Ok(report) => {
                                    println!("Successfully copied '{src}' to '{dst}'.");
                                    print_degraded_warning(&report);
                                }
                                Err(e) => {
                                    eprintln!("Error copying file: {e}");
                                    std::process::exit(1);
                                }
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("Unlock failed: {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            cli::Commands::Stats {
                path,
                password,
                keyfile,
                json,
            } => {
                let pwd = match password {
                    Some(p) => p,
                    None => {
                        print!("Enter vault password: ");
                        let _ = std::io::stdout().flush();
                        let mut p = String::new();
                        let _ = std::io::stdin().read_line(&mut p);
                        p.trim().to_string()
                    }
                };
                let path_buf = Path::new(&path);
                let replicas = resolve_vault_replicas(path_buf);
                match mirror::unlock_vault_mirrored(
                    &replicas,
                    &pwd,
                    keyfile.as_deref().map(Path::new),
                ) {
                    Ok((master_key, _)) => {
                        match mirror::get_vault_stats_mirrored(&replicas, &master_key) {
                            Ok(stats) => {
                                if json {
                                    println!(
                                        "{}",
                                        serde_json::to_string_pretty(&stats)
                                            .unwrap_or_else(|_| "{}".into())
                                    );
                                } else {
                                    println!("Vault Statistics for '{path}':");
                                    println!("  Decrypted Files: {}", stats.total_files);
                                    println!(
                                        "  Payload Size:    {}",
                                        format_bytes_cli(stats.total_size_bytes)
                                    );
                                }
                            }
                            Err(e) => {
                                eprintln!("Error computing stats: {e}");
                                std::process::exit(1);
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("Unlock failed: {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            cli::Commands::Mkdir {
                path,
                folder,
                password,
                keyfile,
            } => {
                let pwd = match password {
                    Some(p) => p,
                    None => {
                        print!("Enter vault password: ");
                        let _ = std::io::stdout().flush();
                        let mut p = String::new();
                        let _ = std::io::stdin().read_line(&mut p);
                        p.trim().to_string()
                    }
                };
                let path_buf = Path::new(&path);
                let replicas = resolve_vault_replicas(path_buf);
                match mirror::unlock_vault_mirrored(
                    &replicas,
                    &pwd,
                    keyfile.as_deref().map(Path::new),
                ) {
                    Ok((master_key, _)) => {
                        match mirror::create_dir_mirrored(&replicas, &master_key, &folder) {
                            Ok(report) => {
                                println!("Directory '{folder}' created successfully in vault.");
                                print_degraded_warning(&report);
                            }
                            Err(e) => {
                                eprintln!("Error creating directory: {e}");
                                std::process::exit(1);
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("Unlock failed: {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            cli::Commands::Export {
                path,
                dest,
                subfolder,
                password,
                keyfile,
            } => {
                let pwd = match password {
                    Some(p) => p,
                    None => {
                        print!("Enter vault password: ");
                        let _ = std::io::stdout().flush();
                        let mut p = String::new();
                        let _ = std::io::stdin().read_line(&mut p);
                        p.trim().to_string()
                    }
                };
                let path_buf = Path::new(&path);
                let replicas = resolve_vault_replicas(path_buf);
                let dest_buf = Path::new(&dest);
                match mirror::unlock_vault_mirrored(
                    &replicas,
                    &pwd,
                    keyfile.as_deref().map(Path::new),
                ) {
                    Ok((master_key, source_replica)) => {
                        match vault::export_vault(
                            &source_replica,
                            &master_key,
                            dest_buf,
                            subfolder.as_deref(),
                        ) {
                            Ok(count) => {
                                if let Some(ref sub) = subfolder {
                                    println!(
                                        "Successfully exported {count} decrypted file(s) from subfolder '{sub}' to '{dest}'."
                                    );
                                } else {
                                    println!(
                                        "Successfully exported {count} decrypted file(s) to '{dest}'."
                                    );
                                }
                            }
                            Err(e) => {
                                eprintln!("Error exporting vault: {e}");
                                std::process::exit(1);
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("Unlock failed: {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            cli::Commands::Import {
                path,
                source,
                dest,
                password,
                keyfile,
                compression,
            } => {
                let pwd = match password {
                    Some(p) => p,
                    None => {
                        print!("Enter vault password: ");
                        let _ = std::io::stdout().flush();
                        let mut p = String::new();
                        let _ = std::io::stdin().read_line(&mut p);
                        p.trim().to_string()
                    }
                };
                let path_buf = Path::new(&path);
                let replicas = resolve_vault_replicas(path_buf);
                let src_buf = Path::new(&source);
                match mirror::unlock_vault_mirrored(
                    &replicas,
                    &pwd,
                    keyfile.as_deref().map(Path::new),
                ) {
                    Ok((master_key, _)) => {
                        match mirror::import_dir_mirrored(
                            &replicas,
                            &master_key,
                            src_buf,
                            dest.as_deref(),
                            compression,
                        ) {
                            Ok((count, report)) => {
                                println!(
                                    "Successfully imported {count} file(s) from '{source}' into vault."
                                );
                                print_degraded_warning(&report);
                            }
                            Err(e) => {
                                eprintln!("Error importing directory: {e}");
                                std::process::exit(1);
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("Unlock failed: {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            cli::Commands::Verify {
                path,
                password,
                keyfile,
                json,
            } => {
                let pwd = match password {
                    Some(p) => p,
                    None => {
                        print!("Enter vault password: ");
                        let _ = std::io::stdout().flush();
                        let mut p = String::new();
                        let _ = std::io::stdin().read_line(&mut p);
                        p.trim().to_string()
                    }
                };
                let path_buf = Path::new(&path);
                let replicas = resolve_vault_replicas(path_buf);
                match mirror::unlock_vault_mirrored(
                    &replicas,
                    &pwd,
                    keyfile.as_deref().map(Path::new),
                ) {
                    Ok((master_key, source_replica)) => {
                        match vault::verify_vault_integrity(&source_replica, &master_key) {
                            Ok(report) => {
                                if json {
                                    println!(
                                        "{}",
                                        serde_json::to_string_pretty(&report)
                                            .unwrap_or_else(|_| "{}".into())
                                    );
                                } else {
                                    println!("Vault Integrity Report for '{path}':");
                                    if report.is_healthy {
                                        println!(
                                            "  Status:           HEALTHY (All integrity checks passed)"
                                        );
                                    } else {
                                        println!(
                                            "  Status:           CORRUPTED (Integrity issues found!)"
                                        );
                                    }
                                    println!("  Files Checked:    {}", report.total_checked);
                                    println!("  Valid Files:      {}", report.valid_files);
                                    if report.trash_files > 0 {
                                        println!("  Trash Files:      {}", report.trash_files);
                                    }
                                    if !report.corrupted_files.is_empty() {
                                        println!(
                                            "  Corrupted Files ({}):",
                                            report.corrupted_files.len()
                                        );
                                        for c in &report.corrupted_files {
                                            println!("    - {c}");
                                        }
                                    }
                                    if !report.orphaned_files.is_empty() {
                                        println!(
                                            "  Orphaned Files ({}):",
                                            report.orphaned_files.len()
                                        );
                                        for o in &report.orphaned_files {
                                            println!("    - {o}");
                                        }
                                    }
                                }
                                if !report.is_healthy {
                                    std::process::exit(1);
                                }
                            }
                            Err(e) => {
                                eprintln!("Error verifying vault: {e}");
                                std::process::exit(1);
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("Unlock failed: {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            cli::Commands::BackupKey { path, out } => {
                let path_buf = Path::new(&path);
                match vault::create_masterkey_backup(path_buf, out.as_deref().map(Path::new)) {
                    Ok(dest) => {
                        println!(
                            "Masterkey backup created successfully at '{}'.",
                            dest.display()
                        );
                    }
                    Err(e) => {
                        eprintln!("Error creating masterkey backup: {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            cli::Commands::RestoreKey { path, from } => {
                let path_buf = Path::new(&path);
                match vault::restore_masterkey_backup(path_buf, from.as_deref().map(Path::new)) {
                    Ok(_) => {
                        let source_str = from.unwrap_or_else(|| "masterkey.json.bkup".to_string());
                        println!(
                            "Masterkey successfully restored from '{source_str}' to '{path}/masterkey.json'."
                        );
                    }
                    Err(e) => {
                        eprintln!("Error restoring masterkey: {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            cli::Commands::Benchmark { json } => {
                let bench = vault::run_benchmark();
                if json {
                    match serde_json::to_string_pretty(&bench) {
                        Ok(json_str) => println!("{json_str}"),
                        Err(e) => {
                            eprintln!("Error formatting JSON: {e}");
                            std::process::exit(1);
                        }
                    }
                } else {
                    println!("⚡ Running Cryptographic Performance Benchmark...\n");
                    println!(
                        "  • Scrypt (Key Derivation):    {:.1} ops/s  ({:.1} ms/op)",
                        bench.scrypt_derivations_per_sec, bench.scrypt_duration_ms
                    );
                    println!(
                        "  • AES-256-GCM Encryption:     {:.1} MB/s",
                        bench.aes_gcm_encrypt_mb_per_sec
                    );
                    println!(
                        "  • AES-256-GCM Decryption:     {:.1} MB/s",
                        bench.aes_gcm_decrypt_mb_per_sec
                    );
                    println!(
                        "  • SHA-256 (Path Obfuscation): {:.0} hashes/s\n",
                        bench.sha256_hashes_per_sec
                    );
                    println!("Total benchmark elapsed: {:.1} ms", bench.total_duration_ms);
                }
                return;
            }
            cli::Commands::Doctor { json } => {
                let saved = load_saved_vaults();
                let vault_paths: Vec<String> = saved.into_iter().map(|v| v.path).collect();
                let report = vault::run_doctor(&vault_paths);

                if json {
                    match serde_json::to_string_pretty(&report) {
                        Ok(json_str) => println!("{json_str}"),
                        Err(e) => {
                            eprintln!("Error formatting JSON: {e}");
                            std::process::exit(1);
                        }
                    }
                } else {
                    println!("🩺 Running Environment & System Diagnostics...\n");
                    for check in &report.checks {
                        let status_tag = match check.status.as_str() {
                            "ok" => "[OK]     ",
                            "warning" => "[WARN]   ",
                            _ => "[ERROR]  ",
                        };
                        println!("{status_tag} {}: {}", check.category, check.name);
                        println!("          {}\n", check.message);
                    }
                    if report.is_healthy {
                        println!(
                            "Status: All system checks passed healthy ({} vault(s) checked).",
                            report.vaults_checked
                        );
                    } else {
                        eprintln!(
                            "Status: Potential issues detected ({} vault(s) checked).",
                            report.vaults_checked
                        );
                        std::process::exit(1);
                    }
                }
                return;
            }
            cli::Commands::Hash {
                path,
                file,
                password,
                keyfile,
                json,
            } => {
                let pwd = match password {
                    Some(p) => p,
                    None => {
                        print!("Enter vault password: ");
                        let _ = std::io::stdout().flush();
                        let mut p = String::new();
                        let _ = std::io::stdin().read_line(&mut p);
                        p.trim().to_string()
                    }
                };
                let path_buf = Path::new(&path);
                match vault::unlock_vault(path_buf, &pwd, keyfile.as_deref().map(Path::new)) {
                    Ok(master_key) => match vault::hash_file(path_buf, &master_key, &file) {
                        Ok(res) => {
                            if json {
                                println!(
                                    "{}",
                                    serde_json::to_string_pretty(&res)
                                        .unwrap_or_else(|_| "{}".into())
                                );
                            } else {
                                println!("File:   {}", res.file);
                                println!("Size:   {}", format_bytes_cli(res.size_bytes));
                                println!("SHA256: {}", res.sha256);
                            }
                        }
                        Err(e) => {
                            eprintln!("Error computing hash: {e}");
                            std::process::exit(1);
                        }
                    },
                    Err(e) => {
                        eprintln!("Unlock failed: {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            cli::Commands::Prune {
                path,
                dry_run,
                password,
                keyfile,
                json,
            } => {
                let pwd = match password {
                    Some(p) => p,
                    None => {
                        print!("Enter vault password: ");
                        let _ = std::io::stdout().flush();
                        let mut p = String::new();
                        let _ = std::io::stdin().read_line(&mut p);
                        p.trim().to_string()
                    }
                };
                let path_buf = Path::new(&path);
                match vault::unlock_vault(path_buf, &pwd, keyfile.as_deref().map(Path::new)) {
                    Ok(master_key) => match vault::prune_vault(path_buf, &master_key, dry_run) {
                        Ok(report) => {
                            if json {
                                println!(
                                    "{}",
                                    serde_json::to_string_pretty(&report)
                                        .unwrap_or_else(|_| "{}".into())
                                );
                            } else {
                                println!("Pruning Vault '{}' (dry_run: {}):", path, report.dry_run);
                                println!("  Storage files scanned: {}", report.files_scanned);
                                println!("  Orphaned files found:  {}", report.pruned_files.len());
                                println!(
                                    "  Space reclaimed:       {}",
                                    format_bytes_cli(report.bytes_reclaimed)
                                );
                                for f in &report.pruned_files {
                                    println!("    - {f}");
                                }
                            }
                        }
                        Err(e) => {
                            eprintln!("Error pruning vault: {e}");
                            std::process::exit(1);
                        }
                    },
                    Err(e) => {
                        eprintln!("Unlock failed: {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            cli::Commands::Grep {
                path,
                pattern,
                case_sensitive,
                subfolder,
                max_matches,
                password,
                keyfile,
                json,
            } => {
                let pwd = match password {
                    Some(p) => p,
                    None => {
                        print!("Enter vault password: ");
                        let _ = std::io::stdout().flush();
                        let mut p = String::new();
                        let _ = std::io::stdin().read_line(&mut p);
                        p.trim().to_string()
                    }
                };
                let path_buf = Path::new(&path);
                match vault::unlock_vault(path_buf, &pwd, keyfile.as_deref().map(Path::new)) {
                    Ok(master_key) => {
                        match vault::grep_vault(
                            path_buf,
                            &master_key,
                            &pattern,
                            case_sensitive,
                            subfolder.as_deref(),
                            max_matches,
                        ) {
                            Ok(results) => {
                                if json {
                                    println!(
                                        "{}",
                                        serde_json::to_string_pretty(&results)
                                            .unwrap_or_else(|_| "[]".into())
                                    );
                                } else if results.is_empty() {
                                    println!("No matches found for '{pattern}'.");
                                } else {
                                    let total_matches: usize =
                                        results.iter().map(|r| r.matches.len()).sum();
                                    println!(
                                        "Found {total_matches} match(es) across {} file(s) for '{pattern}':\n",
                                        results.len()
                                    );
                                    for r in &results {
                                        println!("{}", r.path);
                                        for m in &r.matches {
                                            println!("  {:>4}: {}", m.line_number, m.line);
                                        }
                                        println!();
                                    }
                                }
                            }
                            Err(e) => {
                                eprintln!("Grep failed: {e}");
                                std::process::exit(1);
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("Unlock failed: {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            cli::Commands::Unmount { mountpoint, force } => {
                let mount_dir = Path::new(&mountpoint);
                println!("Unmounting {mount_dir:?}...");
                #[cfg(all(unix, feature = "fuse"))]
                {
                    match crate::fs_fuse::unmount_mountpoint(mount_dir, force) {
                        Ok(()) => println!("Successfully unmounted {mountpoint}."),
                        Err(e) => {
                            eprintln!("Error unmounting {mountpoint}: {e}");
                            std::process::exit(1);
                        }
                    }
                }
                #[cfg(not(all(unix, feature = "fuse")))]
                {
                    let _ = (mount_dir, force);
                    eprintln!("Error: FUSE unmounting is not enabled in this build of krypthor.");
                    eprintln!("Please recompile with '--features fuse'.");
                    std::process::exit(1);
                }
            }
            cli::Commands::Completions { shell } => {
                if let Err(e) = generate_completions(shell) {
                    eprintln!("Error generating shell completions: {e}");
                    std::process::exit(1);
                }
                return;
            }
            cli::Commands::Diff {
                path,
                vault_file,
                vault_file2,
                local,
                password,
                keyfile,
                json,
            } => {
                let pwd = match password {
                    Some(p) => p,
                    None => {
                        print!("Enter vault password: ");
                        let _ = std::io::stdout().flush();
                        let mut p = String::new();
                        let _ = std::io::stdin().read_line(&mut p);
                        p.trim().to_string()
                    }
                };
                let path_buf = Path::new(&path);
                match vault::unlock_vault(path_buf, &pwd, keyfile.as_deref().map(Path::new)) {
                    Ok(master_key) => {
                        let diff_result = match (vault_file2.as_deref(), local.as_deref()) {
                            (Some(vf2), None) => {
                                vault::diff_vault_files(path_buf, &master_key, &vault_file, vf2)
                            }
                            (None, Some(loc)) => vault::diff_vault_with_local(
                                path_buf,
                                &master_key,
                                &vault_file,
                                Path::new(loc),
                            ),
                            (Some(_), Some(_)) => {
                                eprintln!("Error: Cannot specify both --vault-file2 and --local.");
                                std::process::exit(1);
                            }
                            (None, None) => {
                                eprintln!("Error: Must specify either --vault-file2 or --local.");
                                std::process::exit(1);
                            }
                        };

                        match diff_result {
                            Ok(res) => {
                                if json {
                                    println!(
                                        "{}",
                                        serde_json::to_string_pretty(&res)
                                            .unwrap_or_else(|_| "{}".into())
                                    );
                                } else if res.are_identical {
                                    println!(
                                        "Files '{}' and '{}' are identical.",
                                        res.label_a, res.label_b
                                    );
                                } else {
                                    println!(
                                        "Diff: {} (+{} / -{} lines)",
                                        vault_file, res.additions, res.deletions
                                    );
                                    println!("{}", res.unified_diff);
                                }
                            }
                            Err(e) => {
                                eprintln!("Diff failed: {e}");
                                std::process::exit(1);
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("Unlock failed: {e}");
                        std::process::exit(1);
                    }
                }
                return;
            }
            cli::Commands::Trash(sub) => {
                match sub {
                    cli::TrashCommands::List {
                        path,
                        password,
                        keyfile,
                        json,
                    } => {
                        let pwd = match password {
                            Some(p) => p,
                            None => {
                                print!("Enter vault password: ");
                                let _ = std::io::stdout().flush();
                                let mut p = String::new();
                                let _ = std::io::stdin().read_line(&mut p);
                                p.trim().to_string()
                            }
                        };
                        let path_buf = Path::new(&path);
                        let replicas = resolve_vault_replicas(path_buf);
                        match mirror::unlock_vault_mirrored(
                            &replicas,
                            &pwd,
                            keyfile.as_deref().map(Path::new),
                        ) {
                            Ok((master_key, _)) => {
                                match mirror::list_trash_mirrored(&replicas, &master_key) {
                                    Ok(items) => {
                                        if json {
                                            println!(
                                                "{}",
                                                serde_json::to_string_pretty(&items)
                                                    .unwrap_or_else(|_| "[]".into())
                                            );
                                        } else if items.is_empty() {
                                            println!("Trash is empty.");
                                        } else {
                                            println!("Trash items ({} file(s)):\n", items.len());
                                            for item in &items {
                                                println!(
                                                    "  {} ({}) -> {}",
                                                    item.original_path,
                                                    format_bytes_cli(item.size_bytes),
                                                    item.trash_path
                                                );
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        eprintln!("Failed to list trash: {e}");
                                        std::process::exit(1);
                                    }
                                }
                            }
                            Err(e) => {
                                eprintln!("Unlock failed: {e}");
                                std::process::exit(1);
                            }
                        }
                    }
                    cli::TrashCommands::Restore {
                        path,
                        trash_path,
                        password,
                        keyfile,
                    } => {
                        let pwd = match password {
                            Some(p) => p,
                            None => {
                                print!("Enter vault password: ");
                                let _ = std::io::stdout().flush();
                                let mut p = String::new();
                                let _ = std::io::stdin().read_line(&mut p);
                                p.trim().to_string()
                            }
                        };
                        let path_buf = Path::new(&path);
                        let replicas = resolve_vault_replicas(path_buf);
                        match mirror::unlock_vault_mirrored(
                            &replicas,
                            &pwd,
                            keyfile.as_deref().map(Path::new),
                        ) {
                            Ok((master_key, _)) => {
                                match mirror::restore_trash_item_mirrored(
                                    &replicas,
                                    &master_key,
                                    &trash_path,
                                ) {
                                    Ok((dest, report)) => {
                                        println!("Restored '{trash_path}' to '{dest}'.");
                                        print_degraded_warning(&report);
                                    }
                                    Err(e) => {
                                        eprintln!("Error restoring from trash: {e}");
                                        std::process::exit(1);
                                    }
                                }
                            }
                            Err(e) => {
                                eprintln!("Unlock failed: {e}");
                                std::process::exit(1);
                            }
                        }
                    }
                    cli::TrashCommands::Empty {
                        path,
                        password,
                        keyfile,
                    } => {
                        let pwd = match password {
                            Some(p) => p,
                            None => {
                                print!("Enter vault password: ");
                                let _ = std::io::stdout().flush();
                                let mut p = String::new();
                                let _ = std::io::stdin().read_line(&mut p);
                                p.trim().to_string()
                            }
                        };
                        let path_buf = Path::new(&path);
                        let replicas = resolve_vault_replicas(path_buf);
                        match mirror::unlock_vault_mirrored(
                            &replicas,
                            &pwd,
                            keyfile.as_deref().map(Path::new),
                        ) {
                            Ok((master_key, _)) => {
                                match mirror::empty_trash_mirrored(&replicas, &master_key) {
                                    Ok((count, report)) => {
                                        println!("Trash emptied: purged {count} item(s).");
                                        print_degraded_warning(&report);
                                    }
                                    Err(e) => {
                                        eprintln!("Error emptying trash: {e}");
                                        std::process::exit(1);
                                    }
                                }
                            }
                            Err(e) => {
                                eprintln!("Unlock failed: {e}");
                                std::process::exit(1);
                            }
                        }
                    }
                    cli::TrashCommands::Prune {
                        path,
                        days,
                        password,
                        keyfile,
                        json,
                    } => {
                        let pwd = match password {
                            Some(p) => p,
                            None => {
                                print!("Enter vault password: ");
                                let _ = std::io::stdout().flush();
                                let mut p = String::new();
                                let _ = std::io::stdin().read_line(&mut p);
                                p.trim().to_string()
                            }
                        };
                        let path_buf = Path::new(&path);
                        let replicas = resolve_vault_replicas(path_buf);
                        match mirror::unlock_vault_mirrored(
                            &replicas,
                            &pwd,
                            keyfile.as_deref().map(Path::new),
                        ) {
                            Ok((master_key, _)) => {
                                let older_than_secs = days.saturating_mul(86400);
                                match mirror::prune_trash_mirrored(
                                    &replicas,
                                    &master_key,
                                    older_than_secs,
                                ) {
                                    Ok((count, report)) => {
                                        if json {
                                            println!(
                                                "{{\"pruned_trash_count\": {count}, \"retention_days\": {days}}}"
                                            );
                                        } else {
                                            println!(
                                                "Purged {count} item(s) from trash older than {days} day(s)."
                                            );
                                            print_degraded_warning(&report);
                                        }
                                    }
                                    Err(e) => {
                                        eprintln!("Error pruning trash: {e}");
                                        std::process::exit(1);
                                    }
                                }
                            }
                            Err(e) => {
                                eprintln!("Unlock failed: {e}");
                                std::process::exit(1);
                            }
                        }
                    }
                }
                return;
            }
            cli::Commands::Migrate {
                path,
                password,
                keyfile,
                dry_run,
                json,
            } => {
                handle_migrate_command(path, password, keyfile, dry_run, json);
                return;
            }
            cli::Commands::Mirror(sub) => {
                handle_mirror_command(sub);
                return;
            }
        }
    }

    #[cfg(feature = "egui-ui")]
    {
        if let Err(e) = egui_ui::run_gui() {
            eprintln!("Error running GUI: {e}");
            std::process::exit(1);
        }
    }

    #[cfg(not(feature = "egui-ui"))]
    {
        eprintln!("GUI is disabled in this build. Use --tui or a CLI command.");
    }
}

fn print_degraded_warning(report: &mirror::ReplicaWriteReport) {
    if !report.is_degraded() {
        return;
    }
    let total = report.succeeded.len() + report.failed.len();
    eprintln!(
        "Warning: Vault is DEGRADED ({}/{} replica(s) updated). Offline/failed replicas:",
        report.succeeded.len(),
        total
    );
    for (p, err) in &report.failed {
        eprintln!("  - {}: {err}", p.display());
    }
    eprintln!("Run 'krypthor mirror resilver --path <vault>' once replicas return online.");
}

fn print_healed_notice(healed: &[PathBuf]) {
    if healed.is_empty() {
        return;
    }
    let joined: Vec<String> = healed.iter().map(|p| p.display().to_string()).collect();
    eprintln!(
        "Notice: Self-healed corrupted/missing file copy on replica(s): {}",
        joined.join(", ")
    );
}

#[inline(never)]
fn handle_migrate_command(
    path: String,
    password: Option<String>,
    keyfile: Option<String>,
    dry_run: bool,
    json: bool,
) {
    let pwd = match password {
        Some(p) => p,
        None => {
            print!("Enter vault password: ");
            let _ = std::io::stdout().flush();
            let mut p = String::new();
            let _ = std::io::stdin().read_line(&mut p);
            p.trim().to_string()
        }
    };
    let path_buf = Path::new(&path);
    let replicas = resolve_vault_replicas(path_buf);
    match mirror::unlock_vault_mirrored(&replicas, &pwd, keyfile.as_deref().map(Path::new)) {
        Ok((master_key, _)) => {
            match mirror::migrate_vault_to_v2_mirrored(&replicas, &master_key, dry_run) {
                Ok(report) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into())
                        );
                    } else if report.dry_run {
                        println!("Migration Dry-Run for '{path}':");
                        println!("  Would migrate to v2: {}", report.migrated);
                        println!("  Already v2:          {}", report.already_v2);
                        if !report.failed.is_empty() {
                            eprintln!("  Failed ({}):", report.failed.len());
                            for f in &report.failed {
                                eprintln!("    - {f}");
                            }
                        }
                    } else {
                        println!("Migration to v2 complete for '{path}':");
                        println!("  Migrated to v2: {}", report.migrated);
                        println!("  Already v2:     {}", report.already_v2);
                        if !report.failed.is_empty() {
                            eprintln!("  Failed ({}):", report.failed.len());
                            for f in &report.failed {
                                eprintln!("    - {f}");
                            }
                            std::process::exit(1);
                        }
                    }
                }
                Err(e) => {
                    eprintln!("Migration failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        Err(e) => {
            eprintln!("Unlock failed: {e}");
            std::process::exit(1);
        }
    }
}

#[inline(never)]
fn handle_mirror_command(sub: cli::MirrorCommands) {
    match sub {
        cli::MirrorCommands::Add {
            path,
            mirror: mirror_path,
            no_sync,
        } => {
            let primary_buf = Path::new(&path);
            let mirror_buf = Path::new(&mirror_path);

            if !no_sync && let Err(e) = mirror::initialize_mirror(primary_buf, mirror_buf) {
                eprintln!("Error initializing mirror '{mirror_path}': {e}");
                std::process::exit(1);
            }

            let mut vaults = load_saved_vaults();
            if let Some(existing) = vaults.iter_mut().find(|v| v.path == path) {
                if existing.path == mirror_path {
                    eprintln!("Error: Mirror path cannot be identical to primary vault path.");
                    std::process::exit(1);
                }
                if !existing.mirrors.iter().any(|m| m == &mirror_path) {
                    existing.mirrors.push(mirror_path.clone());
                }
            } else {
                let vault_name = primary_buf
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("vault")
                    .to_string();
                vaults.push(SavedVault {
                    name: vault_name,
                    path: path.clone(),
                    mirrors: vec![mirror_path.clone()],
                });
            }
            save_saved_vaults(&vaults);
            if no_sync {
                println!(
                    "Mirror '{mirror_path}' registered for vault '{path}' (initial sync skipped)."
                );
            } else {
                println!("Mirror '{mirror_path}' initialized and registered for vault '{path}'.");
            }
        }
        cli::MirrorCommands::Remove {
            path,
            mirror: mirror_path,
        } => {
            let mut vaults = load_saved_vaults();
            let mut removed = false;
            if let Some(existing) = vaults.iter_mut().find(|v| v.path == path) {
                let before = existing.mirrors.len();
                existing.mirrors.retain(|m| m != &mirror_path);
                removed = existing.mirrors.len() < before;
            }
            if removed {
                save_saved_vaults(&vaults);
                println!(
                    "Mirror '{mirror_path}' removed from vault '{path}' (files on disk kept)."
                );
            } else {
                eprintln!("Mirror '{mirror_path}' was not registered for vault '{path}'.");
                std::process::exit(1);
            }
        }
        cli::MirrorCommands::List { path, json } => {
            let replicas = resolve_vault_replicas(Path::new(&path));
            if json {
                let entries: Vec<serde_json::Value> = replicas
                    .iter()
                    .enumerate()
                    .map(|(i, p)| {
                        serde_json::json!({
                            "path": p.to_string_lossy(),
                            "is_primary": i == 0,
                            "online": mirror::is_replica_online(p),
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&entries).unwrap_or_else(|_| "[]".into())
                );
            } else {
                println!("Replicas for vault '{path}' ({} total):", replicas.len());
                for (i, p) in replicas.iter().enumerate() {
                    let role = if i == 0 { "primary" } else { "mirror" };
                    let state = if mirror::is_replica_online(p) {
                        "online"
                    } else {
                        "OFFLINE"
                    };
                    println!("  [{role:<7}] [{state:<7}] {}", p.display());
                }
            }
        }
        cli::MirrorCommands::Status {
            path,
            password,
            keyfile,
            json,
        } => {
            let replicas = resolve_vault_replicas(Path::new(&path));
            let master_key = match password {
                Some(pwd) => match mirror::unlock_vault_mirrored(
                    &replicas,
                    &pwd,
                    keyfile.as_deref().map(Path::new),
                ) {
                    Ok((k, _)) => Some(k),
                    Err(e) => {
                        eprintln!("Unlock failed: {e}");
                        std::process::exit(1);
                    }
                },
                None => None,
            };

            match mirror::mirror_status(&replicas, master_key.as_ref()) {
                Ok(report) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into())
                        );
                    } else {
                        println!("Mirror Health:   {:?}", report.health);
                        println!(
                            "Online Replicas: {}/{}",
                            report.online_replicas, report.total_replicas
                        );
                        println!("Logical Files:   {}", report.total_logical_files);
                        for r in &report.replicas {
                            let role = if r.is_primary { "primary" } else { "mirror" };
                            let state = if r.online { "online" } else { "OFFLINE" };
                            println!(
                                "  [{role:<7}] [{state:<7}] {} (present={}, missing={}, stale={}, corrupted={}, mk_rev={})",
                                r.path,
                                r.present_files,
                                r.missing_files,
                                r.stale_files,
                                r.corrupted_files,
                                r.masterkey_revision
                            );
                        }
                    }
                }
                Err(e) => {
                    eprintln!("Error checking mirror status: {e}");
                    std::process::exit(1);
                }
            }
        }
        cli::MirrorCommands::Resilver {
            path,
            password,
            keyfile,
            dry_run,
            json,
        } => {
            let replicas = resolve_vault_replicas(Path::new(&path));
            let master_key = match password {
                Some(pwd) => match mirror::unlock_vault_mirrored(
                    &replicas,
                    &pwd,
                    keyfile.as_deref().map(Path::new),
                ) {
                    Ok((k, _)) => Some(k),
                    Err(e) => {
                        eprintln!("Unlock failed: {e}");
                        std::process::exit(1);
                    }
                },
                None => None,
            };

            match mirror::resilver_vault(&replicas, master_key.as_ref(), dry_run) {
                Ok(report) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into())
                        );
                    } else {
                        let mode = if report.dry_run { " (dry-run)" } else { "" };
                        println!("Resilver complete{mode}:");
                        println!("  Online replicas:   {}", report.online_replicas);
                        println!("  Files copied:      {}", report.files_copied);
                        println!("  Files healed:      {}", report.files_healed);
                        println!("  Files deleted:     {}", report.files_deleted);
                        println!("  Masterkeys synced: {}", report.masterkeys_synced);
                        if !report.offline_replicas.is_empty() {
                            println!(
                                "  Offline replicas:  {}",
                                report.offline_replicas.join(", ")
                            );
                        }
                        if !report.unrecoverable_corruptions.is_empty() {
                            eprintln!(
                                "  WARNING – Unrecoverable corruptions: {}",
                                report.unrecoverable_corruptions.join(", ")
                            );
                        }
                    }
                }
                Err(e) => {
                    eprintln!("Resilver failed: {e}");
                    std::process::exit(1);
                }
            }
        }
    }
}

fn format_bytes_cli(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}
