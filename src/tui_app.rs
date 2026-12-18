use crossterm::{
    event::{self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ratatui::{
    Terminal,
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap},
};
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[cfg(all(unix, feature = "fuse"))]
use crate::fs_fuse;
use crate::mirror;
use crate::vault;
use crate::{SavedVault, load_saved_vaults, save_saved_vaults, vault_replicas_for_path};
use zeroize::Zeroize;

enum InputMode {
    Normal,
    PasswordInput,
    UnlockKeyfileInput,
    RecoverKeyInput,
    AddVaultPathInput,
    AddMirrorPathInput,
    CreateNameInput,
    CreatePathInput,
    CreatePasswordInput,
    CreateKeyfileInput,
    RenameVaultInput,
}

struct TuiApp {
    vaults: Vec<SavedVault>,
    #[cfg(all(unix, feature = "fuse"))]
    active_mounts: HashMap<PathBuf, (fuser::BackgroundSession, PathBuf)>, // path -> (session, mountpoint)
    #[cfg(not(all(unix, feature = "fuse")))]
    active_mounts: HashMap<PathBuf, PathBuf>,
    unlocked_keys: HashMap<PathBuf, [u8; 32]>,
    list_state: ListState,
    input_mode: InputMode,
    input_value: String,
    status_message: String,
    status_is_error: bool,

    // Unlock state
    temp_password: String,

    // Create Wizard state
    create_name: String,
    create_path: String,
    create_password: String,

    // Auto-lock inactivity tracker
    last_interaction: Instant,
    auto_lock_timeout: Duration,
}

impl TuiApp {
    fn new() -> Self {
        let vaults = load_saved_vaults();
        let mut list_state = ListState::default();
        if !vaults.is_empty() {
            list_state.select(Some(0));
        }
        Self {
            vaults,
            active_mounts: HashMap::new(),
            unlocked_keys: HashMap::new(),
            list_state,
            input_mode: InputMode::Normal,
            input_value: String::new(),
            status_message: "Welcome to Krypthor Vault TUI!".to_string(),
            status_is_error: false,
            temp_password: String::new(),
            create_name: String::new(),
            create_path: String::new(),
            create_password: String::new(),
            last_interaction: Instant::now(),
            auto_lock_timeout: Duration::from_secs(15 * 60),
        }
    }

    fn check_auto_lock(&mut self) {
        if !self.unlocked_keys.is_empty()
            && self.last_interaction.elapsed() >= self.auto_lock_timeout
        {
            let count = self.unlocked_keys.len();
            self.active_mounts.clear();
            for key in self.unlocked_keys.values_mut() {
                key.zeroize();
            }
            self.unlocked_keys.clear();
            self.status_message = format!("Auto-locked {count} vault(s) after 15 min inactivity.");
            self.status_is_error = false;
        }
    }

    fn select_next(&mut self) {
        if self.vaults.is_empty() {
            return;
        }
        let i = match self.list_state.selected() {
            Some(i) => {
                if i >= self.vaults.len() - 1 {
                    0
                } else {
                    i + 1
                }
            }
            None => 0,
        };
        self.list_state.select(Some(i));
    }

    fn select_prev(&mut self) {
        if self.vaults.is_empty() {
            return;
        }
        let i = match self.list_state.selected() {
            Some(i) => {
                if i == 0 {
                    self.vaults.len() - 1
                } else {
                    i - 1
                }
            }
            None => 0,
        };
        self.list_state.select(Some(i));
    }

    fn replicas_for(&self, vault_path: &Path) -> Vec<PathBuf> {
        vault_replicas_for_path(vault_path, &self.vaults)
    }

    fn unlock_active_vault(&mut self, password: &str, keyfile: Option<&str>) {
        let Some(idx) = self.list_state.selected() else {
            return;
        };
        let vault = self.vaults[idx].clone();
        let vault_path = PathBuf::from(&vault.path);
        let replicas = self.replicas_for(&vault_path);
        let kf_path = keyfile.map(Path::new);

        match mirror::unlock_vault_mirrored(&replicas, password, kf_path) {
            Ok((master_key, _source)) => {
                self.mount_unlocked_vault(vault_path, master_key, &vault.name);
            }
            Err(e) => {
                self.status_message = format!("Unlock failed: {}", e);
                self.status_is_error = true;
            }
        }
    }

    fn recover_active_vault(&mut self, recovery_key: &str) {
        let Some(idx) = self.list_state.selected() else {
            return;
        };
        let vault = self.vaults[idx].clone();
        let vault_path = PathBuf::from(&vault.path);
        let replicas = self.replicas_for(&vault_path);

        match vault::unlock_vault_with_recovery_key(recovery_key) {
            Ok(master_key) => {
                if let Err(e) = mirror::verify_recovery_key_mirrored(&replicas, &master_key) {
                    self.status_message = format!("Recovery key failed to decrypt: {e}");
                    self.status_is_error = true;
                    return;
                }
                self.mount_unlocked_vault(vault_path, master_key, &vault.name);
            }
            Err(e) => {
                self.status_message = format!("Invalid recovery key: {e}");
                self.status_is_error = true;
            }
        }
    }

    fn mount_unlocked_vault(
        &mut self,
        vault_path: PathBuf,
        master_key: [u8; 32],
        vault_name: &str,
    ) {
        #[cfg(all(unix, feature = "fuse"))]
        {
            let home_dir = std::env::var("HOME").unwrap_or_else(|_| "/home/adrichel".to_string());
            let mount_base = Path::new(&home_dir).join("KrypthorMounts");
            let mount_dir = mount_base.join(vault_name);

            if let Err(e) = std::fs::create_dir_all(&mount_dir) {
                self.status_message = format!("Failed to create mount folder: {}", e);
                self.status_is_error = true;
                return;
            }

            let fs_impl = fs_fuse::KrypthorFS::new(vault_path.clone(), master_key);
            let mut mount_config = fuser::Config::default();
            mount_config.mount_options =
                vec![fuser::MountOption::CUSTOM("fsname=krypthor".to_string())];

            match fuser::spawn_mount(fs_impl, &mount_dir, &mount_config) {
                Ok(session) => {
                    self.unlocked_keys.insert(vault_path.clone(), master_key);
                    self.active_mounts
                        .insert(vault_path, (session, mount_dir.clone()));
                    self.status_message = format!("Vault unlocked! Mounted at {:?}", mount_dir);
                    self.status_is_error = false;
                }
                Err(e) => {
                    self.status_message = format!("Mount failed: {}", e);
                    self.status_is_error = true;
                }
            }
        }
        #[cfg(not(all(unix, feature = "fuse")))]
        {
            let _ = vault_name;
            self.unlocked_keys.insert(vault_path.clone(), master_key);
            self.active_mounts
                .insert(vault_path, PathBuf::from("unmounted"));
            self.status_message =
                "Vault unlocked in TUI (FUSE mount disabled in this build).".to_string();
            self.status_is_error = false;
        }
    }

    fn lock_active_vault(&mut self) {
        let Some(idx) = self.list_state.selected() else {
            return;
        };
        let vault_path = PathBuf::from(&self.vaults[idx].path);
        let was_unlocked = self.unlocked_keys.remove(&vault_path).is_some();
        #[cfg(all(unix, feature = "fuse"))]
        let unmounted = self.active_mounts.remove(&vault_path).map(|(_, mp)| mp);
        #[cfg(not(all(unix, feature = "fuse")))]
        let unmounted = self.active_mounts.remove(&vault_path);

        if was_unlocked {
            if let Some(mountpoint) = unmounted {
                self.status_message = format!("Vault locked. Unmounted {:?}", mountpoint);
            } else {
                self.status_message = "Vault locked.".to_string();
            }
            self.status_is_error = false;
        } else {
            self.status_message = "Vault is not unlocked.".to_string();
            self.status_is_error = true;
        }
    }

    fn add_existing_vault(&mut self, path_str: &str) {
        let path = PathBuf::from(path_str.trim());
        let mk_path = path.join("masterkey.json");
        if !mk_path.exists() {
            self.status_message =
                "Selected directory is not a valid vault (masterkey.json missing)".to_string();
            self.status_is_error = true;
            return;
        }

        let name = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "Existing Vault".to_string());

        let clean_path = path.to_string_lossy().into_owned();

        if self.vaults.iter().any(|v| v.path == clean_path) {
            self.status_message = "Vault is already in the list.".to_string();
            self.status_is_error = true;
            return;
        }

        self.vaults.push(SavedVault {
            name: name.clone(),
            path: clean_path,
            mirrors: Vec::new(),
        });
        save_saved_vaults(&self.vaults);
        self.list_state.select(Some(self.vaults.len() - 1));
        self.status_message = format!("Vault '{}' added successfully.", name);
        self.status_is_error = false;
    }

    fn create_vault(&mut self, name: &str, path_str: &str, password: &str, keyfile: Option<&str>) {
        let path = Path::new(path_str.trim());
        let kf_path = keyfile.map(Path::new);
        match vault::create_vault(path, password, kf_path) {
            Ok(_) => {
                self.vaults.push(SavedVault {
                    name: name.to_string(),
                    path: path_str.to_string(),
                    mirrors: Vec::new(),
                });
                save_saved_vaults(&self.vaults);
                self.list_state.select(Some(self.vaults.len() - 1));
                self.status_message = format!("Vault '{}' created and registered!", name);
                self.status_is_error = false;
            }
            Err(e) => {
                self.status_message = format!("Failed to create vault: {}", e);
                self.status_is_error = true;
            }
        }
    }
}

impl Drop for TuiApp {
    fn drop(&mut self) {
        for key in self.unlocked_keys.values_mut() {
            key.zeroize();
        }
        self.input_value.zeroize();
        self.temp_password.zeroize();
        self.create_password.zeroize();
    }
}

pub fn run_tui() -> Result<(), Box<dyn std::error::Error>> {
    // Setup terminal
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    // Create app state
    let mut app = TuiApp::new();
    let res = run_loop(&mut terminal, &mut app);

    // Restore terminal
    disable_raw_mode()?;
    execute!(
        terminal.backend_mut(),
        LeaveAlternateScreen,
        DisableMouseCapture
    )?;
    terminal.show_cursor()?;

    if let Err(err) = res {
        println!("Error running TUI: {:?}", err);
    }

    Ok(())
}

fn run_loop<B: ratatui::backend::Backend>(
    terminal: &mut Terminal<B>,
    app: &mut TuiApp,
) -> io::Result<()>
where
    io::Error: From<B::Error>,
{
    loop {
        app.check_auto_lock();
        terminal.draw(|f| ui_draw(f, app))?;

        if event::poll(Duration::from_millis(200))?
            && let Event::Key(key) = event::read()?
        {
            app.last_interaction = Instant::now();
            match app.input_mode {
                InputMode::Normal => match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => {
                        return Ok(());
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        app.select_next();
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        app.select_prev();
                    }
                    KeyCode::Char('u') | KeyCode::Enter => {
                        // Unlock/Lock toggle
                        if let Some(idx) = app.list_state.selected() {
                            let path = PathBuf::from(&app.vaults[idx].path);
                            if app.unlocked_keys.contains_key(&path) {
                                app.lock_active_vault();
                            } else {
                                app.input_mode = InputMode::PasswordInput;
                                app.input_value.clear();
                                app.status_message = "Enter vault password:".to_string();
                            }
                        }
                    }
                    KeyCode::Char('l') => {
                        app.lock_active_vault();
                    }
                    KeyCode::Char('a') => {
                        app.input_mode = InputMode::AddVaultPathInput;
                        app.input_value.clear();
                        app.status_message = "Enter path to existing vault folder:".to_string();
                    }
                    KeyCode::Char('c') => {
                        app.input_mode = InputMode::CreateNameInput;
                        app.input_value.clear();
                        app.status_message = "[Step 1/4] Enter name for new vault:".to_string();
                    }
                    KeyCode::Char('v') => {
                        if let Some(idx) = app.list_state.selected() {
                            let path = PathBuf::from(&app.vaults[idx].path);
                            if let Some(key) = app.unlocked_keys.get(&path) {
                                match vault::verify_vault_integrity(&path, key) {
                                    Ok(report) => {
                                        if report.is_healthy {
                                            app.status_message = format!(
                                                "Integrity HEALTHY: {} valid file(s) checked.",
                                                report.valid_files
                                            );
                                            app.status_is_error = false;
                                        } else {
                                            app.status_message = format!(
                                                "Integrity CORRUPTED: {} corrupted, {} orphaned file(s)!",
                                                report.corrupted_files.len(),
                                                report.orphaned_files.len()
                                            );
                                            app.status_is_error = true;
                                        }
                                    }
                                    Err(e) => {
                                        app.status_message = format!("Integrity check failed: {e}");
                                        app.status_is_error = true;
                                    }
                                }
                            } else {
                                app.status_message =
                                    "Vault must be unlocked to verify integrity.".to_string();
                                app.status_is_error = true;
                            }
                        }
                    }
                    KeyCode::Char('b') => {
                        if let Some(idx) = app.list_state.selected() {
                            let path = PathBuf::from(&app.vaults[idx].path);
                            match vault::create_masterkey_backup(&path, None) {
                                Ok(dest) => {
                                    let filename = dest
                                        .file_name()
                                        .and_then(|n| n.to_str())
                                        .unwrap_or("backup");
                                    app.status_message =
                                        format!("Masterkey backup created: {filename}");
                                    app.status_is_error = false;
                                }
                                Err(e) => {
                                    app.status_message = format!("Masterkey backup failed: {e}");
                                    app.status_is_error = true;
                                }
                            }
                        }
                    }
                    KeyCode::Char('r') => {
                        if app.list_state.selected().is_some() {
                            app.input_mode = InputMode::RecoverKeyInput;
                            app.input_value.clear();
                            app.status_message =
                                "Enter 64-char recovery key to unlock:".to_string();
                        }
                    }
                    KeyCode::Char('n') => {
                        if let Some(idx) = app.list_state.selected() {
                            let current_name = app.vaults[idx].name.clone();
                            app.input_mode = InputMode::RenameVaultInput;
                            app.input_value = current_name.clone();
                            app.status_message = format!("Enter new name for '{current_name}':");
                        }
                    }
                    KeyCode::Char('d') => {
                        if let Some(idx) = app.list_state.selected() {
                            let vault = app.vaults.remove(idx);
                            save_saved_vaults(&app.vaults);
                            if !app.vaults.is_empty() {
                                let new_idx = idx.min(app.vaults.len() - 1);
                                app.list_state.select(Some(new_idx));
                            } else {
                                app.list_state.select(None);
                            }
                            app.status_message =
                                format!("Removed '{}' from vault list.", vault.name);
                            app.status_is_error = false;
                        }
                    }
                    KeyCode::Char('x') => {
                        if let Some(idx) = app.list_state.selected() {
                            let path = PathBuf::from(&app.vaults[idx].path);
                            if let Some(key) = app.unlocked_keys.get(&path) {
                                let rec = vault::export_recovery_key(key);
                                app.status_message = format!("Recovery Key: {rec}");
                                app.status_is_error = false;
                            } else {
                                app.status_message =
                                    "Vault must be unlocked to view recovery key.".to_string();
                                app.status_is_error = true;
                            }
                        }
                    }
                    KeyCode::Char('t') => {
                        if let Some(idx) = app.list_state.selected() {
                            let path = PathBuf::from(&app.vaults[idx].path);
                            let replicas = app.replicas_for(&path);
                            if let Some(key) = app.unlocked_keys.get(&path) {
                                match mirror::empty_trash_mirrored(&replicas, key) {
                                    Ok((count, _)) => {
                                        app.status_message =
                                            format!("Emptied trash: purged {count} item(s).");
                                        app.status_is_error = false;
                                    }
                                    Err(e) => {
                                        app.status_message = format!("Error emptying trash: {e}");
                                        app.status_is_error = true;
                                    }
                                }
                            } else {
                                app.status_message =
                                    "Vault must be unlocked to empty trash.".to_string();
                                app.status_is_error = true;
                            }
                        }
                    }
                    KeyCode::Char('m') => {
                        if let Some(idx) = app.list_state.selected() {
                            let path = PathBuf::from(&app.vaults[idx].path);
                            let replicas = app.replicas_for(&path);
                            let key_opt = app.unlocked_keys.get(&path);
                            match mirror::mirror_status(&replicas, key_opt) {
                                Ok(report) => {
                                    let missing: usize =
                                        report.replicas.iter().map(|r| r.missing_files).sum();
                                    let stale: usize =
                                        report.replicas.iter().map(|r| r.stale_files).sum();
                                    let corrupt: usize =
                                        report.replicas.iter().map(|r| r.corrupted_files).sum();
                                    app.status_message = format!(
                                        "RAID-1 {:?}: {}/{} online • {} files (missing:{missing}, stale:{stale}, corrupt:{corrupt})",
                                        report.health,
                                        report.online_replicas,
                                        report.total_replicas,
                                        report.total_logical_files
                                    );
                                    app.status_is_error =
                                        report.health != mirror::MirrorHealth::Healthy;
                                }
                                Err(e) => {
                                    app.status_message = format!("Mirror status error: {e}");
                                    app.status_is_error = true;
                                }
                            }
                        }
                    }
                    KeyCode::Char('s') => {
                        if let Some(idx) = app.list_state.selected() {
                            let path = PathBuf::from(&app.vaults[idx].path);
                            let replicas = app.replicas_for(&path);
                            let key_opt = app.unlocked_keys.get(&path);
                            match mirror::resilver_vault(&replicas, key_opt, false) {
                                Ok(rep) => {
                                    app.status_message = format!(
                                        "Resilver done: {} copied, {} healed, {} deleted, {} key synced.",
                                        rep.files_copied,
                                        rep.files_healed,
                                        rep.files_deleted,
                                        rep.masterkeys_synced
                                    );
                                    app.status_is_error = !rep.unrecoverable_corruptions.is_empty();
                                }
                                Err(e) => {
                                    app.status_message = format!("Resilver failed: {e}");
                                    app.status_is_error = true;
                                }
                            }
                        }
                    }
                    KeyCode::Char('M') if app.list_state.selected().is_some() => {
                        app.input_value.clear();
                        app.input_mode = InputMode::AddMirrorPathInput;
                        app.status_message =
                            "Enter mirror directory path to initialize & add:".to_string();
                        app.status_is_error = false;
                    }
                    _ => {}
                },
                InputMode::AddMirrorPathInput => match key.code {
                    KeyCode::Enter => {
                        let mirror_str = app.input_value.trim().to_string();
                        app.input_value.clear();
                        app.input_mode = InputMode::Normal;
                        if mirror_str.is_empty() {
                            app.status_message = "Mirror path cannot be empty.".to_string();
                            app.status_is_error = true;
                        } else if let Some(idx) = app.list_state.selected() {
                            let primary = PathBuf::from(&app.vaults[idx].path);
                            match mirror::initialize_mirror(&primary, Path::new(&mirror_str)) {
                                Ok(()) => {
                                    if !app.vaults[idx].mirrors.iter().any(|m| m == &mirror_str) {
                                        app.vaults[idx].mirrors.push(mirror_str.clone());
                                        save_saved_vaults(&app.vaults);
                                    }
                                    app.status_message =
                                        format!("Mirror '{mirror_str}' initialized and added.");
                                    app.status_is_error = false;
                                }
                                Err(e) => {
                                    app.status_message = format!("Failed adding mirror: {e}");
                                    app.status_is_error = true;
                                }
                            }
                        }
                    }
                    KeyCode::Esc => {
                        app.input_mode = InputMode::Normal;
                        app.input_value.clear();
                        app.status_message = "Add mirror cancelled.".to_string();
                    }
                    KeyCode::Char(c) => {
                        app.input_value.push(c);
                    }
                    KeyCode::Backspace => {
                        app.input_value.pop();
                    }
                    _ => {}
                },
                InputMode::RecoverKeyInput => match key.code {
                    KeyCode::Enter => {
                        let rec_key = app.input_value.clone();
                        app.input_value.clear();
                        app.input_mode = InputMode::Normal;
                        app.recover_active_vault(&rec_key);
                    }
                    KeyCode::Esc => {
                        app.input_mode = InputMode::Normal;
                        app.status_message = "Recovery cancelled.".to_string();
                    }
                    KeyCode::Char(c) => {
                        app.input_value.push(c);
                    }
                    KeyCode::Backspace => {
                        app.input_value.pop();
                    }
                    _ => {}
                },
                InputMode::PasswordInput => match key.code {
                    KeyCode::Enter => {
                        app.temp_password = app.input_value.clone();
                        app.input_value.clear();
                        app.input_mode = InputMode::UnlockKeyfileInput;
                        app.status_message =
                            "Enter keyfile path (optional, press Enter to skip):".to_string();
                    }
                    KeyCode::Esc => {
                        app.input_mode = InputMode::Normal;
                        app.input_value.clear();
                        app.temp_password.clear();
                        app.status_message = "Unlock cancelled.".to_string();
                    }
                    KeyCode::Char(c) => {
                        app.input_value.push(c);
                    }
                    KeyCode::Backspace => {
                        app.input_value.pop();
                    }
                    _ => {}
                },
                InputMode::UnlockKeyfileInput => match key.code {
                    KeyCode::Enter => {
                        let kf_str = app.input_value.trim().to_string();
                        let kf = if kf_str.is_empty() {
                            None
                        } else {
                            Some(kf_str)
                        };
                        let pwd = app.temp_password.clone();
                        app.input_value.clear();
                        app.temp_password.clear();
                        app.input_mode = InputMode::Normal;
                        app.unlock_active_vault(&pwd, kf.as_deref());
                    }
                    KeyCode::Esc => {
                        app.input_mode = InputMode::Normal;
                        app.input_value.clear();
                        app.temp_password.clear();
                        app.status_message = "Unlock cancelled.".to_string();
                    }
                    KeyCode::Char(c) => {
                        app.input_value.push(c);
                    }
                    KeyCode::Backspace => {
                        app.input_value.pop();
                    }
                    _ => {}
                },
                InputMode::AddVaultPathInput => match key.code {
                    KeyCode::Enter => {
                        let path = app.input_value.clone();
                        app.input_value.clear();
                        app.input_mode = InputMode::Normal;
                        app.add_existing_vault(&path);
                    }
                    KeyCode::Esc => {
                        app.input_mode = InputMode::Normal;
                        app.status_message = "Add vault cancelled.".to_string();
                    }
                    KeyCode::Char(c) => {
                        app.input_value.push(c);
                    }
                    KeyCode::Backspace => {
                        app.input_value.pop();
                    }
                    _ => {}
                },
                InputMode::CreateNameInput => match key.code {
                    KeyCode::Enter => {
                        app.create_name = app.input_value.clone();
                        app.input_value.clear();
                        app.input_mode = InputMode::CreatePathInput;
                        app.status_message =
                            "[Step 2/4] Enter absolute directory path to create vault folder:"
                                .to_string();
                    }
                    KeyCode::Esc => {
                        app.input_mode = InputMode::Normal;
                        app.create_name.clear();
                        app.create_path.clear();
                        app.create_password.clear();
                        app.status_message = "Creation wizard cancelled.".to_string();
                    }
                    KeyCode::Char(c) => {
                        app.input_value.push(c);
                    }
                    KeyCode::Backspace => {
                        app.input_value.pop();
                    }
                    _ => {}
                },
                InputMode::CreatePathInput => match key.code {
                    KeyCode::Enter => {
                        app.create_path = app.input_value.clone();
                        app.input_value.clear();
                        app.input_mode = InputMode::CreatePasswordInput;
                        app.status_message =
                            "[Step 3/4] Enter master password for the new vault:".to_string();
                    }
                    KeyCode::Esc => {
                        app.input_mode = InputMode::Normal;
                        app.create_name.clear();
                        app.create_path.clear();
                        app.create_password.clear();
                        app.status_message = "Creation wizard cancelled.".to_string();
                    }
                    KeyCode::Char(c) => {
                        app.input_value.push(c);
                    }
                    KeyCode::Backspace => {
                        app.input_value.pop();
                    }
                    _ => {}
                },
                InputMode::CreatePasswordInput => match key.code {
                    KeyCode::Enter => {
                        app.create_password = app.input_value.clone();
                        app.input_value.clear();
                        app.input_mode = InputMode::CreateKeyfileInput;
                        app.status_message =
                            "[Step 4/4] Enter keyfile path for 2FA (optional, press Enter to skip):"
                                .to_string();
                    }
                    KeyCode::Esc => {
                        app.input_mode = InputMode::Normal;
                        app.create_name.clear();
                        app.create_path.clear();
                        app.create_password.clear();
                        app.status_message = "Creation wizard cancelled.".to_string();
                    }
                    KeyCode::Char(c) => {
                        app.input_value.push(c);
                    }
                    KeyCode::Backspace => {
                        app.input_value.pop();
                    }
                    _ => {}
                },
                InputMode::CreateKeyfileInput => match key.code {
                    KeyCode::Enter => {
                        let kf_str = app.input_value.trim().to_string();
                        let kf = if kf_str.is_empty() {
                            None
                        } else {
                            Some(kf_str)
                        };
                        let name = app.create_name.clone();
                        let path = app.create_path.clone();
                        let pwd = app.create_password.clone();
                        app.create_name.clear();
                        app.create_path.clear();
                        app.create_password.clear();
                        app.input_value.clear();
                        app.input_mode = InputMode::Normal;
                        app.create_vault(&name, &path, &pwd, kf.as_deref());
                    }
                    KeyCode::Esc => {
                        app.input_mode = InputMode::Normal;
                        app.input_value.clear();
                        app.create_name.clear();
                        app.create_path.clear();
                        app.create_password.clear();
                        app.status_message = "Creation wizard cancelled.".to_string();
                    }
                    KeyCode::Char(c) => {
                        app.input_value.push(c);
                    }
                    KeyCode::Backspace => {
                        app.input_value.pop();
                    }
                    _ => {}
                },
                InputMode::RenameVaultInput => match key.code {
                    KeyCode::Enter => {
                        let new_name = app.input_value.trim().to_string();
                        app.input_value.clear();
                        app.input_mode = InputMode::Normal;
                        if let Some(idx) = app.list_state.selected() {
                            if !new_name.is_empty() {
                                app.vaults[idx].name = new_name.clone();
                                save_saved_vaults(&app.vaults);
                                app.status_message = format!("Vault renamed to '{new_name}'.");
                                app.status_is_error = false;
                            } else {
                                app.status_message = "Vault name cannot be empty.".to_string();
                                app.status_is_error = true;
                            }
                        }
                    }
                    KeyCode::Esc => {
                        app.input_mode = InputMode::Normal;
                        app.status_message = "Rename cancelled.".to_string();
                    }
                    KeyCode::Char(c) => {
                        app.input_value.push(c);
                    }
                    KeyCode::Backspace => {
                        app.input_value.pop();
                    }
                    _ => {}
                },
            }
        }
    }
}

fn ui_draw(f: &mut ratatui::Frame, app: &mut TuiApp) {
    // Premium theme colors
    let theme_cyan = Color::Rgb(0, 180, 216);
    let theme_dark_bg = Color::Rgb(15, 23, 42);
    let theme_card_bg = Color::Rgb(30, 41, 59);
    let theme_green = Color::Rgb(16, 185, 129);
    let theme_red = Color::Rgb(239, 68, 68);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Title bar
            Constraint::Min(10),   // Main content (sidebar + detail panel)
            Constraint::Length(3), // Input panel (if active)
            Constraint::Length(3), // Status bar
        ])
        .split(f.area());

    // --- 1. Title Panel ---
    let title_block = Block::default()
        .style(Style::default().bg(theme_dark_bg))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(theme_cyan));
    let title_paragraph = Paragraph::new(Line::from(vec![
        Span::styled(
            "🛡️  KRYPTHOR VAULT  ",
            Style::default().fg(theme_cyan).add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            "Terminal Interface v0.1.0",
            Style::default().fg(Color::DarkGray),
        ),
    ]))
    .block(title_block);
    f.render_widget(title_paragraph, chunks[0]);

    // --- 2. Main Content Split ---
    let main_layout = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(33), // Sidebar
            Constraint::Percentage(67), // Detail Panel
        ])
        .split(chunks[1]);

    // Left: Vault List
    let list_items: Vec<ListItem> = app
        .vaults
        .iter()
        .map(|v| {
            let path = PathBuf::from(&v.path);
            let is_unlocked = app.unlocked_keys.contains_key(&path);

            let status_prefix = if is_unlocked {
                Span::styled(
                    "🔓 UNLOCKED ",
                    Style::default()
                        .fg(theme_green)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                Span::styled(
                    "🔒 LOCKED   ",
                    Style::default().fg(theme_red).add_modifier(Modifier::BOLD),
                )
            };

            let name = Span::styled(v.name.clone(), Style::default().fg(Color::White));
            let replicas = vault_replicas_for_path(&path, &app.vaults);
            let mut spans = vec![status_prefix, name];
            if replicas.len() > 1 {
                let online = replicas
                    .iter()
                    .filter(|r| mirror::is_replica_online(r))
                    .count();
                let raid_color = if online == replicas.len() {
                    theme_green
                } else if online > 0 {
                    Color::Yellow
                } else {
                    theme_red
                };
                spans.push(Span::styled(
                    format!(" [RAID {online}/{}]", replicas.len()),
                    Style::default().fg(raid_color).add_modifier(Modifier::BOLD),
                ));
            }

            ListItem::new(Line::from(spans))
        })
        .collect();

    let sidebar_block = Block::default()
        .title(" Vaults ")
        .style(Style::default().bg(theme_dark_bg))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray));

    let sidebar_list = List::new(list_items).block(sidebar_block).highlight_style(
        Style::default()
            .bg(theme_card_bg)
            .add_modifier(Modifier::BOLD)
            .fg(theme_cyan),
    );
    f.render_stateful_widget(sidebar_list, main_layout[0], &mut app.list_state);

    // Right: Detailed Panel
    let detail_block = Block::default()
        .title(" Vault Details ")
        .style(Style::default().bg(theme_dark_bg))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray));

    let mut detail_lines = Vec::new();

    if let Some(idx) = app.list_state.selected() {
        let vault = &app.vaults[idx];
        let path = PathBuf::from(&vault.path);
        let is_unlocked = app.unlocked_keys.contains_key(&path);

        detail_lines.push(Line::from(vec![
            Span::styled("Name:         ", Style::default().fg(Color::Gray)),
            Span::styled(
                vault.name.clone(),
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD),
            ),
        ]));

        detail_lines.push(Line::from(vec![
            Span::styled("Source Path:  ", Style::default().fg(Color::Gray)),
            Span::styled(vault.path.clone(), Style::default().fg(Color::LightBlue)),
        ]));

        detail_lines.push(Line::from(vec![
            Span::styled("Status:       ", Style::default().fg(Color::Gray)),
            if is_unlocked {
                Span::styled(
                    "UNLOCKED",
                    Style::default()
                        .fg(theme_green)
                        .add_modifier(Modifier::BOLD),
                )
            } else {
                Span::styled(
                    "LOCKED (Encrypted at rest)",
                    Style::default().fg(theme_red).add_modifier(Modifier::BOLD),
                )
            },
        ]));

        #[cfg(all(unix, feature = "fuse"))]
        if let Some((_, mountpoint)) = app.active_mounts.get(&path) {
            detail_lines.push(Line::from(vec![
                Span::styled("Mountpoint:   ", Style::default().fg(Color::Gray)),
                Span::styled(
                    format!("{:?}", mountpoint),
                    Style::default().fg(theme_green),
                ),
            ]));
        }

        let replicas = app.replicas_for(&path);
        if replicas.len() > 1 {
            let online = replicas
                .iter()
                .filter(|r| mirror::is_replica_online(r))
                .count();
            let raid_color = if online == replicas.len() {
                theme_green
            } else if online > 0 {
                Color::Yellow
            } else {
                theme_red
            };
            detail_lines.push(Line::from(vec![
                Span::styled("RAID-1:       ", Style::default().fg(Color::Gray)),
                Span::styled(
                    format!(
                        "{online}/{} replicas online ([m] status, [s] resilver, [M] add)",
                        replicas.len()
                    ),
                    Style::default().fg(raid_color).add_modifier(Modifier::BOLD),
                ),
            ]));
            for m in &vault.mirrors {
                let m_online = mirror::is_replica_online(Path::new(m));
                detail_lines.push(Line::from(vec![
                    Span::styled("  Mirror:     ", Style::default().fg(Color::DarkGray)),
                    Span::styled(
                        if m_online { "[ON]  " } else { "[OFF] " },
                        Style::default().fg(if m_online { theme_green } else { theme_red }),
                    ),
                    Span::styled(m.clone(), Style::default().fg(Color::LightBlue)),
                ]));
            }
        }

        if is_unlocked {
            if let Some(master_key) = app.unlocked_keys.get(&path) {
                if let Ok(stats) = mirror::get_vault_stats_mirrored(&replicas, master_key) {
                    let size_mb = stats.total_size_bytes as f64 / (1024.0 * 1024.0);
                    detail_lines.push(Line::from(vec![
                        Span::styled("Contents:     ", Style::default().fg(Color::Gray)),
                        Span::styled(
                            format!("{} file(s), {:.2} MB", stats.total_files, size_mb),
                            Style::default().fg(theme_cyan),
                        ),
                    ]));
                }

                if let Ok(trash) = mirror::list_trash_mirrored(&replicas, master_key) {
                    let trash_count = trash.len();
                    let trash_bytes: u64 = trash.iter().map(|t| t.size_bytes).sum();
                    let trash_mb = trash_bytes as f64 / (1024.0 * 1024.0);
                    let trash_style = if trash_count > 0 {
                        Style::default().fg(Color::Yellow)
                    } else {
                        Style::default().fg(Color::DarkGray)
                    };
                    detail_lines.push(Line::from(vec![
                        Span::styled("Trash:        ", Style::default().fg(Color::Gray)),
                        Span::styled(
                            format!(
                                "{} file(s), {:.2} MB (press 't' to empty)",
                                trash_count, trash_mb
                            ),
                            trash_style,
                        ),
                    ]));
                }

                if let Ok(files) = mirror::list_files_with_details_mirrored(&replicas, master_key) {
                    let visible: Vec<&vault::FileItem> = files
                        .iter()
                        .filter(|f| !f.path.ends_with("/.keep") && !f.path.starts_with(".trash/"))
                        .collect();
                    if !visible.is_empty() {
                        detail_lines.push(Line::from(""));
                        detail_lines.push(Line::from(Span::styled(
                            "Decrypted Files in Vault:",
                            Style::default().fg(theme_cyan).add_modifier(Modifier::BOLD),
                        )));
                        for f in visible.iter().take(5) {
                            let size_kb = f.size as f64 / 1024.0;
                            let extra = if let Some(m) = f.modified {
                                format!(" ({:.1} KB • {})", size_kb, vault::format_timestamp(m))
                            } else {
                                format!(" ({:.1} KB)", size_kb)
                            };
                            detail_lines.push(Line::from(vec![
                                Span::styled("  • ", Style::default().fg(Color::DarkGray)),
                                Span::styled(f.path.clone(), Style::default().fg(Color::White)),
                                Span::styled(extra, Style::default().fg(Color::DarkGray)),
                            ]));
                        }
                        if visible.len() > 5 {
                            detail_lines.push(Line::from(Span::styled(
                                format!("  ... and {} more file(s)", visible.len() - 5),
                                Style::default().fg(Color::DarkGray),
                            )));
                        }
                    }
                }
            }

            detail_lines.push(Line::from(""));
            detail_lines.push(Line::from(Span::styled(
                "✔ Press 'f' to view files, 't' for trash, 'l' to lock.",
                Style::default().fg(Color::DarkGray),
            )));
        } else {
            detail_lines.push(Line::from(""));
            detail_lines.push(Line::from(Span::styled(
                "🔒 To access files or browse the vault, press Enter to unlock.",
                Style::default().fg(Color::Yellow),
            )));
        }
    } else {
        detail_lines.push(Line::from(Span::styled(
            "No vaults added yet.",
            Style::default().fg(Color::Gray),
        )));
        detail_lines.push(Line::from(Span::styled(
            "Press 'a' to register an existing vault folder or 'c' to create a new one.",
            Style::default().fg(Color::Gray),
        )));
    }

    let detail_paragraph = Paragraph::new(detail_lines)
        .block(detail_block)
        .wrap(Wrap { trim: true });
    f.render_widget(detail_paragraph, main_layout[1]);

    // --- 3. Input Panel (Contextual modal style or inline) ---
    match app.input_mode {
        InputMode::Normal => {
            // Draw empty filler
            let empty_block = Block::default()
                .borders(Borders::NONE)
                .style(Style::default().bg(theme_dark_bg));
            f.render_widget(empty_block, chunks[2]);
        }
        _ => {
            let input_title = match app.input_mode {
                InputMode::PasswordInput => " Enter Password ",
                InputMode::UnlockKeyfileInput => " Keyfile Path (Optional) ",
                InputMode::RecoverKeyInput => " Enter 64-char Recovery Key ",
                InputMode::AddVaultPathInput => " Path to Existing Vault ",
                InputMode::AddMirrorPathInput => " New Mirror Folder Path (RAID-1) ",
                InputMode::CreateNameInput => " New Vault Name (1/4) ",
                InputMode::CreatePathInput => " Base Folder Path (2/4) ",
                InputMode::CreatePasswordInput => " Set Password (3/4) ",
                InputMode::CreateKeyfileInput => " Keyfile Path (4/4, Optional) ",
                InputMode::RenameVaultInput => " Rename Vault Display Name ",
                InputMode::Normal => " Input ",
            };

            let input_block = Block::default()
                .title(input_title)
                .style(Style::default().bg(theme_card_bg))
                .borders(Borders::ALL)
                .border_style(Style::default().fg(theme_cyan));

            // Hide password characters
            let display_val = if matches!(
                app.input_mode,
                InputMode::PasswordInput | InputMode::CreatePasswordInput
            ) {
                "*".repeat(app.input_value.len())
            } else {
                app.input_value.clone()
            };

            let input_paragraph = Paragraph::new(Line::from(vec![
                Span::styled("> ", Style::default().fg(theme_cyan)),
                Span::styled(display_val, Style::default().fg(Color::White)),
                Span::styled(
                    "_",
                    Style::default()
                        .fg(theme_cyan)
                        .add_modifier(Modifier::RAPID_BLINK),
                ),
            ]))
            .block(input_block);
            f.render_widget(input_paragraph, chunks[2]);
        }
    }

    // --- 4. Status Bar & Keybindings Panel ---
    let status_style = if app.status_is_error {
        Style::default().fg(theme_red).bg(theme_dark_bg)
    } else {
        Style::default().fg(Color::Gray).bg(theme_dark_bg)
    };

    let status_block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray))
        .style(Style::default().bg(theme_dark_bg));

    let bindings_text = Span::styled(
        " [↑/↓] Select  [Enter] Toggle  [m] Mirror  [s] Resilver  [M] Add Mirror  [v] Verify  [t] Trash  [b] Backup  [n] Rename  [d] Remove  [r] Recover  [x] Key  [a] Add  [c] Create  [q] Quit",
        Style::default().fg(theme_cyan),
    );

    let status_line = Line::from(vec![
        Span::styled(format!(" Status: {}  | ", app.status_message), status_style),
        bindings_text,
    ]);

    let status_paragraph = Paragraph::new(status_line)
        .block(status_block)
        .wrap(Wrap { trim: true });
    f.render_widget(status_paragraph, chunks[3]);
}
