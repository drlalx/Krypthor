#[cfg(feature = "egui-ui")]
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use eframe::egui::{self, Align, Color32, Layout, RichText, Sense, Stroke, Vec2};
use elegance::{Accent, Button, Card, Theme};

use crate::mirror;
use crate::vault;
use crate::{SavedVault, load_saved_vaults, save_saved_vaults, vault_replicas_for_path};
use zeroize::Zeroize;

#[derive(PartialEq, Eq, Clone, Copy, Debug)]
enum ViewMode {
    Welcome,
    CreateWizard,
    Locked,
    Unlocked,
}

#[derive(PartialEq, Eq, Clone, Copy, Debug)]
enum UnlockedTab {
    Files,
    Stats,
    Trash,
    Mirrors,
}

#[cfg(feature = "egui-ui")]
pub fn load_app_icon_rgba() -> Option<(Vec<u8>, u32, u32)> {
    const ICON_PNG: &[u8] = include_bytes!("../resources/images/krypthor.png");
    let mut decoder = png::Decoder::new(std::io::Cursor::new(ICON_PNG));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().ok()?;
    let buf_size = reader.output_buffer_size()?;
    let mut buf = vec![0u8; buf_size];
    let info = reader.next_frame(&mut buf).ok()?;
    let bytes = &buf[..info.buffer_size()];
    let rgba = match info.color_type {
        png::ColorType::Rgba => bytes.to_vec(),
        png::ColorType::Rgb => {
            let mut out = Vec::with_capacity((info.width * info.height * 4) as usize);
            for &[r, g, b] in bytes.as_chunks::<3>().0 {
                out.extend_from_slice(&[r, g, b, 255]);
            }
            out
        }
        _ => return None,
    };
    Some((rgba, info.width, info.height))
}

#[cfg(feature = "egui-ui")]
pub fn run_gui() -> eframe::Result {
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([980.0, 680.0])
        .with_min_inner_size([760.0, 520.0])
        .with_title("Krypthor Vault");

    if let Some((rgba, width, height)) = load_app_icon_rgba() {
        viewport = viewport.with_icon(std::sync::Arc::new(egui::IconData {
            rgba,
            width,
            height,
        }));
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "Krypthor Vault",
        options,
        Box::new(|_cc| Ok(Box::new(KrypthorApp::new()))),
    )
}

#[cfg(feature = "egui-ui")]
struct KrypthorApp {
    saved_vaults: Vec<SavedVault>,
    selected_vault_idx: Option<usize>,
    unlocked_vaults: HashMap<PathBuf, [u8; 32]>,
    #[cfg(all(unix, feature = "fuse"))]
    active_mounts: HashMap<PathBuf, (fuser::BackgroundSession, PathBuf)>,
    view_mode: ViewMode,
    unlocked_tab: UnlockedTab,
    status_message: Option<(String, bool)>, // (message, is_error)

    // Unlock form
    unlock_password: String,
    unlock_keyfile_path: Option<PathBuf>,
    auto_lock_enabled: bool,
    auto_lock_timeout_mins: u32,
    last_interaction: Instant,

    // Create wizard form
    create_name: String,
    create_path: String,
    create_password: String,
    create_password_confirm: String,
    create_use_keyfile: bool,
    create_keyfile_path: Option<PathBuf>,

    // File manager inside unlocked vault
    vault_files: Vec<vault::FileItem>,
    file_search_query: String,
    new_file_modal_open: bool,
    new_file_name: String,
    new_file_content: String,
    new_folder_modal_open: bool,
    new_folder_name: String,
    rename_modal_open: bool,
    rename_target: String,
    rename_new_name: String,

    // Password change & recovery modals
    change_pw_modal_open: bool,
    change_pw_old: String,
    change_pw_new: String,
    change_pw_confirm: String,
    change_pw_old_keyfile: Option<PathBuf>,
    change_pw_new_keyfile: Option<PathBuf>,

    show_recovery_key_modal_open: bool,
    displayed_recovery_key: String,

    recover_modal_open: bool,
    recover_key_input: String,

    // Vault rename modal
    rename_vault_modal_open: bool,
    rename_vault_new_name: String,

    // Copy modal
    copy_modal_open: bool,
    copy_target: String,
    copy_new_name: String,

    // System Doctor & Benchmark modal
    doctor_modal_open: bool,
    doctor_report: Option<vault::DoctorReport>,
    benchmark_result: Option<vault::BenchmarkResult>,

    // File preview modal
    preview_modal_open: bool,
    preview_file_name: String,
    preview_file_text: String,

    // Content search (Grep) modal
    grep_modal_open: bool,
    grep_pattern: String,
    grep_case_sensitive: bool,
    grep_results: Vec<vault::FileGrepResult>,

    // File comparison (Diff) modal
    diff_modal_open: bool,
    diff_file_a: String,
    diff_file_b: String,
    diff_result: Option<vault::DiffResult>,

    // Vault Trash
    trash_items: Vec<vault::TrashItem>,

    // RAID-1 Mirroring
    mirror_new_path: String,
    mirror_no_sync: bool,
    mirror_status_report: Option<mirror::MirrorStatusReport>,
    mirror_resilver_report: Option<mirror::ResilverReport>,

    // Throughput & activity stats
    throughput_history: VecDeque<f32>,
    active_read_speed: f32,
    active_write_speed: f32,
    last_throughput_update: Instant,

    #[cfg(feature = "web")]
    web_server_running: bool,
    #[cfg(feature = "web")]
    web_server_shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    app_logo_texture: Option<egui::TextureHandle>,
}

#[cfg(feature = "egui-ui")]
impl KrypthorApp {
    fn new() -> Self {
        let saved_vaults = load_saved_vaults();
        let selected_vault_idx = if saved_vaults.is_empty() {
            None
        } else {
            Some(0)
        };
        let view_mode = if selected_vault_idx.is_some() {
            ViewMode::Locked
        } else {
            ViewMode::Welcome
        };

        let mut throughput_history = VecDeque::with_capacity(30);
        for _ in 0..30 {
            throughput_history.push_back(0.0);
        }

        Self {
            saved_vaults,
            selected_vault_idx,
            unlocked_vaults: HashMap::new(),
            #[cfg(all(unix, feature = "fuse"))]
            active_mounts: HashMap::new(),
            view_mode,
            unlocked_tab: UnlockedTab::Files,
            status_message: None,

            unlock_password: String::new(),
            unlock_keyfile_path: None,
            auto_lock_enabled: false,
            auto_lock_timeout_mins: 10,
            last_interaction: Instant::now(),

            create_name: String::new(),
            create_path: String::new(),
            create_password: String::new(),
            create_password_confirm: String::new(),
            create_use_keyfile: false,
            create_keyfile_path: None,

            vault_files: Vec::new(),
            file_search_query: String::new(),
            new_file_modal_open: false,
            new_file_name: String::new(),
            new_file_content: String::new(),
            new_folder_modal_open: false,
            new_folder_name: String::new(),
            rename_modal_open: false,
            rename_target: String::new(),
            rename_new_name: String::new(),

            change_pw_modal_open: false,
            change_pw_old: String::new(),
            change_pw_new: String::new(),
            change_pw_confirm: String::new(),
            change_pw_old_keyfile: None,
            change_pw_new_keyfile: None,

            show_recovery_key_modal_open: false,
            displayed_recovery_key: String::new(),

            recover_modal_open: false,
            recover_key_input: String::new(),

            rename_vault_modal_open: false,
            rename_vault_new_name: String::new(),

            copy_modal_open: false,
            copy_target: String::new(),
            copy_new_name: String::new(),

            doctor_modal_open: false,
            doctor_report: None,
            benchmark_result: None,

            preview_modal_open: false,
            preview_file_name: String::new(),
            preview_file_text: String::new(),

            grep_modal_open: false,
            grep_pattern: String::new(),
            grep_case_sensitive: false,
            grep_results: Vec::new(),

            diff_modal_open: false,
            diff_file_a: String::new(),
            diff_file_b: String::new(),
            diff_result: None,

            trash_items: Vec::new(),

            mirror_new_path: String::new(),
            mirror_no_sync: false,
            mirror_status_report: None,
            mirror_resilver_report: None,

            throughput_history,
            active_read_speed: 0.0,
            active_write_speed: 0.0,
            last_throughput_update: Instant::now(),

            #[cfg(feature = "web")]
            web_server_running: false,
            #[cfg(feature = "web")]
            web_server_shutdown: None,
            app_logo_texture: None,
        }
    }

    fn select_vault(&mut self, idx: usize) {
        if idx >= self.saved_vaults.len() {
            return;
        }
        self.selected_vault_idx = Some(idx);
        self.unlock_password.zeroize();
        self.unlock_keyfile_path = None;
        self.status_message = None;

        let path = PathBuf::from(&self.saved_vaults[idx].path);
        if self.unlocked_vaults.contains_key(&path) {
            self.view_mode = ViewMode::Unlocked;
            self.refresh_vault_files();
        } else {
            self.view_mode = ViewMode::Locked;
        }
    }

    fn lock_active_vault(&mut self) {
        if let Some(idx) = self.selected_vault_idx
            && let Some(vault) = self.saved_vaults.get(idx)
        {
            let path = PathBuf::from(&vault.path);
            #[cfg(all(unix, feature = "fuse"))]
            {
                self.active_mounts.remove(&path);
            }
            if let Some(mut key) = self.unlocked_vaults.remove(&path) {
                key.zeroize();
            }
            self.view_mode = ViewMode::Locked;
            self.vault_files.clear();
            self.status_message = Some(("Vault locked successfully.".to_string(), false));
        }
    }

    fn replicas_for(&self, vault_path: &Path) -> Vec<PathBuf> {
        vault_replicas_for_path(vault_path, &self.saved_vaults)
    }

    fn refresh_mirror_status(&mut self, vault_path: &Path) {
        let replicas = self.replicas_for(vault_path);
        let key_opt = self.unlocked_vaults.get(vault_path);
        match mirror::mirror_status(&replicas, key_opt) {
            Ok(report) => self.mirror_status_report = Some(report),
            Err(e) => {
                self.status_message = Some((format!("Error checking mirror status: {e}"), true));
            }
        }
    }

    fn refresh_vault_files(&mut self) {
        if let Some(idx) = self.selected_vault_idx
            && let Some(vault) = self.saved_vaults.get(idx)
        {
            let path = PathBuf::from(&vault.path);
            let replicas = self.replicas_for(&path);
            if let Some(key) = self.unlocked_vaults.get(&path) {
                match mirror::list_files_with_details_mirrored(&replicas, key) {
                    Ok(files) => {
                        self.vault_files = files
                            .into_iter()
                            .filter(|f| !f.path.starts_with(".trash/"))
                            .collect();
                    }
                    Err(e) => {
                        self.status_message = Some((format!("Error listing files: {e}"), true));
                    }
                }
            }
        }
        self.refresh_trash_items();
    }

    fn refresh_trash_items(&mut self) {
        if let Some(idx) = self.selected_vault_idx
            && let Some(vault) = self.saved_vaults.get(idx)
        {
            let path = PathBuf::from(&vault.path);
            let replicas = self.replicas_for(&path);
            if let Some(key) = self.unlocked_vaults.get(&path)
                && let Ok(trash) = mirror::list_trash_mirrored(&replicas, key)
            {
                self.trash_items = trash;
            }
        }
    }

    fn update_throughput(&mut self) {
        if self.last_throughput_update.elapsed() >= Duration::from_millis(500) {
            self.last_throughput_update = Instant::now();

            // Decay active speeds
            if self.active_read_speed > 0.1 {
                self.active_read_speed *= 0.6;
            } else {
                self.active_read_speed = 0.0;
            }

            if self.active_write_speed > 0.1 {
                self.active_write_speed *= 0.6;
            } else {
                self.active_write_speed = 0.0;
            }

            let next_point = if self.active_read_speed > 0.1 || self.active_write_speed > 0.1 {
                (self.active_read_speed + self.active_write_speed).min(100.0)
            } else if self.view_mode == ViewMode::Unlocked {
                let secs = Instant::now()
                    .duration_since(self.last_interaction)
                    .as_secs_f32();
                (secs * 2.0).sin().abs() * 5.0 + 2.0
            } else {
                0.0
            };

            if self.throughput_history.len() >= 30 {
                self.throughput_history.pop_front();
            }
            self.throughput_history.push_back(next_point);
        }
    }

    fn check_auto_lock(&mut self) {
        if self.auto_lock_enabled && self.view_mode == ViewMode::Unlocked {
            let timeout = Duration::from_secs(self.auto_lock_timeout_mins as u64 * 60);
            if self.last_interaction.elapsed() >= timeout {
                self.lock_active_vault();
                self.status_message =
                    Some(("Vault auto-locked due to inactivity.".to_string(), false));
            }
        }
    }
}

#[cfg(feature = "egui-ui")]
impl eframe::App for KrypthorApp {
    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        Theme::slate().install(ui.ctx());

        // Record interaction for auto-lock
        let has_input = ui
            .ctx()
            .input(|i| !i.events.is_empty() || i.pointer.any_click());
        if has_input {
            self.last_interaction = Instant::now();
        }

        self.update_throughput();
        self.check_auto_lock();
        ui.ctx().request_repaint_after(Duration::from_millis(500));

        egui::CentralPanel::default().show(ui, |ui| {
            // Top Status Notification Banner (if any)
            let mut clear_status = false;
            if let Some((ref msg, is_err)) = self.status_message {
                let bg_color = if is_err {
                    Color32::from_rgb(90, 24, 30)
                } else {
                    Color32::from_rgb(25, 75, 45)
                };
                let icon = if is_err { "⚠️" } else { "✓" };
                let msg_text = format!("{icon} {msg}");
                egui::Frame::new()
                    .fill(bg_color)
                    .corner_radius(6.0)
                    .inner_margin(8.0)
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(msg_text).color(Color32::WHITE).strong());
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.button("✕").clicked() {
                                    clear_status = true;
                                }
                            });
                        });
                    });
                ui.add_space(8.0);
            }
            if clear_status {
                self.status_message = None;
            }

            // Main Two-Column Layout (Sidebar + Content)
            ui.horizontal(|ui| {
                // Left Column: Sidebar
                ui.allocate_ui_with_layout(
                    Vec2::new(260.0, ui.available_height()),
                    Layout::top_down(Align::Min),
                    |ui| {
                        self.render_sidebar(ui);
                    },
                );

                ui.separator();

                // Right Column: Active View
                ui.allocate_ui_with_layout(
                    Vec2::new(ui.available_width(), ui.available_height()),
                    Layout::top_down(Align::Min),
                    |ui| match self.view_mode {
                        ViewMode::Welcome => {
                            self.render_welcome_view(ui);
                        }
                        ViewMode::CreateWizard => {
                            self.render_create_wizard(ui);
                        }
                        ViewMode::Locked => {
                            self.render_locked_view(ui);
                        }
                        ViewMode::Unlocked => {
                            self.render_unlocked_view(ui);
                        }
                    },
                );
            });
        });

        if self.doctor_modal_open {
            egui::Window::new("🩺 Systemdiagnose & Performance Benchmark")
                .collapsible(false)
                .resizable(true)
                .default_width(520.0)
                .show(ui.ctx(), |ui| {
                    if let Some(ref bench) = self.benchmark_result {
                        Card::new()
                            .heading("⚡ Cryptographic Benchmark")
                            .show(ui, |ui| {
                                ui.label(format!(
                                    "• Scrypt KDF:           {:.1} ops/s  ({:.1} ms/op)",
                                    bench.scrypt_derivations_per_sec, bench.scrypt_duration_ms
                                ));
                                ui.label(format!(
                                    "• AES-256-GCM Encrypt:  {:.1} MB/s",
                                    bench.aes_gcm_encrypt_mb_per_sec
                                ));
                                ui.label(format!(
                                    "• AES-256-GCM Decrypt:  {:.1} MB/s",
                                    bench.aes_gcm_decrypt_mb_per_sec
                                ));
                                ui.label(format!(
                                    "• SHA-256 Obfuscation:  {:.0} hashes/s",
                                    bench.sha256_hashes_per_sec
                                ));
                            });
                        ui.add_space(8.0);
                    }

                    if let Some(ref doc) = self.doctor_report {
                        Card::new()
                            .heading(format!("🩺 Diagnostics ({} checks)", doc.checks.len()))
                            .show(ui, |ui| {
                                egui::ScrollArea::vertical()
                                    .max_height(240.0)
                                    .show(ui, |ui| {
                                        for check in &doc.checks {
                                            let (tag, color) = match check.status.as_str() {
                                                "ok" => ("✓", Color32::from_rgb(50, 200, 100)),
                                                "warning" => ("!", Color32::from_rgb(250, 180, 50)),
                                                _ => ("✕", Color32::from_rgb(240, 70, 70)),
                                            };
                                            ui.horizontal(|ui| {
                                                ui.label(RichText::new(tag).color(color).strong());
                                                ui.label(
                                                    RichText::new(format!(
                                                        "[{}] {}",
                                                        check.category, check.name
                                                    ))
                                                    .strong(),
                                                );
                                            });
                                            ui.label(
                                                RichText::new(&check.message)
                                                    .size(11.0)
                                                    .color(Color32::from_rgb(160, 170, 190)),
                                            );
                                            ui.separator();
                                        }
                                    });
                            });
                        ui.add_space(8.0);
                    }

                    ui.horizontal(|ui| {
                        if ui.button("🔄 Rerun Benchmark & Doctor").clicked() {
                            let vault_paths: Vec<String> =
                                self.saved_vaults.iter().map(|v| v.path.clone()).collect();
                            self.doctor_report = Some(vault::run_doctor(&vault_paths));
                            self.benchmark_result = Some(vault::run_benchmark());
                        }
                        if ui.button("Close").clicked() {
                            self.doctor_modal_open = false;
                        }
                    });
                });
        }
    }
}

#[cfg(feature = "egui-ui")]
impl KrypthorApp {
    fn render_sidebar(&mut self, ui: &mut egui::Ui) {
        if self.app_logo_texture.is_none()
            && let Some((rgba, width, height)) = load_app_icon_rgba()
        {
            let image =
                egui::ColorImage::from_rgba_unmultiplied([width as usize, height as usize], &rgba);
            self.app_logo_texture = Some(ui.ctx().load_texture(
                "krypthor_logo",
                image,
                egui::TextureOptions::LINEAR,
            ));
        }

        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if let Some(ref tex) = self.app_logo_texture {
                ui.add(
                    egui::Image::from_texture(tex)
                        .fit_to_exact_size(Vec2::new(34.0, 34.0))
                        .corner_radius(7.0),
                );
            } else {
                ui.label(RichText::new("🔒").size(24.0));
            }
            ui.vertical(|ui| {
                ui.label(RichText::new("Krypthor Vault").strong().size(16.0));
                ui.label(
                    RichText::new("Zero-Knowledge Rust Vaults")
                        .color(Color32::from_rgb(140, 150, 175))
                        .size(11.0),
                );
            });
        });

        ui.add_space(14.0);
        ui.horizontal(|ui| {
            if ui
                .add(Button::new("➕ New Vault").accent(Accent::Blue))
                .clicked()
            {
                self.view_mode = ViewMode::CreateWizard;
                self.status_message = None;
            }
            if ui.add(Button::new("📂 Add Existing")).clicked()
                && let Some(folder) = rfd::FileDialog::new().pick_folder()
            {
                let path_str = folder.to_string_lossy().to_string();
                let default_name = folder
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "Existing Vault".to_string());
                let new_v = SavedVault {
                    name: default_name,
                    path: path_str,
                    mirrors: Vec::new(),
                };
                self.saved_vaults.push(new_v);
                save_saved_vaults(&self.saved_vaults);
                let new_idx = self.saved_vaults.len() - 1;
                self.select_vault(new_idx);
                self.status_message = Some(("Vault added successfully.".to_string(), false));
            }
        });

        ui.add_space(10.0);
        ui.separator();
        ui.add_space(4.0);
        let vaults_count = self.saved_vaults.len();
        ui.label(
            RichText::new(if vaults_count > 0 {
                format!("REGISTERED VAULTS ({vaults_count})")
            } else {
                "REGISTERED VAULTS".to_string()
            })
            .size(11.0)
            .color(Color32::from_rgb(120, 130, 155))
            .strong(),
        );
        ui.add_space(4.0);

        egui::ScrollArea::vertical()
            .auto_shrink([false, true])
            .show(ui, |ui| {
                if self.saved_vaults.is_empty() {
                    ui.add_space(10.0);
                    ui.label(
                        RichText::new("No registered vaults.")
                            .italics()
                            .color(Color32::GRAY),
                    );
                } else {
                    let mut to_delete = None;
                    let mut to_select = None;
                    let count = self.saved_vaults.len();
                    for i in 0..count {
                        let (name, path_str) = match self.saved_vaults.get(i) {
                            Some(v) => (v.name.clone(), v.path.clone()),
                            None => continue,
                        };
                        let is_selected = self.selected_vault_idx == Some(i);
                        let path_buf = PathBuf::from(&path_str);
                        let is_unlocked = self.unlocked_vaults.contains_key(&path_buf);

                        let item_frame = egui::Frame::new()
                            .fill(if is_selected {
                                Color32::from_rgb(45, 55, 75)
                            } else {
                                Color32::TRANSPARENT
                            })
                            .corner_radius(6.0)
                            .inner_margin(8.0);

                        let frame_resp = item_frame.show(ui, |ui| {
                            ui.horizontal(|ui| {
                                let status_icon = if is_unlocked { "🔓" } else { "🔒" };
                                ui.label(RichText::new(status_icon).size(15.0));

                                ui.vertical(|ui| {
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(&name).strong());
                                        let replicas =
                                            vault_replicas_for_path(Path::new(&path_str), &self.saved_vaults);
                                        if replicas.len() > 1 {
                                            let online = replicas
                                                .iter()
                                                .filter(|r| mirror::is_replica_online(r))
                                                .count();
                                            let badge_color = if online == replicas.len() {
                                                Color32::from_rgb(80, 200, 120)
                                            } else if online > 0 {
                                                Color32::from_rgb(245, 158, 11)
                                            } else {
                                                Color32::from_rgb(239, 68, 68)
                                            };
                                            ui.label(
                                                RichText::new(format!(
                                                    "🛡️ {online}/{}",
                                                    replicas.len()
                                                ))
                                                .size(10.0)
                                                .color(badge_color)
                                                .strong(),
                                            );
                                        }
                                    });
                                    ui.label(
                                        RichText::new(&path_str)
                                            .size(10.0)
                                            .color(Color32::from_rgb(140, 150, 175)),
                                    );
                                });

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if is_selected {
                                        if ui
                                            .small_button("✕")
                                            .on_hover_text("Remove from list")
                                            .clicked()
                                        {
                                            to_delete = Some(i);
                                        }
                                        if ui
                                            .small_button("✏")
                                            .on_hover_text("Rename vault")
                                            .clicked()
                                        {
                                            self.rename_vault_modal_open = true;
                                            self.rename_vault_new_name = name.clone();
                                        }
                                    }
                                });
                            });
                        });

                        if ui
                            .interact(frame_resp.response.rect, ui.scope_id().with(i), Sense::click())
                            .clicked()
                        {
                            to_select = Some(i);
                        }
                        ui.add_space(2.0);
                    }

                    if let Some(sel) = to_select {
                        self.select_vault(sel);
                    }

                    if let Some(del_idx) = to_delete {
                        let path = PathBuf::from(&self.saved_vaults[del_idx].path);
                        #[cfg(all(unix, feature = "fuse"))]
                        {
                            self.active_mounts.remove(&path);
                        }
                        self.unlocked_vaults.remove(&path);
                        self.saved_vaults.remove(del_idx);
                        save_saved_vaults(&self.saved_vaults);
                        if self.saved_vaults.is_empty() {
                            self.selected_vault_idx = None;
                            self.view_mode = ViewMode::Welcome;
                        } else {
                            self.select_vault(0);
                        }
                    }

                    if self.rename_vault_modal_open {
                        ui.add_space(8.0);
                        Card::new().heading("Rename Vault").show(ui, |ui| {
                            ui.label("New vault name:");
                            ui.text_edit_singleline(&mut self.rename_vault_new_name);
                            ui.horizontal(|ui| {
                                if ui.button("💾 Save").clicked() {
                                    let trimmed = self.rename_vault_new_name.trim().to_string();
                                    if !trimmed.is_empty() {
                                        if let Some(idx) = self.selected_vault_idx
                                            && let Some(v) = self.saved_vaults.get_mut(idx)
                                        {
                                            v.name = trimmed;
                                            save_saved_vaults(&self.saved_vaults);
                                            self.status_message = Some((
                                                "Vault renamed successfully.".to_string(),
                                                false,
                                            ));
                                        }
                                        self.rename_vault_modal_open = false;
                                    }
                                }
                                if ui.button("Cancel").clicked() {
                                    self.rename_vault_modal_open = false;
                                }
                            });
                        });
                    }
                }

                #[cfg(feature = "web")]
                {
                    ui.separator();
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("🌐").size(13.0));
                        let status_text = if self.web_server_running {
                            "Web Server (Aktiv)"
                        } else {
                            "Web Server (Aus)"
                        };
                        ui.label(RichText::new(status_text).size(11.0).strong());

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if self.web_server_running {
                                if ui.button("⏹ Stop").clicked() {
                                    if let Some(tx) = self.web_server_shutdown.take() {
                                        let _ = tx.send(());
                                    }
                                    self.web_server_running = false;
                                    self.status_message =
                                        Some(("Web server stopped.".into(), false));
                                }
                                ui.hyperlink_to("Öffnen ↗", "http://127.0.0.1:8080");
                            } else if ui.button("▶ Starten").clicked() {
                                let (tx, rx) = tokio::sync::oneshot::channel();
                                self.web_server_shutdown = Some(tx);
                                self.web_server_running = true;
                                std::thread::spawn(move || {
                                    if let Ok(rt) = tokio::runtime::Runtime::new() {
                                        let _ = rt.block_on(
                                            crate::web_server::run_server_with_shutdown(
                                                "127.0.0.1",
                                                8080,
                                                rx,
                                            ),
                                        );
                                    }
                                });
                                self.status_message = Some((
                                    "Web server started on http://127.0.0.1:8080".into(),
                                    false,
                                ));
                            }
                        });
                    });
                }

                ui.separator();
                ui.add_space(4.0);
                if ui.button("🩺 System Doctor & Benchmark").clicked() {
                    self.doctor_modal_open = true;
                    let vault_paths: Vec<String> =
                        self.saved_vaults.iter().map(|v| v.path.clone()).collect();
                    self.doctor_report = Some(vault::run_doctor(&vault_paths));
                    self.benchmark_result = Some(vault::run_benchmark());
                }
            });
    }

    fn render_welcome_view(&mut self, ui: &mut egui::Ui) {
        ui.add_space(20.0);
        Card::new().heading("Welcome to Krypthor Vault").show(ui, |ui| {
            ui.label(RichText::new("Secure client-side zero-knowledge encryption in pure Rust with an elegant egui desktop interface.").size(14.0));
            ui.add_space(16.0);

            ui.label(RichText::new("Key Features:").strong());
            ui.label("• Scrypt key derivation (N=16384, r=8, p=1)");
            ui.label("• Authenticated encryption via AES-256-GCM");
            ui.label("• Fully obfuscated filenames through SHA-256 hashing");
            ui.label("• Optional keyfile support for two-factor vault security");
            #[cfg(unix)]
            ui.label("• Native FUSE filesystem mounting support");
            ui.label("• Real-time throughput and activity monitoring");

            ui.add_space(20.0);
            ui.horizontal(|ui| {
                if ui.add(Button::new("➕ Create New Vault").accent(Accent::Blue)).clicked() {
                    self.view_mode = ViewMode::CreateWizard;
                }
                if ui.add(Button::new("📂 Add Existing Vault")).clicked()
                    && let Some(folder) = rfd::FileDialog::new().pick_folder() {
                        let path_str = folder.to_string_lossy().to_string();
                        let default_name = folder
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| "Existing Vault".to_string());
                        self.saved_vaults.push(SavedVault {
                            name: default_name,
                            path: path_str,
                            mirrors: Vec::new(),
                        });
                        save_saved_vaults(&self.saved_vaults);
                        let idx = self.saved_vaults.len() - 1;
                        self.select_vault(idx);
                    }
            });
        });
    }

    fn render_create_wizard(&mut self, ui: &mut egui::Ui) {
        ui.add_space(10.0);
        Card::new().heading("Create New Vault").show(ui, |ui| {
            ui.label(
                RichText::new("Configure your new encrypted vault.")
                    .size(13.0)
                    .color(Color32::from_rgb(160, 170, 190)),
            );
            ui.add_space(16.0);

            ui.label(RichText::new("Vault Name").strong());
            ui.add(
                egui::TextEdit::singleline(&mut self.create_name)
                    .hint_text("e.g. Personal Documents"),
            );

            ui.add_space(10.0);
            ui.label(RichText::new("Vault Location").strong());
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.create_path)
                        .hint_text("/path/to/vault_folder"),
                );
                if ui.button("Browse...").clicked()
                    && let Some(folder) = rfd::FileDialog::new().pick_folder()
                {
                    self.create_path = folder.to_string_lossy().to_string();
                }
            });

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Master Password").strong());
                if ui.button("🎲 Generate Strong").clicked() {
                    let generated_pw = vault::generate_secure_password(22);
                    self.create_password = generated_pw.clone();
                    self.create_password_confirm = generated_pw;
                    ui.ctx().copy_text(self.create_password.clone());
                    self.status_message =
                        Some(("Generated password copied to clipboard!".to_string(), false));
                }
            });
            ui.add(egui::TextEdit::singleline(&mut self.create_password).password(true));
            if !self.create_password.is_empty() {
                let (score, label) = vault::password_strength_score(&self.create_password);
                let color = match score {
                    1 => Color32::from_rgb(239, 68, 68),
                    2 => Color32::from_rgb(245, 158, 11),
                    3 => Color32::from_rgb(16, 185, 129),
                    _ => Color32::from_rgb(59, 130, 246),
                };
                ui.label(
                    RichText::new(format!("Strength: {label} (Score {score}/4)"))
                        .color(color)
                        .size(12.0),
                );
            }

            ui.add_space(10.0);
            ui.label(RichText::new("Confirm Password").strong());
            ui.add(egui::TextEdit::singleline(&mut self.create_password_confirm).password(true));

            ui.add_space(12.0);
            ui.checkbox(
                &mut self.create_use_keyfile,
                "Require Keyfile for extra security",
            );
            if self.create_use_keyfile {
                ui.horizontal(|ui| {
                    let keyfile_display = match &self.create_keyfile_path {
                        Some(p) => p.to_string_lossy().to_string(),
                        None => "No keyfile selected".to_string(),
                    };
                    ui.label(
                        RichText::new(keyfile_display)
                            .italics()
                            .color(Color32::LIGHT_BLUE),
                    );
                    if ui.button("Select Keyfile...").clicked()
                        && let Some(file) = rfd::FileDialog::new().pick_file()
                    {
                        self.create_keyfile_path = Some(file);
                    }
                });
            }

            ui.add_space(20.0);
            ui.horizontal(|ui| {
                if ui
                    .add(Button::new("Create Vault").accent(Accent::Green))
                    .clicked()
                {
                    if self.create_name.trim().is_empty() {
                        self.status_message =
                            Some(("Vault name cannot be empty.".to_string(), true));
                    } else if self.create_path.trim().is_empty() {
                        self.status_message =
                            Some(("Vault location cannot be empty.".to_string(), true));
                    } else if self.create_password.is_empty() {
                        self.status_message = Some(("Password cannot be empty.".to_string(), true));
                    } else if self.create_password != self.create_password_confirm {
                        self.status_message = Some(("Passwords do not match.".to_string(), true));
                    } else if self.create_use_keyfile && self.create_keyfile_path.is_none() {
                        self.status_message = Some((
                            "Please select a keyfile or uncheck the keyfile option.".to_string(),
                            true,
                        ));
                    } else {
                        let path_buf = PathBuf::from(&self.create_path);
                        let keyfile_ref = self.create_keyfile_path.as_deref();
                        match vault::create_vault(&path_buf, &self.create_password, keyfile_ref) {
                            Ok(_) => {
                                let new_v = SavedVault {
                                    name: self.create_name.trim().to_string(),
                                    path: self.create_path.trim().to_string(),
                                    mirrors: Vec::new(),
                                };
                                self.saved_vaults.push(new_v);
                                save_saved_vaults(&self.saved_vaults);
                                let new_idx = self.saved_vaults.len() - 1;
                                self.create_name.clear();
                                self.create_path.clear();
                                self.create_password.clear();
                                self.create_password_confirm.clear();
                                self.create_use_keyfile = false;
                                self.create_keyfile_path = None;
                                self.select_vault(new_idx);
                                self.status_message =
                                    Some(("Vault created successfully!".to_string(), false));
                            }
                            Err(e) => {
                                self.status_message =
                                    Some((format!("Error creating vault: {e}"), true));
                            }
                        }
                    }
                }

                if ui.button("Cancel").clicked() {
                    if self.selected_vault_idx.is_some() {
                        self.view_mode = ViewMode::Locked;
                    } else {
                        self.view_mode = ViewMode::Welcome;
                    }
                }
            });
        });
    }

    fn render_locked_view(&mut self, ui: &mut egui::Ui) {
        let (vault_name, vault_path) = match self
            .selected_vault_idx
            .and_then(|i| self.saved_vaults.get(i))
        {
            Some(v) => (v.name.clone(), v.path.clone()),
            None => return,
        };

        ui.add_space(10.0);
        Card::new().heading(&vault_name).show(ui, |ui| {
            ui.label(
                RichText::new(&vault_path)
                    .size(12.0)
                    .color(Color32::from_rgb(140, 150, 175)),
            );
            ui.add_space(16.0);

            ui.label(RichText::new("Password").strong());
            let password_edit =
                ui.add(egui::TextEdit::singleline(&mut self.unlock_password).password(true));
            if password_edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                self.trigger_unlock(&vault_path);
            }

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                let keyfile_str = match &self.unlock_keyfile_path {
                    Some(p) => p.to_string_lossy().to_string(),
                    None => "No keyfile selected (optional)".to_string(),
                };
                ui.label(RichText::new(keyfile_str).size(12.0).italics());
                if ui.button("Select Keyfile...").clicked()
                    && let Some(file) = rfd::FileDialog::new().pick_file()
                {
                    self.unlock_keyfile_path = Some(file);
                }
                if self.unlock_keyfile_path.is_some() && ui.button("Clear").clicked() {
                    self.unlock_keyfile_path = None;
                }
            });

            ui.add_space(12.0);
            ui.horizontal(|ui| {
                ui.checkbox(&mut self.auto_lock_enabled, "Auto-lock after inactivity");
                if self.auto_lock_enabled {
                    ui.add(
                        egui::DragValue::new(&mut self.auto_lock_timeout_mins)
                            .range(1..=120)
                            .suffix(" min"),
                    );
                }
            });

            ui.add_space(20.0);
            ui.horizontal(|ui| {
                if ui
                    .add(Button::new("🔓 Unlock Vault").accent(Accent::Blue))
                    .clicked()
                {
                    self.trigger_unlock(&vault_path);
                }

                if ui.button("🔑 Recover with Key").clicked() {
                    self.recover_modal_open = true;
                    self.recover_key_input.clear();
                }
            });
        });

        if self.recover_modal_open {
            ui.add_space(10.0);
            Card::new()
                .heading("Recover Vault with Key")
                .show(ui, |ui| {
                    ui.label("Enter the 64-character recovery key (with or without dashes):");
                    ui.text_edit_singleline(&mut self.recover_key_input);
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add(Button::new("🔓 Recover & Unlock").accent(Accent::Green))
                            .clicked()
                        {
                            let path = PathBuf::from(&vault_path);
                            let replicas = self.replicas_for(&path);
                            match vault::unlock_vault_with_recovery_key(&self.recover_key_input) {
                                Ok(key) => match mirror::verify_recovery_key_mirrored(&replicas, &key) {
                                    Ok(_) => {
                                        self.unlocked_vaults.insert(path, key);
                                        self.view_mode = ViewMode::Unlocked;
                                        self.recover_modal_open = false;
                                        self.recover_key_input.clear();
                                        self.status_message = Some((
                                            "Vault recovered and unlocked!".to_string(),
                                            false,
                                        ));
                                        self.refresh_vault_files();
                                    }
                                    Err(e) => {
                                        self.status_message = Some((
                                            format!("Recovery key failed to decrypt: {e}"),
                                            true,
                                        ));
                                    }
                                },
                                Err(e) => {
                                    self.status_message =
                                        Some((format!("Invalid recovery key: {e}"), true));
                                }
                            }
                        }
                        if ui.button("Cancel").clicked() {
                            self.recover_modal_open = false;
                        }
                    });
                });
        }
    }

    fn trigger_unlock(&mut self, vault_path: &str) {
        let path = PathBuf::from(vault_path);
        let replicas = self.replicas_for(&path);
        let keyfile_ref = self.unlock_keyfile_path.as_deref();
        match mirror::unlock_vault_mirrored(&replicas, &self.unlock_password, keyfile_ref) {
            Ok((key, source)) => {
                self.unlocked_vaults.insert(path.clone(), key);
                self.view_mode = ViewMode::Unlocked;
                self.unlock_password.zeroize();
                if source != path {
                    self.status_message = Some((
                        format!("Vault unlocked via failover mirror ({})!", source.display()),
                        false,
                    ));
                } else {
                    self.status_message = Some(("Vault unlocked successfully!".to_string(), false));
                }
                self.refresh_vault_files();
            }
            Err(e) => {
                self.status_message = Some((format!("Unlock failed: {e}"), true));
            }
        }
    }

    fn render_unlocked_view(&mut self, ui: &mut egui::Ui) {
        let (vault_name, vault_path) = match self
            .selected_vault_idx
            .and_then(|i| self.saved_vaults.get(i))
        {
            Some(v) => (v.name.clone(), PathBuf::from(&v.path)),
            None => return,
        };

        // Header bar with Lock button & Mount button
        ui.horizontal(|ui| {
            ui.label(RichText::new(&vault_name).strong().size(20.0));
            ui.label(
                RichText::new("🔓 Unlocked")
                    .color(Color32::from_rgb(80, 200, 120))
                    .strong(),
            );

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .add(Button::new("🔒 Lock Vault").accent(Accent::Red))
                    .clicked()
                {
                    self.lock_active_vault();
                }

                if ui.button("🔑 Password").clicked() {
                    self.change_pw_modal_open = true;
                    self.change_pw_old.clear();
                    self.change_pw_new.clear();
                    self.change_pw_confirm.clear();
                }

                if ui.button("🛡️ Recovery Key").clicked()
                    && let Some(key) = self.unlocked_vaults.get(&vault_path)
                {
                    self.displayed_recovery_key = vault::export_recovery_key(key);
                    self.show_recovery_key_modal_open = true;
                }

                #[cfg(all(unix, feature = "fuse"))]
                {
                    if let Some((_session, mount_path)) = self.active_mounts.get(&vault_path) {
                        if ui
                            .button(format!("⏏ Unmount FUSE ({})", mount_path.display()))
                            .clicked()
                        {
                            self.active_mounts.remove(&vault_path);
                            self.status_message =
                                Some(("FUSE drive unmounted.".to_string(), false));
                        }
                    } else if ui.button("📂 Mount as FUSE Drive").clicked() {
                        let mount_dir = std::env::temp_dir()
                            .join(format!("krypthor_{}", vault_name.replace(' ', "_")));
                        if let Err(e) = std::fs::create_dir_all(&mount_dir) {
                            self.status_message =
                                Some((format!("Failed to create mount directory: {e}"), true));
                        } else if let Some(key) = self.unlocked_vaults.get(&vault_path) {
                            let fs_impl = crate::fs_fuse::KrypthorFS::new(vault_path.clone(), *key);
                            let mut mount_config = fuser::Config::default();
                            mount_config.mount_options =
                                vec![fuser::MountOption::CUSTOM("fsname=krypthor".to_string())];
                            match fuser::spawn_mount(fs_impl, &mount_dir, &mount_config) {
                                Ok(session) => {
                                    self.active_mounts
                                        .insert(vault_path.clone(), (session, mount_dir.clone()));
                                    self.status_message = Some((
                                        format!("Mounted at {}", mount_dir.display()),
                                        false,
                                    ));
                                }
                                Err(e) => {
                                    self.status_message =
                                        Some((format!("FUSE mount error: {e}"), true));
                                }
                            }
                        }
                    }
                }
            });
        });

        ui.add_space(8.0);
        ui.label(
            RichText::new(vault_path.to_string_lossy())
                .size(11.0)
                .color(Color32::from_rgb(140, 150, 175)),
        );
        ui.add_space(12.0);

        // Tab Selector: Files vs Stats vs Trash
        let visible_files_count = self
            .vault_files
            .iter()
            .filter(|f| !f.path.ends_with("/.keep"))
            .count();
        let files_tab_title = if visible_files_count > 0 {
            format!("📁 Files Explorer ({visible_files_count})")
        } else {
            "📁 Files Explorer".to_string()
        };
        ui.horizontal(|ui| {
            if ui
                .selectable_label(self.unlocked_tab == UnlockedTab::Files, files_tab_title)
                .clicked()
            {
                self.unlocked_tab = UnlockedTab::Files;
            }
            if ui
                .selectable_label(
                    self.unlocked_tab == UnlockedTab::Stats,
                    "📊 Activity & Vault Info",
                )
                .clicked()
            {
                self.unlocked_tab = UnlockedTab::Stats;
            }
            let trash_count = self.trash_items.len();
            let trash_title = if trash_count > 0 {
                format!("🗑️ Trash ({trash_count})")
            } else {
                "🗑️ Trash".to_string()
            };
            if ui
                .selectable_label(self.unlocked_tab == UnlockedTab::Trash, trash_title)
                .clicked()
            {
                self.unlocked_tab = UnlockedTab::Trash;
                self.refresh_trash_items();
            }
            let replicas_count = self.replicas_for(&vault_path).len();
            let mirrors_title = if replicas_count > 1 {
                format!("🛡️ Mirrors ({replicas_count})")
            } else {
                "🛡️ Mirrors (RAID-1)".to_string()
            };
            if ui
                .selectable_label(self.unlocked_tab == UnlockedTab::Mirrors, mirrors_title)
                .clicked()
            {
                self.unlocked_tab = UnlockedTab::Mirrors;
                self.refresh_mirror_status(&vault_path);
            }
        });

        ui.separator();
        ui.add_space(8.0);

        match self.unlocked_tab {
            UnlockedTab::Files => {
                self.render_files_tab(ui, &vault_path);
            }
            UnlockedTab::Stats => {
                self.render_stats_tab(ui, &vault_path);
            }
            UnlockedTab::Trash => {
                self.render_trash_tab(ui, &vault_path);
            }
            UnlockedTab::Mirrors => {
                self.render_mirrors_tab(ui, &vault_path);
            }
        }
    }

    fn render_files_tab(&mut self, ui: &mut egui::Ui, vault_path: &Path) {
        let master_key = match self.unlocked_vaults.get(vault_path) {
            Some(k) => *k,
            None => return,
        };

        // Action Toolbar
        ui.horizontal_wrapped(|ui| {
            if ui.button("🔄 Refresh").clicked() {
                self.refresh_vault_files();
            }
            ui.add(
                egui::TextEdit::singleline(&mut self.file_search_query)
                    .hint_text("🔍 Search...")
                    .desired_width(120.0),
            );
            if ui.button("🔍 Grep").clicked() {
                self.grep_modal_open = true;
            }
            if ui
                .add(Button::new("📥 Import File").accent(Accent::Blue))
                .clicked()
                && let Some(file_path) = rfd::FileDialog::new().pick_file()
            {
                match std::fs::read(&file_path) {
                    Ok(content) => {
                        let file_name = file_path
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_else(|| "imported_file".to_string());
                        let size_kb = content.len() as f32 / 1024.0;
                        let replicas = self.replicas_for(vault_path);
                        match mirror::write_file_mirrored(
                            &replicas,
                            &master_key,
                            &file_name,
                            &content,
                            vault::CompressionMode::Auto,
                        ) {
                            Ok(report) => {
                                self.active_write_speed = size_kb.max(50.0);
                                self.refresh_vault_files();
                                let msg = if report.is_degraded() {
                                    format!(
                                        "Imported '{file_name}' (degraded RAID: {}/{} replicas updated).",
                                        report.succeeded.len(),
                                        report.succeeded.len() + report.failed.len()
                                    )
                                } else {
                                    format!("Imported '{file_name}' successfully.")
                                };
                                self.status_message = Some((msg, false));
                            }
                            Err(e) => {
                                self.status_message =
                                    Some((format!("Error writing file: {e}"), true));
                            }
                        }
                    }
                    Err(e) => {
                        self.status_message =
                            Some((format!("Error reading input file: {e}"), true));
                    }
                }
            }
            if ui.button("📂 Import Folder").clicked()
                && let Some(folder_path) = rfd::FileDialog::new().pick_folder()
            {
                let replicas = self.replicas_for(vault_path);
                match mirror::import_dir_mirrored(
                    &replicas,
                    &master_key,
                    &folder_path,
                    None,
                    vault::CompressionMode::Auto,
                ) {
                    Ok((count, _)) => {
                        self.refresh_vault_files();
                        self.status_message = Some((
                            format!("Imported {count} file(s) from {}", folder_path.display()),
                            false,
                        ));
                    }
                    Err(e) => {
                        self.status_message = Some((format!("Error importing folder: {e}"), true));
                    }
                }
            }
            if ui.button("📦 Export Vault").clicked()
                && let Some(dest_dir) = rfd::FileDialog::new().pick_folder()
            {
                match vault::export_vault(vault_path, &master_key, &dest_dir, None) {
                    Ok(count) => {
                        self.status_message = Some((
                            format!(
                                "Exported {count} decrypted file(s) to {}",
                                dest_dir.display()
                            ),
                            false,
                        ));
                    }
                    Err(e) => {
                        self.status_message = Some((format!("Error exporting vault: {e}"), true));
                    }
                }
            }
            if ui.button("📁 New Folder").clicked() {
                self.new_folder_modal_open = !self.new_folder_modal_open;
            }
            if ui.button("➕ New Text File").clicked() {
                self.new_file_modal_open = !self.new_file_modal_open;
            }
        });

        ui.add_space(8.0);

        // New Folder Inline Card
        if self.new_folder_modal_open {
            Card::new().heading("Create New Folder").show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Folder path:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.new_folder_name)
                            .hint_text("documents/subfolder"),
                    );
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(Button::new("Create Folder").accent(Accent::Green))
                        .clicked()
                    {
                        let name = self.new_folder_name.trim().to_string();
                        if name.is_empty() {
                            self.status_message =
                                Some(("Folder path cannot be empty.".to_string(), true));
                        } else {
                            let replicas = self.replicas_for(vault_path);
                            match mirror::create_dir_mirrored(&replicas, &master_key, &name) {
                                Ok(_) => {
                                    self.new_folder_modal_open = false;
                                    self.new_folder_name.clear();
                                    self.refresh_vault_files();
                                    self.status_message =
                                        Some((format!("Folder '{name}' created."), false));
                                }
                                Err(e) => {
                                    self.status_message =
                                        Some((format!("Error creating folder: {e}"), true));
                                }
                            }
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        self.new_folder_modal_open = false;
                    }
                });
            });
            ui.add_space(10.0);
        }

        ui.add_space(8.0);

        // New Text File Inline Card
        if self.new_file_modal_open {
            Card::new().heading("Create New Text File").show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Filename:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.new_file_name).hint_text("notes.txt"),
                    );
                });
                ui.add_space(6.0);
                ui.label("Content:");
                ui.add(egui::TextEdit::multiline(&mut self.new_file_content).desired_rows(4));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(Button::new("Save File").accent(Accent::Green))
                        .clicked()
                    {
                        if self.new_file_name.trim().is_empty() {
                            self.status_message =
                                Some(("Filename cannot be empty.".to_string(), true));
                        } else {
                            let bytes = self.new_file_content.as_bytes();
                            let size_kb = bytes.len() as f32 / 1024.0;
                            let replicas = self.replicas_for(vault_path);
                            match mirror::write_file_mirrored(
                                &replicas,
                                &master_key,
                                self.new_file_name.trim(),
                                bytes,
                                vault::CompressionMode::Auto,
                            ) {
                                Ok(report) => {
                                    self.active_write_speed = size_kb.max(10.0);
                                    self.new_file_modal_open = false;
                                    self.new_file_name.clear();
                                    self.new_file_content.clear();
                                    self.refresh_vault_files();
                                    let msg = if report.is_degraded() {
                                        format!(
                                            "File saved (degraded RAID: {}/{} replicas updated).",
                                            report.succeeded.len(),
                                            report.succeeded.len() + report.failed.len()
                                        )
                                    } else {
                                        "File saved to vault.".to_string()
                                    };
                                    self.status_message = Some((msg, false));
                                }
                                Err(e) => {
                                    self.status_message =
                                        Some((format!("Error saving file: {e}"), true));
                                }
                            }
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        self.new_file_modal_open = false;
                    }
                });
            });
            ui.add_space(10.0);
        }

        if self.rename_modal_open {
            Card::new().heading("Rename File").show(ui, |ui| {
                ui.label(format!("Original path: {}", self.rename_target));
                ui.label("New name / relative path:");
                ui.text_edit_singleline(&mut self.rename_new_name);
                ui.horizontal(|ui| {
                    if ui.button("💾 Save").clicked() {
                        let new_name = self.rename_new_name.trim().to_string();
                        if !new_name.is_empty() && new_name != self.rename_target {
                            let replicas = self.replicas_for(vault_path);
                            match mirror::rename_file_mirrored(
                                &replicas,
                                &master_key,
                                &self.rename_target,
                                &new_name,
                            ) {
                                Ok(_) => {
                                    let old_name = self.rename_target.clone();
                                    self.rename_modal_open = false;
                                    self.refresh_vault_files();
                                    self.status_message = Some((
                                        format!("Renamed '{old_name}' to '{new_name}'."),
                                        false,
                                    ));
                                }
                                Err(e) => {
                                    self.status_message =
                                        Some((format!("Error renaming file: {e}"), true));
                                }
                            }
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        self.rename_modal_open = false;
                    }
                });
            });
            ui.add_space(10.0);
        }

        if self.copy_modal_open {
            Card::new().heading("Copy File").show(ui, |ui| {
                ui.label(format!("Source path: {}", self.copy_target));
                ui.label("Destination name / relative path:");
                ui.text_edit_singleline(&mut self.copy_new_name);
                ui.horizontal(|ui| {
                    if ui.button("📋 Copy").clicked() {
                        let dst_name = self.copy_new_name.trim().to_string();
                        if !dst_name.is_empty() && dst_name != self.copy_target {
                            let replicas = self.replicas_for(vault_path);
                            match mirror::copy_file_mirrored(
                                &replicas,
                                &master_key,
                                &self.copy_target,
                                &dst_name,
                            ) {
                                Ok(_) => {
                                    let src_name = self.copy_target.clone();
                                    self.copy_modal_open = false;
                                    self.refresh_vault_files();
                                    self.status_message = Some((
                                        format!("Copied '{src_name}' to '{dst_name}'."),
                                        false,
                                    ));
                                }
                                Err(e) => {
                                    self.status_message =
                                        Some((format!("Error copying file: {e}"), true));
                                }
                            }
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        self.copy_modal_open = false;
                    }
                });
            });
            ui.add_space(10.0);
        }

        if self.change_pw_modal_open {
            Card::new().heading("Change Vault Password").show(ui, |ui| {
                ui.label("Current Password:");
                ui.add(egui::TextEdit::singleline(&mut self.change_pw_old).password(true));

                ui.horizontal(|ui| {
                    let old_kf_str = match &self.change_pw_old_keyfile {
                        Some(p) => p.to_string_lossy().to_string(),
                        None => "No current keyfile (optional)".to_string(),
                    };
                    ui.label(RichText::new(old_kf_str).size(12.0).italics());
                    if ui.button("Select Current Keyfile...").clicked()
                        && let Some(file) = rfd::FileDialog::new().pick_file()
                    {
                        self.change_pw_old_keyfile = Some(file);
                    }
                    if self.change_pw_old_keyfile.is_some() && ui.button("Clear").clicked() {
                        self.change_pw_old_keyfile = None;
                    }
                });

                ui.horizontal(|ui| {
                    ui.label("New Password:");
                    if ui.button("🎲 Generate Strong").clicked() {
                        let generated_pw = vault::generate_secure_password(22);
                        self.change_pw_new = generated_pw.clone();
                        self.change_pw_confirm = generated_pw;
                        ui.ctx().copy_text(self.change_pw_new.clone());
                        self.status_message =
                            Some(("Generated password copied to clipboard!".to_string(), false));
                    }
                });
                ui.add(egui::TextEdit::singleline(&mut self.change_pw_new).password(true));
                if !self.change_pw_new.is_empty() {
                    let (score, label) = vault::password_strength_score(&self.change_pw_new);
                    let color = match score {
                        1 => Color32::from_rgb(239, 68, 68),
                        2 => Color32::from_rgb(245, 158, 11),
                        3 => Color32::from_rgb(16, 185, 129),
                        _ => Color32::from_rgb(59, 130, 246),
                    };
                    ui.label(
                        RichText::new(format!("Strength: {label} (Score {score}/4)"))
                            .color(color)
                            .size(12.0),
                    );
                }
                ui.label("Confirm New Password:");
                ui.add(egui::TextEdit::singleline(&mut self.change_pw_confirm).password(true));

                ui.horizontal(|ui| {
                    let new_kf_str = match &self.change_pw_new_keyfile {
                        Some(p) => p.to_string_lossy().to_string(),
                        None => "No new keyfile (optional)".to_string(),
                    };
                    ui.label(RichText::new(new_kf_str).size(12.0).italics());
                    if ui.button("Select New Keyfile...").clicked()
                        && let Some(file) = rfd::FileDialog::new().pick_file()
                    {
                        self.change_pw_new_keyfile = Some(file);
                    }
                    if self.change_pw_new_keyfile.is_some() && ui.button("Clear").clicked() {
                        self.change_pw_new_keyfile = None;
                    }
                });

                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(Button::new("Update Password").accent(Accent::Green))
                        .clicked()
                    {
                        if self.change_pw_old.is_empty() || self.change_pw_new.is_empty() {
                            self.status_message =
                                Some(("Passwords cannot be empty.".to_string(), true));
                        } else if self.change_pw_new != self.change_pw_confirm {
                            self.status_message =
                                Some(("New passwords do not match.".to_string(), true));
                        } else {
                            let replicas = self.replicas_for(vault_path);
                            match mirror::change_vault_password_mirrored(
                                &replicas,
                                &self.change_pw_old,
                                self.change_pw_old_keyfile.as_deref(),
                                &self.change_pw_new,
                                self.change_pw_new_keyfile.as_deref(),
                            ) {
                                Ok(_) => {
                                    self.change_pw_modal_open = false;
                                    self.change_pw_old.zeroize();
                                    self.change_pw_new.zeroize();
                                    self.change_pw_confirm.zeroize();
                                    self.change_pw_old_keyfile = None;
                                    self.change_pw_new_keyfile = None;
                                    self.status_message =
                                        Some(("Password updated successfully!".to_string(), false));
                                }
                                Err(e) => {
                                    self.status_message =
                                        Some((format!("Password change failed: {e}"), true));
                                }
                            }
                        }
                    }
                    if ui.button("Cancel").clicked() {
                        self.change_pw_modal_open = false;
                        self.change_pw_old_keyfile = None;
                        self.change_pw_new_keyfile = None;
                    }
                });
            });
            ui.add_space(10.0);
        }

        if self.show_recovery_key_modal_open {
            Card::new().heading("Vault Recovery Key").show(ui, |ui| {
                ui.label("Keep this key safe! It allows unlocking your vault without a password.");
                ui.add_space(6.0);
                ui.label(
                    RichText::new(&self.displayed_recovery_key)
                        .monospace()
                        .size(13.0)
                        .color(Color32::from_rgb(100, 200, 255)),
                );
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("📋 Copy to Clipboard").clicked() {
                        ui.ctx().copy_text(self.displayed_recovery_key.clone());
                        self.status_message =
                            Some(("Recovery key copied to clipboard!".to_string(), false));
                    }
                    if ui.button("Close").clicked() {
                        self.show_recovery_key_modal_open = false;
                    }
                });
            });
            ui.add_space(10.0);
        }

        if self.preview_modal_open {
            Card::new()
                .heading(format!("File Viewer: {}", self.preview_file_name))
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .max_height(250.0)
                        .show(ui, |ui| {
                            ui.add(
                                egui::TextEdit::multiline(&mut self.preview_file_text)
                                    .desired_width(f32::INFINITY)
                                    .font(egui::TextStyle::Monospace),
                            );
                        });
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui.button("Close Viewer").clicked() {
                            self.preview_modal_open = false;
                        }
                        if ui.button("# SHA-256 Hash").clicked() {
                            match vault::hash_file(vault_path, &master_key, &self.preview_file_name)
                            {
                                Ok(res) => {
                                    ui.ctx().copy_text(res.sha256.clone());
                                    self.status_message = Some((
                                        format!("SHA256 ({}): {} (copied)", res.file, res.sha256),
                                        false,
                                    ));
                                }
                                Err(e) => {
                                    self.status_message =
                                        Some((format!("Error computing hash: {e}"), true));
                                }
                            }
                        }
                        if ui.button("⚖️ Compare (Diff)").clicked() {
                            self.diff_file_a = self.preview_file_name.clone();
                            self.diff_file_b = String::new();
                            self.diff_result = None;
                            self.diff_modal_open = true;
                        }
                    });
                });
            ui.add_space(10.0);
        }

        if self.grep_modal_open {
            Card::new()
                .heading("In-Vault Content Search (Grep)")
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.grep_pattern)
                                .hint_text("Enter pattern or text...")
                                .desired_width(200.0),
                        );
                        ui.checkbox(&mut self.grep_case_sensitive, "Case sensitive");
                        if ui.button("Search").clicked() && !self.grep_pattern.is_empty() {
                            match vault::grep_vault(
                                vault_path,
                                &master_key,
                                &self.grep_pattern,
                                self.grep_case_sensitive,
                                None,
                                None,
                            ) {
                                Ok(results) => self.grep_results = results,
                                Err(e) => {
                                    self.status_message =
                                        Some((format!("Grep search failed: {e}"), true));
                                }
                            }
                        }
                        if ui.button("Close").clicked() {
                            self.grep_modal_open = false;
                        }
                    });
                    ui.add_space(8.0);
                    if self.grep_results.is_empty() {
                        ui.label(
                            RichText::new("No matches found or no search performed yet.")
                                .color(Color32::GRAY)
                                .italics(),
                        );
                    } else {
                        let total: usize = self.grep_results.iter().map(|r| r.matches.len()).sum();
                        ui.label(
                            RichText::new(format!(
                                "Found {total} match(es) across {} file(s):",
                                self.grep_results.len()
                            ))
                            .strong(),
                        );
                        egui::ScrollArea::vertical()
                            .max_height(200.0)
                            .show(ui, |ui| {
                                for res in &self.grep_results {
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(&res.path)
                                                .color(Color32::from_rgb(59, 130, 246))
                                                .strong(),
                                        );
                                        if ui.small_button("View").clicked()
                                            && let Ok(content) =
                                                vault::read_file(vault_path, &master_key, &res.path)
                                        {
                                            self.preview_file_name = res.path.clone();
                                            self.preview_file_text =
                                                String::from_utf8_lossy(&content).to_string();
                                            self.preview_modal_open = true;
                                        }
                                    });
                                    for m in &res.matches {
                                        ui.label(format!("  Line {}: {}", m.line_number, m.line));
                                    }
                                    ui.add_space(4.0);
                                }
                            });
                    }
                });
            ui.add_space(10.0);
        }

        if self.diff_modal_open {
            Card::new()
                .heading("File Comparison (Diff)")
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label("File A:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.diff_file_a).desired_width(140.0),
                        );
                        ui.label("File B:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.diff_file_b).desired_width(140.0),
                        );
                        if ui.button("Compare").clicked()
                            && !self.diff_file_a.is_empty()
                            && !self.diff_file_b.is_empty()
                        {
                            match vault::diff_vault_files(
                                vault_path,
                                &master_key,
                                &self.diff_file_a,
                                &self.diff_file_b,
                            ) {
                                Ok(res) => self.diff_result = Some(res),
                                Err(e) => {
                                    self.status_message = Some((format!("Diff failed: {e}"), true));
                                }
                            }
                        }
                        if ui.button("Close").clicked() {
                            self.diff_modal_open = false;
                        }
                    });
                    ui.add_space(8.0);
                    if let Some(ref diff) = self.diff_result {
                        if diff.are_identical {
                            ui.label(
                                RichText::new("✓ Files are identical")
                                    .color(Color32::from_rgb(16, 185, 129))
                                    .strong(),
                            );
                        } else {
                            ui.label(
                                RichText::new(format!(
                                    "Changes: +{} / -{} lines",
                                    diff.additions, diff.deletions
                                ))
                                .strong(),
                            );
                            egui::ScrollArea::vertical()
                                .max_height(250.0)
                                .show(ui, |ui| {
                                    for line in diff.unified_diff.lines() {
                                        let color = if line.starts_with('+')
                                            && !line.starts_with("+++")
                                        {
                                            Color32::from_rgb(16, 185, 129)
                                        } else if line.starts_with('-') && !line.starts_with("---")
                                        {
                                            Color32::from_rgb(239, 68, 68)
                                        } else if line.starts_with("@@") {
                                            Color32::from_rgb(6, 182, 212)
                                        } else {
                                            Color32::LIGHT_GRAY
                                        };
                                        ui.label(RichText::new(line).color(color).monospace());
                                    }
                                });
                        }
                    }
                });
            ui.add_space(10.0);
        }

        // Files List & Container
        let query = self.file_search_query.trim().to_lowercase();
        let files_to_display: Vec<&vault::FileItem> = self
            .vault_files
            .iter()
            .filter(|f| !f.path.ends_with("/.keep"))
            .filter(|f| query.is_empty() || f.path.to_lowercase().contains(&query))
            .collect();

        let visible_count = files_to_display.len();
        let total_size_bytes: u64 = files_to_display.iter().map(|f| f.size).sum();
        let card_heading = if query.is_empty() {
            if visible_count == 0 {
                "📁 Files (0)".to_string()
            } else {
                format!(
                    "📁 Files ({visible_count}) • {}",
                    format_bytes_gui(total_size_bytes)
                )
            }
        } else {
            let total_all = self
                .vault_files
                .iter()
                .filter(|f| !f.path.ends_with("/.keep"))
                .count();
            format!(
                "📁 Filtered Files ({visible_count}/{total_all}) • {}",
                format_bytes_gui(total_size_bytes)
            )
        };

        let mut file_to_export = None;
        let mut file_to_delete = None;
        let mut file_to_rename = None;
        let mut file_to_copy = None;
        let mut file_to_preview = None;

        Card::new().heading(card_heading).show(ui, |ui| {
            if self.vault_files.is_empty() {
                ui.add_space(8.0);
                ui.label(
                    RichText::new("Vault is empty. Click 'Import File' or 'New Text File' above to add documents.")
                        .color(Color32::GRAY)
                        .italics(),
                );
                ui.add_space(8.0);
            } else if files_to_display.is_empty() && !query.is_empty() {
                ui.add_space(8.0);
                ui.label(
                    RichText::new(format!("No files matching '{query}'.")).color(Color32::GRAY).italics(),
                );
                ui.add_space(8.0);
            } else {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, true])
                    .max_height(ui.available_height().max(180.0))
                    .show(ui, |ui| {
                        let total_items = files_to_display.len();
                        for (idx, file) in files_to_display.iter().enumerate() {
                            ui.horizontal(|ui| {
                                let icon = file_icon(&file.path);
                                ui.label(RichText::new(icon).size(15.0));

                                let name_label = egui::Label::new(RichText::new(&file.path).strong()).truncate();
                                ui.add(name_label);

                                let size_and_date = if let Some(m) = file.modified {
                                    format!(
                                        "({} • {})",
                                        format_bytes_gui(file.size),
                                        vault::format_timestamp(m)
                                    )
                                } else {
                                    format!("({})", format_bytes_gui(file.size))
                                };
                                ui.label(
                                    RichText::new(size_and_date)
                                        .color(Color32::from_rgb(140, 150, 170))
                                        .size(11.0),
                                );

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if ui
                                        .small_button("🗑")
                                        .on_hover_text("Move to trash")
                                        .clicked()
                                    {
                                        file_to_delete = Some(file.path.clone());
                                    }
                                    if ui
                                        .small_button("✏")
                                        .on_hover_text("Rename file")
                                        .clicked()
                                    {
                                        file_to_rename = Some(file.path.clone());
                                    }
                                    if ui
                                        .small_button("📋")
                                        .on_hover_text("Copy file")
                                        .clicked()
                                    {
                                        file_to_copy = Some(file.path.clone());
                                    }
                                    if ui
                                        .small_button("💾 Export")
                                        .on_hover_text("Export decrypted file")
                                        .clicked()
                                    {
                                        file_to_export = Some(file.path.clone());
                                    }
                                    if ui
                                        .small_button("👁 View")
                                        .on_hover_text("View / compare file")
                                        .clicked()
                                    {
                                        file_to_preview = Some(file.path.clone());
                                    }
                                });
                            });

                            if idx + 1 < total_items {
                                ui.separator();
                            }
                        }
                    });
            }
        });

        if let Some(target) = file_to_preview {
            let replicas = self.replicas_for(vault_path);
            match mirror::read_file_mirrored(&replicas, &master_key, &target) {
                Ok(res) => {
                    let text = String::from_utf8(res.content)
                        .unwrap_or_else(|_| "[Binary or non-UTF-8 file content]".to_string());
                    self.preview_modal_open = true;
                    self.preview_file_name = target;
                    self.preview_file_text = text;
                    if !res.healed_replicas.is_empty() {
                        self.status_message = Some((
                            format!(
                                "Self-healed {} damaged replica(s) during read.",
                                res.healed_replicas.len()
                            ),
                            false,
                        ));
                    }
                }
                Err(e) => {
                    self.status_message =
                        Some((format!("Error reading file for preview: {e}"), true));
                }
            }
        }

        if let Some(target) = file_to_rename {
            self.rename_modal_open = true;
            self.rename_target = target.clone();
            self.rename_new_name = target;
        }

        if let Some(target) = file_to_copy {
            self.copy_modal_open = true;
            self.copy_target = target.clone();
            let dot_idx = target.rfind('.');
            let default_dst = if let Some(idx) = dot_idx {
                format!("{}_copy{}", &target[..idx], &target[idx..])
            } else {
                format!("{target}_copy")
            };
            self.copy_new_name = default_dst;
        }

        if let Some(target) = file_to_export {
            let replicas = self.replicas_for(vault_path);
            match mirror::read_file_mirrored(&replicas, &master_key, &target) {
                Ok(res) => {
                    let data = res.content;
                    let size_kb = data.len() as f32 / 1024.0;
                    let filename = Path::new(&target)
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| "export.dat".to_string());
                    if let Some(dest) = rfd::FileDialog::new().set_file_name(&filename).save_file()
                    {
                        if let Err(e) = std::fs::write(&dest, data) {
                            self.status_message = Some((format!("Export failed: {e}"), true));
                        } else {
                            self.active_read_speed = size_kb.max(50.0);
                            self.status_message =
                                Some((format!("Exported '{target}' to {}", dest.display()), false));
                        }
                    }
                }
                Err(e) => {
                    self.status_message = Some((format!("Error decrypting file: {e}"), true));
                }
            }
        }

        if let Some(target) = file_to_delete {
            let replicas = self.replicas_for(vault_path);
            match mirror::move_to_trash_mirrored(&replicas, &master_key, &target) {
                Ok(_) => {
                    self.refresh_vault_files();
                    self.status_message = Some((
                        format!(
                            "Moved '{target}' to trash. Use the Trash tab to restore or permanently purge."
                        ),
                        false,
                    ));
                }
                Err(e) => {
                    self.status_message = Some((format!("Error moving file to trash: {e}"), true));
                }
            }
        }
    }

    fn render_stats_tab(&mut self, ui: &mut egui::Ui, vault_path: &Path) {
        let total_size: u64 = self.vault_files.iter().map(|f| f.size).sum();
        let non_keep_count = self
            .vault_files
            .iter()
            .filter(|f| !f.path.ends_with("/.keep"))
            .count();

        Card::new()
            .heading("Cryptographic Architecture")
            .show(ui, |ui| {
                ui.label("• Cipher: AES-256-GCM (Authenticated Encryption)");
                ui.label("• Key Derivation: Scrypt (N=16384, r=8, p=1)");
                ui.label(
                    "• Path & File Obfuscation: Deterministic SHA-256(master_key || relative_path)",
                );
                ui.label(format!("• Decrypted Files in Vault: {non_keep_count}"));
                ui.label(format!(
                    "• Total Storage Used: {}",
                    format_bytes_gui(total_size)
                ));
                #[cfg(all(unix, feature = "fuse"))]
                {
                    let is_fuse = self
                        .selected_vault_idx
                        .and_then(|i| self.saved_vaults.get(i))
                        .map(|v| self.active_mounts.contains_key(Path::new(&v.path)))
                        .unwrap_or(false);
                    let fuse_str = if is_fuse {
                        "Active (Mounted)"
                    } else {
                        "Inactive"
                    };
                    ui.label(format!("• FUSE Mount Status: {fuse_str}"));
                }
                #[cfg(not(all(unix, feature = "fuse")))]
                {
                    ui.label("• FUSE Mount Status: Disabled (Recompile with --features fuse)");
                }
            });

        ui.add_space(12.0);
        Card::new()
            .heading("Cryptographic Integrity Verification")
            .show(ui, |ui| {
                ui.label(
                    "Verify all encrypted files against their stored AES-256-GCM authentication tags.",
                );
                ui.add_space(6.0);
                if let Some(master_key) = self.unlocked_vaults.get(vault_path)
                    && ui.button("🛡️ Verify Vault Integrity Now").clicked()
                {
                    match vault::verify_vault_integrity(vault_path, master_key) {
                            Ok(report) => {
                                if report.is_healthy {
                                    self.status_message = Some((
                                        format!(
                                            "Integrity check passed! All {} files are valid and healthy.",
                                            report.total_checked
                                        ),
                                        false,
                                    ));
                                } else {
                                    self.status_message = Some((
                                        format!(
                                            "Integrity issues found: {} corrupted, {} orphaned files.",
                                            report.corrupted_files.len(),
                                            report.orphaned_files.len()
                                        ),
                                        true,
                                    ));
                                }
                            }
                            Err(e) => {
                                self.status_message =
                                    Some((format!("Verification failed: {e}"), true));
                            }
                        }
                }
            });

        ui.add_space(12.0);
        Card::new()
            .heading("Masterkey Backup & Disaster Recovery")
            .show(ui, |ui| {
                ui.label(
                    "Create automated backups of masterkey.json or restore from a backup file.",
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button("💾 Backup Masterkey Now").clicked() {
                        match vault::create_masterkey_backup(vault_path, None) {
                            Ok(dest) => {
                                self.status_message = Some((
                                    format!("Masterkey backup saved at {}", dest.display()),
                                    false,
                                ));
                            }
                            Err(e) => {
                                self.status_message =
                                    Some((format!("Masterkey backup failed: {e}"), true));
                            }
                        }
                    }
                    if ui.button("🔄 Restore from Backup...").clicked() {
                        let filter = rfd::FileDialog::new()
                            .set_directory(vault_path)
                            .add_filter("Backup Key", &["bkup", "json"]);
                        if let Some(bkup_file) = filter.pick_file() {
                            match vault::restore_masterkey_backup(vault_path, Some(&bkup_file)) {
                                Ok(_) => {
                                    self.status_message = Some((
                                        format!(
                                            "Masterkey successfully restored from {}",
                                            bkup_file.display()
                                        ),
                                        false,
                                    ));
                                }
                                Err(e) => {
                                    self.status_message =
                                        Some((format!("Masterkey restore failed: {e}"), true));
                                }
                            }
                        }
                    }
                });
            });

        ui.add_space(12.0);
        Card::new()
            .heading("Live Activity & Throughput")
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("Read: {:.1} KB/s", self.active_read_speed))
                            .color(Color32::from_rgb(100, 180, 255))
                            .strong(),
                    );
                    ui.add_space(16.0);
                    ui.label(
                        RichText::new(format!("Write: {:.1} KB/s", self.active_write_speed))
                            .color(Color32::from_rgb(255, 160, 100))
                            .strong(),
                    );
                });

                ui.add_space(12.0);
                ui.label(
                    RichText::new("Throughput Wave Visualizer:")
                        .size(12.0)
                        .color(Color32::from_rgb(140, 150, 175)),
                );

                // Custom painted sparkline/wave visualizer
                let (rect, _response) =
                    ui.allocate_exact_size(Vec2::new(ui.available_width(), 70.0), Sense::hover());
                let painter = ui.painter_at(rect);

                painter.rect_filled(rect, 4.0, Color32::from_rgb(20, 24, 32));

                let points: Vec<f32> = self.throughput_history.iter().copied().collect();
                if points.len() > 1 {
                    let dx = rect.width() / (points.len() - 1) as f32;
                    let max_h = rect.height() - 10.0;

                    for i in 0..points.len() - 1 {
                        let p1_x = rect.left() + i as f32 * dx;
                        let p1_y = rect.bottom() - (points[i] / 100.0).clamp(0.05, 1.0) * max_h;
                        let p2_x = rect.left() + (i + 1) as f32 * dx;
                        let p2_y = rect.bottom() - (points[i + 1] / 100.0).clamp(0.05, 1.0) * max_h;

                        painter.line_segment(
                            [egui::pos2(p1_x, p1_y), egui::pos2(p2_x, p2_y)],
                            Stroke::new(2.0, Color32::from_rgb(80, 150, 240)),
                        );
                    }
                }
            });
    }

    fn render_trash_tab(&mut self, ui: &mut egui::Ui, vault_path: &Path) {
        let master_key = match self.unlocked_vaults.get(vault_path) {
            Some(k) => *k,
            None => return,
        };

        Card::new()
            .heading("🗑️ Vault Trash (Recycle Bin)")
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if ui.button("🔄 Refresh Trash").clicked() {
                        self.refresh_trash_items();
                    }
                    if !self.trash_items.is_empty() {
                        if ui.button("🧹 Prune (>30 Days)").clicked() {
                            let older_than_secs = 30 * 86400;
                            let replicas = self.replicas_for(vault_path);
                            match mirror::prune_trash_mirrored(
                                &replicas,
                                &master_key,
                                older_than_secs,
                            ) {
                                Ok((purged, _)) => {
                                    self.refresh_vault_files();
                                    self.status_message = Some((
                                        format!(
                                            "Pruned {purged} file(s) from trash older than 30 days."
                                        ),
                                        false,
                                    ));
                                }
                                Err(e) => {
                                    self.status_message =
                                        Some((format!("Error pruning trash: {e}"), true));
                                }
                            }
                        }
                        if ui.button("⚠️ Empty Trash (Purge All)").clicked() {
                            let replicas = self.replicas_for(vault_path);
                            match mirror::empty_trash_mirrored(&replicas, &master_key) {
                                Ok((purged, _)) => {
                                    self.refresh_vault_files();
                                    self.status_message = Some((
                                        format!("Trash emptied: purged {purged} file(s)."),
                                        false,
                                    ));
                                }
                                Err(e) => {
                                    self.status_message =
                                        Some((format!("Error emptying trash: {e}"), true));
                                }
                            }
                        }
                    }
                });

                ui.add_space(10.0);

                if self.trash_items.is_empty() {
                    ui.label(
                        RichText::new("The trash is empty. Deleted files will appear here and can be restored or purged.")
                            .color(Color32::from_rgb(150, 160, 180))
                            .italics(),
                    );
                } else {
                    let mut item_to_restore = None;
                    let mut item_to_purge = None;

                    egui::ScrollArea::vertical()
                        .auto_shrink([false, true])
                        .max_height(ui.available_height().max(180.0))
                        .show(ui, |ui| {
                            let total_trash = self.trash_items.len();
                            for (idx, item) in self.trash_items.iter().enumerate() {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new("📄").size(15.0));
                                    let name_label = egui::Label::new(RichText::new(&item.original_path).strong()).truncate();
                                    ui.add(name_label);
                                    let info = if item.deleted_at > 0 {
                                        format!(
                                            "({} • Deleted: {})",
                                            format_bytes_gui(item.size_bytes),
                                            vault::format_timestamp(item.deleted_at)
                                        )
                                    } else {
                                        format!("({})", format_bytes_gui(item.size_bytes))
                                    };
                                    ui.label(
                                        RichText::new(info)
                                            .color(Color32::from_rgb(140, 150, 170))
                                            .size(11.0),
                                    );

                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if ui.small_button("❌ Purge").on_hover_text("Permanently delete from vault").clicked() {
                                            item_to_purge = Some(item.trash_path.clone());
                                        }
                                        if ui.small_button("♻️ Restore").on_hover_text("Restore to original vault location").clicked() {
                                            item_to_restore = Some(item.trash_path.clone());
                                        }
                                    });
                                });
                                if idx + 1 < total_trash {
                                    ui.separator();
                                }
                            }
                        });

                    if let Some(trash_path) = item_to_restore {
                        let replicas = self.replicas_for(vault_path);
                        match mirror::restore_trash_item_mirrored(
                            &replicas,
                            &master_key,
                            &trash_path,
                        ) {
                            Ok((dest, _)) => {
                                self.refresh_vault_files();
                                self.status_message = Some((
                                    format!("Restored '{trash_path}' to '{dest}'."),
                                    false,
                                ));
                            }
                            Err(e) => {
                                self.status_message =
                                    Some((format!("Error restoring item: {e}"), true));
                            }
                        }
                    }

                    if let Some(trash_path) = item_to_purge {
                        let replicas = self.replicas_for(vault_path);
                        match mirror::delete_file_mirrored(&replicas, &master_key, &trash_path) {
                            Ok(_) => {
                                self.refresh_vault_files();
                                self.status_message = Some((
                                    format!("Permanently purged '{trash_path}'."),
                                    false,
                                ));
                            }
                            Err(e) => {
                                self.status_message =
                                    Some((format!("Error purging item: {e}"), true));
                            }
                        }
                    }
                }
            });
    }

    fn render_mirrors_tab(&mut self, ui: &mut egui::Ui, vault_path: &Path) {
        let replicas = self.replicas_for(vault_path);
        let key_opt = self.unlocked_vaults.get(vault_path).copied();

        Card::new()
            .heading("🛡️ RAID-1 Mirrors & Self-Healing")
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui.button("🔄 Refresh Status").clicked() {
                        self.refresh_mirror_status(vault_path);
                    }
                    if ui.button("🔍 Dry-Run Resilver").clicked() {
                        match mirror::resilver_vault(&replicas, key_opt.as_ref(), true) {
                            Ok(rep) => {
                                self.status_message = Some((
                                    format!(
                                        "Dry-run: {} to copy, {} to heal, {} to delete, {} key sync.",
                                        rep.files_copied,
                                        rep.files_healed,
                                        rep.files_deleted,
                                        rep.masterkeys_synced
                                    ),
                                    false,
                                ));
                                self.mirror_resilver_report = Some(rep);
                            }
                            Err(e) => {
                                self.status_message =
                                    Some((format!("Dry-run failed: {e}"), true));
                            }
                        }
                    }
                    if ui
                        .add(Button::new("⚡ Resilver Now").accent(Accent::Green))
                        .clicked()
                    {
                        match mirror::resilver_vault(&replicas, key_opt.as_ref(), false) {
                            Ok(rep) => {
                                self.status_message = Some((
                                    format!(
                                        "Resilver complete: {} copied, {} healed, {} deleted, {} key synced.",
                                        rep.files_copied,
                                        rep.files_healed,
                                        rep.files_deleted,
                                        rep.masterkeys_synced
                                    ),
                                    !rep.unrecoverable_corruptions.is_empty(),
                                ));
                                self.mirror_resilver_report = Some(rep);
                                self.refresh_mirror_status(vault_path);
                            }
                            Err(e) => {
                                self.status_message =
                                    Some((format!("Resilver failed: {e}"), true));
                            }
                        }
                    }
                });

                ui.add_space(10.0);

                if let Some(report) = self.mirror_status_report.clone() {
                    let (health_text, health_color) = match report.health {
                        mirror::MirrorHealth::Healthy => {
                            ("● Healthy", Color32::from_rgb(80, 200, 120))
                        }
                        mirror::MirrorHealth::Degraded => {
                            ("● Degraded (Resilver recommended)", Color32::from_rgb(245, 158, 11))
                        }
                        mirror::MirrorHealth::Critical => {
                            ("● Critical", Color32::from_rgb(239, 68, 68))
                        }
                    };
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(health_text).color(health_color).strong());
                        ui.label(format!(
                            "• Online: {}/{} • Logical files: {}",
                            report.online_replicas,
                            report.total_replicas,
                            report.total_logical_files
                        ));
                    });
                    ui.add_space(8.0);

                    let mut mirror_to_remove: Option<String> = None;
                    for r in &report.replicas {
                        ui.horizontal(|ui| {
                            let role = if r.is_primary { "[Primary]" } else { "[Mirror]" };
                            let online_str = if r.online { "🟢 Online" } else { "🔴 Offline" };
                            ui.label(RichText::new(role).strong());
                            ui.label(online_str);
                            ui.label(RichText::new(&r.path).monospace().size(11.0));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if !r.is_primary && ui.small_button("✕ Remove").clicked() {
                                    mirror_to_remove = Some(r.path.clone());
                                }
                            });
                        });
                        if r.online {
                            ui.label(
                                RichText::new(format!(
                                    "   Files: {} present | {} missing | {} stale | {} corrupted | Key rev: {}",
                                    r.present_files,
                                    r.missing_files,
                                    r.stale_files,
                                    r.corrupted_files,
                                    r.masterkey_revision
                                ))
                                .size(11.0)
                                .color(Color32::from_rgb(150, 160, 180)),
                            );
                        }
                        ui.separator();
                    }

                    if let Some(rm_path) = mirror_to_remove {
                        if let Some(idx) = self.selected_vault_idx
                            && let Some(v) = self.saved_vaults.get_mut(idx)
                        {
                            v.mirrors.retain(|m| m != &rm_path);
                            save_saved_vaults(&self.saved_vaults);
                            self.status_message = Some((
                                format!("Removed mirror '{rm_path}' (files on disk kept)."),
                                false,
                            ));
                        }
                        self.refresh_mirror_status(vault_path);
                    }
                } else {
                    ui.label("Click 'Refresh Status' to inspect replicas.");
                }

                if let Some(rep) = &self.mirror_resilver_report {
                    ui.add_space(6.0);
                    let prefix = if rep.dry_run { "Dry-run" } else { "Last resilver" };
                    ui.label(
                        RichText::new(format!(
                            "{prefix}: {} copied • {} healed • {} deleted • {} masterkeys synced",
                            rep.files_copied,
                            rep.files_healed,
                            rep.files_deleted,
                            rep.masterkeys_synced
                        ))
                        .size(12.0)
                        .color(Color32::from_rgb(100, 180, 255)),
                    );
                }
            });

        ui.add_space(12.0);
        Card::new().heading("➕ Add Mirror Replica").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.mirror_new_path)
                        .hint_text("/mnt/backup/vault or D:\\Backup\\Vault")
                        .desired_width(360.0),
                );
                if ui.button("📁 Browse...").clicked()
                    && let Some(dir) = rfd::FileDialog::new().pick_folder()
                {
                    self.mirror_new_path = dir.to_string_lossy().to_string();
                }
            });
            ui.checkbox(
                &mut self.mirror_no_sync,
                "Skip initial sync (register path only, sync later with Resilver)",
            );
            ui.add_space(6.0);
            if ui
                .add(Button::new("➕ Add & Initialize Mirror").accent(Accent::Blue))
                .clicked()
            {
                let trimmed = self.mirror_new_path.trim().to_string();
                if trimmed.is_empty() {
                    self.status_message = Some(("Mirror path cannot be empty.".to_string(), true));
                } else {
                    let init_res = if self.mirror_no_sync {
                        Ok(())
                    } else {
                        mirror::initialize_mirror(vault_path, Path::new(&trimmed))
                    };
                    match init_res {
                        Ok(()) => {
                            if let Some(idx) = self.selected_vault_idx
                                && let Some(v) = self.saved_vaults.get_mut(idx)
                            {
                                if !v.mirrors.iter().any(|m| m == &trimmed) {
                                    v.mirrors.push(trimmed.clone());
                                }
                                save_saved_vaults(&self.saved_vaults);
                            }
                            self.mirror_new_path.clear();
                            self.status_message = Some((
                                format!("Mirror '{trimmed}' added successfully."),
                                false,
                            ));
                            self.refresh_mirror_status(vault_path);
                        }
                        Err(e) => {
                            self.status_message =
                                Some((format!("Failed to add mirror: {e}"), true));
                        }
                    }
                }
            }
        });
    }
}

#[cfg(feature = "egui-ui")]
impl Drop for KrypthorApp {
    fn drop(&mut self) {
        for key in self.unlocked_vaults.values_mut() {
            key.zeroize();
        }
        self.unlock_password.zeroize();
        self.create_password.zeroize();
        self.create_password_confirm.zeroize();
        self.change_pw_old.zeroize();
        self.change_pw_new.zeroize();
        self.change_pw_confirm.zeroize();
        self.recover_key_input.zeroize();
        self.displayed_recovery_key.zeroize();
    }
}

fn format_bytes_gui(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

fn file_icon(path: &str) -> &'static str {
    let lower = path.to_lowercase();
    if lower.ends_with("/.keep") {
        return "📁";
    }
    if lower.ends_with(".png")
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg")
        || lower.ends_with(".gif")
        || lower.ends_with(".webp")
        || lower.ends_with(".svg")
    {
        "🖼️"
    } else if lower.ends_with(".pdf") {
        "📕"
    } else if lower.ends_with(".zip")
        || lower.ends_with(".tar")
        || lower.ends_with(".gz")
        || lower.ends_with(".7z")
        || lower.ends_with(".rar")
    {
        "📦"
    } else if lower.ends_with(".mp3")
        || lower.ends_with(".wav")
        || lower.ends_with(".flac")
        || lower.ends_with(".mp4")
        || lower.ends_with(".mkv")
    {
        "🎬"
    } else if lower.ends_with(".rs")
        || lower.ends_with(".py")
        || lower.ends_with(".js")
        || lower.ends_with(".json")
        || lower.ends_with(".toml")
        || lower.ends_with(".html")
        || lower.ends_with(".css")
        || lower.ends_with(".md")
    {
        "💻"
    } else {
        "📄"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_load_app_icon_rgba_valid() {
        let icon = load_app_icon_rgba();
        assert!(icon.is_some());
        if let Some((rgba, width, height)) = icon {
            assert_eq!(width, 256);
            assert_eq!(height, 256);
            assert_eq!(rgba.len(), (width * height * 4) as usize);
        }
    }
}
