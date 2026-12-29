use crate::clipboard::{self, ClipboardControl, ClipboardListener};
use crate::config::{AppPaths, Config};
use crate::ocr::RepaintCallback;
use crate::storage::{
    format_relative_time, fuzzy_filter_clips, now_unix_secs, ClipEntry, ClipKind, Storage,
};
use crate::tray::{TrayController, TrayMenuIds};
use anyhow::{Context, Result};
use eframe::egui::{
    self, Align, Color32, ColorImage, CornerRadius, FontId, Frame, Key, Layout, Margin, RichText,
    ScrollArea, Stroke, TextureHandle, TextureOptions, ViewportBuilder, ViewportCommand,
};
use global_hotkey::{GlobalHotKeyEvent, GlobalHotKeyManager, HotKeyState};
use image::imageops::FilterType;
use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tray_icon::menu::MenuEvent;
use tray_icon::TrayIconEvent;

// Minimalist high-contrast dark palette (zero neon colors)
const BG_ROOT: Color32 = Color32::from_rgb(11, 13, 16);
const BG_SURFACE: Color32 = Color32::from_rgb(19, 23, 29);
const BG_SELECTED: Color32 = Color32::from_rgb(28, 36, 48);
const BORDER_SUBTLE: Color32 = Color32::from_rgb(35, 42, 53);
const ACCENT_STEEL: Color32 = Color32::from_rgb(78, 127, 168);
const TEXT_PRIMARY: Color32 = Color32::from_rgb(242, 244, 248);
const TEXT_MUTED: Color32 = Color32::from_rgb(138, 148, 166);
const BADGE_SECRET_BG: Color32 = Color32::from_rgb(42, 34, 24);
const BADGE_SECRET_FG: Color32 = Color32::from_rgb(214, 168, 108);
const BADGE_SECRET_BORDER: Color32 = Color32::from_rgb(108, 82, 48);
const BADGE_PIN_BG: Color32 = Color32::from_rgb(24, 38, 52);
const BADGE_PIN_FG: Color32 = Color32::from_rgb(154, 192, 224);

const IN_MEMORY_LIMIT: usize = 500;
const WINDOW_TITLE: &str = "clipforge";
const WINDOW_WIDTH: f32 = 700.0;
const WINDOW_HEIGHT: f32 = 480.0;

#[derive(Debug)]
enum UiEvent {
    Show(isize),
    Hide,
    TogglePause,
    ClearUnpinned,
    OpenDataFolder,
    Quit,
}

/// Shared synchronization handle bridging native Win32 hotkey/tray callbacks and `eframe`.
struct WakeBridge {
    app_hwnd: AtomicIsize,
    visible: AtomicBool,
    quitting: AtomicBool,
    egui_ctx: Mutex<Option<egui::Context>>,
}

impl WakeBridge {
    fn new(start_open: bool) -> Self {
        Self {
            app_hwnd: AtomicIsize::new(0),
            visible: AtomicBool::new(start_open),
            quitting: AtomicBool::new(false),
            egui_ctx: Mutex::new(None),
        }
    }

    fn request_repaint(&self) {
        if let Ok(guard) = self.egui_ctx.lock() {
            if let Some(ctx) = guard.as_ref() {
                ctx.request_repaint();
            }
        }
    }

    fn toggle_from_system_event(&self, tx: &mpsc::Sender<UiEvent>) {
        if self.visible.load(Ordering::Acquire) {
            let _ = tx.send(UiEvent::Hide);
            self.request_repaint();
        } else {
            // Capture the previously focused window BEFORE showing clipforge.
            let prev_hwnd = clipboard::capture_foreground_window();
            self.visible.store(true, Ordering::Release);
            let _ = tx.send(UiEvent::Show(prev_hwnd));
            // Native ShowWindow wakes winit's Win32 message loop immediately even while hidden.
            clipboard::show_window_native(self.app_hwnd.load(Ordering::Acquire));
            self.request_repaint();
        }
    }

    fn quit_from_system_event(&self, tx: &mpsc::Sender<UiEvent>) {
        self.quitting.store(true, Ordering::Release);
        let _ = tx.send(UiEvent::Quit);
        clipboard::post_close_native(self.app_hwnd.load(Ordering::Acquire));
        self.request_repaint();
    }
}

pub fn run_app(config: Config, paths: AppPaths, start_open: bool) -> Result<()> {
    let hotkey = config.parsed_hotkey()?;
    let hotkey_id = hotkey.id();

    let hotkey_manager =
        GlobalHotKeyManager::new().context("Failed to initialize Windows global hotkey manager")?;
    hotkey_manager
        .register(hotkey)
        .with_context(|| format!("Failed to register global hotkey '{}'", config.hotkey))?;

    let tray = TrayController::new(&config.hotkey)?;
    let tray_ids = tray.ids();

    let control = Arc::new(ClipboardControl::new());
    let revision = Arc::new(AtomicU64::new(1));
    let repaint_cb: RepaintCallback = Arc::new(Mutex::new(None));
    let bridge = Arc::new(WakeBridge::new(start_open));
    let (ui_tx, ui_rx) = mpsc::channel::<UiEvent>();

    // Install event-driven Win32 callbacks for hotkey & tray so idle CPU stays at 0%
    // and waking a hidden window on Windows is instantaneous.
    install_hotkey_handler(hotkey_id, Arc::clone(&bridge), ui_tx.clone());
    install_tray_handlers(
        tray_ids,
        Arc::clone(&bridge),
        ui_tx,
        Arc::clone(&control),
        paths.clone(),
        Arc::clone(&revision),
    );

    let listener = ClipboardListener::spawn(
        config.clone(),
        paths.clone(),
        Arc::clone(&control),
        Arc::clone(&revision),
        Arc::clone(&repaint_cb),
    )?;

    // Periodic secret TTL sweeper (runs every 30s; 0% idle CPU).
    let stop_sweeper = Arc::new(AtomicBool::new(false));
    let sweeper_handle = spawn_ttl_sweeper(
        paths.db_path.clone(),
        config.keep_redacted_after_expire,
        Arc::clone(&revision),
        Arc::clone(&repaint_cb),
        Arc::clone(&stop_sweeper),
    );

    let storage = Storage::open(&paths.db_path)?;

    // Place offscreen during frame 0 when starting hidden so eframe's initial paint never flashes.
    let mut viewport = ViewportBuilder::default()
        .with_title(WINDOW_TITLE)
        .with_inner_size([WINDOW_WIDTH, WINDOW_HEIGHT])
        .with_decorations(false)
        .with_always_on_top()
        .with_resizable(false)
        .with_taskbar(false);
    if !start_open {
        viewport = viewport.with_position([-32000.0, -32000.0]);
    }

    let native_options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    if start_open {
        eprintln!(
            "clipforge running — press {} to toggle palette (tray icon active).",
            config.hotkey
        );
    } else {
        eprintln!(
            "clipforge running in system tray — press {} to open.",
            config.hotkey
        );
    }

    let repaint_cb_setup = Arc::clone(&repaint_cb);
    let bridge_setup = Arc::clone(&bridge);
    let run_res = eframe::run_native(
        WINDOW_TITLE,
        native_options,
        Box::new(move |cc| {
            apply_visuals(&cc.egui_ctx);

            if let Ok(mut slot) = bridge_setup.egui_ctx.lock() {
                *slot = Some(cc.egui_ctx.clone());
            }
            let ctx_for_cb = cc.egui_ctx.clone();
            if let Ok(mut slot) = repaint_cb_setup.lock() {
                *slot = Some(Box::new(move || {
                    ctx_for_cb.request_repaint();
                }));
            }

            let app = ClipforgeApp::new(
                config,
                paths,
                storage,
                control,
                revision,
                bridge_setup,
                ui_rx,
                hotkey_manager,
                tray,
                listener,
                start_open,
            );
            Ok(Box::new(app))
        }),
    );

    // Tear down global callbacks cleanly before exit.
    GlobalHotKeyEvent::set_event_handler::<fn(GlobalHotKeyEvent)>(None);
    MenuEvent::set_event_handler::<fn(MenuEvent)>(None);
    TrayIconEvent::set_event_handler::<fn(TrayIconEvent)>(None);

    stop_sweeper.store(true, Ordering::Release);
    if let Some(handle) = sweeper_handle {
        let _ = handle.join();
    }

    run_res.map_err(|err| anyhow::anyhow!("eframe error: {err}"))
}

fn install_hotkey_handler(hotkey_id: u32, bridge: Arc<WakeBridge>, tx: mpsc::Sender<UiEvent>) {
    GlobalHotKeyEvent::set_event_handler(Some(move |ev: GlobalHotKeyEvent| {
        if ev.id == hotkey_id && ev.state == HotKeyState::Pressed {
            bridge.toggle_from_system_event(&tx);
        }
    }));
}

fn install_tray_handlers(
    ids: TrayMenuIds,
    bridge: Arc<WakeBridge>,
    tx: mpsc::Sender<UiEvent>,
    control: Arc<ClipboardControl>,
    paths: AppPaths,
    revision: Arc<AtomicU64>,
) {
    let bridge_icon = Arc::clone(&bridge);
    let tx_icon = tx.clone();
    TrayIconEvent::set_event_handler(Some(move |ev: TrayIconEvent| {
        if TrayController::is_tray_left_click(&ev) {
            bridge_icon.toggle_from_system_event(&tx_icon);
        }
    }));

    MenuEvent::set_event_handler(Some(move |ev: MenuEvent| {
        if ev.id == ids.open_id {
            bridge.toggle_from_system_event(&tx);
        } else if ev.id == ids.pause_id {
            let next = !control.is_paused();
            control.set_paused(next);
            let _ = tx.send(UiEvent::TogglePause);
            bridge.request_repaint();
        } else if ev.id == ids.clear_id {
            if let Ok(store) = Storage::open(&paths.db_path) {
                let _ = store.clear_unpinned();
                revision.fetch_add(1, Ordering::Release);
            }
            let _ = tx.send(UiEvent::ClearUnpinned);
            bridge.request_repaint();
        } else if ev.id == ids.folder_id {
            let _ = Command::new("explorer").arg(&paths.data_dir).spawn();
            let _ = tx.send(UiEvent::OpenDataFolder);
        } else if ev.id == ids.quit_id {
            bridge.quit_from_system_event(&tx);
        }
    }));
}

fn spawn_ttl_sweeper(
    db_path: std::path::PathBuf,
    keep_redacted: bool,
    revision: Arc<AtomicU64>,
    repaint_cb: RepaintCallback,
    stop_flag: Arc<AtomicBool>,
) -> Option<thread::JoinHandle<()>> {
    thread::Builder::new()
        .name("clipforge-ttl".to_string())
        .spawn(move || {
            let Ok(storage) = Storage::open(&db_path) else {
                return;
            };
            while !stop_flag.load(Ordering::Acquire) {
                for _ in 0..30 {
                    if stop_flag.load(Ordering::Acquire) {
                        return;
                    }
                    thread::sleep(Duration::from_secs(1));
                }
                if let Ok(expired) = storage.expire_stale_secrets(now_unix_secs(), keep_redacted) {
                    if expired > 0 {
                        revision.fetch_add(1, Ordering::Release);
                        if let Ok(guard) = repaint_cb.lock() {
                            if let Some(cb) = guard.as_ref() {
                                cb();
                            }
                        }
                    }
                }
            }
        })
        .ok()
}

fn apply_visuals(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = BG_ROOT;
    visuals.panel_fill = BG_ROOT;
    visuals.extreme_bg_color = BG_SURFACE;
    visuals.faint_bg_color = BG_SURFACE;
    visuals.selection.bg_fill = BG_SELECTED;
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT_STEEL);
    visuals.widgets.noninteractive.bg_fill = BG_SURFACE;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.inactive.bg_fill = BG_SURFACE;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.hovered.bg_fill = BG_SELECTED;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT_STEEL);
    visuals.widgets.active.bg_fill = BG_SELECTED;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT_STEEL);
    visuals.window_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.window_corner_radius = CornerRadius::same(8);
    ctx.set_visuals(visuals);
}

struct ClipforgeApp {
    config: Config,
    _paths: AppPaths,
    storage: Storage,
    control: Arc<ClipboardControl>,
    revision: Arc<AtomicU64>,
    last_loaded_revision: u64,
    bridge: Arc<WakeBridge>,
    ui_rx: mpsc::Receiver<UiEvent>,
    _hotkey_manager: GlobalHotKeyManager,
    tray: TrayController,
    listener: ClipboardListener,

    initialized_hwnd: bool,
    initial_hide_frames: u8,
    visible: bool,
    focus_search_next: bool,
    previous_hwnd: isize,
    last_shown_at: Instant,

    clips: Vec<ClipEntry>,
    filtered_indices: Vec<usize>,
    fallback_clips: Vec<ClipEntry>,
    using_sql_fallback: bool,

    search_query: String,
    last_search_query: String,
    selected_idx: usize,
    scroll_to_selected: bool,

    thumbnails: HashMap<i64, Option<TextureHandle>>,
    status_flash: Option<(String, Instant)>,
}

impl ClipforgeApp {
    #[allow(clippy::too_many_arguments)]
    fn new(
        config: Config,
        paths: AppPaths,
        storage: Storage,
        control: Arc<ClipboardControl>,
        revision: Arc<AtomicU64>,
        bridge: Arc<WakeBridge>,
        ui_rx: mpsc::Receiver<UiEvent>,
        hotkey_manager: GlobalHotKeyManager,
        tray: TrayController,
        listener: ClipboardListener,
        start_open: bool,
    ) -> Self {
        let mut app = Self {
            config,
            _paths: paths,
            storage,
            control,
            revision,
            last_loaded_revision: 0,
            bridge,
            ui_rx,
            _hotkey_manager: hotkey_manager,
            tray,
            listener,
            initialized_hwnd: false,
            initial_hide_frames: if start_open { 0 } else { 2 },
            visible: start_open,
            focus_search_next: start_open,
            previous_hwnd: 0,
            last_shown_at: Instant::now(),
            clips: Vec::new(),
            filtered_indices: Vec::new(),
            fallback_clips: Vec::new(),
            using_sql_fallback: false,
            search_query: String::new(),
            last_search_query: String::new(),
            selected_idx: 0,
            scroll_to_selected: false,
            thumbnails: HashMap::new(),
            status_flash: None,
        };
        app.reload_clips();
        app
    }

    fn ensure_app_hwnd(&mut self) {
        if !self.initialized_hwnd {
            let hwnd = clipboard::find_current_thread_window(WINDOW_TITLE);
            if hwnd != 0 {
                self.bridge.app_hwnd.store(hwnd, Ordering::Release);
                self.initialized_hwnd = true;
            }
        }
    }

    fn reload_clips(&mut self) {
        let _ = self
            .storage
            .expire_stale_secrets(now_unix_secs(), self.config.keep_redacted_after_expire);
        if let Ok(items) = self.storage.list_recent(IN_MEMORY_LIMIT) {
            self.clips = items;
            self.last_loaded_revision = self.revision.load(Ordering::Acquire);
            self.recompute_filter();
        }
    }

    fn recompute_filter(&mut self) {
        self.last_search_query = self.search_query.clone();
        self.filtered_indices = fuzzy_filter_clips(&self.clips, &self.search_query);
        self.using_sql_fallback = false;
        self.fallback_clips.clear();

        if self.filtered_indices.is_empty()
            && !self.search_query.trim().is_empty()
            && self.clips.len() >= IN_MEMORY_LIMIT
        {
            if let Ok(found) = self
                .storage
                .search_fallback_sql(self.search_query.trim(), 100)
            {
                if !found.is_empty() {
                    self.fallback_clips = found;
                    self.using_sql_fallback = true;
                }
            }
        }

        let count = self.visible_clip_count();
        if count == 0 {
            self.selected_idx = 0;
        } else if self.selected_idx >= count {
            self.selected_idx = count - 1;
        }
    }

    fn visible_clip_count(&self) -> usize {
        if self.using_sql_fallback {
            self.fallback_clips.len()
        } else {
            self.filtered_indices.len()
        }
    }

    fn visible_clip(&self, row: usize) -> Option<&ClipEntry> {
        if self.using_sql_fallback {
            self.fallback_clips.get(row)
        } else {
            self.filtered_indices
                .get(row)
                .and_then(|&idx| self.clips.get(idx))
        }
    }

    fn show_palette(&mut self, ctx: &egui::Context, prev_hwnd: isize) {
        self.previous_hwnd = prev_hwnd;
        self.search_query.clear();
        self.selected_idx = 0;
        self.scroll_to_selected = true;
        self.focus_search_next = true;
        self.visible = true;
        self.bridge.visible.store(true, Ordering::Release);
        self.last_shown_at = Instant::now();
        self.reload_clips();

        if let Some(monitor_size) = ctx.input(|i| i.viewport().monitor_size) {
            let x = ((monitor_size.x - WINDOW_WIDTH) * 0.5).max(16.0);
            let y = ((monitor_size.y - WINDOW_HEIGHT) * 0.35).max(24.0);
            ctx.send_viewport_cmd(ViewportCommand::OuterPosition(egui::pos2(x, y)));
        }
        ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(ViewportCommand::Focus);
        clipboard::show_window_native(self.bridge.app_hwnd.load(Ordering::Acquire));
        ctx.request_repaint();
    }

    fn hide_palette(&mut self, ctx: &egui::Context) {
        self.visible = false;
        self.bridge.visible.store(false, Ordering::Release);
        ctx.send_viewport_cmd(ViewportCommand::Visible(false));
        clipboard::hide_window_native(self.bridge.app_hwnd.load(Ordering::Acquire));
        clipboard::trim_working_set();
    }

    fn flash(&mut self, msg: impl Into<String>) {
        self.status_flash = Some((msg.into(), Instant::now()));
    }

    fn paste_selected(&mut self, ctx: &egui::Context, raw: bool) {
        let Some(clip) = self.visible_clip(self.selected_idx).cloned() else {
            return;
        };

        if raw && clip.is_raw_expired() {
            self.flash("Raw secret expired — pasting redacted value instead");
        }

        let write_result = match clip.kind {
            ClipKind::Text => {
                if let Some(text) = clip.text_for_paste(raw) {
                    clipboard::write_text_to_clipboard(text, &self.control)
                } else {
                    Ok(())
                }
            }
            ClipKind::Image => {
                if !raw && clip.has_secrets {
                    if let Some(redacted_ocr) = clip.redacted_text.as_deref() {
                        clipboard::write_text_to_clipboard(redacted_ocr, &self.control)
                    } else if let Some(path) = clip.image_path.as_deref() {
                        clipboard::write_image_to_clipboard(Path::new(path), &self.control)
                    } else {
                        Ok(())
                    }
                } else if let Some(path) = clip.image_path.as_deref() {
                    clipboard::write_image_to_clipboard(Path::new(path), &self.control)
                } else {
                    Ok(())
                }
            }
        };

        if let Err(err) = write_result {
            self.flash(format!("Paste failed: {err}"));
            return;
        }

        let target_hwnd = self.previous_hwnd;
        let delay_ms = self.config.paste_delay_ms;
        self.hide_palette(ctx);
        clipboard::restore_and_paste(target_hwnd, delay_ms);
    }

    fn drain_ui_events(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.ui_rx.try_recv() {
            match ev {
                UiEvent::Show(prev_hwnd) => self.show_palette(ctx, prev_hwnd),
                UiEvent::Hide => self.hide_palette(ctx),
                UiEvent::TogglePause => {
                    let paused = self.tray.is_pause_checked();
                    self.control.set_paused(paused);
                    self.flash(if paused {
                        "Capture paused"
                    } else {
                        "Capture resumed"
                    });
                }
                UiEvent::ClearUnpinned => {
                    self.thumbnails.clear();
                    self.reload_clips();
                    self.flash("Cleared unpinned history");
                }
                UiEvent::OpenDataFolder => {}
                UiEvent::Quit => {
                    self.bridge.quitting.store(true, Ordering::Release);
                    self.listener.stop();
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
            }
        }
    }

    fn handle_keyboard(&mut self, ctx: &egui::Context) {
        let count = self.visible_clip_count();

        let (esc, up, down, enter, shift, ctrl_p, del) = ctx.input(|i| {
            (
                i.key_pressed(Key::Escape),
                i.key_pressed(Key::ArrowUp),
                i.key_pressed(Key::ArrowDown),
                i.key_pressed(Key::Enter),
                i.modifiers.shift,
                i.modifiers.ctrl && i.key_pressed(Key::P),
                i.key_pressed(Key::Delete),
            )
        });

        if esc {
            self.hide_palette(ctx);
            return;
        }
        if up && count > 0 {
            self.selected_idx = self.selected_idx.saturating_sub(1);
            self.scroll_to_selected = true;
        }
        if down && count > 0 {
            self.selected_idx = (self.selected_idx + 1).min(count - 1);
            self.scroll_to_selected = true;
        }
        if enter && count > 0 {
            self.paste_selected(ctx, shift);
            return;
        }
        if ctrl_p && count > 0 {
            if let Some(clip_id) = self.visible_clip(self.selected_idx).map(|c| c.id) {
                if let Ok(pinned) = self.storage.toggle_pin(clip_id) {
                    self.reload_clips();
                    self.flash(if pinned {
                        "Clip pinned"
                    } else {
                        "Clip unpinned"
                    });
                }
            }
        }
        if del && count > 0 && self.search_query.is_empty() {
            if let Some(clip_id) = self.visible_clip(self.selected_idx).map(|c| c.id) {
                if self.storage.delete_clip(clip_id).is_ok() {
                    self.thumbnails.remove(&clip_id);
                    self.reload_clips();
                    self.flash("Clip deleted");
                }
            }
        }
    }

    fn get_or_load_thumbnail(
        &mut self,
        ctx: &egui::Context,
        clip_id: i64,
        image_path: &str,
    ) -> Option<TextureHandle> {
        if let Some(cached) = self.thumbnails.get(&clip_id) {
            return cached.clone();
        }
        if self.thumbnails.len() > 48 {
            self.thumbnails.clear();
        }

        let loaded = image::open(image_path).ok().map(|img| {
            let rgba = img.to_rgba8();
            let (w, h) = rgba.dimensions();
            let max_w = 160u32;
            let max_h = 112u32;
            let resized = if w > max_w || h > max_h {
                let scale = (max_w as f64 / w as f64).min(max_h as f64 / h as f64);
                let nw = ((w as f64 * scale).round() as u32).max(1);
                let nh = ((h as f64 * scale).round() as u32).max(1);
                image::imageops::resize(&rgba, nw, nh, FilterType::Triangle)
            } else {
                rgba
            };
            let size = [resized.width() as usize, resized.height() as usize];
            let color_image = ColorImage::from_rgba_unmultiplied(size, resized.as_raw());
            ctx.load_texture(
                format!("clip_thumb_{clip_id}"),
                color_image,
                TextureOptions::LINEAR,
            )
        });
        self.thumbnails.insert(clip_id, loaded.clone());
        loaded
    }
}

impl eframe::App for ClipforgeApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.ensure_app_hwnd();

        // Wait one frame past eframe's internal `is_first_frame` set_visible(true) call
        // (window starts offscreen at -32000,-32000 so there is zero flash), then hide to tray.
        if self.initial_hide_frames > 0 {
            self.initial_hide_frames -= 1;
            if self.initial_hide_frames == 0 {
                self.hide_palette(ctx);
            } else {
                ctx.request_repaint();
            }
            return;
        }

        // Intercept OS close (e.g. Alt+F4) and hide to tray unless Quit was chosen.
        if ctx.input(|i| i.viewport().close_requested()) {
            if self.bridge.quitting.load(Ordering::Acquire) {
                self.listener.stop();
                return;
            }
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            self.hide_palette(ctx);
        }

        self.drain_ui_events(ctx);
        if self.bridge.quitting.load(Ordering::Acquire) {
            return;
        }

        let current_rev = self.revision.load(Ordering::Acquire);
        if current_rev != self.last_loaded_revision {
            self.reload_clips();
        }

        if !self.visible {
            return;
        }

        // Dismiss cleanly when focus moves away after the initial show grace window.
        let focused = ctx.input(|i| i.viewport().focused).unwrap_or(true);
        if !focused && self.last_shown_at.elapsed() > Duration::from_millis(350) {
            self.hide_palette(ctx);
            return;
        }

        self.handle_keyboard(ctx);
        if !self.visible {
            return;
        }

        if self.search_query != self.last_search_query {
            self.recompute_filter();
        }

        if let Some((_, at)) = &self.status_flash {
            if at.elapsed() > Duration::from_secs(3) {
                self.status_flash = None;
            }
        }

        let mut clicked_paste: Option<(usize, bool)> = None;

        // Top Search Bar
        egui::TopBottomPanel::top("search_panel")
            .frame(
                Frame::new()
                    .fill(BG_ROOT)
                    .inner_margin(Margin::symmetric(14, 10))
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("clipforge")
                            .font(FontId::proportional(13.0))
                            .strong()
                            .color(ACCENT_STEEL),
                    );
                    ui.add_space(6.0);

                    let search_edit = egui::TextEdit::singleline(&mut self.search_query)
                        .hint_text("Search clips, OCR text, apps, or secret types...")
                        .frame(false)
                        .font(FontId::proportional(15.0))
                        .text_color(TEXT_PRIMARY)
                        .desired_width(ui.available_width() - 110.0);

                    let resp = ui.add(search_edit);
                    if self.focus_search_next {
                        resp.request_focus();
                        self.focus_search_next = false;
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let count_label = if self.control.is_paused() {
                            "PAUSED".to_string()
                        } else {
                            format!("{} items", self.visible_clip_count())
                        };
                        let color = if self.control.is_paused() {
                            BADGE_SECRET_FG
                        } else {
                            TEXT_MUTED
                        };
                        ui.label(
                            RichText::new(count_label)
                                .font(FontId::monospace(11.5))
                                .color(color),
                        );
                    });
                });
            });

        // Bottom Keybinding & Selected Preview Bar
        let selected_snapshot = self.visible_clip(self.selected_idx).cloned();
        let selected_thumb = selected_snapshot.as_ref().and_then(|clip| {
            if clip.kind == ClipKind::Image {
                clip.image_path
                    .as_deref()
                    .and_then(|p| self.get_or_load_thumbnail(ctx, clip.id, p))
            } else {
                None
            }
        });

        egui::TopBottomPanel::bottom("footer_panel")
            .frame(
                Frame::new()
                    .fill(BG_SURFACE)
                    .inner_margin(Margin::symmetric(14, 8))
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE)),
            )
            .show(ctx, |ui| {
                if let Some(clip) = &selected_snapshot {
                    ui.horizontal(|ui| {
                        if let Some(tex) = &selected_thumb {
                            let sz = tex.size_vec2();
                            let scale = (92.0 / sz.x).min(56.0 / sz.y).min(1.0);
                            ui.image((tex.id(), sz * scale));
                            ui.add_space(8.0);
                        }
                        ui.vertical(|ui| {
                            let preview = truncate_multiline(&clip.display_text(), 220, 2);
                            ui.label(
                                RichText::new(preview)
                                    .font(FontId::monospace(11.5))
                                    .color(TEXT_PRIMARY),
                            );
                            if clip.has_secrets && clip.is_raw_expired() {
                                ui.label(
                                    RichText::new(
                                        "Raw secret value expired (TTL) — redacted copy retained.",
                                    )
                                    .font(FontId::proportional(11.0))
                                    .color(BADGE_SECRET_FG),
                                );
                            } else if let Some(ttl_msg) = clip.ttl_remaining_label() {
                                ui.label(
                                    RichText::new(format!(
                                        "{ttl_msg} — Enter pastes redacted, Shift+Enter pastes raw."
                                    ))
                                    .font(FontId::proportional(11.0))
                                    .color(TEXT_MUTED),
                                );
                            }
                        });
                    });
                    ui.add_space(6.0);
                    ui.separator();
                    ui.add_space(4.0);
                }

                ui.horizontal(|ui| {
                    let enter_hint = match &selected_snapshot {
                        Some(c) if c.has_secrets => "Enter: Paste Redacted",
                        _ => "Enter: Paste",
                    };
                    let raw_hint = match &selected_snapshot {
                        Some(c) if c.is_raw_expired() => "Shift+Enter: Raw Expired",
                        Some(c) if c.has_secrets => "Shift+Enter: Paste Raw",
                        Some(c) if c.kind == ClipKind::Image => "Shift+Enter: Raw Image",
                        _ => "Shift+Enter: Raw",
                    };
                    let hints =
                        format!("Up/Down   {enter_hint}   {raw_hint}   Ctrl+P: Pin   Esc: Close");
                    ui.label(
                        RichText::new(hints)
                            .font(FontId::monospace(11.0))
                            .color(TEXT_MUTED),
                    );

                    if let Some((msg, _)) = &self.status_flash {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(
                                RichText::new(msg)
                                    .font(FontId::proportional(11.5))
                                    .color(ACCENT_STEEL),
                            );
                        });
                    }
                });
            });

        // Main Scrollable Clip List
        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(BG_ROOT)
                    .inner_margin(Margin::symmetric(10, 8)),
            )
            .show(ctx, |ui| {
                let count = self.visible_clip_count();
                if count == 0 {
                    ui.centered_and_justified(|ui| {
                        let msg = if self.search_query.is_empty() {
                            "No clipboard history yet. Copy text or a screenshot to begin."
                        } else {
                            "No matching clips found."
                        };
                        ui.label(
                            RichText::new(msg)
                                .font(FontId::proportional(13.5))
                                .color(TEXT_MUTED),
                        );
                    });
                    return;
                }

                let rows: Vec<ClipEntry> = (0..count)
                    .filter_map(|i| self.visible_clip(i).cloned())
                    .collect();

                ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 5.0;

                        for (row_idx, clip) in rows.iter().enumerate() {
                            let is_selected = row_idx == self.selected_idx;
                            let fill = if is_selected { BG_SELECTED } else { BG_SURFACE };
                            let stroke = if is_selected {
                                Stroke::new(1.0_f32, ACCENT_STEEL)
                            } else {
                                Stroke::new(1.0_f32, BORDER_SUBTLE)
                            };

                            let thumb = if clip.kind == ClipKind::Image {
                                clip.image_path
                                    .as_deref()
                                    .and_then(|p| self.get_or_load_thumbnail(ctx, clip.id, p))
                            } else {
                                None
                            };

                            let frame_resp = Frame::new()
                                .fill(fill)
                                .stroke(stroke)
                                .corner_radius(CornerRadius::same(6))
                                .inner_margin(Margin::symmetric(10, 7))
                                .show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        if let Some(tex) = &thumb {
                                            let sz = tex.size_vec2();
                                            let scale = (44.0 / sz.x).min(36.0 / sz.y).min(1.0);
                                            ui.image((tex.id(), sz * scale));
                                            ui.add_space(6.0);
                                        }

                                        ui.vertical(|ui| {
                                            let line =
                                                single_line_preview(&clip.display_text(), 96);
                                            ui.label(
                                                RichText::new(line)
                                                    .font(FontId::monospace(13.0))
                                                    .color(TEXT_PRIMARY),
                                            );
                                            ui.add_space(3.0);
                                            ui.horizontal(|ui| {
                                                draw_pill(
                                                    ui,
                                                    &clip.source_app,
                                                    BG_ROOT,
                                                    TEXT_MUTED,
                                                    BORDER_SUBTLE,
                                                );

                                                if clip.kind == ClipKind::Image {
                                                    draw_pill(
                                                        ui,
                                                        "IMG+OCR",
                                                        BG_ROOT,
                                                        ACCENT_STEEL,
                                                        BORDER_SUBTLE,
                                                    );
                                                }

                                                if clip.pinned {
                                                    draw_pill(
                                                        ui,
                                                        "PINNED",
                                                        BADGE_PIN_BG,
                                                        BADGE_PIN_FG,
                                                        ACCENT_STEEL,
                                                    );
                                                }

                                                if let Some(badge) = clip.secret_badge() {
                                                    draw_pill(
                                                        ui,
                                                        &badge,
                                                        BADGE_SECRET_BG,
                                                        BADGE_SECRET_FG,
                                                        BADGE_SECRET_BORDER,
                                                    );
                                                }

                                                ui.with_layout(
                                                    Layout::right_to_left(Align::Center),
                                                    |ui| {
                                                        ui.label(
                                                            RichText::new(format_relative_time(
                                                                clip.created_at,
                                                            ))
                                                            .font(FontId::monospace(11.0))
                                                            .color(TEXT_MUTED),
                                                        );
                                                    },
                                                );
                                            });
                                        });
                                    });
                                });

                            let interact = ui.interact(
                                frame_resp.response.rect,
                                ui.id().with(("clip_row", clip.id)),
                                egui::Sense::click(),
                            );
                            if interact.clicked() {
                                let shift_held = ctx.input(|i| i.modifiers.shift);
                                self.selected_idx = row_idx;
                                clicked_paste = Some((row_idx, shift_held));
                            } else if interact.hovered() {
                                self.selected_idx = row_idx;
                            }

                            if is_selected && self.scroll_to_selected {
                                frame_resp.response.scroll_to_me(Some(Align::Center));
                                self.scroll_to_selected = false;
                            }
                        }
                    });
            });

        if let Some((idx, raw)) = clicked_paste {
            self.selected_idx = idx;
            self.paste_selected(ctx, raw);
        }
    }
}

fn draw_pill(ui: &mut egui::Ui, text: &str, fill: Color32, fg: Color32, border: Color32) {
    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(5, 1))
        .show(ui, |ui| {
            ui.label(RichText::new(text).font(FontId::monospace(10.5)).color(fg));
        });
}

fn single_line_preview(s: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(max_chars.min(s.len()) + 3);
    let mut count = 0usize;
    let mut prev_space = false;

    for ch in s.chars() {
        let mapped = if ch.is_whitespace() { ' ' } else { ch };
        if mapped == ' ' {
            if prev_space || count == 0 {
                continue;
            }
            prev_space = true;
        } else {
            prev_space = false;
        }
        if count >= max_chars {
            out.push_str("...");
            break;
        }
        out.push(mapped);
        count += 1;
    }
    if out.is_empty() {
        "(empty)".to_string()
    } else {
        out
    }
}

fn truncate_multiline(s: &str, max_chars: usize, max_lines: usize) -> String {
    let mut out = String::new();
    let mut total = 0usize;
    for (idx, line) in s.lines().take(max_lines).enumerate() {
        if idx > 0 {
            out.push('\n');
            total += 1;
        }
        for ch in line.chars() {
            if total >= max_chars {
                out.push_str("...");
                return out;
            }
            out.push(ch);
            total += 1;
        }
    }
    if s.lines().count() > max_lines && !out.ends_with("...") {
        out.push_str(" ...");
    }
    out
}
