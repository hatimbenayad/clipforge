use anyhow::{Context, Result};
use tray_icon::menu::{CheckMenuItem, Menu, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

#[derive(Debug, Clone)]
pub struct TrayMenuIds {
    pub open_id: MenuId,
    pub pause_id: MenuId,
    pub clear_id: MenuId,
    pub folder_id: MenuId,
    pub quit_id: MenuId,
}

/// Manages the native Windows system tray icon and context menu.
pub struct TrayController {
    _tray: TrayIcon,
    pause_item: CheckMenuItem,
    ids: TrayMenuIds,
}

impl TrayController {
    pub fn new(hotkey_label: &str) -> Result<Self> {
        let menu = Menu::new();
        let open_item = MenuItem::new(format!("Open clipforge ({hotkey_label})"), true, None);
        let pause_item = CheckMenuItem::new("Pause Capture", true, false, None);
        let clear_item = MenuItem::new("Clear Unpinned History", true, None);
        let folder_item = MenuItem::new("Open Data Folder", true, None);
        let quit_item = MenuItem::new("Quit clipforge", true, None);

        let ids = TrayMenuIds {
            open_id: open_item.id().clone(),
            pause_id: pause_item.id().clone(),
            clear_id: clear_item.id().clone(),
            folder_id: folder_item.id().clone(),
            quit_id: quit_item.id().clone(),
        };

        menu.append(&open_item)?;
        menu.append(&pause_item)?;
        menu.append(&PredefinedMenuItem::separator())?;
        menu.append(&clear_item)?;
        menu.append(&folder_item)?;
        menu.append(&PredefinedMenuItem::separator())?;
        menu.append(&quit_item)?;

        let icon = build_tray_icon()?;
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip(format!("clipforge — {hotkey_label} to open"))
            .with_icon(icon)
            .build()
            .context("Failed to create Windows system tray icon")?;

        Ok(Self {
            _tray: tray,
            pause_item,
            ids,
        })
    }

    pub fn ids(&self) -> TrayMenuIds {
        self.ids.clone()
    }

    pub fn is_pause_checked(&self) -> bool {
        self.pause_item.is_checked()
    }

    pub fn is_tray_left_click(ev: &TrayIconEvent) -> bool {
        matches!(
            ev,
            TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            }
        )
    }
}

/// Generates a crisp 32x32 minimalist monochrome + steel-blue clipboard icon in memory.
fn build_tray_icon() -> Result<Icon> {
    const SIZE: usize = 32;
    let mut rgba = vec![0u8; SIZE * SIZE * 4];

    let set_px = |buf: &mut [u8], x: usize, y: usize, color: [u8; 4]| {
        if x < SIZE && y < SIZE {
            let idx = (y * SIZE + x) * 4;
            buf[idx..idx + 4].copy_from_slice(&color);
        }
    };

    let bg = [15, 19, 25, 255];
    let border = [78, 127, 168, 255];
    let fg = [242, 244, 248, 255];
    let accent = [138, 148, 166, 255];

    // Rounded background square
    for y in 2..30 {
        for x in 2..30 {
            let corner = (x <= 3 || x >= 28) && (y <= 3 || y >= 28);
            if corner {
                continue;
            }
            let is_edge = x == 2 || x == 29 || y == 2 || y == 29;
            set_px(&mut rgba, x, y, if is_edge { border } else { bg });
        }
    }

    // Clipboard clip tab at top
    for y in 6..10 {
        for x in 11..21 {
            set_px(&mut rgba, x, y, border);
        }
    }

    // Clipboard document outline
    for y in 9..26 {
        for x in 8..24 {
            let is_frame = x == 8 || x == 23 || y == 9 || y == 25;
            if is_frame {
                set_px(&mut rgba, x, y, fg);
            }
        }
    }

    // Three minimalist text/redaction bars inside clipboard
    for x in 11..21 {
        set_px(&mut rgba, x, 13, fg);
        set_px(&mut rgba, x, 14, fg);
    }
    for x in 11..19 {
        set_px(&mut rgba, x, 17, accent);
        set_px(&mut rgba, x, 18, accent);
    }
    for x in 11..20 {
        set_px(&mut rgba, x, 21, border);
        set_px(&mut rgba, x, 22, border);
    }

    Icon::from_rgba(rgba, SIZE as u32, SIZE as u32).context("Failed to build tray RGBA icon")
}
