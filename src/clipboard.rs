use crate::config::{AppPaths, Config};
use crate::ocr::{OcrJob, OcrWorker, RepaintCallback};
use crate::redactor;
use crate::storage::{sha256_hex, Storage};
use anyhow::{anyhow, Context, Result};
use image::{ImageFormat, RgbaImage};
use std::ffi::c_void;
use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;
use windows::core::{w, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GlobalFree, BOOL, HGLOBAL, HINSTANCE, HWND, LPARAM, LRESULT, WPARAM,
};
use windows::Win32::Graphics::Gdi::{BITMAPINFOHEADER, BI_BITFIELDS, BI_RGB};
use windows::Win32::System::DataExchange::{
    AddClipboardFormatListener, CloseClipboard, EmptyClipboard, GetClipboardData,
    GetClipboardSequenceNumber, IsClipboardFormatAvailable, OpenClipboard,
    RegisterClipboardFormatW, RemoveClipboardFormatListener, SetClipboardData,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Memory::{
    GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThreadId, OpenProcess, QueryFullProcessImageNameW,
    SetProcessWorkingSetSize, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYBD_EVENT_FLAGS,
    KEYEVENTF_KEYUP, VIRTUAL_KEY, VK_CONTROL, VK_LSHIFT, VK_RSHIFT, VK_SHIFT, VK_V,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, EnumThreadWindows,
    GetForegroundWindow, GetMessageW, GetWindowLongPtrW, GetWindowTextW, GetWindowThreadProcessId,
    PostMessageW, PostQuitMessage, RegisterClassW, SetForegroundWindow, SetWindowLongPtrW,
    ShowWindow, TranslateMessage, GWLP_USERDATA, HWND_MESSAGE, MSG, SW_HIDE, SW_SHOW,
    WM_CLIPBOARDUPDATE, WM_CLOSE, WM_DESTROY, WNDCLASSW,
};

const CF_DIB_FMT: u32 = 8;
const CF_UNICODETEXT_FMT: u32 = 13;
const CF_DIBV5_FMT: u32 = 17;

/// Shared synchronization flags for pausing capture and suppressing self-paste loops.
pub struct ClipboardControl {
    paused: AtomicBool,
    suppress_next: AtomicBool,
    last_self_seq: AtomicU32,
}

impl ClipboardControl {
    pub fn new() -> Self {
        Self {
            paused: AtomicBool::new(false),
            suppress_next: AtomicBool::new(false),
            last_self_seq: AtomicU32::new(0),
        }
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Acquire)
    }

    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Release);
    }

    pub fn arm_self_write(&self) {
        self.suppress_next.store(true, Ordering::SeqCst);
    }

    pub fn record_self_sequence(&self, seq: u32) {
        self.last_self_seq.store(seq, Ordering::SeqCst);
    }

    fn should_suppress_event(&self, current_seq: u32) -> bool {
        if self.suppress_next.swap(false, Ordering::SeqCst) {
            return true;
        }
        let self_seq = self.last_self_seq.load(Ordering::SeqCst);
        self_seq != 0 && self_seq == current_seq
    }
}

/// Handle to the background Win32 `HWND_MESSAGE` clipboard listener thread.
pub struct ClipboardListener {
    hwnd: Arc<AtomicIsize>,
    handle: Option<JoinHandle<()>>,
}

struct ListenerState {
    config: Config,
    paths: AppPaths,
    storage: Storage,
    control: Arc<ClipboardControl>,
    ocr_worker: Option<OcrWorker>,
    revision: Arc<AtomicU64>,
    repaint_cb: RepaintCallback,
    fmt_exclude_monitor: u32,
    fmt_can_include_history: u32,
    fmt_viewer_ignore: u32,
}

impl ClipboardListener {
    pub fn spawn(
        config: Config,
        paths: AppPaths,
        control: Arc<ClipboardControl>,
        revision: Arc<AtomicU64>,
        repaint_cb: RepaintCallback,
    ) -> Result<Self> {
        let hwnd_slot = Arc::new(AtomicIsize::new(0));
        let hwnd_slot_bg = Arc::clone(&hwnd_slot);

        let handle = thread::Builder::new()
            .name("clipforge-clipboard".to_string())
            .spawn(move || {
                if let Err(err) =
                    run_message_loop(config, paths, control, revision, repaint_cb, hwnd_slot_bg)
                {
                    eprintln!("[clipforge::clipboard] Listener terminated with error: {err:#}");
                }
            })
            .context("Failed to spawn clipboard listener thread")?;

        Ok(Self {
            hwnd: hwnd_slot,
            handle: Some(handle),
        })
    }

    pub fn stop(&mut self) {
        let raw = self.hwnd.load(Ordering::Acquire);
        if raw != 0 {
            unsafe {
                let _ = PostMessageW(HWND(raw as *mut c_void), WM_CLOSE, WPARAM(0), LPARAM(0));
            }
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ClipboardListener {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run_message_loop(
    config: Config,
    paths: AppPaths,
    control: Arc<ClipboardControl>,
    revision: Arc<AtomicU64>,
    repaint_cb: RepaintCallback,
    hwnd_slot: Arc<AtomicIsize>,
) -> Result<()> {
    let storage = Storage::open(&paths.db_path)?;
    let ocr_worker = if config.enable_ocr {
        Some(OcrWorker::spawn(
            paths.db_path.clone(),
            config.secret_ttl_minutes,
            Arc::clone(&revision),
            Arc::clone(&repaint_cb),
        ))
    } else {
        None
    };

    let fmt_exclude_monitor =
        unsafe { RegisterClipboardFormatW(w!("ExcludeClipboardContentFromMonitorProcessing")) };
    let fmt_can_include_history =
        unsafe { RegisterClipboardFormatW(w!("CanIncludeInClipboardHistory")) };
    let fmt_viewer_ignore = unsafe { RegisterClipboardFormatW(w!("Clipboard Viewer Ignore")) };

    let state = Box::new(ListenerState {
        config,
        paths,
        storage,
        control,
        ocr_worker,
        revision,
        repaint_cb,
        fmt_exclude_monitor,
        fmt_can_include_history,
        fmt_viewer_ignore,
    });
    let state_ptr = Box::into_raw(state);

    unsafe {
        let hinstance: HINSTANCE = GetModuleHandleW(PCWSTR::null())
            .context("GetModuleHandleW failed")?
            .into();
        let class_name = w!("ClipforgeClipboardMessageWindow");

        let wc = WNDCLASSW {
            lpfnWndProc: Some(clipboard_wnd_proc),
            hInstance: hinstance,
            lpszClassName: class_name,
            ..Default::default()
        };
        // Ignore already-registered error if restarted in-process.
        let _ = RegisterClassW(&wc);

        let hwnd = CreateWindowExW(
            Default::default(),
            class_name,
            w!("clipforge-listener"),
            Default::default(),
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            None,
            hinstance,
            None,
        )
        .context("CreateWindowExW(HWND_MESSAGE) failed")?;

        SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);
        hwnd_slot.store(hwnd.0 as isize, Ordering::Release);

        if let Err(err) = AddClipboardFormatListener(hwnd) {
            let _ = DestroyWindow(hwnd);
            drop(Box::from_raw(state_ptr));
            return Err(anyhow!("AddClipboardFormatListener failed: {err}"));
        }

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, HWND::default(), 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        let _ = RemoveClipboardFormatListener(hwnd);
        hwnd_slot.store(0, Ordering::Release);
        drop(Box::from_raw(state_ptr));
    }

    Ok(())
}

unsafe extern "system" fn clipboard_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CLIPBOARDUPDATE => {
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut ListenerState;
            if !ptr.is_null() {
                let state = &mut *ptr;
                handle_clipboard_update(hwnd, state);
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            let _ = DestroyWindow(hwnd);
            LRESULT(0)
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

fn handle_clipboard_update(hwnd: HWND, state: &mut ListenerState) {
    let seq = unsafe { GetClipboardSequenceNumber() };
    if state.control.should_suppress_event(seq) {
        return;
    }
    if state.control.is_paused() {
        return;
    }

    // 1. Foreground process privacy check.
    let source_app = foreground_process_name().unwrap_or_else(|| "unknown".to_string());
    if state.config.is_app_ignored(&source_app) {
        return;
    }

    // 2. Fast check for Windows exclusion formats prior to reading payloads.
    unsafe {
        if state.fmt_exclude_monitor != 0
            && IsClipboardFormatAvailable(state.fmt_exclude_monitor).is_ok()
        {
            return;
        }
        if state.fmt_viewer_ignore != 0
            && IsClipboardFormatAvailable(state.fmt_viewer_ignore).is_ok()
        {
            return;
        }
    }

    // 3. Open clipboard with bounded retry (other apps may hold it briefly).
    let Some(_guard) = ClipboardGuard::open(hwnd) else {
        return;
    };

    // Check CanIncludeInClipboardHistory DWORD == 0.
    if state.fmt_can_include_history != 0
        && is_history_format_blocked(state.fmt_can_include_history)
    {
        return;
    }

    // 4. Prefer plain UTF-16 text if available; otherwise capture DIB/DIBV5 screenshot.
    if unsafe { IsClipboardFormatAvailable(CF_UNICODETEXT_FMT).is_ok() } {
        if let Some(text) = read_unicode_text_locked() {
            if !text.trim().is_empty() {
                let red = redactor::redact(&text);
                match state.storage.insert_text_clip(
                    &text,
                    &source_app,
                    &red,
                    state.config.secret_ttl_minutes,
                    state.config.max_history_items,
                ) {
                    Ok(Some(_id)) => notify_ui(&state.revision, &state.repaint_cb),
                    Ok(None) => {} // consecutive duplicate
                    Err(err) => {
                        eprintln!("[clipforge::clipboard] Failed to save text clip: {err:#}")
                    }
                }
            }
        }
        return;
    }

    let dib_fmt = unsafe {
        if IsClipboardFormatAvailable(CF_DIBV5_FMT).is_ok() {
            Some(CF_DIBV5_FMT)
        } else if IsClipboardFormatAvailable(CF_DIB_FMT).is_ok() {
            Some(CF_DIB_FMT)
        } else {
            None
        }
    };

    if let Some(fmt) = dib_fmt {
        if let Some(dib_bytes) = read_raw_format_locked(fmt) {
            if let Ok(rgba) = decode_dib_to_rgba(&dib_bytes) {
                if let Err(err) = save_captured_image(state, &rgba, &source_app) {
                    eprintln!("[clipforge::clipboard] Failed to save image clip: {err:#}");
                }
            }
        }
    }
}

fn save_captured_image(
    state: &mut ListenerState,
    rgba: &RgbaImage,
    source_app: &str,
) -> Result<()> {
    let mut png_bytes = Vec::new();
    rgba.write_to(&mut Cursor::new(&mut png_bytes), ImageFormat::Png)
        .context("Failed to encode captured screenshot as PNG")?;

    let hash = sha256_hex(&png_bytes);
    let img_path = state.paths.images_dir.join(format!("{}.png", &hash[..24]));
    if !img_path.exists() {
        fs::create_dir_all(&state.paths.images_dir)?;
        fs::write(&img_path, &png_bytes)
            .with_context(|| format!("Failed to write screenshot to {}", img_path.display()))?;
    }

    if let Some(clip_id) = state.storage.insert_image_clip(
        &hash,
        &img_path,
        source_app,
        state.config.max_history_items,
    )? {
        notify_ui(&state.revision, &state.repaint_cb);
        if let Some(worker) = &state.ocr_worker {
            worker.enqueue(OcrJob {
                clip_id,
                image_path: img_path,
            });
        }
    }
    Ok(())
}

fn notify_ui(revision: &AtomicU64, repaint_cb: &RepaintCallback) {
    revision.fetch_add(1, Ordering::Release);
    if let Ok(guard) = repaint_cb.lock() {
        if let Some(cb) = guard.as_ref() {
            cb();
        }
    }
}

struct ClipboardGuard;

impl ClipboardGuard {
    fn open(owner: HWND) -> Option<Self> {
        for _ in 0..6 {
            if unsafe { OpenClipboard(owner).is_ok() } {
                return Some(Self);
            }
            thread::sleep(Duration::from_millis(12));
        }
        None
    }
}

impl Drop for ClipboardGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseClipboard();
        }
    }
}

fn is_history_format_blocked(fmt: u32) -> bool {
    unsafe {
        if IsClipboardFormatAvailable(fmt).is_err() {
            return false;
        }
        let Ok(handle) = GetClipboardData(fmt) else {
            return false;
        };
        let hglobal = HGLOBAL(handle.0);
        let size = GlobalSize(hglobal);
        if size < 4 {
            return false;
        }
        let ptr = GlobalLock(hglobal) as *const u32;
        if ptr.is_null() {
            return false;
        }
        let val = *ptr;
        let _ = GlobalUnlock(hglobal);
        val == 0
    }
}

fn read_unicode_text_locked() -> Option<String> {
    unsafe {
        let handle = GetClipboardData(CF_UNICODETEXT_FMT).ok()?;
        let hglobal = HGLOBAL(handle.0);
        let byte_size = GlobalSize(hglobal);
        if byte_size < 2 {
            return None;
        }
        let ptr = GlobalLock(hglobal) as *const u16;
        if ptr.is_null() {
            return None;
        }
        let max_u16 = byte_size / 2;
        let slice = std::slice::from_raw_parts(ptr, max_u16);
        let len = slice.iter().position(|&c| c == 0).unwrap_or(max_u16);
        let text = String::from_utf16_lossy(&slice[..len]);
        let _ = GlobalUnlock(hglobal);
        Some(text)
    }
}

fn read_raw_format_locked(fmt: u32) -> Option<Vec<u8>> {
    unsafe {
        let handle = GetClipboardData(fmt).ok()?;
        let hglobal = HGLOBAL(handle.0);
        let byte_size = GlobalSize(hglobal);
        if byte_size == 0 || byte_size > 64 * 1024 * 1024 {
            return None;
        }
        let ptr = GlobalLock(hglobal) as *const u8;
        if ptr.is_null() {
            return None;
        }
        let bytes = std::slice::from_raw_parts(ptr, byte_size).to_vec();
        let _ = GlobalUnlock(hglobal);
        Some(bytes)
    }
}

/// Returns the lowercase executable filename (e.g. `code.exe`) of the active foreground window.
pub fn foreground_process_name() -> Option<String> {
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.0.is_null() {
            return None;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if pid == 0 {
            return None;
        }
        let proc_handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(
            proc_handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
        .is_ok();
        let _ = CloseHandle(proc_handle);
        if !ok || len == 0 {
            return None;
        }
        let full_path = String::from_utf16_lossy(&buf[..len as usize]);
        let name = Path::new(&full_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&full_path)
            .to_string();
        Some(name)
    }
}

/// Captures the currently focused foreground window HWND prior to popping open `clipforge`.
pub fn capture_foreground_window() -> isize {
    unsafe { GetForegroundWindow().0 as isize }
}

/// Finds a window owned by the current thread matching `expected_title`.
pub fn find_current_thread_window(expected_title: &str) -> isize {
    struct SearchCtx<'a> {
        title: &'a str,
        found: isize,
    }

    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let ctx = &mut *(lparam.0 as *mut SearchCtx<'_>);
        let mut buf = [0u16; 128];
        let len = GetWindowTextW(hwnd, &mut buf);
        if len > 0 {
            let text = String::from_utf16_lossy(&buf[..len as usize]);
            if text == ctx.title {
                ctx.found = hwnd.0 as isize;
                return BOOL(0); // stop enumeration
            }
        }
        BOOL(1)
    }

    let mut ctx = SearchCtx {
        title: expected_title,
        found: 0,
    };
    unsafe {
        let tid = GetCurrentThreadId();
        let _ = EnumThreadWindows(
            tid,
            Some(enum_proc),
            LPARAM((&mut ctx as *mut SearchCtx<'_>) as isize),
        );
    }
    ctx.found
}

/// Immediately shows and focuses a native Win32 HWND (waking `winit` even while hidden).
pub fn show_window_native(raw_hwnd: isize) {
    if raw_hwnd != 0 {
        unsafe {
            let hwnd = HWND(raw_hwnd as *mut c_void);
            let _ = ShowWindow(hwnd, SW_SHOW);
            let _ = SetForegroundWindow(hwnd);
        }
    }
}

/// Immediately hides a native Win32 HWND without destroying it.
pub fn hide_window_native(raw_hwnd: isize) {
    if raw_hwnd != 0 {
        unsafe {
            let _ = ShowWindow(HWND(raw_hwnd as *mut c_void), SW_HIDE);
        }
    }
}

/// Posts `WM_CLOSE` to a native Win32 HWND so a hidden window exits cleanly.
pub fn post_close_native(raw_hwnd: isize) {
    if raw_hwnd != 0 {
        unsafe {
            let _ = PostMessageW(
                HWND(raw_hwnd as *mut c_void),
                WM_CLOSE,
                WPARAM(0),
                LPARAM(0),
            );
        }
    }
}

/// Hints Windows to trim unused resident working-set pages while minimized to the system tray.
pub fn trim_working_set() {
    unsafe {
        let _ = SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX);
    }
}

/// Writes UTF-8 text to the Windows clipboard without re-triggering a duplicate history entry.
pub fn write_text_to_clipboard(text: &str, control: &ClipboardControl) -> Result<()> {
    let utf16: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let byte_len = utf16.len() * std::mem::size_of::<u16>();

    control.arm_self_write();

    let _guard = ClipboardGuard::open(HWND::default())
        .ok_or_else(|| anyhow!("Failed to open Windows clipboard for writing"))?;

    unsafe {
        EmptyClipboard().context("EmptyClipboard failed")?;
        let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len).context("GlobalAlloc failed")?;
        let dst = GlobalLock(hmem) as *mut u16;
        if dst.is_null() {
            let _ = GlobalFree(hmem);
            return Err(anyhow!("GlobalLock returned null"));
        }
        ptr::copy_nonoverlapping(utf16.as_ptr(), dst, utf16.len());
        let _ = GlobalUnlock(hmem);

        if let Err(err) = SetClipboardData(
            CF_UNICODETEXT_FMT,
            windows::Win32::Foundation::HANDLE(hmem.0),
        ) {
            let _ = GlobalFree(hmem);
            return Err(anyhow!("SetClipboardData(CF_UNICODETEXT) failed: {err}"));
        }
        let seq = GetClipboardSequenceNumber();
        control.record_self_sequence(seq);
    }

    Ok(())
}

/// Writes a PNG file back onto the Windows clipboard as a 32-bit `CF_DIB` without loop capture.
pub fn write_image_to_clipboard(image_path: &Path, control: &ClipboardControl) -> Result<()> {
    let rgba = image::open(image_path)
        .with_context(|| format!("Failed to open image {}", image_path.display()))?
        .to_rgba8();
    let dib = encode_rgba_to_dib(&rgba);

    control.arm_self_write();

    let _guard = ClipboardGuard::open(HWND::default())
        .ok_or_else(|| anyhow!("Failed to open Windows clipboard for image write"))?;

    unsafe {
        EmptyClipboard().context("EmptyClipboard failed")?;
        let hmem = GlobalAlloc(GMEM_MOVEABLE, dib.len()).context("GlobalAlloc failed")?;
        let dst = GlobalLock(hmem) as *mut u8;
        if dst.is_null() {
            let _ = GlobalFree(hmem);
            return Err(anyhow!("GlobalLock returned null"));
        }
        ptr::copy_nonoverlapping(dib.as_ptr(), dst, dib.len());
        let _ = GlobalUnlock(hmem);

        if let Err(err) = SetClipboardData(CF_DIB_FMT, windows::Win32::Foundation::HANDLE(hmem.0)) {
            let _ = GlobalFree(hmem);
            return Err(anyhow!("SetClipboardData(CF_DIB) failed: {err}"));
        }
        let seq = GetClipboardSequenceNumber();
        control.record_self_sequence(seq);
    }

    Ok(())
}

/// Restores the previously active window and synthesizes `Ctrl+V` via Win32 `SendInput`.
pub fn restore_and_paste(target_hwnd: isize, delay_ms: u64) {
    thread::spawn(move || {
        unsafe {
            if target_hwnd != 0 {
                let _ = SetForegroundWindow(HWND(target_hwnd as *mut c_void));
            }
        }
        thread::sleep(Duration::from_millis(delay_ms.max(25)));

        let mut inputs: Vec<INPUT> = Vec::with_capacity(6);
        // Ensure Shift isn't stuck down from Shift+Enter (otherwise target gets Ctrl+Shift+V).
        unsafe {
            if (GetAsyncKeyState(VK_SHIFT.0 as i32) as u16 & 0x8000) != 0 {
                inputs.push(key_input(VK_LSHIFT, KEYEVENTF_KEYUP));
                inputs.push(key_input(VK_RSHIFT, KEYEVENTF_KEYUP));
            }
        }
        inputs.push(key_input(VK_CONTROL, KEYBD_EVENT_FLAGS(0)));
        inputs.push(key_input(VK_V, KEYBD_EVENT_FLAGS(0)));
        inputs.push(key_input(VK_V, KEYEVENTF_KEYUP));
        inputs.push(key_input(VK_CONTROL, KEYEVENTF_KEYUP));

        unsafe {
            SendInput(&inputs, std::mem::size_of::<INPUT>() as i32);
        }
    });
}

fn key_input(vk: VIRTUAL_KEY, flags: KEYBD_EVENT_FLAGS) -> INPUT {
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: 0,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

/// Decodes Windows `CF_DIB` / `CF_DIBV5` bytes (24-bit or 32-bit BI_RGB / BI_BITFIELDS) to RGBA8.
pub fn decode_dib_to_rgba(dib: &[u8]) -> Result<RgbaImage> {
    if dib.len() < 40 {
        return Err(anyhow!("DIB buffer too small ({} bytes)", dib.len()));
    }
    let header_size = u32::from_le_bytes(dib[0..4].try_into().unwrap()) as usize;
    if header_size < 40 || header_size > dib.len() {
        return Err(anyhow!("Invalid DIB header size: {header_size}"));
    }

    let width_i32 = i32::from_le_bytes(dib[4..8].try_into().unwrap());
    let height_i32 = i32::from_le_bytes(dib[8..12].try_into().unwrap());
    let bit_count = u16::from_le_bytes(dib[14..16].try_into().unwrap());
    let compression = u32::from_le_bytes(dib[16..20].try_into().unwrap());
    let clr_used = u32::from_le_bytes(dib[32..36].try_into().unwrap()) as usize;

    if width_i32 <= 0 || height_i32 == 0 {
        return Err(anyhow!("Invalid DIB dimensions {width_i32}x{height_i32}"));
    }
    let width = width_i32 as u32;
    let top_down = height_i32 < 0;
    let height = height_i32.unsigned_abs();
    if width > 16384 || height > 16384 {
        return Err(anyhow!("DIB dimensions out of bounds: {width}x{height}"));
    }

    let (r_mask, g_mask, b_mask, a_mask, extra_mask_bytes) = if compression == BI_BITFIELDS.0 {
        if header_size == 40 {
            if dib.len() < 52 {
                return Err(anyhow!("Truncated BI_BITFIELDS masks"));
            }
            (
                u32::from_le_bytes(dib[40..44].try_into().unwrap()),
                u32::from_le_bytes(dib[44..48].try_into().unwrap()),
                u32::from_le_bytes(dib[48..52].try_into().unwrap()),
                0u32,
                12usize,
            )
        } else if header_size >= 56 {
            (
                u32::from_le_bytes(dib[40..44].try_into().unwrap()),
                u32::from_le_bytes(dib[44..48].try_into().unwrap()),
                u32::from_le_bytes(dib[48..52].try_into().unwrap()),
                u32::from_le_bytes(dib[52..56].try_into().unwrap()),
                0usize,
            )
        } else {
            (0x00FF_0000, 0x0000_FF00, 0x0000_00FF, 0xFF00_0000, 0usize)
        }
    } else if compression == BI_RGB.0 {
        (0x00FF_0000, 0x0000_FF00, 0x0000_00FF, 0xFF00_0000, 0usize)
    } else {
        return Err(anyhow!("Unsupported DIB compression mode: {compression}"));
    };

    let palette_bytes = if bit_count <= 8 {
        let colors = if clr_used > 0 {
            clr_used
        } else {
            1usize << bit_count
        };
        colors * 4
    } else {
        clr_used * 4
    };

    let pixel_offset = header_size + extra_mask_bytes + palette_bytes;
    if pixel_offset >= dib.len() {
        return Err(anyhow!("DIB pixel offset exceeds buffer length"));
    }
    let pixels = &dib[pixel_offset..];

    let mut out = vec![0u8; (width as usize) * (height as usize) * 4];

    match bit_count {
        32 => {
            let stride = (width as usize) * 4;
            if pixels.len() < stride * (height as usize) {
                return Err(anyhow!("Truncated 32-bit DIB pixel data"));
            }
            let mut all_alpha_zero = true;
            for y in 0..height as usize {
                let src_y = if top_down {
                    y
                } else {
                    (height as usize - 1) - y
                };
                let src_row = &pixels[src_y * stride..(src_y + 1) * stride];
                let dst_row = &mut out[y * stride..(y + 1) * stride];
                for x in 0..width as usize {
                    let px = u32::from_le_bytes(src_row[x * 4..x * 4 + 4].try_into().unwrap());
                    let r = extract_channel(px, r_mask);
                    let g = extract_channel(px, g_mask);
                    let b = extract_channel(px, b_mask);
                    let a = if a_mask != 0 {
                        extract_channel(px, a_mask)
                    } else {
                        255
                    };
                    if a != 0 {
                        all_alpha_zero = false;
                    }
                    dst_row[x * 4] = r;
                    dst_row[x * 4 + 1] = g;
                    dst_row[x * 4 + 2] = b;
                    dst_row[x * 4 + 3] = a;
                }
            }
            if all_alpha_zero {
                for px in out.as_chunks_mut::<4>().0 {
                    px[3] = 255;
                }
            }
        }
        24 => {
            let stride = ((width as usize) * 3 + 3) & !3;
            if pixels.len() < stride * (height as usize) {
                return Err(anyhow!("Truncated 24-bit DIB pixel data"));
            }
            for y in 0..height as usize {
                let src_y = if top_down {
                    y
                } else {
                    (height as usize - 1) - y
                };
                let src_row = &pixels[src_y * stride..(src_y + 1) * stride];
                let dst_row = &mut out[y * (width as usize) * 4..(y + 1) * (width as usize) * 4];
                for x in 0..width as usize {
                    dst_row[x * 4] = src_row[x * 3 + 2];
                    dst_row[x * 4 + 1] = src_row[x * 3 + 1];
                    dst_row[x * 4 + 2] = src_row[x * 3];
                    dst_row[x * 4 + 3] = 255;
                }
            }
        }
        other => return Err(anyhow!("Unsupported DIB bit depth: {other}")),
    }

    RgbaImage::from_raw(width, height, out)
        .ok_or_else(|| anyhow!("Failed to construct RgbaImage from DIB"))
}

fn extract_channel(pixel: u32, mask: u32) -> u8 {
    if mask == 0 {
        return 0;
    }
    let shift = mask.trailing_zeros();
    let max_val = mask >> shift;
    if max_val == 0 {
        return 0;
    }
    let val = (pixel & mask) >> shift;
    if max_val == 255 {
        val as u8
    } else {
        ((val as u64 * 255) / max_val as u64) as u8
    }
}

/// Encodes an `RgbaImage` into a bottom-up 32-bit `BI_RGB` `CF_DIB` byte buffer.
pub fn encode_rgba_to_dib(img: &RgbaImage) -> Vec<u8> {
    let (width, height) = img.dimensions();
    let pixel_bytes = (width as usize) * (height as usize) * 4;
    let header_size = std::mem::size_of::<BITMAPINFOHEADER>();
    let mut out = Vec::with_capacity(header_size + pixel_bytes);

    let header = BITMAPINFOHEADER {
        biSize: header_size as u32,
        biWidth: width as i32,
        biHeight: height as i32, // positive = bottom-up DIB
        biPlanes: 1,
        biBitCount: 32,
        biCompression: BI_RGB.0,
        biSizeImage: pixel_bytes as u32,
        biXPelsPerMeter: 0,
        biYPelsPerMeter: 0,
        biClrUsed: 0,
        biClrImportant: 0,
    };

    let header_bytes = unsafe {
        std::slice::from_raw_parts(
            (&header as *const BITMAPINFOHEADER) as *const u8,
            header_size,
        )
    };
    out.extend_from_slice(header_bytes);

    let raw = img.as_raw();
    let stride = (width as usize) * 4;
    for y in (0..height as usize).rev() {
        let row = &raw[y * stride..(y + 1) * stride];
        for px in row.as_chunks::<4>().0 {
            out.push(px[2]); // B
            out.push(px[1]); // G
            out.push(px[0]); // R
            out.push(px[3]); // A
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::Rgba;

    #[test]
    fn dib_roundtrip_preserves_pixels() {
        let mut img = RgbaImage::new(3, 2);
        img.put_pixel(0, 0, Rgba([255, 10, 20, 255]));
        img.put_pixel(2, 1, Rgba([30, 40, 220, 255]));

        let dib = encode_rgba_to_dib(&img);
        let decoded = decode_dib_to_rgba(&dib).expect("decode dib");
        assert_eq!(decoded.dimensions(), (3, 2));
        assert_eq!(*decoded.get_pixel(0, 0), Rgba([255, 10, 20, 255]));
        assert_eq!(*decoded.get_pixel(2, 1), Rgba([30, 40, 220, 255]));
    }

    #[test]
    fn dib_fixes_zero_alpha_and_decodes_24bit_padded_rows() {
        // 32-bit BI_RGB with all-zero alpha (Snipping Tool / PrintScreen quirk)
        let mut img = RgbaImage::new(2, 1);
        img.put_pixel(0, 0, Rgba([10, 20, 30, 0]));
        img.put_pixel(1, 0, Rgba([40, 50, 60, 0]));
        let dib = encode_rgba_to_dib(&img);
        let decoded = decode_dib_to_rgba(&dib).expect("decode zero-alpha dib");
        assert_eq!(*decoded.get_pixel(0, 0), Rgba([10, 20, 30, 255]));
        assert_eq!(*decoded.get_pixel(1, 0), Rgba([40, 50, 60, 255]));

        // 24-bit BI_RGB 1x1 (3 bytes + 1 padding byte to 4-byte stride)
        let mut dib24 = vec![0u8; 40 + 4];
        dib24[0..4].copy_from_slice(&40u32.to_le_bytes());
        dib24[4..8].copy_from_slice(&1i32.to_le_bytes());
        dib24[8..12].copy_from_slice(&1i32.to_le_bytes());
        dib24[12..14].copy_from_slice(&1u16.to_le_bytes());
        dib24[14..16].copy_from_slice(&24u16.to_le_bytes());
        dib24[40] = 0xAA; // B
        dib24[41] = 0xBB; // G
        dib24[42] = 0xCC; // R
        let decoded24 = decode_dib_to_rgba(&dib24).expect("decode 24-bit dib");
        assert_eq!(*decoded24.get_pixel(0, 0), Rgba([0xCC, 0xBB, 0xAA, 255]));
    }

    #[test]
    fn suppression_prevents_self_write_loop() {
        let ctrl = ClipboardControl::new();
        ctrl.arm_self_write();
        ctrl.record_self_sequence(42);
        assert!(ctrl.should_suppress_event(42));
        // Same sequence remains suppressed; newer sequence passes through.
        assert!(ctrl.should_suppress_event(42));
        assert!(!ctrl.should_suppress_event(43));
    }
}
