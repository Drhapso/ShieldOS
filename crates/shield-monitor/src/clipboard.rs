//! Zero-CPU-standby Windows clipboard URL listener using `HWND_MESSAGE` + `AddClipboardFormatListener`.

use crate::error::{MonitorError, Result};
use serde::{Deserialize, Serialize};
use shield_engine::{
    LocalIntelFeed, ScanOptions, ThreatIntelProvider, UrlScanReport, evaluate_url_intel,
    extract_urls_from_text,
};
use std::cell::RefCell;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::DataExchange::{
    AddClipboardFormatListener, CloseClipboard, GetClipboardData, OpenClipboard,
    RemoveClipboardFormatListener,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{GlobalLock, GlobalUnlock};
use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW, HWND_MESSAGE,
    MSG, PostMessageW, PostQuitMessage, RegisterClassExW, TranslateMessage, WM_CLIPBOARDUPDATE,
    WM_CLOSE, WM_DESTROY, WNDCLASSEXW,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipboardUrlEvent {
    pub timestamp_unix: u64,
    pub report: UrlScanReport,
}

type EventCallback = Arc<dyn Fn(ClipboardUrlEvent) + Send + Sync>;
type StartCallback = Arc<dyn Fn(&str) + Send + Sync>;

struct ThreadClipState {
    feed: Arc<LocalIntelFeed>,
    provider: Option<Arc<dyn ThreatIntelProvider>>,
    on_start: Option<StartCallback>,
    callback: EventCallback,
    last_text: String,
    suspicious_threshold: u8,
    malicious_threshold: u8,
}

thread_local! {
    static CLIP_STATE: RefCell<Option<ThreadClipState>> = const { RefCell::new(None) };
}

#[derive(Clone, Copy)]
struct SendHwnd(HWND);
unsafe impl Send for SendHwnd {}
unsafe impl Sync for SendHwnd {}

/// Handle controlling the background clipboard listener thread.
pub struct ClipboardHandle {
    hwnd: SendHwnd,
    running: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ClipboardHandle {
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    /// Signals the hidden message window to close cleanly and joins the listener thread.
    pub fn stop(mut self) {
        self.shutdown_internal();
    }

    fn shutdown_internal(&mut self) {
        if self.running.swap(false, Ordering::SeqCst) && !self.hwnd.0.is_null() {
            unsafe {
                PostMessageW(self.hwnd.0, WM_CLOSE, 0, 0);
            }
        }
        if let Some(jh) = self.thread.take() {
            let _ = jh.join();
        }
    }
}

impl Drop for ClipboardHandle {
    fn drop(&mut self) {
        self.shutdown_internal();
    }
}

/// Starts a zero-CPU-standby clipboard listener that intercepts `WM_CLIPBOARDUPDATE`,
/// extracts any `http://` / `https://` URLs, and evaluates them against local & live repositories.
pub fn start_clipboard_monitor<F>(
    feed: LocalIntelFeed,
    provider: Option<Arc<dyn ThreatIntelProvider>>,
    on_event: F,
) -> Result<ClipboardHandle>
where
    F: Fn(ClipboardUrlEvent) + Send + Sync + 'static,
{
    start_clipboard_monitor_with_lifecycle(feed, provider, |_| {}, on_event)
}

/// Starts the clipboard listener with both a pre-scan hook (`on_start` called immediately when a URL
/// is captured) and async worker evaluation so live repository lookups never block the Win32 message pump.
pub fn start_clipboard_monitor_with_lifecycle<S, F>(
    feed: LocalIntelFeed,
    provider: Option<Arc<dyn ThreatIntelProvider>>,
    on_start: S,
    on_event: F,
) -> Result<ClipboardHandle>
where
    S: Fn(&str) + Send + Sync + 'static,
    F: Fn(ClipboardUrlEvent) + Send + Sync + 'static,
{
    let (tx, rx) = mpsc::channel::<std::result::Result<SendHwnd, String>>();
    let running = Arc::new(AtomicBool::new(true));
    let running_clone = Arc::clone(&running);
    let on_start_cb: StartCallback = Arc::new(on_start);
    let cb: EventCallback = Arc::new(on_event);
    let feed = Arc::new(feed);
    let defaults = ScanOptions::default();

    let jh = std::thread::Builder::new()
        .name("shieldos-clipboard".into())
        .spawn(move || {
            let class_name = to_wide("ShieldOSClipboardListener");
            let hinstance = unsafe { GetModuleHandleW(std::ptr::null()) };

            let wc = WNDCLASSEXW {
                cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                style: 0,
                lpfnWndProc: Some(clipboard_wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinstance,
                hIcon: std::ptr::null_mut(),
                hCursor: std::ptr::null_mut(),
                hbrBackground: std::ptr::null_mut(),
                lpszMenuName: std::ptr::null(),
                lpszClassName: class_name.as_ptr(),
                hIconSm: std::ptr::null_mut(),
            };
            unsafe {
                RegisterClassExW(&wc);
            }

            let hwnd = unsafe {
                CreateWindowExW(
                    0,
                    class_name.as_ptr(),
                    class_name.as_ptr(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    HWND_MESSAGE,
                    std::ptr::null_mut(),
                    hinstance,
                    std::ptr::null(),
                )
            };

            if hwnd.is_null() {
                running_clone.store(false, Ordering::SeqCst);
                let _ = tx.send(Err("CreateWindowExW(HWND_MESSAGE) failed".into()));
                return;
            }

            if unsafe { AddClipboardFormatListener(hwnd) } == 0 {
                unsafe {
                    DestroyWindow(hwnd);
                }
                running_clone.store(false, Ordering::SeqCst);
                let _ = tx.send(Err("AddClipboardFormatListener failed".into()));
                return;
            }

            CLIP_STATE.with(|slot| {
                *slot.borrow_mut() = Some(ThreadClipState {
                    feed,
                    provider,
                    on_start: Some(on_start_cb),
                    callback: cb,
                    last_text: String::new(),
                    suspicious_threshold: defaults.suspicious_threshold,
                    malicious_threshold: defaults.malicious_threshold,
                });
            });

            let _ = tx.send(Ok(SendHwnd(hwnd)));

            let mut msg: MSG = unsafe { std::mem::zeroed() };
            while unsafe { GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) } > 0 {
                unsafe {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }

            unsafe {
                RemoveClipboardFormatListener(hwnd);
            }
            CLIP_STATE.with(|slot| {
                *slot.borrow_mut() = None;
            });
            running_clone.store(false, Ordering::SeqCst);
        })
        .map_err(|e| MonitorError::Clipboard(e.to_string()))?;

    let hwnd = rx
        .recv()
        .map_err(|e| MonitorError::Clipboard(e.to_string()))?
        .map_err(MonitorError::Clipboard)?;

    Ok(ClipboardHandle {
        hwnd,
        running,
        thread: Some(jh),
    })
}

unsafe extern "system" fn clipboard_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CLIPBOARDUPDATE => {
            if let Some(text) = read_clipboard_unicode_text(hwnd) {
                process_clipboard_text(&text);
            }
            0
        }
        WM_CLOSE => {
            unsafe {
                DestroyWindow(hwnd);
            }
            0
        }
        WM_DESTROY => {
            unsafe {
                PostQuitMessage(0);
            }
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn process_clipboard_text(text: &str) {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > 8192 {
        return;
    }

    CLIP_STATE.with(|slot| {
        let mut borrow = slot.borrow_mut();
        let Some(state) = borrow.as_mut() else {
            return;
        };
        if state.last_text == trimmed {
            return;
        }
        state.last_text = trimmed.to_string();

        let urls = extract_urls_from_text(trimmed);
        for url in urls {
            if let Some(ref start_cb) = state.on_start {
                start_cb(&url);
            }
            let feed = Arc::clone(&state.feed);
            let prov = state.provider.clone();
            let cb = Arc::clone(&state.callback);
            let susp = state.suspicious_threshold;
            let mal = state.malicious_threshold;
            std::thread::spawn(move || {
                let report = evaluate_url_intel(&url, &feed, prov.as_deref(), susp, mal);
                cb(ClipboardUrlEvent {
                    timestamp_unix: unix_now(),
                    report,
                });
            });
        }
    });
}

fn read_clipboard_unicode_text(hwnd: HWND) -> Option<String> {
    if unsafe { OpenClipboard(hwnd) } == 0 {
        return None;
    }
    let handle = unsafe { GetClipboardData(CF_UNICODETEXT as u32) };
    let result = if !handle.is_null() {
        let ptr = unsafe { GlobalLock(handle) }.cast::<u16>();
        if ptr.is_null() {
            None
        } else {
            let mut len = 0usize;
            while len < 8192 && unsafe { *ptr.add(len) } != 0 {
                len += 1;
            }
            let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
            let text = String::from_utf16_lossy(slice);
            unsafe {
                GlobalUnlock(handle);
            }
            Some(text)
        }
    } else {
        None
    };
    unsafe {
        CloseClipboard();
    }
    result
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_and_stops_win32_clipboard_listener_cleanly() {
        let handle = start_clipboard_monitor(LocalIntelFeed::builtin(), None, |_ev| {})
            .expect("clipboard listener should register HWND_MESSAGE");
        assert!(handle.is_running());
        std::thread::sleep(std::time::Duration::from_millis(50));
        handle.stop();
    }
}
