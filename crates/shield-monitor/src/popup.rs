//! Lightweight native Win32 animated bottom-right popup card with dark 3D relief
//! for real-time clipboard URL & background file scan feedback.

use shield_engine::Verdict;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    Arc as GdiArc, BeginPaint, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, CreateFontW,
    CreatePen, CreateSolidBrush, DeleteDC, DeleteObject, DrawTextW, Ellipse, EndPaint, FillRect,
    InvalidateRect, LineTo, MoveToEx, PAINTSTRUCT, PS_SOLID, Rectangle, SRCCOPY, SelectObject,
    SetBkMode, SetTextColor, TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, KillTimer, MSG,
    PostMessageW, PostQuitMessage, RegisterClassExW, SPI_GETWORKAREA, SW_SHOWNOACTIVATE,
    SetTimer, ShowWindow, SystemParametersInfoW, TranslateMessage, WM_APP, WM_CLOSE, WM_DESTROY,
    WM_LBUTTONUP, WM_PAINT, WM_TIMER, WNDCLASSEXW, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
    WS_EX_TOPMOST, WS_POPUP,
};

const POPUP_W: i32 = 436;
const POPUP_H: i32 = 136;
const MARGIN_PX: i32 = 20;
const TIMER_ANIM: usize = 1;
const TIMER_AUTOCLOSE: usize = 2;
const WM_APP_UPDATE: u32 = WM_APP + 1;
const WM_APP_FINISH: u32 = WM_APP + 2;

// RGB -> Win32 COLORREF (0x00BBGGRR)
const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

const COL_BG: u32 = rgb(20, 16, 15);
const COL_WELL_BG: u32 = rgb(13, 11, 11);
const COL_STRIPE_BG: u32 = rgb(26, 16, 15);
const COL_BORDER_IDLE: u32 = rgb(255, 128, 46);
const COL_WIRE: u32 = rgb(112, 34, 26);
const COL_RIM_LIGHT: u32 = rgb(110, 56, 48);
const COL_RIM_SHADOW: u32 = rgb(6, 4, 4);
const COL_TEXT_PRIMARY: u32 = rgb(255, 244, 238);
const COL_TEXT_BODY: u32 = rgb(232, 210, 200);
const COL_TEXT_MUTED: u32 = rgb(232, 126, 76);
const COL_CRIMSON: u32 = rgb(220, 38, 28);
const COL_AMBER: u32 = rgb(255, 184, 28);
const COL_EMERALD: u32 = rgb(46, 232, 92);
const COL_BLUE_FG: u32 = rgb(255, 128, 46);
const COL_BLUE_BG: u32 = rgb(48, 24, 14);
const COL_GREEN_FG: u32 = COL_EMERALD;
const COL_GREEN_BG: u32 = rgb(16, 44, 24);
const COL_YELLOW_FG: u32 = COL_AMBER;
const COL_YELLOW_BG: u32 = rgb(54, 36, 8);
const COL_RED_FG: u32 = rgb(255, 78, 66);
const COL_RED_BG: u32 = rgb(66, 14, 14);

#[derive(Clone)]
struct PopupState {
    loading: bool,
    verdict: Option<Verdict>,
    title: String,
    message: String,
    guidance: String,
    frame_tick: u32,
    auto_close_ms: u32,
}

static POPUP_STATES: OnceLock<Mutex<HashMap<isize, Arc<Mutex<PopupState>>>>> = OnceLock::new();
static NEXT_POPUP_TOKEN: AtomicU64 = AtomicU64::new(1);

fn states_map() -> &'static Mutex<HashMap<isize, Arc<Mutex<PopupState>>>> {
    POPUP_STATES.get_or_init(|| Mutex::new(HashMap::new()))
}

#[derive(Clone, Copy)]
struct SendHwnd(HWND);
unsafe impl Send for SendHwnd {}
unsafe impl Sync for SendHwnd {}

/// Non-blocking animated floating popup card anchored at the bottom-right corner of the desktop.
pub struct AnalysisPopup {
    hwnd: SendHwnd,
    state: Arc<Mutex<PopupState>>,
    thread: Option<JoinHandle<()>>,
}

impl AnalysisPopup {
    /// Opens the floating bottom-right popup immediately in loading animation mode.
    pub fn show_loading(title: &str, message: &str, guidance: &str) -> Option<Self> {
        let state = Arc::new(Mutex::new(PopupState {
            loading: true,
            verdict: None,
            title: title.to_string(),
            message: message.to_string(),
            guidance: guidance.to_string(),
            frame_tick: 0,
            auto_close_ms: 0,
        }));

        let (tx, rx) = std::sync::mpsc::channel::<Option<SendHwnd>>();
        let state_for_thread = Arc::clone(&state);

        let jh = std::thread::Builder::new()
            .name("shieldos-popup".into())
            .spawn(move || {
                let id = NEXT_POPUP_TOKEN.fetch_add(1, Ordering::Relaxed);
                let class_name = to_wide(&format!("ShieldOSPopup_{id}"));
                let hinstance = unsafe { GetModuleHandleW(std::ptr::null()) };

                let wc = WNDCLASSEXW {
                    cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                    style: 0,
                    lpfnWndProc: Some(popup_wnd_proc),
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

                let (x, y) = bottom_right_origin();
                let title_w = to_wide("ShieldOS Analysis");
                let hwnd = unsafe {
                    CreateWindowExW(
                        WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                        class_name.as_ptr(),
                        title_w.as_ptr(),
                        WS_POPUP,
                        x,
                        y,
                        POPUP_W,
                        POPUP_H,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        hinstance,
                        std::ptr::null(),
                    )
                };

                if hwnd.is_null() {
                    let _ = tx.send(None);
                    return;
                }

                if let Ok(mut map) = states_map().lock() {
                    map.insert(hwnd as isize, state_for_thread);
                }

                unsafe {
                    SetTimer(hwnd, TIMER_ANIM, 33, None);
                    ShowWindow(hwnd, SW_SHOWNOACTIVATE);
                }
                let _ = tx.send(Some(SendHwnd(hwnd)));

                let mut msg: MSG = unsafe { std::mem::zeroed() };
                while unsafe {
                    windows_sys::Win32::UI::WindowsAndMessaging::GetMessageW(
                        &mut msg,
                        std::ptr::null_mut(),
                        0,
                        0,
                    )
                } > 0
                {
                    unsafe {
                        TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                }

                if let Ok(mut map) = states_map().lock() {
                    map.remove(&(hwnd as isize));
                }
            })
            .ok()?;

        let hwnd = rx.recv().ok()??;
        Some(Self {
            hwnd,
            state,
            thread: Some(jh),
        })
    }

    /// Updates the popup status text while keeping the loading animation running.
    pub fn update_status(&self, title: &str, message: &str, guidance: &str) {
        if let Ok(mut st) = self.state.lock() {
            st.title = title.to_string();
            st.message = message.to_string();
            st.guidance = guidance.to_string();
        }
        unsafe {
            PostMessageW(self.hwnd.0, WM_APP_UPDATE, 0, 0);
        }
    }

    /// Transitions the popup to its final verdict card and schedules automatic dismissal,
    /// letting the popup thread finish cleanly without blocking the caller.
    pub fn finish_and_autoclose(
        mut self,
        verdict: Verdict,
        title: &str,
        message: &str,
        guidance: &str,
        auto_close_ms: u32,
    ) {
        if let Ok(mut st) = self.state.lock() {
            st.loading = false;
            st.verdict = Some(verdict);
            st.title = title.to_string();
            st.message = message.to_string();
            st.guidance = guidance.to_string();
            st.auto_close_ms = auto_close_ms.max(1000);
        }
        unsafe {
            PostMessageW(self.hwnd.0, WM_APP_FINISH, 0, 0);
        }
        // Detach thread so caller doesn't block waiting for the auto-close timer.
        let _ = self.thread.take();
    }

    /// Closes the popup immediately.
    pub fn close(mut self) {
        unsafe {
            PostMessageW(self.hwnd.0, WM_CLOSE, 0, 0);
        }
        if let Some(jh) = self.thread.take() {
            let _ = jh.join();
        }
    }
}

unsafe extern "system" fn popup_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_TIMER => {
            if wparam == TIMER_ANIM {
                if let Some(st_arc) = get_state(hwnd)
                    && let Ok(mut st) = st_arc.lock()
                    && st.loading
                {
                    st.frame_tick = st.frame_tick.wrapping_add(1);
                }
                unsafe {
                    InvalidateRect(hwnd, std::ptr::null(), 0);
                }
            } else if wparam == TIMER_AUTOCLOSE {
                unsafe {
                    KillTimer(hwnd, TIMER_AUTOCLOSE);
                    DestroyWindow(hwnd);
                }
            }
            0
        }
        WM_APP_UPDATE => {
            unsafe {
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
            0
        }
        WM_APP_FINISH => {
            let close_ms = get_state(hwnd)
                .and_then(|s| s.lock().ok().map(|g| g.auto_close_ms))
                .unwrap_or(3500);
            unsafe {
                KillTimer(hwnd, TIMER_ANIM);
                SetTimer(hwnd, TIMER_AUTOCLOSE, close_ms, None);
                InvalidateRect(hwnd, std::ptr::null(), 0);
            }
            0
        }
        WM_LBUTTONUP | WM_CLOSE => {
            unsafe {
                KillTimer(hwnd, TIMER_ANIM);
                KillTimer(hwnd, TIMER_AUTOCLOSE);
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
        WM_PAINT => {
            paint_popup(hwnd);
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn get_state(hwnd: HWND) -> Option<Arc<Mutex<PopupState>>> {
    states_map().lock().ok()?.get(&(hwnd as isize)).cloned()
}

fn paint_popup(hwnd: HWND) {
    let snapshot = get_state(hwnd).and_then(|s| s.lock().ok().map(|g| g.clone()));
    let mut ps: PAINTSTRUCT = unsafe { std::mem::zeroed() };
    let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
    if hdc.is_null() {
        return;
    }

    let mem_dc = unsafe { CreateCompatibleDC(hdc) };
    let bmp = unsafe { CreateCompatibleBitmap(hdc, POPUP_W, POPUP_H) };
    let old_bmp = unsafe { SelectObject(mem_dc, bmp.cast()) };

    // Raised 3D tactical surface & crisp wireframe border
    let full_rect = RECT {
        left: 0,
        top: 0,
        right: POPUP_W,
        bottom: POPUP_H,
    };
    let bg_brush = unsafe { CreateSolidBrush(COL_BG) };
    unsafe {
        FillRect(mem_dc, &full_rect, bg_brush);
    }

    let verdict_opt = snapshot.as_ref().and_then(|s| s.verdict);
    let border_col = match verdict_opt {
        Some(Verdict::Clean) => COL_GREEN_FG,
        Some(Verdict::Suspicious) => COL_YELLOW_FG,
        Some(Verdict::Malicious) => COL_CRIMSON,
        _ => COL_BORDER_IDLE,
    };
    let border_pen = unsafe { CreatePen(PS_SOLID, 2, border_col) };
    let old_pen = unsafe { SelectObject(mem_dc, border_pen.cast()) };
    let old_brush = unsafe { SelectObject(mem_dc, bg_brush.cast()) };
    unsafe {
        Rectangle(mem_dc, 0, 0, POPUP_W, POPUP_H);
        SelectObject(mem_dc, old_pen);
        SelectObject(mem_dc, old_brush);
        DeleteObject(border_pen.cast());
        DeleteObject(bg_brush.cast());
    }

    // Top 3D specular highlight rim & bottom shadow lip
    draw_bevel_line(mem_dc, 2, 2, POPUP_W - 2, 2, COL_RIM_LIGHT);
    draw_bevel_line(mem_dc, 2, POPUP_H - 2, POPUP_W - 2, POPUP_H - 2, COL_RIM_SHADOW);

    // Top & bottom diagonal caution accent strips + status telemetry badge
    let (stripe_fg, stripe_bg, tag_text) = match verdict_opt {
        Some(Verdict::Malicious) => (COL_AMBER, rgb(76, 12, 10), "SHIELDOS // CRITICAL ALERT"),
        Some(Verdict::Suspicious) => (COL_AMBER, COL_STRIPE_BG, "SHIELDOS // CAUTION"),
        Some(Verdict::Clean) => (COL_EMERALD, rgb(14, 34, 18), "SHIELDOS // VERIFIED"),
        _ => (COL_CRIMSON, COL_STRIPE_BG, "SHIELDOS // URL GUARD"),
    };
    draw_hazard_band(mem_dc, 4, 4, POPUP_W - 4, 16, stripe_fg, stripe_bg);
    draw_hazard_band(mem_dc, 4, POPUP_H - 8, POPUP_W - 4, POPUP_H - 3, stripe_fg, stripe_bg);

    let badge_rect = RECT {
        left: 4,
        top: 4,
        right: 204,
        bottom: 17,
    };
    let badge_brush = unsafe { CreateSolidBrush(COL_BG) };
    unsafe {
        FillRect(mem_dc, &badge_rect, badge_brush);
        DeleteObject(badge_brush.cast());
    }
    draw_label(mem_dc, tag_text, 8, 4, 202, 17, 11, 700, border_col, false);

    if let Some(st) = snapshot {
        draw_animation_stage(mem_dc, &st);
        draw_text_stack(mem_dc, &st);
    }

    unsafe {
        BitBlt(hdc, 0, 0, POPUP_W, POPUP_H, mem_dc, 0, 0, SRCCOPY);
        SelectObject(mem_dc, old_bmp);
        DeleteObject(bmp.cast());
        DeleteDC(mem_dc);
        EndPaint(hwnd, &ps);
    }
}

fn draw_hazard_band(
    hdc: *mut core::ffi::c_void,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
    fg: u32,
    bg: u32,
) {
    let rect = RECT {
        left,
        top,
        right,
        bottom,
    };
    let bg_brush = unsafe { CreateSolidBrush(bg) };
    unsafe {
        FillRect(hdc, &rect, bg_brush);
        DeleteObject(bg_brush.cast());
    }
    let h = bottom - top;
    if h <= 0 {
        return;
    }
    let pen = unsafe { CreatePen(PS_SOLID, 3, fg) };
    let old = unsafe { SelectObject(hdc, pen.cast()) };
    let mut x = left;
    while x <= right + h {
        // Line segment from (x, bottom) up-right to (x + h, top), clipped cleanly inside [left, right] x [top, bottom].
        let mut x0 = x;
        let mut y0 = bottom;
        let mut x1 = x + h;
        let mut y1 = top;
        if x0 < left {
            y0 -= left - x0;
            x0 = left;
        }
        if x1 > right {
            y1 += x1 - right;
            x1 = right;
        }
        if x0 <= x1 && y1 <= y0 {
            unsafe {
                MoveToEx(hdc, x0, y0, std::ptr::null_mut());
                LineTo(hdc, x1, y1);
            }
        }
        x += 10;
    }
    unsafe {
        SelectObject(hdc, old);
        DeleteObject(pen.cast());
    }
}

fn draw_bevel_line(
    hdc: *mut core::ffi::c_void,
    x0: i32,
    y0: i32,
    x1: i32,
    y1: i32,
    color: u32,
) {
    let pen = unsafe { CreatePen(PS_SOLID, 1, color) };
    let old = unsafe { SelectObject(hdc, pen.cast()) };
    unsafe {
        MoveToEx(hdc, x0, y0, std::ptr::null_mut());
        LineTo(hdc, x1, y1);
        SelectObject(hdc, old);
        DeleteObject(pen.cast());
    }
}

fn draw_animation_stage(hdc: *mut core::ffi::c_void, st: &PopupState) {
    let cx = 52i32;
    let cy = 69i32;
    // Recessed 3D scanner well
    let frame_pen = unsafe { CreatePen(PS_SOLID, 1, COL_WIRE) };
    let frame_brush = unsafe { CreateSolidBrush(COL_WELL_BG) };
    let ofp = unsafe { SelectObject(hdc, frame_pen.cast()) };
    let ofb = unsafe { SelectObject(hdc, frame_brush.cast()) };
    unsafe {
        Rectangle(hdc, cx - 36, cy - 36, cx + 36, cy + 36);
        SelectObject(hdc, ofp);
        SelectObject(hdc, ofb);
        DeleteObject(frame_pen.cast());
        DeleteObject(frame_brush.cast());
    }
    draw_bevel_line(hdc, cx - 35, cy - 35, cx + 35, cy - 35, COL_RIM_SHADOW);
    draw_bevel_line(hdc, cx - 35, cy + 35, cx + 35, cy + 35, COL_RIM_LIGHT);

    if st.loading {
        // Outer muted track ring
        let track_pen = unsafe { CreatePen(PS_SOLID, 1, COL_WIRE) };
        let null_brush = unsafe { CreateSolidBrush(COL_WELL_BG) };
        let old_p = unsafe { SelectObject(hdc, track_pen.cast()) };
        let old_b = unsafe { SelectObject(hdc, null_brush.cast()) };
        unsafe {
            Ellipse(hdc, cx - 28, cy - 28, cx + 28, cy + 28);
            SelectObject(hdc, old_p);
            SelectObject(hdc, old_b);
            DeleteObject(track_pen.cast());
            DeleteObject(null_brush.cast());
        }

        // Primary rotating crimson radar arc
        let angle = (st.frame_tick as f64) * 0.18;
        draw_arc(hdc, cx, cy, 28, angle, angle + 2.2, 3, COL_CRIMSON);
        // Inner counter-rotating emerald radar arc
        let inner_a = -angle * 1.45;
        draw_arc(hdc, cx, cy, 19, inner_a, inner_a + 1.8, 2, COL_EMERALD);

        // Pulsing amber core dot
        let pulse = ((st.frame_tick as f64 * 0.2).sin() * 2.0) as i32;
        let r = (5 + pulse).max(4);
        let dot_brush = unsafe { CreateSolidBrush(COL_AMBER) };
        let dot_pen = unsafe { CreatePen(PS_SOLID, 1, COL_AMBER) };
        let op = unsafe { SelectObject(hdc, dot_pen.cast()) };
        let ob = unsafe { SelectObject(hdc, dot_brush.cast()) };
        unsafe {
            Ellipse(hdc, cx - r, cy - r, cx + r, cy + r);
            SelectObject(hdc, op);
            SelectObject(hdc, ob);
            DeleteObject(dot_pen.cast());
            DeleteObject(dot_brush.cast());
        }
    } else {
        let (bg, fg, glyph) = match st.verdict.unwrap_or(Verdict::Clean) {
            Verdict::Clean => (COL_GREEN_BG, COL_GREEN_FG, "OK"),
            Verdict::Suspicious => (COL_YELLOW_BG, COL_YELLOW_FG, "WARN"),
            Verdict::Malicious => (COL_RED_BG, COL_RED_FG, "CRIT"),
            Verdict::Skipped => (COL_BLUE_BG, COL_BLUE_FG, "--"),
        };
        let fill_brush = unsafe { CreateSolidBrush(bg) };
        let rim_pen = unsafe { CreatePen(PS_SOLID, 2, fg) };
        let op = unsafe { SelectObject(hdc, rim_pen.cast()) };
        let ob = unsafe { SelectObject(hdc, fill_brush.cast()) };
        unsafe {
            Ellipse(hdc, cx - 26, cy - 26, cx + 26, cy + 26);
            SelectObject(hdc, op);
            SelectObject(hdc, ob);
            DeleteObject(rim_pen.cast());
            DeleteObject(fill_brush.cast());
        }
        draw_label(hdc, glyph, cx - 22, cy - 10, cx + 22, cy + 12, 14, 700, fg, true);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_arc(
    hdc: *mut core::ffi::c_void,
    cx: i32,
    cy: i32,
    radius: i32,
    start_rad: f64,
    end_rad: f64,
    width: i32,
    color: u32,
) {
    let sx = cx + (radius as f64 * start_rad.cos()) as i32;
    let sy = cy - (radius as f64 * start_rad.sin()) as i32;
    let ex = cx + (radius as f64 * end_rad.cos()) as i32;
    let ey = cy - (radius as f64 * end_rad.sin()) as i32;
    let pen = unsafe { CreatePen(PS_SOLID, width, color) };
    let old = unsafe { SelectObject(hdc, pen.cast()) };
    unsafe {
        GdiArc(
            hdc,
            cx - radius,
            cy - radius,
            cx + radius,
            cy + radius,
            sx,
            sy,
            ex,
            ey,
        );
        SelectObject(hdc, old);
        DeleteObject(pen.cast());
    }
}

fn draw_text_stack(hdc: *mut core::ffi::c_void, st: &PopupState) {
    let left = 100;
    let right = POPUP_W - 16;
    draw_label(hdc, &st.title, left, 24, right, 46, 16, 700, COL_TEXT_PRIMARY, false);
    draw_label(hdc, &st.message, left, 48, right, 86, 13, 400, COL_TEXT_BODY, false);
    draw_label(hdc, &st.guidance, left, 90, right, 118, 12, 400, COL_TEXT_MUTED, false);
}

#[allow(clippy::too_many_arguments)]
fn draw_label(
    hdc: *mut core::ffi::c_void,
    text: &str,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
    height: i32,
    weight: i32,
    color: u32,
    center: bool,
) {
    let face = to_wide("Segoe UI");
    let font = unsafe {
        CreateFontW(
            -height,
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            1,
            0,
            0,
            5, // CLEARTYPE_QUALITY
            0,
            face.as_ptr(),
        )
    };
    let old_font = unsafe { SelectObject(hdc, font.cast()) };
    unsafe {
        SetBkMode(hdc, TRANSPARENT as i32);
        SetTextColor(hdc, color);
    }

    let mut rect = RECT {
        left,
        top,
        right,
        bottom,
    };
    let wide: Vec<u16> = text.encode_utf16().collect();
    // DT_WORDBREAK (0x10) | DT_END_ELLIPSIS (0x8000) | DT_NOPREFIX (0x800) | optional DT_CENTER (0x1)
    let flags = if center { 0x0000_0801 } else { 0x0000_8810 };
    unsafe {
        DrawTextW(hdc, wide.as_ptr(), wide.len() as i32, &mut rect, flags);
        SelectObject(hdc, old_font);
        DeleteObject(font.cast());
    }
}

fn bottom_right_origin() -> (i32, i32) {
    let mut work: RECT = unsafe { std::mem::zeroed() };
    let ok = unsafe { SystemParametersInfoW(SPI_GETWORKAREA, 0, (&mut work as *mut RECT).cast(), 0) };
    if ok == 0 {
        return (800, 600);
    }
    (
        (work.right - POPUP_W - MARGIN_PX).max(work.left),
        (work.bottom - POPUP_H - MARGIN_PX).max(work.top),
    )
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}
