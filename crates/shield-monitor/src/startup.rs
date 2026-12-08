//! Windows Startup registration (`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`),
//! single-instance background service synchronization, event log, and threat balloon alerts.

use crate::error::{MonitorError, Result};
use serde::{Deserialize, Serialize};
use shield_engine::Verdict;
use std::ffi::OsStr;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, GetLastError, HANDLE,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ,
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, EVENT_MODIFY_STATE, MUTEX_ALL_ACCESS, OpenEventW, OpenMutexW,
    SetEvent, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{
    NIF_INFO, NIIF_ERROR, NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
    Shell_NotifyIconW,
};

const RUN_SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const STARTUP_VALUE_NAME: &str = "ShieldOS";
const SERVICE_MUTEX_NAME: &str = "Local\\ShieldOS_BgService_Mutex";
const SERVICE_STOP_EVENT_NAME: &str = "Local\\ShieldOS_BgService_Stop";
const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;

/// Compact JSONL event persisted by the background service for CLI & GUI inspection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceLogEvent {
    pub timestamp_unix: u64,
    pub kind: String,
    pub target: String,
    pub verdict: Verdict,
    pub risk_score: u8,
    pub reliability_score: u8,
    pub summary: String,
}

/// Registers `exe_path` with `args` in `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
pub fn install_startup_entry(exe_path: &Path, args: &str) -> Result<String> {
    let command = if args.trim().is_empty() {
        format!("\"{}\"", exe_path.display())
    } else {
        format!("\"{}\" {}", exe_path.display(), args.trim())
    };
    let subkey_w = to_wide(RUN_SUBKEY);
    let name_w = to_wide(STARTUP_VALUE_NAME);
    let data_w = to_wide(&command);

    let mut hkey: HKEY = std::ptr::null_mut();
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            std::ptr::null(),
            &mut hkey,
            std::ptr::null_mut(),
        )
    };
    if status != 0 {
        return Err(MonitorError::Startup(format!(
            "RegCreateKeyExW failed with code {status}"
        )));
    }

    let bytes = unsafe {
        std::slice::from_raw_parts(data_w.as_ptr().cast::<u8>(), data_w.len() * 2)
    };
    let set_status = unsafe {
        RegSetValueExW(
            hkey,
            name_w.as_ptr(),
            0,
            REG_SZ,
            bytes.as_ptr(),
            bytes.len() as u32,
        )
    };
    unsafe {
        RegCloseKey(hkey);
    }

    if set_status != 0 {
        return Err(MonitorError::Startup(format!(
            "RegSetValueExW failed with code {set_status}"
        )));
    }

    Ok(command)
}

/// Removes the `ShieldOS` startup value from `HKCU\...\Run`.
pub fn remove_startup_entry() -> Result<bool> {
    let subkey_w = to_wide(RUN_SUBKEY);
    let name_w = to_wide(STARTUP_VALUE_NAME);
    let mut hkey: HKEY = std::ptr::null_mut();
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut hkey,
        )
    };
    if status != 0 {
        return Ok(false);
    }

    let del_status = unsafe { RegDeleteValueW(hkey, name_w.as_ptr()) };
    unsafe {
        RegCloseKey(hkey);
    }
    if del_status == 0 {
        Ok(true)
    } else if del_status == ERROR_FILE_NOT_FOUND {
        Ok(false)
    } else {
        Err(MonitorError::Startup(format!(
            "RegDeleteValueW failed with code {del_status}"
        )))
    }
}

/// Queries whether the `ShieldOS` startup value is present in `HKCU\...\Run`.
pub fn query_startup_entry() -> Option<String> {
    let subkey_w = to_wide(RUN_SUBKEY);
    let name_w = to_wide(STARTUP_VALUE_NAME);
    let mut hkey: HKEY = std::ptr::null_mut();
    if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) } != 0 {
        return None;
    }

    let mut reg_type: u32 = 0;
    let mut byte_len: u32 = 0;
    let q1 = unsafe {
        RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            std::ptr::null_mut(),
            &mut reg_type,
            std::ptr::null_mut(),
            &mut byte_len,
        )
    };
    if q1 != 0 || byte_len < 2 {
        unsafe {
            RegCloseKey(hkey);
        }
        return None;
    }

    let mut buf = vec![0u16; (byte_len as usize).div_ceil(2)];
    let q2 = unsafe {
        RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            std::ptr::null_mut(),
            &mut reg_type,
            buf.as_mut_ptr().cast(),
            &mut byte_len,
        )
    };
    unsafe {
        RegCloseKey(hkey);
    }
    if q2 != 0 {
        return None;
    }
    while buf.last() == Some(&0) {
        buf.pop();
    }
    Some(String::from_utf16_lossy(&buf))
}

/// RAII single-instance mutex guard for `shieldos-service`.
pub struct ServiceInstanceGuard(HANDLE);
impl Drop for ServiceInstanceGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Attempts to acquire the background service single-instance mutex.
pub fn acquire_service_instance_guard() -> Option<ServiceInstanceGuard> {
    let name_w = to_wide(SERVICE_MUTEX_NAME);
    let h = unsafe { CreateMutexW(std::ptr::null(), 1, name_w.as_ptr()) };
    if h.is_null() {
        return None;
    }
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe {
            CloseHandle(h);
        }
        return None;
    }
    Some(ServiceInstanceGuard(h))
}

/// Checks if `shieldos-service` is currently active in this user session.
pub fn is_service_running() -> bool {
    let name_w = to_wide(SERVICE_MUTEX_NAME);
    let h = unsafe { OpenMutexW(MUTEX_ALL_ACCESS, 0, name_w.as_ptr()) };
    if h.is_null() {
        false
    } else {
        unsafe {
            CloseHandle(h);
        }
        true
    }
}

/// Named Win32 manual-reset event allowing `shieldos service stop` to shut down the daemon gracefully.
pub struct StopSignal(HANDLE);
impl StopSignal {
    pub fn wait_forever(&self) {
        unsafe {
            WaitForSingleObject(self.0, u32::MAX);
        }
    }

    pub fn is_signaled(&self) -> bool {
        unsafe { WaitForSingleObject(self.0, 0) == WAIT_OBJECT_0 }
    }
}
impl Drop for StopSignal {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

pub fn create_stop_signal() -> Result<StopSignal> {
    let name_w = to_wide(SERVICE_STOP_EVENT_NAME);
    let h = unsafe { CreateEventW(std::ptr::null(), 1, 0, name_w.as_ptr()) };
    if h.is_null() {
        return Err(MonitorError::EventInit(
            "CreateEventW for service stop failed".into(),
        ));
    }
    Ok(StopSignal(h))
}

pub fn signal_running_service_stop() -> bool {
    let name_w = to_wide(SERVICE_STOP_EVENT_NAME);
    let h = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, name_w.as_ptr()) };
    if h.is_null() {
        return false;
    }
    let ok = unsafe { SetEvent(h) != 0 };
    unsafe {
        CloseHandle(h);
    }
    ok
}

pub fn service_log_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join("service_events.jsonl")
}

/// Appends one JSONL event to `<vault_dir>/service_events.jsonl`, rotating at 2 MiB.
pub fn append_service_event(vault_dir: &Path, event: &ServiceLogEvent) {
    let path = service_log_path(vault_dir);
    if let Ok(meta) = std::fs::metadata(&path)
        && meta.len() > MAX_LOG_BYTES
    {
        let backup = vault_dir.join("service_events.prev.jsonl");
        let _ = std::fs::rename(&path, backup);
    }
    if let Ok(line) = serde_json::to_string(event)
        && let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&path)
    {
        let _ = writeln!(file, "{line}");
    }
}

/// Reads up to `limit` most recent events from `<vault_dir>/service_events.jsonl`.
pub fn read_service_events(vault_dir: &Path, limit: usize) -> Vec<ServiceLogEvent> {
    let path = service_log_path(vault_dir);
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut events: Vec<ServiceLogEvent> = raw
        .lines()
        .filter_map(|l| serde_json::from_str::<ServiceLogEvent>(l).ok())
        .collect();
    events.reverse();
    events.truncate(limit);
    events
}

/// Shows a lightweight Windows notification balloon when a threat is detected in standby.
pub fn show_threat_balloon(title: &str, body: &str, critical: bool) {
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.uID = 0x5348; // 'SH'
    nid.uFlags = NIF_INFO;
    nid.dwInfoFlags = if critical { NIIF_ERROR } else { NIIF_WARNING };

    copy_wide_fixed(title, &mut nid.szInfoTitle);
    copy_wide_fixed(body, &mut nid.szInfo);

    unsafe {
        if Shell_NotifyIconW(NIM_MODIFY, &nid) == 0 {
            let _ = Shell_NotifyIconW(NIM_ADD, &nid);
            let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
            let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
        }
    }
}

fn copy_wide_fixed(src: &str, dst: &mut [u16]) {
    let encoded: Vec<u16> = src.encode_utf16().collect();
    let take = encoded.len().min(dst.len().saturating_sub(1));
    dst[..take].copy_from_slice(&encoded[..take]);
    if !dst.is_empty() {
        dst[take] = 0;
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appends_and_reads_service_events() {
        let base = std::env::temp_dir().join("shieldos_service_log_test");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        append_service_event(
            &base,
            &ServiceLogEvent {
                timestamp_unix: 100,
                kind: "clipboard_url".into(),
                target: "https://example.com".into(),
                verdict: Verdict::Clean,
                risk_score: 0,
                reliability_score: 80,
                summary: "clean".into(),
            },
        );
        append_service_event(
            &base,
            &ServiceLogEvent {
                timestamp_unix: 101,
                kind: "clipboard_url".into(),
                target: "http://198.51.100.1/bad.exe".into(),
                verdict: Verdict::Malicious,
                risk_score: 75,
                reliability_score: 72,
                summary: "malicious".into(),
            },
        );

        let events = read_service_events(&base, 10);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].target, "http://198.51.100.1/bad.exe");
        assert_eq!(events[1].target, "https://example.com");

        let _ = std::fs::remove_dir_all(&base);
    }
}
