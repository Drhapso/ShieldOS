use crate::error::{MonitorError, Result};
use serde::{Deserialize, Serialize};
use shield_engine::scanner::modified_nanos;
use shield_engine::{ENGINE_VERSION, ScanEngine, ScanReport, Verdict};
use shield_vault::ShieldVault;
use std::collections::HashMap;
use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_IO_PENDING, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ACTION_ADDED, FILE_ACTION_MODIFIED, FILE_ACTION_RENAMED_NEW_NAME,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY,
    FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
    FILE_NOTIFY_INFORMATION, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    ReadDirectoryChangesW,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent, WaitForMultipleObjects};

const READ_BUF_BYTES: usize = 32 * 1024;
const DEBOUNCE_WINDOW: Duration = Duration::from_millis(350);

/// Configuration for the real-time kernel-event directory watcher.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorConfig {
    pub directories: Vec<PathBuf>,
    pub recursive: bool,
    pub auto_quarantine: bool,
    pub ignore_substrings: Vec<String>,
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            directories: Vec::new(),
            recursive: true,
            auto_quarantine: false,
            ignore_substrings: vec![
                "\\.git\\".into(),
                "\\target\\".into(),
                "\\node_modules\\".into(),
                "\\shieldos\\vault\\".into(),
            ],
        }
    }
}

/// Event emitted when a file modification triggers a scan or cache hit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorEvent {
    pub timestamp_unix: u64,
    pub path: PathBuf,
    pub action: String,
    pub report: Option<ScanReport>,
    pub quarantined: bool,
    pub error: Option<String>,
}

/// Live atomic counters for the monitor subsystem.
#[derive(Debug, Default)]
pub struct MonitorStats {
    pub events_received: AtomicU64,
    pub files_scanned: AtomicU64,
    pub cache_hits: AtomicU64,
    pub threats_detected: AtomicU64,
    pub active: AtomicBool,
}

#[derive(Clone, Copy)]
struct SendHandle(HANDLE);
unsafe impl Send for SendHandle {}
unsafe impl Sync for SendHandle {}

/// Handle controlling active `ReadDirectoryChangesW` background threads.
pub struct MonitorHandle {
    stop_event: SendHandle,
    stopped: Arc<AtomicBool>,
    stats: Arc<MonitorStats>,
    threads: Vec<JoinHandle<()>>,
}

impl MonitorHandle {
    pub fn stats(&self) -> &Arc<MonitorStats> {
        &self.stats
    }

    pub fn is_running(&self) -> bool {
        self.stats.active.load(Ordering::Relaxed)
    }

    /// Signals all kernel-waiting watcher threads to wake and shut down cleanly.
    pub fn stop(mut self) {
        self.shutdown_internal();
    }

    fn shutdown_internal(&mut self) {
        if !self.stopped.swap(true, Ordering::SeqCst) {
            unsafe {
                SetEvent(self.stop_event.0);
            }
            for handle in self.threads.drain(..) {
                let _ = handle.join();
            }
            unsafe {
                CloseHandle(self.stop_event.0);
            }
            self.stats.active.store(false, Ordering::Relaxed);
        }
    }
}

impl Drop for MonitorHandle {
    fn drop(&mut self) {
        self.shutdown_internal();
    }
}

/// Starts zero-CPU-standby real-time monitoring over `config.directories`.
pub fn start_monitor<F>(
    config: MonitorConfig,
    engine: Arc<ScanEngine>,
    vault: Option<ShieldVault>,
    on_event: F,
) -> Result<MonitorHandle>
where
    F: Fn(MonitorEvent) + Send + Sync + 'static,
{
    if config.directories.is_empty() {
        return Err(MonitorError::NoDirectories);
    }

    // Validate directories upfront before spawning threads.
    for dir in &config.directories {
        if !dir.is_dir() {
            return Err(MonitorError::WatchInit {
                path: dir.display().to_string(),
                message: "path does not exist or is not a directory".into(),
            });
        }
    }

    let stop_raw = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if stop_raw.is_null() {
        return Err(MonitorError::EventInit("CreateEventW returned null".into()));
    }
    let stop_event = SendHandle(stop_raw);
    let stopped = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(MonitorStats::default());
    stats.active.store(true, Ordering::Relaxed);

    let callback = Arc::new(on_event);
    let mut threads = Vec::with_capacity(config.directories.len());

    for dir in config.directories.clone() {
        let cfg = config.clone();
        let eng = Arc::clone(&engine);
        let vlt = vault.clone();
        let st = Arc::clone(&stats);
        let cb = Arc::clone(&callback);
        let stop_flag = Arc::clone(&stopped);
        let stop_ev = stop_event;

        let watch_dir = dir.clone();
        let jh = std::thread::Builder::new()
            .name("shieldos-watch".into())
            .spawn(move || {
                watch_directory_loop(
                    &watch_dir,
                    &cfg,
                    &eng,
                    vlt.as_ref(),
                    &st,
                    &*cb,
                    stop_ev,
                    &stop_flag,
                );
            })
            .map_err(|e| MonitorError::WatchInit {
                path: dir.display().to_string(),
                message: e.to_string(),
            })?;
        threads.push(jh);
    }

    Ok(MonitorHandle {
        stop_event,
        stopped,
        stats,
        threads,
    })
}

#[allow(clippy::too_many_arguments)]
fn watch_directory_loop<F>(
    dir: &Path,
    cfg: &MonitorConfig,
    engine: &ScanEngine,
    vault: Option<&ShieldVault>,
    stats: &MonitorStats,
    on_event: &F,
    stop_event: SendHandle,
    stop_flag: &AtomicBool,
) where
    F: Fn(MonitorEvent),
{
    let wide: Vec<u16> = dir
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let dir_handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
            std::ptr::null_mut(),
        )
    };
    if dir_handle == INVALID_HANDLE_VALUE || dir_handle.is_null() {
        on_event(MonitorEvent {
            timestamp_unix: unix_now(),
            path: dir.to_path_buf(),
            action: "error".into(),
            report: None,
            quarantined: false,
            error: Some(format!("CreateFileW failed for {}", dir.display())),
        });
        return;
    }

    let io_event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if io_event.is_null() {
        unsafe { CloseHandle(dir_handle) };
        return;
    }

    let mut buffer = vec![0u32; READ_BUF_BYTES / 4];
    let mut debounce: HashMap<PathBuf, Instant> = HashMap::new();
    let notify_mask =
        FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE;

    while !stop_flag.load(Ordering::Acquire) {
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        overlapped.hEvent = io_event;

        let mut bytes_returned: u32 = 0;
        let issued = unsafe {
            ReadDirectoryChangesW(
                dir_handle,
                buffer.as_mut_ptr().cast(),
                READ_BUF_BYTES as u32,
                if cfg.recursive { 1 } else { 0 },
                notify_mask,
                &mut bytes_returned,
                &mut overlapped,
                None,
            )
        };

        if issued == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
                break;
            }
        }

        // Kernel sleep until a file event occurs OR stop_event is signaled: 0% CPU standby.
        let handles = [io_event, stop_event.0];
        let wait_res = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, u32::MAX) };
        if wait_res != WAIT_OBJECT_0 {
            unsafe {
                CancelIoEx(dir_handle, &overlapped);
            }
            break;
        }

        let mut transferred: u32 = 0;
        let ok = unsafe { GetOverlappedResult(dir_handle, &overlapped, &mut transferred, 0) };
        if ok == 0 || transferred == 0 {
            continue;
        }

        let raw_bytes =
            unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), transferred as usize) };
        parse_notify_records(
            dir,
            raw_bytes,
            cfg,
            engine,
            vault,
            stats,
            on_event,
            &mut debounce,
        );

        // Bound debounce map growth over long uptimes.
        if debounce.len() > 2048 {
            let now = Instant::now();
            debounce.retain(|_, ts| now.saturating_duration_since(*ts) < DEBOUNCE_WINDOW * 4);
        }
    }

    unsafe {
        CloseHandle(io_event);
        CloseHandle(dir_handle);
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_notify_records<F>(
    root: &Path,
    bytes: &[u8],
    cfg: &MonitorConfig,
    engine: &ScanEngine,
    vault: Option<&ShieldVault>,
    stats: &MonitorStats,
    on_event: &F,
    debounce: &mut HashMap<PathBuf, Instant>,
) where
    F: Fn(MonitorEvent),
{
    let mut offset = 0usize;
    loop {
        if offset + std::mem::size_of::<FILE_NOTIFY_INFORMATION>() > bytes.len() {
            break;
        }
        let info = unsafe { &*(bytes.as_ptr().add(offset).cast::<FILE_NOTIFY_INFORMATION>()) };
        let name_len_bytes = info.FileNameLength as usize;
        let name_start = offset + std::mem::offset_of!(FILE_NOTIFY_INFORMATION, FileName);
        if name_start + name_len_bytes <= bytes.len() {
            let utf16_slice = unsafe {
                std::slice::from_raw_parts(
                    bytes.as_ptr().add(name_start).cast::<u16>(),
                    name_len_bytes / 2,
                )
            };
            let rel = OsString::from_wide(utf16_slice);
            let full_path = root.join(rel);

            if matches!(
                info.Action,
                FILE_ACTION_ADDED | FILE_ACTION_MODIFIED | FILE_ACTION_RENAMED_NEW_NAME
            ) {
                let action_label = match info.Action {
                    FILE_ACTION_ADDED => "created",
                    FILE_ACTION_MODIFIED => "modified",
                    _ => "renamed",
                };
                handle_file_event(
                    &full_path,
                    action_label,
                    cfg,
                    engine,
                    vault,
                    stats,
                    on_event,
                    debounce,
                );
            }
        }

        if info.NextEntryOffset == 0 {
            break;
        }
        offset = offset.saturating_add(info.NextEntryOffset as usize);
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_file_event<F>(
    path: &Path,
    action: &str,
    cfg: &MonitorConfig,
    engine: &ScanEngine,
    vault: Option<&ShieldVault>,
    stats: &MonitorStats,
    on_event: &F,
    debounce: &mut HashMap<PathBuf, Instant>,
) where
    F: Fn(MonitorEvent),
{
    let path_lower = path.to_string_lossy().to_ascii_lowercase();
    if cfg.ignore_substrings.iter().any(|sub| path_lower.contains(sub)) {
        return;
    }
    if let Some(v) = vault {
        let vault_lower = v.root_dir().to_string_lossy().to_ascii_lowercase();
        if path_lower.starts_with(&vault_lower) {
            return;
        }
    }

    let now = Instant::now();
    if let Some(prev) = debounce.get(path)
        && now.saturating_duration_since(*prev) < DEBOUNCE_WINDOW
    {
        return;
    }
    debounce.insert(path.to_path_buf(), now);
    stats.events_received.fetch_add(1, Ordering::Relaxed);

    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    if !meta.is_file() {
        return;
    }
    let mtime_ns = modified_nanos(&meta);

    if let Some(v) = vault
        && let Ok(Some(cached)) = v.cache().lookup_fresh(
            path,
            meta.len(),
            mtime_ns,
            ENGINE_VERSION,
            engine.rules_version(),
        )
    {
        stats.cache_hits.fetch_add(1, Ordering::Relaxed);
        on_event(MonitorEvent {
            timestamp_unix: unix_now(),
            path: path.to_path_buf(),
            action: action.to_string(),
            report: Some(cached),
            quarantined: false,
            error: None,
        });
        return;
    }

    match engine.scan_file(path) {
        Ok(report) => {
            stats.files_scanned.fetch_add(1, Ordering::Relaxed);
            if let Some(v) = vault {
                let _ = v
                    .cache()
                    .record(&report, mtime_ns, ENGINE_VERSION, engine.rules_version());
            }

            let mut quarantined = false;
            if matches!(report.verdict, Verdict::Malicious | Verdict::Suspicious) {
                stats.threats_detected.fetch_add(1, Ordering::Relaxed);
                if cfg.auto_quarantine
                    && report.verdict == Verdict::Malicious
                    && let Some(v) = vault
                    && v.quarantine().quarantine_file(&report).is_ok()
                {
                    quarantined = true;
                }
            }

            on_event(MonitorEvent {
                timestamp_unix: unix_now(),
                path: path.to_path_buf(),
                action: action.to_string(),
                report: Some(report),
                quarantined,
                error: None,
            });
        }
        Err(e) => {
            on_event(MonitorEvent {
                timestamp_unix: unix_now(),
                path: path.to_path_buf(),
                action: action.to_string(),
                report: None,
                quarantined: false,
                error: Some(e.to_string()),
            });
        }
    }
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
    use shield_engine::rules::{PatternType, Rule, RuleSet};
    use shield_engine::{ScanOptions, Severity};
    use std::sync::mpsc;

    #[test]
    fn watches_directory_via_readdirectorychanges_and_stops_cleanly() {
        let base = std::env::temp_dir().join("shieldos_watch_test");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        let ruleset = RuleSet {
            version: "test".into(),
            rules: vec![Rule {
                id: "TEST-WATCH-001".into(),
                name: "Synthetic Watch Marker".into(),
                category: "test".into(),
                severity: Severity::Critical,
                score: 90,
                pattern_type: PatternType::Ascii,
                pattern: "SHIELDOS_WATCH_MARKER".into(),
                description: "Benign unit test token".into(),
            }],
        };
        let engine = Arc::new(ScanEngine::new(ruleset, ScanOptions::default()).unwrap());
        let cfg = MonitorConfig {
            directories: vec![base.clone()],
            recursive: false,
            auto_quarantine: false,
            ..MonitorConfig::default()
        };

        let (tx, rx) = mpsc::channel();
        let handle = start_monitor(cfg, engine, None, move |ev| {
            let _ = tx.send(ev);
        })
        .unwrap();

        // Give the watcher thread a moment to enter WaitForMultipleObjects
        std::thread::sleep(Duration::from_millis(100));

        let test_file = base.join("dropped_sample.txt");
        std::fs::write(&test_file, b"payload_SHIELDOS_WATCH_MARKER_end").unwrap();

        let ev = rx.recv_timeout(Duration::from_secs(4)).expect("watcher should report event");
        assert_eq!(ev.path, test_file);
        let rep = ev.report.expect("event should include scan report");
        assert_eq!(rep.verdict, Verdict::Malicious);

        handle.stop();
        let _ = std::fs::remove_dir_all(&base);
    }
}
