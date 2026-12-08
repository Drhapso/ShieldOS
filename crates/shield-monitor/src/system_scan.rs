//! Fast system & running services scanner for cryptominers and active malware.
//! Enumerates active Windows processes (ToolHelp32), running SCM services (`EnumServicesStatusExW`),
//! and startup persistence (`Run` keys), then correlates every unique binary and command line
//! against `ScanEngine` + trusted Threat Intelligence repositories.

use serde::{Deserialize, Serialize};
use shield_engine::scanner::modified_nanos;
use shield_engine::{
    ENGINE_VERSION, Finding, ScanEngine, ScanReport, Verdict, analyze_cmdline_with_ai,
};
use shield_vault::ShieldVault;
use std::collections::{BTreeMap, HashSet};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Instant;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_MORE_DATA, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ, RegCloseKey, RegEnumValueW,
    RegOpenKeyExW,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW,
    OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW, SC_ENUM_PROCESS_INFO,
    SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_QUERY_CONFIG, SERVICE_WIN32,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunningProcess {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub exe_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunningService {
    pub service_name: String,
    pub display_name: String,
    pub pid: u32,
    pub binary_cmdline: String,
    pub exe_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeAlert {
    pub source_kind: String,
    pub name: String,
    pub pid: u32,
    pub command_line: String,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuickScanReport {
    pub processes_inspected: usize,
    pub services_inspected: usize,
    pub startup_entries_inspected: usize,
    pub unique_binaries_scanned: usize,
    pub cache_hits: usize,
    pub clean_count: usize,
    pub suspicious_count: usize,
    pub malicious_count: usize,
    pub duration_ms: u64,
    pub runtime_alerts: Vec<RuntimeAlert>,
    pub binary_reports: Vec<ScanReport>,
}

/// Enumerates all currently running Windows processes and resolves their image paths where permitted.
pub fn enumerate_running_processes() -> Vec<RunningProcess> {
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return Vec::new();
    }

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut out = Vec::new();

    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            let name = utf16_cstr(&entry.szExeFile);
            let pid = entry.th32ProcessID;
            let exe_path = if pid > 4 {
                query_process_image_path(pid)
            } else {
                None
            };
            out.push(RunningProcess {
                pid,
                parent_pid: entry.th32ParentProcessID,
                name,
                exe_path,
            });
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }

    unsafe {
        CloseHandle(snap);
    }
    out
}

fn query_process_image_path(pid: u32) -> Option<PathBuf> {
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return None;
    }
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) };
    unsafe {
        CloseHandle(h);
    }
    if ok == 0 || len == 0 {
        return None;
    }
    Some(PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
}

/// Enumerates all active Win32 services via Windows Service Control Manager (`SCM`).
pub fn enumerate_running_services() -> Vec<RunningService> {
    let scm = unsafe {
        OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_ENUMERATE_SERVICE,
        )
    };
    if scm.is_null() {
        return Vec::new();
    }

    let mut bytes_needed: u32 = 0;
    let mut services_returned: u32 = 0;
    let mut resume_handle: u32 = 0;

    unsafe {
        EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_ACTIVE,
            std::ptr::null_mut(),
            0,
            &mut bytes_needed,
            &mut services_returned,
            &mut resume_handle,
            std::ptr::null(),
        );
    }

    if bytes_needed == 0 {
        unsafe {
            CloseServiceHandle(scm);
        }
        return Vec::new();
    }

    let mut buf = vec![0u8; bytes_needed as usize];
    let ok = unsafe {
        EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_ACTIVE,
            buf.as_mut_ptr(),
            bytes_needed,
            &mut bytes_needed,
            &mut services_returned,
            &mut resume_handle,
            std::ptr::null(),
        )
    };
    if ok == 0 && unsafe { windows_sys::Win32::Foundation::GetLastError() } != ERROR_MORE_DATA {
        unsafe {
            CloseServiceHandle(scm);
        }
        return Vec::new();
    }

    let slice = unsafe {
        std::slice::from_raw_parts(
            buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(),
            services_returned as usize,
        )
    };

    let mut out = Vec::with_capacity(slice.len());
    for item in slice {
        let service_name = utf16_ptr(item.lpServiceName);
        let display_name = utf16_ptr(item.lpDisplayName);
        let pid = item.ServiceStatusProcess.dwProcessId;
        let binary_cmdline = query_service_cmdline(scm, item.lpServiceName).unwrap_or_default();
        let exe_path = parse_executable_from_cmdline(&binary_cmdline);
        out.push(RunningService {
            service_name,
            display_name,
            pid,
            binary_cmdline,
            exe_path,
        });
    }

    unsafe {
        CloseServiceHandle(scm);
    }
    out
}

fn query_service_cmdline(
    scm: windows_sys::Win32::System::Services::SC_HANDLE,
    service_name_ptr: *const u16,
) -> Option<String> {
    let svc = unsafe { OpenServiceW(scm, service_name_ptr, SERVICE_QUERY_CONFIG) };
    if svc.is_null() {
        return None;
    }

    let mut needed: u32 = 0;
    unsafe {
        QueryServiceConfigW(svc, std::ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        unsafe {
            CloseServiceHandle(svc);
        }
        return None;
    }

    let mut buf = vec![0u8; needed as usize];
    let ok = unsafe {
        QueryServiceConfigW(
            svc,
            buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>(),
            needed,
            &mut needed,
        )
    };
    let result = if ok != 0 {
        let cfg = unsafe { &*(buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>()) };
        Some(utf16_ptr(cfg.lpBinaryPathName))
    } else {
        None
    };

    unsafe {
        CloseServiceHandle(svc);
    }
    result
}

/// Enumerates startup Run entries from both `HKCU` and `HKLM`.
pub fn collect_startup_run_entries() -> Vec<(String, String, Option<PathBuf>)> {
    let mut entries = Vec::new();
    let subkey = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    read_run_hive(HKEY_CURRENT_USER, "HKCU", subkey, &mut entries);
    read_run_hive(HKEY_LOCAL_MACHINE, "HKLM", subkey, &mut entries);
    entries
}

fn read_run_hive(
    hive: HKEY,
    hive_label: &str,
    subkey: &str,
    out: &mut Vec<(String, String, Option<PathBuf>)>,
) {
    let sub_w = to_wide(subkey);
    let mut hkey: HKEY = std::ptr::null_mut();
    if unsafe { RegOpenKeyExW(hive, sub_w.as_ptr(), 0, KEY_READ, &mut hkey) } != 0 {
        return;
    }

    let mut idx = 0u32;
    loop {
        let mut name_buf = vec![0u16; 256];
        let mut name_len = name_buf.len() as u32;
        let mut data_buf = vec![0u8; 2048];
        let mut data_len = data_buf.len() as u32;
        let mut reg_type = 0u32;

        let res = unsafe {
            RegEnumValueW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                &mut reg_type,
                data_buf.as_mut_ptr(),
                &mut data_len,
            )
        };
        if res != 0 {
            break;
        }
        idx += 1;

        if reg_type == REG_SZ && data_len >= 2 {
            let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let u16_slice = unsafe {
                std::slice::from_raw_parts(
                    data_buf.as_ptr().cast::<u16>(),
                    (data_len as usize) / 2,
                )
            };
            let val = utf16_cstr(u16_slice);
            let exe = parse_executable_from_cmdline(&val);
            out.push((format!("{hive_label}\\{name}"), val, exe));
        }
    }

    unsafe {
        RegCloseKey(hkey);
    }
}

/// Runs a fast, repository-backed security sweep across running Windows services, active processes,
/// startup Run entries, and shallow hot drop directories (`Downloads` / `%TEMP%`).
pub fn run_quick_system_scan(
    engine: &ScanEngine,
    vault: Option<&ShieldVault>,
    use_cache: bool,
) -> QuickScanReport {
    let start = Instant::now();
    let processes = enumerate_running_processes();
    let services = enumerate_running_services();
    let startup_entries = collect_startup_run_entries();

    let mut runtime_alerts = Vec::new();
    let mut unique_paths: BTreeMap<String, PathBuf> = BTreeMap::new();

    for svc in &services {
        let findings =
            analyze_cmdline_with_ai(&svc.service_name, &svc.binary_cmdline, svc.exe_path.as_deref());
        if !findings.is_empty() {
            runtime_alerts.push(RuntimeAlert {
                source_kind: "service".into(),
                name: svc.service_name.clone(),
                pid: svc.pid,
                command_line: svc.binary_cmdline.clone(),
                findings,
            });
        }
        if let Some(ref p) = svc.exe_path
            && p.is_file()
        {
            insert_unique(&mut unique_paths, p);
        }
    }

    for proc_info in &processes {
        let path_str = proc_info
            .exe_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let findings = analyze_cmdline_with_ai(
            &proc_info.name,
            &format!("{} {}", proc_info.name, path_str),
            proc_info.exe_path.as_deref(),
        );
        if !findings.is_empty() {
            runtime_alerts.push(RuntimeAlert {
                source_kind: "process".into(),
                name: proc_info.name.clone(),
                pid: proc_info.pid,
                command_line: path_str,
                findings,
            });
        }
        if let Some(ref p) = proc_info.exe_path
            && p.is_file()
        {
            insert_unique(&mut unique_paths, p);
        }
    }

    for (name, cmdline, exe_opt) in &startup_entries {
        let findings = analyze_cmdline_with_ai(name, cmdline, exe_opt.as_deref());
        if !findings.is_empty() {
            runtime_alerts.push(RuntimeAlert {
                source_kind: "startup".into(),
                name: name.clone(),
                pid: 0,
                command_line: cmdline.clone(),
                findings,
            });
        }
        if let Some(p) = exe_opt
            && p.is_file()
        {
            insert_unique(&mut unique_paths, p);
        }
    }

    // Also include shallow top-level binaries/scripts in volatile user folders (%TEMP% and Downloads).
    for hot_dir in hot_drop_directories() {
        collect_shallow_executables(&hot_dir, &mut unique_paths, 80);
    }

    let targets: Vec<PathBuf> = unique_paths.into_values().collect();
    let mut binary_reports = Vec::with_capacity(targets.len());
    let mut cache_hits = 0usize;
    let mut clean_count = 0usize;
    let mut suspicious_count = 0usize;
    let mut malicious_count = 0usize;

    for path in targets {
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        let mtime_ns = modified_nanos(&meta);

        let report_opt = if use_cache
            && let Some(v) = vault
            && let Ok(Some(hit)) = v.cache().lookup_fresh(
                &path,
                meta.len(),
                mtime_ns,
                ENGINE_VERSION,
                engine.rules_version(),
            ) {
            cache_hits += 1;
            Some(hit)
        } else if let Ok(rep) = engine.scan_file(&path) {
            if let Some(v) = vault {
                let _ = v
                    .cache()
                    .record(&rep, mtime_ns, ENGINE_VERSION, engine.rules_version());
            }
            Some(rep)
        } else {
            None
        };

        if let Some(rep) = report_opt {
            match rep.verdict {
                Verdict::Clean => clean_count += 1,
                Verdict::Suspicious => suspicious_count += 1,
                Verdict::Malicious => malicious_count += 1,
                Verdict::Skipped => {}
            }
            binary_reports.push(rep);
        }
    }

    // Adaptive host behavioral baseline check & learning (reuses PE Authenticode status without extra I/O)
    if let Some(v) = vault {
        let signed_by_path: BTreeMap<String, bool> = binary_reports
            .iter()
            .map(|r| {
                let signed = r.pe.as_ref().map(|p| p.has_authenticode_table).unwrap_or(false);
                (r.path.to_string_lossy().to_ascii_lowercase(), signed)
            })
            .collect();
        let baseline = v.baseline();
        let mut observations: Vec<(&str, &Path, bool)> = Vec::new();
        for proc_info in &processes {
            if let Some(ref exe) = proc_info.exe_path {
                let p_low = exe.to_string_lossy().to_ascii_lowercase();
                let signed = signed_by_path.get(&p_low).copied().unwrap_or(false);
                if let Some(anom) = baseline.assess_anomaly(&proc_info.name, exe, signed) {
                    if let Some(existing) = runtime_alerts
                        .iter_mut()
                        .find(|a| a.source_kind == "process" && a.pid == proc_info.pid)
                    {
                        existing.findings.push(anom);
                    } else {
                        runtime_alerts.push(RuntimeAlert {
                            source_kind: "process".into(),
                            name: proc_info.name.clone(),
                            pid: proc_info.pid,
                            command_line: exe.display().to_string(),
                            findings: vec![anom],
                        });
                    }
                } else {
                    observations.push((proc_info.name.as_str(), exe.as_path(), signed));
                }
            }
        }
        let _ = baseline.record_batch(&observations);
    }

    // Count critical runtime alerts (e.g., miner cmdlines) toward threat totals if not already flagged.
    let mut seen_alert_paths: HashSet<String> = binary_reports
        .iter()
        .filter(|r| matches!(r.verdict, Verdict::Malicious | Verdict::Suspicious))
        .map(|r| r.path.to_string_lossy().to_ascii_lowercase())
        .collect();
    for alert in &runtime_alerts {
        let key = alert.command_line.to_ascii_lowercase();
        if !seen_alert_paths.contains(&key) {
            let max_score: u16 = alert.findings.iter().map(|f| f.score as u16).sum();
            if max_score >= 70 {
                malicious_count += 1;
            } else {
                suspicious_count += 1;
            }
            seen_alert_paths.insert(key);
        }
    }

    // Sort detections first so suspicious/malicious binaries surface immediately.
    binary_reports.sort_by_key(|a| std::cmp::Reverse(a.risk_score));

    QuickScanReport {
        processes_inspected: processes.len(),
        services_inspected: services.len(),
        startup_entries_inspected: startup_entries.len(),
        unique_binaries_scanned: binary_reports.len(),
        cache_hits,
        clean_count,
        suspicious_count,
        malicious_count,
        duration_ms: start.elapsed().as_millis() as u64,
        runtime_alerts,
        binary_reports,
    }
}

fn hot_drop_directories() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(profile) = std::env::var_os("USERPROFILE").map(PathBuf::from) {
        let dl = profile.join("Downloads");
        if dl.is_dir() {
            dirs.push(dl);
        }
    }
    let tmp = std::env::temp_dir();
    if tmp.is_dir() {
        dirs.push(tmp);
    }
    dirs
}

fn collect_shallow_executables(dir: &Path, map: &mut BTreeMap<String, PathBuf>, cap: usize) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut added = 0usize;
    for ent in rd.flatten() {
        if added >= cap {
            break;
        }
        let path = ent.path();
        if !path.is_file() {
            continue;
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if matches!(
            ext.as_str(),
            "exe" | "dll" | "scr" | "ps1" | "bat" | "cmd" | "vbs" | "hta" | "msi"
        ) {
            insert_unique(map, &path);
            added += 1;
        }
    }
}

fn insert_unique(map: &mut BTreeMap<String, PathBuf>, path: &Path) {
    let key = path.to_string_lossy().to_ascii_lowercase();
    map.entry(key).or_insert_with(|| path.to_path_buf());
}

/// Parses an executable path from a Windows service `lpBinaryPathName` or Run registry command line.
pub fn parse_executable_from_cmdline(cmdline: &str) -> Option<PathBuf> {
    let trimmed = cmdline.trim();
    if trimmed.is_empty() {
        return None;
    }

    let raw_candidate = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or("").trim()
    } else {
        // Unquoted path: try progressively matching `.exe` boundary to preserve spaces like `C:\Program Files\...`
        let lower = trimmed.to_ascii_lowercase();
        if let Some(idx) = lower.find(".exe") {
            &trimmed[..idx + 4]
        } else {
            trimmed.split_whitespace().next().unwrap_or("")
        }
    };

    if raw_candidate.is_empty() {
        return None;
    }

    let expanded = normalize_system_root(raw_candidate);
    Some(PathBuf::from(expanded))
}

fn normalize_system_root(raw: &str) -> String {
    let win_dir = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    let lower = raw.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("\\systemroot\\") {
        format!("{win_dir}\\{}", &raw["\\systemroot\\".len()..raw.len().min("\\systemroot\\".len() + rest.len())])
    } else if let Some(rest) = lower.strip_prefix("system32\\") {
        format!("{win_dir}\\System32\\{}", &raw["system32\\".len()..raw.len().min("system32\\".len() + rest.len())])
    } else if lower.contains("%systemroot%") {
        let idx = lower.find("%systemroot%").unwrap_or(0);
        format!("{}{win_dir}{}", &raw[..idx], &raw[idx + "%systemroot%".len()..])
    } else {
        raw.to_string()
    }
}

fn utf16_cstr(slice: &[u16]) -> String {
    let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..len])
}

fn utf16_ptr(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < 4096 && unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice)
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_service_binary_paths_cleanly() {
        assert_eq!(
            parse_executable_from_cmdline(r#""C:\Program Files\App\svc.exe" --flag"#),
            Some(PathBuf::from(r"C:\Program Files\App\svc.exe"))
        );
        assert_eq!(
            parse_executable_from_cmdline(r"C:\Windows\system32\svchost.exe -k netsvcs"),
            Some(PathBuf::from(r"C:\Windows\system32\svchost.exe"))
        );
    }

    #[test]
    fn enumerates_live_processes_and_services() {
        let procs = enumerate_running_processes();
        let svcs = enumerate_running_services();
        assert!(!procs.is_empty());
        assert!(!svcs.is_empty());
    }
}
