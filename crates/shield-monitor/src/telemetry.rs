use serde::{Deserialize, Serialize};
use windows_sys::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Threading::{
    BELOW_NORMAL_PRIORITY_CLASS, GetCurrentProcess, SetPriorityClass,
};

/// Live process memory snapshot retrieved from Windows `GetProcessMemoryInfo`.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct ProcessMemorySnapshot {
    pub working_set_bytes: usize,
    pub peak_working_set_bytes: usize,
    pub private_usage_bytes: usize,
}

impl ProcessMemorySnapshot {
    pub fn working_set_mb(self) -> f64 {
        self.working_set_bytes as f64 / (1024.0 * 1024.0)
    }

    pub fn private_mb(self) -> f64 {
        self.private_usage_bytes as f64 / (1024.0 * 1024.0)
    }
}

/// Samples the current process's Working Set and private pagefile usage.
pub fn sample_process_memory() -> ProcessMemorySnapshot {
    let mut counters: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
    counters.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    let ok = unsafe {
        GetProcessMemoryInfo(
            GetCurrentProcess(),
            &mut counters,
            std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        )
    };
    if ok == 0 {
        return ProcessMemorySnapshot::default();
    }
    ProcessMemorySnapshot {
        working_set_bytes: counters.WorkingSetSize,
        peak_working_set_bytes: counters.PeakWorkingSetSize,
        private_usage_bytes: counters.PagefileUsage,
    }
}

/// Lowers process scheduling priority to `BELOW_NORMAL_PRIORITY_CLASS` so background
/// monitoring and scanning never contend with interactive foreground applications.
pub fn set_below_normal_priority() -> bool {
    unsafe { SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS) != 0 }
}
