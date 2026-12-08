//! ShieldOS Monitor: zero-CPU-standby real-time file monitoring (`ReadDirectoryChangesW`),
//! clipboard URL listener (`AddClipboardFormatListener`), Windows startup registration, and telemetry.

pub mod clipboard;
pub mod error;
pub mod popup;
pub mod startup;
pub mod system_scan;
pub mod telemetry;
pub mod watcher;

pub use clipboard::{
    ClipboardHandle, ClipboardUrlEvent, start_clipboard_monitor,
    start_clipboard_monitor_with_lifecycle,
};
pub use error::{MonitorError, Result};
pub use popup::AnalysisPopup;
pub use startup::{
    ServiceInstanceGuard, ServiceLogEvent, StopSignal, acquire_service_instance_guard,
    append_service_event, create_stop_signal, install_startup_entry, is_service_running,
    query_startup_entry, read_service_events, remove_startup_entry, show_threat_balloon,
    signal_running_service_stop,
};
pub use system_scan::{
    QuickScanReport, RunningProcess, RunningService, RuntimeAlert, collect_startup_run_entries,
    enumerate_running_processes, enumerate_running_services, run_quick_system_scan,
};
pub use telemetry::{ProcessMemorySnapshot, sample_process_memory, set_below_normal_priority};
pub use watcher::{MonitorConfig, MonitorEvent, MonitorHandle, MonitorStats, start_monitor};
