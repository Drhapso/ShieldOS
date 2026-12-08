#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use clap::Parser;
use shield_engine::{RuleSet, ScanEngine, ScanOptions, ThreatIntelProvider, Verdict};
use shield_intel::{CompositeIntelProvider, load_local_feed_for_vault};
use shield_monitor::{
    AnalysisPopup, MonitorConfig, ServiceLogEvent, acquire_service_instance_guard,
    append_service_event, create_stop_signal, set_below_normal_priority,
    start_clipboard_monitor_with_lifecycle, start_monitor,
};
use shield_vault::ShieldVault;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Parser)]
#[command(name = "shieldos-service")]
struct ServiceArgs {
    #[arg(long)]
    vault_dir: Option<PathBuf>,

    #[arg(long)]
    watch_dir: Vec<PathBuf>,

    #[arg(long)]
    offline: bool,

    #[arg(long)]
    auto_quarantine: bool,
}

fn main() {
    let args = ServiceArgs::parse();
    let Some(_instance_guard) = acquire_service_instance_guard() else {
        return;
    };

    let _ = set_below_normal_priority();

    let Ok(stop_signal) = create_stop_signal() else {
        return;
    };

    let vault_dir = match args.vault_dir {
        Some(ref dir) => dir.clone(),
        None => std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("ShieldOS")
            .join("vault"),
    };
    if std::fs::create_dir_all(&vault_dir).is_err() {
        return;
    }

    let local_feed = load_local_feed_for_vault(&vault_dir);
    let provider: Option<Arc<dyn ThreatIntelProvider>> = if args.offline {
        None
    } else {
        Some(Arc::new(CompositeIntelProvider::open_lock_free(&vault_dir)))
    };

    let mut engine = ScanEngine::new(
        RuleSet::builtin(),
        ScanOptions {
            threads: 2,
            ..ScanOptions::default()
        },
    )
    .expect("built-in rules must compile");
    engine.set_local_intel(local_feed.clone());
    if let Some(ref prov) = provider {
        engine.set_intel_provider(Arc::clone(prov));
    }
    let engine = Arc::new(engine);

    // 1. Start zero-CPU clipboard URL listener with instant EVA-style floating loading popup.
    let active_popups: Arc<Mutex<HashMap<String, AnalysisPopup>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let popups_on_start = Arc::clone(&active_popups);
    let popups_on_done = Arc::clone(&active_popups);
    let clip_vault_dir = vault_dir.clone();

    let clip_handle = start_clipboard_monitor_with_lifecycle(
        local_feed,
        provider,
        move |url| {
            if let Some(popup) = AnalysisPopup::show_loading(
                "Analizando enlace copiado...",
                url,
                "Cotejando con repositorios locales, URLhaus, ThreatFox, OTX y VT...",
            ) && let Ok(mut map) = popups_on_start.lock()
                && let Some(old) = map.insert(url.to_string(), popup)
            {
                old.close();
            }
        },
        move |ev| {
            let rep = &ev.report;
            let log_ev = ServiceLogEvent {
                timestamp_unix: ev.timestamp_unix,
                kind: "clipboard_url".into(),
                target: rep.url.clone(),
                verdict: rep.verdict,
                risk_score: rep.risk_score,
                reliability_score: rep.intel.reliability_score,
                summary: rep.intel.summary.clone(),
            };
            append_service_event(&clip_vault_dir, &log_ev);

            let (title, close_ms) = match rep.verdict {
                Verdict::Malicious => (
                    format!("AMENAZA DETECTADA · Riesgo {}/100", rep.risk_score),
                    6000,
                ),
                Verdict::Suspicious => (
                    format!("ENLACE SOSPECHOSO · Riesgo {}/100", rep.risk_score),
                    5000,
                ),
                Verdict::Clean | Verdict::Skipped => (
                    format!("Enlace verificado · Fiabilidad {}/100", rep.intel.reliability_score),
                    2800,
                ),
            };

            let maybe_popup = popups_on_done
                .lock()
                .ok()
                .and_then(|mut map| map.remove(&rep.url));

            if let Some(popup) = maybe_popup {
                popup.finish_and_autoclose(
                    rep.verdict,
                    &title,
                    &rep.url,
                    &rep.intel.summary,
                    close_ms,
                );
            } else if matches!(rep.verdict, Verdict::Malicious | Verdict::Suspicious)
                && let Some(popup) = AnalysisPopup::show_loading(
                    &title,
                    &rep.url,
                    &rep.intel.summary,
                )
            {
                popup.finish_and_autoclose(
                    rep.verdict,
                    &title,
                    &rep.url,
                    &rep.intel.summary,
                    close_ms,
                );
            }
        },
    )
    .ok();

    // 2. Start zero-CPU directory standby monitor (ReadDirectoryChangesW).
    let watch_dirs = if args.watch_dir.is_empty() {
        default_watch_dirs()
    } else {
        args.watch_dir
            .into_iter()
            .filter(|d| d.is_dir())
            .collect()
    };

    let fs_vault_dir = vault_dir.clone();
    let auto_quarantine = args.auto_quarantine;
    let fs_handle = if !watch_dirs.is_empty() {
        let mut cfg = MonitorConfig {
            directories: watch_dirs,
            recursive: true,
            auto_quarantine: false,
            ..MonitorConfig::default()
        };
        cfg.ignore_substrings
            .push(fs_vault_dir.to_string_lossy().to_ascii_lowercase());
        start_monitor(cfg, engine, None, move |ev| {
            let Some(ref rep) = ev.report else {
                return;
            };
            if rep.cached {
                return;
            }
            let mut quarantined = ev.quarantined;
            if auto_quarantine
                && rep.verdict == Verdict::Malicious
                && let Ok(v) = ShieldVault::open_at(&fs_vault_dir)
                && v.quarantine().quarantine_file(rep).is_ok()
            {
                quarantined = true;
            }
            let log_ev = ServiceLogEvent {
                timestamp_unix: ev.timestamp_unix,
                kind: "file".into(),
                target: rep.path.display().to_string(),
                verdict: rep.verdict,
                risk_score: rep.risk_score,
                reliability_score: rep.intel.reliability_score,
                summary: rep.intel.summary.clone(),
            };
            append_service_event(&fs_vault_dir, &log_ev);

            if matches!(rep.verdict, Verdict::Malicious | Verdict::Suspicious) {
                let title = if quarantined {
                    format!("Amenaza en cuarentena · Riesgo {}/100", rep.risk_score)
                } else {
                    format!("Archivo sospechoso · Riesgo {}/100", rep.risk_score)
                };
                if let Some(popup) = AnalysisPopup::show_loading(
                    &title,
                    &rep.path.display().to_string(),
                    &rep.intel.summary,
                ) {
                    popup.finish_and_autoclose(
                        rep.verdict,
                        &title,
                        &rep.path.display().to_string(),
                        &rep.intel.summary,
                        6000,
                    );
                }
            }
        })
        .ok()
    } else {
        None
    };

    append_service_event(
        &vault_dir,
        &ServiceLogEvent {
            timestamp_unix: unix_now(),
            kind: "service".into(),
            target: "shieldos-service".into(),
            verdict: Verdict::Clean,
            risk_score: 0,
            reliability_score: 100,
            summary: "Background clipboard & file standby service started.".into(),
        },
    );

    stop_signal.wait_forever();

    if let Some(h) = clip_handle {
        h.stop();
    }
    if let Some(h) = fs_handle {
        h.stop();
    }
}

fn default_watch_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(profile) = std::env::var_os("USERPROFILE").map(PathBuf::from) {
        for sub in ["Downloads", "Desktop"] {
            let p = profile.join(sub);
            if p.is_dir() {
                dirs.push(p);
            }
        }
    }
    dirs
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
