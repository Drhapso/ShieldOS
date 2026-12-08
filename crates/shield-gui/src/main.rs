#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui::{
    self, Align, Color32, CornerRadius, FontId, Frame, Layout, Margin, RichText, ScrollArea,
    Stroke, Vec2,
};
use shield_engine::scanner::modified_nanos;
use shield_engine::{
    DirectoryScanSummary, ENGINE_VERSION, MatchStatus, RuleSet, ScanEngine, ScanOptions,
    ScanReport, ThreatIntelProvider, UrlScanReport, Verdict, evaluate_url_intel,
};
use shield_intel::{
    AiExplanation, CompositeIntelProvider, IntelKeysConfig, SyncSummary, WinHttpClient,
    explain_report, load_local_feed_for_vault, sync_public_feeds,
};
use shield_monitor::{
    MonitorConfig, MonitorEvent, MonitorHandle, QuickScanReport, RuntimeAlert, ServiceLogEvent,
    install_startup_entry, is_service_running, query_startup_entry, read_service_events,
    remove_startup_entry, run_quick_system_scan, sample_process_memory, set_below_normal_priority,
    signal_running_service_stop, start_monitor,
};
use shield_vault::{QuarantineEntry, ShieldVault};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// Dark Crimson & Amber Tactical HUD Palette (original ShieldOS 3D relief theme)
const BG_CANVAS: Color32 = Color32::from_rgb(15, 13, 13); // #0F0D0D Deep Carbon Base
const BG_CARD: Color32 = Color32::from_rgb(27, 21, 20); // #1B1514 Raised 3D Card Surface
const BG_SUBTLE: Color32 = Color32::from_rgb(38, 26, 24); // #261A18 Interactive Row Surface
const BORDER_LIGHT: Color32 = Color32::from_rgb(112, 34, 26); // #70221A Crisp Crimson Wireframe
const TEXT_PRIMARY: Color32 = Color32::from_rgb(255, 244, 238); // #FFF4EE High-Contrast Ivory
const TEXT_BODY: Color32 = Color32::from_rgb(232, 210, 200); // #E8D2C8 Warm Ivory Body Text
const TEXT_MUTED: Color32 = Color32::from_rgb(232, 126, 76); // #E87E4C Warm Technical Orange

const ACCENT_CRIMSON: Color32 = Color32::from_rgb(220, 38, 28); // #DC261C Primary Crimson Accent
const ACCENT_EMBER: Color32 = Color32::from_rgb(255, 128, 46); // #FF802E Interactive Hover Ember
const ACCENT_AMBER: Color32 = Color32::from_rgb(255, 184, 28); // #FFB81C Caution Amber Accent
const ACCENT_EMERALD: Color32 = Color32::from_rgb(46, 232, 92); // #2EE85C Verified Emerald

const PASTEL_GREEN_BG: Color32 = Color32::from_rgb(16, 44, 24); // #102C18 Clean Pill Fill
const PASTEL_GREEN_FG: Color32 = ACCENT_EMERALD;
const PASTEL_YELLOW_BG: Color32 = Color32::from_rgb(54, 36, 8); // #362408 Caution Pill Fill
const PASTEL_YELLOW_FG: Color32 = ACCENT_AMBER;
const PASTEL_RED_BG: Color32 = Color32::from_rgb(66, 14, 14); // #420E0E Critical Alert Fill
const PASTEL_RED_FG: Color32 = Color32::from_rgb(255, 78, 66); // #FF4E42 Critical Alert Text
const PASTEL_BLUE_BG: Color32 = Color32::from_rgb(48, 24, 14); // #30180E Telemetry Tag Fill
const PASTEL_BLUE_FG: Color32 = ACCENT_EMBER;

#[derive(PartialEq, Eq, Clone, Copy)]
enum Tab {
    Scan,
    Monitor,
    Vault,
}

enum ScanMessage {
    Finished(Result<DirectoryScanSummary, String>),
    SyncFinished(Result<SyncSummary, String>),
    UrlFinished(UrlScanReport),
    QuickScanFinished(QuickScanReport),
    ExplainFinished(AiExplanation),
}

struct ShieldApp {
    tab: Tab,
    engine: Arc<ScanEngine>,
    vault: Option<ShieldVault>,
    target_path: String,
    url_input: String,
    last_url_report: Option<UrlScanReport>,
    scanning: bool,
    syncing_intel: bool,
    live_intel: bool,
    scan_rx: Option<Receiver<ScanMessage>>,
    last_summary: Option<DirectoryScanSummary>,
    last_runtime_alerts: Vec<RuntimeAlert>,
    last_ai_explanation: Option<AiExplanation>,
    selected_report: Option<usize>,
    status_note: String,
    filter_threats_only: bool,

    // Real-time monitor & background startup service state
    watch_dir_input: String,
    watch_dirs: Vec<PathBuf>,
    auto_quarantine: bool,
    monitor_handle: Option<MonitorHandle>,
    monitor_events: Arc<Mutex<Vec<MonitorEvent>>>,
    service_running: bool,
    startup_registered: bool,
    service_events: Vec<ServiceLogEvent>,

    // Vault state
    quarantine_items: Vec<QuarantineEntry>,
    cache_entries: u64,
    pending_purge_id: Option<String>,

    // Minimalist bottom-right floating status notice card
    popup_visible: bool,
    popup_loading: bool,
    popup_verdict: Option<Verdict>,
    popup_title: String,
    popup_message: String,
    popup_guidance: String,
    popup_started_at: Instant,
    popup_dismiss_at: Option<Instant>,
}

impl ShieldApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        configure_minimalist_visuals(&cc.egui_ctx);
        let _ = set_below_normal_priority();

        let vault = ShieldVault::open_default().ok();
        let mut engine = ScanEngine::with_defaults().expect("built-in engine rules valid");
        if let Some(ref v) = vault {
            engine.set_local_intel(load_local_feed_for_vault(v.root_dir()));
        }
        let engine = Arc::new(engine);

        let default_target = std::env::var_os("USERPROFILE")
            .map(|p| PathBuf::from(p).join("Downloads"))
            .filter(|p| p.exists())
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from("C:\\")));

        let mut app = Self {
            tab: Tab::Scan,
            engine,
            vault,
            target_path: default_target.display().to_string(),
            url_input: String::new(),
            last_url_report: None,
            scanning: false,
            syncing_intel: false,
            live_intel: true,
            scan_rx: None,
            last_summary: None,
            last_runtime_alerts: Vec::new(),
            last_ai_explanation: None,
            selected_report: None,
            status_note: "Ready. Standby uses zero CPU polling.".into(),
            filter_threats_only: false,
            watch_dir_input: default_target.display().to_string(),
            watch_dirs: vec![default_target],
            auto_quarantine: false,
            monitor_handle: None,
            monitor_events: Arc::new(Mutex::new(Vec::new())),
            service_running: is_service_running(),
            startup_registered: query_startup_entry().is_some(),
            service_events: Vec::new(),
            quarantine_items: Vec::new(),
            cache_entries: 0,
            pending_purge_id: None,
            popup_visible: false,
            popup_loading: false,
            popup_verdict: None,
            popup_title: String::new(),
            popup_message: String::new(),
            popup_guidance: String::new(),
            popup_started_at: Instant::now(),
            popup_dismiss_at: None,
        };
        app.refresh_vault_state();
        app.refresh_service_state();
        app
    }

    fn refresh_service_state(&mut self) {
        self.service_running = is_service_running();
        self.startup_registered = query_startup_entry().is_some();
        if let Some(ref vault) = self.vault {
            self.service_events = read_service_events(vault.root_dir(), 40);
        }
    }

    fn refresh_vault_state(&mut self) {
        if let Some(ref vault) = self.vault {
            self.quarantine_items = vault.quarantine().list_entries().unwrap_or_default();
            self.cache_entries = vault.cache().stats().map(|s| s.entry_count).unwrap_or(0);
        }
    }

    fn start_scan(&mut self, ctx: &egui::Context, path: PathBuf, no_cache: bool) {
        if self.scanning {
            return;
        }
        if !path.exists() {
            self.status_note = format!("Target does not exist: {}", path.display());
            return;
        }

        self.scanning = true;
        self.selected_report = None;
        self.last_runtime_alerts.clear();
        self.last_ai_explanation = None;
        self.status_note = format!("Scanning {}...", path.display());
        self.open_loading_popup(
            "Analizando archivo o carpeta...",
            &path.display().to_string(),
            "SHA-256 streaming, heuristica PE, reglas y repositorios (2 hilos).",
        );

        let (tx, rx) = mpsc::channel();
        self.scan_rx = Some(rx);

        let vault = self.vault.clone();
        let live_intel = self.live_intel;
        let engine = if let Some(ref v) = vault {
            let mut eng = ScanEngine::new(RuleSet::builtin(), ScanOptions::default())
                .expect("built-in rules valid");
            eng.set_local_intel(load_local_feed_for_vault(v.root_dir()));
            if live_intel {
                let prov = CompositeIntelProvider::open_lock_free(v.root_dir());
                eng.set_intel_provider(Arc::new(prov));
            }
            Arc::new(eng)
        } else {
            Arc::clone(&self.engine)
        };
        let repaint_ctx = ctx.clone();

        std::thread::spawn(move || {
            let result = if path.is_file() {
                engine
                    .scan_file(&path)
                    .map(|rep| {
                        let clean = usize::from(rep.verdict == Verdict::Clean);
                        let susp = usize::from(rep.verdict == Verdict::Suspicious);
                        let mal = usize::from(rep.verdict == Verdict::Malicious);
                        let skip = usize::from(rep.verdict == Verdict::Skipped);
                        let bytes = rep.size_bytes;
                        let dur_ms = rep.scan_duration_us / 1000;
                        DirectoryScanSummary {
                            root: path,
                            files_scanned: 1,
                            files_skipped: skip,
                            cache_hits: 0,
                            clean_count: clean,
                            suspicious_count: susp,
                            malicious_count: mal,
                            total_bytes: bytes,
                            duration_ms: dur_ms,
                            reports: vec![rep],
                        }
                    })
                    .map_err(|e| e.to_string())
            } else {
                let ignore = vault
                    .as_ref()
                    .map(|v| vec![v.root_dir().to_path_buf()])
                    .unwrap_or_default();
                let res = engine
                    .scan_directory_with_hook(&path, &ignore, |p, size, mtime_ns| {
                        if no_cache {
                            return None;
                        }
                        vault
                            .as_ref()?
                            .cache()
                            .lookup_fresh(p, size, mtime_ns, ENGINE_VERSION, engine.rules_version())
                            .ok()
                            .flatten()
                    })
                    .map_err(|e| e.to_string());

                if let (Ok(summary), Some(v)) = (&res, &vault) {
                    for r in &summary.reports {
                        if !r.cached
                            && let Ok(meta) = std::fs::metadata(&r.path)
                        {
                            let _ = v.cache().record(
                                r,
                                modified_nanos(&meta),
                                ENGINE_VERSION,
                                engine.rules_version(),
                            );
                        }
                    }
                }
                res
            };

            let _ = tx.send(ScanMessage::Finished(result));
            repaint_ctx.request_repaint();
        });
    }

    fn toggle_monitor(&mut self, ctx: &egui::Context) {
        if let Some(handle) = self.monitor_handle.take() {
            handle.stop();
            self.status_note = "Real-time monitor stopped.".into();
            return;
        }

        let cfg = MonitorConfig {
            directories: self.watch_dirs.clone(),
            recursive: true,
            auto_quarantine: self.auto_quarantine,
            ..MonitorConfig::default()
        };
        let events_sink = Arc::clone(&self.monitor_events);
        let repaint_ctx = ctx.clone();

        match start_monitor(cfg, Arc::clone(&self.engine), self.vault.clone(), move |ev| {
            if let Ok(mut guard) = events_sink.lock() {
                guard.insert(0, ev);
                if guard.len() > 200 {
                    guard.truncate(200);
                }
            }
            repaint_ctx.request_repaint();
        }) {
            Ok(handle) => {
                self.monitor_handle = Some(handle);
                self.status_note = "Standby monitor active (ReadDirectoryChangesW, 0% idle CPU).".into();
            }
            Err(e) => {
                self.status_note = format!("Failed to start monitor: {e}");
            }
        }
    }

    fn sync_intel_feeds(&mut self, ctx: &egui::Context) {
        if self.scanning || self.syncing_intel {
            return;
        }
        let Some(vault_dir) = self.vault.as_ref().map(|v| v.root_dir().to_path_buf()) else {
            self.status_note = "Vault unavailable for feed sync.".into();
            return;
        };
        self.syncing_intel = true;
        self.status_note = "Syncing MalwareBazaar & URLhaus Threat Intelligence feeds...".into();
        self.open_loading_popup(
            "Sincronizando Threat Intelligence...",
            "Descargando feeds CISA KEV / abuse.ch via WinHTTP",
            "Actualizando catalogo local sin interrumpir el equipo.",
        );

        let (tx, rx) = mpsc::channel();
        self.scan_rx = Some(rx);
        let out_path = CompositeIntelProvider::synced_feed_path(&vault_dir);
        let repaint_ctx = ctx.clone();

        std::thread::spawn(move || {
            let client = WinHttpClient::with_timeout_ms(8000);
            let keys = IntelKeysConfig::load(Some(&vault_dir));
            let res = sync_public_feeds(&client, &keys, &out_path).map_err(|e| e.to_string());
            let _ = tx.send(ScanMessage::SyncFinished(res));
            repaint_ctx.request_repaint();
        });
    }

    fn start_url_scan(&mut self, ctx: &egui::Context, url: String) {
        let trimmed = url.trim().to_string();
        let lower = trimmed.to_ascii_lowercase();
        if !(lower.starts_with("http://") || lower.starts_with("https://")) {
            self.status_note = "URL must start with http:// or https://".into();
            return;
        }
        if self.scanning || self.syncing_intel {
            return;
        }
        self.scanning = true;
        self.last_ai_explanation = None;
        self.status_note = format!("Checking URL {trimmed}...");
        self.open_loading_popup(
            "Analizando enlace...",
            &trimmed,
            "Cotejando con URLhaus, ThreatFox, OTX, VirusTotal y MITRE ATT&CK.",
        );

        let (tx, rx) = mpsc::channel();
        self.scan_rx = Some(rx);
        let vault = self.vault.clone();
        let live_intel = self.live_intel;
        let repaint_ctx = ctx.clone();

        std::thread::spawn(move || {
            let feed = vault
                .as_ref()
                .map(|v| load_local_feed_for_vault(v.root_dir()))
                .unwrap_or_else(shield_engine::LocalIntelFeed::builtin);
            let provider: Option<Arc<dyn ThreatIntelProvider>> = if live_intel
                && let Some(ref v) = vault
                && let Ok(p) = CompositeIntelProvider::open(v.root_dir())
            {
                Some(Arc::new(p))
            } else {
                None
            };
            let defaults = ScanOptions::default();
            let rep = evaluate_url_intel(
                &trimmed,
                &feed,
                provider.as_deref(),
                defaults.suspicious_threshold,
                defaults.malicious_threshold,
            );
            let _ = tx.send(ScanMessage::UrlFinished(rep));
            repaint_ctx.request_repaint();
        });
    }

    fn start_quick_scan(&mut self, ctx: &egui::Context) {
        if self.scanning || self.syncing_intel {
            return;
        }
        self.scanning = true;
        self.selected_report = None;
        self.last_runtime_alerts.clear();
        self.last_ai_explanation = None;
        self.status_note = "Running quick scan of processes, active services, and startup...".into();
        self.open_loading_popup(
            "Escaneo rapido del equipo y servicios...",
            "Procesos activos, servicios Windows SCM, inicio y carpetas criticas",
            "Detectando mineria (Stratum/XMRig) y cotejando contra repositorios.",
        );

        let (tx, rx) = mpsc::channel();
        self.scan_rx = Some(rx);
        let vault = self.vault.clone();
        let live_intel = self.live_intel;
        let repaint_ctx = ctx.clone();

        std::thread::spawn(move || {
            let mut engine = ScanEngine::new(RuleSet::builtin(), ScanOptions::default())
                .expect("built-in rules valid");
            if let Some(ref v) = vault {
                engine.set_local_intel(load_local_feed_for_vault(v.root_dir()));
                if live_intel {
                    engine.set_intel_provider(Arc::new(CompositeIntelProvider::open_lock_free(
                        v.root_dir(),
                    )));
                }
            }
            let report = run_quick_system_scan(&engine, vault.as_ref(), true);
            let _ = tx.send(ScanMessage::QuickScanFinished(report));
            repaint_ctx.request_repaint();
        });
    }

    fn start_ai_explain(
        &mut self,
        ctx: &egui::Context,
        target_kind: &'static str,
        report_json: serde_json::Value,
    ) {
        if self.scanning || self.syncing_intel {
            return;
        }
        self.scanning = true;
        self.status_note = "Running AI triage explanation (no binaries uploaded)...".into();
        self.open_loading_popup(
            "Analizando hallazgos con IA...",
            target_kind,
            "Evaluando falsos positivos, MITRE ATT&CK y acciones recomendadas.",
        );

        let (tx, rx) = mpsc::channel();
        self.scan_rx = Some(rx);
        let vault_dir = self.vault.as_ref().map(|v| v.root_dir().to_path_buf());
        let offline = !self.live_intel;
        let repaint_ctx = ctx.clone();

        std::thread::spawn(move || {
            let keys = IntelKeysConfig::load(vault_dir.as_deref());
            let exp = explain_report(&keys, target_kind, &report_json, offline);
            let _ = tx.send(ScanMessage::ExplainFinished(exp));
            repaint_ctx.request_repaint();
        });
    }

    fn poll_background(&mut self) {
        if let Some(ref rx) = self.scan_rx
            && let Ok(msg) = rx.try_recv()
        {
            self.scanning = false;
            self.syncing_intel = false;
            self.scan_rx = None;
            match msg {
                ScanMessage::Finished(res) => match res {
                    Ok(summary) => {
                        self.status_note = format!(
                            "Completed {} file(s) in {} ms ({} cache hits).",
                            summary.files_scanned, summary.duration_ms, summary.cache_hits
                        );
                        let threats = summary.suspicious_count + summary.malicious_count;
                        let verdict = if summary.malicious_count > 0 {
                            Verdict::Malicious
                        } else if summary.suspicious_count > 0 {
                            Verdict::Suspicious
                        } else {
                            Verdict::Clean
                        };
                        self.finish_popup(
                            verdict,
                            if threats > 0 {
                                format!("Analisis completo · {threats} deteccion(es)")
                            } else {
                                "Analisis completado · Limpio".into()
                            },
                            &format!(
                                "{} archivo(s) en {} ms ({} cache hits)",
                                summary.files_scanned, summary.duration_ms, summary.cache_hits
                            ),
                            "Cotejado contra reglas locales, PE y repositorios.",
                        );
                        self.last_summary = Some(summary);
                        self.refresh_vault_state();
                    }
                    Err(e) => {
                        self.status_note = format!("Scan error: {e}");
                        self.finish_popup(
                            Verdict::Suspicious,
                            "Error durante el escaneo".into(),
                            &e,
                            "Verifica permisos de lectura en la ruta seleccionada.",
                        );
                    }
                },
                ScanMessage::SyncFinished(res) => match res {
                    Ok(summary) => {
                        if let Some(ref v) = self.vault {
                            let mut eng = ScanEngine::new(RuleSet::builtin(), ScanOptions::default())
                                .expect("built-in rules valid");
                            eng.set_local_intel(load_local_feed_for_vault(v.root_dir()));
                            self.engine = Arc::new(eng);
                        }
                        let msg = format!(
                            "{} hashes, {} URLs, {} CVEs sincronizados.",
                            summary.hashes_synced, summary.iocs_synced, summary.cves_synced
                        );
                        self.status_note = format!("Intel synced: {msg}");
                        self.finish_popup(
                            Verdict::Clean,
                            "Feeds actualizados".into(),
                            &msg,
                            "Los proximos escaneos usaran esta base local.",
                        );
                    }
                    Err(e) => {
                        self.status_note = format!("Intel sync error: {e}");
                        self.finish_popup(
                            Verdict::Suspicious,
                            "Error al sincronizar feeds".into(),
                            &e,
                            "Revisa conectividad a internet.",
                        );
                    }
                },
                ScanMessage::UrlFinished(rep) => {
                    self.status_note = format!(
                        "URL verdict: {} (risk {}/100, reliability {}/100)",
                        rep.verdict.label(),
                        rep.risk_score,
                        rep.intel.reliability_score
                    );
                    self.finish_popup(
                        rep.verdict,
                        format!(
                            "URL {} · Fiabilidad {}/100",
                            rep.verdict.label(),
                            rep.intel.reliability_score
                        ),
                        &rep.url,
                        &rep.intel.summary,
                    );
                    self.last_url_report = Some(rep);
                }
                ScanMessage::QuickScanFinished(qrep) => {
                    let runtime_cnt = qrep.runtime_alerts.len();
                    let threats = qrep.suspicious_count + qrep.malicious_count;
                    let has_critical_runtime = qrep.runtime_alerts.iter().any(|a| {
                        a.findings
                            .iter()
                            .any(|f| matches!(f.severity, shield_engine::Severity::Critical))
                    });
                    let verdict = if qrep.malicious_count > 0 || has_critical_runtime {
                        Verdict::Malicious
                    } else if qrep.suspicious_count > 0 || runtime_cnt > 0 {
                        Verdict::Suspicious
                    } else {
                        Verdict::Clean
                    };
                    let msg = format!(
                        "{} procs, {} servicios, {} binarios unicos ({} cache) en {} ms.",
                        qrep.processes_inspected,
                        qrep.services_inspected,
                        qrep.unique_binaries_scanned,
                        qrep.cache_hits,
                        qrep.duration_ms
                    );
                    self.status_note = format!("Quick scan: {msg} Detections: {threats}.");
                    self.finish_popup(
                        verdict,
                        if threats > 0 {
                            format!("Escaneo rapido · {threats} deteccion(es)")
                        } else {
                            "Equipo y servicios limpios".into()
                        },
                        &msg,
                        "Verificado contra reglas de mineria, malware y repositorios.",
                    );
                    self.last_runtime_alerts = qrep.runtime_alerts;
                    self.last_summary = Some(DirectoryScanSummary {
                        root: PathBuf::from("QuickSystemScan (Processes + Services + Startup)"),
                        files_scanned: qrep.unique_binaries_scanned,
                        files_skipped: 0,
                        cache_hits: qrep.cache_hits,
                        clean_count: qrep.clean_count,
                        suspicious_count: qrep.suspicious_count,
                        malicious_count: qrep.malicious_count,
                        total_bytes: qrep.binary_reports.iter().map(|r| r.size_bytes).sum(),
                        duration_ms: qrep.duration_ms,
                        reports: qrep.binary_reports,
                    });
                    self.refresh_vault_state();
                }
                ScanMessage::ExplainFinished(exp) => {
                    self.status_note = format!(
                        "AI Triage ({}) — FP: {} | {}",
                        exp.backend, exp.false_positive_likelihood, exp.risk_assessment
                    );
                    self.finish_popup(
                        Verdict::Clean,
                        format!("IA Triage · {}", exp.backend),
                        &exp.risk_assessment,
                        &exp.reasoning,
                    );
                    self.last_ai_explanation = Some(exp);
                }
            }
        }
    }
    fn open_loading_popup(&mut self, title: &str, message: &str, guidance: &str) {
        self.popup_visible = true;
        self.popup_loading = true;
        self.popup_verdict = None;
        self.popup_title = title.to_string();
        self.popup_message = message.to_string();
        self.popup_guidance = guidance.to_string();
        self.popup_started_at = Instant::now();
        self.popup_dismiss_at = None;
    }

    fn finish_popup(&mut self, verdict: Verdict, title: String, message: &str, guidance: &str) {
        self.popup_visible = true;
        self.popup_loading = false;
        self.popup_verdict = Some(verdict);
        self.popup_title = title;
        self.popup_message = message.to_string();
        self.popup_guidance = guidance.to_string();
        let hold = if matches!(verdict, Verdict::Malicious | Verdict::Suspicious) {
            Duration::from_secs(6)
        } else {
            Duration::from_secs(4)
        };
        self.popup_dismiss_at = Some(Instant::now() + hold);
    }
}

impl eframe::App for ShieldApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll_background();

        if let Some(until) = self.popup_dismiss_at
            && Instant::now() >= until
        {
            self.popup_visible = false;
            self.popup_dismiss_at = None;
        }

        let ctx = ui.ctx().clone();
        // Smooth 30fps repaint ONLY while loading popup is active; 0% CPU when completely idle.
        if self.popup_visible && self.popup_loading {
            ctx.request_repaint_after(Duration::from_millis(33));
        } else if self.popup_visible || self.scanning || self.syncing_intel {
            ctx.request_repaint_after(Duration::from_millis(250));
        }

        let mem = sample_process_memory();

        let has_active_threats = self
            .last_summary
            .as_ref()
            .is_some_and(|s| s.malicious_count > 0 || s.suspicious_count > 0)
            || !self.last_runtime_alerts.is_empty();

        egui::Panel::top("header")
            .frame(
                Frame::new()
                    .fill(BG_CARD)
                    .inner_margin(Margin::symmetric(20, 12))
                    .stroke(Stroke::new(1.0, BORDER_LIGHT)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let badge = Frame::new()
                        .fill(ACCENT_CRIMSON)
                        .stroke(Stroke::new(1.0, ACCENT_EMBER))
                        .corner_radius(CornerRadius::same(4))
                        .inner_margin(Margin::symmetric(9, 4))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new("SHIELDOS")
                                    .font(FontId::monospace(12.5))
                                    .strong()
                                    .color(Color32::WHITE),
                            );
                        });
                    draw_3d_bevel(ui.painter(), badge.response.rect, 4.0, 0.4, ACCENT_EMBER);
                    ui.add_space(8.0);
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("ENDPOINT SECURITY HUD")
                                    .font(FontId::monospace(14.5))
                                    .strong()
                                    .color(TEXT_PRIMARY),
                            );
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new(format!("v{ENGINE_VERSION}"))
                                    .font(FontId::monospace(10.5))
                                    .color(ACCENT_EMERALD),
                            );
                        });
                        ui.horizontal(|ui| {
                            system_node_badge(ui, "CORE ENGINE", ACCENT_EMERALD);
                            system_node_badge(
                                ui,
                                "CRYPTO VAULT",
                                if self.vault.is_some() { ACCENT_EMERALD } else { ACCENT_AMBER },
                            );
                            system_node_badge(
                                ui,
                                "THREAT INTEL",
                                if self.live_intel { ACCENT_EMBER } else { ACCENT_AMBER },
                            );
                        });
                    });

                    ui.add_space(16.0);
                    tab_button(ui, &mut self.tab, Tab::Scan, "SCAN");
                    tab_button(ui, &mut self.tab, Tab::Monitor, "MONITOR");
                    tab_button(ui, &mut self.tab, Tab::Vault, "VAULT");

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let (label, bg, fg) = if self.scanning {
                            ("ACTIVE SCAN", PASTEL_BLUE_BG, ACCENT_AMBER)
                        } else if has_active_threats {
                            ("THREAT ALERT", PASTEL_RED_BG, PASTEL_RED_FG)
                        } else if self.monitor_handle.is_some() {
                            ("WATCH READY", PASTEL_GREEN_BG, ACCENT_EMERALD)
                        } else {
                            ("STANDBY 0%", BG_SUBTLE, TEXT_MUTED)
                        };
                        status_pill(ui, label, bg, fg);
                        ui.add_space(10.0);
                        ui.label(
                            RichText::new(format!("MEM {:.1} MB", mem.working_set_mb()))
                                .font(FontId::monospace(11.0))
                                .color(ACCENT_EMERALD),
                        );
                    });
                });

                ui.add_space(7.0);
                let (stripe_rect, _) =
                    ui.allocate_exact_size(Vec2::new(ui.available_width(), 5.0), egui::Sense::hover());
                let (fg_s, bg_s) = if has_active_threats {
                    (ACCENT_AMBER, Color32::from_rgb(65, 12, 10))
                } else if self.scanning {
                    (ACCENT_EMBER, BG_CANVAS)
                } else {
                    (Color32::from_rgb(138, 32, 24), Color32::from_rgb(22, 15, 14))
                };
                draw_hazard_stripes(&ui.painter_at(stripe_rect), stripe_rect, fg_s, bg_s, 10.0);
            });

        egui::CentralPanel::default()
            .frame(Frame::new().fill(BG_CANVAS).inner_margin(Margin::same(18)))
            .show(ui, |ui| {
                ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    match self.tab {
                        Tab::Scan => self.render_scan_tab(ui, &ctx),
                        Tab::Monitor => self.render_monitor_tab(ui, &ctx),
                        Tab::Vault => self.render_vault_tab(ui),
                    }
                });

                ui.add_space(8.0);
                // Minimalist harmonic telemetry bar (static at 0% CPU when idle)
                let (wave_rect, _) =
                    ui.allocate_exact_size(Vec2::new(ui.available_width(), 24.0), egui::Sense::hover());
                let wave_phase = if self.popup_loading || self.scanning {
                    self.popup_started_at.elapsed().as_secs_f32() * 3.0
                } else {
                    0.0
                };
                draw_telemetry_waveform(&ui.painter_at(wave_rect), wave_rect, wave_phase, has_active_threats);
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("STATUS //")
                            .font(FontId::monospace(11.0))
                            .strong()
                            .color(ACCENT_EMERALD),
                    );
                    ui.label(
                        RichText::new(&self.status_note)
                            .font(FontId::monospace(11.5))
                            .color(TEXT_BODY),
                    );
                });
            });

        self.render_processing_popup(&ctx);
    }
}

impl ShieldApp {
    fn render_scan_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        card_frame().show(ui, |ui| {
            ui.label(
                RichText::new("Inspect Directory or Binary")
                    .size(15.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "Streaming SHA-256, PE structural heuristics, entropy analysis, and multi-pattern rules.",
                )
                .size(12.5)
                .color(TEXT_MUTED),
            );
            ui.add_space(12.0);

            ui.horizontal(|ui| {
                let edit = egui::TextEdit::singleline(&mut self.target_path)
                    .desired_width(ui.available_width() - 320.0)
                    .font(FontId::monospace(12.5))
                    .margin(Margin::symmetric(10, 8));
                ui.add(edit);

                if secondary_button(ui, "Folder...").clicked()
                    && let Some(folder) = rfd::FileDialog::new().pick_folder()
                {
                    self.target_path = folder.display().to_string();
                }

                if secondary_button(ui, "File...").clicked()
                    && let Some(file) = rfd::FileDialog::new().pick_file()
                {
                    self.target_path = file.display().to_string();
                }

                let btn_label = if self.scanning { "Scanning..." } else { "Run Scan" };
                if primary_button(ui, btn_label, !self.scanning && !self.syncing_intel).clicked() {
                    let target = PathBuf::from(self.target_path.trim());
                    self.start_scan(ctx, target, self.live_intel);
                }
            });

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let url_edit = egui::TextEdit::singleline(&mut self.url_input)
                    .hint_text("https://... (check copied link against repositories)")
                    .desired_width(ui.available_width() - 120.0)
                    .font(FontId::monospace(12.0))
                    .margin(Margin::symmetric(10, 6));
                ui.add(url_edit);
                if secondary_button(ui, "Check URL").clicked() {
                    let u = self.url_input.clone();
                    self.start_url_scan(ctx, u);
                }
            });

            if let Some(ref urep) = self.last_url_report {
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    let (bg, fg) = verdict_colors(urep.verdict);
                    status_pill(ui, urep.verdict.label(), bg, fg);
                    status_pill(
                        ui,
                        &format!("RISK {}/100 · REL {}/100", urep.risk_score, urep.intel.reliability_score),
                        PASTEL_BLUE_BG,
                        PASTEL_BLUE_FG,
                    );
                    ui.label(
                        RichText::new(&urep.intel.summary)
                            .size(12.0)
                            .color(TEXT_BODY),
                    );
                });
            }

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.checkbox(
                    &mut self.live_intel,
                    "Live Repo Lookup (VirusTotal, abuse.ch, OTX, Sandboxes by SHA-256 only)",
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let sync_lbl = if self.syncing_intel { "Syncing..." } else { "Sync Intel Feeds" };
                    if ui
                        .add_enabled_ui(!self.scanning && !self.syncing_intel, |ui| {
                            tactical_button(
                                ui,
                                "sync_intel_btn",
                                sync_lbl,
                                BG_SUBTLE,
                                Color32::from_rgb(56, 30, 24),
                                BORDER_LIGHT,
                                ACCENT_EMBER,
                                ACCENT_EMBER,
                                Vec2::new(112.0, 30.0),
                            )
                        })
                        .inner
                        .clicked()
                    {
                        self.sync_intel_feeds(ctx);
                    }

                    if ui
                        .add_enabled_ui(!self.scanning && !self.syncing_intel, |ui| {
                            tactical_button(
                                ui,
                                "quick_scan_btn",
                                "QUICK SCAN (SYSTEM)",
                                Color32::from_rgb(218, 146, 18),
                                ACCENT_AMBER,
                                ACCENT_AMBER,
                                TEXT_PRIMARY,
                                Color32::from_rgb(16, 12, 12),
                                Vec2::new(152.0, 30.0),
                            )
                        })
                        .inner
                        .clicked()
                    {
                        self.start_quick_scan(ctx);
                    }
                });
            });
        });

        ui.add_space(14.0);

        let (scanned, hits, threats, duration_ms) = if let Some(ref s) = self.last_summary {
            (
                s.files_scanned.to_string(),
                s.cache_hits.to_string(),
                (s.suspicious_count + s.malicious_count).to_string(),
                format!("{} ms", s.duration_ms),
            )
        } else {
            ("0".into(), "0".into(), "0".into(), "0 ms".into())
        };

        ui.columns(4, |cols| {
            kpi_card(&mut cols[0], "FILES SCANNED", &scanned, TEXT_PRIMARY);
            kpi_card(&mut cols[1], "CACHE HITS", &hits, PASTEL_BLUE_FG);
            kpi_card(
                &mut cols[2],
                "DETECTIONS",
                &threats,
                if threats == "0" {
                    PASTEL_GREEN_FG
                } else {
                    PASTEL_RED_FG
                },
            );
            kpi_card(&mut cols[3], "DURATION", &duration_ms, TEXT_BODY);
        });

        ui.add_space(14.0);

        let mut ai_explain_req: Option<(&'static str, serde_json::Value)> = None;

        card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Scan Results")
                        .size(14.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.checkbox(&mut self.filter_threats_only, "Detections only");
                    if (self.last_summary.is_some() || self.last_url_report.is_some())
                        && ui
                            .add_enabled_ui(!self.scanning && !self.syncing_intel, |ui| {
                                tactical_button(
                                    ui,
                                    "explain_ai_btn",
                                    "EXPLAIN WITH AI",
                                    PASTEL_YELLOW_BG,
                                    Color32::from_rgb(76, 48, 10),
                                    ACCENT_AMBER,
                                    TEXT_PRIMARY,
                                    ACCENT_AMBER,
                                    Vec2::new(126.0, 28.0),
                                )
                            })
                            .inner
                            .clicked()
                    {
                        if let Some(sel) = self.selected_report
                            && let Some(ref s) = self.last_summary
                            && let Some(rep) = s.reports.get(sel)
                            && let Ok(val) = serde_json::to_value(rep)
                        {
                            ai_explain_req = Some(("file", val));
                        } else if let Some(ref s) = self.last_summary {
                            let val = serde_json::json!({
                                "path": s.root,
                                "malicious_count": s.malicious_count,
                                "suspicious_count": s.suspicious_count,
                                "runtime_alerts": self.last_runtime_alerts,
                                "binary_reports": s.reports.iter().filter(|r| matches!(r.verdict, Verdict::Malicious | Verdict::Suspicious)).take(10).collect::<Vec<_>>(),
                            });
                            ai_explain_req = Some(("scan-summary", val));
                        } else if let Some(ref u) = self.last_url_report
                            && let Ok(val) = serde_json::to_value(u)
                        {
                            ai_explain_req = Some(("url", val));
                        }
                    }
                });
            });
            ui.add_space(8.0);
            ui.separator();

            let mut quarantine_action: Option<ScanReport> = None;

            if !self.last_runtime_alerts.is_empty() {
                ui.add_space(6.0);
                let (alert_bar, _) =
                    ui.allocate_exact_size(Vec2::new(ui.available_width(), 18.0), egui::Sense::hover());
                let p_alert = ui.painter_at(alert_bar);
                draw_hazard_stripes(&p_alert, alert_bar, ACCENT_AMBER, Color32::from_rgb(72, 10, 10), 12.0);
                p_alert.rect_filled(
                    egui::Rect::from_center_size(alert_bar.center(), Vec2::new(290.0, 16.0)),
                    2.0,
                    Color32::from_rgb(16, 12, 12),
                );
                p_alert.text(
                    alert_bar.center(),
                    egui::Align2::CENTER_CENTER,
                    format!("ALERT // RUNTIME FINDINGS ({})", self.last_runtime_alerts.len()),
                    FontId::monospace(11.0),
                    ACCENT_AMBER,
                );
                ui.add_space(4.0);
                for alert in &self.last_runtime_alerts {
                    Frame::new()
                        .fill(PASTEL_RED_BG)
                        .inner_margin(Margin::symmetric(10, 7))
                        .stroke(Stroke::new(1.0, BORDER_LIGHT))
                        .corner_radius(CornerRadius::same(2))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                status_pill(
                                    ui,
                                    &alert.source_kind.to_ascii_uppercase(),
                                    PASTEL_RED_BG,
                                    PASTEL_RED_FG,
                                );
                                ui.add_space(6.0);
                                ui.label(
                                    RichText::new(format!("{} (PID {})", alert.name, alert.pid))
                                        .size(12.5)
                                        .strong()
                                        .color(TEXT_PRIMARY),
                                );
                            });
                            ui.label(
                                RichText::new(&alert.command_line)
                                    .font(FontId::monospace(11.0))
                                    .color(TEXT_BODY),
                            );
                            for f in &alert.findings {
                                ui.label(
                                    RichText::new(format!(
                                        "[{}] (+{}) {} — {}",
                                        f.rule_id, f.score, f.description, f.evidence
                                    ))
                                    .size(11.5)
                                    .color(PASTEL_RED_FG),
                                );
                            }
                        });
                    ui.add_space(4.0);
                }
                ui.add_space(6.0);
                ui.separator();
                ui.add_space(6.0);
            }

            if let Some(ref summary) = self.last_summary {
                let avail_h = (ui.available_height() - 170.0).max(160.0);
                ScrollArea::vertical().max_height(avail_h).show(ui, |ui| {
                    for (idx, rep) in summary.reports.iter().enumerate() {
                        if self.filter_threats_only
                            && !matches!(rep.verdict, Verdict::Suspicious | Verdict::Malicious)
                        {
                            continue;
                        }
                        let is_selected = self.selected_report == Some(idx);
                        let row_id = ui.make_persistent_id(("scan_row", idx));
                        let hover_t = ui.ctx().animate_bool_with_time(
                            row_id,
                            ui.rect_contains_pointer(egui::Rect::from_min_size(
                                ui.cursor().min,
                                Vec2::new(ui.available_width(), 32.0),
                            )),
                            0.14,
                        );
                        let base_bg = if is_selected { BG_SUBTLE } else { BG_CARD };
                        let row_bg = lerp_color(base_bg, Color32::from_rgb(46, 26, 23), hover_t);
                        let row_border = lerp_color(
                            BORDER_LIGHT,
                            if is_selected { ACCENT_AMBER } else { ACCENT_EMBER },
                            hover_t.max(if is_selected { 0.85 } else { 0.0 }),
                        );
                        let row_resp = Frame::new()
                            .fill(row_bg)
                            .inner_margin(Margin::symmetric(10, 7))
                            .stroke(Stroke::new(1.0, row_border))
                            .corner_radius(CornerRadius::same(4))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    let (bg, fg) = verdict_colors(rep.verdict);
                                    status_pill(ui, rep.verdict.label(), bg, fg);
                                    ui.add_space(6.0);
                                    ui.label(
                                        RichText::new(format!("{:>3}", rep.risk_score))
                                            .font(FontId::monospace(12.0))
                                            .color(TEXT_MUTED),
                                    );
                                    ui.add_space(6.0);
                                    if ui
                                        .add(
                                            egui::Label::new(
                                                RichText::new(rep.path.display().to_string())
                                                    .size(12.5)
                                                    .color(TEXT_BODY),
                                            )
                                            .sense(egui::Sense::click()),
                                        )
                                        .clicked()
                                    {
                                        self.selected_report = if is_selected { None } else { Some(idx) };
                                    }
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if rep.cached {
                                            status_pill(ui, "CACHED", PASTEL_BLUE_BG, PASTEL_BLUE_FG);
                                        }
                                        ui.label(
                                            RichText::new(format!("H {:.2}", rep.entropy))
                                                .font(FontId::monospace(11.5))
                                                .color(TEXT_MUTED),
                                        );
                                    });
                                });
                            });
                        draw_3d_bevel(ui.painter(), row_resp.response.rect, 4.0, hover_t, row_border);
                        ui.add_space(4.0);
                    }
                });

                if let Some(sel) = self.selected_report
                    && let Some(rep) = summary.reports.get(sel)
                {
                    ui.add_space(8.0);
                    ui.separator();
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("SHA-256: {}", rep.sha256))
                                .font(FontId::monospace(11.5))
                                .color(TEXT_BODY),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if matches!(rep.verdict, Verdict::Suspicious | Verdict::Malicious)
                                && self.vault.is_some()
                                && primary_button(ui, "Quarantine File", true).clicked()
                            {
                                quarantine_action = Some(rep.clone());
                            }
                        });
                    });
                    for f in &rep.findings {
                        ui.label(
                            RichText::new(format!(
                                "[{}] (+{}) {} — {}",
                                f.rule_id, f.score, f.description, f.evidence
                            ))
                            .size(12.0)
                            .color(TEXT_MUTED),
                        );
                    }
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        let tier_lbl = rep
                            .intel
                            .reliability_tier
                            .map(|t| t.label())
                            .unwrap_or("UNVERIFIED");
                        status_pill(
                            ui,
                            &format!("RELIABILITY {}/100 ({tier_lbl})", rep.intel.reliability_score),
                            PASTEL_BLUE_BG,
                            PASTEL_BLUE_FG,
                        );
                        for ttp in &rep.intel.mitre_ttps {
                            status_pill(
                                ui,
                                &format!("{} {}", ttp.id, ttp.tactic),
                                PASTEL_YELLOW_BG,
                                PASTEL_YELLOW_FG,
                            );
                        }
                        for cve in &rep.intel.cve_context {
                            status_pill(ui, &cve.cve_id, PASTEL_RED_BG, PASTEL_RED_FG);
                        }
                    });
                    let matched_repos: Vec<String> = rep
                        .intel
                        .repository_matches
                        .iter()
                        .filter(|m| matches!(m.status, MatchStatus::Malicious | MatchStatus::Suspicious | MatchStatus::Clean))
                        .map(|m| format!("{} ({:?})", m.source.display_name(), m.status))
                        .collect();
                    if !matched_repos.is_empty() {
                        ui.label(
                            RichText::new(format!("Repositories: {}", matched_repos.join(" | ")))
                                .size(11.5)
                                .color(TEXT_BODY),
                        );
                    }
                }
            } else {
                ui.add_space(24.0);
                ui.vertical_centered(|ui| {
                    ui.label(
                        RichText::new("Select a target path and press Run Scan.")
                            .size(13.0)
                            .color(TEXT_MUTED),
                    );
                });
                ui.add_space(24.0);
            }

            if let (Some(rep), Some(vault)) = (quarantine_action, &self.vault) {
                match vault.quarantine().quarantine_file(&rep) {
                    Ok(entry) => {
                        self.status_note = format!("Quarantined safely as {}", entry.id);
                        self.refresh_vault_state();
                    }
                    Err(e) => {
                        self.status_note = format!("Quarantine failed: {e}");
                    }
                }
            }
        });

        if let Some(ref exp) = self.last_ai_explanation {
            ui.add_space(12.0);
            card_frame().show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("AI Triage Explanation")
                            .size(13.5)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    status_pill(ui, &exp.backend, PASTEL_BLUE_BG, PASTEL_BLUE_FG);
                    status_pill(
                        ui,
                        &format!("FP: {}", exp.false_positive_likelihood),
                        PASTEL_YELLOW_BG,
                        PASTEL_YELLOW_FG,
                    );
                });
                ui.add_space(4.0);
                ui.label(
                    RichText::new(&exp.risk_assessment)
                        .size(12.5)
                        .strong()
                        .color(TEXT_BODY),
                );
                ui.label(
                    RichText::new(&exp.reasoning)
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
                for act in &exp.recommended_actions {
                    ui.label(
                        RichText::new(format!("• {act}"))
                            .size(11.5)
                            .color(TEXT_BODY),
                    );
                }
            });
        }

        if let Some((kind, val)) = ai_explain_req {
            self.start_ai_explain(ctx, kind, val);
        }
    }

    fn render_monitor_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let running = self.monitor_handle.is_some();

        card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("Background Startup Service (Clipboard URL + Standby Files)")
                            .size(15.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.label(
                        RichText::new(
                            "Runs silently in user session on Windows logon; scans copied links and files with 0% standby CPU.",
                        )
                        .size(12.5)
                        .color(TEXT_MUTED),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let (bg, fg, lbl) = if self.service_running {
                        (PASTEL_GREEN_BG, PASTEL_GREEN_FG, "SERVICE ACTIVE")
                    } else {
                        (BG_SUBTLE, TEXT_MUTED, "SERVICE STOPPED")
                    };
                    status_pill(ui, lbl, bg, fg);
                    if self.startup_registered {
                        status_pill(ui, "AUTO-START ON", PASTEL_BLUE_BG, PASTEL_BLUE_FG);
                    }
                });
            });

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                let service_exe = std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(|d| d.join("shieldos-service.exe")))
                    .unwrap_or_else(|| PathBuf::from("shieldos-service.exe"));

                if self.service_running {
                    if secondary_button(ui, "Stop Service").clicked() {
                        let _ = signal_running_service_stop();
                        std::thread::sleep(Duration::from_millis(120));
                        self.refresh_service_state();
                        self.status_note = "Signaled background service to stop.".into();
                    }
                } else if primary_button(ui, "Start Service", service_exe.exists()).clicked() {
                    let mut cmd = std::process::Command::new(&service_exe);
                    for d in &self.watch_dirs {
                        cmd.arg("--watch-dir").arg(d);
                    }
                    if !self.live_intel {
                        cmd.arg("--offline");
                    }
                    match cmd.spawn() {
                        Ok(_) => {
                            std::thread::sleep(Duration::from_millis(150));
                            self.refresh_service_state();
                            self.status_note = "Background service started.".into();
                        }
                        Err(e) => self.status_note = format!("Start failed: {e}"),
                    }
                }

                if self.startup_registered {
                    if secondary_button(ui, "Disable Startup").clicked() {
                        let _ = remove_startup_entry();
                        self.refresh_service_state();
                        self.status_note = "Removed ShieldOS from Windows startup.".into();
                    }
                } else if secondary_button(ui, "Enable Startup").clicked() && service_exe.exists()
                {
                    let args: Vec<String> = self
                        .watch_dirs
                        .iter()
                        .map(|d| format!("--watch-dir \"{}\"", d.display()))
                        .collect();
                    match install_startup_entry(&service_exe, &args.join(" ")) {
                        Ok(_) => {
                            self.refresh_service_state();
                            self.status_note = "Registered ShieldOS for Windows startup.".into();
                        }
                        Err(e) => self.status_note = format!("Startup register failed: {e}"),
                    }
                }

                if secondary_button(ui, "Refresh").clicked() {
                    self.refresh_service_state();
                }
                if secondary_button(ui, "Test Popup").clicked() {
                    std::thread::spawn(|| {
                        if let Some(p) = shield_monitor::AnalysisPopup::show_loading(
                            "Analizando enlace copiado...",
                            "https://www.rust-lang.org/",
                            "Cotejando con repositorios locales y nube...",
                        ) {
                            std::thread::sleep(Duration::from_millis(1600));
                            p.finish_and_autoclose(
                                Verdict::Clean,
                                "Enlace verificado · Fiabilidad 90/100",
                                "https://www.rust-lang.org/",
                                "VERIFIED SAFE: 0 amenazas detectadas.",
                                2800,
                            );
                        }
                    });
                }
            });
        });

        ui.add_space(14.0);

        card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("Interactive Folder Monitor")
                            .size(15.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.label(
                        RichText::new(
                            "Uses Win32 ReadDirectoryChangesW + OVERLAPPED kernel sleep (0% CPU in standby).",
                        )
                        .size(12.5)
                        .color(TEXT_MUTED),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let label = if running { "Stop Monitor" } else { "Start Monitor" };
                    if primary_button(ui, label, true).clicked() {
                        self.toggle_monitor(ctx);
                    }
                });
            });

            ui.add_space(12.0);
            ui.horizontal(|ui| {
                ui.add_enabled(
                    !running,
                    egui::TextEdit::singleline(&mut self.watch_dir_input)
                        .desired_width(ui.available_width() - 220.0)
                        .font(FontId::monospace(12.0)),
                );
                if ui.add_enabled(!running, egui::Button::new("Add Folder")).clicked() {
                    let p = PathBuf::from(self.watch_dir_input.trim());
                    if p.is_dir() && !self.watch_dirs.contains(&p) {
                        self.watch_dirs.push(p);
                    }
                }
                ui.add_enabled(
                    !running,
                    egui::Checkbox::new(&mut self.auto_quarantine, "Auto-quarantine malicious"),
                );
            });

            ui.add_space(8.0);
            let mut remove_idx = None;
            for (i, dir) in self.watch_dirs.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(dir.display().to_string())
                            .font(FontId::monospace(12.0))
                            .color(TEXT_BODY),
                    );
                    if !running && secondary_button(ui, "Remove").clicked() {
                        remove_idx = Some(i);
                    }
                });
            }
            if let Some(i) = remove_idx {
                self.watch_dirs.remove(i);
            }
        });

        ui.add_space(14.0);

        if let Some(ref handle) = self.monitor_handle {
            let st = handle.stats();
            ui.columns(4, |cols| {
                kpi_card(
                    &mut cols[0],
                    "EVENTS",
                    &st.events_received
                        .load(std::sync::atomic::Ordering::Relaxed)
                        .to_string(),
                    TEXT_PRIMARY,
                );
                kpi_card(
                    &mut cols[1],
                    "SCANNED",
                    &st.files_scanned
                        .load(std::sync::atomic::Ordering::Relaxed)
                        .to_string(),
                    TEXT_BODY,
                );
                kpi_card(
                    &mut cols[2],
                    "CACHE HITS",
                    &st.cache_hits
                        .load(std::sync::atomic::Ordering::Relaxed)
                        .to_string(),
                    PASTEL_BLUE_FG,
                );
                kpi_card(
                    &mut cols[3],
                    "THREATS",
                    &st.threats_detected
                        .load(std::sync::atomic::Ordering::Relaxed)
                        .to_string(),
                    PASTEL_RED_FG,
                );
            });
            ui.add_space(14.0);
        }

        card_frame().show(ui, |ui| {
            ui.label(
                RichText::new("Live File & Background Clipboard Events")
                    .size(14.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(6.0);
            ui.separator();

            let events = self.monitor_events.lock().map(|g| g.clone()).unwrap_or_default();
            ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
                if events.is_empty() && self.service_events.is_empty() {
                    ui.add_space(16.0);
                    ui.label(
                        RichText::new("No file or clipboard events recorded yet.")
                            .size(12.5)
                            .color(TEXT_MUTED),
                    );
                }
                for sev in &self.service_events {
                    ui.horizontal(|ui| {
                        let (bg, fg) = verdict_colors(sev.verdict);
                        status_pill(ui, sev.verdict.label(), bg, fg);
                        ui.label(
                            RichText::new(format!("[{}] {}", sev.kind, sev.target))
                                .font(FontId::monospace(12.0))
                                .color(TEXT_BODY),
                        );
                    });
                    ui.add_space(4.0);
                }
                for ev in events {
                    ui.horizontal(|ui| {
                        if let Some(ref rep) = ev.report {
                            let (bg, fg) = verdict_colors(rep.verdict);
                            status_pill(ui, rep.verdict.label(), bg, fg);
                        }
                        ui.label(
                            RichText::new(format!("[{}] {}", ev.action, ev.path.display()))
                                .font(FontId::monospace(12.0))
                                .color(TEXT_BODY),
                        );
                    });
                    ui.add_space(4.0);
                }
            });
        });
    }

    fn render_vault_tab(&mut self, ui: &mut egui::Ui) {
        card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("Clean-File Scan Cache")
                            .size(15.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.label(
                        RichText::new(format!(
                            "{} verified clean file entries cached in redb.",
                            self.cache_entries
                        ))
                        .size(12.5)
                        .color(TEXT_MUTED),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if secondary_button(ui, "Clear Cache").clicked()
                        && let Some(ref vault) = self.vault
                    {
                        let _ = vault.cache().clear();
                        self.refresh_vault_state();
                        self.status_note = "Scan cache cleared.".into();
                    }
                    if secondary_button(ui, "Refresh").clicked() {
                        self.refresh_vault_state();
                    }
                });
            });
        });

        ui.add_space(14.0);

        card_frame().show(ui, |ui| {
            ui.label(
                RichText::new("Encrypted Quarantine Vault (ChaCha20-Poly1305)")
                    .size(15.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(8.0);
            ui.separator();

            let mut restore_id: Option<String> = None;
            let mut purge_id: Option<String> = None;

            ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                if self.quarantine_items.is_empty() {
                    ui.add_space(20.0);
                    ui.label(
                        RichText::new("Quarantine vault is empty.")
                            .size(12.5)
                            .color(TEXT_MUTED),
                    );
                    return;
                }
                for item in &self.quarantine_items {
                    Frame::new()
                        .fill(BG_SUBTLE)
                        .inner_margin(Margin::same(10))
                        .stroke(Stroke::new(1.0, BORDER_LIGHT))
                        .corner_radius(CornerRadius::same(2))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                status_pill(ui, &item.threat_summary, PASTEL_RED_BG, PASTEL_RED_FG);
                                ui.label(
                                    RichText::new(item.original_path.display().to_string())
                                        .size(12.5)
                                        .color(TEXT_PRIMARY),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if self.pending_purge_id.as_deref() == Some(&item.id) {
                                        if primary_button(ui, "Confirm Purge", true).clicked() {
                                            purge_id = Some(item.id.clone());
                                            self.pending_purge_id = None;
                                        }
                                        if secondary_button(ui, "Cancel").clicked() {
                                            self.pending_purge_id = None;
                                        }
                                    } else {
                                        if secondary_button(ui, "Purge").clicked() {
                                            self.pending_purge_id = Some(item.id.clone());
                                        }
                                        if secondary_button(ui, "Restore").clicked() {
                                            restore_id = Some(item.id.clone());
                                        }
                                    }
                                });
                            });
                        });
                    ui.add_space(6.0);
                }
            });

            if let (Some(id), Some(vault)) = (restore_id, &self.vault) {
                match vault.quarantine().restore_file(&id, false) {
                    Ok(e) => {
                        self.status_note = format!("Restored {}", e.original_path.display());
                        self.refresh_vault_state();
                    }
                    Err(e) => self.status_note = format!("Restore failed: {e}"),
                }
            }
            if let (Some(id), Some(vault)) = (purge_id, &self.vault) {
                match vault.quarantine().purge_entry(&id) {
                    Ok(e) => {
                        self.status_note = format!("Purged {}", e.id);
                        self.refresh_vault_state();
                    }
                    Err(e) => self.status_note = format!("Purge failed: {e}"),
                }
            }
        });
    }
}

impl ShieldApp {
    fn render_processing_popup(&mut self, ctx: &egui::Context) {
        if !self.popup_visible {
            return;
        }

        let accent_color = match self.popup_verdict {
            Some(Verdict::Clean) => ACCENT_EMERALD,
            Some(Verdict::Suspicious) => ACCENT_AMBER,
            Some(Verdict::Malicious) => ACCENT_CRIMSON,
            _ => ACCENT_EMBER,
        };

        // Smooth entrance slide-up animation (~220ms)
        let age = self.popup_started_at.elapsed().as_secs_f32();
        let enter_t = (age / 0.22).clamp(0.0, 1.0);
        let ease_out = 1.0 - (1.0 - enter_t).powi(3);
        let y_offset = -20.0 + (1.0 - ease_out) * 16.0;

        egui::Area::new(egui::Id::unique("shieldos_processing_notice"))
            .anchor(egui::Align2::RIGHT_BOTTOM, Vec2::new(-20.0, y_offset))
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                let frame_resp = Frame::new()
                    .fill(Color32::from_rgb(20, 16, 15))
                    .stroke(Stroke::new(1.5, accent_color))
                    .corner_radius(CornerRadius::same(5))
                    .inner_margin(Margin::same(13))
                    .show(ui, |ui| {
                        ui.set_width(405.0);

                        // Top diagonal security ribbon + status badge
                        let (top_bar, _) =
                            ui.allocate_exact_size(Vec2::new(405.0, 11.0), egui::Sense::hover());
                        let p_top = ui.painter_at(top_bar);
                        let (stripe_fg, stripe_bg, tag_txt) = match self.popup_verdict {
                            Some(Verdict::Malicious) => (ACCENT_AMBER, Color32::from_rgb(80, 12, 10), "SHIELDOS // CRITICAL ALERT"),
                            Some(Verdict::Suspicious) => (ACCENT_AMBER, Color32::from_rgb(28, 22, 14), "SHIELDOS // CAUTION"),
                            Some(Verdict::Clean) => (ACCENT_EMERALD, Color32::from_rgb(14, 34, 18), "SHIELDOS // VERIFIED"),
                            _ => (ACCENT_CRIMSON, Color32::from_rgb(24, 15, 14), "SHIELDOS // ANALYSIS"),
                        };
                        draw_hazard_stripes(&p_top, top_bar, stripe_fg, stripe_bg, 9.0);
                        let badge_rect = egui::Rect::from_min_size(top_bar.min, Vec2::new(192.0, 11.0));
                        p_top.rect_filled(badge_rect, 2.0, Color32::from_rgb(20, 16, 15));
                        p_top.text(
                            badge_rect.left_center() + Vec2::new(4.0, 0.0),
                            egui::Align2::LEFT_CENTER,
                            tag_txt,
                            FontId::monospace(9.5),
                            accent_color,
                        );

                        ui.add_space(9.0);
                        ui.horizontal(|ui| {
                            // Left animated dual-ring targeting reticle (72x72) in recessed 3D well
                            let (rect, _) =
                                ui.allocate_exact_size(Vec2::splat(72.0), egui::Sense::hover());
                            let painter = ui.painter_at(rect);
                            let center = rect.center();
                            painter.rect_filled(rect, 4.0, Color32::from_rgb(13, 11, 11));
                            painter.rect_stroke(
                                rect.shrink(0.5),
                                4.0,
                                Stroke::new(1.0, Color32::from_rgb(90, 26, 20)),
                                egui::StrokeKind::Inside,
                            );

                            if self.popup_loading {
                                let t = self.popup_started_at.elapsed().as_secs_f32();
                                painter.circle_stroke(center, 27.0, Stroke::new(1.0, BORDER_LIGHT));
                                draw_egui_arc(
                                    &painter,
                                    center,
                                    27.0,
                                    t * 4.0,
                                    t * 4.0 + 2.3,
                                    Stroke::new(2.5, ACCENT_CRIMSON),
                                );
                                draw_egui_arc(
                                    &painter,
                                    center,
                                    18.5,
                                    -t * 5.2,
                                    -t * 5.2 + 2.0,
                                    Stroke::new(2.0, ACCENT_EMERALD),
                                );
                                let r = 4.5 + (t * 4.8).sin().abs() * 2.5;
                                painter.circle_filled(center, r, ACCENT_AMBER);
                            } else {
                                let v = self.popup_verdict.unwrap_or(Verdict::Clean);
                                let (bg, fg) = verdict_colors(v);
                                painter.circle_filled(center, 25.0, bg);
                                painter.circle_stroke(center, 25.0, Stroke::new(1.8, fg));
                                let glyph = match v {
                                    Verdict::Clean => "OK",
                                    Verdict::Suspicious => "WARN",
                                    Verdict::Malicious => "CRIT",
                                    Verdict::Skipped => "--",
                                };
                                painter.text(
                                    center,
                                    egui::Align2::CENTER_CENTER,
                                    glyph,
                                    FontId::monospace(13.5),
                                    fg,
                                );
                            }
                            decorate_corner_ticks(&painter, rect, ACCENT_EMERALD, 0.7);

                            ui.add_space(10.0);

                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(&self.popup_title)
                                        .size(13.5)
                                        .strong()
                                        .color(TEXT_PRIMARY),
                                );
                                ui.add_space(3.0);
                                ui.label(
                                    RichText::new(&self.popup_message)
                                        .font(FontId::monospace(11.5))
                                        .color(TEXT_BODY),
                                );
                                ui.add_space(3.0);
                                ui.label(
                                    RichText::new(&self.popup_guidance)
                                        .size(11.0)
                                        .color(TEXT_MUTED),
                                );
                                ui.add_space(6.0);
                                if secondary_button(ui, "CLOSE").clicked() {
                                    self.popup_visible = false;
                                    self.popup_dismiss_at = None;
                                }
                            });
                        });

                        ui.add_space(7.0);
                        let (bot_bar, _) =
                            ui.allocate_exact_size(Vec2::new(405.0, 4.0), egui::Sense::hover());
                        draw_hazard_stripes(&ui.painter_at(bot_bar), bot_bar, stripe_fg, stripe_bg, 9.0);
                    });
                draw_3d_bevel(ui.painter(), frame_resp.response.rect, 5.0, 0.85, accent_color);
            });
    }
}

fn draw_egui_arc(
    painter: &egui::Painter,
    center: egui::Pos2,
    radius: f32,
    start: f32,
    end: f32,
    stroke: Stroke,
) {
    let steps = 20;
    let pts: Vec<egui::Pos2> = (0..=steps)
        .map(|i| {
            let a = start + (end - start) * (i as f32 / steps as f32);
            egui::pos2(center.x + radius * a.cos(), center.y + radius * a.sin())
        })
        .collect();
    painter.add(egui::Shape::line(pts, stroke));
}

fn draw_hazard_stripes(
    painter: &egui::Painter,
    rect: egui::Rect,
    fg: Color32,
    bg: Color32,
    pitch: f32,
) {
    painter.rect_filled(rect, 0.0, bg);
    let p = painter.with_clip_rect(rect);
    let h = rect.height();
    let mut x = rect.left() - h;
    let stroke = Stroke::new((pitch * 0.42).max(2.0), fg);
    while x < rect.right() + h {
        p.line_segment(
            [egui::pos2(x, rect.bottom()), egui::pos2(x + h, rect.top())],
            stroke,
        );
        x += pitch;
    }
}

fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let lerp = |x: u8, y: u8| -> u8 { ((x as f32) + ((y as f32) - (x as f32)) * t).round() as u8 };
    Color32::from_rgba_premultiplied(
        lerp(a.r(), b.r()),
        lerp(a.g(), b.g()),
        lerp(a.b(), b.b()),
        lerp(a.a(), b.a()),
    )
}

fn draw_3d_bevel(
    painter: &egui::Painter,
    rect: egui::Rect,
    corner_r: f32,
    hover_t: f32,
    accent: Color32,
) {
    // Soft elevated drop shadows under surface
    let shadow_alpha = (90.0 + hover_t * 50.0) as u8;
    painter.rect_stroke(
        rect.translate(Vec2::new(0.0, 2.0)),
        corner_r,
        Stroke::new(2.0, Color32::from_rgba_unmultiplied(0, 0, 0, shadow_alpha)),
        egui::StrokeKind::Outside,
    );

    // Minimalist 3D top specular highlight rim + bottom recessed edge
    let top_alpha = (28.0 + hover_t * 55.0) as u8;
    let top_rim = lerp_color(
        Color32::from_rgba_unmultiplied(255, 224, 208, top_alpha),
        accent,
        hover_t * 0.45,
    );
    let pad = corner_r.max(2.0);
    painter.line_segment(
        [
            egui::pos2(rect.left() + pad, rect.top() + 1.0),
            egui::pos2(rect.right() - pad, rect.top() + 1.0),
        ],
        Stroke::new(1.0, top_rim),
    );
    painter.line_segment(
        [
            egui::pos2(rect.left() + pad, rect.bottom() - 1.0),
            egui::pos2(rect.right() - pad, rect.bottom() - 1.0),
        ],
        Stroke::new(1.0, Color32::from_rgba_unmultiplied(4, 2, 2, 185)),
    );

    if hover_t > 0.02 {
        decorate_corner_ticks(painter, rect, accent, hover_t);
    }
}

fn decorate_corner_ticks(painter: &egui::Painter, rect: egui::Rect, accent: Color32, alpha_t: f32) {
    let a = (alpha_t.clamp(0.0, 1.0) * 235.0) as u8;
    let col = Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), a);
    let arm = 7.0;
    let st = Stroke::new(1.5, col);
    let tl = rect.left_top();
    let tr = rect.right_top();
    let bl = rect.left_bottom();
    let br = rect.right_bottom();
    for seg in [
        [tl, tl + Vec2::new(arm, 0.0)],
        [tl, tl + Vec2::new(0.0, arm)],
        [tr, tr + Vec2::new(-arm, 0.0)],
        [tr, tr + Vec2::new(0.0, arm)],
        [bl, bl + Vec2::new(arm, 0.0)],
        [bl, bl + Vec2::new(0.0, -arm)],
        [br, br + Vec2::new(-arm, 0.0)],
        [br, br + Vec2::new(0.0, -arm)],
    ] {
        painter.line_segment(seg, st);
    }
}

fn draw_telemetry_waveform(painter: &egui::Painter, rect: egui::Rect, phase: f32, alert_mode: bool) {
    painter.rect_filled(rect, 3.0, Color32::from_rgb(13, 11, 11));
    painter.rect_stroke(
        rect,
        3.0,
        Stroke::new(1.0, Color32::from_rgb(65, 20, 16)),
        egui::StrokeKind::Inside,
    );
    let p = painter.with_clip_rect(rect);
    let cy = rect.center().y;
    let w = rect.width().max(1.0);
    let amp = rect.height() * 0.34;
    let wave_col = if alert_mode { ACCENT_AMBER } else { ACCENT_CRIMSON };

    for strand in 0..3 {
        let shift = strand as f32 * 0.55;
        let pts: Vec<egui::Pos2> = (0..=48)
            .map(|i| {
                let u = i as f32 / 48.0;
                let y = cy + ((u * std::f32::consts::TAU * 2.5) + phase + shift).sin() * amp;
                egui::pos2(rect.left() + u * w, y)
            })
            .collect();
        p.add(egui::Shape::line(
            pts,
            Stroke::new(if strand == 0 { 1.3 } else { 0.8 }, wave_col),
        ));
    }

    let cross_st = Stroke::new(1.0, ACCENT_EMERALD);
    for col in 1..6 {
        let cx = rect.left() + (col as f32 / 6.0) * w;
        p.line_segment([egui::pos2(cx - 3.0, cy), egui::pos2(cx + 3.0, cy)], cross_st);
        p.line_segment([egui::pos2(cx, cy - 3.0), egui::pos2(cx, cy + 3.0)], cross_st);
    }
}

fn system_node_badge(ui: &mut egui::Ui, label: &str, dot_color: Color32) {
    let id = ui.make_persistent_id(("sys_node", label));
    let hover_t = ui.ctx().animate_bool_with_time(
        id,
        ui.rect_contains_pointer(egui::Rect::from_min_size(ui.cursor().min, Vec2::new(105.0, 20.0))),
        0.15,
    );
    let bg = lerp_color(Color32::from_rgb(22, 15, 14), Color32::from_rgb(42, 22, 19), hover_t);
    let border = lerp_color(Color32::from_rgb(86, 26, 20), dot_color, hover_t * 0.8);
    let frame = Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(3))
        .inner_margin(Margin::symmetric(7, 2))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let (dot_r, _) = ui.allocate_exact_size(Vec2::splat(6.0), egui::Sense::hover());
                ui.painter().circle_filled(dot_r.center(), 2.8, dot_color);
                ui.label(
                    RichText::new(label)
                        .font(FontId::monospace(9.5))
                        .color(lerp_color(TEXT_BODY, TEXT_PRIMARY, hover_t)),
                );
            });
        });
    draw_3d_bevel(ui.painter(), frame.response.rect, 3.0, hover_t * 0.6, dot_color);
}

fn configure_minimalist_visuals(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.override_text_color = Some(TEXT_BODY);
    visuals.panel_fill = BG_CANVAS;
    visuals.window_fill = BG_CANVAS;
    visuals.extreme_bg_color = Color32::from_rgb(13, 11, 11);
    visuals.faint_bg_color = BG_SUBTLE;
    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER_LIGHT);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT_BODY);
    visuals.widgets.inactive.bg_fill = BG_SUBTLE;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER_LIGHT);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(48, 22, 18);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, ACCENT_EMBER);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    visuals.widgets.active.bg_fill = Color32::from_rgb(65, 20, 16);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT_CRIMSON);
    visuals.selection.bg_fill = Color32::from_rgb(84, 24, 18);
    visuals.selection.stroke = Stroke::new(1.0, ACCENT_AMBER);
    ctx.set_visuals(visuals);
}

fn card_frame() -> Frame {
    Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0, BORDER_LIGHT))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::same(16))
}

fn kpi_card(ui: &mut egui::Ui, label: &str, value: &str, value_color: Color32) {
    let id = ui.make_persistent_id(("kpi_card", label));
    let hover_t = ui.ctx().animate_bool_with_time(
        id,
        ui.rect_contains_pointer(egui::Rect::from_min_size(
            ui.cursor().min,
            Vec2::new(ui.available_width(), 72.0),
        )),
        0.16,
    );
    let bg = lerp_color(BG_CARD, Color32::from_rgb(38, 24, 22), hover_t);
    let border = lerp_color(BORDER_LIGHT, ACCENT_EMBER, hover_t);
    let inner = Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::same(16))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new(label)
                    .font(FontId::monospace(10.0))
                    .color(lerp_color(TEXT_MUTED, ACCENT_AMBER, hover_t)),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(value)
                    .font(FontId::monospace(20.0))
                    .strong()
                    .color(lerp_color(value_color, TEXT_PRIMARY, hover_t * 0.25)),
            );
        });
    draw_3d_bevel(ui.painter(), inner.response.rect, 4.0, hover_t, border);
}

#[allow(clippy::too_many_arguments)]
fn tactical_button(
    ui: &mut egui::Ui,
    _id_salt: &str,
    label: &str,
    base_bg: Color32,
    hover_bg: Color32,
    base_border: Color32,
    hover_border: Color32,
    text_col: Color32,
    min_size: Vec2,
) -> egui::Response {
    let text_width = label.len() as f32 * 7.6 + 22.0;
    let size = Vec2::new(min_size.x.max(text_width), min_size.y);
    let (rect, resp) = ui.allocate_at_least(size, egui::Sense::click());
    let enabled = ui.is_enabled();
    let hover_t = ui.ctx().animate_bool_with_time(resp.id, resp.hovered() && enabled, 0.16);
    let active_t = if enabled && resp.is_pointer_button_down_on() {
        1.0
    } else {
        0.0
    };
    let draw_rect = rect.translate(Vec2::new(0.0, active_t * 1.0));
    let bg = if enabled {
        lerp_color(base_bg, hover_bg, hover_t)
    } else {
        lerp_color(base_bg, BG_CANVAS, 0.55)
    };
    let border = if enabled {
        lerp_color(base_border, hover_border, hover_t)
    } else {
        Color32::from_rgb(64, 34, 30)
    };
    let fg = if enabled {
        lerp_color(text_col, Color32::WHITE, hover_t * 0.3)
    } else {
        Color32::from_rgb(138, 118, 112)
    };
    let painter = ui.painter();

    painter.rect_filled(draw_rect, 4.0, bg);
    painter.rect_stroke(draw_rect, 4.0, Stroke::new(1.0, border), egui::StrokeKind::Inside);
    draw_3d_bevel(painter, draw_rect, 4.0, hover_t * (1.0 - active_t * 0.7), border);
    painter.text(
        draw_rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        FontId::monospace(11.5),
        fg,
    );
    resp
}

fn tab_button(ui: &mut egui::Ui, current: &mut Tab, target: Tab, label: &str) {
    let active = *current == target;
    let id = ui.make_persistent_id(("tab_active", label));
    let active_t = ui.ctx().animate_bool_with_time(id, active, 0.18);
    let resp = tactical_button(
        ui,
        label,
        label,
        lerp_color(BG_SUBTLE, ACCENT_CRIMSON, active_t),
        lerp_color(Color32::from_rgb(56, 26, 22), Color32::from_rgb(238, 52, 38), active_t),
        lerp_color(BORDER_LIGHT, ACCENT_AMBER, active_t),
        ACCENT_AMBER,
        lerp_color(TEXT_MUTED, Color32::WHITE, active_t),
        Vec2::new(78.0, 28.0),
    );
    if active_t > 0.05 {
        let r = resp.rect;
        let half_w = (r.width() * 0.42) * active_t;
        ui.painter().line_segment(
            [
                egui::pos2(r.center().x - half_w, r.bottom() - 2.0),
                egui::pos2(r.center().x + half_w, r.bottom() - 2.0),
            ],
            Stroke::new(2.0, ACCENT_AMBER),
        );
    }
    if resp.clicked() {
        *current = target;
    }
}

fn primary_button(ui: &mut egui::Ui, label: &str, enabled: bool) -> egui::Response {
    ui.add_enabled_ui(enabled, |ui| {
        tactical_button(
            ui,
            label,
            label,
            ACCENT_CRIMSON,
            Color32::from_rgb(245, 58, 42),
            ACCENT_EMBER,
            ACCENT_AMBER,
            Color32::WHITE,
            Vec2::new(104.0, 32.0),
        )
    })
    .inner
}

fn secondary_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    tactical_button(
        ui,
        label,
        label,
        BG_SUBTLE,
        Color32::from_rgb(56, 30, 26),
        BORDER_LIGHT,
        ACCENT_EMBER,
        TEXT_PRIMARY,
        Vec2::new(80.0, 30.0),
    )
}

fn status_pill(ui: &mut egui::Ui, text: &str, bg: Color32, fg: Color32) {
    let resp = Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0, fg))
        .corner_radius(CornerRadius::same(3))
        .inner_margin(Margin::symmetric(7, 2))
        .show(ui, |ui| {
            ui.label(
                RichText::new(text)
                    .font(FontId::monospace(10.0))
                    .strong()
                    .color(fg),
            );
        });
    ui.painter().line_segment(
        [
            egui::pos2(resp.response.rect.left() + 3.0, resp.response.rect.top() + 1.0),
            egui::pos2(resp.response.rect.right() - 3.0, resp.response.rect.top() + 1.0),
        ],
        Stroke::new(1.0, Color32::from_rgba_unmultiplied(255, 240, 230, 42)),
    );
}

fn verdict_colors(v: Verdict) -> (Color32, Color32) {
    match v {
        Verdict::Clean => (PASTEL_GREEN_BG, PASTEL_GREEN_FG),
        Verdict::Suspicious => (PASTEL_YELLOW_BG, PASTEL_YELLOW_FG),
        Verdict::Malicious => (PASTEL_RED_BG, PASTEL_RED_FG),
        Verdict::Skipped => (BG_SUBTLE, TEXT_MUTED),
    }
}

fn main() -> eframe::Result<()> {
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([980.0, 680.0])
        .with_min_inner_size([760.0, 520.0])
        .with_title("ShieldOS — Endpoint Security");

    if let Ok(icon) = eframe::icon_data::from_png_bytes(include_bytes!("../assets/shieldos.png")) {
        viewport = viewport.with_icon(Arc::new(icon));
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "ShieldOS",
        options,
        Box::new(|cc| Ok(Box::new(ShieldApp::new(cc)))),
    )
}
