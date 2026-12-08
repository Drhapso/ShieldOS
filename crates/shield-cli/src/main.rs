use clap::{Args, Parser, Subcommand};
use serde::Serialize;
use shield_engine::scanner::modified_nanos;
use shield_engine::{
    DirectoryScanSummary, ENGINE_VERSION, IntelAssessment, RuleSet, ScanEngine, ScanOptions,
    ScanReport, Verdict, evaluate_repository_intel, evaluate_url_intel,
};
use shield_intel::{
    AiExplanation, CompositeIntelProvider, IntelKeysConfig, WinHttpClient, explain_report,
    load_local_feed_for_vault, source_catalog, sync_public_feeds,
};
use shield_monitor::{
    AnalysisPopup, MonitorConfig, MonitorEvent, QuickScanReport, install_startup_entry,
    is_service_running, query_startup_entry, read_service_events, remove_startup_entry,
    run_quick_system_scan, sample_process_memory, set_below_normal_priority,
    signal_running_service_stop, start_monitor,
};
use shield_vault::ShieldVault;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

const BRIEF_TEXT: &str = include_str!("../../../agent/brief.md");

#[derive(Parser)]
#[command(
    name = "shieldos",
    version,
    about = "ShieldOS low-footprint malware scanner and real-time file monitor"
)]
struct Cli {
    /// Human-readable terminal output instead of default JSON
    #[arg(long, global = true)]
    human: bool,

    /// Explicit JSON output mode (default)
    #[arg(long, global = true)]
    agent: bool,

    /// Print one-paragraph agent identity brief and exit
    #[arg(long)]
    brief: bool,

    /// Override default vault directory (%LOCALAPPDATA%\\ShieldOS\\vault)
    #[arg(long, global = true)]
    vault_dir: Option<PathBuf>,

    /// Load custom JSON rules file instead of built-in defaults
    #[arg(long, global = true)]
    rules: Option<PathBuf>,

    /// Suppress non-essential stderr diagnostics
    #[arg(long, global = true)]
    quiet: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a file or directory for malware, packers, and suspicious scripts
    Scan(ScanArgs),
    /// Fast security sweep of running Windows services, processes, startup entries, and hot folders
    QuickScan(QuickScanArgs),
    /// Scan a URL against local heuristics and anchored Threat Intelligence repositories
    ScanUrl(ScanUrlArgs),
    /// Start zero-CPU-standby real-time monitoring via Windows ReadDirectoryChangesW
    Watch(WatchArgs),
    /// Manage the Windows startup background service (clipboard URL + file monitor)
    Service {
        #[command(subcommand)]
        action: ServiceCmd,
    },
    /// Manage encrypted quarantine entries
    Quarantine {
        #[command(subcommand)]
        action: QuarantineCmd,
    },
    /// Manage the clean-file scan cache
    Cache {
        #[command(subcommand)]
        action: CacheCmd,
    },
    /// Inspect loaded detection rules
    Rules {
        #[command(subcommand)]
        action: RulesCmd,
    },
    /// Manage and query anchored Threat Intelligence repositories
    Intel {
        #[command(subcommand)]
        action: IntelCmd,
    },
    /// Show engine, vault, and live RAM telemetry
    Status,
    /// Generate an AI triage explanation for a file, URL, or quick system scan (never uploads files)
    Explain(ExplainArgs),
    /// Preview the bottom-right animated analysis popup window
    PopupDemo,
    /// Launch the minimalist ShieldOS graphical interface
    Gui,
}

#[derive(Args)]
struct ScanArgs {
    #[arg(long)]
    path: PathBuf,
    #[arg(long)]
    no_cache: bool,
    #[arg(long)]
    online: bool,
    #[arg(long, default_value_t = 2)]
    threads: usize,
    #[arg(long)]
    quarantine: bool,
    #[arg(long)]
    yes: bool,
    #[arg(long)]
    dry_run: bool,
}

#[derive(Args)]
struct WatchArgs {
    #[arg(long, required = true)]
    path: Vec<PathBuf>,
    #[arg(long)]
    auto_quarantine: bool,
    #[arg(long)]
    yes: bool,
    #[arg(long, default_value_t = 2)]
    threads: usize,
    /// Optional duration in seconds (useful for automated runs); omit to watch until Enter/Ctrl+C
    #[arg(long)]
    seconds: Option<u64>,
}

#[derive(Subcommand)]
enum QuarantineCmd {
    List,
    Restore {
        #[arg(long)]
        id: String,
        #[arg(long)]
        overwrite: bool,
        #[arg(long)]
        yes: bool,
    },
    Purge {
        #[arg(long)]
        id: String,
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
enum CacheCmd {
    Stats,
    Clear {
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum RulesCmd {
    List,
}

#[derive(Args)]
struct QuickScanArgs {
    /// Disable live repository queries (use local Threat Intel & rules only)
    #[arg(long)]
    offline: bool,
    /// Force re-scanning binaries even if previously cached clean
    #[arg(long)]
    no_cache: bool,
    #[arg(long, default_value_t = 2)]
    threads: usize,
    #[arg(long)]
    quarantine: bool,
    #[arg(long)]
    yes: bool,
    #[arg(long)]
    dry_run: bool,
}

#[derive(Args)]
struct ScanUrlArgs {
    #[arg(long)]
    url: String,
    #[arg(long)]
    offline: bool,
}

#[derive(Args)]
struct ExplainArgs {
    /// Target local file path to scan and explain
    #[arg(long)]
    file: Option<PathBuf>,
    /// Target URL to analyze and explain
    #[arg(long)]
    url: Option<String>,
    /// Run a quick system & services scan and explain findings
    #[arg(long)]
    quick_scan: bool,
    /// Disable network calls (use local AI analyst & offline Threat Intel only)
    #[arg(long)]
    offline: bool,
}

#[derive(Subcommand)]
enum ServiceCmd {
    /// Register auto-start on Windows logon AND start the background service immediately
    Enable {
        #[arg(long)]
        watch_dir: Vec<PathBuf>,
        #[arg(long)]
        offline: bool,
        #[arg(long)]
        auto_quarantine: bool,
        #[arg(long)]
        yes: bool,
    },
    /// Stop the background service and remove Windows auto-start registration
    Disable,
    /// Register shieldos-service.exe to start automatically on Windows logon (HKCU Run)
    Install {
        #[arg(long)]
        watch_dir: Vec<PathBuf>,
        #[arg(long)]
        offline: bool,
        #[arg(long)]
        auto_quarantine: bool,
        #[arg(long)]
        yes: bool,
    },
    /// Remove startup registration and stop any running background service
    Uninstall,
    /// Start the background service detached immediately
    Start {
        #[arg(long)]
        watch_dir: Vec<PathBuf>,
        #[arg(long)]
        offline: bool,
        #[arg(long)]
        auto_quarantine: bool,
        #[arg(long)]
        yes: bool,
    },
    /// Gracefully stop the running background service
    Stop,
    /// Show background service runtime and startup registration status
    Status,
    /// List recent clipboard URL and file events captured by the background service
    Events {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
}

#[derive(Subcommand)]
enum IntelCmd {
    /// List all 14 anchored repositories, sandboxes, TI platforms, and CVE/MITRE sources
    Sources,
    /// Download latest public MalwareBazaar & URLhaus Threat Intelligence feeds locally
    Sync,
    /// Query anchored repositories by SHA-256 hash (no file upload)
    Lookup {
        #[arg(long)]
        hash: String,
        #[arg(long)]
        offline: bool,
    },
}

#[derive(Serialize)]
struct JsonResponse<T: Serialize> {
    ok: bool,
    command: &'static str,
    data: T,
    memory_mb: f64,
}

#[derive(Serialize)]
struct ErrorResponse<'a> {
    error: bool,
    code: &'a str,
    message: String,
    suggestion: &'a str,
}

fn main() {
    let code = run();
    std::process::exit(code);
}

fn run() -> i32 {
    let mut cli = Cli::parse();
    let human = cli.human && !cli.agent;

    if cli.brief {
        println!("{}", BRIEF_TEXT.trim());
        return 0;
    }

    let Some(command) = cli.command.take() else {
        emit_error(
            "MISSING_COMMAND",
            "No subcommand specified.".into(),
            "Run 'shieldos --help' or 'shieldos status'.",
            human,
        );
        return 2;
    };

    let _ = set_below_normal_priority();

    match dispatch(&cli, command, human) {
        Ok(code) => code,
        Err((code, err_code, msg, suggestion)) => {
            emit_error(err_code, msg, suggestion, human);
            code
        }
    }
}

type CliResult = std::result::Result<i32, (i32, &'static str, String, &'static str)>;

fn dispatch(cli: &Cli, command: Commands, human: bool) -> CliResult {
    let ruleset = load_ruleset(cli.rules.as_deref())?;
    let vault_dir = resolve_vault_dir(cli.vault_dir.as_deref())?;

    match command {
        Commands::Scan(args) => {
            let vault = ShieldVault::open_at(&vault_dir).map_err(vault_err)?;
            cmd_scan(&args, ruleset, &vault, human)
        }
        Commands::QuickScan(args) => cmd_quick_scan(&args, ruleset, &vault_dir, human),
        Commands::ScanUrl(args) => cmd_scan_url(&args, &vault_dir, human),
        Commands::Watch(args) => {
            let vault = ShieldVault::open_at(&vault_dir).map_err(vault_err)?;
            cmd_watch(&args, ruleset, vault, human, cli.quiet)
        }
        Commands::Service { action } => {
            cmd_service(action, cli.vault_dir.as_deref(), &vault_dir, human)
        }
        Commands::Quarantine { action } => {
            let vault = ShieldVault::open_at(&vault_dir).map_err(vault_err)?;
            cmd_quarantine(action, &vault, human)
        }
        Commands::Cache { action } => {
            let vault = ShieldVault::open_at(&vault_dir).map_err(vault_err)?;
            cmd_cache(action, &vault, human)
        }
        Commands::Rules { action } => match action {
            RulesCmd::List => {
                if human {
                    println!("ShieldOS Ruleset v{} ({} rules)", ruleset.version, ruleset.rules.len());
                    for r in &ruleset.rules {
                        println!("  [{}] {:?} ({}) - {}", r.id, r.severity, r.score, r.name);
                    }
                } else {
                    emit_json("rules.list", &ruleset);
                }
                Ok(0)
            }
        },
        Commands::Intel { action } => cmd_intel(action, &vault_dir, human),
        Commands::Status => {
            let vault = ShieldVault::open_at(&vault_dir).map_err(vault_err)?;
            let mem = sample_process_memory();
            let cache_stats = vault.cache().stats().map_err(vault_err)?;
            let q_count = vault.quarantine().list_entries().map_err(vault_err)?.len();
            let baseline_entries = vault.baseline().entry_count().unwrap_or(0);
            #[derive(Serialize)]
            struct StatusData<'a> {
                engine_version: &'a str,
                rules_version: &'a str,
                rule_count: usize,
                vault_dir: PathBuf,
                cache_entries: u64,
                quarantine_entries: usize,
                baseline_entries: u64,
                working_set_mb: f64,
            }
            let data = StatusData {
                engine_version: ENGINE_VERSION,
                rules_version: &ruleset.version,
                rule_count: ruleset.rules.len(),
                vault_dir: vault.root_dir().to_path_buf(),
                cache_entries: cache_stats.entry_count,
                quarantine_entries: q_count,
                baseline_entries,
                working_set_mb: round2(mem.working_set_mb()),
            };
            if human {
                println!("ShieldOS Engine v{} (rules v{}, {} rules)", data.engine_version, data.rules_version, data.rule_count);
                println!(
                    "Vault: {} | Cache: {} entries | Quarantine: {} items | Baseline: {} procs | RAM: {:.2} MB",
                    data.vault_dir.display(),
                    data.cache_entries,
                    data.quarantine_entries,
                    data.baseline_entries,
                    data.working_set_mb
                );
            } else {
                emit_json("status", &data);
            }
            Ok(0)
        }
        Commands::Explain(args) => cmd_explain(&args, ruleset, &vault_dir, human),
        Commands::PopupDemo => {
            if let Some(popup) = AnalysisPopup::show_loading(
                "Analizando enlace copiado...",
                "https://www.rust-lang.org/",
                "Cotejando con repositorios locales, URLhaus, ThreatFox y OTX...",
            ) {
                std::thread::sleep(Duration::from_millis(1600));
                popup.finish_and_autoclose(
                    Verdict::Clean,
                    "Enlace verificado · Fiabilidad 90/100",
                    "https://www.rust-lang.org/",
                    "VERIFIED SAFE: 0 detecciones en repositorios configurados.",
                    2500,
                );
                std::thread::sleep(Duration::from_millis(2700));
            }
            if human {
                println!("Popup animation demo completed.");
            } else {
                emit_json("popup-demo", &serde_json::json!({ "shown": true }));
            }
            Ok(0)
        }
        Commands::Gui => {
            let exe = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.join("shieldos-gui.exe")))
                .unwrap_or_else(|| PathBuf::from("shieldos-gui.exe"));
            if !exe.exists() {
                return Err((
                    1,
                    "GUI_BINARY_NOT_FOUND",
                    format!("Could not locate {}", exe.display()),
                    "Build shield-gui or run 'cargo run --bin shieldos-gui'.",
                ));
            }
            std::process::Command::new(&exe).spawn().map_err(|e| {
                (1, "GUI_LAUNCH_FAILED", e.to_string(), "Ensure shieldos-gui.exe is executable.")
            })?;
            if human {
                println!("Launched ShieldOS GUI.");
            } else {
                emit_json("gui", &serde_json::json!({ "launched": exe }));
            }
            Ok(0)
        }
    }
}

fn cmd_scan(args: &ScanArgs, ruleset: RuleSet, vault: &ShieldVault, human: bool) -> CliResult {
    validate_safe_path(&args.path)?;
    if args.quarantine && !args.dry_run && !args.yes {
        return Err((
            2,
            "CONFIRMATION_REQUIRED",
            "Quarantining files is destructive and requires '--yes' (or '--dry-run' to preview).".into(),
            "Re-run with '--quarantine --yes' or '--quarantine --dry-run'.",
        ));
    }

    let options = ScanOptions {
        threads: args.threads.clamp(1, 8),
        ..ScanOptions::default()
    };
    let mut engine = ScanEngine::new(ruleset, options).map_err(|e| {
        (1, "ENGINE_INIT_FAILED", e.to_string(), "Check custom rules file syntax.")
    })?;
    engine.set_local_intel(load_local_feed_for_vault(vault.root_dir()));
    if args.online {
        let provider = CompositeIntelProvider::open(vault.root_dir()).map_err(|e| {
            (1, "INTEL_INIT_FAILED", e.to_string(), "Check vault directory access.")
        })?;
        engine.set_intel_provider(Arc::new(provider));
    }

    if args.path.is_file() {
        let meta = std::fs::metadata(&args.path).map_err(|e| {
            (1, "IO_ERROR", e.to_string(), "Verify file permissions and path.")
        })?;
        let mtime_ns = modified_nanos(&meta);
        let report = if !args.no_cache {
            if let Ok(Some(hit)) = vault.cache().lookup_fresh(
                &args.path,
                meta.len(),
                mtime_ns,
                ENGINE_VERSION,
                engine.rules_version(),
            ) {
                hit
            } else {
                let rep = engine.scan_file(&args.path).map_err(|e| {
                    (1, "SCAN_FAILED", e.to_string(), "Verify file is readable.")
                })?;
                let _ = vault.cache().record(&rep, mtime_ns, ENGINE_VERSION, engine.rules_version());
                rep
            }
        } else {
            engine.scan_file(&args.path).map_err(|e| {
                (1, "SCAN_FAILED", e.to_string(), "Verify file is readable.")
            })?
        };

        let mut quarantined_id = None;
        if args.quarantine
            && matches!(report.verdict, Verdict::Malicious | Verdict::Suspicious)
            && !args.dry_run
        {
            let q = vault.quarantine().quarantine_file(&report).map_err(vault_err)?;
            quarantined_id = Some(q.id);
        }

        if human {
            print_single_human(&report, quarantined_id.as_deref(), args.dry_run);
        } else {
            emit_json(
                "scan.file",
                &serde_json::json!({
                    "report": report,
                    "quarantined_id": quarantined_id,
                    "dry_run": args.dry_run
                }),
            );
        }
        return Ok(if matches!(report.verdict, Verdict::Malicious | Verdict::Suspicious) {
            3
        } else {
            0
        });
    }

    if !args.path.is_dir() {
        return Err((
            2,
            "PATH_NOT_FOUND",
            format!("Target '{}' does not exist.", args.path.display()),
            "Provide an existing file or directory via --path.",
        ));
    }

    let ignore_dirs = vec![vault.root_dir().to_path_buf()];
    let summary: DirectoryScanSummary = engine
        .scan_directory_with_hook(&args.path, &ignore_dirs, |p, size, mtime_ns| {
            if args.no_cache {
                return None;
            }
            vault
                .cache()
                .lookup_fresh(p, size, mtime_ns, ENGINE_VERSION, engine.rules_version())
                .ok()
                .flatten()
        })
        .map_err(|e| (1, "SCAN_FAILED", e.to_string(), "Check target directory permissions."))?;

    let mut quarantined_ids = Vec::new();
    for r in &summary.reports {
        if !r.cached
            && let Ok(meta) = std::fs::metadata(&r.path)
        {
            let _ = vault.cache().record(
                r,
                modified_nanos(&meta),
                ENGINE_VERSION,
                engine.rules_version(),
            );
        }
        if args.quarantine
            && !args.dry_run
            && r.verdict == Verdict::Malicious
            && let Ok(q) = vault.quarantine().quarantine_file(r)
        {
            quarantined_ids.push(q.id);
        }
    }

    let has_threats = summary.malicious_count > 0 || summary.suspicious_count > 0;
    if human {
        println!(
            "Scanned {} files ({} cache hits) in {} ms | Clean: {} | Suspicious: {} | Malicious: {}",
            summary.files_scanned,
            summary.cache_hits,
            summary.duration_ms,
            summary.clean_count,
            summary.suspicious_count,
            summary.malicious_count
        );
        for r in summary
            .reports
            .iter()
            .filter(|r| matches!(r.verdict, Verdict::Malicious | Verdict::Suspicious))
        {
            println!(
                "  [{}] score={} {} ({})",
                r.verdict.label(),
                r.risk_score,
                r.path.display(),
                r.findings
                    .iter()
                    .map(|f| f.rule_id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    } else {
        emit_json(
            "scan.dir",
            &serde_json::json!({
                "summary": summary,
                "quarantined_ids": quarantined_ids,
                "dry_run": args.dry_run
            }),
        );
    }

    Ok(if has_threats { 3 } else { 0 })
}

fn cmd_watch(
    args: &WatchArgs,
    ruleset: RuleSet,
    vault: ShieldVault,
    human: bool,
    quiet: bool,
) -> CliResult {
    if args.auto_quarantine && !args.yes {
        return Err((
            2,
            "CONFIRMATION_REQUIRED",
            "--auto-quarantine requires '--yes'.".into(),
            "Re-run with '--auto-quarantine --yes' or omit '--auto-quarantine'.",
        ));
    }
    for p in &args.path {
        validate_safe_path(p)?;
        if !p.is_dir() {
            return Err((
                2,
                "INVALID_WATCH_DIR",
                format!("'{}' is not a directory.", p.display()),
                "Pass valid directories with --path.",
            ));
        }
    }

    let options = ScanOptions {
        threads: args.threads.clamp(1, 4),
        ..ScanOptions::default()
    };
    let mut engine = ScanEngine::new(ruleset, options).map_err(|e| {
        (1, "ENGINE_INIT_FAILED", e.to_string(), "Check rules configuration.")
    })?;
    engine.set_local_intel(load_local_feed_for_vault(vault.root_dir()));
    let engine = Arc::new(engine);

    let cfg = MonitorConfig {
        directories: args.path.clone(),
        recursive: true,
        auto_quarantine: args.auto_quarantine,
        ..MonitorConfig::default()
    };

    let handle = start_monitor(cfg, engine, Some(vault), move |ev: MonitorEvent| {
        if human {
            if let Some(ref rep) = ev.report {
                println!(
                    "[{}] {} -> {} (score={}, cached={})",
                    ev.action,
                    ev.path.display(),
                    rep.verdict.label(),
                    rep.risk_score,
                    rep.cached
                );
            } else if let Some(ref err) = ev.error {
                eprintln!("[error] {}: {}", ev.path.display(), err);
            }
        } else if let Ok(line) = serde_json::to_string(&ev) {
            println!("{line}");
        }
    })
    .map_err(|e| (1, "WATCH_START_FAILED", e.to_string(), "Check directory access."))?;

    if !quiet {
        let mem = sample_process_memory();
        eprintln!(
            "ShieldOS standby watch active on {} dir(s) (Working Set: {:.2} MB, kernel-event sleep).",
            args.path.len(),
            mem.working_set_mb()
        );
    }

    if let Some(secs) = args.seconds {
        std::thread::sleep(Duration::from_secs(secs));
    } else {
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
    }

    let stats = handle.stats().clone();
    let events = stats.events_received.load(Ordering::Relaxed);
    let scanned = stats.files_scanned.load(Ordering::Relaxed);
    let hits = stats.cache_hits.load(Ordering::Relaxed);
    let threats = stats.threats_detected.load(Ordering::Relaxed);
    handle.stop();

    if !human {
        emit_json(
            "watch.summary",
            &serde_json::json!({
                "events_received": events,
                "files_scanned": scanned,
                "cache_hits": hits,
                "threats_detected": threats
            }),
        );
    }
    Ok(0)
}

fn cmd_quarantine(action: QuarantineCmd, vault: &ShieldVault, human: bool) -> CliResult {
    match action {
        QuarantineCmd::List => {
            let entries = vault.quarantine().list_entries().map_err(vault_err)?;
            if human {
                println!("Quarantine entries: {}", entries.len());
                for e in &entries {
                    println!(
                        "  {} | score={} | {} | {}",
                        e.id,
                        e.risk_score,
                        e.threat_summary,
                        e.original_path.display()
                    );
                }
            } else {
                emit_json("quarantine.list", &entries);
            }
            Ok(0)
        }
        QuarantineCmd::Restore { id, overwrite, yes } => {
            if overwrite && !yes {
                return Err((
                    2,
                    "CONFIRMATION_REQUIRED",
                    "--overwrite requires '--yes'.".into(),
                    "Re-run with '--overwrite --yes'.",
                ));
            }
            let entry = vault
                .quarantine()
                .restore_file(&id, overwrite)
                .map_err(vault_err)?;
            if human {
                println!("Restored {} -> {}", entry.id, entry.original_path.display());
            } else {
                emit_json("quarantine.restore", &entry);
            }
            Ok(0)
        }
        QuarantineCmd::Purge { id, yes, dry_run } => {
            if !dry_run && !yes {
                return Err((
                    2,
                    "CONFIRMATION_REQUIRED",
                    "Purging permanently deletes the encrypted artifact and requires '--yes'.".into(),
                    "Re-run with '--yes' or '--dry-run'.",
                ));
            }
            if dry_run {
                emit_json("quarantine.purge", &serde_json::json!({ "dry_run": true, "id": id }));
                return Ok(0);
            }
            let entry = vault.quarantine().purge_entry(&id).map_err(vault_err)?;
            if human {
                println!("Purged {}", entry.id);
            } else {
                emit_json("quarantine.purge", &entry);
            }
            Ok(0)
        }
    }
}

fn cmd_cache(action: CacheCmd, vault: &ShieldVault, human: bool) -> CliResult {
    match action {
        CacheCmd::Stats => {
            let stats = vault.cache().stats().map_err(vault_err)?;
            if human {
                println!("Cache entries: {}", stats.entry_count);
            } else {
                emit_json("cache.stats", &stats);
            }
            Ok(0)
        }
        CacheCmd::Clear { yes } => {
            if !yes {
                return Err((
                    2,
                    "CONFIRMATION_REQUIRED",
                    "Clearing the scan cache requires '--yes'.".into(),
                    "Re-run with 'shieldos cache clear --yes'.",
                ));
            }
            let removed = vault.cache().clear().map_err(vault_err)?;
            if human {
                println!("Cleared {} cache entries.", removed);
            } else {
                emit_json("cache.clear", &serde_json::json!({ "removed": removed }));
            }
            Ok(0)
        }
    }
}

fn load_ruleset(path: Option<&Path>) -> std::result::Result<RuleSet, (i32, &'static str, String, &'static str)> {
    match path {
        Some(p) => {
            validate_safe_path(p)?;
            RuleSet::from_file(p).map_err(|e| {
                (2, "INVALID_RULESET", e.to_string(), "Verify JSON rule schema.")
            })
        }
        None => Ok(RuleSet::builtin()),
    }
}

fn resolve_vault_dir(dir: Option<&Path>) -> std::result::Result<PathBuf, (i32, &'static str, String, &'static str)> {
    let path = match dir {
        Some(d) => {
            validate_safe_path(d)?;
            d.to_path_buf()
        }
        None => std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("ShieldOS")
            .join("vault"),
    };
    std::fs::create_dir_all(&path)
        .map_err(|e| (1, "VAULT_ERROR", e.to_string(), "Check vault path and permissions."))?;
    Ok(path)
}

fn vault_err(e: shield_vault::VaultError) -> (i32, &'static str, String, &'static str) {
    (1, "VAULT_ERROR", e.to_string(), "Check vault path and permissions.")
}

fn validate_safe_path(path: &Path) -> std::result::Result<(), (i32, &'static str, String, &'static str)> {
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err((
                2,
                "UNSAFE_PATH_TRAVERSAL",
                format!("Path '{}' contains disallowed '..' traversal.", path.display()),
                "Provide an explicit normalized path without '..'.",
            ));
        }
    }
    Ok(())
}

fn emit_json<T: Serialize>(command: &'static str, data: &T) {
    let mem = sample_process_memory();
    let payload = JsonResponse {
        ok: true,
        command,
        data,
        memory_mb: round2(mem.working_set_mb()),
    };
    if let Ok(text) = serde_json::to_string_pretty(&payload) {
        println!("{text}");
    }
}

fn emit_error(code: &str, message: String, suggestion: &str, human: bool) {
    if human {
        eprintln!("Error [{code}]: {message}\nSuggestion: {suggestion}");
    } else {
        let err = ErrorResponse {
            error: true,
            code,
            message,
            suggestion,
        };
        if let Ok(text) = serde_json::to_string(&err) {
            eprintln!("{text}");
        }
    }
}

fn print_single_human(report: &ScanReport, quarantined_id: Option<&str>, dry_run: bool) {
    println!(
        "[{}] score={}/100 | entropy={:.2} | {} bytes | cached={}",
        report.verdict.label(),
        report.risk_score,
        report.entropy,
        report.size_bytes,
        report.cached
    );
    println!("  Path:        {}", report.path.display());
    println!("  SHA256:      {}", report.sha256);
    println!(
        "  Reliability: {}/100 ({})",
        report.intel.reliability_score, report.intel.summary
    );
    if !report.intel.mitre_ttps.is_empty() {
        let ttps = report
            .intel
            .mitre_ttps
            .iter()
            .map(|t| format!("{} ({})", t.id, t.name))
            .collect::<Vec<_>>()
            .join(", ");
        println!("  MITRE ATT&CK: {ttps}");
    }
    if !report.intel.cve_context.is_empty() {
        let cves = report
            .intel
            .cve_context
            .iter()
            .map(|c| c.cve_id.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        println!("  CVE Context:  {cves}");
    }
    for f in &report.findings {
        println!("  - [{}] {} ({}): {}", f.rule_id, f.category, f.score, f.evidence);
    }
    if let Some(qid) = quarantined_id {
        println!("  Quarantined as: {qid}");
    } else if dry_run && matches!(report.verdict, Verdict::Malicious | Verdict::Suspicious) {
        println!("  Dry-run: file would be quarantined.");
    }
}

fn cmd_intel(action: IntelCmd, vault_dir: &Path, human: bool) -> CliResult {
    match action {
        IntelCmd::Sources => {
            let keys = IntelKeysConfig::load(Some(vault_dir));
            let catalog = source_catalog(&keys);
            if human {
                println!("ShieldOS Anchored Threat Intelligence Sources ({}):", catalog.len());
                for s in &catalog {
                    let state = if s.configured { "ready" } else { "key-optional/offline" };
                    println!("  [{:?}] {} -> {}", s.category, s.name, state);
                }
            } else {
                emit_json("intel.sources", &catalog);
            }
            Ok(0)
        }
        IntelCmd::Sync => {
            let client = WinHttpClient::with_timeout_ms(8000);
            let keys = IntelKeysConfig::load(Some(vault_dir));
            let out_path = CompositeIntelProvider::synced_feed_path(vault_dir);
            let summary = sync_public_feeds(&client, &keys, &out_path).map_err(|e| {
                (1, "INTEL_SYNC_FAILED", e.to_string(), "Check internet connectivity.")
            })?;
            if human {
                println!(
                    "Synced {} hashes, {} URLs, {} CVE indicators -> {}",
                    summary.hashes_synced,
                    summary.iocs_synced,
                    summary.cves_synced,
                    out_path.display()
                );
                for note in &summary.notes {
                    println!("  - {note}");
                }
            } else {
                emit_json(
                    "intel.sync",
                    &serde_json::json!({
                        "summary": summary,
                        "feed_path": out_path
                    }),
                );
            }
            Ok(0)
        }
        IntelCmd::Lookup { hash, offline } => {
            let normalized = hash.trim().to_ascii_lowercase();
            if normalized.len() != 64 || !normalized.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err((
                    2,
                    "INVALID_SHA256",
                    "Expected a 64-character hexadecimal SHA-256 digest.".into(),
                    "Pass '--hash <64-hex-sha256>'.",
                ));
            }
            let feed = load_local_feed_for_vault(vault_dir);
            let provider = if offline {
                None
            } else {
                Some(CompositeIntelProvider::open(vault_dir).map_err(|e| {
                    (1, "INTEL_INIT_FAILED", e.to_string(), "Check vault directory access.")
                })?)
            };

            let mut report = ScanReport {
                path: PathBuf::from(format!("sha256:{normalized}")),
                size_bytes: 0,
                sha256: normalized,
                entropy: 0.0,
                verdict: Verdict::Clean,
                risk_score: 0,
                findings: Vec::new(),
                pe: None,
                intel: IntelAssessment::default(),
                scan_duration_us: 0,
                cached: false,
            };

            let defaults = ScanOptions::default();
            evaluate_repository_intel(
                &mut report,
                &[],
                &feed,
                provider.as_ref().map(|p| p as &dyn shield_engine::ThreatIntelProvider),
                defaults.suspicious_threshold,
                defaults.malicious_threshold,
            );

            if human {
                print_single_human(&report, None, false);
                for m in &report.intel.repository_matches {
                    println!(
                        "    * [{}] {:?} — {}",
                        m.source.display_name(),
                        m.status,
                        m.details
                    );
                }
            } else {
                emit_json("intel.lookup", &report);
            }
            Ok(if matches!(report.verdict, Verdict::Malicious | Verdict::Suspicious) {
                3
            } else {
                0
            })
        }
    }
}

fn cmd_scan_url(args: &ScanUrlArgs, vault_dir: &Path, human: bool) -> CliResult {
    let trimmed = args.url.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err((
            2,
            "INVALID_URL",
            "URL must start with 'http://' or 'https://'.".into(),
            "Pass a full URL via '--url https://example.com'.",
        ));
    }

    let feed = load_local_feed_for_vault(vault_dir);
    let provider = if args.offline {
        None
    } else {
        Some(CompositeIntelProvider::open(vault_dir).map_err(|e| {
            (1, "INTEL_INIT_FAILED", e.to_string(), "Check vault access.")
        })?)
    };

    let defaults = ScanOptions::default();
    let report = evaluate_url_intel(
        trimmed,
        &feed,
        provider.as_ref().map(|p| p as &dyn shield_engine::ThreatIntelProvider),
        defaults.suspicious_threshold,
        defaults.malicious_threshold,
    );

    if human {
        println!(
            "[{}] score={}/100 | host={} | Reliability: {}/100",
            report.verdict.label(),
            report.risk_score,
            report.host,
            report.intel.reliability_score
        );
        println!("  URL:     {}", report.url);
        println!("  Summary: {}", report.intel.summary);
        for f in &report.findings {
            println!("  - [{}] {} ({}): {}", f.rule_id, f.category, f.score, f.evidence);
        }
        for m in &report.intel.repository_matches {
            println!("    * [{}] {:?} — {}", m.source.display_name(), m.status, m.details);
        }
    } else {
        emit_json("scan-url", &report);
    }

    Ok(if matches!(report.verdict, Verdict::Malicious | Verdict::Suspicious) {
        3
    } else {
        0
    })
}

fn cmd_quick_scan(
    args: &QuickScanArgs,
    ruleset: RuleSet,
    vault_dir: &Path,
    human: bool,
) -> CliResult {
    if args.quarantine && !args.dry_run && !args.yes {
        return Err((
            2,
            "CONFIRMATION_REQUIRED",
            "Quarantining detected binaries requires '--yes' (or '--dry-run').".into(),
            "Re-run with '--quarantine --yes' or '--quarantine --dry-run'.",
        ));
    }

    let options = ScanOptions {
        threads: args.threads.clamp(1, 8),
        ..ScanOptions::default()
    };
    let mut engine = ScanEngine::new(ruleset, options).map_err(|e| {
        (1, "ENGINE_INIT_FAILED", e.to_string(), "Check rules configuration.")
    })?;
    engine.set_local_intel(load_local_feed_for_vault(vault_dir));
    if !args.offline {
        engine.set_intel_provider(Arc::new(CompositeIntelProvider::open_lock_free(vault_dir)));
    }

    let vault = ShieldVault::open_at(vault_dir).ok();
    let report: QuickScanReport =
        run_quick_system_scan(&engine, vault.as_ref(), !args.no_cache);

    let mut quarantined_ids = Vec::new();
    if args.quarantine
        && !args.dry_run
        && let Some(ref v) = vault
    {
        for rep in &report.binary_reports {
            if rep.verdict == Verdict::Malicious
                && let Ok(q) = v.quarantine().quarantine_file(rep)
            {
                quarantined_ids.push(q.id);
            }
        }
    }

    let has_threats = report.malicious_count > 0 || report.suspicious_count > 0;
    if human {
        println!(
            "Quick System Scan ({} ms): {} procs | {} active services | {} startup | {} unique binaries ({} cached)",
            report.duration_ms,
            report.processes_inspected,
            report.services_inspected,
            report.startup_entries_inspected,
            report.unique_binaries_scanned,
            report.cache_hits
        );
        println!(
            "  Clean: {} | Suspicious: {} | Malicious: {} | Runtime alerts: {}",
            report.clean_count,
            report.suspicious_count,
            report.malicious_count,
            report.runtime_alerts.len()
        );
        for alert in &report.runtime_alerts {
            println!(
                "  [RUNTIME:{}] {} (pid={}): {}",
                alert.source_kind, alert.name, alert.pid, alert.command_line
            );
            for f in &alert.findings {
                println!("    - [{}] {} ({}): {}", f.rule_id, f.category, f.score, f.evidence);
            }
        }
        for rep in report
            .binary_reports
            .iter()
            .filter(|r| matches!(r.verdict, Verdict::Malicious | Verdict::Suspicious))
        {
            print_single_human(rep, None, args.dry_run);
        }
    } else {
        emit_json(
            "quick-scan",
            &serde_json::json!({
                "report": report,
                "quarantined_ids": quarantined_ids,
                "dry_run": args.dry_run
            }),
        );
    }

    Ok(if has_threats { 3 } else { 0 })
}

fn cmd_service(
    action: ServiceCmd,
    vault_override: Option<&Path>,
    vault_dir: &Path,
    human: bool,
) -> CliResult {
    let service_exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("shieldos-service.exe")))
        .unwrap_or_else(|| PathBuf::from("shieldos-service.exe"));

    match action {
        ServiceCmd::Enable {
            watch_dir,
            offline,
            auto_quarantine,
            yes,
        } => {
            if auto_quarantine && !yes {
                return Err((
                    2,
                    "CONFIRMATION_REQUIRED",
                    "--auto-quarantine requires '--yes'.".into(),
                    "Re-run with '--auto-quarantine --yes'.",
                ));
            }
            if !service_exe.exists() {
                return Err((
                    1,
                    "SERVICE_BINARY_NOT_FOUND",
                    format!("Could not find {}", service_exe.display()),
                    "Build shieldos-service.exe first.",
                ));
            }
            let args_str =
                build_service_cmdline_str(vault_override, &watch_dir, offline, auto_quarantine);
            let cmd_line = install_startup_entry(&service_exe, &args_str).map_err(|e| {
                (1, "STARTUP_REGISTER_FAILED", e.to_string(), "Check registry permissions.")
            })?;
            let mut started_now = false;
            if !is_service_running() {
                let args =
                    build_service_args_vec(vault_override, &watch_dir, offline, auto_quarantine);
                std::process::Command::new(&service_exe)
                    .args(&args)
                    .spawn()
                    .map_err(|e| {
                        (1, "SERVICE_START_FAILED", e.to_string(), "Check executable permissions.")
                    })?;
                started_now = true;
            }
            if human {
                println!("Auto-start registered & background clipboard/file service active.");
                println!("  Startup: {cmd_line}");
            } else {
                emit_json(
                    "service.enable",
                    &serde_json::json!({
                        "startup_command": cmd_line,
                        "started_now": started_now
                    }),
                );
            }
            Ok(0)
        }
        ServiceCmd::Disable => {
            let stopped = signal_running_service_stop();
            let removed = remove_startup_entry().map_err(|e| {
                (1, "STARTUP_REMOVE_FAILED", e.to_string(), "Check registry permissions.")
            })?;
            if human {
                println!("Auto-start removed={removed} | Background service stopped={stopped}");
            } else {
                emit_json(
                    "service.disable",
                    &serde_json::json!({ "startup_removed": removed, "stop_signaled": stopped }),
                );
            }
            Ok(0)
        }
        ServiceCmd::Install {
            watch_dir,
            offline,
            auto_quarantine,
            yes,
        } => {
            if auto_quarantine && !yes {
                return Err((
                    2,
                    "CONFIRMATION_REQUIRED",
                    "--auto-quarantine requires '--yes'.".into(),
                    "Re-run with '--auto-quarantine --yes'.",
                ));
            }
            if !service_exe.exists() {
                return Err((
                    1,
                    "SERVICE_BINARY_NOT_FOUND",
                    format!("Could not find {}", service_exe.display()),
                    "Build shieldos-service.exe first via 'cargo build --release'.",
                ));
            }
            let args_str = build_service_cmdline_str(vault_override, &watch_dir, offline, auto_quarantine);
            let cmd_line = install_startup_entry(&service_exe, &args_str).map_err(|e| {
                (1, "STARTUP_REGISTER_FAILED", e.to_string(), "Check registry permissions.")
            })?;
            if human {
                println!("Registered ShieldOS background service in HKCU\\...\\Run:");
                println!("  {cmd_line}");
            } else {
                emit_json(
                    "service.install",
                    &serde_json::json!({ "command": cmd_line, "exe": service_exe }),
                );
            }
            Ok(0)
        }
        ServiceCmd::Uninstall => {
            let stopped = signal_running_service_stop();
            let removed = remove_startup_entry().map_err(|e| {
                (1, "STARTUP_REMOVE_FAILED", e.to_string(), "Check registry permissions.")
            })?;
            if human {
                println!("Startup entry removed={removed} | Running service signaled to stop={stopped}");
            } else {
                emit_json(
                    "service.uninstall",
                    &serde_json::json!({ "startup_removed": removed, "stop_signaled": stopped }),
                );
            }
            Ok(0)
        }
        ServiceCmd::Start {
            watch_dir,
            offline,
            auto_quarantine,
            yes,
        } => {
            if auto_quarantine && !yes {
                return Err((
                    2,
                    "CONFIRMATION_REQUIRED",
                    "--auto-quarantine requires '--yes'.".into(),
                    "Re-run with '--auto-quarantine --yes'.",
                ));
            }
            if is_service_running() {
                if human {
                    println!("ShieldOS background service is already running.");
                } else {
                    emit_json("service.start", &serde_json::json!({ "already_running": true }));
                }
                return Ok(0);
            }
            if !service_exe.exists() {
                return Err((
                    1,
                    "SERVICE_BINARY_NOT_FOUND",
                    format!("Could not find {}", service_exe.display()),
                    "Build shieldos-service.exe first.",
                ));
            }
            let args = build_service_args_vec(vault_override, &watch_dir, offline, auto_quarantine);
            std::process::Command::new(&service_exe)
                .args(&args)
                .spawn()
                .map_err(|e| (1, "SERVICE_START_FAILED", e.to_string(), "Check executable permissions."))?;
            if human {
                println!("Started ShieldOS background service (clipboard URL + file standby).");
            } else {
                emit_json(
                    "service.start",
                    &serde_json::json!({ "started": true, "exe": service_exe, "args": args }),
                );
            }
            Ok(0)
        }
        ServiceCmd::Stop => {
            let signaled = signal_running_service_stop();
            if human {
                if signaled {
                    println!("Sent graceful stop signal to ShieldOS background service.");
                } else {
                    println!("ShieldOS background service is not currently running.");
                }
            } else {
                emit_json("service.stop", &serde_json::json!({ "signaled": signaled }));
            }
            Ok(0)
        }
        ServiceCmd::Status => {
            let running = is_service_running();
            let startup_cmd = query_startup_entry();
            let recent_events = read_service_events(vault_dir, 10).len();
            if human {
                println!(
                    "Service running: {running} | Startup registered: {} | Recent events: {recent_events}",
                    startup_cmd.as_deref().unwrap_or("no")
                );
            } else {
                emit_json(
                    "service.status",
                    &serde_json::json!({
                        "running": running,
                        "startup_registered": startup_cmd.is_some(),
                        "startup_command": startup_cmd,
                        "recent_events": recent_events
                    }),
                );
            }
            Ok(0)
        }
        ServiceCmd::Events { limit } => {
            let events = read_service_events(vault_dir, limit);
            if human {
                println!("Recent background service events ({}):", events.len());
                for ev in &events {
                    println!(
                        "  [{}] [{}] score={} rel={} {} — {}",
                        ev.kind,
                        ev.verdict.label(),
                        ev.risk_score,
                        ev.reliability_score,
                        ev.target,
                        ev.summary
                    );
                }
            } else {
                emit_json("service.events", &events);
            }
            Ok(0)
        }
    }
}

fn build_service_args_vec(
    vault_override: Option<&Path>,
    watch_dirs: &[PathBuf],
    offline: bool,
    auto_quarantine: bool,
) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(v) = vault_override {
        args.push("--vault-dir".into());
        args.push(v.display().to_string());
    }
    for d in watch_dirs {
        args.push("--watch-dir".into());
        args.push(d.display().to_string());
    }
    if offline {
        args.push("--offline".into());
    }
    if auto_quarantine {
        args.push("--auto-quarantine".into());
    }
    args
}

fn build_service_cmdline_str(
    vault_override: Option<&Path>,
    watch_dirs: &[PathBuf],
    offline: bool,
    auto_quarantine: bool,
) -> String {
    let mut parts = Vec::new();
    if let Some(v) = vault_override {
        parts.push(format!("--vault-dir \"{}\"", v.display()));
    }
    for d in watch_dirs {
        parts.push(format!("--watch-dir \"{}\"", d.display()));
    }
    if offline {
        parts.push("--offline".into());
    }
    if auto_quarantine {
        parts.push("--auto-quarantine".into());
    }
    parts.join(" ")
}

fn cmd_explain(args: &ExplainArgs, ruleset: RuleSet, vault_dir: &Path, human: bool) -> CliResult {
    let keys = IntelKeysConfig::load(Some(vault_dir));
    let ser_err = |e: serde_json::Error| {
        (1, "SERIALIZE_ERROR", e.to_string(), "Unexpected report serialization failure.")
    };
    let eng_err = |e: shield_engine::EngineError| {
        (1, "ENGINE_ERROR", e.to_string(), "Verify target path and ruleset.")
    };

    let (target_kind, report_val, exit_code) = if let Some(ref url) = args.url {
        let local_feed = load_local_feed_for_vault(vault_dir);
        let provider = (!args.offline).then(|| CompositeIntelProvider::open_lock_free(vault_dir));
        let prov_ref = provider
            .as_ref()
            .map(|p| p as &dyn shield_engine::ThreatIntelProvider);
        let opts = ScanOptions::default();
        let rep = evaluate_url_intel(
            url,
            &local_feed,
            prov_ref,
            opts.suspicious_threshold,
            opts.malicious_threshold,
        );
        let code = if matches!(rep.verdict, Verdict::Suspicious | Verdict::Malicious) { 3 } else { 0 };
        ("url", serde_json::to_value(&rep).map_err(ser_err)?, code)
    } else if let Some(ref path) = args.file {
        if !path.is_file() {
            return Err((
                2,
                "TARGET_NOT_FOUND",
                format!("File does not exist: {}", path.display()),
                "Provide a valid file path with `--file`.",
            ));
        }
        let mut engine = ScanEngine::new(ruleset, ScanOptions::default()).map_err(eng_err)?;
        engine.set_local_intel(load_local_feed_for_vault(vault_dir));
        if !args.offline {
            engine.set_intel_provider(Arc::new(CompositeIntelProvider::open_lock_free(vault_dir)));
        }
        let rep = engine.scan_file(path).map_err(eng_err)?;
        let code = if matches!(rep.verdict, Verdict::Suspicious | Verdict::Malicious) { 3 } else { 0 };
        ("file", serde_json::to_value(&rep).map_err(ser_err)?, code)
    } else if args.quick_scan {
        let vault = ShieldVault::open_at(vault_dir).map_err(vault_err)?;
        let mut engine = ScanEngine::new(ruleset, ScanOptions::default()).map_err(eng_err)?;
        engine.set_local_intel(load_local_feed_for_vault(vault_dir));
        if !args.offline {
            engine.set_intel_provider(Arc::new(CompositeIntelProvider::open_lock_free(vault_dir)));
        }
        let qrep = run_quick_system_scan(&engine, Some(&vault), true);
        let code = if qrep.suspicious_count + qrep.malicious_count > 0 { 3 } else { 0 };
        ("quick-scan", serde_json::to_value(&qrep).map_err(ser_err)?, code)
    } else {
        return Err((
            2,
            "INVALID_ARGUMENT",
            "Specify --file <path>, --url <url>, or --quick-scan for `shieldos explain`.".into(),
            "Run `shieldos explain --help` for usage.",
        ));
    };

    let explanation: AiExplanation = explain_report(&keys, target_kind, &report_val, args.offline);
    if human {
        println!("=== ShieldOS AI Triage ({}) ===", explanation.backend);
        println!("Target:          {}", explanation.target_summary);
        println!("Risk Assessment: {}", explanation.risk_assessment);
        println!("False Positive:  {}", explanation.false_positive_likelihood);
        println!("Reasoning:       {}", explanation.reasoning);
        if !explanation.recommended_actions.is_empty() {
            println!("Recommended Actions:");
            for act in &explanation.recommended_actions {
                println!("  - {act}");
            }
        }
    } else {
        emit_json("explain", &explanation);
    }
    Ok(exit_code)
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}
