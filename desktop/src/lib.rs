//! Lifecycle, startup telemetry, update check, and Crash Guard helpers for
//! Slint, Iced, egui, Dioxus, GPUI, and Rust CLI applications.
//!
//! Zero external dependencies outside `thoon-sdk`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use thoon_sdk::{
    lock_unpoison, CrashReport, HttpTransport, ReportStartOptions, ThoonClient, ThoonError,
    UpdateCheck,
};

/// Framework tag recorded in crash signatures so reports from different Rust
/// desktop shells stay easy to group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopFramework {
    Slint,
    Iced,
    Egui,
    Dioxus,
    Gpui,
    Cli,
    Custom(&'static str),
}

impl DesktopFramework {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Slint => "slint",
            Self::Iced => "iced",
            Self::Egui => "egui",
            Self::Dioxus => "dioxus",
            Self::Gpui => "gpui",
            Self::Cli => "cli",
            Self::Custom(name) => name,
        }
    }
}

/// Manages startup telemetry, clean shutdown tracking, update checks, and panic
/// reporting for a Rust desktop app or CLI.
pub struct DesktopLifecycle<T: HttpTransport> {
    client: Arc<ThoonClient<T>>,
    framework: DesktopFramework,
    started: AtomicBool,
    stopped: AtomicBool,
    state: Mutex<LifecycleState>,
}

#[derive(Debug, Default)]
struct LifecycleState {
    last_check: Option<UpdateCheck>,
}

impl<T: HttpTransport + 'static> DesktopLifecycle<T> {
    pub fn new(client: Arc<ThoonClient<T>>, framework: DesktopFramework) -> Self {
        Self {
            client,
            framework,
            started: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            state: Mutex::new(LifecycleState::default()),
        }
    }

    pub fn client(&self) -> &Arc<ThoonClient<T>> {
        &self.client
    }

    pub fn framework(&self) -> DesktopFramework {
        self.framework
    }

    /// Reports a successful app boot (`boot-ok`) once per lifecycle instance.
    /// Concurrent callers are serialized atomically via `compare_exchange`.
    pub fn on_startup(&self) -> Result<(), ThoonError> {
        self.on_startup_with(&ReportStartOptions::default())
    }

    pub fn on_startup_with(&self, opts: &ReportStartOptions) -> Result<(), ThoonError> {
        if self
            .started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Ok(());
        }
        if let Err(err) = self.client.report_start_with(opts) {
            self.started.store(false, Ordering::Release);
            return Err(err);
        }
        Ok(())
    }

    /// Marks the app as cleanly shut down.
    pub fn on_shutdown(&self) {
        self.stopped.store(true, Ordering::Release);
    }

    pub fn is_started(&self) -> bool {
        self.started.load(Ordering::Acquire)
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    /// Checks for updates and caches the latest result for UI frameworks (e.g. egui/Iced
    /// immediate/update loops or Slint callbacks) to read without blocking rendering.
    pub fn check_for_updates(&self) -> Result<UpdateCheck, ThoonError> {
        let result = self.client.check_update()?;
        lock_unpoison(&self.state).last_check = Some(result.clone());
        Ok(result)
    }

    pub fn last_update_check(&self) -> Option<UpdateCheck> {
        lock_unpoison(&self.state).last_check.clone()
    }

    /// Reports a non-panic error (e.g. I/O failure or fatal UI error) scoped to the framework.
    pub fn report_error(
        &self,
        error_type: &str,
        message: &str,
        location: &str,
    ) -> Result<(), ThoonError> {
        let fw = self.framework.as_str();
        self.client.report_crash(&CrashReport {
            error_type: error_type.to_string(),
            message: message.to_string(),
            signature: Some(format!("{fw}:{location}")),
            stack: None,
            format: None,
        })
    }

    /// Installs a panic hook tagged with the desktop framework name.
    pub fn install_panic_hook(&self) -> bool {
        let client = self.client.clone();
        let fw = self.framework.as_str();
        thoon_sdk::install_panic_hook(move |mut report| {
            report.error_type = format!("{fw}_panic");
            let sig = report.signature.unwrap_or_else(|| "panic".to_string());
            report.signature = Some(format!("{fw}:{sig}"));
            let _ = client.report_crash(&report);
        })
    }
}

/// Runs a CLI or desktop entry closure under Crash Guard: reports startup on boot,
/// installs a panic hook, and forwards returned `Err` values as crash reports.
pub fn run_guarded<T, F, R>(lifecycle: &DesktopLifecycle<T>, entry: F) -> Result<R, String>
where
    T: HttpTransport + 'static,
    F: FnOnce() -> Result<R, String>,
{
    let _ = lifecycle.on_startup();
    lifecycle.install_panic_hook();
    match entry() {
        Ok(value) => {
            lifecycle.on_shutdown();
            Ok(value)
        }
        Err(err) => {
            let _ = lifecycle.report_error("runtime_error", &err, "entry");
            lifecycle.on_shutdown();
            Err(err)
        }
    }
}
