//! Tauri v2 companion helpers for Thoon (`tauri_updater_endpoint` and panic hook).
//!
//! This crate has zero external dependencies outside `thoon-sdk` so it works cleanly
//! in any Tauri app without coupling to a specific `tauri` or `tauri-plugin-updater` version.

use std::sync::Arc;
use thoon_sdk::{percent_encode, CrashReport, HttpTransport, ThoonClient, DEFAULT_BASE_URL};

/// Builds the Tauri v2 `plugins.updater.endpoints` URL template for a Thoon project and channel.
///
/// The returned URL contains Tauri's `{{target}}`, `{{arch}}`, and `{{current_version}}`
/// placeholders and matches `@thoon-sdk/tauri`'s `tauriUpdaterConfig()`.
pub fn tauri_updater_endpoint(
    org: &str,
    project: &str,
    channel: &str,
    base_url: Option<&str>,
) -> String {
    let base = base_url
        .unwrap_or(DEFAULT_BASE_URL)
        .trim()
        .trim_end_matches('/');
    let ch = {
        let trimmed = channel.trim();
        if trimmed.is_empty() {
            "stable"
        } else {
            trimmed
        }
    };
    format!(
        "{base}/u/{}/{}/ch/{}/latest.json?platform={{{{target}}}}&arch={{{{arch}}}}&currentVersion={{{{current_version}}}}",
        percent_encode(org.trim()),
        percent_encode(project.trim()),
        percent_encode(ch),
    )
}

/// Builds a Tauri updater endpoint backed by a custom CDN / feed base URL.
pub fn tauri_updater_endpoint_for_feed(feed_base_url: &str, channel: &str) -> String {
    let base = feed_base_url.trim().trim_end_matches('/');
    let ch = {
        let trimmed = channel.trim();
        if trimmed.is_empty() {
            "stable"
        } else {
            trimmed
        }
    };
    format!(
        "{base}/ch/{}/latest.json?platform={{{{target}}}}&arch={{{{arch}}}}&currentVersion={{{{current_version}}}}",
        percent_encode(ch),
    )
}

/// Builds the header list for passing to Tauri's `updater_builder().headers(...)`.
pub fn tauri_updater_headers(
    device_id: Option<&str>,
    license_key: Option<&str>,
) -> Vec<(String, String)> {
    let mut headers = Vec::new();
    if let Some(id) = device_id.filter(|s| !s.is_empty()) {
        headers.push(("X-Device-Id".to_string(), id.to_string()));
    }
    if let Some(key) = license_key.filter(|s| !s.is_empty()) {
        headers.push(("X-License-Key".to_string(), key.to_string()));
    }
    headers
}

/// Installs a Rust panic hook tailored for Tauri apps that forwards uncaught Rust panics
/// (which never reach the webview JS error handler) to Thoon Crash Guard.
///
/// Errors during reporting are swallowed so the original panic hook always runs.
pub fn install_tauri_panic_hook<T>(client: Arc<ThoonClient<T>>) -> bool
where
    T: HttpTransport + 'static,
{
    install_tauri_panic_hook_with(move |report| {
        let _ = client.report_crash(&report);
    })
}

/// Installs a Tauri-scoped panic hook that calls `on_crash` with a normalized `CrashReport`.
/// Useful when reporting over an async runtime channel or custom Tauri HTTP transport.
pub fn install_tauri_panic_hook_with<F>(on_crash: F) -> bool
where
    F: Fn(CrashReport) + Send + Sync + 'static,
{
    thoon_sdk::install_panic_hook(move |mut report| {
        report.error_type = "tauri_rust_panic".to_string();
        let sig = report.signature.unwrap_or_else(|| "panic".to_string());
        report.signature = if sig.starts_with("tauri:") {
            Some(sig)
        } else {
            Some(format!("tauri:{sig}"))
        };
        on_crash(report);
    })
}
