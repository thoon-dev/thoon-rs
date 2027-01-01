//! Minimal zero-dependency Thoon client for Rust apps (Tauri, Slint, Iced, egui, Dioxus, GPUI, CLIs).
//!
//! Implement [`HttpTransport`] with your preferred HTTP stack (`reqwest`, `ureq`, `hyper`, or Tauri HTTP).

pub mod json;
pub mod sha256;

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const DEFAULT_BASE_URL: &str = "https://api.thoon.dev";
pub const DEFAULT_METADATA_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_TELEMETRY_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_CRASH_HOOK_TIMEOUT: Duration = Duration::from_millis(1500);
pub const MAX_REDIRECTS: usize = 5;
pub const MAX_JSON_BYTES: usize = 1 << 20;
pub const MAX_ETAG_CACHE_ENTRIES: usize = 64;
pub const MAX_CRASH_MESSAGE_BYTES: usize = 2 * 1024;
pub const MAX_CRASH_STACK_BYTES: usize = 16 * 1024;

static PANIC_HOOK_INSTALLED: AtomicBool = AtomicBool::new(false);
static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub timeout: Option<Duration>,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Transport abstraction implemented by the host app's HTTP client.
///
/// Implementations should **disable automatic redirects** so [`ThoonClient`] can enforce
/// scheme checks, downgrade blocking, and cross-origin header stripping across up to
/// [`MAX_REDIRECTS`] hops.
pub trait HttpTransport: Send + Sync {
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, ThoonError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThoonError {
    InvalidOption(String),
    MissingChecksum,
    UntrustedUrl(String),
    TooManyRedirects,
    RedirectBlocked(String),
    Transport(String),
    HttpStatus {
        status: u16,
        body: String,
        retry_after_secs: Option<u64>,
    },
    InvalidResponse(String),
    ChecksumMismatch { expected: String, actual: String },
    PayloadTooLarge { max_bytes: usize, actual_bytes: usize },
    Io(String),
}

impl fmt::Display for ThoonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidOption(msg) => write!(f, "invalid option: {msg}"),
            Self::MissingChecksum => write!(f, "asset is missing a valid 64-character sha256 checksum"),
            Self::UntrustedUrl(url) => write!(f, "untrusted URL: {url}"),
            Self::TooManyRedirects => write!(f, "exceeded maximum redirect limit ({MAX_REDIRECTS})"),
            Self::RedirectBlocked(msg) => write!(f, "redirect blocked: {msg}"),
            Self::Transport(msg) => write!(f, "transport error: {msg}"),
            Self::HttpStatus {
                status,
                body,
                retry_after_secs: Some(secs),
            } => write!(f, "http {status} (retry after {secs}s): {body}"),
            Self::HttpStatus {
                status,
                body,
                retry_after_secs: None,
            } => write!(f, "http {status}: {body}"),
            Self::InvalidResponse(msg) => write!(f, "invalid response: {msg}"),
            Self::ChecksumMismatch { expected, actual } => {
                write!(f, "sha256 mismatch: expected {expected}, got {actual}")
            }
            Self::PayloadTooLarge {
                max_bytes,
                actual_bytes,
            } => write!(f, "response payload ({actual_bytes} bytes) exceeds limit ({max_bytes} bytes)"),
            Self::Io(msg) => write!(f, "io error: {msg}"),
        }
    }
}

impl std::error::Error for ThoonError {}

#[derive(Debug, Clone)]
pub struct ClientOptions {
    pub org: String,
    pub project: String,
    pub channel: String,
    pub current_version: String,
    pub platform: Option<String>,
    pub arch: Option<String>,
    pub device_id: Option<String>,
    pub license_key: Option<String>,
    pub base_url: Option<String>,
    pub feed_base_url: Option<String>,
    pub timeout: Option<Duration>,
}

impl ClientOptions {
    /// Creates a new options builder with `channel = "stable"` and default timeouts.
    pub fn new(
        org: impl Into<String>,
        project: impl Into<String>,
        current_version: impl Into<String>,
    ) -> Self {
        Self {
            org: org.into(),
            project: project.into(),
            channel: "stable".to_string(),
            current_version: current_version.into(),
            platform: None,
            arch: None,
            device_id: None,
            license_key: None,
            base_url: None,
            feed_base_url: None,
            timeout: None,
        }
    }

    pub fn channel(mut self, channel: impl Into<String>) -> Self {
        self.channel = channel.into();
        self
    }

    pub fn platform(mut self, platform: impl Into<String>) -> Self {
        self.platform = Some(platform.into());
        self
    }

    pub fn arch(mut self, arch: impl Into<String>) -> Self {
        self.arch = Some(arch.into());
        self
    }

    pub fn device_id(mut self, device_id: impl Into<String>) -> Self {
        self.device_id = Some(device_id.into());
        self
    }

    pub fn license_key(mut self, license_key: impl Into<String>) -> Self {
        self.license_key = Some(license_key.into());
        self
    }

    pub fn base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = Some(base_url.into());
        self
    }

    pub fn feed_base_url(mut self, feed_base_url: impl Into<String>) -> Self {
        self.feed_base_url = Some(feed_base_url.into());
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedUrls {
    pub base: String,
    pub generic: String,
    pub tauri: String,
    pub electron: String,
    pub sparkle: String,
    pub changelog: String,
    pub github_releases: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skew {
    pub min_version: Option<String>,
    pub status: Option<String>,
    pub offered: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    pub id: String,
    pub platform: String,
    pub arch: String,
    pub kind: String,
    pub variant: String,
    pub component: String,
    pub file_name: String,
    pub size_bytes: Option<u64>,
    pub sha256: String,
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub release_id: Option<String>,
    pub version: String,
    pub channel: Option<String>,
    pub notes: Option<String>,
    pub published_at: Option<String>,
    pub critical: bool,
    pub assets: Vec<Asset>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum UpdateCheck {
    UpToDate {
        skew: Option<Skew>,
    },
    NotModified {
        etag: Option<String>,
        skew: Option<Skew>,
    },
    Available {
        release: Release,
        asset: Option<Asset>,
        etag: Option<String>,
        skew: Option<Skew>,
    },
    ManualUpdateRequired {
        minimum_version: Option<String>,
        latest_version: Option<String>,
        notes: Option<String>,
        skew: Option<Skew>,
    },
}

#[derive(Debug, Clone, Default)]
pub struct CheckUpdateOptions {
    pub if_none_match: Option<String>,
    pub variant: Option<String>,
    pub component: Option<String>,
    pub os_version: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ChangelogOptions {
    pub since: Option<String>,
    pub limit: Option<u32>,
    pub cursor: Option<String>,
    pub if_none_match: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangelogEntry {
    pub id: String,
    pub version: String,
    pub channel: String,
    pub notes: Option<String>,
    pub published_at: Option<String>,
    pub critical: bool,
    pub url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangelogPage {
    pub project: String,
    pub channel: String,
    pub releases: Vec<ChangelogEntry>,
    pub next_cursor: Option<String>,
    pub etag: Option<String>,
    pub not_modified: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ReportStartOptions {
    pub campaign: Option<String>,
    pub rollback_from_version: Option<String>,
    pub reboot_reason: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CrashReport {
    pub error_type: String,
    pub message: String,
    pub signature: Option<String>,
    pub stack: Option<String>,
    pub format: Option<String>,
}

impl CrashReport {
    pub fn new(error_type: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            error_type: error_type.into(),
            message: message.into(),
            signature: None,
            stack: None,
            format: None,
        }
    }
}

struct EtagCacheEntry {
    etag: String,
    release: Option<Release>,
}

#[derive(Default)]
struct EtagCache {
    entries: Vec<(String, EtagCacheEntry)>,
}

impl EtagCache {
    fn get(&self, url: &str) -> Option<&EtagCacheEntry> {
        self.entries.iter().find(|(k, _)| k == url).map(|(_, v)| v)
    }

    fn get_etag(&self, url: &str) -> Option<String> {
        self.get(url).map(|e| e.etag.clone())
    }

    fn insert(&mut self, url: String, etag: String, release: Option<Release>) {
        let etag = etag.trim().to_string();
        if etag.is_empty() {
            return;
        }
        if let Some(pos) = self.entries.iter().position(|(k, _)| k == &url) {
            self.entries.remove(pos);
        } else if self.entries.len() >= MAX_ETAG_CACHE_ENTRIES {
            self.entries.remove(0);
        }
        self.entries.push((url, EtagCacheEntry { etag, release }));
    }

    fn invalidate(&mut self, url: &str) {
        if let Some(pos) = self.entries.iter().position(|(k, _)| k == url) {
            self.entries.remove(pos);
        }
    }
}

#[derive(Default)]
struct ClientState {
    etag_cache: EtagCache,
    telemetry_disabled: bool,
}

pub struct ThoonClient<T: HttpTransport> {
    options: ClientOptions,
    base_url: String,
    feed_base_url: Option<String>,
    platform: String,
    arch: String,
    metadata_timeout: Duration,
    telemetry_timeout: Duration,
    transport: T,
    state: Mutex<ClientState>,
}

impl<T: HttpTransport> ThoonClient<T> {
    pub fn new(mut options: ClientOptions, transport: T) -> Result<Self, ThoonError> {
        options.org = options.org.trim().to_string();
        options.project = options.project.trim().to_string();
        options.current_version = options.current_version.trim().to_string();

        if options.org.is_empty() || options.project.is_empty() {
            return Err(ThoonError::InvalidOption("org and project are required".into()));
        }
        if options.current_version.is_empty() {
            return Err(ThoonError::InvalidOption("current_version is required".into()));
        }

        options.channel = {
            let trimmed = options.channel.trim();
            if trimmed.is_empty() {
                "stable".to_string()
            } else {
                trimmed.to_string()
            }
        };

        let base_url = options
            .base_url
            .clone()
            .unwrap_or_else(|| DEFAULT_BASE_URL.to_string())
            .trim()
            .trim_end_matches('/')
            .to_string();
        if !is_trusted_url(&base_url) {
            return Err(ThoonError::UntrustedUrl(base_url));
        }

        let feed_base_url = match options.feed_base_url.as_ref() {
            Some(u) => {
                let trimmed = u.trim().trim_end_matches('/').to_string();
                if trimmed.is_empty() {
                    None
                } else if !is_trusted_url(&trimmed) {
                    return Err(ThoonError::UntrustedUrl(trimmed));
                } else {
                    Some(trimmed)
                }
            }
            None => None,
        };

        let platform = options
            .platform
            .as_deref()
            .map(normalize_platform)
            .unwrap_or_else(|| current_platform().to_string());
        let arch = options
            .arch
            .as_deref()
            .map(normalize_arch)
            .unwrap_or_else(|| current_arch().to_string());

        let metadata_timeout = options.timeout.unwrap_or(DEFAULT_METADATA_TIMEOUT);
        let telemetry_timeout = options
            .timeout
            .map(|t| t.min(DEFAULT_TELEMETRY_TIMEOUT))
            .unwrap_or(DEFAULT_TELEMETRY_TIMEOUT);

        Ok(Self {
            options,
            base_url,
            feed_base_url,
            platform,
            arch,
            metadata_timeout,
            telemetry_timeout,
            transport,
            state: Mutex::new(ClientState::default()),
        })
    }

    pub fn platform(&self) -> &str {
        &self.platform
    }

    pub fn arch(&self) -> &str {
        &self.arch
    }

    pub fn urls(&self, channel: Option<&str>) -> FeedUrls {
        let base = self.feed_base(channel);
        FeedUrls {
            generic: format!("{base}/generic.json"),
            tauri: format!("{base}/latest.json"),
            electron: format!("{base}/electron"),
            sparkle: format!("{base}/appcast.xml"),
            changelog: format!("{base}/changelog.json"),
            github_releases: format!("{base}/github-releases.json"),
            base,
        }
    }

    fn feed_base(&self, channel: Option<&str>) -> String {
        let ch = channel
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .unwrap_or(self.options.channel.as_str());
        let ch_enc = percent_encode(ch);
        if let Some(custom) = &self.feed_base_url {
            format!("{custom}/ch/{ch_enc}")
        } else {
            format!(
                "{}/u/{}/{}/ch/{ch_enc}",
                self.base_url,
                percent_encode(&self.options.org),
                percent_encode(&self.options.project)
            )
        }
    }

    fn auth_headers(&self, include_license: bool) -> Vec<(String, String)> {
        let mut headers = Vec::new();
        if let Some(id) = self.options.device_id.as_deref().filter(|s| !s.is_empty()) {
            headers.push(("X-Device-Id".to_string(), id.to_string()));
        }
        if let Some(key) = self
            .options
            .license_key
            .as_deref()
            .filter(|s| include_license && !s.is_empty())
        {
            headers.push(("X-License-Key".to_string(), key.to_string()));
        }
        headers
    }

    fn execute_with_redirects(&self, initial: HttpRequest) -> Result<HttpResponse, ThoonError> {
        let mut req = initial;
        for _ in 0..=MAX_REDIRECTS {
            let res = self.transport.execute(&req)?;
            if !matches!(res.status, 301 | 302 | 303 | 307 | 308) {
                return Ok(res);
            }
            let Some(location) = res.header("Location") else {
                return Ok(res);
            };
            let next_url = resolve_redirect_url(&req.url, location)?;
            if !is_trusted_url(&next_url) {
                return Err(ThoonError::RedirectBlocked(format!(
                    "untrusted redirect target: {next_url}"
                )));
            }
            let Some(next_origin) = parse_url_origin(&next_url) else {
                return Err(ThoonError::RedirectBlocked(format!(
                    "invalid redirect target: {next_url}"
                )));
            };
            let Some(cur_origin) = parse_url_origin(&req.url) else {
                return Err(ThoonError::RedirectBlocked(format!("invalid source URL: {}", req.url)));
            };
            if cur_origin.scheme == "https" && next_origin.scheme == "http" {
                return Err(ThoonError::RedirectBlocked("HTTPS to HTTP downgrade refused".into()));
            }
            if next_origin != cur_origin {
                strip_sensitive_headers(&mut req.headers);
            }
            if matches!(res.status, 301..=303) && req.method.eq_ignore_ascii_case("POST") {
                req.method = "GET".to_string();
                req.body = None;
                req.headers.retain(|(k, _)| {
                    !k.eq_ignore_ascii_case("Content-Type")
                        && !k.eq_ignore_ascii_case("Content-Length")
                });
            }
            req.url = next_url;
        }
        Err(ThoonError::TooManyRedirects)
    }

    pub fn check_update(&self) -> Result<UpdateCheck, ThoonError> {
        self.check_update_with(&CheckUpdateOptions::default())
    }

    pub fn check_update_with(&self, opts: &CheckUpdateOptions) -> Result<UpdateCheck, ThoonError> {
        let mut url = format!(
            "{}/generic.json?platform={}&arch={}&currentVersion={}",
            self.feed_base(None),
            percent_encode(&self.platform),
            percent_encode(&self.arch),
            percent_encode(&self.options.current_version)
        );
        if let Some(v) = opts.variant.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            url.push_str(&format!("&variant={}", percent_encode(v)));
        }
        if let Some(c) = opts.component.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            url.push_str(&format!("&component={}", percent_encode(c)));
        }
        if let Some(os) = opts.os_version.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            url.push_str(&format!("&osVersion={}", percent_encode(os)));
        }

        let mut headers = self.auth_headers(true);
        headers.push((
            "X-Thoon-Client-Version".to_string(),
            self.options.current_version.clone(),
        ));
        let cached = lock_unpoison(&self.state)
            .etag_cache
            .get(&url)
            .map(|e| (e.etag.clone(), e.release.clone()));
        let etag = opts
            .if_none_match
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| cached.as_ref().map(|(tag, _)| tag.clone()));
        if let Some(tag) = etag.as_deref() {
            headers.push(("If-None-Match".to_string(), tag.to_string()));
        }

        let req = HttpRequest {
            method: "GET".to_string(),
            url: url.clone(),
            headers,
            body: None,
            timeout: Some(self.metadata_timeout),
        };
        let res = self.execute_with_redirects(req)?;
        let skew = read_skew(&res);
        let resp_etag = res
            .header("ETag")
            .map(|v| v.trim().to_string())
            .filter(|s| !s.is_empty());

        match res.status {
            204 => Ok(UpdateCheck::UpToDate { skew }),
            304 => {
                if let Some((ref cached_tag, ref cached_release)) = cached {
                    let effective = resp_etag.as_deref().or(etag.as_deref());
                    if effective != Some(cached_tag.as_str()) {
                        let mut state = lock_unpoison(&self.state);
                        if let Some(ref tag) = resp_etag {
                            state.etag_cache.insert(url, tag.clone(), None);
                        } else {
                            state.etag_cache.invalidate(&url);
                        }
                    } else if let (None, Some(ref tag)) = (cached_release, &resp_etag) {
                        lock_unpoison(&self.state)
                            .etag_cache
                            .insert(url, tag.clone(), None);
                    }
                }
                Ok(UpdateCheck::NotModified {
                    etag: resp_etag.or(etag),
                    skew,
                })
            }
            426 => {
                let text = read_bounded_utf8(&res.body)?;
                let (minimum_version, latest_version, notes) = parse_manual_update(&text);
                Ok(UpdateCheck::ManualUpdateRequired {
                    minimum_version,
                    latest_version,
                    notes,
                    skew,
                })
            }
            200..=299 => {
                let text = read_bounded_utf8(&res.body)?;
                let release = parse_release(&text)?;
                let asset = select_asset_for(
                    &release.assets,
                    &self.platform,
                    &self.arch,
                    opts.component.as_deref(),
                    opts.variant.as_deref(),
                )
                .cloned();
                if let Some(ref tag) = resp_etag {
                    lock_unpoison(&self.state)
                        .etag_cache
                        .insert(url, tag.clone(), Some(release.clone()));
                }
                Ok(UpdateCheck::Available {
                    release,
                    asset,
                    etag: resp_etag,
                    skew,
                })
            }
            _ => Err(http_status_error(&res)),
        }
    }

    pub fn download_verified(&self, asset: &Asset) -> Result<Vec<u8>, ThoonError> {
        let mut out = Vec::new();
        self.download_verified_to(asset, &mut out)?;
        Ok(out)
    }

    pub fn download_verified_to<W: Write>(
        &self,
        asset: &Asset,
        writer: &mut W,
    ) -> Result<u64, ThoonError> {
        let expected = normalize_sha256(&asset.sha256)?;
        if !is_trusted_url(&asset.url) {
            return Err(ThoonError::UntrustedUrl(asset.url.clone()));
        }

        let req = HttpRequest {
            method: "GET".to_string(),
            url: asset.url.clone(),
            headers: Vec::new(),
            body: None,
            timeout: None,
        };
        let res = self.execute_with_redirects(req)?;
        if !(200..=299).contains(&res.status) {
            return Err(http_status_error(&res));
        }

        let mut hasher = sha256::Sha256::new();
        for chunk in res.body.chunks(64 * 1024) {
            hasher.update(chunk);
        }
        let actual = hasher.finalize_hex();
        if !actual.eq_ignore_ascii_case(&expected) {
            return Err(ThoonError::ChecksumMismatch { expected, actual });
        }

        writer
            .write_all(&res.body)
            .map_err(|e| ThoonError::Io(e.to_string()))?;
        Ok(res.body.len() as u64)
    }

    /// Downloads an asset to a temporary file in `dest_path`'s directory, verifies SHA-256,
    /// and atomically renames it into `dest_path`. The temp file is removed on any error.
    pub fn download_verified_to_file(
        &self,
        asset: &Asset,
        dest_path: impl AsRef<Path>,
    ) -> Result<u64, ThoonError> {
        let dest = dest_path.as_ref();
        let parent = dest.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        let nonce = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".thoon-tmp-{}-{nonce}", std::process::id()));

        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .map_err(|e| ThoonError::Io(e.to_string()))?;
            let written = self.download_verified_to(asset, &mut file)?;
            file.flush().map_err(|e| ThoonError::Io(e.to_string()))?;
            drop(file);
            fs::rename(&tmp_path, dest).map_err(|e| ThoonError::Io(e.to_string()))?;
            Ok(written)
        })();

        if result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        result
    }

    pub fn report_start(&self) -> Result<(), ThoonError> {
        self.report_start_with(&ReportStartOptions::default())
    }

    pub fn report_start_with(&self, opts: &ReportStartOptions) -> Result<(), ThoonError> {
        if lock_unpoison(&self.state).telemetry_disabled {
            return Ok(());
        }
        let mut body = format!(
            "{{\"version\":\"{}\",\"channel\":\"{}\",\"platform\":\"{}\",\"arch\":\"{}\"",
            json::escape(&self.options.current_version),
            json::escape(&self.options.channel),
            json::escape(&self.platform),
            json::escape(&self.arch),
        );
        if let Some(c) = opts.campaign.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            body.push_str(&format!(",\"campaign\":\"{}\"", json::escape(c)));
        }
        if let Some(r) = opts
            .rollback_from_version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            body.push_str(&format!(",\"rollbackFromVersion\":\"{}\"", json::escape(r)));
        }
        if let Some(reason) = opts
            .reboot_reason
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            body.push_str(&format!(",\"rebootReason\":\"{}\"", json::escape(reason)));
        }
        body.push('}');

        let _ = self.post_report("boot-ok", body)?;
        Ok(())
    }

    pub fn report_crash(&self, report: &CrashReport) -> Result<(), ThoonError> {
        if lock_unpoison(&self.state).telemetry_disabled {
            return Ok(());
        }
        let scrubbed_message = scrub_pii(&report.message);
        let message = truncate_utf8(&scrubbed_message, MAX_CRASH_MESSAGE_BYTES);
        let mut body = format!(
            "{{\"version\":\"{}\",\"channel\":\"{}\",\"platform\":\"{}\",\"arch\":\"{}\",\"errorType\":\"{}\",\"message\":\"{}\"",
            json::escape(&self.options.current_version),
            json::escape(&self.options.channel),
            json::escape(&self.platform),
            json::escape(&self.arch),
            json::escape(&report.error_type),
            json::escape(message),
        );
        if let Some(sig) = report.signature.as_deref().filter(|s| !s.is_empty()) {
            let scrubbed_sig = scrub_pii(sig);
            body.push_str(&format!(",\"signature\":\"{}\"", json::escape(&scrubbed_sig)));
        }
        if let Some(stack) = report.stack.as_deref().filter(|s| !s.is_empty()) {
            let scrubbed_stack = scrub_pii(stack);
            let capped_stack = truncate_utf8(&scrubbed_stack, MAX_CRASH_STACK_BYTES);
            body.push_str(&format!(",\"stack\":\"{}\"", json::escape(capped_stack)));
        }
        if let Some(fmt) = report.format.as_deref().filter(|s| !s.is_empty()) {
            body.push_str(&format!(",\"format\":\"{}\"", json::escape(fmt)));
        }
        body.push('}');

        let _ = self.post_report("", body)?;
        Ok(())
    }

    pub fn changelog_url(&self, opts: &ChangelogOptions) -> String {
        let mut params = Vec::new();
        if let Some(s) = opts.since.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            params.push(format!("since={}", percent_encode(s)));
        }
        if let Some(l) = opts.limit {
            params.push(format!("limit={}", l.clamp(1, 100)));
        }
        if let Some(c) = opts.cursor.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            params.push(format!("cursor={}", percent_encode(c)));
        }
        let query = if params.is_empty() {
            String::new()
        } else {
            format!("?{}", params.join("&"))
        };
        format!("{}/changelog.json{query}", self.feed_base(None))
    }

    pub fn changelog(&self, opts: &ChangelogOptions) -> Result<ChangelogPage, ThoonError> {
        let url = self.changelog_url(opts);
        let mut headers = self.auth_headers(true);
        let etag = opts
            .if_none_match
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .or_else(|| lock_unpoison(&self.state).etag_cache.get_etag(&url));
        if let Some(tag) = etag.as_deref() {
            headers.push(("If-None-Match".to_string(), tag.to_string()));
        }

        let req = HttpRequest {
            method: "GET".to_string(),
            url: url.clone(),
            headers,
            body: None,
            timeout: Some(self.metadata_timeout),
        };
        let res = self.execute_with_redirects(req)?;
        let resp_etag = res
            .header("ETag")
            .map(|v| v.trim().to_string())
            .filter(|s| !s.is_empty());

        if res.status == 304 {
            return Ok(ChangelogPage {
                project: self.options.project.clone(),
                channel: self.options.channel.clone(),
                releases: Vec::new(),
                next_cursor: None,
                etag: resp_etag.or(etag),
                not_modified: true,
            });
        }
        if !(200..=299).contains(&res.status) {
            return Err(http_status_error(&res));
        }

        let text = read_bounded_utf8(&res.body)?;
        let mut page = parse_changelog(&text)?;
        if let Some(ref tag) = resp_etag {
            lock_unpoison(&self.state)
                .etag_cache
                .insert(url, tag.clone(), None);
        }
        page.etag = resp_etag;
        Ok(page)
    }

    pub fn github_releases_url(&self) -> String {
        self.urls(None).github_releases
    }

    pub fn crash_webhook_url(&self, provider: &str) -> String {
        let provider = provider.trim().trim_matches('/').to_ascii_lowercase();
        format!(
            "{}/c/{}/ingest/{}?org={}",
            self.base_url,
            percent_encode(&self.options.project),
            percent_encode(&provider),
            percent_encode(&self.options.org)
        )
    }

    fn post_report(&self, suffix: &str, body: String) -> Result<HttpResponse, ThoonError> {
        let project = percent_encode(&self.options.project);
        let org = percent_encode(&self.options.org);
        let path = if suffix.is_empty() {
            format!("{}/c/{project}?org={org}", self.base_url)
        } else {
            format!("{}/c/{project}/{suffix}?org={org}", self.base_url)
        };
        let mut headers = self.auth_headers(false);
        headers.push(("Content-Type".to_string(), "application/json".to_string()));
        let req = HttpRequest {
            method: "POST".to_string(),
            url: path,
            headers,
            body: Some(body.into_bytes()),
            timeout: Some(self.telemetry_timeout),
        };
        let res = self.execute_with_redirects(req)?;
        if (200..=299).contains(&res.status) {
            let is_zero_telemetry = res.status == 204
                || (res.status == 202
                    && std::str::from_utf8(&res.body)
                        .ok()
                        .and_then(|text| json::parse(text).ok())
                        .is_some_and(|val| {
                            val.get("accepted").and_then(json::Value::as_bool) == Some(false)
                                && val.get_str("reason") == Some("zero_telemetry")
                        }));
            if is_zero_telemetry {
                lock_unpoison(&self.state).telemetry_disabled = true;
            }
            Ok(res)
        } else {
            Err(http_status_error(&res))
        }
    }
}

pub fn lock_unpoison<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn verify_sha256(bytes: &[u8], expected_hex: &str) -> Result<(), ThoonError> {
    let expected = normalize_sha256(expected_hex)?;
    let actual = sha256::sha256_hex(bytes);
    if actual.eq_ignore_ascii_case(&expected) {
        Ok(())
    } else {
        Err(ThoonError::ChecksumMismatch { expected, actual })
    }
}

pub fn normalize_sha256(input: &str) -> Result<String, ThoonError> {
    let trimmed = input.trim();
    let hex = trimmed
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("sha256:"))
        .map(|_| &trimmed[7..])
        .unwrap_or(trimmed);
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ThoonError::MissingChecksum);
    }
    Ok(hex.to_ascii_lowercase())
}

pub fn is_trusted_url(url: &str) -> bool {
    let trimmed = url.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    if scheme.eq_ignore_ascii_case("https") {
        return !extract_host(authority).is_empty();
    }
    if scheme.eq_ignore_ascii_case("http") {
        let host = extract_host(authority).to_ascii_lowercase();
        return matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1");
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UrlOrigin {
    scheme: String,
    host: String,
    port: u16,
}

fn parse_url_origin(url: &str) -> Option<UrlOrigin> {
    let (scheme_raw, rest) = url.trim().split_once("://")?;
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host_port = authority;
    let (host, port_opt) = if let Some(after_open) = host_port.strip_prefix('[') {
        let (ipv6, tail) = after_open.split_once(']')?;
        let port = if let Some(p) = tail.strip_prefix(':') {
            Some(p.parse::<u16>().ok()?)
        } else {
            None
        };
        (ipv6.to_ascii_lowercase(), port)
    } else if let Some((h, p)) = host_port.rsplit_once(':') {
        (h.to_ascii_lowercase(), Some(p.parse::<u16>().ok()?))
    } else {
        (host_port.to_ascii_lowercase(), None)
    };
    if host.is_empty() {
        return None;
    }
    let port = port_opt.unwrap_or(if scheme == "https" { 443 } else { 80 });
    Some(UrlOrigin { scheme, host, port })
}

fn extract_host(authority: &str) -> &str {
    let host_port = authority.rsplit_once('@').map(|(_, hp)| hp).unwrap_or(authority);
    if let Some(after_open) = host_port.strip_prefix('[') {
        return after_open.split_once(']').map(|(h, _)| h).unwrap_or(host_port);
    }
    host_port.rsplit_once(':').map(|(h, _)| h).unwrap_or(host_port)
}

fn resolve_redirect_url(base: &str, location: &str) -> Result<String, ThoonError> {
    let loc = location.trim();
    if loc.is_empty() {
        return Err(ThoonError::RedirectBlocked("empty Location header".into()));
    }
    if let Some((scheme, _)) = loc.split_once("://") {
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            return Err(ThoonError::RedirectBlocked(format!("disallowed scheme: {scheme}")));
        }
        return Ok(loc.to_string());
    }
    if loc.contains(':') {
        let prefix = loc.split(':').next().unwrap_or("");
        if !prefix.is_empty()
            && !prefix.contains('/')
            && prefix.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return Err(ThoonError::RedirectBlocked(format!("disallowed scheme: {prefix}")));
        }
    }
    let (scheme, rest) = base
        .split_once("://")
        .ok_or_else(|| ThoonError::RedirectBlocked("invalid base URL".into()))?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let origin = format!("{scheme}://{}", &rest[..authority_end]);
    if let Some(stripped) = loc.strip_prefix("//") {
        return Ok(format!("{scheme}://{stripped}"));
    }
    if loc.starts_with('/') {
        return Ok(format!("{origin}{loc}"));
    }
    if loc.starts_with('?') {
        let path = rest[authority_end..]
            .split(['?', '#'])
            .next()
            .unwrap_or("");
        return Ok(format!("{origin}{path}{loc}"));
    }
    let path = &rest[authority_end..];
    let dir = path
        .split(['?', '#'])
        .next()
        .and_then(|p| p.rfind('/').map(|i| &p[..=i]))
        .unwrap_or("/");
    Ok(format!("{origin}{dir}{loc}"))
}

fn strip_sensitive_headers(headers: &mut Vec<(String, String)>) {
    headers.retain(|(k, _)| {
        !k.eq_ignore_ascii_case("Authorization")
            && !k.eq_ignore_ascii_case("X-License-Key")
            && !k.eq_ignore_ascii_case("X-Device-Id")
            && !k.eq_ignore_ascii_case("Cookie")
    });
}

fn read_bounded_utf8(bytes: &[u8]) -> Result<String, ThoonError> {
    if bytes.len() > MAX_JSON_BYTES {
        return Err(ThoonError::PayloadTooLarge {
            max_bytes: MAX_JSON_BYTES,
            actual_bytes: bytes.len(),
        });
    }
    String::from_utf8(bytes.to_vec()).map_err(|e| ThoonError::InvalidResponse(e.to_string()))
}

pub fn current_platform() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        "windows" => "windows",
        "linux" => "linux",
        "ios" => "ios",
        "android" => "android",
        _ => "any",
    }
}

pub fn current_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "aarch64",
        "x86_64" => "x86_64",
        "x86" => "x86",
        "arm" => "armv7",
        _ => "universal",
    }
}

pub fn normalize_platform(platform: &str) -> String {
    match platform.trim().to_ascii_lowercase().as_str() {
        "macos" | "osx" | "mac" | "darwin" => "darwin".to_string(),
        "win32" | "win64" | "win" | "windows" => "windows".to_string(),
        "linux" => "linux".to_string(),
        "ios" => "ios".to_string(),
        "android" => "android".to_string(),
        other => other.to_string(),
    }
}

pub fn normalize_arch(arch: &str) -> String {
    match arch.trim().to_ascii_lowercase().as_str() {
        "arm64" | "arm64e" | "aarch64" => "aarch64".to_string(),
        "x64" | "amd64" | "x86-64" | "x86_64" => "x86_64".to_string(),
        "ia32" | "i386" | "i686" | "386" | "x86" => "x86".to_string(),
        "armv7" | "armv7l" | "arm" => "armv7".to_string(),
        "universal" => "universal".to_string(),
        other => other.to_string(),
    }
}

pub fn select_asset<'a>(assets: &'a [Asset], platform: &str, arch: &str) -> Option<&'a Asset> {
    select_asset_for(assets, platform, arch, None, None)
}

pub fn select_asset_for<'a>(
    assets: &'a [Asset],
    platform: &str,
    arch: &str,
    component: Option<&str>,
    variant: Option<&str>,
) -> Option<&'a Asset> {
    let target_platform = normalize_platform(platform);
    let target_arch = normalize_arch(arch);
    let req_component = component.map(str::trim).filter(|s| !s.is_empty());
    let req_variant = variant.map(str::trim).filter(|s| !s.is_empty());

    let pick = |comp: &str, var: Option<&str>| {
        let matches_base = |a: &&Asset| {
            let ap = normalize_platform(&a.platform);
            a.kind == "full"
                && a.component.eq_ignore_ascii_case(comp)
                && match var {
                    Some(v) => a.variant.eq_ignore_ascii_case(v),
                    None => true,
                }
                && (ap == target_platform || ap == "any")
        };
        assets
            .iter()
            .filter(matches_base)
            .find(|a| normalize_arch(&a.arch) == target_arch)
            .or_else(|| {
                assets
                    .iter()
                    .filter(matches_base)
                    .find(|a| normalize_arch(&a.arch) == "universal")
            })
    };

    let pick_component = |comp: &str| {
        if let Some(v) = req_variant {
            pick(comp, Some(v))
        } else {
            pick(comp, Some("default")).or_else(|| pick(comp, None))
        }
    };

    if let Some(c) = req_component {
        pick_component(c)
    } else {
        pick_component("main").or_else(|| pick_component("cli"))
    }
}

pub fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            b => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn first_token_header(res: &HttpResponse, name: &str) -> Option<String> {
    res.header(name)?
        .split(',')
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn read_skew(res: &HttpResponse) -> Option<Skew> {
    let min_version = first_token_header(res, "X-Thoon-Min-Version");
    let status = first_token_header(res, "X-Thoon-Skew-Status");
    let offered = first_token_header(res, "X-Thoon-Offered").map(|v| v == "1");
    if min_version.is_none() && status.is_none() && offered.is_none() {
        None
    } else {
        Some(Skew {
            min_version,
            status,
            offered,
        })
    }
}

fn http_status_error(res: &HttpResponse) -> ThoonError {
    let retry_after_secs = res.header("Retry-After").and_then(parse_retry_after);
    ThoonError::HttpStatus {
        status: res.status,
        body: String::from_utf8_lossy(&res.body).to_string(),
        retry_after_secs,
    }
}

fn parse_retry_after(value: &str) -> Option<u64> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return trimmed.parse::<u64>().ok();
    }
    let target_secs = parse_http_date(trimmed)?;
    let now_secs = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    Some(target_secs.saturating_sub(now_secs))
}

fn parse_http_date(value: &str) -> Option<u64> {
    // Supports RFC 9110 HTTP-date formats:
    // 1. IMF-fixdate: "Sun, 06 Nov 1994 08:49:37 GMT"
    // 2. RFC 850:     "Sunday, 06-Nov-94 08:49:37 GMT"
    // 3. asctime:     "Sun Nov  6 08:49:37 1994"
    let parts: Vec<&str> = value.split_whitespace().collect();
    let (day, month, year, hms) = match parts.as_slice() {
        [_, day_s, mon_s, year_s, hms_s, tz]
            if tz.eq_ignore_ascii_case("GMT") || tz.eq_ignore_ascii_case("UTC") =>
        {
            (
                day_s.parse::<u32>().ok()?,
                parse_month(mon_s)?,
                year_s.parse::<i64>().ok()?,
                *hms_s,
            )
        }
        [_, date_s, hms_s, tz]
            if tz.eq_ignore_ascii_case("GMT") || tz.eq_ignore_ascii_case("UTC") =>
        {
            let mut it = date_s.split('-');
            let day = it.next()?.parse::<u32>().ok()?;
            let month = parse_month(it.next()?)?;
            let yy = it.next()?.parse::<i64>().ok()?;
            if it.next().is_some() || !(0..=99).contains(&yy) {
                return None;
            }
            let year = if yy >= 70 { 1900 + yy } else { 2000 + yy };
            (day, month, year, *hms_s)
        }
        [_, mon_s, day_s, hms_s, year_s] => (
            day_s.parse::<u32>().ok()?,
            parse_month(mon_s)?,
            year_s.parse::<i64>().ok()?,
            *hms_s,
        ),
        _ => return None,
    };

    if year < 1970 || day == 0 || day > days_in_month(year, month) {
        return None;
    }
    let mut t = hms.split(':');
    let hour = t.next()?.parse::<u64>().ok()?;
    let min = t.next()?.parse::<u64>().ok()?;
    let sec = t.next()?.parse::<u64>().ok()?;
    if t.next().is_some() || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return None;
    }
    (days as u64)
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + min * 60 + sec)
}

fn parse_month(s: &str) -> Option<u32> {
    if s.len() != 3 {
        return None;
    }
    match s.to_ascii_lowercase().as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

/// Scrubs common PII patterns (home directory paths, `Bearer` tokens, and email addresses)
/// from crash report strings before transmission.
pub fn scrub_pii(input: &str) -> String {
    let pass1 = scrub_home_paths(input);
    let pass2 = scrub_bearer_tokens(&pass1);
    scrub_emails(&pass2)
}

fn is_path_segment_end(b: u8) -> bool {
    matches!(
        b,
        b'/' | b'\\' | b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b')' | b']' | b'}' | b','
            | b':' | b';' | b'>' | b'<'
    )
}

fn scrub_home_paths(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut copy_from = 0;

    while i < bytes.len() {
        if bytes[i..].starts_with(b"/Users/") || bytes[i..].starts_with(b"/home/") {
            let prefix_len = if bytes[i..].starts_with(b"/Users/") { 7 } else { 6 };
            let seg_start = i + prefix_len;
            let mut seg_end = seg_start;
            while seg_end < bytes.len() && !is_path_segment_end(bytes[seg_end]) {
                seg_end += 1;
            }
            if seg_end > seg_start {
                out.push_str(&input[copy_from..seg_start]);
                out.push_str("[redacted]");
                i = seg_end;
                copy_from = seg_end;
                continue;
            }
        } else if i + 9 <= bytes.len()
            && bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
            && matches!(bytes[i + 2], b'\\' | b'/')
            && bytes[i + 3..i + 8].eq_ignore_ascii_case(b"users")
            && matches!(bytes[i + 8], b'\\' | b'/')
        {
            let seg_start = i + 9;
            let mut seg_end = seg_start;
            while seg_end < bytes.len() && !is_path_segment_end(bytes[seg_end]) {
                seg_end += 1;
            }
            if seg_end > seg_start {
                out.push_str(&input[copy_from..seg_start]);
                out.push_str("[redacted]");
                i = seg_end;
                copy_from = seg_end;
                continue;
            }
        }
        i += 1;
    }

    out.push_str(&input[copy_from..]);
    out
}

fn scrub_bearer_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut copy_from = 0;

    while i + 7 <= bytes.len() {
        let boundary_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if boundary_ok && bytes[i..i + 6].eq_ignore_ascii_case(b"bearer") && matches!(bytes[i + 6], b' ' | b'\t') {
            let mut tok_start = i + 6;
            while tok_start < bytes.len() && matches!(bytes[tok_start], b' ' | b'\t') {
                tok_start += 1;
            }
            let mut tok_end = tok_start;
            while tok_end < bytes.len()
                && !matches!(
                    bytes[tok_end],
                    b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}'
                )
            {
                tok_end += 1;
            }
            if tok_end > tok_start {
                out.push_str(&input[copy_from..tok_start]);
                out.push_str("[redacted]");
                i = tok_end;
                copy_from = tok_end;
                continue;
            }
        }
        i += 1;
    }

    out.push_str(&input[copy_from..]);
    out
}

fn is_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_email_domain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

fn is_valid_email_domain(domain: &str) -> bool {
    let mut labels = domain.split('.');
    let mut count = 0usize;
    let mut last = "";
    for label in &mut labels {
        if label.is_empty() || label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        count += 1;
        last = label;
    }
    count >= 2 && last.len() >= 2 && last.bytes().all(|b| b.is_ascii_alphabetic())
}

fn scrub_emails(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut copy_from = 0;
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'@' {
            let mut local_start = i;
            while local_start > copy_from && is_email_local_byte(bytes[local_start - 1]) {
                local_start -= 1;
            }
            while local_start < i && bytes[local_start] == b'.' {
                local_start += 1;
            }
            let mut domain_end = i + 1;
            while domain_end < bytes.len() && is_email_domain_byte(bytes[domain_end]) {
                domain_end += 1;
            }
            while domain_end > i + 1 && matches!(bytes[domain_end - 1], b'.' | b'-') {
                domain_end -= 1;
            }
            if local_start < i && domain_end > i + 1 {
                let domain = &input[i + 1..domain_end];
                if is_valid_email_domain(domain) {
                    out.push_str(&input[copy_from..local_start]);
                    out.push_str("[redacted-email]");
                    copy_from = domain_end;
                    i = domain_end;
                    continue;
                }
            }
        }
        i += 1;
    }

    out.push_str(&input[copy_from..]);
    out
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn parse_manual_update(body: &str) -> (Option<String>, Option<String>, Option<String>) {
    let Ok(val) = json::parse(body) else {
        return (None, None, None);
    };
    let details = val.get("error").and_then(|e| e.get("details"));
    let Some(d) = details else {
        return (None, None, None);
    };
    (
        d.get_str("minimumVersion").map(ToString::to_string),
        d.get_str("latestVersion").map(ToString::to_string),
        d.get_str("notes").map(ToString::to_string),
    )
}

fn parse_release(text: &str) -> Result<Release, ThoonError> {
    let root = json::parse(text).map_err(|e| ThoonError::InvalidResponse(e.to_string()))?;
    let version = root
        .get_str("version")
        .ok_or_else(|| ThoonError::InvalidResponse("missing version".into()))?
        .to_string();
    let mut assets = Vec::new();
    if let Some(arr) = root.get("assets").and_then(json::Value::as_array) {
        for item in arr {
            let Some(url) = item.get_str("url") else {
                continue;
            };
            if !is_trusted_url(url) {
                continue;
            }
            assets.push(Asset {
                id: item.get_str("id").unwrap_or_default().to_string(),
                platform: item.get_str("platform").unwrap_or("any").to_string(),
                arch: item.get_str("arch").unwrap_or("universal").to_string(),
                kind: item.get_str("kind").unwrap_or("full").to_string(),
                variant: item.get_str("variant").unwrap_or("default").to_string(),
                component: item.get_str("component").unwrap_or("main").to_string(),
                file_name: item.get_str("fileName").unwrap_or_default().to_string(),
                size_bytes: item.get("sizeBytes").and_then(json::Value::as_u64),
                sha256: item.get_str("sha256").unwrap_or_default().to_string(),
                url: url.to_string(),
            });
        }
    }
    Ok(Release {
        release_id: root.get_str("releaseId").map(ToString::to_string),
        version,
        channel: root.get_str("channel").map(ToString::to_string),
        notes: root.get_str("notes").map(ToString::to_string),
        published_at: root.get_str("publishedAt").map(ToString::to_string),
        critical: root
            .get("critical")
            .and_then(json::Value::as_bool)
            .unwrap_or(false),
        assets,
    })
}

fn parse_changelog(text: &str) -> Result<ChangelogPage, ThoonError> {
    let root = json::parse(text).map_err(|e| ThoonError::InvalidResponse(e.to_string()))?;
    let mut releases = Vec::new();
    if let Some(arr) = root.get("releases").and_then(json::Value::as_array) {
        for item in arr {
            let Some(version) = item.get_str("version") else {
                continue;
            };
            let url = item
                .get_str("url")
                .filter(|u| is_trusted_url(u))
                .map(ToString::to_string);
            releases.push(ChangelogEntry {
                id: item.get_str("id").unwrap_or_default().to_string(),
                version: version.to_string(),
                channel: item.get_str("channel").unwrap_or_default().to_string(),
                notes: item.get_str("notes").map(ToString::to_string),
                published_at: item.get_str("publishedAt").map(ToString::to_string),
                critical: item
                    .get("critical")
                    .and_then(json::Value::as_bool)
                    .unwrap_or(false),
                url,
            });
        }
    }
    Ok(ChangelogPage {
        project: root.get_str("project").unwrap_or_default().to_string(),
        channel: root.get_str("channel").unwrap_or_default().to_string(),
        releases,
        next_cursor: root.get_str("nextCursor").map(ToString::to_string),
        etag: None,
        not_modified: false,
    })
}

/// Installs a panic hook that forwards uncaught panics to Crash Guard via `on_crash`.
///
/// Guarded against duplicate registration: subsequent calls return `false` without chaining
/// another hook.
pub fn install_panic_hook<F>(on_crash: F) -> bool
where
    F: Fn(CrashReport) + Send + Sync + 'static,
{
    if PANIC_HOOK_INSTALLED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return false;
    }
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let message = info.to_string();
        let location = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_else(|| "unknown".into());
        on_crash(CrashReport {
            error_type: "panic".into(),
            message,
            signature: Some(format!("rust-panic:{location}")),
            stack: None,
            format: None,
        });
        prev(info);
    }));
    true
}

/// Resets the panic-hook registration guard. Intended for unit tests.
#[doc(hidden)]
pub fn reset_panic_hook_guard() {
    PANIC_HOOK_INSTALLED.store(false, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    struct FnTransport<F>(F);
    impl<F: Fn(&HttpRequest) -> HttpResponse + Send + Sync> HttpTransport for FnTransport<F> {
        fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, ThoonError> {
            Ok((self.0)(request))
        }
    }

    #[test]
    fn cross_origin_redirect_strips_authorization_and_cookie() {
        let seen = Arc::new(Mutex::new(Vec::<HttpRequest>::new()));
        let seen_clone = seen.clone();
        let client = ThoonClient::new(
            ClientOptions::new("acme", "app", "1.0.0"),
            FnTransport(move |req: &HttpRequest| {
                seen_clone.lock().unwrap().push(req.clone());
                if req.url.starts_with("https://api.thoon.dev/") {
                    HttpResponse {
                        status: 302,
                        headers: vec![("Location".into(), "https://cdn.example.com/target".into())],
                        body: vec![],
                    }
                } else {
                    HttpResponse {
                        status: 200,
                        headers: vec![],
                        body: b"ok".to_vec(),
                    }
                }
            }),
        )
        .unwrap();

        let req = HttpRequest {
            method: "GET".into(),
            url: "https://api.thoon.dev/start".into(),
            headers: vec![
                ("Authorization".into(), "Bearer secret-tok".into()),
                ("Cookie".into(), "sid=abc123".into()),
                ("X-License-Key".into(), "lic-1".into()),
                ("X-Device-Id".into(), "dev-1".into()),
                ("Accept".into(), "application/json".into()),
            ],
            body: None,
            timeout: None,
        };

        let res = client.execute_with_redirects(req).unwrap();
        assert_eq!(res.status, 200);
        let recorded = seen.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        let redirected_headers = &recorded[1].headers;
        assert!(!redirected_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("Authorization")));
        assert!(!redirected_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("Cookie")));
        assert!(!redirected_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("X-License-Key")));
        assert!(!redirected_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("X-Device-Id")));
        assert!(redirected_headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("Accept") && v == "application/json"));
    }

    #[test]
    fn parse_url_origin_rejects_userinfo() {
        assert!(parse_url_origin("https://user:pass@api.thoon.dev/path").is_none());
        assert!(parse_url_origin("https://user@api.thoon.dev/path").is_none());
        assert!(parse_url_origin("https://api.thoon.dev/path").is_some());
    }
}
