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
use std::time::Duration;

pub const DEFAULT_BASE_URL: &str = "https://api.thoon.dev";
pub const DEFAULT_METADATA_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_TELEMETRY_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_CRASH_HOOK_TIMEOUT: Duration = Duration::from_millis(1500);
pub const MAX_REDIRECTS: usize = 5;
pub const MAX_JSON_BYTES: usize = 1 << 20;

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
    HttpStatus { status: u16, body: String },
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
            Self::HttpStatus { status, body } => write!(f, "http {status}: {body}"),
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

#[derive(Default)]
struct ClientState {
    feed_etag: Option<String>,
    changelog_etag: Option<String>,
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
            let Some(next_origin) = parse_url_origin(&next_url) else {
                return Err(ThoonError::RedirectBlocked(format!("invalid redirect target: {next_url}")));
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
        let etag = opts
            .if_none_match
            .clone()
            .or_else(|| lock_unpoison(&self.state).feed_etag.clone());
        if let Some(tag) = etag.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            headers.push(("If-None-Match".to_string(), tag.to_string()));
        }

        let req = HttpRequest {
            method: "GET".to_string(),
            url,
            headers,
            body: None,
            timeout: Some(self.metadata_timeout),
        };
        let res = self.execute_with_redirects(req)?;
        let skew = read_skew(&res);
        let resp_etag = res.header("ETag").map(ToString::to_string);

        match res.status {
            204 => Ok(UpdateCheck::UpToDate { skew }),
            304 => Ok(UpdateCheck::NotModified {
                etag: resp_etag.or(etag),
                skew,
            }),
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
                let asset = select_asset(&release.assets, &self.platform, &self.arch).cloned();
                if let Some(ref tag) = resp_etag {
                    lock_unpoison(&self.state).feed_etag = Some(tag.clone());
                }
                Ok(UpdateCheck::Available {
                    release,
                    asset,
                    etag: resp_etag,
                    skew,
                })
            }
            status => Err(ThoonError::HttpStatus {
                status,
                body: String::from_utf8_lossy(&res.body).to_string(),
            }),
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
            return Err(ThoonError::HttpStatus {
                status: res.status,
                body: String::from_utf8_lossy(&res.body).to_string(),
            });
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

        let res = self.post_report("boot-ok", body)?;
        if res.status == 202 {
            let is_zero = std::str::from_utf8(&res.body)
                .ok()
                .and_then(|text| json::parse(text).ok())
                .is_some_and(|val| {
                    val.get("accepted").and_then(json::Value::as_bool) == Some(false)
                        && val.get_str("reason") == Some("zero_telemetry")
                });
            if is_zero {
                lock_unpoison(&self.state).telemetry_disabled = true;
            }
        }
        Ok(())
    }

    pub fn report_crash(&self, report: &CrashReport) -> Result<(), ThoonError> {
        if lock_unpoison(&self.state).telemetry_disabled {
            return Ok(());
        }
        let mut body = format!(
            "{{\"version\":\"{}\",\"channel\":\"{}\",\"platform\":\"{}\",\"arch\":\"{}\",\"errorType\":\"{}\",\"message\":\"{}\"",
            json::escape(&self.options.current_version),
            json::escape(&self.options.channel),
            json::escape(&self.platform),
            json::escape(&self.arch),
            json::escape(&report.error_type),
            json::escape(&report.message),
        );
        if let Some(sig) = report.signature.as_deref().filter(|s| !s.is_empty()) {
            body.push_str(&format!(",\"signature\":\"{}\"", json::escape(sig)));
        }
        if let Some(stack) = report.stack.as_deref().filter(|s| !s.is_empty()) {
            body.push_str(&format!(",\"stack\":\"{}\"", json::escape(stack)));
        }
        if let Some(fmt) = report.format.as_deref().filter(|s| !s.is_empty()) {
            body.push_str(&format!(",\"format\":\"{}\"", json::escape(fmt)));
        }
        body.push('}');

        let res = self.post_report("", body)?;
        if res.status == 204 {
            lock_unpoison(&self.state).telemetry_disabled = true;
        }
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
        let mut headers = self.auth_headers(true);
        let etag = opts
            .if_none_match
            .clone()
            .or_else(|| lock_unpoison(&self.state).changelog_etag.clone());
        if let Some(tag) = etag.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            headers.push(("If-None-Match".to_string(), tag.to_string()));
        }

        let req = HttpRequest {
            method: "GET".to_string(),
            url: self.changelog_url(opts),
            headers,
            body: None,
            timeout: Some(self.metadata_timeout),
        };
        let res = self.execute_with_redirects(req)?;
        let resp_etag = res.header("ETag").map(ToString::to_string);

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
            return Err(ThoonError::HttpStatus {
                status: res.status,
                body: String::from_utf8_lossy(&res.body).to_string(),
            });
        }

        let text = read_bounded_utf8(&res.body)?;
        let mut page = parse_changelog(&text)?;
        if let Some(ref tag) = resp_etag {
            lock_unpoison(&self.state).changelog_etag = Some(tag.clone());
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
            Ok(res)
        } else {
            Err(ThoonError::HttpStatus {
                status: res.status,
                body: String::from_utf8_lossy(&res.body).to_string(),
            })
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
        return true;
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
    let host_port = authority.rsplit_once('@').map(|(_, hp)| hp).unwrap_or(authority);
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
    let target_platform = normalize_platform(platform);
    let target_arch = normalize_arch(arch);
    let pick = |component: &str| {
        assets
            .iter()
            .filter(|a| a.kind == "full" && a.component == component)
            .filter(|a| {
                let ap = normalize_platform(&a.platform);
                ap == target_platform || ap == "any"
            })
            .find(|a| normalize_arch(&a.arch) == target_arch)
            .or_else(|| {
                assets.iter().find(|a| {
                    let ap = normalize_platform(&a.platform);
                    a.kind == "full"
                        && a.component == component
                        && (ap == target_platform || ap == "any")
                        && normalize_arch(&a.arch) == "universal"
                })
            })
    };
    pick("main").or_else(|| pick("cli"))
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

fn read_skew(res: &HttpResponse) -> Option<Skew> {
    let min_version = res.header("X-Thoon-Min-Version").map(ToString::to_string);
    let status = res.header("X-Thoon-Skew-Status").map(ToString::to_string);
    let offered = res.header("X-Thoon-Offered").map(|v| v.trim() == "1");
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
