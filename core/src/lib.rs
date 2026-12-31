//! Minimal zero-dependency Thoon client for Rust apps (Tauri, Slint, Iced, egui, Dioxus, GPUI, CLIs).
//!
//! Implement [`HttpTransport`] with your preferred HTTP stack (`reqwest`, `ureq`, `hyper`, or Tauri HTTP).

pub mod sha256;

use std::fmt;

pub const DEFAULT_BASE_URL: &str = "https://api.thoon.dev";

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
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

pub trait HttpTransport: Send + Sync {
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, ThoonError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThoonError {
    InvalidOption(String),
    Transport(String),
    HttpStatus { status: u16, body: String },
    InvalidResponse(String),
    ChecksumMismatch { expected: String, actual: String },
}

impl fmt::Display for ThoonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidOption(msg) => write!(f, "invalid option: {msg}"),
            Self::Transport(msg) => write!(f, "transport error: {msg}"),
            Self::HttpStatus { status, body } => write!(f, "http {status}: {body}"),
            Self::InvalidResponse(msg) => write!(f, "invalid response: {msg}"),
            Self::ChecksumMismatch { expected, actual } => {
                write!(f, "sha256 mismatch: expected {expected}, got {actual}")
            }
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skew {
    pub min_version: String,
    pub status: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    pub platform: String,
    pub arch: String,
    pub kind: String,
    pub component: String,
    pub file_name: String,
    pub sha256: String,
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    pub version: String,
    pub notes: String,
    pub assets: Vec<Asset>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheck {
    UpToDate { skew: Option<Skew> },
    Available { release: Release, asset: Option<Asset>, skew: Option<Skew> },
    ManualUpdateRequired { body: String, skew: Option<Skew> },
}

#[derive(Debug, Clone)]
pub struct CrashReport {
    pub error_type: String,
    pub message: String,
    pub signature: String,
}

pub struct ThoonClient<T: HttpTransport> {
    options: ClientOptions,
    base_url: String,
    feed_base_url: Option<String>,
    transport: T,
}

impl<T: HttpTransport> ThoonClient<T> {
    pub fn new(mut options: ClientOptions, transport: T) -> Result<Self, ThoonError> {
        if options.org.trim().is_empty() || options.project.trim().is_empty() {
            return Err(ThoonError::InvalidOption("org and project are required".into()));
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
            .trim_end_matches('/')
            .to_string();
        let feed_base_url = options
            .feed_base_url
            .as_ref()
            .map(|u| u.trim_end_matches('/').to_string());
        Ok(Self { options, base_url, feed_base_url, transport })
    }

    pub fn platform(&self) -> String {
        self.options
            .platform
            .as_deref()
            .map(normalize_platform)
            .unwrap_or_else(|| current_platform().to_string())
    }

    pub fn arch(&self) -> String {
        self.options
            .arch
            .as_deref()
            .map(normalize_arch)
            .unwrap_or_else(|| current_arch().to_string())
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
        if let Some(id) = &self.options.device_id {
            if !id.is_empty() {
                headers.push(("X-Device-Id".to_string(), id.clone()));
            }
        }
        if include_license {
            if let Some(key) = &self.options.license_key {
                if !key.is_empty() {
                    headers.push(("X-License-Key".to_string(), key.clone()));
                }
            }
        }
        headers
    }

    pub fn check_update(&self) -> Result<UpdateCheck, ThoonError> {
        let url = format!(
            "{}/generic.json?platform={}&arch={}&currentVersion={}",
            self.feed_base(None),
            percent_encode(&self.platform()),
            percent_encode(&self.arch()),
            percent_encode(&self.options.current_version)
        );
        let req = HttpRequest {
            method: "GET".to_string(),
            url,
            headers: self.auth_headers(true),
            body: None,
        };
        let res = self.transport.execute(&req)?;
        let skew = read_skew(&res);
        match res.status {
            204 => Ok(UpdateCheck::UpToDate { skew }),
            426 => Ok(UpdateCheck::ManualUpdateRequired {
                body: String::from_utf8_lossy(&res.body).to_string(),
                skew,
            }),
            200..=299 => {
                let text = String::from_utf8(res.body)
                    .map_err(|e| ThoonError::InvalidResponse(e.to_string()))?;
                let release = parse_release(&text)?;
                let asset = select_asset(&release.assets, &self.platform(), &self.arch()).cloned();
                Ok(UpdateCheck::Available { release, asset, skew })
            }
            status => Err(ThoonError::HttpStatus {
                status,
                body: String::from_utf8_lossy(&res.body).to_string(),
            }),
        }
    }

    pub fn download_verified(&self, asset: &Asset) -> Result<Vec<u8>, ThoonError> {
        let req = HttpRequest {
            method: "GET".to_string(),
            url: asset.url.clone(),
            headers: Vec::new(),
            body: None,
        };
        let res = self.transport.execute(&req)?;
        if !(200..=299).contains(&res.status) {
            return Err(ThoonError::HttpStatus {
                status: res.status,
                body: String::from_utf8_lossy(&res.body).to_string(),
            });
        }
        verify_sha256(&res.body, &asset.sha256)?;
        Ok(res.body)
    }

    pub fn report_start(&self) -> Result<(), ThoonError> {
        let body = format!(
            "{{\"version\":\"{}\",\"channel\":\"{}\",\"platform\":\"{}\",\"arch\":\"{}\"}}",
            json_escape(&self.options.current_version),
            json_escape(&self.options.channel),
            json_escape(&self.platform()),
            json_escape(&self.arch()),
        );
        self.post_report("boot-ok", body)
    }

    pub fn report_crash(&self, report: &CrashReport) -> Result<(), ThoonError> {
        let body = format!(
            "{{\"version\":\"{}\",\"channel\":\"{}\",\"platform\":\"{}\",\"arch\":\"{}\",\"errorType\":\"{}\",\"message\":\"{}\",\"signature\":\"{}\"}}",
            json_escape(&self.options.current_version),
            json_escape(&self.options.channel),
            json_escape(&self.platform()),
            json_escape(&self.arch()),
            json_escape(&report.error_type),
            json_escape(&report.message),
            json_escape(&report.signature),
        );
        self.post_report("", body)
    }

    pub fn changelog_url(&self, since: Option<&str>, limit: Option<u32>) -> String {
        let mut params = Vec::new();
        if let Some(s) = since {
            params.push(format!("since={}", percent_encode(s)));
        }
        if let Some(l) = limit {
            params.push(format!("limit={l}"));
        }
        let query = if params.is_empty() {
            String::new()
        } else {
            format!("?{}", params.join("&"))
        };
        format!("{}/changelog.json{query}", self.feed_base(None))
    }

    pub fn github_releases_url(&self) -> String {
        format!("{}/github-releases.json", self.feed_base(None))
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

    pub fn changelog_raw(&self, since: Option<&str>, limit: Option<u32>) -> Result<String, ThoonError> {
        let req = HttpRequest {
            method: "GET".to_string(),
            url: self.changelog_url(since, limit),
            headers: self.auth_headers(true),
            body: None,
        };
        let res = self.transport.execute(&req)?;
        if !(200..=299).contains(&res.status) {
            return Err(ThoonError::HttpStatus {
                status: res.status,
                body: String::from_utf8_lossy(&res.body).to_string(),
            });
        }
        String::from_utf8(res.body).map_err(|e| ThoonError::InvalidResponse(e.to_string()))
    }

    fn post_report(&self, suffix: &str, body: String) -> Result<(), ThoonError> {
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
        };
        let res = self.transport.execute(&req)?;
        if (200..=299).contains(&res.status) {
            Ok(())
        } else {
            Err(ThoonError::HttpStatus {
                status: res.status,
                body: String::from_utf8_lossy(&res.body).to_string(),
            })
        }
    }
}

pub fn verify_sha256(bytes: &[u8], expected_hex: &str) -> Result<(), ThoonError> {
    let actual = sha256::sha256_hex(bytes);
    if actual.eq_ignore_ascii_case(expected_hex.trim()) {
        Ok(())
    } else {
        Err(ThoonError::ChecksumMismatch {
            expected: expected_hex.to_lowercase(),
            actual,
        })
    }
}

pub fn current_platform() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        "windows" => "windows",
        "linux" => "linux",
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
        other => other.to_string(),
    }
}

pub fn normalize_arch(arch: &str) -> String {
    match arch.trim().to_ascii_lowercase().as_str() {
        "arm64" | "aarch64" => "aarch64".to_string(),
        "x64" | "amd64" | "x86_64" => "x86_64".to_string(),
        "ia32" | "i386" | "i686" | "386" | "x86" => "x86".to_string(),
        "armv7" | "armv7l" | "arm" => "armv7".to_string(),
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

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            b => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

fn read_skew(res: &HttpResponse) -> Option<Skew> {
    let min_version = res.header("X-Thoon-Min-Version")?.to_string();
    let status = res.header("X-Thoon-Skew-Status").map(ToString::to_string);
    Some(Skew { min_version, status })
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn extract_json_string(obj: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let start = obj.find(&needle)? + needle.len();
    let rest = obj[start..].trim_start().strip_prefix(':')?.trim_start();
    if !rest.starts_with('"') {
        return None;
    }
    let mut out = String::new();
    let mut chars = rest[1..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            },
            c => out.push(c),
        }
    }
    None
}

fn parse_release(json: &str) -> Result<Release, ThoonError> {
    let version = extract_json_string(json, "version")
        .ok_or_else(|| ThoonError::InvalidResponse("missing version".into()))?;
    let notes = extract_json_string(json, "notes").unwrap_or_default();
    let mut assets = Vec::new();
    if let Some(pos) = json.find("\"assets\"") {
        if let Some(arr_start) = json[pos..].find('[') {
            let slice = &json[pos + arr_start + 1..];
            let mut depth = 0usize;
            let mut obj_start = None;
            let mut in_str = false;
            let mut escaped = false;
            for (idx, ch) in slice.char_indices() {
                if in_str {
                    if escaped {
                        escaped = false;
                    } else if ch == '\\' {
                        escaped = true;
                    } else if ch == '"' {
                        in_str = false;
                    }
                    continue;
                }
                match ch {
                    '"' => in_str = true,
                    '{' => {
                        if depth == 0 {
                            obj_start = Some(idx);
                        }
                        depth += 1;
                    }
                    '}' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            if let Some(start) = obj_start.take() {
                                let obj = &slice[start..=idx];
                                if let Some(url) = extract_json_string(obj, "url") {
                                    assets.push(Asset {
                                        platform: extract_json_string(obj, "platform").unwrap_or_else(|| "any".into()),
                                        arch: extract_json_string(obj, "arch").unwrap_or_else(|| "universal".into()),
                                        kind: extract_json_string(obj, "kind").unwrap_or_else(|| "full".into()),
                                        component: extract_json_string(obj, "component").unwrap_or_else(|| "main".into()),
                                        file_name: extract_json_string(obj, "fileName").unwrap_or_default(),
                                        sha256: extract_json_string(obj, "sha256").unwrap_or_default(),
                                        url,
                                    });
                                }
                            }
                        }
                    }
                    ']' if depth == 0 => break,
                    _ => {}
                }
            }
        }
    }
    Ok(Release { version, notes, assets })
}

/// Installs a panic hook that forwards uncaught panics to Crash Guard via `on_crash`.
pub fn install_panic_hook<F>(on_crash: F)
where
    F: Fn(CrashReport) + Send + Sync + 'static,
{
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
            signature: format!("rust-panic:{location}"),
        });
        prev(info);
    }));
}
