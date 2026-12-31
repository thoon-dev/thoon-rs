use std::sync::{Arc, Mutex};
use thoon_sdk::{ClientOptions, HttpRequest, HttpResponse, HttpTransport, ThoonClient, ThoonError};
use thoon_tauri::{
    install_tauri_panic_hook, tauri_updater_endpoint, tauri_updater_endpoint_for_feed,
    tauri_updater_headers,
};

#[derive(Clone, Default)]
struct RecordingTransport {
    requests: Arc<Mutex<Vec<HttpRequest>>>,
}

impl HttpTransport for RecordingTransport {
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, ThoonError> {
        self.requests.lock().unwrap().push(request.clone());
        Ok(HttpResponse {
            status: 202,
            headers: vec![],
            body: br#"{"accepted":true}"#.to_vec(),
        })
    }
}

#[test]
fn builds_tauri_updater_endpoint_urls() {
    assert_eq!(
        tauri_updater_endpoint("acme", "desktop", "stable", None),
        "https://api.thoon.dev/u/acme/desktop/ch/stable/latest.json?platform={{target}}&arch={{arch}}&currentVersion={{current_version}}"
    );
    assert_eq!(
        tauri_updater_endpoint("acme", "desktop", "beta", Some("https://updates.example.com/")),
        "https://updates.example.com/u/acme/desktop/ch/beta/latest.json?platform={{target}}&arch={{arch}}&currentVersion={{current_version}}"
    );
    assert_eq!(
        tauri_updater_endpoint_for_feed("https://cdn.example.com/", "nightly"),
        "https://cdn.example.com/ch/nightly/latest.json?platform={{target}}&arch={{arch}}&currentVersion={{current_version}}"
    );
}

#[test]
fn builds_headers_and_installs_panic_hook() {
    let headers = tauri_updater_headers(Some("dev-1"), Some("lic-9"));
    assert_eq!(
        headers,
        vec![
            ("X-Device-Id".to_string(), "dev-1".to_string()),
            ("X-License-Key".to_string(), "lic-9".to_string()),
        ]
    );
    assert!(tauri_updater_headers(Some(""), None).is_empty());

    let transport = RecordingTransport::default();
    let requests = transport.requests.clone();
    let client = Arc::new(
        ThoonClient::new(
            ClientOptions {
                org: "acme".into(),
                project: "desktop".into(),
                channel: "stable".into(),
                current_version: "1.0.0".into(),
                platform: Some("darwin".into()),
                arch: Some("aarch64".into()),
                device_id: Some("dev-1".into()),
                license_key: None,
                base_url: None,
                feed_base_url: None,
            },
            transport,
        )
        .unwrap(),
    );

    // Save/restore hook around panic test so other tests are unaffected.
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    install_tauri_panic_hook(client);
    let _ = std::panic::catch_unwind(|| panic!("tauri boom"));
    std::panic::set_hook(prev);

    let seen = requests.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert!(seen[0].url.ends_with("/c/desktop?org=acme"));
    let body = String::from_utf8(seen[0].body.clone().unwrap()).unwrap();
    assert!(body.contains("tauri_rust_panic"));
    assert!(body.contains("tauri:rust-panic:"));
    assert!(body.contains("tauri boom"));
}
