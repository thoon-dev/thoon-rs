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
fn builds_encoded_tauri_updater_endpoint_urls() {
    assert_eq!(
        tauri_updater_endpoint("acme", "desktop", "stable", None),
        "https://api.thoon.dev/u/acme/desktop/ch/stable/latest.json?platform={{target}}&arch={{arch}}&currentVersion={{current_version}}"
    );
    assert_eq!(
        tauri_updater_endpoint("acme corp", "my/app", " ", Some("https://updates.example.com/")),
        "https://updates.example.com/u/acme%20corp/my%2Fapp/ch/stable/latest.json?platform={{target}}&arch={{arch}}&currentVersion={{current_version}}"
    );
    assert_eq!(
        tauri_updater_endpoint_for_feed("https://cdn.example.com/", "nightly builds"),
        "https://cdn.example.com/ch/nightly%20builds/latest.json?platform={{target}}&arch={{arch}}&currentVersion={{current_version}}"
    );
}

#[test]
fn builds_headers_and_installs_panic_hook_once() {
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
            ClientOptions::new("acme", "desktop", "1.0.0")
                .platform("darwin")
                .arch("aarch64")
                .device_id("dev-1"),
            transport,
        )
        .unwrap(),
    );

    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    thoon_sdk::reset_panic_hook_guard();
    assert!(install_tauri_panic_hook(client.clone()));
    assert!(!install_tauri_panic_hook(client));
    let _ = std::panic::catch_unwind(|| panic!("tauri boom"));
    std::panic::set_hook(prev);
    thoon_sdk::reset_panic_hook_guard();

    let seen = requests.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert!(seen[0].url.ends_with("/c/desktop?org=acme"));
    let body = String::from_utf8(seen[0].body.clone().unwrap()).unwrap();
    assert!(body.contains("tauri_rust_panic"));
    assert!(body.contains("tauri:rust-panic:"));
    assert!(body.contains("tauri boom"));
}
