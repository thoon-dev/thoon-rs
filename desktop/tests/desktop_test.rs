use std::sync::{Arc, Mutex};
use thoon_desktop::{run_guarded, DesktopFramework, DesktopLifecycle};
use thoon_sdk::{
    ClientOptions, HttpRequest, HttpResponse, HttpTransport, ThoonClient, ThoonError, UpdateCheck,
};

#[derive(Clone, Default)]
struct MockTransport {
    requests: Arc<Mutex<Vec<HttpRequest>>>,
}

impl HttpTransport for MockTransport {
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, ThoonError> {
        self.requests.lock().unwrap().push(request.clone());
        if request.url.contains("/generic.json") {
            return Ok(HttpResponse {
                status: 204,
                headers: vec![],
                body: vec![],
            });
        }
        Ok(HttpResponse {
            status: 202,
            headers: vec![],
            body: br#"{"accepted":true}"#.to_vec(),
        })
    }
}

fn make_client(transport: MockTransport) -> Arc<ThoonClient<MockTransport>> {
    Arc::new(
        ThoonClient::new(
            ClientOptions {
                org: "acme".into(),
                project: "studio".into(),
                channel: "stable".into(),
                current_version: "0.2.0".into(),
                platform: Some("linux".into()),
                arch: Some("x86_64".into()),
                device_id: Some("dev-99".into()),
                license_key: None,
                base_url: None,
                feed_base_url: None,
            },
            transport,
        )
        .unwrap(),
    )
}

#[test]
fn lifecycle_reports_start_once_and_caches_update_check() {
    let transport = MockTransport::default();
    let requests = transport.requests.clone();
    let lifecycle = DesktopLifecycle::new(make_client(transport), DesktopFramework::Slint);

    lifecycle.on_startup().unwrap();
    lifecycle.on_startup().unwrap(); // idempotent
    assert!(lifecycle.is_started());
    assert!(!lifecycle.is_stopped());

    let check = lifecycle.check_for_updates().unwrap();
    assert!(matches!(check, UpdateCheck::UpToDate { .. }));
    assert!(lifecycle.last_update_check().is_some());

    lifecycle
        .report_error("render_error", "surface lost", "window.rs:42")
        .unwrap();
    lifecycle.on_shutdown();
    assert!(lifecycle.is_stopped());

    let seen = requests.lock().unwrap();
    assert_eq!(seen.len(), 3);
    assert!(seen[0].url.ends_with("/c/studio/boot-ok?org=acme"));
    assert!(seen[1].url.contains("/generic.json"));
    let body = String::from_utf8(seen[2].body.clone().unwrap()).unwrap();
    assert!(body.contains("slint:window.rs:42"));
}

#[test]
fn run_guarded_reports_entry_errors() {
    let transport = MockTransport::default();
    let requests = transport.requests.clone();
    let lifecycle = DesktopLifecycle::new(make_client(transport), DesktopFramework::Cli);

    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let out: Result<(), String> = run_guarded(&lifecycle, || Err("bad config".into()));
    std::panic::set_hook(prev);

    assert_eq!(out, Err("bad config".into()));
    assert!(lifecycle.is_stopped());

    let seen = requests.lock().unwrap();
    assert_eq!(seen.len(), 2);
    let body = String::from_utf8(seen[1].body.clone().unwrap()).unwrap();
    assert!(body.contains("cli:entry"));
    assert!(body.contains("bad config"));
}
