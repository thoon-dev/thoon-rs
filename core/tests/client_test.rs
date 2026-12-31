use std::sync::{Arc, Mutex};
use thoon_sdk::{
    select_asset, sha256::sha256_hex, Asset, ClientOptions, CrashReport, HttpRequest, HttpResponse,
    HttpTransport, ThoonClient, ThoonError, UpdateCheck,
};

#[derive(Clone)]
struct MockTransport {
    seen: Arc<Mutex<Vec<HttpRequest>>>,
    responder: Arc<dyn Fn(&HttpRequest) -> HttpResponse + Send + Sync>,
}

impl HttpTransport for MockTransport {
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, ThoonError> {
        self.seen.lock().unwrap().push(request.clone());
        Ok((self.responder)(request))
    }
}

#[test]
fn sha256_matches_fips_vector() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn checks_updates_verifies_sha256_and_reports_lifecycle() {
    let payload = b"new-binary-bytes".to_vec();
    let digest = sha256_hex(&payload);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let feed_json = format!(
        r#"{{"version":"1.4.0","notes":"Faster","assets":[{{"platform":"darwin","arch":"aarch64","kind":"full","component":"main","fileName":"app.tar.gz","sha256":"{digest}","url":"https://api.thoon.dev/r/ast_1"}}]}}"#
    );
    let transport = MockTransport {
        seen: seen.clone(),
        responder: Arc::new(move |req| {
            if req.url.contains("/generic.json") {
                HttpResponse {
                    status: 200,
                    headers: vec![
                        ("X-Thoon-Min-Version".into(), "1.2.0".into()),
                        ("X-Thoon-Skew-Status".into(), "behind".into()),
                    ],
                    body: feed_json.as_bytes().to_vec(),
                }
            } else if req.url.contains("/r/ast_1") {
                HttpResponse { status: 200, headers: vec![], body: payload.clone() }
            } else {
                HttpResponse { status: 202, headers: vec![], body: br#"{"accepted":true}"#.to_vec() }
            }
        }),
    };

    let client = ThoonClient::new(
        ClientOptions {
            org: "acme".into(),
            project: "desktop".into(),
            channel: "stable".into(),
            current_version: "1.3.0".into(),
            platform: Some("darwin".into()),
            arch: Some("aarch64".into()),
            device_id: Some("dev-1".into()),
            license_key: None,
            base_url: Some("https://api.thoon.dev".into()),
            feed_base_url: None,
        },
        transport,
    )
    .unwrap();

    match client.check_update().unwrap() {
        UpdateCheck::Available { release, asset, skew } => {
            assert_eq!(release.version, "1.4.0");
            assert_eq!(skew.unwrap().min_version, "1.2.0");
            let bytes = client.download_verified(asset.as_ref().unwrap()).unwrap();
            assert_eq!(bytes, b"new-binary-bytes");
        }
        other => panic!("expected Available, got {other:?}"),
    }

    client.report_start().unwrap();
    client
        .report_crash(&CrashReport {
            error_type: "panic".into(),
            message: "boom".into(),
            signature: "rust-panic:main.rs:10".into(),
        })
        .unwrap();

    let recorded = seen.lock().unwrap();
    assert_eq!(recorded.len(), 4);
    assert!(recorded[1].headers.is_empty(), "asset download must not attach auth/device headers");
    assert!(recorded[2].url.ends_with("/c/desktop/boot-ok?org=acme"));
    assert!(recorded[3].url.ends_with("/c/desktop?org=acme"));
}

#[test]
fn builds_github_releases_and_crash_webhook_urls() {
    let transport = MockTransport {
        seen: Arc::new(Mutex::new(Vec::new())),
        responder: Arc::new(|_| HttpResponse {
            status: 204,
            headers: vec![],
            body: vec![],
        }),
    };

    let client = ThoonClient::new(
        ClientOptions {
            org: "acme".into(),
            project: "desktop".into(),
            channel: "beta".into(),
            current_version: "1.0.0".into(),
            platform: Some("linux".into()),
            arch: Some("x86_64".into()),
            device_id: None,
            license_key: None,
            base_url: Some("https://api.thoon.dev/".into()),
            feed_base_url: None,
        },
        transport.clone(),
    )
    .unwrap();

    assert_eq!(
        client.github_releases_url(),
        "https://api.thoon.dev/u/acme/desktop/ch/beta/github-releases.json"
    );
    assert_eq!(
        client.crash_webhook_url("sentry"),
        "https://api.thoon.dev/c/desktop/ingest/sentry?org=acme"
    );

    let custom = ThoonClient::new(
        ClientOptions {
            org: "acme".into(),
            project: "desktop".into(),
            channel: "nightly".into(),
            current_version: "1.0.0".into(),
            platform: Some("linux".into()),
            arch: Some("x86_64".into()),
            device_id: None,
            license_key: None,
            base_url: Some("https://api.thoon.dev".into()),
            feed_base_url: Some("https://cdn.example.com/".into()),
        },
        transport,
    )
    .unwrap();

    assert_eq!(
        custom.github_releases_url(),
        "https://cdn.example.com/ch/nightly/github-releases.json"
    );
    assert_eq!(
        custom.crash_webhook_url("/bugsnag/"),
        "https://api.thoon.dev/c/desktop/ingest/bugsnag?org=acme"
    );
}

#[test]
fn encodes_url_params_defaults_empty_channel_and_matches_aliases() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let transport = MockTransport {
        seen: seen.clone(),
        responder: Arc::new(|_| HttpResponse {
            status: 204,
            headers: vec![],
            body: vec![],
        }),
    };

    let client = ThoonClient::new(
        ClientOptions {
            org: "acme corp".into(),
            project: "my/app".into(),
            channel: "   ".into(),
            current_version: "1.0.0+build 1".into(),
            platform: Some("macos".into()),
            arch: Some("arm64".into()),
            device_id: Some("dev-1".into()),
            license_key: Some("lic-secret".into()),
            base_url: Some("https://api.thoon.dev".into()),
            feed_base_url: None,
        },
        transport,
    )
    .unwrap();

    assert_eq!(
        client.github_releases_url(),
        "https://api.thoon.dev/u/acme%20corp/my%2Fapp/ch/stable/github-releases.json"
    );
    assert_eq!(
        client.changelog_url(Some("1.0.0+rc 1"), Some(10)),
        "https://api.thoon.dev/u/acme%20corp/my%2Fapp/ch/stable/changelog.json?since=1.0.0%2Brc%201&limit=10"
    );
    assert_eq!(
        client.crash_webhook_url("Sentry Test"),
        "https://api.thoon.dev/c/my%2Fapp/ingest/sentry%20test?org=acme%20corp"
    );

    client.check_update().unwrap();
    let recorded = seen.lock().unwrap();
    assert_eq!(
        recorded[0].url,
        "https://api.thoon.dev/u/acme%20corp/my%2Fapp/ch/stable/generic.json?platform=darwin&arch=aarch64&currentVersion=1.0.0%2Bbuild%201"
    );

    let assets = vec![
        Asset {
            platform: "darwin".into(),
            arch: "aarch64".into(),
            kind: "full".into(),
            component: "main".into(),
            file_name: "app-mac.zip".into(),
            sha256: "abc".into(),
            url: "https://cdn.example.com/mac.zip".into(),
        },
        Asset {
            platform: "windows".into(),
            arch: "x86_64".into(),
            kind: "full".into(),
            component: "main".into(),
            file_name: "app-win.zip".into(),
            sha256: "def".into(),
            url: "https://cdn.example.com/win.zip".into(),
        },
    ];
    assert_eq!(
        select_asset(&assets, "macos", "arm64").unwrap().file_name,
        "app-mac.zip"
    );
    assert_eq!(
        select_asset(&assets, "win32", "x64").unwrap().file_name,
        "app-win.zip"
    );
}
