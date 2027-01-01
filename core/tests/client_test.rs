use std::fs;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use thoon_sdk::{
    is_trusted_url, select_asset, sha256::sha256_hex, sha256::Sha256, Asset, ChangelogOptions,
    CheckUpdateOptions, ClientOptions, CrashReport, HttpRequest, HttpResponse, HttpTransport,
    ReportStartOptions, ThoonClient, ThoonError, UpdateCheck,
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
fn sha256_streaming_matches_fips_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let mut h = Sha256::new();
    h.update(b"a");
    h.update(b"b");
    h.update(b"c");
    assert_eq!(
        h.finalize_hex(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    // Multi-block streaming boundary check (55, 56, 64, 128 bytes)
    for len in [55usize, 56, 63, 64, 65, 128, 1000] {
        let data = vec![b'x'; len];
        let full = sha256_hex(&data);
        let mut streaming = Sha256::new();
        for chunk in data.chunks(17) {
            streaming.update(chunk);
        }
        assert_eq!(streaming.finalize_hex(), full, "failed at len={len}");
    }
}

#[test]
fn rejects_blank_options_and_untrusted_urls() {
    let t = MockTransport {
        seen: Arc::new(Mutex::new(Vec::new())),
        responder: Arc::new(|_| HttpResponse {
            status: 204,
            headers: vec![],
            body: vec![],
        }),
    };
    assert!(matches!(
        ThoonClient::new(ClientOptions::new("  ", "app", "1.0.0"), t.clone()),
        Err(ThoonError::InvalidOption(_))
    ));
    assert!(matches!(
        ThoonClient::new(ClientOptions::new("org", "app", "   "), t.clone()),
        Err(ThoonError::InvalidOption(_))
    ));
    assert!(matches!(
        ThoonClient::new(
            ClientOptions::new("org", "app", "1.0.0").base_url("http://evil.example.com"),
            t.clone()
        ),
        Err(ThoonError::UntrustedUrl(_))
    ));
    assert!(is_trusted_url("https://api.thoon.dev/r/1"));
    assert!(is_trusted_url("http://localhost:8787/r/1"));
    assert!(is_trusted_url("http://127.0.0.1:8080/r/1"));
    assert!(is_trusted_url("http://[::1]:8080/r/1"));
    assert!(!is_trusted_url("http://example.com/r/1"));
    assert!(!is_trusted_url("https://user:pass@example.com/r/1"));
    assert!(!is_trusted_url("file:///etc/passwd"));
}

#[test]
fn checks_updates_304_426_verifies_sha256_prefix_and_atomic_file_download() {
    let payload = b"new-binary-bytes".to_vec();
    let digest = sha256_hex(&payload);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let feed_json = format!(
        r#"{{"releaseId":"rel_1","version":"1.4.0","channel":"stable","notes":"Fixes \"version\": \"9.9.9\" \u003c!","critical":true,"assets":[{{"id":"ast_1","platform":"darwin","arch":"aarch64","kind":"full","component":"main","fileName":"app.tar.gz","sizeBytes":16,"sha256":"sha256:{digest}","url":"https://api.thoon.dev/r/ast_1"}}]}}"#
    );
    let transport = MockTransport {
        seen: seen.clone(),
        responder: Arc::new(move |req| {
            if req.url.contains("/generic.json") {
                if req.headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("If-None-Match") && v == "\"etag-1\"") {
                    return HttpResponse {
                        status: 304,
                        headers: vec![
                            ("ETag".into(), "\"etag-1\"".into()),
                            ("X-Thoon-Skew-Status".into(), "current".into()),
                            ("X-Thoon-Offered".into(), "0".into()),
                        ],
                        body: vec![],
                    };
                }
                HttpResponse {
                    status: 200,
                    headers: vec![
                        ("ETag".into(), "\"etag-1\"".into()),
                        ("X-Thoon-Min-Version".into(), "1.2.0".into()),
                        ("X-Thoon-Skew-Status".into(), "behind".into()),
                        ("X-Thoon-Offered".into(), "1".into()),
                    ],
                    body: feed_json.as_bytes().to_vec(),
                }
            } else if req.url.contains("/r/ast_1") {
                HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: payload.clone(),
                }
            } else {
                HttpResponse {
                    status: 202,
                    headers: vec![],
                    body: br#"{"accepted":true}"#.to_vec(),
                }
            }
        }),
    };

    let client = ThoonClient::new(
        ClientOptions::new("acme", "desktop", "1.3.0")
            .platform("darwin")
            .arch("aarch64")
            .device_id("dev-1"),
        transport,
    )
    .unwrap();

    match client.check_update().unwrap() {
        UpdateCheck::Available {
            release,
            asset,
            etag,
            skew,
        } => {
            assert_eq!(release.version, "1.4.0");
            assert_eq!(release.notes.as_deref(), Some("Fixes \"version\": \"9.9.9\" <!"));
            assert!(release.critical);
            assert_eq!(etag.as_deref(), Some("\"etag-1\""));
            let s = skew.unwrap();
            assert_eq!(s.min_version.as_deref(), Some("1.2.0"));
            assert_eq!(s.offered, Some(true));

            let asset = asset.unwrap();
            let bytes = client.download_verified(&asset).unwrap();
            assert_eq!(bytes, b"new-binary-bytes");

            let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
            let dest = std::env::temp_dir().join(format!("thoon-rust-test-{nanos}.bin"));
            let written = client.download_verified_to_file(&asset, &dest).unwrap();
            assert_eq!(written, 16);
            assert_eq!(fs::read(&dest).unwrap(), b"new-binary-bytes");
            let _ = fs::remove_file(&dest);
        }
        other => panic!("expected Available, got {other:?}"),
    }

    match client.check_update_with(&CheckUpdateOptions::default()).unwrap() {
        UpdateCheck::NotModified { etag, skew } => {
            assert_eq!(etag.as_deref(), Some("\"etag-1\""));
            assert_eq!(skew.unwrap().offered, Some(false));
        }
        other => panic!("expected NotModified, got {other:?}"),
    }

    client
        .report_start_with(&ReportStartOptions {
            campaign: Some("launch".into()),
            rollback_from_version: Some("1.4.0".into()),
            reboot_reason: Some("ota_rollback".into()),
        })
        .unwrap();
    client
        .report_crash(&CrashReport {
            error_type: "panic".into(),
            message: "boom".into(),
            signature: Some("rust-panic:main.rs:10".into()),
            stack: None,
            format: None,
        })
        .unwrap();

    let recorded = seen.lock().unwrap();
    assert!(recorded[1].headers.is_empty(), "asset download must not attach auth/device headers");
    assert!(recorded[4].url.ends_with("/c/desktop/boot-ok?org=acme"));
    let start_body = String::from_utf8(recorded[4].body.clone().unwrap()).unwrap();
    assert!(start_body.contains("\"rollbackFromVersion\":\"1.4.0\""));
    assert!(start_body.contains("\"rebootReason\":\"ota_rollback\""));
    assert!(start_body.contains("\"campaign\":\"launch\""));
    assert!(recorded[5].url.ends_with("/c/desktop?org=acme"));
}

#[test]
fn parses_426_manual_update_and_changelog_cursor() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let transport = MockTransport {
        seen: seen.clone(),
        responder: Arc::new(|req| {
            if req.url.contains("/generic.json") {
                HttpResponse {
                    status: 426,
                    headers: vec![("X-Thoon-Skew-Status".into(), "manual_update_required".into())],
                    body: br#"{"error":{"code":"MANUAL_UPDATE_REQUIRED","details":{"minimumVersion":"2.0.0","latestVersion":"2.1.0","notes":"Reinstall required"}}}"#.to_vec(),
                }
            } else {
                HttpResponse {
                    status: 200,
                    headers: vec![("ETag".into(), "\"cl:abc\"".into())],
                    body: br#"{"project":"desktop","channel":"stable","releases":[{"id":"r1","version":"2.1.0","channel":"stable","notes":null,"publishedAt":"2026-01-01T00:00:00Z","critical":false,"url":"http://evil.example.com/bad"}],"nextCursor":"cur_2"}"#.to_vec(),
                }
            }
        }),
    };

    let client = ThoonClient::new(ClientOptions::new("acme", "desktop", "1.0.0"), transport).unwrap();
    match client.check_update().unwrap() {
        UpdateCheck::ManualUpdateRequired {
            minimum_version,
            latest_version,
            notes,
            skew,
        } => {
            assert_eq!(minimum_version.as_deref(), Some("2.0.0"));
            assert_eq!(latest_version.as_deref(), Some("2.1.0"));
            assert_eq!(notes.as_deref(), Some("Reinstall required"));
            assert_eq!(skew.unwrap().status.as_deref(), Some("manual_update_required"));
        }
        other => panic!("expected ManualUpdateRequired, got {other:?}"),
    }

    let page = client
        .changelog(&ChangelogOptions {
            since: Some("1.0.0+rc 1".into()),
            limit: Some(10),
            cursor: Some("cur_1".into()),
            if_none_match: None,
        })
        .unwrap();
    assert_eq!(page.next_cursor.as_deref(), Some("cur_2"));
    assert_eq!(page.etag.as_deref(), Some("\"cl:abc\""));
    assert_eq!(page.releases.len(), 1);
    assert_eq!(page.releases[0].notes, None);
    assert_eq!(page.releases[0].url, None); // untrusted URL dropped

    let recorded = seen.lock().unwrap();
    assert!(recorded[1].url.contains("since=1.0.0%2Brc%201&limit=10&cursor=cur_1"));
}

#[test]
fn redirect_policy_strips_headers_and_blocks_downgrade() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let transport = MockTransport {
        seen: seen.clone(),
        responder: Arc::new(|req| {
            if req.url == "https://api.thoon.dev/u/acme/app/ch/stable/generic.json?platform=linux&arch=x86_64&currentVersion=1.0.0" {
                HttpResponse {
                    status: 302,
                    headers: vec![("Location".into(), "https://cdn.example.com/feed.json".into())],
                    body: vec![],
                }
            } else {
                HttpResponse {
                    status: 204,
                    headers: vec![],
                    body: vec![],
                }
            }
        }),
    };

    let client = ThoonClient::new(
        ClientOptions::new("acme", "app", "1.0.0")
            .platform("linux")
            .arch("x86_64")
            .device_id("dev-1")
            .license_key("lic-1"),
        transport,
    )
    .unwrap();
    assert!(matches!(client.check_update().unwrap(), UpdateCheck::UpToDate { .. }));
    let recorded = seen.lock().unwrap();
    assert_eq!(recorded.len(), 2);
    assert!(!recorded[1].headers.iter().any(|(k, _)| {
        k.eq_ignore_ascii_case("X-License-Key") || k.eq_ignore_ascii_case("X-Device-Id")
    }));

    // HTTPS -> HTTP downgrade must fail
    let downgrade = MockTransport {
        seen: Arc::new(Mutex::new(Vec::new())),
        responder: Arc::new(|_| HttpResponse {
            status: 302,
            headers: vec![("Location".into(), "http://insecure.example.com/feed.json".into())],
            body: vec![],
        }),
    };
    let client2 = ThoonClient::new(ClientOptions::new("acme", "app", "1.0.0"), downgrade).unwrap();
    assert!(matches!(client2.check_update(), Err(ThoonError::RedirectBlocked(_))));
}

#[test]
fn download_preflight_validates_checksum_and_url() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let transport = MockTransport {
        seen: seen.clone(),
        responder: Arc::new(|_| HttpResponse {
            status: 200,
            headers: vec![],
            body: b"abc".to_vec(),
        }),
    };
    let client = ThoonClient::new(ClientOptions::new("acme", "app", "1.0.0"), transport).unwrap();
    let bad_checksum = Asset {
        id: "1".into(),
        platform: "linux".into(),
        arch: "x86_64".into(),
        kind: "full".into(),
        variant: "default".into(),
        component: "main".into(),
        file_name: "a.bin".into(),
        size_bytes: None,
        sha256: "".into(),
        url: "https://api.thoon.dev/r/1".into(),
    };
    assert!(matches!(
        client.download_verified(&bad_checksum),
        Err(ThoonError::MissingChecksum)
    ));
    assert!(seen.lock().unwrap().is_empty(), "must fail before HTTP");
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
        ClientOptions::new("acme corp", "my/app", "1.0.0+build 1")
            .channel("   ")
            .platform("macos")
            .arch("arm64")
            .device_id("dev-1")
            .license_key("lic-secret"),
        transport,
    )
    .unwrap();

    assert_eq!(
        client.urls(None).github_releases,
        "https://api.thoon.dev/u/acme%20corp/my%2Fapp/ch/stable/github-releases.json"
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
            id: "1".into(),
            platform: "darwin".into(),
            arch: "aarch64".into(),
            kind: "full".into(),
            variant: "default".into(),
            component: "main".into(),
            file_name: "app-mac.zip".into(),
            size_bytes: None,
            sha256: "abc".into(),
            url: "https://cdn.example.com/mac.zip".into(),
        },
        Asset {
            id: "2".into(),
            platform: "windows".into(),
            arch: "x86_64".into(),
            kind: "full".into(),
            variant: "default".into(),
            component: "main".into(),
            file_name: "app-win.zip".into(),
            size_bytes: None,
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
