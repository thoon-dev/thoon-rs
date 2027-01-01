use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use thoon_sdk::{
    is_trusted_url, select_asset, select_asset_for, sha256::sha256_hex, sha256::Sha256, Asset,
    ChangelogOptions, CheckUpdateOptions, ClientOptions, CrashReport, HttpRequest, HttpResponse,
    HttpTransport, ReportStartOptions, ThoonClient, ThoonError, UpdateCheck,
    MAX_CRASH_MESSAGE_BYTES, MAX_CRASH_STACK_BYTES, MAX_JSON_BYTES,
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


#[test]
fn redirect_hops_allow_five_and_reject_six() {
    let make_hops_client = |hops: usize| {
        let count = Arc::new(AtomicUsize::new(0));
        let transport = MockTransport {
            seen: Arc::new(Mutex::new(Vec::new())),
            responder: Arc::new(move |_| {
                let n = count.fetch_add(1, Ordering::SeqCst);
                if n < hops {
                    HttpResponse {
                        status: 302,
                        headers: vec![("Location".into(), format!("https://api.thoon.dev/hop/{n}"))],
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
        ThoonClient::new(ClientOptions::new("acme", "app", "1.0.0"), transport).unwrap()
    };

    assert!(matches!(
        make_hops_client(5).check_update(),
        Ok(UpdateCheck::UpToDate { .. })
    ));
    assert!(matches!(
        make_hops_client(6).check_update(),
        Err(ThoonError::TooManyRedirects)
    ));
}

#[test]
fn resolves_relative_redirect_locations() {
    let cases = [
        (
            "/a/b.json",
            "https://api.thoon.dev/a/b.json",
        ),
        (
            "next.json",
            "https://api.thoon.dev/u/acme/app/ch/stable/next.json",
        ),
        (
            "//cdn.example.com/feed.json",
            "https://cdn.example.com/feed.json",
        ),
        (
            "?v=2&q=1",
            "https://api.thoon.dev/u/acme/app/ch/stable/generic.json?v=2&q=1",
        ),
    ];

    for (location, expected_url) in cases {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let loc = location.to_string();
        let transport = MockTransport {
            seen: seen.clone(),
            responder: Arc::new(move |req| {
                if req.url.contains("currentVersion=1.0.0") {
                    HttpResponse {
                        status: 302,
                        headers: vec![("Location".into(), loc.clone())],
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
                .arch("x86_64"),
            transport,
        )
        .unwrap();
        assert!(matches!(
            client.check_update().unwrap(),
            UpdateCheck::UpToDate { .. }
        ));
        let recorded = seen.lock().unwrap();
        assert_eq!(recorded.len(), 2, "failed for location={location}");
        assert_eq!(recorded[1].url, expected_url, "failed for location={location}");
    }
}

#[test]
fn blocks_untrusted_redirect_targets_including_http_and_userinfo() {
    for target in [
        "http://evil.example.com/feed.json",
        "https://user:pass@api.thoon.dev/feed.json",
        "https://user@cdn.example.com/feed.json",
        "file:///etc/passwd",
        "javascript:alert(1)",
    ] {
        let loc = target.to_string();
        let transport = MockTransport {
            seen: Arc::new(Mutex::new(Vec::new())),
            responder: Arc::new(move |_| HttpResponse {
                status: 302,
                headers: vec![("Location".into(), loc.clone())],
                body: vec![],
            }),
        };
        let client = ThoonClient::new(ClientOptions::new("acme", "app", "1.0.0"), transport).unwrap();
        assert!(
            matches!(client.check_update(), Err(ThoonError::RedirectBlocked(_))),
            "expected RedirectBlocked for {target}"
        );
    }

    // Even from http://localhost, redirecting to non-loopback http://evil must be blocked!
    let transport = MockTransport {
        seen: Arc::new(Mutex::new(Vec::new())),
        responder: Arc::new(|_| HttpResponse {
            status: 302,
            headers: vec![("Location".into(), "http://evil.example.com/feed.json".into())],
            body: vec![],
        }),
    };
    let local_client = ThoonClient::new(
        ClientOptions::new("acme", "app", "1.0.0").base_url("http://localhost:8787"),
        transport,
    )
    .unwrap();
    assert!(matches!(
        local_client.check_update(),
        Err(ThoonError::RedirectBlocked(_))
    ));
}

#[test]
fn redirect_method_conversion_301_302_303_vs_307_308() {
    for status in [301u16, 302, 303] {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let transport = MockTransport {
            seen: seen.clone(),
            responder: Arc::new(move |req| {
                if req.url.contains("boot-ok") {
                    HttpResponse {
                        status,
                        headers: vec![("Location".into(), "https://api.thoon.dev/final".into())],
                        body: vec![],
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
        let client = ThoonClient::new(ClientOptions::new("acme", "app", "1.0.0"), transport).unwrap();
        client.report_start().unwrap();
        let recorded = seen.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].method, "POST");
        assert_eq!(recorded[1].method, "GET", "status {status} must convert POST to GET");
        assert!(recorded[1].body.is_none(), "status {status} must drop body");
        assert!(
            !recorded[1]
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("Content-Type")),
            "status {status} must drop Content-Type"
        );
    }

    for status in [307u16, 308] {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let transport = MockTransport {
            seen: seen.clone(),
            responder: Arc::new(move |req| {
                if req.url.contains("boot-ok") {
                    HttpResponse {
                        status,
                        headers: vec![("Location".into(), "https://api.thoon.dev/final".into())],
                        body: vec![],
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
        let client = ThoonClient::new(ClientOptions::new("acme", "app", "1.0.0"), transport).unwrap();
        client.report_start().unwrap();
        let recorded = seen.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].method, "POST");
        assert_eq!(recorded[1].method, "POST", "status {status} must preserve POST");
        assert!(recorded[1].body.is_some(), "status {status} must preserve body");
        assert!(
            recorded[1]
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("Content-Type")),
            "status {status} must preserve Content-Type"
        );
    }
}

#[test]
fn checksum_mismatch_cleans_up_temp_file() {
    let transport = MockTransport {
        seen: Arc::new(Mutex::new(Vec::new())),
        responder: Arc::new(|_| HttpResponse {
            status: 200,
            headers: vec![],
            body: b"corrupted-bytes".to_vec(),
        }),
    };
    let client = ThoonClient::new(ClientOptions::new("acme", "app", "1.0.0"), transport).unwrap();
    let expected = sha256_hex(b"expected-bytes");
    let asset = Asset {
        id: "1".into(),
        platform: "linux".into(),
        arch: "x86_64".into(),
        kind: "full".into(),
        variant: "default".into(),
        component: "main".into(),
        file_name: "app.bin".into(),
        size_bytes: None,
        sha256: expected.clone(),
        url: "https://api.thoon.dev/r/1".into(),
    };

    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("thoon-rust-tmp-cleanup-{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    let dest = dir.join("app.bin");

    let err = client.download_verified_to_file(&asset, &dest).unwrap_err();
    assert!(matches!(
        err,
        ThoonError::ChecksumMismatch { expected: ref e, .. } if e == &expected
    ));
    assert!(!dest.exists());
    let leftover: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(".thoon-tmp-"))
        .collect();
    assert!(leftover.is_empty(), "temp file was not cleaned up: {leftover:?}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn zero_telemetry_auto_disable_is_symmetric_for_204_and_202() {
    let cases = [
        (204u16, Vec::<u8>::new()),
        (202u16, br#"{"accepted":false,"reason":"zero_telemetry"}"#.to_vec()),
    ];

    for (status, body) in &cases {
        // Trigger via report_start, verify both report_start and report_crash become no-ops
        let seen = Arc::new(Mutex::new(Vec::new()));
        let b = body.clone();
        let st = *status;
        let client = ThoonClient::new(
            ClientOptions::new("acme", "app", "1.0.0"),
            MockTransport {
                seen: seen.clone(),
                responder: Arc::new(move |_| HttpResponse {
                    status: st,
                    headers: vec![],
                    body: b.clone(),
                }),
            },
        )
        .unwrap();
        client.report_start().unwrap();
        client.report_start().unwrap();
        client.report_crash(&CrashReport::new("panic", "boom")).unwrap();
        assert_eq!(seen.lock().unwrap().len(), 1, "start->crash symmetry failed for status={st}");

        // Trigger via report_crash, verify both report_crash and report_start become no-ops
        let seen2 = Arc::new(Mutex::new(Vec::new()));
        let b2 = body.clone();
        let client2 = ThoonClient::new(
            ClientOptions::new("acme", "app", "1.0.0"),
            MockTransport {
                seen: seen2.clone(),
                responder: Arc::new(move |_| HttpResponse {
                    status: st,
                    headers: vec![],
                    body: b2.clone(),
                }),
            },
        )
        .unwrap();
        client2.report_crash(&CrashReport::new("panic", "boom")).unwrap();
        client2.report_crash(&CrashReport::new("panic", "boom2")).unwrap();
        client2.report_start().unwrap();
        assert_eq!(seen2.lock().unwrap().len(), 1, "crash->start symmetry failed for status={st}");
    }
}

#[test]
fn rejects_json_payload_larger_than_one_mib() {
    let oversized = vec![b' '; MAX_JSON_BYTES + 1];
    let transport = MockTransport {
        seen: Arc::new(Mutex::new(Vec::new())),
        responder: Arc::new(move |_| HttpResponse {
            status: 200,
            headers: vec![],
            body: oversized.clone(),
        }),
    };
    let client = ThoonClient::new(ClientOptions::new("acme", "app", "1.0.0"), transport).unwrap();
    let err = client.check_update().unwrap_err();
    assert_eq!(
        err,
        ThoonError::PayloadTooLarge {
            max_bytes: MAX_JSON_BYTES,
            actual_bytes: MAX_JSON_BYTES + 1,
        }
    );
}

#[test]
fn parses_429_retry_after_delta_seconds_and_http_date() {
    // Delta-seconds
    let t_delta = MockTransport {
        seen: Arc::new(Mutex::new(Vec::new())),
        responder: Arc::new(|_| HttpResponse {
            status: 429,
            headers: vec![("Retry-After".into(), "120".into())],
            body: b"rate limited".to_vec(),
        }),
    };
    let client_delta = ThoonClient::new(ClientOptions::new("acme", "app", "1.0.0"), t_delta).unwrap();
    match client_delta.check_update().unwrap_err() {
        ThoonError::HttpStatus {
            status,
            body,
            retry_after_secs,
        } => {
            assert_eq!(status, 429);
            assert_eq!(body, "rate limited");
            assert_eq!(retry_after_secs, Some(120));
        }
        other => panic!("expected HttpStatus, got {other:?}"),
    }

    // RFC 9110 IMF-fixdate in the future (year 2099)
    let t_date = MockTransport {
        seen: Arc::new(Mutex::new(Vec::new())),
        responder: Arc::new(|_| HttpResponse {
            status: 429,
            headers: vec![("Retry-After".into(), "Wed, 01 Jan 2099 00:00:00 GMT".into())],
            body: b"slow down".to_vec(),
        }),
    };
    let client_date = ThoonClient::new(ClientOptions::new("acme", "app", "1.0.0"), t_date).unwrap();
    match client_date.check_update().unwrap_err() {
        ThoonError::HttpStatus {
            status,
            retry_after_secs,
            ..
        } => {
            assert_eq!(status, 429);
            assert!(
                retry_after_secs.is_some_and(|s| s > 0),
                "expected positive retry_after_secs, got {retry_after_secs:?}"
            );
        }
        other => panic!("expected HttpStatus, got {other:?}"),
    }

    // Past HTTP-date clamps to 0
    let t_past = MockTransport {
        seen: Arc::new(Mutex::new(Vec::new())),
        responder: Arc::new(|_| HttpResponse {
            status: 429,
            headers: vec![("Retry-After".into(), "Sun, 06 Nov 1994 08:49:37 GMT".into())],
            body: b"old".to_vec(),
        }),
    };
    let client_past = ThoonClient::new(ClientOptions::new("acme", "app", "1.0.0"), t_past).unwrap();
    match client_past.check_update().unwrap_err() {
        ThoonError::HttpStatus {
            status,
            retry_after_secs,
            ..
        } => {
            assert_eq!(status, 429);
            assert_eq!(retry_after_secs, Some(0));
        }
        other => panic!("expected HttpStatus, got {other:?}"),
    }
}

#[test]
fn isolates_changelog_etags_across_pages() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let transport = MockTransport {
        seen: seen.clone(),
        responder: Arc::new(|req| {
            let inm = req
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("If-None-Match"))
                .map(|(_, v)| v.as_str());
            if req.url.contains("cursor=cur_2") {
                if inm == Some("\"page-2\"") {
                    return HttpResponse {
                        status: 304,
                        headers: vec![("ETag".into(), "\"page-2\"".into())],
                        body: vec![],
                    };
                }
                HttpResponse {
                    status: 200,
                    headers: vec![("ETag".into(), " \"page-2\" ".into())],
                    body: br#"{"project":"app","channel":"stable","releases":[{"id":"r2","version":"1.1.0","channel":"stable"}]}"#.to_vec(),
                }
            } else {
                if inm == Some("\"page-1\"") {
                    return HttpResponse {
                        status: 304,
                        headers: vec![("ETag".into(), "\"page-1\"".into())],
                        body: vec![],
                    };
                }
                HttpResponse {
                    status: 200,
                    headers: vec![("ETag".into(), " \"page-1\" ".into())],
                    body: br#"{"project":"app","channel":"stable","releases":[{"id":"r1","version":"1.2.0","channel":"stable"}],"nextCursor":"cur_2"}"#.to_vec(),
                }
            }
        }),
    };
    let client = ThoonClient::new(ClientOptions::new("acme", "app", "1.0.0"), transport).unwrap();

    let p1 = client.changelog(&ChangelogOptions { limit: Some(1), ..Default::default() }).unwrap();
    assert_eq!(p1.etag.as_deref(), Some("\"page-1\""));
    assert!(!p1.not_modified);

    // Page 2 must NOT send page 1's If-None-Match
    let p2 = client
        .changelog(&ChangelogOptions {
            limit: Some(1),
            cursor: Some("cur_2".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(p2.etag.as_deref(), Some("\"page-2\""));
    assert!(!p2.not_modified);

    // Re-fetching page 1 sends page 1's ETag and gets 304
    let p1_again = client.changelog(&ChangelogOptions { limit: Some(1), ..Default::default() }).unwrap();
    assert!(p1_again.not_modified);
    assert_eq!(p1_again.etag.as_deref(), Some("\"page-1\""));

    let recorded = seen.lock().unwrap();
    assert_eq!(recorded.len(), 3);
    assert!(
        !recorded[1]
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("If-None-Match")),
        "page 2 must not inherit page 1 ETag"
    );
    assert!(recorded[2]
        .headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("If-None-Match") && v == "\"page-1\""));
}

#[test]
fn parses_comma_folded_skew_headers() {
    let transport = MockTransport {
        seen: Arc::new(Mutex::new(Vec::new())),
        responder: Arc::new(|_| HttpResponse {
            status: 204,
            headers: vec![
                ("X-Thoon-Min-Version".into(), " 1.2.0 , 1.2.0 ".into()),
                ("X-Thoon-Skew-Status".into(), "behind, behind".into()),
                ("X-Thoon-Offered".into(), " 1, 0".into()),
            ],
            body: vec![],
        }),
    };
    let client = ThoonClient::new(ClientOptions::new("acme", "app", "1.0.0"), transport).unwrap();
    match client.check_update().unwrap() {
        UpdateCheck::UpToDate { skew } => {
            let s = skew.unwrap();
            assert_eq!(s.min_version.as_deref(), Some("1.2.0"));
            assert_eq!(s.status.as_deref(), Some("behind"));
            assert_eq!(s.offered, Some(true));
        }
        other => panic!("expected UpToDate, got {other:?}"),
    }
}

#[test]
fn select_asset_honors_component_and_variant() {
    let assets = vec![
        Asset {
            id: "1".into(),
            platform: "darwin".into(),
            arch: "aarch64".into(),
            kind: "full".into(),
            variant: "default".into(),
            component: "main".into(),
            file_name: "app-default.dmg".into(),
            size_bytes: None,
            sha256: "a".repeat(64),
            url: "https://cdn.example.com/app-default.dmg".into(),
        },
        Asset {
            id: "2".into(),
            platform: "darwin".into(),
            arch: "aarch64".into(),
            kind: "full".into(),
            variant: "minimal".into(),
            component: "main".into(),
            file_name: "app-minimal.dmg".into(),
            size_bytes: None,
            sha256: "b".repeat(64),
            url: "https://cdn.example.com/app-minimal.dmg".into(),
        },
        Asset {
            id: "3".into(),
            platform: "darwin".into(),
            arch: "aarch64".into(),
            kind: "full".into(),
            variant: "portable".into(),
            component: "helper".into(),
            file_name: "helper-portable.tar.gz".into(),
            size_bytes: None,
            sha256: "c".repeat(64),
            url: "https://cdn.example.com/helper-portable.tar.gz".into(),
        },
    ];

    assert_eq!(
        select_asset_for(&assets, "darwin", "aarch64", None, None)
            .unwrap()
            .file_name,
        "app-default.dmg"
    );
    assert_eq!(
        select_asset_for(&assets, "darwin", "aarch64", None, Some("minimal"))
            .unwrap()
            .file_name,
        "app-minimal.dmg"
    );
    assert_eq!(
        select_asset_for(&assets, "darwin", "aarch64", Some("helper"), Some("portable"))
            .unwrap()
            .file_name,
        "helper-portable.tar.gz"
    );
    assert!(select_asset_for(&assets, "darwin", "aarch64", Some("helper"), Some("nonexistent")).is_none());

    // Also verify check_update_with passes opts.component and opts.variant to asset selection
    let feed = r#"{"version":"2.0.0","assets":[{"id":"1","platform":"darwin","arch":"aarch64","kind":"full","variant":"default","component":"main","fileName":"app-default.dmg","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","url":"https://cdn.example.com/default.dmg"},{"id":"2","platform":"darwin","arch":"aarch64","kind":"full","variant":"portable","component":"helper","fileName":"helper-portable.tar.gz","sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","url":"https://cdn.example.com/helper.tar.gz"}]}"#;
    let transport = MockTransport {
        seen: Arc::new(Mutex::new(Vec::new())),
        responder: Arc::new(move |_| HttpResponse {
            status: 200,
            headers: vec![],
            body: feed.as_bytes().to_vec(),
        }),
    };
    let client = ThoonClient::new(
        ClientOptions::new("acme", "app", "1.0.0")
            .platform("darwin")
            .arch("aarch64"),
        transport,
    )
    .unwrap();
    match client
        .check_update_with(&CheckUpdateOptions {
            component: Some("helper".into()),
            variant: Some("portable".into()),
            ..Default::default()
        })
        .unwrap()
    {
        UpdateCheck::Available { asset, .. } => {
            assert_eq!(asset.unwrap().file_name, "helper-portable.tar.gz");
        }
        other => panic!("expected Available, got {other:?}"),
    }
}

#[test]
fn report_crash_scrubs_pii_and_enforces_size_caps() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let transport = MockTransport {
        seen: seen.clone(),
        responder: Arc::new(|_| HttpResponse {
            status: 202,
            headers: vec![],
            body: br#"{"accepted":true}"#.to_vec(),
        }),
    };
    let client = ThoonClient::new(ClientOptions::new("acme", "app", "1.0.0"), transport).unwrap();

    // 1. PII scrubbing across message, stack, and signature (including UTF-8 chars)
    client
        .report_crash(&CrashReport {
            error_type: "panic".into(),
            message: "crash 🚀 at /Users/alice/src/main.rs for alice.smith@example.com with Authorization: Bearer sk_live_secret123".into(),
            signature: Some("rust-panic:/home/bob/project/lib.rs:42".into()),
            stack: Some("at C:\\Users\\Charlie\\Desktop\\app.exe\nby dev@corp.io\nBearer tok_999".into()),
            format: None,
        })
        .unwrap();

    // 2. Size caps on message (<= 2 KiB) and stack (<= 16 KiB)
    let huge_msg = "é".repeat(3000); // 6000 bytes, multi-byte UTF-8
    let huge_stack = "x".repeat(25_000);
    client
        .report_crash(&CrashReport {
            error_type: "panic".into(),
            message: huge_msg,
            signature: None,
            stack: Some(huge_stack),
            format: None,
        })
        .unwrap();

    let recorded = seen.lock().unwrap();
    assert_eq!(recorded.len(), 2);

    let body1 = String::from_utf8(recorded[0].body.clone().unwrap()).unwrap();
    let v1 = thoon_sdk::json::parse(&body1).unwrap();
    let msg1 = v1.get_str("message").unwrap();
    let sig1 = v1.get_str("signature").unwrap();
    let stack1 = v1.get_str("stack").unwrap();

    assert!(!msg1.contains("alice"), "username leaked: {msg1}");
    assert!(!msg1.contains("alice.smith@example.com"), "email leaked: {msg1}");
    assert!(!msg1.contains("sk_live_secret123"), "bearer token leaked: {msg1}");
    assert!(msg1.contains("/Users/[redacted]/src/main.rs"));
    assert!(msg1.contains("[redacted-email]"));
    assert!(msg1.contains("Bearer [redacted]"));

    assert!(!sig1.contains("bob"), "home username leaked in signature: {sig1}");
    assert!(sig1.contains("/home/[redacted]/project/lib.rs:42"));

    assert!(!stack1.contains("Charlie"), "windows username leaked: {stack1}");
    assert!(!stack1.contains("dev@corp.io"), "email leaked in stack: {stack1}");
    assert!(!stack1.contains("tok_999"), "token leaked in stack: {stack1}");
    assert!(stack1.contains("C:\\Users\\[redacted]\\Desktop\\app.exe"));

    let body2 = String::from_utf8(recorded[1].body.clone().unwrap()).unwrap();
    let v2 = thoon_sdk::json::parse(&body2).unwrap();
    let msg2 = v2.get_str("message").unwrap();
    let stack2 = v2.get_str("stack").unwrap();
    assert!(msg2.len() <= MAX_CRASH_MESSAGE_BYTES);
    assert!(msg2.len() >= MAX_CRASH_MESSAGE_BYTES - 4);
    assert_eq!(stack2.len(), MAX_CRASH_STACK_BYTES);
}
