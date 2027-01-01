# Thoon SDK for Rust

Update checks, verified downloads, changelogs, and Crash Guard reports for Rust desktop apps, CLIs, and embedded systems published with [Thoon](https://thoon.dev). Zero external runtime dependencies.

> [!WARNING]
> Experimental, before v1. The API can still change. The crates are not on crates.io yet.

| Crate | For |
| --- | --- |
| [`thoon-sdk`](core) | Client, recursive-descent JSON parser, streaming SHA-256, safe redirect loop, and `HttpTransport` trait |
| [`thoon-tauri`](tauri) | Tauri v2: percent-encoded updater endpoints, headers, and guarded panic hook |
| [`thoon-desktop`](desktop) | Slint, Iced, egui, Dioxus, GPUI, and command-line lifecycle helpers |

```toml
[dependencies]
thoon-sdk = { git = "https://github.com/thoon-dev/thoon-rs" }
```

Bring your own HTTP client (`reqwest`, `ureq`, `hyper`, etc.) by implementing `HttpTransport`. Disable automatic redirects in your transport so `ThoonClient` enforces scheme checks, HTTPS-to-HTTP downgrade blocking, and cross-origin header stripping across up to 5 hops.

```rust
use thoon_sdk::{ChangelogOptions, ClientOptions, HttpTransport, ThoonClient, ThoonError, UpdateCheck};

fn check(transport: impl HttpTransport) -> Result<(), ThoonError> {
    let client = ThoonClient::new(
        ClientOptions::new("acme", "desktop", "1.2.0").channel("stable"),
        transport,
    )?;

    if let UpdateCheck::Available { release, asset: Some(asset), .. } = client.check_update()? {
        client.download_verified_to_file(&asset, "/tmp/app-update.bin")?;
        println!("downloaded {}", release.version);
    }

    let _page = client.changelog(&ChangelogOptions {
        limit: Some(10),
        ..Default::default()
    })?;
    client.report_start()
}
```

## Features

- `ClientOptions::new(org, project, current_version)` fluent builder with trimming, validation, and platform/arch alias normalization.
- `ETag` / `If-None-Match` / `304 Not Modified` (`UpdateCheck::NotModified`), `X-Thoon-Offered`, and structured `426` (`UpdateCheck::ManualUpdateRequired`).
- Pre-flight `sha256` validation (strips `sha256:` prefix, requires 64 hex chars) and trusted URL checks (`https://` without userinfo, or loopback `http://localhost` / `127.0.0.1` / `[::1]`).
- Streaming `Sha256` hasher (no full-payload copy), `download_verified_to<W: Write>`, and atomic `download_verified_to_file`.
- `changelog(ChangelogOptions { since, limit, cursor, if_none_match }) -> Result<ChangelogPage, ThoonError>`.
- `report_start_with(ReportStartOptions { campaign, rollback_from_version, reboot_reason })` and `zero_telemetry` auto-disable.
- Guarded `install_panic_hook` (prevents duplicate hook chaining).

## Test

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
```

## Other languages

[TypeScript](https://github.com/thoon-dev/thoon-ts) · [Go](https://github.com/thoon-dev/thoon-go) · [Swift](https://github.com/thoon-dev/thoon-swift) · [Python](https://github.com/thoon-dev/thoon-python) · [.NET](https://github.com/thoon-dev/thoon-dotnet) · [Dart and Flutter](https://github.com/thoon-dev/thoon-dart) · [Java and Kotlin](https://github.com/thoon-dev/thoon-java) · [C++](https://github.com/thoon-dev/thoon-cpp)

[Thoon](https://thoon.dev) · [Docs](https://docs.thoon.dev) · [CLI and GitHub Actions](https://github.com/thoon-dev/thoon) · [Examples](https://github.com/thoon-dev/examples)

## License

[MIT](LICENSE)
