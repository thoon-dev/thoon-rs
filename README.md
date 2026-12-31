# Thoon SDK for Rust

Update checks, verified downloads and Crash Guard reports for Rust apps that are published with [Thoon](https://thoon-docs.thoon.workers.dev). The crates have no dependencies outside this repository.

> [!WARNING]
> Experimental, before v1. The API can still change. The crates are not on crates.io yet.

| Crate | For |
| --- | --- |
| [`thoon-sdk`](core) | The client, SHA-256 checks and the `HttpTransport` trait |
| [`thoon-tauri`](tauri) | Tauri v2: updater address, headers and panic hook |
| [`thoon-desktop`](desktop) | Slint, Iced, egui, Dioxus, GPUI and command-line apps |

```toml
[dependencies]
thoon-sdk = { git = "https://github.com/thoon-dev/thoon-rs" }
```

Bring your own HTTP client, such as `reqwest`, `ureq` or `hyper`, by implementing `HttpTransport`:

```rust
use thoon_sdk::{ClientOptions, HttpTransport, ThoonClient, ThoonError, UpdateCheck};

fn check(transport: impl HttpTransport) -> Result<(), ThoonError> {
    let client = ThoonClient::new(
        ClientOptions {
            org: "acme".into(),
            project: "desktop".into(),
            channel: "stable".into(),
            current_version: "1.2.0".into(),
            platform: None,
            arch: None,
            device_id: None,
            license_key: None,
            base_url: Some("https://thoon-api.thoon.workers.dev".into()),
            feed_base_url: None,
        },
        transport,
    )?;

    if let UpdateCheck::Available { release, asset: Some(asset), .. } = client.check_update()? {
        // Fails if the SHA-256 differs
        let bytes = client.download_verified(&asset)?;
        println!("{}: {} bytes", release.version, bytes.len());
    }
    client.report_start()
}
```

`base_url` defaults to `https://api.thoon.dev`, which is not live yet. Until it is, set it to `https://thoon-api.thoon.workers.dev`.

## Test

```bash
cargo test --locked
```

## Other languages

[TypeScript](https://github.com/thoon-dev/thoon-ts) · [Go](https://github.com/thoon-dev/thoon-go) · [Swift](https://github.com/thoon-dev/thoon-swift) · [Python](https://github.com/thoon-dev/thoon-python) · [.NET](https://github.com/thoon-dev/thoon-dotnet) · [Dart and Flutter](https://github.com/thoon-dev/thoon-dart) · [Java and Kotlin](https://github.com/thoon-dev/thoon-java) · [C++](https://github.com/thoon-dev/thoon-cpp)

[Docs](https://thoon-docs.thoon.workers.dev) · [CLI and GitHub Actions](https://github.com/thoon-dev/thoon) · [Examples](https://github.com/thoon-dev/examples)

## License

[MIT](LICENSE)
