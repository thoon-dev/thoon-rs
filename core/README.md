# thoon-sdk

Zero-dependency [Thoon](https://thoon.dev) client for Rust desktop apps, CLIs, and embedded systems. Plug in any HTTP client (`reqwest`, `ureq`, `hyper`, or Tauri's) through `HttpTransport`. Works for Tauri, Slint, Iced, egui, Dioxus, GPUI, and command-line apps.

Includes a recursive-descent RFC 8259 JSON parser (`thoon_sdk::json`), streaming SHA-256 (`thoon_sdk::sha256::Sha256`), `ETag`/`304`, structured `426`, typed `changelog` pagination, safe 5-hop redirect enforcement, and atomic `download_verified_to_file`.

See the [workspace README](../README.md) for usage examples.

```bash
cargo test --locked -p thoon-sdk
```
