# Phantom

A Rust HTTP client with browser connection settings and ordered request headers.

Choose a Chrome, Firefox, Edge, Brave, or Opera profile, then send requests over
HTTP/1.1, HTTP/2, or HTTP/3. Phantom gives you control over the TLS handshake,
protocol settings, and header order without running a browser. It does not
execute JavaScript or render pages.

## Try it

Use Rust 1.88 or newer. The native TLS build needs Git, CMake, Clang, and a C++
toolchain. Windows also needs NASM and the Visual C++ build tools. See
[Getting started](https://docs.rs/phantom-http/latest/phantom/guide/getting_started/index.html)
for setup details.

```toml
[dependencies]
phantom = { package = "phantom-http", version = "0.7" }
tokio = { version = "1", features = ["macros", "rt", "net", "time"] }
```

```rust,no_run
use phantom::{profile::catalog::{profile_for, RequestTemplateKind}, Client};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let profile = profile_for("chrome-156-windows", RequestTemplateKind::Navigation)?;
    let client = Client::builder(profile).build()?;
    let response = client.get("https://example.com/")?.send().await?;
    let response = phantom::response_bytes(response, 1 << 20).await?;
    println!("{} ({} bytes)", response.status(), response.body().len());
    Ok(())
}
```

TLS negotiates HTTP/1.1 or HTTP/2. The profile sets Chrome's connection
settings and page-load headers once for the client. Choose another
[request template](https://docs.rs/phantom-http/latest/phantom/guide/browser_profiles/index.html)
for fetches or uploads. Reuse the client across requests to reuse connections
and session state.

### Browser defaults in this checkout

With a Git or path dependency on this revision, use
`Client::browser("chrome-156-windows")?.build()?` for the recipe's default
request template. To edit TCP TLS settings while keeping the other layers
and named contexts, start with an owned profile.

```rust,no_run
use phantom::{Client, profile::{ClientProfile, SessionTicketOrder}};

fn custom_client() -> Result<Client, Box<dyn std::error::Error>> {
    let mut profile = ClientProfile::browser("chrome-154-windows")?;
    profile.tls_mut().session_ticket_order = SessionTicketOrder::OldestFirst;
    Ok(Client::builder(profile).build()?)
}
```

## Learn more

- [Getting started](https://docs.rs/phantom-http/latest/phantom/guide/getting_started/index.html)
- [Browser profiles and request templates](https://docs.rs/phantom-http/latest/phantom/guide/browser_profiles/index.html)
- [Requests and responses](https://docs.rs/phantom-http/latest/phantom/guide/requests_and_responses/index.html)
- [Proxies](https://docs.rs/phantom-http/latest/phantom/guide/proxies/index.html)
- [Command-line requests and profile tools](crates/phantom-cli/README.md)
- [API reference](https://docs.rs/phantom-http/latest/phantom/) and
  [runnable examples](crates/phantom/examples/README.md)
- Bindings: [Go](bindings/go/README.md),
  [Node.js and TypeScript](bindings/node/README.md),
  [Python](bindings/python/README.md)

Phantom is pre-1.0. Commit your lockfile and read the [changelog](CHANGELOG.md)
when upgrading. For a Git or path dependency, build the docs from that checkout:
`cargo doc -p phantom-http --features full --no-deps --open`.

## Contributing and security

Read [CONTRIBUTING.md](CONTRIBUTING.md) to work on Phantom, or
[llms.txt](llms.txt) to use it from a coding agent. Report suspected
vulnerabilities through [SECURITY.md](SECURITY.md).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or
  <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or
  <https://opensource.org/licenses/MIT>)

at your option.

Vendored dependencies under [`vendor/`](vendor/) keep their upstream licenses
and license files.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in Phantom by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
