# Browser profiles and request templates

Choose the browser connection settings once, then choose the kind of request
you want to send. This guide shows how to use a built-in profile and switch
between navigation and fetch request templates.

For dependency setup and a complete first program, start with
[Getting started](crate::guide::getting_started).

## Start with a built-in profile

Select the browser and request kind together:

```rust,no_run
use phantom::{Client, profile::catalog::{profile_for, RequestTemplateKind}};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let profile = profile_for("chrome-159-windows", RequestTemplateKind::Navigation)?;
let client = Client::builder(profile).build()?;
# Ok(())
# }
```

The client prepares the selected headers once and uses them for later requests.
Choose navigation, fetch, or upload for your operation. Individual requests can
override the template.

### Two similar names that send different requests

| Call | Connection settings | Browser headers |
| --- | --- | --- |
| `Client::browser("chrome-159-windows")` | Chrome 159 | Yes, those of a page load |
| `Client::builder(chrome::v159_windows())` | Chrome 159 | **None**: no `User-Agent`, no `Accept` |

A server can tell a request with Chrome's TLS and no `User-Agent` from Chrome.
Use the constructors only when you supply the headers yourself, or attach a
template with `with_request_template`.

For selection by name, use [`catalog::profile`](crate::profile::catalog::profile):

```rust
let definition = phantom::profile::catalog::profile("chrome-159-windows")?;
assert_eq!(definition.metadata().build(), Some("159.0.8154.59"));
# Ok::<(), phantom::profile::catalog::CatalogError>(())
```

Short selectors have fixed mappings. The definition's `id()` retains its full
build, platform and revision; full identifiers remain accepted too.

`chrome-155-linux` adapts a pinned external preset for TLS, HTTP/2 and
navigation headers. Its catalog definition lists the available layers.

`chrome-156-linux` provides Chrome 156.0.8078.47 TLS, HTTP/2, HTTP/3, client
hints and request templates from headed Ubuntu 24.04.4 captures on WSL2/WSLg
x86_64. Select it with `chrome::v156_linux()` or the catalog.

`chrome-156-macos` and `chrome-156-macos-intel` provide Chrome 156.0.8078.48
startup settings, client hints and request templates for hosted macOS 26.6.2
arm64 and macOS 15.7.9 x86_64. Their constructors are `chrome::v156_macos()`
and `chrome::v156_macos_intel()`.

## Ask for the newest recipe

[`catalog::latest`](crate::profile::catalog::latest) returns the newest recipe
of a browser on a platform:

```rust,no_run
use phantom::Client;
use phantom::profile::catalog::{Browser, ProfilePlatform, latest};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let definition = latest(Browser::Chrome, ProfilePlatform::Windows)?;
println!("using {}", definition.id());
let client = Client::builder(definition.instantiate_browser()?).build()?;
# Ok(())
# }
```

Upgrading Phantom can change what `latest` returns, and with it the bytes your
client sends. Use an exact selector such as `chrome-159-windows` when the
fingerprint must stay the same. "Newest" is the newest recipe in your version of
Phantom, which can be behind the newest browser release.

## Derive a custom profile

With the `fingerprint-import` feature, use `fingerprint::CustomProfile::from_overrides`
to select a pinned catalog recipe and change individual settings. Pass a request
template kind to select the default for the new profile. Each field uses the same
representation as the `profile` object from `fingerprint::describe_profile`.
For example, `{"http2":{"preface_ping_after":null}}` clears that optional
timer. Omitted fields inherit, including named request contexts. Arrays replace
the corresponding list in the supplied order.

Use `base()` to retrieve the exact catalog identifier and `overrides()` to
inspect the supplied changes. `into_profile()` returns the settings for
`Client::builder`. `export_json()` returns a standalone document that
`fingerprint::import_profile_json` can read without a catalog lookup.

## Match the browser, version, and platform

The [browser modules](crate::profile::browser) group constructors by browser.
Keep the profile and template from the same browser, version, and platform.
Changing only `User-Agent` does not change TLS, HTTP settings, or client hints.

A profile's platform names the configuration it represents. Check the
constructor's API documentation for the included layers and any limitations:

- [Chrome on Windows](crate::profile::browser::chrome::v159_windows)
- [Chrome on macOS](crate::profile::browser::chrome::v159_macos)
- [Chrome on Android](crate::profile::browser::chrome::v154_android)
- [Firefox on Windows](crate::profile::browser::firefox::v162_windows)
- [OkHttp on Android](crate::profile::browser::okhttp::v5_android)

`okhttp-5-android` imitates the OkHttp library, not a browser. Its TLS is the
Android platform's, and it was observed on Android 15 and 17 emulators. It has
TLS, HTTP/2 and a plain GET template, and no HTTP/3.

These profiles do not all cover the same layers. For example, the Chrome Android
profile leaves HTTP/1.1 connection policy and proxy CONNECT templates at generic
defaults. Its constructor documents those omissions.

Built-in profiles leave TCP source-port selection to Windows. Chromium's
randomization option can stall connections under churn. You can explicitly
enable it through [`TcpSettings::port_randomization`](crate::profile::TcpSettings::port_randomization).

Built-in recipes continue when the OS rejects connection socket tuning.
Set [`option_policy`](crate::profile::TcpSettings::option_policy) to
[`Required`](crate::profile::SocketOptionPolicy::Required) when those options
are a requirement. Source/interface binding and DNS port randomness stay required.

With Alt-Svc enabled, Firefox recipes validate advertised HTTP/3 alternatives
in the background. Validation opens a connection without sending a request.
Later requests select the alternative after validation succeeds.

Firefox recipes share eligible HTTP/3 connections across HTTPS origins. They
retry replayable requests after a first-attempt 421 response. Exact HTTP/3
requests keep their selected protocol and endpoint. See
[`Http3MisdirectedRequest`](crate::profile::Http3MisdirectedRequest) for the policy.

## Tune concurrency

The Chrome Windows recipe allows six HTTP/1.1 connections per origin.
Override this when your workload needs more:

```rust,no_run
use std::num::NonZeroUsize;
use phantom::{Client, profile::browser::chrome};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let client = Client::builder(chrome::v159_windows())
    .max_concurrent_http1_requests_per_origin(NonZeroUsize::new(32).ok_or("zero limit")?)
    .build()?;
# Ok(())
# }
```

This changes concurrency without changing TLS settings or request headers.
HTTP/2 and HTTP/3 multiplex requests. Their request and connection limits have
separate controls on [`ClientBuilder`](crate::ClientBuilder).

## Choose the request kind

A profile and a request template answer different questions:

| Setting | What it controls |
| --- | --- |
| [ClientProfile](crate::profile::ClientProfile) | Connection settings, client hints, and the default request template |
| [RequestTemplate](crate::profile::RequestTemplate) | Request fields, their placement, and any required caller values |
| [RequestHeader](crate::RequestHeader) | Values you supply for a particular request |

Choose the template that matches your operation with a
[`RequestTemplateKind`](crate::profile::catalog::RequestTemplateKind):

| Operation | Kind |
| --- | --- |
| Address-bar navigation | `Navigation` |
| Same-origin fetch GET | `Fetch` |
| Same-origin fetch GET with `cache: "no-store"` | `FetchNoStore` |
| Same-origin fetch POST upload | `FetchUpload` |

Pass the kind to `profile_for`, or to
[`request_template`](crate::profile::catalog::ProfileDefinition::request_template)
on a recipe. A recipe returns an error for a kind it does not offer.

Templates supply request fields. Choose one for the request context documented
in its API reference.

The Chrome 156 desktop recipes also offer `FetchNoStore`, `Script`,
`Stylesheet`, `Image` and `Font`
through [`RequestTemplateKind`](crate::profile::catalog::RequestTemplateKind).
Chrome 156 Windows also offers `Fetch` and `FetchUpload` over HTTP/1.1 and HTTP/2.
Resource templates require a caller-supplied `Referer`. Fonts also
require `Origin`, with the stylesheet URL as `Referer`.

The Chrome 157, 158 and 159 recipes offer `Navigation` only, so the examples
below that need a fetch template use Chrome 156.

## Override the template for one request

Keep navigation as the client default and choose fetch for an individual
request. Both use the same connections, cookies and TLS state:

```rust,no_run
use phantom::{Client, RequestHeader};
use phantom::profile::catalog::{profile_for, RequestTemplateKind};

# async fn run() -> Result<(), Box<dyn std::error::Error>> {
let profile = profile_for("chrome-156-windows", RequestTemplateKind::Navigation)?;
let client = Client::builder(profile).build()?;

let response = client
    .get("https://example.com/data.json")?
    .context(RequestTemplateKind::Fetch)?
    .header(RequestHeader::new("referer", "https://example.com/"))
    .send()
    .await?;
println!("{}", response.status());
let _body = response.into_body().collect_with_limit(1 << 20).await?;
# Ok(())
# }
```

Contexts are prepared on first use and shared by later requests. Each request's
choice is independent. For custom fields, prepare a
[PreparedRequestTemplate](crate::PreparedRequestTemplate) and pass it to
[template](crate::RequestBuilder::template). Version-2 JSON exports preserve
available contexts, so imported profiles support the same per-request selection.

Some templates support fewer protocols than the composed profile. A template
without HTTP/3 fields cannot be used for an exact HTTP/3 request. Missing required
caller values also produce a request error. See
[RequestBuilder::template](crate::RequestBuilder::template) for the checks.

## Change only what your request needs

Supply ordinary header values with [header](crate::RequestBuilder::header).
When a caller header matches a template entry, it keeps the template's position
and spelling but uses your value. Other caller headers follow the template,
except `Cookie`: caller cookies follow the profile's per-protocol
[CookiePlacement](crate::profile::CookiePlacement), as jar cookies do.
Use this for values such as `Accept-Language` rather than rebuilding the entire
template. Keep identity headers consistent with the selected profile; Phantom
does not compare `User-Agent` and client-hint values for consistency.

To send one request without the client's default template, use
[without_template](crate::RequestBuilder::without_template). Automatic client
hints still follow the profile's settings.

For changes to connection behavior, start with a built-in profile and replace
only the relevant settings through methods such as
[with_http2](crate::profile::ClientProfile::with_http2). Use
[ClientProfile::new](crate::profile::ClientProfile::new) when you deliberately
want to assemble the configuration yourself.

## Import custom settings

Enable `fingerprint-import` to use [`fingerprint`](crate::fingerprint).
[`describe_profile`](crate::fingerprint::describe_profile) returns editable JSON;
[`export_profile_json`](crate::fingerprint::export_profile_json) returns its bytes.
Edit them and call [`import_profile_json`](crate::fingerprint::import_profile_json)
to restore supported settings and ordering. A
[`ProfileRegistry`](crate::fingerprint::ProfileRegistry) assigns your own names.
Exports include literal header values, so keep documents containing credentials
private. For partial observations, supply a complete base for missing settings:

| Input | Import function |
| --- | --- |
| Raw JA3 string | `import_ja3_profile` |
| Raw JA4_r or JA4_ro | `import_ja4_profile`, with an explicit ordering format |
| TCP ClientHello handshake bytes | `import_client_hello_profile` |
| QUIC transport-parameter payload | `import_quic_transport_profile` |
| Akamai HTTP/2 string | `import_akamai_profile` |

Inspect `ImportedProfile::observed_fields` and `supplemented_fields` before
using the result. JA3 and JA4 hashes cannot recover settings. Sorted JA4 needs
the base's cipher and extension order. ClientHello input excludes TLS record
headers; QUIC input excludes the extension header. Unsupported fields produce
an error with a field path.

TLS imports check their supported fields against a fresh ClientHello generated
in memory. Resumption, destination type and protocol-specific ALPN can change
later handshakes. Imports create custom settings without a browser identity.

Resolve a declaration containing `base`, optional `context`, and `overrides`
with [`CustomProfile::from_declaration`](crate::fingerprint::CustomProfile::from_declaration).
Pass the settings and exact base ID to
[`inspect_profile`](crate::fingerprint::inspect_profile) to see required caller
headers by context and protocol.
[`ProfileDefinition::instantiate_browser`](crate::profile::catalog::ProfileDefinition::instantiate_browser)
attaches a compiled recipe's declared default context.

## Load an offline bundle

[`ProfileBundle`](crate::fingerprint::ProfileBundle) validates a versioned JSON
bundle before exposing its exact-name registry. Enable `fingerprint-import`,
then load bytes from your own storage:

```rust,no_run
use phantom::{Client, fingerprint::ProfileBundle};
# fn example(bytes: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
let bundle = ProfileBundle::from_json(bytes)?;
let settings = bundle.profiles().get("custom/chrome").ok_or("profile absent")?;
let client = Client::builder(settings.clone()).build()?;
# drop(client);
# Ok(())
# }
```

Pin `bundle.sha256()` to identify its exact bytes, including whitespace.
Revision labels and publisher references are unauthenticated metadata.
Entries retain their default template and any exported request contexts.
Loading a different bundle never changes an existing client. The CLI can install
bundle files and select older digests for offline rollback.

Read [Making requests and handling responses](crate::guide::requests_and_responses)
for bodies, decoding, and errors, or [Using proxies](crate::guide::proxies) for
proxy routes. WebSocket openings and proxy CONNECT requests use their own
templates, separate from the default for ordinary requests.
