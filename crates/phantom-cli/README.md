# Phantom CLI

Send requests with an explicit browser profile and protocol. Stream files without
collecting the request or response body in memory.

```console
phantom profiles list
phantom request https://example.com/ --profile chrome-159-windows --protocol negotiated --context navigation
phantom request https://example.com/upload --profile chrome-159-windows --protocol h2 --method PUT --upload input.bin --output response.bin --timeout-ms 30000
```

Build from this repository with `cargo build -p phantom-cli --release --locked`.
The executable is `target/release/phantom` (`phantom.exe` on Windows). Building
requires Phantom's [native build tools](../phantom/src/docs/getting-started.md#install-the-build-tools).

The [CLI artifact workflow](../../scripts/release/README.md#cli-archives) also
prepares checked ZIP/tar archives for Windows x64, Linux x64 and arm64 (GNU
libc or musl), and macOS x64 and arm64.
Download a successful workflow artifact, check `SHA256SUMS`, then extract its
platform archive and put `phantom` on your path. Keep the included notices.
Check the archive's receipt for its runtime and native dependencies.

Windows archives require Microsoft's
[x64 Visual C++ v14 runtime](https://aka.ms/vc14/vc_redist.x64.exe), at least as
recent as the archive's MSVC build tools. The runtime DLLs are not bundled.

## Requests

Choose `--browser SELECTOR`, `--profile NAME`, `--custom-profile FILE`,
`--profile-file FILE`, or a pinned bundle entry. Built-in
selectors name a fixed recipe. Full identifiers also work; no latest-version or
platform substitution occurs. Choose
`--protocol h1`, `h2`, `h3`, or `negotiated`. Negotiation uses the library's
HTTP/2 and HTTP/1.1 policy. The CLI does not enable HTTP/3 fallback or retries.

Catalog requests have no request template unless you select `--context`.
Profile files and bundle entries keep their configured default template.
Use `--context` to select another named context they contain.
Missing templates and unsupported protocol/route combinations return errors.

Use `--method METHOD` to replace GET. Repeat `--header 'Name: value'` to preserve
field order, spelling and duplicates subject to the chosen protocol's rules.
The selected template still controls generated fields and their placement.

The default route is direct. `--proxy URI` accepts `http`, `https`, `socks4`,
`socks4a`, `socks5` and `socks5h` proxy URIs. Proxy environment variables are not
read. An `http`, `https`, `socks5` or `socks5h` URI may carry a
percent-encoded `user:password@`; other users of the machine can see it in the
process list. SOCKS4 user IDs, proxy authentication flags and CONNECT-UDP
configuration are not supported by the CLI.

`--upload FILE` streams the opened file in 8 KiB chunks. It does not change the
method. Uploads are one-shot: a policy requiring a body resend returns the
library's replay error.

The response body goes to stdout, or to `--output FILE`. File outputs refuse
existing paths. A failed or interrupted download can leave a partial file.
The CLI writes received content bytes without automatic content decoding.
Response trailers are consumed but not printed. Use a pipe for binary stdout.

Up to ten redirects are followed, and credentials are dropped from
cross-origin hops. A redirect from `https://` to `http://` is written, not
followed. Pass `--no-redirect` to write every redirect response. An
`--upload` body cannot be sent twice, so a redirect that resends it fails.

The body is decoded when the request's `Accept-Encoding`, from a browser
context or your own `--header`, advertises the response's coding. Pass
`--no-decode` to write the bytes as received.

`--timeout-ms N` bounds send and download, including waits writing output.
`--attempts N` caps origin HTTP attempt admissions, including the initial request
and internal resends. Zero rejects the initial attempt. An admitted attempt can
fail before sending bytes. DNS, TCP/TLS setup and proxy negotiation are separate.

Control-C drops the pending request or body and starts bounded client shutdown.
Output or diagnostics failures also return an error. Exit codes are 0 for success,
1 for operation/I/O failure, 2 for argument errors and 130 for Control-C.
HTTP error responses succeed unless you pass `--fail`, which exits 22 for 4xx/5xx
after downloading the response body.

Use `--browser SELECTOR` to attach the recipe's declared default context.
`--context raw` omits that template for the request.

## Profiles

Chrome 156 desktop profiles accept `--context fetch-no-store` for same-origin
GETs with `cache: "no-store"`. They also offer `script`, `stylesheet`, `image`
and `font`. Supply `Referer` with `--header` for resources; fonts also need
`Origin` and use the stylesheet URL as `Referer`.

```console
phantom profiles describe chrome-159-windows
phantom profiles export chrome-159-windows --output profile.json
phantom profiles import edited.json --output checked.json
phantom request https://example.com/ --profile-file checked.json --protocol h2
```

`list` prints short selectors. `describe` includes the selector, full identifier,
browser build, platform release and recipe revision.

`phantom profiles inspect chrome-159-windows` prints the exact recipe ID.
Its `contexts` object lists each context's available protocols and the ordered
names of caller headers it requires.

Save this sparse declaration as `sparse.json` to inherit the pinned recipe,
attach its navigation template, and change one TLS setting.

```json
{"base":"chrome-159-windows","context":"navigation","overrides":{"tls":{"close_notify":false}}}
```

```console
phantom profiles inspect --custom-profile sparse.json
phantom request https://example.com/ --custom-profile sparse.json --protocol h2
```

Each declaration's `base` can be a fixed selector or an exact ID. Omitted
override fields inherit. Arrays replace whole lists in supplied order, and
`null` clears optional settings. Omit `context` for a raw default. A custom
profile's resolved ID identifies its base recipe.

Export produces editable `phantom.custom-profile` JSON. Import validates the
complete document and exports its supported settings with ordering preserved.
Input is limited to 16 MiB. Import writes normalized JSON; it does not install
a registry entry. Profile documents include literal header values, so inspect
them before sharing.

## Offline bundles

A bundle groups complete custom-profile documents with exact names. Inspect
publisher references before installing a file into your own existing directory:

```console
phantom profiles bundle inspect browsers.json
phantom profiles bundle install browsers.json --store ./profiles
phantom request https://example.com/ --bundle <sha256> --bundle-profile custom/chrome --bundle-store ./profiles --protocol h2
```

Install prints the bundle's lowercase SHA-256. Pin requests to that digest and
an exact profile name. Installing another revision keeps older files; select an
older digest to roll back. Requests read the selected local file. Version-2
profile documents retain named contexts alongside their default template; select
one with `--context navigation`, `fetch`, or another available context. Version-1
profiles retain only their default template.

The JSON envelope uses `format: "phantom.profile-bundle"`, `version: 1`, an `id`,
a positive integer `revision`, and `profiles`. Each profile has `name`, `document`
(the complete exported custom-profile object), and `provenance`. References are
objects with `source` and `revision` strings; an empty provenance list is allowed.
The digest identifies file contents; publisher references are unauthenticated
labels. Inspect bundles for literal header secrets before sharing them.

Installation validates all entries within the 16 MiB and 64-entry limits, then
creates a new file. Reinstalling identical bytes succeeds; conflicting or
incomplete files stay untouched. Write errors trigger partial-file removal and
report cleanup failures.

Interrupted writes can leave incomplete files visible to readers. Requests
verify the digest before use. Remove incomplete files before retrying and
protect the store from untrusted writers.

## Diagnostics

Add `--diagnostics report.json` to retain a bounded measured timeline after the
operation. This file is separate from stdout and must not already exist.
The JSON records at most 256 events, counts omitted events, and separates the
response head from response-body completion or abandonment.

Missing times and connection facts are `null` or explicit unavailable states.
Overlapping phases are not additive. Events retain redirect hops, admitted
attempt numbers, connection reuse and observed TLS resumption. Endpoints can
identify a proxy. Available certificate chains are leaf-first DER hexadecimal;
they are not a reconstructed trust chain. URLs, request headers and proxy
credentials are absent from the report.

## Next

Run `phantom --help` or read the [library guides](../phantom/src/docs/overview.md).
