# Browser capture evidence for issue 486

Each complete row has three fresh-profile snapshots. Each records a TCP
ClientHello, HTTP/2 startup, ordered HTTP/1.1, HTTP/2 and HTTP/3 request
fields, a QUIC ClientHello with transport parameters, and HTTP/3 SETTINGS.
Use the raw snapshots as inputs when authoring catalog components.

| Browser | Build | Capture environment | Evidence |
| --- | --- | --- | --- |
| Chrome 157 | 157.0.8103.78 | Windows 11 25H2 10.0.26200.9711 x64, Chrome for Testing, headless | [Complete](chrome/157.0.8103.78/windows-x64/) |
| Chrome 158 | 158.0.8127.89 | Windows 11 25H2 10.0.26200.9711 x64, installed stable Chrome, headless | [Complete](chrome/158.0.8127.89/windows-x64/) |
| Chrome 158 | 158.0.8127.89 | Hosted Windows Server 2025 Datacenter 10.0.26100.34034 x64, Chrome for Testing with testing trials disabled, headed | [Complete](chrome/158.0.8127.89/headed-cft-release-windows-x64/) |
| Chrome 158 | 158.0.8127.89 | Hosted Windows Server 2025 Datacenter 10.0.26100.34034 x64, stable Chrome from Google's update service, headed | [Complete](chrome/158.0.8127.89/headed-stable-windows-x64/) |
| Chrome 157 | 157.0.8103.79 | Hosted Windows Server 2025 Datacenter 10.0.26100.34034 x64, stable Chrome from Google's update service, headed | [Complete](chrome/157.0.8103.79/headed-stable-windows-x64/) |
| Chrome 157 | 157.0.8103.78 | Debian 12 x86_64 in Docker Desktop, Chrome for Testing, headless | [Complete](chrome/157.0.8103.78/linux-x64/) |
| Chrome 157 | 157.0.8103.78 | Hosted Ubuntu 24.04.5 LTS x86_64 on Xvfb, Chrome for Testing, headed | [Complete](chrome/157.0.8103.78/headed-linux-x64/) |
| Chrome 157 | 157.0.8103.78 | Hosted Ubuntu 24.04.5 LTS x86_64 on Xvfb, stable Chrome from Google's apt package pool, headed | [Complete](chrome/157.0.8103.78/headed-stable-linux-x64/) |
| Chrome 158 | 158.0.8127.88 | Debian 12 x86_64 in Docker Desktop, Chrome for Testing, headless | [Complete](chrome/158.0.8127.88/linux-x64/) |
| Chrome 158 | 158.0.8127.88 | Hosted Ubuntu 24.04.5 x86_64, installed stable Chrome under Xvfb, headed | [Complete](chrome/158.0.8127.88/headed-linux-x64/) |
| Chrome 157 | 157.0.8103.78 | Hosted macOS 26.7.2 arm64, Chrome for Testing, headed | [Complete](chrome/157.0.8103.78/macos-arm64/) |
| Chrome 157 | 157.0.8103.79 | macOS 15.5 arm64, stable Chrome from Google's update service, headed | [Complete](chrome/157.0.8103.79/headed-stable-macos-arm64/) |
| Chrome 158 | 158.0.8127.37 | Hosted macOS 26.7.2 arm64, installed Chrome, headed | [Complete](chrome/158.0.8127.37/macos-arm64/) |
| Chrome 159 | 159.0.8154.59 | Hosted Windows Server 2025 Datacenter 10.0.26100.34034 x64, installed Chrome, headed | [Complete](chrome/159.0.8154.59/windows-x64/) |
| Chrome 159 | 159.0.8154.112 | Hosted Ubuntu 24.04.5 LTS x86_64 on Xvfb, stable Chrome installed from Google's package, headed | [Complete](chrome/159.0.8154.112/linux-x64/) |
| Chrome 159 | 159.0.8154.112 | The same, with one follow-up navigation also on HTTP/2 | [Complete](chrome/159.0.8154.112/follow-up-linux-x64/) |
| Brave 157 | 157.1.99.57 | Windows 11 25H2 10.0.26200.9711 x64, Brave 1.99.57 release archive, headless | [Complete](brave/157.1.99.57/windows-x64/) |
| Brave 157 | 157.1.99.57 | Hosted Windows Server 2025 Datacenter 10.0.26100.34034 x64, Brave 1.99.57 release archive, headed | [Complete](brave/157.1.99.57/headed-windows-x64/) |
| Brave 158 | 158.1.100.59 | Windows 11 25H2 10.0.26200.9711 x64, installed Brave 1.100.59, headless | [Complete](brave/158.1.100.59/windows-x64/) |
| Brave 158 | 158.1.100.59 | Hosted Windows Server 2025 Datacenter 10.0.26100.34034 x64, Brave 1.100.59 release archive, headed | [Complete](brave/158.1.100.59/headed-windows-x64/) |
| Edge 157 | 157.0.4341.60 | Hosted Windows Server 2025 Datacenter 10.0.26100.33828 x64, headless | [Complete](edge/157.0.4341.60/windows-x64/) |
| Edge 157 | 157.0.4341.60 | Hosted Windows Server 2025 Datacenter 10.0.26100.34034 x64, headed | [Complete](edge/157.0.4341.60/headed-windows-x64/) |
| Brave 159 | 159.1.101.68 | Hosted Windows Server 2025 Datacenter 10.0.26100.34034 x64, Brave 1.101.68 release archive, headed | [Complete](brave/159.1.101.68/windows-x64/) |
| Edge 159 | 159.0.4402.55 | Hosted Windows Server 2025 Datacenter 10.0.26100.34034 x64, the runner's installed Edge, headed | [Complete](edge/159.0.4402.55/windows-x64/) |
| Edge 159 | 159.0.4402.72 | Hosted Ubuntu 24.04.5 LTS x86_64 on Xvfb, stable Edge installed from Microsoft's apt package, headed | [Complete](edge/159.0.4402.72/linux-x64/) |
| Brave 159 | 159.1.101.68 | Hosted Ubuntu 24.04.5 LTS x86_64 on Xvfb, Brave 1.101.68 installed from Brave's apt package, headed | [Complete](brave/159.1.101.68/linux-x64/) |
| Opera 142 | 142.0.6098.63 | Hosted Windows Server 2025 Datacenter 10.0.26100.34034 x64, extracted signed Opera installer, headed | [Complete](opera/142.0.6098.63/windows-x64/) |
| Edge 159 | 159.0.4402.72 | macOS 15.5 arm64, stable Edge from Microsoft's installer package, unpacked and not installed, headed | [Complete](edge/159.0.4402.72/macos-arm64/) |
| Brave 159 | 159.1.101.68 | macOS 15.5 arm64, Brave 1.101.68 release disk image, headed | [Complete](brave/159.1.101.68/macos-arm64/) |
| Opera 142 | 142.0.6098.63 | macOS 15.5 arm64, Opera's arm64 update archive, headed | [Complete](opera/142.0.6098.63/macos-arm64/) |
| Opera 143 | 143.0.6115.8 | Hosted Ubuntu 24.04.5 LTS x86_64 on Xvfb, stable Opera installed from Opera's apt package, headed | [Complete](opera/143.0.6115.8/linux-x64/) |
| Opera 139 | 139.0.6053.38 | Windows 11 25H2 10.0.26200.9711 x64, extracted signed Opera installer, headless | [Complete](opera/139.0.6053.38/windows-x64/) |
| Opera 139 | 139.0.6053.38 | Hosted Windows Server 2025 Datacenter 10.0.26100.34034 x64, extracted signed Opera installer, headed | [Complete](opera/139.0.6053.38/headed-windows-x64/) |

The headless rows name `HeadlessChrome` in `User-Agent`. The catalog templates
send the headed `Chrome` product instead, and the verifier expects it when a
sample records `launch_mode=headless`. No other captured field differs between
the headless Windows row and the headed macOS row of Chrome 158. The headed
Edge 157 row confirms this for Edge: its three samples match the headless ones
on every startup layer and request field list once the product is replaced.
[Headed Edge 157 capture](https://github.com/bywayhq/phantom/actions/runs/52379896213)

Chrome for Testing names only `Chromium` in `sec-ch-ua`. Installed Chrome also
names `Google Chrome`. The headed Linux row of installed Chrome 158.0.8127.88
matches the release-configuration Chrome for Testing samples on every startup
layer and differs only in those brand lists, so `chrome-158-linux` sends the
installed browser's lists.
[Headed Linux capture](https://github.com/bywayhq/phantom/actions/runs/52388881428)

The three headed Linux samples are also the pinned Linux x64 probe baseline,
`scripts/capture/baselines/chrome-linux-x64.json`. They agree with each other
on every probe layer.

The Chrome 157 rows came from Chrome for Testing, which names only `Chromium`
in `sec-ch-ua`. Their catalog rows name `Google Chrome` as well, in the order
Chromium builds for major version 157: the greasey brand, the product, then
`Chromium`. Chromium derives the order from the major version alone
(`GenerateBrandVersionList` in
`components/embedder_support/user_agent_utils.cc`), and every brand list in
the catalog follows that rule. Verifying a `chrome-157-*` selector against the
Chrome for Testing samples therefore reports the two brand lists as
differences.

Stable Chrome 157 sends the lists the catalog rows hold. These stable builds
were captured headed, without installing them:

| Catalog selector | Stable build | Source | Observed `sec-ch-ua` |
| --- | --- | --- | --- |
| `chrome-157-linux` | [157.0.8103.78](chrome/157.0.8103.78/headed-stable-linux-x64/) | Google's apt package pool | `"Not-A.Brand";v="99", "Google Chrome";v="157", "Chromium";v="157"` |
| `chrome-157-windows` | [157.0.8103.79](chrome/157.0.8103.79/headed-stable-windows-x64/) | Google's update service | `"Not-A.Brand";v="99", "Google Chrome";v="157", "Chromium";v="157"` |
| `chrome-157-macos` | [157.0.8103.79](chrome/157.0.8103.79/headed-stable-macos-arm64/) | Google's update service | `"Not-A.Brand";v="99", "Google Chrome";v="157", "Chromium";v="157"` |

Each `sec-ch-ua-full-version-list` has the same three brands in the same
order, with the build's full version.

The Linux samples are the row's own build. They match the row's
release-configuration Chrome for Testing samples on every startup layer and
in the order of every request field list, and every client hint equals the
catalog's. Only the two brand lists differ from Chrome for Testing.

Google's update service serves 157.0.8103.79 for Windows and macOS and
answers `noupdate` for 157.0.8103.78, so on those two platforms the row's own
patch build is unobserved as stable Chrome. The 157.0.8103.79 samples match
the 157.0.8103.78 Chrome for Testing samples on every startup layer and in
the order of every request field list. Besides the two brand lists, only
`sec-ch-ua-full-version` differs, by the patch build. On macOS
`sec-ch-ua-platform-version` differs too, because it is the capture host's.

The Linux and Windows captures ran in the hosted `pinned-headed` jobs.
[Headed stable capture](https://github.com/bywayhq/phantom/actions/runs/52699303017)
The macOS capture ran on a local Mac, macOS 15.5 on arm64, not a hosted
runner. Its `provenance.json` records the host's macOS version in place of a
runner image, and the bundle's signature and notarization.

The hosted `pinned-headed` job also staged the builds of the headless rows
from their vendors' hosts and captured them headed. The Chrome for Testing 157, Brave 157,
Brave 158 and Opera 139 samples match their headless rows on every startup
layer and request field list once the product is replaced. Each headed
directory has a `provenance.json` with the package URL and SHA-256, the
browser executable's SHA-256 and the runner image.
[Headed pinned capture](https://github.com/bywayhq/phantom/actions/runs/52449661638)

Stable Chrome 158.0.8127.89, the build of the `chrome-158-windows` row, was
also captured headed on the hosted Windows runner, from the package Google's
update service serves. Its three samples match the headless stable row on
every startup layer and request field list once the product is replaced, and
its client hints equal the catalog's.
[Headed stable capture](https://github.com/bywayhq/phantom/actions/runs/52699303017)

An earlier headed row is Chrome for Testing of the same build. It matches the
headless stable row on every startup layer and in the order of every request
field list. Only `sec-ch-ua` and `sec-ch-ua-full-version-list` differ, because
Chrome for Testing names no `Google Chrome` brand.

Headed Chrome for Testing 157 with its testing field trials opened no
connection on the hosted Windows runner in two attempts, so Windows has a
headed set only for the release configuration below. The headless
[Windows row with testing trials](chrome/157.0.8103.78/windows-x64/) has no
headed counterpart.

The report-only macOS jobs compared all three samples against the retained
Chrome 156.0.8078.48 baseline. The runner's ordinary Chrome 158 matched
the transport and request-order layers and changed the build and client
hints. The pinned Chrome for Testing runs for 157.0.8103.78 and
[158.0.8127.88](chrome/158.0.8127.88/macos-arm64/) also changed TLS and
QUIC ClientHello details. Both pinned ZIPs failed a whole-bundle resource
seal check on the first attempt. The reruns verified the exact archive
SHA-256 and ran the unmodified packaged executables.
[Installed Chrome 158 run](https://github.com/bywayhq/phantom/actions/runs/46238525369)
[Pinned Chrome 157 run](https://github.com/bywayhq/phantom/actions/runs/46238649856)
[Pinned Chrome 158 run](https://github.com/bywayhq/phantom/actions/runs/46238649794)

The catalog uses separate capture rows for Chrome for Testing with the
compiled-in testing trials disabled. Chromium documents this switch for
matching the release configuration. The original testing-trial captures are
retained above. [Chromium field trial testing configuration](https://chromium.googlesource.com/chromium/src/+/main/testing/variations/README.md)

| Catalog selector | Release configuration evidence |
| --- | --- |
| `chrome-157-windows` | [Windows captures](chrome/157.0.8103.78/release-windows-x64/), [headed](chrome/157.0.8103.78/headed-release-windows-x64/), [stable 157.0.8103.79](chrome/157.0.8103.79/headed-stable-windows-x64/) |
| `chrome-157-macos` | [macOS arm64 captures](chrome/157.0.8103.78/release-macos-arm64/), [stable 157.0.8103.79](chrome/157.0.8103.79/headed-stable-macos-arm64/) |
| `chrome-157-linux` | [Linux captures](chrome/157.0.8103.78/release-linux-x64/), [headed](chrome/157.0.8103.78/headed-release-linux-x64/), [stable](chrome/157.0.8103.78/headed-stable-linux-x64/) |
| `chrome-158-linux` | [Linux captures](chrome/158.0.8127.88/release-linux-x64/) |

In the release-configuration macOS Chrome 157 run, all three samples match
the shared transport startup. One sample also completes the follow-up
navigation over HTTP/2 while HTTP/3 starts. The verifier compares that request
on the HTTP/2 route and replays the subsequent HTTP/3 request using the
observed referrer.
[Hosted capture run](https://github.com/bywayhq/phantom/actions/runs/46512518439)

The hosted Windows job captured the runner's installed Chrome 159 headed and
compared it with the retained Windows Chrome 156.0.8078.48 baseline. The
transport and request-order layers matched; the build and client hints
changed. `chrome-159-windows` was staged from this report, and the library
built from that catalog matched its three samples on a controlled peer; the
comparison is retained beside the row's evidence under
[`fixtures/snapshots/catalog/`](../catalog/0fad6de093287ca941e93665799a3c8ff003b13819c4100c2138a3708c492547/).
The catalog tests replan the row from this report. The runner wrote CRLF line
endings in the manifest and logs, and the report's digests cover those bytes.
[Hosted Windows Chrome 159 run](https://github.com/bywayhq/phantom/actions/runs/52077181098)

The hosted Linux job installed `google-chrome-stable_159.0.8154.112-1_amd64.deb`
from Google's pool, checked its SHA-256, and captured it headed on Xvfb with
the sandbox on. Each `provenance.json` records the package URL and digest and
the digest of the Chrome binary. The transport and request-order layers
matched the Linux Chrome 158.0.8127.88 baseline; the build and client hints
changed. `chrome-159-linux` was staged from the first run, and the installed
library matched its samples.
[Hosted Linux Chrome 159 run](https://github.com/bywayhq/phantom/actions/runs/52698548671)

In the second run of the same package, the third sample's follow-up
navigation also arrived on HTTP/2 while HTTP/3 started, as in the macOS
Chrome 157 run above. The planner proposed the same row from it and the
installed library matched all three samples, including that HTTP/2 request.
The catalog tests plan from both reports.
[Second hosted Linux run](https://github.com/bywayhq/phantom/actions/runs/52698567682)

The hosted `family-windows` job captured Edge 159.0.4402.55, Brave
159.1.101.68 and Opera 142.0.6098.63 headed and compared each with its own
browser's baseline: Edge 157.0.4341.60, Brave 158.1.100.59 and Opera
139.0.6053.38. For all three, the transport and request-order layers
matched; the build and client hints changed. The planner staged
`edge-159-windows`, `brave-159-windows` and `opera-142-windows` from these
reports, and in the same run the installed library matched every sample of
each. Each `provenance.json` records the executable's SHA-256 and
Authenticode signer; for Brave and Opera it also records the package URL and
SHA-256 and the vendor index documents that named them.
[Hosted Edge, Brave and Opera run](https://github.com/bywayhq/phantom/actions/runs/52850856164)

| Selector | Observed `sec-ch-ua` | Differs from Chrome 159.0.8154.59 on the same runner |
| --- | --- | --- |
| `edge-159-windows` | `"Microsoft Edge";v="159", "Not/A)Brand";v="8", "Chromium";v="159"` | No `trust_anchors` extension (0xca34) in the TCP or QUIC ClientHello. `User-Agent` ends with `Edg/159.0.0.0`. `Accept` has no `image/jxl` |
| `brave-159-windows` | `"Brave";v="159", "Not/A)Brand";v="8", "Chromium";v="159"` | No `trust_anchors` extension. `sec-gpc: 1` follows `accept`. `Accept` has no `application/signed-exchange`. No `sec-ch-ua-full-version` or `sec-ch-ua-form-factors` hint, and the full version list gives `159.0.0.0`. `Accept-Language` weight varies |
| `opera-142-windows` | `"Opera";v="142", "Not/A)Brand";v="8", "Chromium";v="159"` | `User-Agent` ends with `OPR/142.0.0.0`. The ClientHellos and HTTP startup equal Chrome's |

Every other startup layer and the order of every request field list equal
Chrome's. The Brave samples sent `Accept-Language` weights from `q=0.5` to
`q=0.9`, differing between samples and between protocols in one sample. The
`brave-159-windows` template keeps the weights of `brave-158-windows`, and
the verifier accepts any weight in that range for Brave.

The hosted `family-linux` job installed
`microsoft-edge-stable_159.0.4402.72-1_amd64.deb` from Microsoft's apt
repository, after checking the repository's signed index and the package's
SHA-256, and captured it headed on Xvfb with the sandbox on. Its baseline is
the Windows samples of Edge 157.0.4341.60: every transport and request-order
layer of Edge on Linux matched what Edge sends on Windows, and the build and
client hints changed. The planner staged `edge-159-linux` from this report
on the base of `edge-157-windows`, with the capture's Linux `User-Agent` and
hints, and in the same run the installed library matched every sample. Its
`sec-ch-ua` is the list of `edge-159-windows`.
[Hosted Linux Edge run](https://github.com/bywayhq/phantom/actions/runs/52864808972)

A later run of the same job installed `brave-browser_1.101.68_amd64.deb`
and `brave-keyring_1.20-1.deb` from Brave's signed apt index and captured
Brave 159.1.101.68 the same way. Every transport and request-order layer
matched the Windows samples of Brave 158.1.100.59. The planner staged
`brave-159-linux` on the base of `brave-158-windows`, and the installed
library matched every sample in that run. Its `sec-ch-ua` is the list of
`brave-159-windows`. Opera 143.0.6115.8 opened no connection in that run.
[Hosted Linux Brave run](https://github.com/bywayhq/phantom/actions/runs/52912409580)

A diagnostic run showed that Opera aborted at start for lack of the GSettings
schema `org.gnome.desktop.background`. A later run of the same job installed
`opera-stable_143.0.6115.8_amd64.deb` from Opera's signed apt index, together
with Ubuntu's `gsettings-desktop-schemas`, and captured Opera 143.0.6115.8.
Every transport and request-order layer matched the Windows samples of Opera
139.0.6053.38. The planner staged `opera-143-linux` on the base of
`opera-139-windows`, and the installed library matched every sample in that
run. This Opera is built on Chromium 160 and sends
`"Chromium";v="160", "Opera";v="143", "Not)A;Brand";v="99"`.
[Diagnostic run](https://github.com/bywayhq/phantom/actions/runs/53032765701)
[Hosted Linux Opera run](https://github.com/bywayhq/phantom/actions/runs/53033483149)

Edge 159.0.4402.72, Brave 159.1.101.68 and Opera 142.0.6098.63 were captured
headed on a local Mac, macOS 15.5 on arm64, not a hosted runner. Each package
came from the vendor, matched the digest the vendor lists, passed
`codesign --verify --deep --strict` and Gatekeeper assessment as notarized,
and ran from its unpacked bundle with a fresh profile and
`--use-mock-keychain`. Edge also took `--accept-lang=en-US`, because it
otherwise sends the Mac's `en-CA` language list. Each baseline is the same
browser's Windows samples, and every transport and request-order layer
matched them. The planner staged `edge-159-macos`, `brave-159-macos` and
`opera-142-macos` on the base of the Windows rows, and the installed library
matched every sample. Each `provenance.json` records the package, its index
documents, the signer and the executable's SHA-256. Opera's first launch of
the new bundle did not reach the server in its first 30-second run; the three
retained samples are a later run.
`source_sha` in these records is the commit the checkout was based on. The
macOS package sources, baselines and `snapshot.py --browser-switch` were added
in the same change as these rows.

Each hosted Chrome directory retains the original report, launch manifest,
log, and samples. Resolve the report's baseline paths in the checkout
recorded under `capture.hosted_runner.source_sha`. The earlier headed SSE
run for installed Chrome 158 is retained under
[macos-arm64-sse](chrome/158.0.8127.37/macos-arm64-sse/).

The Edge run rolled back the disposable runner's installation with Microsoft's
signed enterprise MSI. Its provenance records the installer and browser
SHA-256, the exact installed build, and the rollback and capture exit codes.
The workflow artifact also contains the MSI log.
[Edge 157 capture](https://github.com/bywayhq/phantom/actions/runs/46238649789)

## Verify a catalog row

Install the Python wheel built from this checkout, then compare the selected
profile's traffic on the loopback peer with the three samples for that row:

```sh
python -m scripts.dev.verify_catalog_candidate \
  fixtures/snapshots/issue-486/chrome/158.0.8127.37/macos-arm64/samples \
  target/catalog-verification/chrome-158-macos --selector chrome-158-macos
```

Use the matching snapshot directory for the other selectors. The verifier
checks the resolved catalog ID, TLS and QUIC ClientHello, HTTP/2 and HTTP/3
startup, and the ordered fields of initial and follow-up requests. The H2
comparison allows the peer SETTINGS ACK on either side of the first HEADERS
frame and checks its count across the connection.

The new navigation templates place `Sec-Fetch-User` when the caller supplies
user activation and `Referer` when the caller supplies a referring URL. The
Brave templates use a fallback language weight from their respective captures.
The comparison checks the locale, header position and Brave's documented
weight range. [Brave's Accept-Language behavior](https://github.com/brave/brave-browser/issues/20096)

## Reproduce a complete row

Run from the repository root with the version and platform label in the
retained snapshot. The Windows captures used Python 3.12.10. The Linux
captures used Python 3.12.8 in the `python:3.12.8-slim-bookworm` container.
They ran as a non-root user with the browser sandbox enabled and the Docker
container's seccomp profile set to `unconfined` so Chrome could create user
namespaces.
Use `--headful` for the headed rows.

```sh
uv run --no-project --python 3.12 --with-requirements scripts/requirements.txt \
  python -m scripts.capture.snapshot --browser <chrome-brave-edge-or-opera> \
  --browser-path <staged-browser-binary> --client-version <build> \
  --operating-system "<label from snapshot>" --repeat 3 --run-timeout 20 \
  --output-dir target/issue-486
```

Verify the retained bytes using [artifacts.sha256](artifacts.sha256) from this
directory. The original per-run launch arguments are in each snapshot.
Browser packages came from the vendor archives. Each stable Chrome
directory names its package URL and SHA-256 in `provenance.json`;
[Capture tools](../../../scripts/capture/README.md#stable-chrome-packages)
describes the sources.
[Chrome for Testing](https://googlechromelabs.github.io/chrome-for-testing/)
[Brave 1.99.57](https://github.com/brave/brave-browser/releases/tag/v1.99.57)
[Opera 139 changelog](https://blogs.opera.com/desktop/changelog-for-139/)
[Opera 139.0.6053.38 installers](https://get.opera.com/pub/opera/desktop/139.0.6053.38/win/)
[Microsoft Edge enterprise releases](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-relnote-stable-channel)
