# Firefox snapshot evidence

Headed captures of official Mozilla builds, made with
[`snapshot.py`](../../../scripts/capture/README.md#quick-fingerprint-snapshot)
on a fresh profile. Each sample records the TCP and QUIC ClientHellos, HTTP/2
startup, HTTP/3 SETTINGS and control-stream frames, and the ordered fields of
every request.

| Build | Capture environment | Evidence |
| --- | --- | --- |
| 162.0.2 | macOS 15.5 (24F74) arm64, local Mac | [Three samples](162.0.2/macos-arm64/) |
| 162.0.2 | The same, as a probe against the macOS baseline | [Report and three samples](162.0.2/probe-macos-arm64/) |
| 162.0.2 | The same, with `--priority-probe` | [Three samples](162.0.2/priority-probe-macos-arm64/) |
| 162.0.2 | Hosted macOS 26.7.3 arm64, headed | [Report and three samples](162.0.2/hosted-macos-arm64/) |
| 162.0.2 | Hosted Windows Server 2025 Datacenter 10.0.26100.34034 x64, headed | [Report and three samples](162.0.2/hosted-windows-x64/) |
| 162.0.2 | Hosted Ubuntu 24.04.5 LTS x86_64 on Xvfb, headed | [Report and three samples](162.0.2/hosted-linux-x64/) |
| 161.0.1 | macOS 15.5 (24F74) arm64, local Mac | [Three samples](161.0.1/macos-arm64/) |
| 161.0.1 | The same, with `--priority-probe` | [One sample](161.0.1/priority-probe-macos-arm64/) |

`firefox-162-macos` was authored from the 162.0.2 samples. Its
`provenance.json` records the package URL, the SHA-256 that Mozilla's
`SHA256SUMS` lists for it, the executable's SHA-256 and the bundle's
signature. The disk image was attached read-only and the app was copied out
and run from a temporary directory; nothing was installed. `matrix.json`
names a placeholder path for that copy.

The probe run compared three more samples with
`scripts/capture/baselines/firefox-macos-arm64.json`, which pins the first
sample of the row. Every layer matched. The Firefox planner reads this report
and proposes no new row, because `firefox-162-macos` already has the build;
the catalog tests plan from it. It ran from a clone of the lane at the commit
in its `provenance.json`; the baseline it names is the same file.

## Hosted captures

One hosted run captured the official 162.0.2 package on all three platforms.
Each directory has the probe report, manifest, log, samples, and a
`provenance.json` with the runner image, the package URL and SHA-256, and
the SHA-256 of the executable and the XUL library.
[Hosted Firefox 162 run](https://github.com/bywayhq/phantom/actions/runs/53034326092)

`firefox-162-windows` and `firefox-162-linux` were authored from the Windows
and Linux samples, and each platform's baseline pins its first sample. Their
reports compared with the Firefox 157 baselines of the time, so they record
the request layers as `changed`. The Windows and Linux samples equal the
macOS ones on every layer below the `User-Agent`: both ClientHellos, HTTP/2
startup and priorities, HTTP/3 SETTINGS, the order of every request's
fields, and the `PRIORITY_UPDATE` frame.

In the first hosted macOS sample Firefox opened two TLS connections for the
first navigation and sent the request on the second. It closed the first
with `GOAWAY` (last stream 0, `NO_ERROR`) after its preface, SETTINGS and
WINDOW_UPDATE. A snapshot's `h2.` section describes the first HTTP/2
connection, so that sample lists the `GOAWAY` among the frames before the
first HEADERS. The planner and the verifier leave out a final `GOAWAY` on a
connection that carried no HEADERS; on a connection with a request it stays
a difference.

## What changed between 161 and 162

The 161.0.1 samples match the retained Firefox 157.0 Windows snapshots in
[`fixtures/http3/firefox/157.0/windows-11-26200/`](../../http3/firefox/157.0/windows-11-26200/)
on every probe layer; only the build and `User-Agent` differ. Firefox 162.0.2
differs from both in two ways:

- A default `fetch()` sends no `Priority` field, on HTTP/1.1, HTTP/2 and
  HTTP/3. Firefox 161 sent `u=4`. `dom/fetch/FetchDriver.cpp` at
  `FIREFOX_162_0_2_RELEASE` marks such a fetch `Unblocked`, which is urgency
  3, the default, and Firefox writes no field for the default.
- Over HTTP/3, each request with a priority other than the default is
  followed by a `PRIORITY_UPDATE` frame (RFC 9218, type `0xf0700`) on the
  control stream. Firefox 161 sent none. neqo 0.36.0 adds this, and
  `network.http.http3.send_initial_priority_update` turns it on.

The probe samples show which requests get a frame, and its bytes:

| Request | `priority` field | 162.0.2 frame value | 161.0.1 |
| --- | --- | --- | --- |
| Navigation | `u=0, i` | `u=0,i` | no frame |
| `fetch`, `priority: "high"` | `u=2` | `u=2` | no field, no frame |
| `fetch`, `priority: "low"` | `u=4` | `u=4` | `u=5`, no frame |
| Image | `u=5, i` | `u=5,i` | no frame |
| Script | none | no frame | no frame |
| Stylesheet | `u=2` | `u=2` | no frame |
| Default `fetch` | none | no frame | `u=4`, no frame |

The frame value has no space after the comma; the field has one. In every
162.0.2 sample the request's HEADERS and its `PRIORITY_UPDATE` arrived in one
datagram, the request stream first: see the `stream_event` lines, where a
request stream is followed by stream 2 with the same datagram number.

## `alt-used` on the HTTP/3 navigation

The navigation to `/next` is the first request on the HTTP/3 connection.
Firefox adds `alt-used`, before `referer`, once it has validated the
alternative, and whether that has happened when it builds the request varies
between runs:

- In the first and third 162.0.2 samples Firefox also opened a second TLS
  connection, sent nothing on it, and the navigation has no `alt-used`.
- In the second 162.0.2 sample there is no second TLS connection and the
  navigation has `alt-used`.
- In the second 161.0.1 sample `/next` loaded over a new HTTP/2 connection
  first. The page then loaded it again on HTTP/3, with `alt-used`.

The `fetch` that follows always carries `alt-used`, after `referer`. A probe
therefore reports `http3_requests`, and sometimes `http2_requests`, as
`unstable` for Firefox samples that agree on everything else.

## Reproduce

```sh
uv run --no-project --python 3.12 --with-requirements scripts/requirements.txt \
  python -m scripts.capture.snapshot --browser firefox \
  --browser-path <copied app>/Contents/MacOS/firefox --client-version 162.0.2 \
  --operating-system "macOS 15.5 arm64" --headful --repeat 3 \
  --output-dir target/firefox-162
```

Add `--priority-probe` for the probe samples. Verify the retained bytes with
[artifacts.sha256](artifacts.sha256) from this directory.
