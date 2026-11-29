# Browser capture evidence for issue 486

Each complete row has three fresh-profile snapshots. Each records a TCP
ClientHello, HTTP/2 startup, ordered HTTP/1.1, HTTP/2 and HTTP/3 request
fields, a QUIC ClientHello with transport parameters, and HTTP/3 SETTINGS.
Use the raw snapshots as inputs when authoring catalog components.

| Browser | Build | Capture environment | Evidence |
| --- | --- | --- | --- |
| Chrome 157 | 157.0.8103.78 | Windows 11 25H2 10.0.26200.9711 x64, Chrome for Testing, headless | [Complete](chrome/157.0.8103.78/windows-x64/) |
| Chrome 158 | 158.0.8127.89 | Windows 11 25H2 10.0.26200.9711 x64, installed stable Chrome, headless | [Complete](chrome/158.0.8127.89/windows-x64/) |
| Chrome 157 | 157.0.8103.78 | Debian 12 x86_64 in Docker Desktop, Chrome for Testing, headless | [Complete](chrome/157.0.8103.78/linux-x64/) |
| Chrome 158 | 158.0.8127.88 | Debian 12 x86_64 in Docker Desktop, Chrome for Testing, headless | [Complete](chrome/158.0.8127.88/linux-x64/) |
| Chrome 157 | 157.0.8103.78 targeted | macOS arm64 | Awaiting a hosted run of the pinned-build probe |
| Chrome 158 | 158.0.8127.37 | Hosted macOS 26.7.2 build 25G332 arm64, installed Chrome, headed | [HTTP/1.1 SSE only](chrome/158.0.8127.37/macos-arm64-sse/) |
| Brave 157 | 157.1.99.57 | Windows 11 25H2 10.0.26200.9711 x64, Brave 1.99.57 release archive, headless | [Complete](brave/157.1.99.57/windows-x64/) |
| Brave 158 | 158.1.100.59 | Windows 11 25H2 10.0.26200.9711 x64, installed Brave 1.100.59, headless | [Complete](brave/158.1.100.59/windows-x64/) |
| Edge 157 | 157.0.4341.60 targeted | Windows x64 | The official SHA-256-verified enterprise MSI yielded a nested updater package and no runnable staged browser. The installed Edge is 158.0.4370.45. |
| Opera 139 | 139.0.6053.38 | Windows 11 25H2 10.0.26200.9711 x64, extracted signed Opera installer, headless | [Complete](opera/139.0.6053.38/windows-x64/) |

The hosted profile workflow on the current remote main requires ordinary
Chrome 156.0.8078.48, and its staging URL returned a package that failed that
identity check. It stopped before recording either architecture. The headed
SSE workflow separately recorded the installed Chrome 158.0.8127.37 on arm64
and provides the HTTP/1.1 request-field evidence above. That scenario has no
TLS, HTTP/2 or QUIC listener. The updated report-only workflow has pinned
Chrome for Testing inputs for the two arm64 builds. Its full captures still
need a hosted run from a ref that contains that workflow.
[Profile capture attempt](https://github.com/bywayhq/phantom/actions/runs/46235330476)
[Headed SSE capture](https://github.com/bywayhq/phantom/actions/runs/46236001654)

## Reproduce a complete row

Run from the repository root with the version and platform label in the
retained snapshot. The Windows captures used Python 3.12.10. The Linux
captures used Python 3.12.8 in the `python:3.12.8-slim-bookworm` container.
They ran as a non-root user with the browser sandbox enabled and the Docker
container's seccomp profile set to `unconfined` so Chrome could create user
namespaces.

```sh
uv run --no-project --python 3.12 --with-requirements scripts/requirements.txt \
  python -m scripts.capture.snapshot --browser <chrome-brave-or-opera> \
  --browser-path <staged-browser-binary> --client-version <build> \
  --operating-system "<label from snapshot>" --repeat 3 --run-timeout 20 \
  --output-dir target/issue-486
```

Verify the retained bytes using [artifacts.sha256](artifacts.sha256) from this
directory. The original per-run launch arguments are in each snapshot.
Browser packages came from the vendor archives.
[Chrome for Testing](https://googlechromelabs.github.io/chrome-for-testing/)
[Brave 1.99.57](https://github.com/brave/brave-browser/releases/tag/v1.99.57)
[Opera 139 changelog](https://blogs.opera.com/desktop/changelog-for-139/)
[Microsoft Edge enterprise releases](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-relnote-stable-channel)
