# Add a browser profile

`profiles.json` selects each profile's components and request templates, with
its build, platform and sources. Generate Rust after editing the catalog:

```sh
python scripts/dev/generate_profiles.py
python scripts/dev/generate_profiles.py --check
```

Add a profile record with its exact build, platform, environment and revision.
Use schema 2 and put browser observations in `metadata.identity` with
`kind: "Observed"`. The `id` must match that metadata. Name its `target` as
browser, platform and major version, such as `ChromeWindows154`. Targets must
be unique.
This generates both the catalog registration and `chrome::v154_windows()`.
The constructor leaves the request template unset.

For two recipes on the same browser, major version and platform, give the
additional record a `variant`, such as `"intel"`. Use 1–16 lowercase letters
or digits, beginning with a letter. It appends `Intel` to the target and
`_intel` to the constructor; the exact platform stays in identity metadata.

Give each record a fixed `selector`, such as `chrome-154-windows`. Use 1–64
lowercase ASCII letters or digits, with single hyphens between groups. Selectors
must be unique. Keep their exact profile mapping when adding newer recipes.

Select existing components in `composition` when their settings still apply.
Use `null` for layers without a recipe. HTTP/3 needs all four of its layers.
For changed settings, add a component in the corresponding `*-components.json`
file. A component can select a same-kind `base` and override specific values.
Prefer one shared base over a chain of version-by-version overrides.
Associate request kinds with entries in `request-templates.json`.

Capture the requests for a template from a headed browser: pass `--headful` to
the capture tool. Headless Chromium sends `HeadlessChrome` in `User-Agent`, and
the generator rejects a template that carries it.

A hosted workflow proposes Chrome rows for macOS arm64, Windows x64 and Linux
x64 from headed captures of the runner's installed browser. It names the row
after the operating system the samples record: a hosted Windows runner gives
`windows-server-2025-26100`, not a Windows 11 release, and a hosted Linux
runner gives its Ubuntu release, such as `ubuntu-24.04.5`. It proposes Edge,
Brave and Opera rows for Windows x64, macOS arm64 and Linux x64 the same way.
See
[Hosted probe schedule](../../../scripts/capture/README.md#hosted-probe-schedule).

The same workflow proposes Firefox rows for the three platforms from the
current stable release on Mozilla's release host. A Firefox candidate gives
its base row's request templates the captured `User-Agent` and keeps that
row's components.

For a version update, review what changed in the source and settings. Keep
existing components, templates and observations where the behavior is unchanged.
Keep each observation's original path and build. Use `Reused` for a shared
recipe or an older observation. Add components for changed settings and checks
for changed or uncertain behavior. A new version does not need every layer
recaptured.

For an external preset, use `identity.kind: "Peer"` with its project, exact
source commit, preset name and advertised browser release. Set its browser and
target platform in metadata. Name it by browser and platform: for
example, ID `safari/26.0.1/macos/r1`, selector `safari-26-macos`, target
`SafariMacos26`. Source project and preset names belong in identity metadata.
Peer definitions use the same components and generated registration, without
a browser factory. Each configured layer needs an `ExternalSource` reference
that pins the commit in an HTTPS URL. Check Phantom's emitted bytes against
independent expectations from that source. Straightforward ports do not need
peer execution. Use a targeted peer comparison when runtime transformations
are unclear, such as TLS extension ordering or HPACK encoding. When retained,
`PeerCapture` references name the recording and its matching execution metadata.
Use `Reused` for recordings from an older preset revision whose behavior still
applies, keeping the original recording's identity.

Omit empty `references` and `limitations` arrays. Unavailable layers need no
row, but their composition must be `null`.
`Unavailable` means no recipe is supplied; generic client defaults may apply.
`IntentionallyAbsent` describes an explicit browser omission. Record each
specific limitation once.

The generator checks types, references and capture metadata. Test browser and
catalog behavior against retained captures or explicit expectations. Keep
expected settings independent of the catalog being tested.

## Next

Run the profile tests and the integration gate described in
[the working agreement](../../../AGENTS.md#verification-and-handoff).
