"""Stage one Chromium-family desktop catalog candidate from a probe report."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path

from scripts.capture import probe, snapshot_compare
from scripts.capture.fixture_file import write_atomically

CATALOG = Path("crates/phantom-profile/catalog")
BASELINES = Path("scripts/capture/baselines")
REUSE = {
    "TcpTls": ("tls",),
    "Http2": ("h2", "h2_navigation"),
    "QuicTls": ("quic_client_hello",),
    "QuicTransport": ("quic_client_hello",),
    "Http3": ("h3",),
    "Http3Request": ("h3", "http3_requests"),
}
STARTUP = ("tls", "h2", "h2_navigation", "quic_client_hello", "h3")
REQUESTS = ("http1_requests", "http2_requests", "http3_requests")


@dataclass(frozen=True)
class Platform:
    """One probe platform and the names its catalog rows use."""

    key: str  # the probe's platform key, which also names the baseline
    name: str
    machine: str  # the architecture as the probe's operating system label has it
    slug: str  # in selectors and component identifiers
    catalog: str  # metadata.platform, and part of the target
    architecture: str  # identity.architecture
    operating_system: str  # one group captures the release

    @property
    def label(self):
        return f"{self.name} {self.machine}"

    def release(self, operating_system):
        """Name the platform release of a sample's operating system label."""
        match = re.fullmatch(self.operating_system, operating_system)
        if match is None:
            return None
        if self.slug == "macos":
            return f"macos-{match[1]}-arm64"
        if self.slug == "linux":
            # Name the distribution release, as the authored Linux rows do.
            return f"ubuntu-{match[1]}"
        # A hosted runner is Windows Server. Record that release, as the hosted
        # Edge row does, and never the Windows 11 release sharing its kernel.
        return f"windows-{match[1].lower().replace(' ', '-')}-{match[2]}"


PLATFORMS = {
    platform.key: platform
    for platform in (
        Platform(
            key="macos-arm64",
            name="macOS",
            machine="arm64",
            slug="macos",
            catalog="Macos",
            architecture="arm64",
            operating_system=r"macOS ([0-9]+(?:\.[0-9]+){1,2}) arm64",
        ),
        Platform(
            key="windows-x64",
            name="Windows",
            machine="x64",
            slug="windows",
            catalog="Windows",
            architecture="x86_64",
            # Win32_OperatingSystem captions such as "Microsoft Windows Server
            # 2025 Datacenter", then the kernel version with its build.
            operating_system=(
                r"(?:Microsoft )?Windows (Server [0-9]{4}|[0-9]{2}) [A-Za-z0-9]+ "
                r"10\.0\.([0-9]{5})(?:\.[0-9]+)? x64"
            ),
        ),
        Platform(
            key="linux-x64",
            name="Linux",
            machine="x86_64",
            slug="linux",
            catalog="Linux",
            architecture="x86_64",
            # PRETTY_NAME from os-release on a hosted Ubuntu runner, such as
            # "Ubuntu 24.04.5 LTS", then the machine.
            operating_system=(r"Ubuntu ([0-9]{2}\.[0-9]{2}(?:\.[0-9]+)?) LTS x86_64"),
        ),
    )
}


@dataclass(frozen=True)
class Browser:
    """One Chromium-family browser and the names its catalog rows use."""

    key: str  # the probe's browser name; in baselines, selectors and identifiers
    name: str  # metadata.browser, and part of the target
    brand: str  # what the branded build names in `sec-ch-ua`


BROWSERS = {
    browser.key: browser
    for browser in (
        Browser(key="chrome", name="Chrome", brand="Google Chrome"),
        Browser(key="edge", name="Edge", brand="Microsoft Edge"),
        Browser(key="brave", name="Brave", brand="Brave"),
        Browser(key="opera", name="Opera", brand="Opera"),
        # Not Chromium: `firefox_candidate` plans and stages its rows, and it
        # sends no `sec-ch-ua` to name a brand in.
        Browser(key="firefox", name="Firefox", brand="Firefox"),
    )
}
# A new row takes its components and templates from the row named here. The
# row of the build each pinned baseline records composes the same components
# for every layer in REUSE. A browser and platform absent from this table has
# no catalog candidates.
BASE_SELECTORS = {
    ("chrome", "macos-arm64"): "chrome-156-macos",
    ("chrome", "windows-x64"): "chrome-156-windows",
    ("chrome", "linux-x64"): "chrome-156-linux",
    ("edge", "windows-x64"): "edge-157-windows",
    ("brave", "windows-x64"): "brave-158-windows",
    ("opera", "windows-x64"): "opera-139-windows",
    # These browsers had no Linux or macOS row to start from. Their baselines
    # for those platforms pin the Windows samples of the same browser, so such
    # a capture stages a row only when every transport and request-order layer
    # equals what that browser sends on Windows. The User-Agent and client
    # hints, which name the platform, come from the capture.
    ("edge", "linux-x64"): "edge-157-windows",
    ("brave", "linux-x64"): "brave-158-windows",
    ("opera", "linux-x64"): "opera-139-windows",
    ("edge", "macos-arm64"): "edge-157-windows",
    ("brave", "macos-arm64"): "brave-158-windows",
    ("opera", "macos-arm64"): "opera-139-windows",
    ("firefox", "macos-arm64"): "firefox-162-macos",
    ("firefox", "windows-x64"): "firefox-162-windows",
    ("firefox", "linux-x64"): "firefox-162-linux",
}


@dataclass(frozen=True)
class Target:
    """A browser on a platform that the planner proposes rows for."""

    browser: Browser
    platform: Platform

    @property
    def label(self):
        return f"{self.browser.name} on {self.platform.label}"

    @property
    def baseline(self):
        return BASELINES / f"{self.browser.key}-{self.platform.key}.json"

    @property
    def base_selector(self):
        return BASE_SELECTORS[self.browser.key, self.platform.key]

    @property
    def component_prefix(self):
        return f"{self.browser.key}_{self.platform.slug}"


TARGETS = {key: Target(BROWSERS[key[0]], PLATFORMS[key[1]]) for key in BASE_SELECTORS}


def report_target(report: dict) -> Target | None:
    """Name the browser and platform a probe report records."""
    browser, platform = report.get("browser"), report.get("platform")
    if not isinstance(browser, str) or not isinstance(platform, str):
        return None
    return TARGETS.get((browser, platform))


def selector_target(selector: str) -> Target:
    """Name the browser and platform of a selector `plan` composed for a new row."""
    for target in TARGETS.values():
        if re.fullmatch(
            rf"{target.browser.key}-[0-9]+(?:-[0-9]+){{0,3}}-{target.platform.slug}",
            selector,
        ):
            return target
    raise ValueError(f"selector {selector!r} names no row with catalog candidates")


def selector_platform(selector: str) -> Platform:
    """Name the platform of a selector that `plan` composed for a new row."""
    return selector_target(selector).platform


def named_brands(samples) -> set[str]:
    """The family brands that the samples' `sec-ch-ua` lists name."""
    found = set()
    for sample in samples:
        for item in snapshot_compare.read_layer(sample.values, "hints") or ():
            _, name, value = item.split("|", 2)
            if name == "sec-ch-ua":
                found |= {
                    browser.key
                    for browser in BROWSERS.values()
                    if f'"{browser.brand}";v="' in value
                }
    return found


def document(path):
    artifact = probe.Artifact(path)
    return json.loads(artifact.read(), object_pairs_hook=probe.unique_object), artifact


def checked_artifact(directory: Path, entry: dict) -> probe.Artifact:
    path = (directory / entry["path"]).resolve()
    if not path.is_relative_to(directory):
        raise ValueError("capture artifact path leaves the report directory")
    artifact = probe.Artifact(path)
    if entry.get("error") or not entry.get("sha256"):
        raise ValueError("probe artifact has no verified digest")
    artifact.read()
    if artifact.sha256 != entry["sha256"]:
        raise ValueError(f"probe artifact digest differs: {entry['path']}")
    return artifact


def read_capture(path: Path):
    report, artifact = document(path)
    target = report_target(report)
    if (
        report["format"] != probe.REPORT_FORMAT
        or report["mode"] != "capture"
        or target is None
        or report["capture_error"] is not None
    ):
        raise ValueError(
            "expected a successful capture report for "
            + ", ".join(item.label for item in TARGETS.values())
        )
    platform = target.platform
    directory = path.parent.resolve()
    capture = report["capture"]
    baselines, evidence = probe.read_baseline(
        target.baseline.resolve(), platform.key, directory
    )
    if baselines["browser"] != target.browser.key:
        raise ValueError("pinned baseline records another browser")
    if baselines["sha256"] != report["baseline"]["sha256"] or [
        item["sha256"] for item in baselines["samples"]
    ] != [item["sha256"] for item in report["baseline"]["samples"]]:
        raise ValueError("report did not use the current pinned baseline bytes")
    manifest = checked_artifact(directory, capture["manifest_artifact"])
    logs = [checked_artifact(directory, item) for item in capture["logs"]]
    if not capture.get("browser_artifact", {}).get("sha256"):
        raise ValueError("capture does not identify the browser executable digest")
    samples = []
    for entry in report["samples"]:
        sample_artifact = checked_artifact(directory, entry)
        sample = probe.read_sample(sample_artifact.path, target.browser.key)
        if sample.artifact.error or sample.problems:
            raise ValueError(f"incomplete sample: {entry['path']}")
        samples.append(sample)
    if len(samples) < 3 or len({sample.artifact.sha256 for sample in samples}) != len(
        samples
    ):
        raise ValueError("candidate requires three or more distinct complete samples")
    replay = probe.build_report(
        baselines, evidence, samples, mode="replay", output_dir=directory
    )
    if replay["layers"] != report["layers"]:
        raise ValueError("retained probe conclusions differ from replay")
    return (
        report,
        [artifact, manifest, *logs, *(item.artifact for item in samples)],
        samples,
    )


def request_fields(
    values: dict, protocol: str, kind: str, occurrence: int = 0, *, allow_missing=False
):
    for index in range(int(values["request_count"])):
        key = f"request_{index}"
        metadata = dict(item.split(":", 1) for item in values[key].split(","))
        if metadata["protocol"] != protocol or metadata["kind"] != kind:
            continue
        if occurrence:
            occurrence -= 1
            continue
        if protocol == "http/1.1":
            result = []
            for number in range(int(values[f"{key}_header_count"])):
                line = bytes.fromhex(values[f"{key}_header_{number}"])
                name, value = line.decode("ascii").split(":", 1)
                result.append((name, value.strip()))
            return result
        result = []
        for number in range(int(values[f"{key}_field_count"])):
            record = dict(
                item.split(":", 1)
                for item in values[f"{key}_field_{number}"].split(",")
            )
            if record["name_hex"] == "none":
                # An HPACK dynamic table size update, which Firefox writes at
                # the start of its first header block, names no field.
                continue
            result.append(
                tuple(
                    bytes.fromhex(record[f"{part}_hex"]).decode("ascii")
                    for part in ("name", "value")
                )
            )
        return result
    if allow_missing:
        return []
    raise ValueError(f"no {protocol} {kind} request in capture")


def captured_values(samples):
    observations = []
    for sample in samples:
        values = sample.values
        hints = []
        for item in snapshot_compare.read_layer(values, "hints"):
            delivery, name, value = item.split("|", 2)
            hints.append(
                {
                    "name": name,
                    "delivery": {"default": "Default", "accept-ch": "AcceptCh"}[
                        delivery
                    ],
                    "value": {"kind": "Literal", "value": value},
                }
            )
        user_agents = {
            {
                name.lower(): value
                for name, value in request_fields(values, protocol, kind)
            }["user-agent"]
            for protocol, kind in (
                ("h2", "start"),
                ("h3", "next"),
                ("http/1.1", "plain"),
            )
        }
        if len(user_agents) != 1:
            raise ValueError("navigation User-Agent differs by protocol")
        observations.append((hints, user_agents.pop()))
    if any(item != observations[0] for item in observations):
        raise ValueError("navigation User-Agent or hints changed between samples")
    return observations[0]


def http2_follow_up(target: Target, samples, directory: Path):
    """Number the samples whose follow-up navigation also arrived on HTTP/2.

    Chrome sends the follow-up navigation on a new HTTP/2 connection when its
    HTTP/3 connection is not ready yet, and the capture then repeats the
    navigation on HTTP/3. Whether a sample holds that request depends on the
    race, so its absence from a sample or from the baseline is no disagreement
    about what Chrome sends. Returns None unless that route is the layer's
    only difference: every other HTTP/2 request must match, and each HTTP/2
    follow-up must carry the ordered fields of the same capture's HTTP/3
    follow-up. The verifier compares the installed library's HTTP/2 follow-up
    with every one observed.
    """
    browser = target.browser.key
    _, evidence = probe.read_baseline(
        target.baseline.resolve(), target.platform.key, directory
    )
    series = {
        layer: (
            [probe.read_evidence(sample, layer, browser) for sample in samples],
            evidence[layer],
        )
        for layer in ("http2_requests", "http3_requests")
    }
    if any(
        item.error or item.value is None
        for observed, retained in series.values()
        for item in (*observed, *retained)
    ):
        return None
    shared = [
        [
            probe.Observation(
                {kind: orders for kind, orders in item.value.items() if kind != "next"}
            )
            for item in items
        ]
        for items in series["http2_requests"]
    ]
    rest = probe.compare_series("http2_requests", browser, *shared, capture_error=None)
    if rest["status"] != "match":
        return None
    taken = []
    for position in (0, 1):
        for index, (http2, http3) in enumerate(
            zip(
                series["http2_requests"][position],
                series["http3_requests"][position],
                strict=True,
            ),
            1,
        ):
            if "next" not in http2.value:
                continue
            if http2.value["next"] != http3.value.get("next"):
                return None
            if position == 0:
                taken.append(index)
    return taken


def firefox_planner(report_path: Path):
    """The Firefox planner when the report records Firefox, else None."""
    if document(report_path)[0].get("browser") != "firefox":
        return None
    from . import firefox_candidate

    return firefox_candidate


def plan(report_path: Path):
    if planner := firefox_planner(report_path):
        return planner.plan(report_path)
    report, artifacts, samples = read_capture(report_path)
    target = report_target(report)
    platform, browser = target.platform, target.browser
    build = samples[0].values["client_version"]
    operating_system = samples[0].values["operating_system"]
    release = platform.release(operating_system)
    if (
        not re.fullmatch(r"[1-9][0-9]{0,5}(?:\.[0-9]+){3}", build)
        or release is None
        or any(
            sample.values["client_version"] != build
            or sample.values["operating_system"] != operating_system
            # The catalog sends what a headed browser sends on every platform.
            or sample.values["launch_mode"] != "headful"
            for sample in samples
        )
    ):
        raise ValueError(
            f"samples do not identify a single headed {platform.label} row"
        )
    major = build.split(".")[0]
    # The capture tool labels a sample with the browser it was told to start.
    # The brand list is what the browser itself sent, so a capture of one
    # family member never plans a row of another.
    brands = named_brands(samples)
    if brands - {browser.key} or (browser.key != "chrome" and not brands):
        raise ValueError(
            f"samples do not name {browser.brand} alone in their brand lists"
        )
    identifier = f"{browser.key}/{build}/{release}/r1"
    profiles, _ = document(CATALOG / "profiles.json")
    selector = f"{browser.key}-{major}-{platform.slug}"
    known_builds = [
        item
        for item in profiles["profiles"]
        if item["metadata"]["browser"] == browser.name
        and item["metadata"]["platform"] == platform.catalog
        and item["metadata"]["identity"].get("architecture") == platform.architecture
        and item["metadata"]["identity"].get("build") == build
    ]
    known = next((item for item in known_builds if item["id"] == identifier), None)
    if not known and known_builds:
        if len(known_builds) != 1:
            raise ValueError(
                f"multiple catalog rows match the captured {browser.name} build"
            )
        known = known_builds[0]
    variant = None
    if known:
        identifier = known["id"]
        selector = known["selector"]
    elif any(item["selector"] == selector for item in profiles["profiles"]):
        selector = f"{browser.key}-{build.replace('.', '-')}-{platform.slug}"
        variant = "b" + build.split(".", 1)[1].replace(".", "x")
    observations = {name: item["status"] for name, item in report["layers"].items()}
    statuses = dict(observations)
    follow_up = None
    if (
        statuses["http2_requests"] in ("changed", "unstable")
        and statuses["http3_requests"] == "match"
    ):
        follow_up = http2_follow_up(target, samples, report_path.parent.resolve())
        if follow_up is not None:
            statuses["http2_requests"] = "match"
    reused = [
        layer
        for layer, layers in REUSE.items()
        if all(statuses[key] == "match" for key in layers)
    ]
    unresolved = {
        **{
            name: statuses[name]
            for name in (*STARTUP, *REQUESTS)
            if statuses[name] != "match"
        },
        **dict.fromkeys(
            (
                "Tcp",
                "Udp",
                "Dns",
                "Http1",
                "WebSocket",
                "ProxyConnect",
                "CookiePlacement",
                "other request contexts",
            ),
            "outside this capture",
        ),
    }
    if statuses["hints"] not in ("match", "changed"):
        unresolved["hints"] = statuses["hints"]
    if not known and statuses["browser_version"] != "changed":
        unresolved["browser_version"] = statuses["browser_version"]
    capture = report["capture"]
    key = hashlib.sha256(
        json.dumps(
            [identifier, sorted(item.artifact.sha256 for item in samples)],
            separators=(",", ":"),
        ).encode()
    ).hexdigest()
    row = {
        "id": identifier,
        "selector": selector,
        "action": "verify" if known else "add",
        "platform_release": release,
        "build": build,
        "evidence_key": key,
        "changed": [] if known else ["build", "client_hints", "navigation template"],
        "reused": [] if known else reused,
        "unresolved": unresolved,
        "observations": observations,
        "source": capture.get("hosted_runner"),
        "browser_sha256": capture["browser_artifact"]["sha256"],
        "artifacts": [
            {
                "path": item.path.relative_to(report_path.parent.resolve()).as_posix(),
                "sha256": item.sha256,
            }
            for item in artifacts
        ],
    }
    if variant:
        row["variant"] = variant
    if follow_up is not None:
        # Why `http2_requests` is not unresolved although the probe did not
        # report `match` for it.
        row["http2_follow_up_samples"] = follow_up
    return row, samples


def eligible(row):
    return not any(
        status != "outside this capture" for status in row["unresolved"].values()
    )


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    write_atomically(path, json.dumps(value, indent=2) + "\n", encoding="utf-8")


def navigation_overrides(template, user_agent):
    overrides = {}
    for name in ("http1_fields", "http2_fields", "http3_fields"):
        fields = template["values"][name]
        if (
            sum(
                field.get("name", "").lower() == "user-agent"
                and field["variant"] == "Literal"
                for field in fields
            )
            != 1
        ):
            raise ValueError(f"unexpected User-Agent definition in {name}")
        overrides[name] = []
        for field in fields:
            field = field.copy()
            field_name = field.get("name", "").lower()
            if field_name == "user-agent":
                field["value"] = user_agent
            elif field_name == "sec-fetch-user":
                # Script navigations do not carry user activation. Preserve
                # the field's position when the caller supplies activation.
                field = {"variant": "Caller", "name": field["name"], "required": False}
            overrides[name].append(field)
            # A base template that a person authored already has this place.
            if field_name == "sec-fetch-dest" and not any(
                item.get("name", "").lower() == "referer" for item in fields
            ):
                overrides[name].append(
                    {
                        "variant": "Caller",
                        "name": "Referer" if name == "http1_fields" else "referer",
                        "required": False,
                    }
                )
    return overrides


def stage(row, samples, report_path):
    if planner := firefox_planner(report_path):
        return planner.stage(row, samples, report_path)
    if row["action"] == "verify":
        return
    if not eligible(row):
        raise ValueError(
            "unresolved wire differences require profile authoring and new verification"
        )
    target = report_target(document(report_path)[0])
    platform, browser = target.platform, target.browser
    root = Path.cwd().resolve()
    report_root = report_path.parent.resolve()
    retained = root / "fixtures" / "snapshots" / "catalog" / row["evidence_key"]
    profiles, _ = document(CATALOG / "profiles.json")
    existing = next(
        (item for item in profiles["profiles"] if item["id"] == row["id"]), None
    )
    if existing:
        receipt, _ = document(retained / "candidate.json")
        if receipt != row:
            raise ValueError("existing profile has different provenance")
        return
    if any(item["selector"] == row["selector"] for item in profiles["profiles"]):
        raise ValueError("selector already identifies another recipe revision")
    base = next(
        item
        for item in profiles["profiles"]
        if item["selector"] == target.base_selector
    )
    hints, user_agent = captured_values(samples)
    hint_file = CATALOG / "client-hints-components.json"
    template_file = CATALOG / "request-templates.json"
    hint_records, _ = document(hint_file)
    templates, _ = document(template_file)
    digest = row["evidence_key"][:12]
    hint_id, template_id = (
        f"{target.component_prefix}_{digest}_hints",
        f"{target.component_prefix}_{digest}_navigation",
    )
    hint_records["components"].append(
        {
            "id": hint_id,
            "kind": "ClientHintSettings",
            "base": base["composition"]["ClientHints"],
            "values": {"hints": hints},
        }
    )
    base_template = base["templates"]["Navigation"]
    template = next(
        item for item in templates["templates"] if item["id"] == base_template
    )
    templates["templates"].append(
        {
            "id": template_id,
            "base": base_template,
            "values": navigation_overrides(template, user_agent),
        }
    )
    references = [
        {
            "kind": "Capture",
            "location": (retained / item.artifact.path.relative_to(report_root))
            .relative_to(root)
            .as_posix(),
            "build": row["build"],
        }
        for item in samples
    ]
    composition = {
        layer: component if layer in row["reused"] else None
        for layer, component in base["composition"].items()
    }
    composition["ClientHints"] = hint_id
    layers = [
        layer for layer, component in composition.items() if component is not None
    ]
    candidate = {
        "id": row["id"],
        "selector": row["selector"],
        "default_context": "Navigation",
        "metadata": {
            "browser": browser.name,
            "platform": platform.catalog,
            "revision": 1,
            "identity": {
                "kind": "Observed",
                "build": row["build"],
                "platform_release": row["platform_release"],
                "architecture": platform.architecture,
                "environment": "Desktop",
            },
        },
        "layers": [
            {
                "layer": layer,
                "support": "Configured",
                "references": [
                    *references,
                    *(
                        [
                            {
                                "kind": "Reused",
                                "location": (CATALOG / "profiles.json").as_posix(),
                                "build": base["metadata"]["identity"]["build"],
                            }
                        ]
                        if layer in row["reused"]
                        else []
                    ),
                ],
            }
            for layer in layers
        ],
        "target": f"{browser.name}{platform.catalog}{row['build'].split('.')[0]}",
        "templates": {"Navigation": template_id},
        "composition": composition,
    }
    if variant := row.get("variant"):
        candidate["variant"] = variant
        candidate["target"] += variant.capitalize()
    for entry in row["artifacts"]:
        origin = report_root / entry["path"]
        destination = retained / entry["path"]
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(origin.read_bytes())
    write_json(retained / "candidate.json", row)
    profiles["profiles"].append(candidate)
    write_json(hint_file, hint_records)
    write_json(template_file, templates)
    write_json(CATALOG / "profiles.json", profiles)
    changelog = Path("CHANGELOG.md")
    notes = changelog.read_text(encoding="utf-8")
    entry = (
        f"- Add the observed {browser.name} {row['build']} {platform.label} "
        "navigation recipe."
    )
    write_atomically(
        changelog,
        notes.replace("## Unreleased\n", f"## Unreleased\n\n{entry}\n", 1),
        encoding="utf-8",
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    try:
        report = args.report.resolve()
        row, samples = plan(report)
        print(json.dumps(row, indent=2))
        if args.apply:
            stage(row, samples, report)
    except (KeyError, OSError, TypeError, ValueError) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
