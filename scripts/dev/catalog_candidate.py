"""Stage one Chrome desktop catalog candidate from a verified probe report."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path

from scripts.capture import probe, snapshot_compare
from scripts.capture.fixture_file import write_atomically

CATALOG = Path("crates/phantom-profile/catalog")
BASELINE = Path("scripts/capture/baselines/chrome-macos-arm64.json")
BASE_SELECTOR = "chrome-156-macos"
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
PLATFORM = "macos-arm64"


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
    if (
        report["format"] != probe.REPORT_FORMAT
        or report["mode"] != "capture"
        or report["platform"] != PLATFORM
        or report["browser"] != "chrome"
        or report["capture_error"] is not None
    ):
        raise ValueError("expected a successful macOS arm64 Chrome capture report")
    directory = path.parent.resolve()
    capture = report["capture"]
    baselines, evidence = probe.read_baseline(BASELINE.resolve(), PLATFORM, directory)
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
        sample = probe.read_sample(sample_artifact.path, "chrome")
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


def plan(report_path: Path):
    report, artifacts, samples = read_capture(report_path)
    build = samples[0].values["client_version"]
    match = re.fullmatch(
        r"macOS ([0-9]+(?:\.[0-9]+){1,2}) arm64", samples[0].values["operating_system"]
    )
    if (
        not re.fullmatch(r"[1-9][0-9]{0,5}(?:\.[0-9]+){3}", build)
        or match is None
        or any(
            sample.values["client_version"] != build
            or sample.values["operating_system"] != match[0]
            or sample.values["launch_mode"] != "headful"
            for sample in samples
        )
    ):
        raise ValueError("samples do not identify a single headed macOS arm64 row")
    major = build.split(".")[0]
    identifier = f"chrome/{build}/macos-{match[1]}-arm64/r1"
    profiles, _ = document(CATALOG / "profiles.json")
    selector = f"chrome-{major}-macos"
    known_builds = [
        item
        for item in profiles["profiles"]
        if item["metadata"]["browser"] == "Chrome"
        and item["metadata"]["platform"] == "Macos"
        and item["metadata"]["identity"].get("architecture") == "arm64"
        and item["metadata"]["identity"].get("build") == build
    ]
    known = next((item for item in known_builds if item["id"] == identifier), None)
    if not known and known_builds:
        if len(known_builds) != 1:
            raise ValueError("multiple catalog rows match the captured Chrome build")
        known = known_builds[0]
    variant = None
    if known:
        identifier = known["id"]
        selector = known["selector"]
    elif any(item["selector"] == selector for item in profiles["profiles"]):
        selector = f"chrome-{build.replace('.', '-')}-macos"
        variant = "b" + build.split(".", 1)[1].replace(".", "x")
    statuses = {name: item["status"] for name, item in report["layers"].items()}
    reused = [
        layer
        for layer, observations in REUSE.items()
        if all(statuses[key] == "match" for key in observations)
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
        "platform_release": f"macos-{match[1]}-arm64",
        "build": build,
        "evidence_key": key,
        "changed": [] if known else ["build", "client_hints", "navigation template"],
        "reused": [] if known else reused,
        "unresolved": unresolved,
        "observations": statuses,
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
            if field_name == "sec-fetch-dest":
                overrides[name].append(
                    {
                        "variant": "Caller",
                        "name": "Referer" if name == "http1_fields" else "referer",
                        "required": False,
                    }
                )
    return overrides


def stage(row, samples, report_path):
    if row["action"] == "verify":
        return
    if not eligible(row):
        raise ValueError(
            "unresolved wire differences require profile authoring and new verification"
        )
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
        item for item in profiles["profiles"] if item["selector"] == BASE_SELECTOR
    )
    hints, user_agent = captured_values(samples)
    hint_file = CATALOG / "client-hints-components.json"
    template_file = CATALOG / "request-templates.json"
    hint_records, _ = document(hint_file)
    templates, _ = document(template_file)
    digest = row["evidence_key"][:12]
    hint_id, template_id = (
        f"chrome_macos_{digest}_hints",
        f"chrome_macos_{digest}_navigation",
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
            "browser": "Chrome",
            "platform": "Macos",
            "revision": 1,
            "identity": {
                "kind": "Observed",
                "build": row["build"],
                "platform_release": row["platform_release"],
                "architecture": "arm64",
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
        "target": f"ChromeMacos{row['build'].split('.')[0]}",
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
    entry = f"- Add the observed Chrome {row['build']} macOS arm64 navigation recipe."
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
