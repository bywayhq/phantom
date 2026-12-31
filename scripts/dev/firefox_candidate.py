"""Plan and stage Firefox desktop catalog candidates.

`catalog_candidate.plan` and `catalog_candidate.stage` hand a Firefox probe
report to this module.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from scripts.capture import probe, snapshot_compare
from scripts.capture.fixture_file import write_atomically

from . import catalog_candidate
from .catalog_candidate import CATALOG, Target, document

# A release version: a major, a minor, and an optional patch.
BUILD = r"[1-9][0-9]{1,3}\.[0-9]{1,2}(?:\.[0-9]{1,2})?"
# Layers a snapshot does not observe. A new row takes them from its base row
# unchanged, with that row's references and limitations.
INHERITED = (
    "Tcp",
    "Udp",
    "Dns",
    "Http1",
    "WebSocket",
    "ProxyConnect",
    "CookiePlacement",
)
H2_PSEUDO = ":method,:path,:authority,:scheme"
H3_PSEUDO = ":method,:scheme,:authority,:path"


def priority_updates(values: dict) -> list[str] | None:
    """The PRIORITY_UPDATE frames on the first QUIC connection's control stream.

    Returns None for a snapshot made before control frames were recorded.
    """
    if "quic_connection_0_control_frame_count" not in values:
        return None
    frames = []
    for index in range(int(values["quic_connection_0_control_frame_count"])):
        frame = dict(
            item.split(":", 1)
            for item in values[f"quic_connection_0_control_frame_{index}"].split(",")
        )
        if frame["type"] == "0xf0700":
            frames.append(frame["payload_hex"])
    return frames


GOAWAY_NO_ERROR = "0000080700000000000000000000000000"


def unused_connection_startup(values: dict, startup: dict | None) -> dict | None:
    """A sample's HTTP/2 startup without the close of an unused connection.

    Firefox sometimes opens two TLS connections for its first navigation and
    sends the request on the second. A snapshot's `h2.` section describes the
    first HTTP/2 connection, which then carries no HEADERS at all: Firefox
    writes its preface, SETTINGS and WINDOW_UPDATE and closes it with
    GOAWAY(last stream 0, NO_ERROR). That GOAWAY ends a connection Firefox
    never used; it is not part of the startup before a request. It is removed
    only when the section's connection carried no HEADERS and the GOAWAY is
    its last frame.
    """
    if startup is None:
        return None
    frames = [
        value for key, value in values.items() if key.startswith("h2.client_frame_")
    ]
    count = int(startup["frame_count"])
    if (
        any(frame.startswith("type:HEADERS,") for frame in frames)
        or count < 2
        or startup.get(f"frame_{count - 1}_hex") != GOAWAY_NO_ERROR
    ):
        return startup
    startup = dict(startup)
    del startup[f"frame_{count - 1}_hex"]
    startup["frame_count"] = str(count - 1)
    return startup


def startup_status(samples, retained) -> str:
    """Probe status of the `h2` layer once unused connections are settled."""
    series = [
        [
            probe.Observation(
                unused_connection_startup(
                    sample.values, snapshot_compare.read_layer(sample.values, "h2")
                )
            )
            for sample in group
        ]
        for group in (samples, retained)
    ]
    return probe.compare_series("h2", "firefox", *series, capture_error=None)["status"]


def settled_requests(values: dict) -> dict[str, dict[str, list[str]]] | None:
    """A sample's request orders without what Firefox's alternative race varies.

    Firefox adds `alt-used` to the HTTP/3 navigation only once it has
    validated the alternative, and it can load the follow-up navigation over
    HTTP/2 first. Neither says anything about what Firefox sends in a request
    of a given kind, so the HTTP/3 navigation is read without `alt-used`, and
    an HTTP/2 follow-up is dropped when it holds the fields of the HTTP/3 one.
    Returns None when an HTTP/2 follow-up holds anything else.
    """
    orders = {
        layer: snapshot_compare.read_layer(values, layer) or {}
        for layer in ("http2_requests", "http3_requests")
    }
    navigation = []
    for order in orders["http3_requests"].get("next", []):
        fields = [name for name in order.split(",") if name != "alt-used"]
        if ",".join(fields[:4]) != H3_PSEUDO:
            return None
        if fields not in navigation:
            navigation.append(fields)
    http3 = dict(orders["http3_requests"])
    if navigation:
        http3["next"] = [",".join(fields) for fields in navigation]
    http2 = dict(orders["http2_requests"])
    expected = [f"{H2_PSEUDO},{','.join(fields[4:])},te" for fields in navigation]
    if any(order not in expected for order in http2.pop("next", [])):
        return None
    return {"http2_requests": http2, "http3_requests": http3}


def request_statuses(samples, retained) -> dict[str, str]:
    """Probe statuses of the HTTP/2 and HTTP/3 request layers, settled."""
    series = [settled_requests(sample.values) for sample in samples]
    old = [settled_requests(sample.values) for sample in retained]
    if any(item is None for item in (*series, *old)):
        return {}
    return {
        layer: probe.compare_series(
            layer,
            "firefox",
            [probe.Observation(item[layer]) for item in series],
            [probe.Observation(item[layer]) for item in old],
            capture_error=None,
        )["status"]
        for layer in ("http2_requests", "http3_requests")
    }


def baseline_samples(target: Target):
    path = target.baseline.resolve()
    config, _ = document(path)
    return [
        probe.read_sample(path.parent / item, "firefox") for item in config["snapshots"]
    ]


def plan(report_path: Path):
    report, artifacts, samples = catalog_candidate.read_capture(report_path)
    target = catalog_candidate.report_target(report)
    if target.browser.key != "firefox":
        raise ValueError("expected a Firefox capture report")
    platform = target.platform
    build = samples[0].values["client_version"]
    operating_system = samples[0].values["operating_system"]
    release = platform.release(operating_system)
    if (
        not re.fullmatch(BUILD, build)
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
    identifier = f"firefox/{build}/{release}/r1"
    profiles, _ = document(CATALOG / "profiles.json")
    selector = f"firefox-{major}-{platform.slug}"
    known_builds = [
        item
        for item in profiles["profiles"]
        if item["metadata"]["browser"] == "Firefox"
        and item["metadata"]["platform"] == platform.catalog
        and item["metadata"]["identity"].get("architecture") == platform.architecture
        and item["metadata"]["identity"].get("build") == build
    ]
    known = next((item for item in known_builds if item["id"] == identifier), None)
    if not known and known_builds:
        if len(known_builds) != 1:
            raise ValueError("multiple catalog rows match the captured Firefox build")
        known = known_builds[0]
    variant = None
    if known:
        identifier = known["id"]
        selector = known["selector"]
    elif any(item["selector"] == selector for item in profiles["profiles"]):
        selector = f"firefox-{build.replace('.', '-')}-{platform.slug}"
        variant = "b" + build.split(".", 1)[1].replace(".", "x")
    observations = {name: item["status"] for name, item in report["layers"].items()}
    statuses = dict(observations)
    retained = baseline_samples(target)
    settled = request_statuses(samples, retained)
    settled["h2"] = startup_status(samples, retained)
    race = sorted(
        layer
        for layer, status in settled.items()
        if status == "match" and statuses[layer] != "match"
    )
    statuses.update(dict.fromkeys(race, "match"))
    reused = [
        layer
        for layer, layers in catalog_candidate.REUSE.items()
        if all(statuses[key] == "match" for key in layers)
    ]
    unresolved = {
        name: statuses[name]
        for name in (*catalog_candidate.STARTUP, *catalog_candidate.REQUESTS, "hints")
        if statuses[name] != "match"
    }
    # The probe's layers do not cover the control stream. A row is only as
    # good as its base when Firefox still states the same priorities.
    updates = [priority_updates(sample.values) for sample in (*samples, *retained)]
    if any(item is None for item in updates):
        unresolved["h3_priority_updates"] = "missing evidence"
    elif any(item != updates[0] for item in updates):
        unresolved["h3_priority_updates"] = "changed"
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
        "changed": [] if known else ["build", "request templates"],
        "reused": [] if known else reused,
        "inherited": [] if known else list(INHERITED),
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
    if race:
        # Why these layers are not unresolved although the probe did not
        # report `match` for them: Firefox's alternative-service race, or a
        # connection it opened and closed unused.
        row["alternative_race_layers"] = race
    return row, samples


def eligible(row) -> bool:
    return not row["unresolved"]


def template_overrides(template, user_agent):
    """The base template's field lists with the captured `User-Agent`."""
    overrides = {}
    for name in ("http1_fields", "http2_fields", "http3_fields"):
        fields = template["values"].get(name)
        if fields is None:
            continue
        literals = [
            field
            for field in fields
            if field.get("name", "").lower() == "user-agent"
            and field["variant"] == "Literal"
        ]
        if len(literals) != 1:
            raise ValueError(f"unexpected User-Agent definition in {name}")
        overrides[name] = [
            {**field, "value": user_agent} if field is literals[0] else dict(field)
            for field in fields
        ]
    return overrides


def stage(row, samples, report_path):
    if row["action"] == "verify":
        return
    if not eligible(row):
        raise ValueError(
            "unresolved wire differences require profile authoring and new verification"
        )
    target = catalog_candidate.report_target(document(report_path)[0])
    platform = target.platform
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
    _, user_agent = catalog_candidate.captured_values(samples)
    template_file = CATALOG / "request-templates.json"
    templates, _ = document(template_file)
    by_id = {item["id"]: item for item in templates["templates"]}
    digest = row["evidence_key"][:12]
    chosen = {}
    for kind, base_template in base["templates"].items():
        name = re.sub(r"(?<!^)(?=[A-Z])", "_", kind).lower()
        template_id = f"{target.component_prefix}_{digest}_{name}"
        templates["templates"].append(
            {
                "id": template_id,
                "base": base_template,
                "values": template_overrides(by_id[base_template], user_agent),
            }
        )
        chosen[kind] = template_id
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
    reuse = {
        "kind": "Reused",
        "location": (CATALOG / "profiles.json").as_posix(),
        "build": base["metadata"]["identity"]["build"],
    }
    base_layers = {item["layer"]: item for item in base["layers"]}
    composition = dict(base["composition"])
    layers = []
    for layer, component in composition.items():
        if layer in row["reused"]:
            layers.append(
                {
                    "layer": layer,
                    "support": "Configured",
                    "references": [*references, reuse],
                }
            )
        elif layer in base_layers:
            # Not observed by a snapshot: the base row's own evidence.
            layers.append(dict(base_layers[layer]))
        elif component is not None:
            raise ValueError(f"base row configures {layer} without a layer record")
    candidate = {
        "id": row["id"],
        "selector": row["selector"],
        "default_context": "Navigation",
        "metadata": {
            "browser": "Firefox",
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
        "layers": layers,
        "target": f"Firefox{platform.catalog}{row['build'].split('.')[0]}",
        "templates": chosen,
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
    catalog_candidate.write_json(retained / "candidate.json", row)
    profiles["profiles"].append(candidate)
    catalog_candidate.write_json(template_file, templates)
    catalog_candidate.write_json(CATALOG / "profiles.json", profiles)
    changelog = Path("CHANGELOG.md")
    notes = changelog.read_text(encoding="utf-8")
    entry = (
        f"- Add the observed Firefox {row['build']} {platform.label} recipe, "
        f"selector `{row['selector']}`."
    )
    write_atomically(
        changelog,
        notes.replace("## Unreleased\n", f"## Unreleased\n\n{entry}\n", 1),
        encoding="utf-8",
    )
