"""Capture or replay browser snapshots against an explicit, report-only baseline."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from . import run_matrix
from .browser_launch import CLIENT_NAMES
from .fixture_file import write_atomically
from .snapshot import FORMAT, problems
from .snapshot_compare import (
    FIXTURE_LAYERS,
    LAYERS,
    REQUEST_LAYERS,
    layer_differences,
    read_layer,
)

REPORT_FORMAT = "phantom-probe-report-v1"
BASELINE_FORMAT = "phantom-probe-baseline-v1"
MAX_SAMPLES = 128
MAX_ARTIFACT_BYTES = 64 * 1024 * 1024
METADATA = (
    "client",
    "client_version",
    "operating_system",
    "captured_at_unix",
    "launch_mode",
    "launch_arguments",
    "firefox_preferences",
    "profile_files",
    "capture_tool",
)
EVIDENCE_ERRORS = (OSError, ValueError, KeyError, IndexError)


@dataclass
class Artifact:
    path: Path
    sha256: str | None = None
    error: str | None = None

    def read(self) -> bytes:
        with self.path.open("rb") as file:
            data = file.read(MAX_ARTIFACT_BYTES + 1)
        if len(data) > MAX_ARTIFACT_BYTES:
            raise ValueError(f"artifact exceeds {MAX_ARTIFACT_BYTES} bytes")
        self.sha256 = hashlib.sha256(data).hexdigest()
        return data

    def describe(self, relative_to: Path) -> dict:
        try:
            path = os.path.relpath(self.path, relative_to)
        except ValueError:
            path = str(self.path.resolve())
        return {
            "path": Path(path).as_posix(),
            "sha256": self.sha256,
            "error": self.error,
        }

    def hash_file(self) -> None:
        try:
            with self.path.open("rb") as file:
                self.sha256 = hashlib.file_digest(file, "sha256").hexdigest()
        except OSError as error:
            self.error = f"{type(error).__name__}: {error}"


@dataclass
class Sample:
    artifact: Artifact
    values: dict[str, str]
    problems: list[str]

    def describe(self, relative_to: Path) -> dict:
        return {
            **self.artifact.describe(relative_to),
            "metadata": {key: self.values.get(key) for key in METADATA},
            "problems": self.problems,
        }


def read_fields(text: str) -> dict[str, str]:
    values = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            if key in values:
                raise ValueError(f"duplicate field {key}")
            values[key] = value
    return values


def unique_object(pairs: list[tuple]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key}")
        result[key] = value
    return result


def read_sample(path: Path, browser: str, *, build: str | None = None) -> Sample:
    artifact = Artifact(path)
    values = {}
    issues = []
    try:
        text = artifact.read().decode("utf-8")
        values = read_fields(text)
        issues = problems(text)
        if values.get("format") != FORMAT:
            raise ValueError(f"expected {FORMAT}")
        if values.get("client") != CLIENT_NAMES[browser]:
            raise ValueError(f"sample client differs from {CLIENT_NAMES[browser]}")
        version = values.get("client_version", "")
        if not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,3}", version):
            raise ValueError("sample has no exact client_version")
        if build is not None and build != version:
            raise ValueError(
                f"sample build {version} differs from declared build {build}"
            )
        for key in ("operating_system", "launch_mode", "launch_arguments"):
            if not values.get(key):
                raise ValueError(f"sample lacks {key}")
    except EVIDENCE_ERRORS as error:
        artifact.error = f"{type(error).__name__}: {error}"
    return Sample(artifact, values, issues)


def read_baseline(path: Path, platform: str, relative_to: Path) -> tuple[dict, dict]:
    artifact = Artifact(path)
    config = json.loads(artifact.read(), object_pairs_hook=unique_object)
    if not isinstance(config, dict) or config.get("format") != BASELINE_FORMAT:
        raise ValueError(f"baseline must use {BASELINE_FORMAT}")
    required = {"format", "browser", "browser_build", "platform"}
    if set(config) not in (required | {"fixtures"}, required | {"snapshots"}):
        raise ValueError(
            "baseline needs browser, browser_build, platform and fixtures or snapshots"
        )
    browser = config["browser"]
    build = config["browser_build"]
    if not isinstance(browser, str) or browser not in CLIENT_NAMES:
        raise ValueError(f"unknown baseline browser {browser!r}")
    if not isinstance(build, str) or not re.fullmatch(
        r"[0-9]+(?:\.[0-9]+){1,3}", build
    ):
        raise ValueError("baseline browser_build must be an exact version")
    if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9_]+)+", platform):
        raise ValueError("platform must be a stable lowercase OS/architecture key")
    if config["platform"] != platform:
        raise ValueError(
            f"baseline platform {config['platform']!r} differs from {platform!r}"
        )
    baseline = {
        **artifact.describe(relative_to),
        "browser": browser,
        "browser_build": build,
        "platform": platform,
    }
    if "snapshots" in config:
        paths = config["snapshots"]
        if not isinstance(paths, list) or not 1 <= len(paths) <= MAX_SAMPLES:
            raise ValueError(
                f"baseline snapshots must contain 1 to {MAX_SAMPLES} paths"
            )
        paths = validate_paths(paths)
        if len({(path.parent / item).resolve() for item in paths}) != len(paths):
            raise ValueError("baseline snapshots must use distinct paths")
        samples = [
            read_sample(path.parent / item, browser, build=build) for item in paths
        ]
        baseline["samples"] = [sample.describe(relative_to) for sample in samples]
        return baseline, {
            layer: [read_evidence(sample, layer, browser) for sample in samples]
            for layer in LAYERS
        }

    fixtures = config["fixtures"]
    if (
        not isinstance(fixtures, dict)
        or not fixtures
        or fixtures.keys() - FIXTURE_LAYERS.keys()
    ):
        raise ValueError("baseline fixtures must name supported layers")
    validate_paths(list(fixtures.values()))
    descriptors = {}
    evidence = {}
    for layer, item in fixtures.items():
        source = Artifact(path.parent / item)
        values = {}
        try:
            values = read_fields(source.read().decode("utf-8"))
            value = read_layer(values, layer, fixture=True)
            layer_differences(layer, value, value, browser)
            evidence[layer] = [Observation(value)]
        except EVIDENCE_ERRORS as error:
            source.error = f"{type(error).__name__}: {error}"
            evidence[layer] = [Observation(error=source.error)]
        descriptors[layer] = {
            **source.describe(relative_to),
            "browser_build": values.get("client_version"),
            "operating_system": values.get("operating_system"),
        }
    baseline["fixtures"] = descriptors
    return baseline, evidence


def validate_paths(paths: list) -> list[str]:
    if any(not isinstance(path, str) or not path for path in paths):
        raise ValueError("baseline artifact paths must be nonempty strings")
    return paths


@dataclass
class Observation:
    value: object = None
    error: str | None = None


def read_evidence(sample: Sample, layer: str, browser: str) -> Observation:
    if sample.artifact.error:
        return Observation(error=sample.artifact.error)
    try:
        value = read_layer(sample.values, layer)
        error = sample.values.get(f"{layer}_error")
        if layer in REQUEST_LAYERS:
            error = next(
                (line for line in sample.problems if line.startswith("request_")), error
            )
        if error:
            return Observation(error=error)
        if value is None and sample.values.get("timed_out") == "true":
            return Observation(error="snapshot timed out before recording the layer")
        if value is not None:
            layer_differences(layer, value, value, browser)
        return Observation(value)
    except EVIDENCE_ERRORS as error:
        return Observation(error=f"{type(error).__name__}: {error}")


def compare_series(
    layer: str,
    browser: str,
    samples: list[Observation],
    baseline: list[Observation],
    *,
    capture_error: str | None,
) -> dict:
    def difference(new, old):
        if layer == "browser_version":
            return [f"retained build {old}, observed build {new}"] if new != old else []
        return layer_differences(layer, new, old, browser)

    old = next((item.value for item in baseline if item.value is not None), None)
    first = next((item.value for item in samples if item.value is not None), None)
    results = []
    for index, item in enumerate(samples, 1):
        from_baseline = (
            difference(item.value, old)
            if item.value is not None and old is not None
            else []
        )
        from_series = (
            difference(item.value, first)
            if item.value is not None and first is not None
            else []
        )
        if item.error:
            status = "probe failed"
        elif item.value is None or old is None:
            status = "missing evidence"
        else:
            status = "changed" if from_baseline else "match"
        results.append(
            {
                "sample": index,
                "status": status,
                "error": item.error,
                "baseline_differences": from_baseline,
                "series_differences": from_series,
            }
        )
    baseline_errors = [item.error for item in baseline if item.error]
    baseline_unstable = [
        {"sample": index, "differences": changes}
        for index, item in enumerate(baseline, 1)
        if item.value is not None
        and old is not None
        and (changes := difference(item.value, old))
    ]
    statuses = {result["status"] for result in results}
    if capture_error or not samples or baseline_errors or "probe failed" in statuses:
        status = "probe failed"
    elif baseline_unstable or any(result["series_differences"] for result in results):
        status = "unstable"
    elif "missing evidence" in statuses or any(item.value is None for item in baseline):
        status = "missing evidence"
    else:
        status = "changed" if "changed" in statuses else "match"
    return {
        "status": status,
        "samples": results,
        "baseline_errors": baseline_errors,
        "baseline_instability": baseline_unstable,
    }


def build_report(
    baseline: dict,
    evidence: dict,
    series: list[Sample],
    *,
    mode: str,
    output_dir: Path,
    capture: dict | None = None,
    capture_error: str | None = None,
) -> dict:
    browser = baseline["browser"]
    return {
        "format": REPORT_FORMAT,
        "mode": mode,
        "browser": browser,
        "platform": baseline["platform"],
        "baseline": baseline,
        "capture": capture,
        "capture_error": capture_error,
        "samples": [sample.describe(output_dir) for sample in series],
        "layers": {
            "browser_version": compare_series(
                "browser_version",
                browser,
                [
                    Observation(
                        sample.values.get("client_version"), sample.artifact.error
                    )
                    for sample in series
                ],
                [Observation(baseline["browser_build"])],
                capture_error=capture_error,
            ),
            **{
                layer: compare_series(
                    layer,
                    browser,
                    [read_evidence(sample, layer, browser) for sample in series],
                    evidence.get(layer, []),
                    capture_error=capture_error,
                )
                for layer in LAYERS
            },
        },
    }


def capture_series(
    manifest: Path,
    browser: str,
    work_dir: Path,
    relative_to: Path,
    browser_binary: Path | None = None,
):
    manifest = manifest.resolve()
    raw = Artifact(manifest)
    jobs = run_matrix.expand_manifest(
        json.loads(raw.read(), object_pairs_hook=unique_object), base=manifest.parent
    )
    if (
        len(jobs) != 1
        or jobs[0].tool.name != "snapshot"
        or jobs[0].browser.name != browser
    ):
        raise ValueError(
            "probe manifest must select one snapshot job for the baseline browser"
        )
    job = jobs[0]
    if job.repeat > MAX_SAMPLES:
        raise ValueError(f"probe allows at most {MAX_SAMPLES} samples")
    if any(path.exists() for path in job.outputs):
        raise ValueError("probe requires a fresh snapshot output directory")
    # The manifest names the path the capture starts. When that is a launcher
    # script, `browser_binary` names the executable the script runs, and the
    # report's browser digest is that executable's.
    started = Artifact(Path(job.browser.path))
    started.hash_file()
    binary = started
    if browser_binary is not None:
        binary = Artifact(browser_binary.resolve())
        binary.hash_file()
        if binary.error:
            raise ValueError(f"cannot read the browser binary: {binary.error}")
    results, wall = run_matrix.run_manifest(
        jobs, work_dir=work_dir, limit=1, retries=0, force=True
    )
    result = results[0]
    capture = run_matrix.results_document(
        results, manifest=manifest, limit=1, wall=wall
    )
    capture["manifest_artifact"] = raw.describe(relative_to)
    capture["browser_artifact"] = binary.describe(relative_to)
    if browser_binary is not None:
        capture["browser_launcher_artifact"] = started.describe(relative_to)
    capture["arguments"] = job.command(sys.executable)
    capture["hosted_runner"] = {
        field: os.environ.get(variable)
        for field, variable in (
            ("image_os", "ImageOS"),
            ("image_version", "ImageVersion"),
            ("source_sha", "GITHUB_SHA"),
            ("run_id", "GITHUB_RUN_ID"),
            ("run_attempt", "GITHUB_RUN_ATTEMPT"),
        )
        if variable in os.environ
    }
    logs = []
    for attempt in result.attempts:
        if attempt.log:
            artifact = Artifact(Path(attempt.log))
            artifact.hash_file()
            logs.append(artifact.describe(relative_to))
    capture["logs"] = logs
    failure = None if result.status == "ok" else f"matrix snapshot job {result.status}"
    return (
        [read_sample(path, browser, build=job.browser.version) for path in job.outputs],
        capture,
        failure,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--platform", required=True, help="stable OS/architecture key")
    parser.add_argument("--output", type=Path, required=True, help="JSON report path")
    modes = parser.add_subparsers(dest="mode", required=True)
    replay = modes.add_parser("replay", help="compare retained snapshots")
    replay.add_argument("samples", type=Path, nargs="+")
    capture = modes.add_parser("capture", help="run one snapshot matrix job")
    capture.add_argument("manifest", type=Path)
    capture.add_argument("--work-dir", type=Path, required=True)
    capture.add_argument(
        "--browser-binary",
        type=Path,
        help="executable that the manifest's browser path starts, when that "
        "path is a launcher script; the report records this file's digest",
    )
    args = parser.parse_args(argv)
    output_dir = args.output.resolve().parent
    try:
        baseline, evidence = read_baseline(args.baseline, args.platform, output_dir)
        browser = baseline["browser"]
        details = None
        error = None
        if args.mode == "capture":
            series, details, error = capture_series(
                args.manifest,
                browser,
                args.work_dir.resolve(),
                output_dir,
                args.browser_binary,
            )
        else:
            if len(args.samples) > MAX_SAMPLES or len(
                {p.resolve() for p in args.samples}
            ) != len(args.samples):
                raise ValueError(f"replay needs up to {MAX_SAMPLES} distinct samples")
            series = [read_sample(path, browser) for path in args.samples]
    except (OSError, TypeError, ValueError) as failure:
        parser.error(str(failure))
    report = build_report(
        baseline,
        evidence,
        series,
        mode=args.mode,
        output_dir=output_dir,
        capture=details,
        capture_error=error,
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    write_atomically(args.output, json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for layer, result in report["layers"].items():
        print(f"{layer}: {result['status']}")
    return int(
        any(result["status"] == "probe failed" for result in report["layers"].values())
    )


if __name__ == "__main__":
    sys.exit(main())
