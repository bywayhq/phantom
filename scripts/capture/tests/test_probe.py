from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.capture import probe, run_matrix, snapshot, snapshot_compare

ROOT = Path(__file__).resolve().parents[3]
BASELINE = ROOT / "scripts/capture/baselines/chrome-windows-x64.json"
RETAINED = (
    ROOT
    / "fixtures/client-hints/chrome/156.0.8078.48/windows-11-26200/snapshot-headless-1.txt"
)


class ProbeTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.output = Path(directory.name)
        self.text = RETAINED.read_text(encoding="utf-8")
        self.baseline, self.evidence = probe.read_baseline(
            BASELINE, "windows-x64", self.output
        )

    def sample(self, name, text):
        path = self.output / f"{name}.txt"
        path.write_text(text, encoding="utf-8")
        return probe.read_sample(path, "chrome")

    def report(self, *samples):
        return probe.build_report(
            self.baseline,
            self.evidence,
            list(samples),
            mode="replay",
            output_dir=self.output,
        )

    def test_new_build_with_identical_wire_evidence_reports_version_change(self):
        sample = self.sample(
            "new",
            self.text.replace(
                "client_version=156.0.8078.48", "client_version=157.0.8103.79"
            ),
        )
        report = self.report(sample)
        self.assertEqual(report["layers"]["browser_version"]["status"], "changed")
        for layer in snapshot_compare.LAYERS:
            self.assertEqual(report["layers"][layer]["status"], "match", layer)
        self.assertEqual(
            report["samples"][0]["sha256"],
            hashlib.sha256(sample.artifact.path.read_bytes()).hexdigest(),
        )

    def test_changed_os_label_keeps_the_explicit_baseline(self):
        sample = self.sample(
            "new-label",
            self.text.replace(
                f"operating_system={snapshot_compare.fields(self.text)['operating_system']}",
                "operating_system=Windows 11 25H2 x64 (new runner label)",
            ),
        )
        result = self.report(sample)
        self.assertEqual(result["platform"], "windows-x64")
        self.assertEqual(
            {item["status"] for item in result["layers"].values()}, {"match"}
        )
        with self.assertRaisesRegex(ValueError, "baseline platform"):
            probe.read_baseline(BASELINE, "macos-arm64", self.output)

    def test_second_sample_can_make_layer_unstable(self):
        first = self.sample("first", self.text)
        fields = snapshot_compare.fields(self.text)
        second = self.sample(
            "second",
            self.text.replace(
                f"h2.initial_settings={fields['h2.initial_settings']}",
                "h2.initial_settings=0x0001:42",
            ),
        )
        result = self.report(first, second)["layers"]["h2"]
        self.assertEqual(result["status"], "unstable")
        self.assertEqual(
            [item["status"] for item in result["samples"]], ["match", "changed"]
        )
        self.assertIn(
            "h2.initial_settings", result["samples"][1]["series_differences"][0]
        )

    def test_baseline_sample_instability_is_visible(self):
        report = probe.compare_series(
            "browser_version",
            "chrome",
            [probe.Observation("156.0")],
            [probe.Observation("156.0"), probe.Observation("157.0")],
            capture_error=None,
        )
        self.assertEqual(report["status"], "unstable")
        self.assertEqual(report["baseline_instability"][0]["sample"], 2)

    def test_missing_and_malformed_layers_have_distinct_outcomes(self):
        text = "\n".join(
            line for line in self.text.splitlines() if not line.startswith("h3.")
        )
        self.assertEqual(
            self.report(self.sample("missing", text))["layers"]["h3"]["status"],
            "missing evidence",
        )
        malformed = self.sample(
            "malformed", text + "\nh3.settings_payload_normalized_hex=invalid\n"
        )
        result = self.report(malformed)["layers"]
        self.assertEqual(result["h3"]["status"], "probe failed")
        self.assertEqual(result["tls"]["status"], "match")

    def test_retained_split_quic_filename_is_discoverable(self):
        files = snapshot.split_snapshot(self.text)
        path = self.output / "http3/chrome/156.0.8078.48/windows/quic-client-hello.txt"
        path.parent.mkdir(parents=True)
        path.write_text(files[path.name], encoding="utf-8")
        baseline = self.output / "baseline.json"
        baseline.write_text(
            json.dumps(
                {
                    "format": probe.BASELINE_FORMAT,
                    "browser": "chrome",
                    "browser_build": "156.0.8078.48",
                    "platform": "windows-x64",
                    "fixtures": {
                        "quic_client_hello": path.relative_to(self.output).as_posix()
                    },
                }
            ),
            encoding="utf-8",
        )
        facts, evidence = probe.read_baseline(baseline, "windows-x64", self.output)
        report = probe.build_report(
            facts,
            evidence,
            [probe.read_sample(RETAINED, "chrome")],
            mode="replay",
            output_dir=self.output,
        )
        self.assertEqual(report["layers"]["quic_client_hello"]["status"], "match")
        legacy_report = snapshot_compare.compare(self.text, self.output, "chrome")
        self.assertIn(
            f"compared {path.relative_to(self.output).as_posix()}", legacy_report
        )


class LinuxBaselineTests(unittest.TestCase):
    def test_retained_headed_linux_samples_match_the_linux_baseline(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            baseline, evidence = probe.read_baseline(
                ROOT / "scripts/capture/baselines/chrome-linux-x64.json",
                "linux-x64",
                output,
            )
            samples = [
                probe.read_sample(path, "chrome")
                for path in sorted(
                    (
                        ROOT
                        / "fixtures/snapshots/issue-486/chrome/158.0.8127.88"
                        / "headed-linux-x64"
                    ).glob("snapshot-*.txt")
                )
            ]
            report = probe.build_report(
                baseline, evidence, samples, mode="replay", output_dir=output
            )
        self.assertEqual(len(samples), 3)
        self.assertEqual({s.values["launch_mode"] for s in samples}, {"headful"})
        self.assertEqual(report["platform"], "linux-x64")
        self.assertEqual(
            {name: layer["status"] for name, layer in report["layers"].items()},
            dict.fromkeys(("browser_version", *snapshot_compare.LAYERS), "match"),
        )
        with self.assertRaisesRegex(ValueError, "baseline platform"):
            probe.read_baseline(
                ROOT / "scripts/capture/baselines/chrome-windows-x64.json",
                "linux-x64",
                output,
            )


if __name__ == "__main__":
    unittest.main()


class BrowserDigestTests(unittest.TestCase):
    """A capture started through a launcher script records the real binary."""

    def capture(self, *, binary):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        directory = Path(scratch.name).resolve()
        launcher = directory / "google-chrome"
        launcher.write_bytes(b'#!/bin/sh\nexec "$(dirname "$0")/chrome" "$@"\n')
        executable = directory / "chrome"
        executable.write_bytes(b"\x7fELF browser")
        manifest = directory / "matrix.json"
        manifest.write_text(
            json.dumps(
                {
                    "operating_system": "Ubuntu 24.04.5 LTS x86_64",
                    "repeat": 3,
                    "browsers": {
                        "chrome": {"path": str(launcher), "version": "159.0.8154.112"}
                    },
                    "captures": [
                        {
                            "tool": "snapshot",
                            "browsers": ["chrome"],
                            "output_dir": "samples",
                            "args": ["--headful"],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )

        def not_run(jobs, **_):
            return [run_matrix.JobResult(jobs[0], "failed")], 0.0

        with patch.object(run_matrix, "run_manifest", not_run):
            _, capture, failure = probe.capture_series(
                manifest,
                "chrome",
                directory / "m",
                directory,
                executable if binary else None,
            )
        self.assertEqual(failure, "matrix snapshot job failed")
        digests = {
            "launcher": hashlib.sha256(launcher.read_bytes()).hexdigest(),
            "binary": hashlib.sha256(executable.read_bytes()).hexdigest(),
        }
        return capture, digests

    def test_named_binary_is_the_browser_digest_and_the_launcher_is_kept(self):
        capture, digests = self.capture(binary=True)
        self.assertEqual(
            capture["browser_artifact"],
            {"path": "chrome", "sha256": digests["binary"], "error": None},
        )
        self.assertEqual(
            capture["browser_launcher_artifact"],
            {"path": "google-chrome", "sha256": digests["launcher"], "error": None},
        )
        # The capture still starts the path the manifest names.
        self.assertIn("google-chrome", " ".join(capture["arguments"]))

    def test_without_a_named_binary_the_started_path_is_the_browser_digest(self):
        capture, digests = self.capture(binary=False)
        self.assertEqual(
            capture["browser_artifact"],
            {"path": "google-chrome", "sha256": digests["launcher"], "error": None},
        )
        self.assertNotIn("browser_launcher_artifact", capture)

    def test_unreadable_named_binary_stops_the_capture(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            manifest = root / "matrix.json"
            manifest.write_text(
                json.dumps(
                    {
                        "operating_system": "Ubuntu 24.04.5 LTS x86_64",
                        "repeat": 3,
                        "browsers": {
                            "chrome": {"path": str(root / "x"), "version": "1.2.3.4"}
                        },
                        "captures": [
                            {
                                "tool": "snapshot",
                                "browsers": ["chrome"],
                                "output_dir": "samples",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            with (
                patch.object(run_matrix, "run_manifest") as run,
                self.assertRaisesRegex(ValueError, "cannot read the browser binary"),
            ):
                probe.capture_series(
                    manifest, "chrome", root / "m", root, root / "absent"
                )
            run.assert_not_called()
