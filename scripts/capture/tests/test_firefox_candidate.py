"""Firefox catalog candidates are planned and verified from retained samples."""

import hashlib
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from scripts.capture import probe
from scripts.dev import catalog_candidate, firefox_candidate, verify_catalog_candidate

ROOT = Path(__file__).resolve().parents[3]
EVIDENCE = ROOT / "fixtures/snapshots/firefox"
REPORT = EVIDENCE / "162.0.2/probe-macos-arm64/report.json"
ROW_SAMPLES = EVIDENCE / "162.0.2/macos-arm64/samples"
PEER = EVIDENCE / "162.0.2/probe-macos-arm64/verification/peer-snapshot.txt"
MACOS = catalog_candidate.TARGETS["firefox", "macos-arm64"]
USER_AGENT_163 = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:163.0) Gecko/20100101 Firefox/163.0"


def samples(directory, count=3):
    return [
        probe.read_sample(directory / f"snapshot-{index}.txt", "firefox")
        for index in range(1, count + 1)
    ]


def later_release(directory: Path) -> Path:
    """Copy the retained probe run as a capture of Firefox 163.0.

    Only the build and the `User-Agent` change, in every place a sample
    records them, so the run is what a release with an unchanged wire gives.
    """
    work = directory.resolve() / "capture"
    shutil.copytree(REPORT.parent, work)
    report = json.loads((work / "report.json").read_bytes())
    for entry in report["samples"]:
        path = work / entry["path"]
        text = path.read_text(encoding="utf-8")
        text = text.replace(b"162.0".hex(), b"163.0".hex())
        text = text.replace("=162.0.2\n", "=163.0\n")
        path.write_bytes(text.encode())
        entry["sha256"] = hashlib.sha256(text.encode()).hexdigest()
        entry["metadata"]["client_version"] = "163.0"
    baselines, evidence = probe.read_baseline(
        MACOS.baseline.resolve(), MACOS.platform.key, work
    )
    replay = probe.build_report(
        baselines,
        evidence,
        [
            probe.read_sample(work / item["path"], "firefox")
            for item in report["samples"]
        ],
        mode="replay",
        output_dir=work,
    )
    report["layers"] = replay["layers"]
    catalog_candidate.write_json(work / "report.json", report)
    return work / "report.json"


class PlanTests(unittest.TestCase):
    def test_capture_of_the_cataloged_build_verifies_its_row(self):
        row, captured = firefox_candidate.plan(REPORT)
        self.assertEqual(row["action"], "verify")
        self.assertEqual(row["id"], "firefox/162.0.2/macos-15.5-arm64/r1")
        self.assertEqual(row["selector"], "firefox-162-macos")
        self.assertEqual(row["unresolved"], {})
        self.assertEqual(len(captured), 3)
        self.assertTrue(firefox_candidate.eligible(row))

    def test_shared_planner_hands_a_firefox_report_to_this_one(self):
        self.assertEqual(
            catalog_candidate.plan(REPORT)[0], firefox_candidate.plan(REPORT)[0]
        )
        self.assertIs(catalog_candidate.firefox_planner(REPORT), firefox_candidate)
        chrome = ROOT / "fixtures/snapshots/issue-486/chrome/159.0.8154.112/linux-x64"
        self.assertIsNone(catalog_candidate.firefox_planner(chrome / "report.json"))
        with self.assertRaises(ValueError):
            firefox_candidate.plan(chrome / "report.json")

    def test_later_release_with_the_same_wire_plans_a_new_row(self):
        with tempfile.TemporaryDirectory() as directory:
            row, _ = firefox_candidate.plan(later_release(Path(directory)))
        self.assertEqual(row["action"], "add")
        self.assertEqual(row["id"], "firefox/163.0/macos-15.5-arm64/r1")
        self.assertEqual(row["selector"], "firefox-163-macos")
        self.assertEqual(row["reused"], list(catalog_candidate.REUSE))
        self.assertEqual(row["inherited"], list(firefox_candidate.INHERITED))
        self.assertEqual(row["unresolved"], {})
        self.assertEqual(row["observations"]["browser_version"], "changed")

    def test_later_release_stages_a_row_on_the_base_rows_components(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory).resolve()
            report = later_release(work)
            catalog = work / catalog_candidate.CATALOG
            shutil.copytree(ROOT / catalog_candidate.CATALOG, catalog)
            shutil.copyfile(ROOT / "CHANGELOG.md", work / "CHANGELOG.md")
            row, captured = firefox_candidate.plan(report)
            previous = Path.cwd()
            try:
                os.chdir(work)
                catalog_candidate.stage(row, captured, report)
                first = {p: p.read_bytes() for p in work.rglob("*") if p.is_file()}
                # The row now exists with this receipt, so nothing is rewritten.
                firefox_candidate.stage(row, captured, report)
                second = {p: p.read_bytes() for p in work.rglob("*") if p.is_file()}
            finally:
                os.chdir(previous)
            self.assertEqual(first, second)
            profiles = json.loads((catalog / "profiles.json").read_bytes())["profiles"]
            templates = json.loads((catalog / "request-templates.json").read_bytes())
            notes = (work / "CHANGELOG.md").read_text(encoding="utf-8")
            retained = work / "fixtures/snapshots/catalog" / row["evidence_key"]
            receipt = json.loads((retained / "candidate.json").read_bytes())
        by_selector = {item["selector"]: item for item in profiles}
        staged, base = (
            by_selector["firefox-163-macos"],
            by_selector["firefox-162-macos"],
        )
        self.assertEqual(receipt, row)
        self.assertEqual(staged["composition"], base["composition"])
        self.assertEqual(staged["target"], "FirefoxMacos163")
        self.assertEqual(staged["metadata"]["identity"]["build"], "163.0")
        self.assertEqual(sorted(staged["templates"]), sorted(base["templates"]))
        layers = {item["layer"]: item for item in staged["layers"]}
        base_layers = {item["layer"]: item for item in base["layers"]}
        self.assertEqual(sorted(layers), sorted(base_layers))
        for layer in catalog_candidate.REUSE:
            references = layers[layer]["references"]
            self.assertEqual(
                [item["kind"] for item in references], ["Capture"] * 3 + ["Reused"]
            )
            self.assertEqual(references[-1]["build"], "162.0.2")
            self.assertTrue(
                all(
                    item["location"].startswith(
                        f"fixtures/snapshots/catalog/{row['evidence_key']}/samples/"
                    )
                    for item in references[:3]
                )
            )
        # Layers a snapshot does not observe keep the base row's own record.
        for layer in ("Tcp", "Http1", "WebSocket", "ProxyConnect", "ClientHints"):
            self.assertEqual(layers[layer], base_layers[layer])
        by_id = {item["id"]: item for item in templates["templates"]}
        digest = row["evidence_key"][:12]
        for kind, base_template in base["templates"].items():
            template = by_id[staged["templates"][kind]]
            self.assertTrue(template["id"].startswith(f"firefox_macos_{digest}_"))
            self.assertEqual(template["base"], base_template)
            for name, fields in template["values"].items():
                expected = json.loads(
                    json.dumps(by_id[base_template]["values"][name]).replace(
                        "rv:162.0) Gecko/20100101 Firefox/162.0",
                        "rv:163.0) Gecko/20100101 Firefox/163.0",
                    )
                )
                self.assertEqual(fields, expected)
                self.assertIn(
                    {
                        "variant": "Literal",
                        "name": fields[0]["name"],
                        "value": USER_AGENT_163,
                    },
                    fields,
                )
        self.assertNotIn(
            "http3_fields", by_id[staged["templates"]["FetchUpload"]]["values"]
        )
        self.assertIn(
            "- Add the observed Firefox 163.0 macOS arm64 recipe, "
            "selector `firefox-163-macos`.",
            notes,
        )

    def test_headless_samples_are_not_a_candidate(self):
        with tempfile.TemporaryDirectory() as directory:
            report_path = later_release(Path(directory))
            report = json.loads(report_path.read_bytes())
            for entry in report["samples"]:
                path = report_path.parent / entry["path"]
                text = path.read_text(encoding="utf-8").replace(
                    "launch_mode=headful", "launch_mode=headless"
                )
                path.write_bytes(text.encode())
                entry["sha256"] = hashlib.sha256(text.encode()).hexdigest()
                entry["metadata"]["launch_mode"] = "headless"
            catalog_candidate.write_json(report_path, report)
            with self.assertRaisesRegex(ValueError, "single headed"):
                firefox_candidate.plan(report_path)


class AlternativeRaceTests(unittest.TestCase):
    def test_alt_used_on_the_http3_navigation_is_not_a_difference(self):
        captured = samples(ROW_SAMPLES)
        orders = [
            probe.read_evidence(sample, "http3_requests", "firefox").value["next"]
            for sample in captured
        ]
        # The second sample's navigation carries `alt-used`; the others do not.
        self.assertEqual(
            ["alt-used" in order[0] for order in orders], [False, True, False]
        )
        plain = probe.compare_series(
            "http3_requests",
            "firefox",
            [probe.read_evidence(s, "http3_requests", "firefox") for s in captured],
            [probe.read_evidence(captured[0], "http3_requests", "firefox")],
            capture_error=None,
        )
        self.assertEqual(plain["status"], "unstable")
        self.assertEqual(
            firefox_candidate.request_statuses(captured, captured[:1]),
            {"http2_requests": "match", "http3_requests": "match"},
        )

    def test_follow_up_that_first_loaded_over_http2_is_not_a_difference(self):
        # The second Firefox 161.0.1 sample loaded `/next` over HTTP/2 first.
        captured = samples(EVIDENCE / "161.0.1/macos-arm64")
        self.assertIn(
            "next",
            probe.read_evidence(captured[1], "http2_requests", "firefox").value,
        )
        self.assertEqual(
            firefox_candidate.request_statuses(captured, captured[:1]),
            {"http2_requests": "match", "http3_requests": "match"},
        )

    def test_http2_follow_up_with_other_fields_stays_unresolved(self):
        captured = samples(EVIDENCE / "161.0.1/macos-arm64")
        values = captured[1].values
        key = next(
            key
            for key, value in values.items()
            if key.endswith("_field_order")
            and values[key.removesuffix("_field_order")].startswith("protocol:h2")
            and "kind:next" in values[key.removesuffix("_field_order")]
        )
        values[key] = values[key].replace(",priority,te", ",te")
        self.assertIsNone(firefox_candidate.settled_requests(values))
        self.assertEqual(firefox_candidate.request_statuses(captured, captured[:1]), {})

    def test_firefox_162_differs_from_161_on_fetch_and_priority_updates(self):
        new, old = samples(ROW_SAMPLES), samples(EVIDENCE / "161.0.1/macos-arm64")
        self.assertEqual(
            firefox_candidate.request_statuses(new, old[:1]),
            {"http2_requests": "changed", "http3_requests": "changed"},
        )
        self.assertEqual(
            [firefox_candidate.priority_updates(s.values) for s in new],
            [["00753d302c69"]] * 3,
        )
        self.assertEqual(
            [firefox_candidate.priority_updates(s.values) for s in old], [[]] * 3
        )

    def test_snapshot_without_control_frames_has_no_priority_evidence(self):
        retained = probe.read_sample(
            ROOT / "fixtures/http3/firefox/157.0/windows-11-26200/snapshot-1.txt",
            "firefox",
        )
        self.assertIsNone(firefox_candidate.priority_updates(retained.values))


class VerifierTests(unittest.TestCase):
    def setUp(self):
        self.peer = probe.read_fields(PEER.read_text(encoding="utf-8"))
        self.samples = samples(ROW_SAMPLES)

    def test_installed_row_matched_every_sample_of_its_build(self):
        record = json.loads((PEER.parent / "verification.json").read_bytes())
        self.assertEqual(record["status"], "match")
        self.assertEqual(record["candidate_id"], "firefox/162.0.2/macos-15.5-arm64/r1")
        for directory in (ROW_SAMPLES, REPORT.parent / "samples"):
            differences = verify_catalog_candidate.compare_firefox(
                self.peer, samples(directory)
            )
            self.assertEqual(
                {layer: [] for layer in differences}, differences, directory.name
            )
        self.assertIn("h3_priority_updates", differences)
        self.assertIn("h3_fetch_fields", differences)
        self.assertIn("h1_done_fields", differences)

    def test_first_header_block_with_a_table_size_update_is_read(self):
        fields = catalog_candidate.request_fields(self.samples[0].values, "h2", "start")
        self.assertEqual(fields[0], (":method", "GET"))
        self.assertIn(("priority", "u=0, i"), fields)

    def test_a_missing_or_extra_priority_update_is_a_difference(self):
        for count, frames in (("2", ()), ("4", ("00753d302c69", "04753d34"))):
            peer = dict(self.peer)
            peer["quic_connection_0_control_frame_count"] = count
            peer["quic_connection_0_control_frame_3"] = (
                "type:0xf0700,length:4,payload_hex:04753d34"
            )
            differences = verify_catalog_candidate.compare_firefox(peer, self.samples)
            self.assertEqual(
                differences["h3_priority_updates"],
                [{"expected": ("00753d302c69",), "actual": list(frames)}],
            )

    def test_firefox_161_fetch_priority_is_a_difference(self):
        old = samples(EVIDENCE / "161.0.1/macos-arm64")
        differences = verify_catalog_candidate.compare_firefox(self.peer, old)
        for layer in ("h2_fetch_fields", "h3_fetch_fields", "h1_done_fields"):
            self.assertTrue(differences[layer], layer)
        self.assertTrue(differences["h3_priority_updates"])
        for layer in ("tls", "h2", "quic_client_hello", "h3"):
            self.assertEqual(differences[layer], [], layer)

    def test_alt_used_position_is_compared_when_both_runs_have_it(self):
        peer = dict(self.peer)
        key = next(
            key
            for key, value in peer.items()
            if value.startswith("protocol:h3") and "kind:next" in value
        )
        names = [
            bytes.fromhex(
                dict(
                    item.split(":", 1)
                    for item in peer[f"{key}_field_{index}"].split(",")
                )["name_hex"]
            ).decode()
            for index in range(int(peer[f"{key}_field_count"]))
        ]
        # The library's navigation, like the second sample's, has `alt-used`.
        position = names.index("alt-used")
        self.assertEqual(names[position + 1], "referer")
        peer[f"{key}_field_{position}"], peer[f"{key}_field_{position + 1}"] = (
            peer[f"{key}_field_{position + 1}"],
            peer[f"{key}_field_{position}"],
        )
        differences = verify_catalog_candidate.compare_firefox(peer, self.samples)
        # Only the second sample has the field to compare the position with.
        self.assertEqual(len(differences["h3_next_fields"]), 1)


if __name__ == "__main__":
    unittest.main()
