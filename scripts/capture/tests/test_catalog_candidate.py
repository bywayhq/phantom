"""Qualify a retained Chrome candidate and its duplicate-draft lookup."""

import hashlib
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.capture import probe
from scripts.dev import (
    catalog_candidate,
    publish_catalog_candidate,
    verify_catalog_candidate,
)

ROOT = Path(__file__).resolve().parents[3]
REPORT = ROOT / (
    "fixtures/snapshots/issue-486/chrome/158.0.8127.37/macos-arm64/report.json"
)
PATCH_REPORT = REPORT.parents[2] / "158.0.8127.88/macos-arm64/report.json"


class CatalogCandidateTests(unittest.TestCase):
    def test_known_build_with_fresh_evidence_uses_declared_profile(self):
        row, samples = catalog_candidate.plan(REPORT)
        # A recapture has different sample digests and no matching receipt.
        row["evidence_key"] = "0" * 64
        catalog_candidate.stage(row, samples, REPORT)
        self.assertEqual(row["action"], "verify")
        self.assertEqual(row["selector"], "chrome-158-macos")

    def test_new_patch_build_gets_a_distinct_selector(self):
        profiles, _ = catalog_candidate.document(
            ROOT / catalog_candidate.CATALOG / "profiles.json"
        )
        profiles["profiles"] = [
            item
            for item in profiles["profiles"]
            if item["metadata"]["identity"].get("build") != "158.0.8127.88"
        ]
        with tempfile.TemporaryDirectory() as directory:
            catalog = Path(directory)
            catalog_candidate.write_json(catalog / "profiles.json", profiles)
            with patch.object(catalog_candidate, "CATALOG", catalog):
                row, _ = catalog_candidate.plan(PATCH_REPORT)
        self.assertEqual(row["action"], "add")
        self.assertEqual(row["selector"], "chrome-158-0-8127-88-macos")
        self.assertEqual(row["variant"], "b0x8127x88")

    def test_peer_settings_ack_may_precede_the_first_request(self):
        _, samples = catalog_candidate.plan(REPORT)
        observed = samples[0].values
        candidate = {
            **observed,
            "h2.frame_count": "3",
            "h2.frame_1_hex": "000000040100000000",
            "h2.frame_2_hex": observed["h2.frame_1_hex"],
        }
        compare = verify_catalog_candidate.compare
        self.assertFalse(any(compare(candidate, samples).values()))
        changed_window = {**candidate, "h2.frame_2_hex": "00000408000000000000ef0002"}
        self.assertTrue(compare(changed_window, samples)["h2"])
        malformed_ack = {**candidate, "h2.frame_1_hex": "000000040100000001"}
        self.assertTrue(compare(malformed_ack, samples)["h2"])
        missing_ack = {
            key: value
            for key, value in observed.items()
            if value != "type:SETTINGS,flags:0x01,stream:0"
        }
        self.assertTrue(compare(missing_ack, samples)["h2"])

    def test_headless_samples_expect_the_headed_user_agent(self):
        _, samples, browser = verify_catalog_candidate.read_catalog_samples(
            "chrome-158-windows",
            ROOT / "fixtures/snapshots/issue-486/chrome/158.0.8127.89/windows-x64",
        )
        observed = samples[0].values
        self.assertEqual(observed["launch_mode"], "headless")
        # Samples retain field bytes as hexadecimal.
        headed = {
            key: value.replace(b" HeadlessChrome/".hex(), b" Chrome/".hex())
            for key, value in observed.items()
        }
        headed["launch_mode"] = "installed-library"
        self.assertNotEqual(headed, {**observed, "launch_mode": "installed-library"})
        compare = verify_catalog_candidate.compare
        fields = ("h2_start_fields", "h3_next_fields", "h1_plain_fields")
        matched = compare(headed, samples, browser)
        self.assertEqual([matched[name] for name in fields], [[], [], []])
        # A library that names the headless product does not match.
        headless = compare(
            {**observed, "launch_mode": "installed-library"}, samples, browser
        )
        self.assertTrue(all(headless[name] for name in fields))

    def test_headed_edge_samples_match_the_headless_row(self):
        row = ROOT / "fixtures/snapshots/issue-486/edge/157.0.4341.60"
        _, headless, browser = verify_catalog_candidate.read_catalog_samples(
            "edge-157-windows", row / "windows-x64"
        )
        _, headed, _ = verify_catalog_candidate.read_catalog_samples(
            "edge-157-windows", row / "headed-windows-x64"
        )
        self.assertEqual({s.values["launch_mode"] for s in headless}, {"headless"})
        self.assertEqual({s.values["launch_mode"] for s in headed}, {"headful"})
        for sample in headed:
            differences = verify_catalog_candidate.compare(
                sample.values, headless, browser
            )
            self.assertFalse(any(differences.values()), differences)

    def test_linux_row_sends_the_hints_of_installed_chrome(self):
        samples = [
            probe.read_sample(
                ROOT
                / "fixtures/snapshots/issue-486/chrome/158.0.8127.88"
                / f"headed-linux-x64/snapshot-{index}.txt",
                "chrome",
            )
            for index in range(1, 4)
        ]
        self.assertEqual({s.values["launch_mode"] for s in samples}, {"headful"})
        hints, user_agent = catalog_candidate.captured_values(samples)
        self.assertIn(" Chrome/158.0.0.0 ", user_agent)
        components, _ = catalog_candidate.document(
            ROOT / catalog_candidate.CATALOG / "client-hints-components.json"
        )
        row = next(
            item
            for item in components["components"]
            if item["id"] == "chrome_linux_158_client_hints"
        )
        # Chrome for Testing omits the "Google Chrome" brand; the row does not.
        self.assertEqual(row["values"]["hints"], hints)

    def test_follow_up_observed_on_http2_is_verified(self):
        report = REPORT.parents[2] / "157.0.8103.78/release-macos-arm64/report.json"
        _, samples = catalog_candidate.plan(report)
        compare = verify_catalog_candidate.compare
        observed_on_http2 = samples[1].values
        self.assertEqual(compare(observed_on_http2, samples)["h2_next_fields"], [])
        expected = compare(samples[0].values, samples)
        self.assertTrue(expected["h2_next_fields"])
        self.assertEqual(len(expected["h3_next_fields"]), 1)
        self.assertIn(
            ("referer", "https://server.phantom.test:<port>/next?run=<token>"),
            expected["h3_next_fields"][0]["expected"],
        )

    def test_pinned_capture_stages_one_byte_identical_candidate(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            with self.subTest(replay="original evidence"):
                row, samples = catalog_candidate.plan(REPORT)
                self.assertTrue(catalog_candidate.eligible(row))
                self.assertEqual(row["build"], "158.0.8127.37")
                self.assertEqual(len(samples), 3)
            shutil.copytree(
                ROOT / catalog_candidate.CATALOG, work / catalog_candidate.CATALOG
            )
            # Exercise new staging even once this evidence's profile is in the catalog.
            prefix = f"chrome_macos_{row['evidence_key'][:12]}"
            for filename, collection, entry in (
                ("profiles.json", "profiles", row["id"]),
                ("client-hints-components.json", "components", f"{prefix}_hints"),
                ("request-templates.json", "templates", f"{prefix}_navigation"),
            ):
                path = work / catalog_candidate.CATALOG / filename
                doc = json.loads(path.read_bytes())
                doc[collection] = [
                    item for item in doc[collection] if item["id"] != entry
                ]
                catalog_candidate.write_json(path, doc)
            shutil.copyfile(ROOT / "CHANGELOG.md", work / "CHANGELOG.md")
            with patch.object(
                catalog_candidate, "CATALOG", work / catalog_candidate.CATALOG
            ):
                row, samples = catalog_candidate.plan(REPORT)
            previous = Path.cwd()
            try:
                os.chdir(work)
                catalog_candidate.stage(row, samples, REPORT)
                first = {
                    path: path.read_bytes()
                    for path in work.rglob("*")
                    if path.is_file()
                }
                catalog_candidate.stage(row, samples, REPORT)
                self.assertEqual(
                    first,
                    {
                        path: path.read_bytes()
                        for path in work.rglob("*")
                        if path.is_file()
                    },
                )
                entries = json.loads(
                    (catalog_candidate.CATALOG / "profiles.json").read_bytes()
                )["profiles"]
                self.assertEqual(sum(item["id"] == row["id"] for item in entries), 1)
            finally:
                os.chdir(previous)

    def test_matching_receipt_reuses_existing_draft_without_writing(self):
        key = "a" * 64
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            catalog_candidate.write_json(
                path / "plan.json",
                {"evidence_key": key, "id": "chrome/test/r1", "action": "add"},
            )
            catalog_candidate.write_json(
                path / "verification.json",
                {
                    "status": "match",
                    "candidate_id": "chrome/test/r1",
                    "evidence_key": key,
                },
            )
            url = "https://github.com/bywayhq/phantom/pull/123"
            with patch.object(publish_catalog_candidate, "run") as run:
                run.return_value = json.dumps(
                    [{"url": url, "isCrossRepository": False}]
                )
                self.assertEqual(
                    publish_catalog_candidate.publish(path, "main", "bywayhq/phantom"),
                    url,
                )
                run.assert_called_once_with(
                    "gh",
                    "pr",
                    "list",
                    "--repo",
                    "bywayhq/phantom",
                    "--state",
                    "all",
                    "--head",
                    f"automation/catalog/{key}",
                    "--limit",
                    "5",
                    "--json",
                    "url,isCrossRepository",
                )
            catalog_candidate.write_json(
                path / "verification.json",
                {
                    "status": "different",
                    "candidate_id": "chrome/test/r1",
                    "evidence_key": key,
                },
            )
            with patch.object(publish_catalog_candidate, "run") as run:
                with self.assertRaisesRegex(ValueError, "comparison"):
                    publish_catalog_candidate.publish(path, "main", "bywayhq/phantom")
                run.assert_not_called()

            plan, _ = catalog_candidate.document(path / "plan.json")
            plan["action"] = "verify"
            catalog_candidate.write_json(path / "plan.json", plan)
            verification, _ = catalog_candidate.document(path / "verification.json")
            verification["status"] = "match"
            catalog_candidate.write_json(path / "verification.json", verification)
            with patch.object(publish_catalog_candidate, "run") as run:
                with self.assertRaisesRegex(ValueError, "new catalog row"):
                    publish_catalog_candidate.publish(path, "main", "bywayhq/phantom")
                run.assert_not_called()

    def test_publication_rejects_a_changed_resolved_profile(self):
        key = "a" * 64
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            output = work / "verification"
            output.mkdir()
            plan = {"evidence_key": key, "id": "chrome/test/r1", "action": "add"}
            catalog_candidate.write_json(output / "plan.json", plan)
            catalog_candidate.write_json(
                work / "fixtures" / "snapshots" / "catalog" / key / "candidate.json",
                plan,
            )
            (output / "peer-snapshot.txt").write_bytes(b"")
            (output / "resolved-profile.json").write_bytes(b"changed")
            empty_sha256 = (
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            )
            catalog_candidate.write_json(
                output / "verification.json",
                {
                    "status": "match",
                    "candidate_id": plan["id"],
                    "evidence_key": key,
                    "peer_snapshot": {"sha256": empty_sha256},
                    "resolved_profile": {"sha256": empty_sha256},
                },
            )
            previous = Path.cwd()
            try:
                os.chdir(work)
                with (
                    patch.object(publish_catalog_candidate, "run", return_value="[]"),
                    self.assertRaisesRegex(ValueError, "resolved-profile.json"),
                ):
                    publish_catalog_candidate.publish(output, "main", "bywayhq/phantom")
            finally:
                os.chdir(previous)

    def test_new_draft_links_to_evidence_at_the_pushed_commit(self):
        key = "a" * 64
        commit = "b" * 40
        url = "https://github.com/bywayhq/phantom/pull/123"
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            output = work / "verification"
            retained = work / publish_catalog_candidate.FIXTURES / key
            plan = {
                "evidence_key": key,
                "id": "chrome/test/r1",
                "action": "add",
                "build": "158.0.8127.88",
                "selector": "chrome-158-0-8127-88-macos",
                "changed": ["build"],
                "reused": ["TcpTls"],
                "source": {"run_id": "123"},
            }
            catalog_candidate.write_json(output / "plan.json", plan)
            catalog_candidate.write_json(retained / "candidate.json", plan)
            for filename in ("peer-snapshot.txt", "resolved-profile.json"):
                (output / filename).write_bytes(b"evidence")
            artifact = {"sha256": hashlib.sha256(b"evidence").hexdigest()}
            catalog_candidate.write_json(
                output / "verification.json",
                {
                    "status": "match",
                    "candidate_id": plan["id"],
                    "evidence_key": key,
                    "peer_snapshot": artifact,
                    "resolved_profile": artifact,
                },
            )
            previous = Path.cwd()
            try:
                os.chdir(work)
                responses = ["[]", "", "", "", "", commit, "[]", url]
                with patch.object(
                    publish_catalog_candidate, "run", side_effect=responses
                ):
                    result = publish_catalog_candidate.publish(
                        output, "main", "bywayhq/phantom"
                    )
            finally:
                os.chdir(previous)
            self.assertEqual(result, url)
            body = (output / "draft.md").read_text(encoding="utf-8")
            evidence = (
                f"https://github.com/bywayhq/phantom/blob/{commit}/"
                f"{publish_catalog_candidate.FIXTURES.as_posix()}/{key}"
            )
            for filename in (
                "README.md",
                "report.json",
                "verification.json",
                "resolved-profile.json",
            ):
                self.assertIn(f"]({evidence}/{filename})", body)
            guide_path = retained / "README.md"
            self.assertNotIn(b"\r\n", guide_path.read_bytes())
            guide = guide_path.read_text(encoding="utf-8")
            self.assertIn("https://github.com/bywayhq/phantom/actions/runs/123", guide)
            self.assertIn("python -m scripts.dev.verify_catalog_candidate", guide)
