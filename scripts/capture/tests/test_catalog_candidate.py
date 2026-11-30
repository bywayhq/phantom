"""Qualify a retained Chrome candidate and its duplicate-draft lookup."""

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.dev import catalog_candidate, publish_catalog_candidate

ROOT = Path(__file__).resolve().parents[3]
REPORT = ROOT / (
    "fixtures/snapshots/issue-486/chrome/158.0.8127.37/macos-arm64/report.json"
)


class CatalogCandidateTests(unittest.TestCase):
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
            shutil.copyfile(ROOT / "CHANGELOG.md", work / "CHANGELOG.md")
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
                path / "plan.json", {"evidence_key": key, "id": "chrome/test/r1"}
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

    def test_publication_rejects_a_changed_resolved_profile(self):
        key = "a" * 64
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            output = work / "verification"
            output.mkdir()
            plan = {"evidence_key": key, "id": "chrome/test/r1"}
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
