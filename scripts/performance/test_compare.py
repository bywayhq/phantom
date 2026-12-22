import tempfile
import unittest
from pathlib import Path

from compare import CLIENTS, CONTROLS, METRICS, check_workload, compare
from run import revision


class ComparisonTests(unittest.TestCase):
    def test_uses_median_across_rounds(self):
        key = ("rust", 256, "linux", 210)
        baseline = {
            key: {i: dict.fromkeys(METRICS, n) for i, n in enumerate([10, 100, 10])}
        }
        candidate = {key: {i: dict.fromkeys(METRICS, 5) for i in range(3)}}
        self.assertEqual(
            [row[-1] for row in compare(baseline, candidate)], [-50] * len(METRICS)
        )

    def test_mismatched_workloads_are_rejected(self):
        with self.assertRaises(ValueError):
            list(compare({"cold": {}}, {"warm": {}}))

    def test_missing_round_is_rejected(self):
        with self.assertRaises(ValueError):
            list(compare({"client": {0: {}}}, {"client": {}}))

    def test_budget_requires_pinned_complete_linux_matrix(self):
        rows = {
            (client, size, "Linux", 410, (0, 1)): dict.fromkeys(range(5))
            for client in CLIENTS | CONTROLS
            for size in (256, 65536, 1048576)
        }
        check_workload(rows)
        key = next(iter(rows))
        del rows[key][0]
        with self.assertRaises(ValueError):
            check_workload(rows)
        del rows[key]
        with self.assertRaises(ValueError):
            check_workload(rows)

    def test_archive_requires_a_complete_commit_id(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            marker = root / "REVISION"
            marker.write_text("abcd", encoding="ascii")
            with self.assertRaises(ValueError):
                revision(root)
            marker.write_text("ab" * 20 + "\n", encoding="ascii")
            self.assertEqual(revision(root), "ab" * 20)
