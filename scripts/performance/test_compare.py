import unittest

from compare import METRICS, compare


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
