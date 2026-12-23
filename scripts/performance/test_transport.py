import unittest

from transport import summarize


class TransportTests(unittest.TestCase):
    def test_protocol_runs_share_percentile_and_memory_units(self):
        samples = list(range(256, 0, -1))
        row = summarize(
            {"first_ns": 123, "requests_per_second": 456, "samples_ns": samples}, 789
        )
        self.assertEqual(row["first_ns"], 123)
        self.assertEqual(row["p50_ns"], 128.5)
        self.assertEqual(row["p99_ns"], 254)
        self.assertEqual(row["sampled_peak_rss"], 789)

    def test_partial_or_invalid_runs_cannot_be_reported(self):
        valid = {"first_ns": 10, "requests_per_second": 20, "samples_ns": [1] * 256}
        for change in (
            {"samples_ns": [1] * 255},
            {"samples_ns": [0] * 256},
            {"first_ns": -1},
            {"requests_per_second": float("nan")},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                summarize(valid | change, 100)
        with self.assertRaises(ValueError):
            summarize(valid, 0)
