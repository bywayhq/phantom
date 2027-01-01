import unittest
from types import SimpleNamespace

from scripts.dev.wire_checks import wire_checks

BROWSER = {
    "quic_connection_count": "1",
    "quic_connection_0_initial_datagram_0": (
        "size:1250,version:0x00000001,destination_cid_length:8,source_cid_length:0"
    ),
    "quic_connection_0_initial_frames_0": (
        "crypto:0:60,ping,crypto:900:100,padding:10"
    ),
    "quic_connection_0_control_frame_0": "type:0x4,length:1,payload_hex:00",
    "quic_connection_0_control_frame_1": "type:0x40,length:1,payload_hex:61",
    "quic_connection_0_control_frame_2": (
        "type:0xf0700,length:7,payload_hex:00753d302c2069"
    ),
}


class WireCheckTests(unittest.TestCase):
    def check(self, candidate, browser="chrome"):
        return wire_checks(candidate, [SimpleNamespace(values=BROWSER)], browser)

    def test_the_browser_matches_itself(self):
        differences, gaps, unchecked = self.check(BROWSER)
        self.assertEqual(
            differences,
            {
                "quic_first_datagram": [],
                "quic_initial_layout": [],
                "h3_control_frames": [],
            },
        )
        self.assertEqual(gaps, {})
        self.assertEqual(unchecked, [])

    def test_datagram_shape_and_missing_control_frames_fail(self):
        candidate = dict(BROWSER)
        candidate["quic_connection_0_initial_datagram_0"] = (
            "size:1200,version:0x00000001,destination_cid_length:20,source_cid_length:0"
        )
        del candidate["quic_connection_0_control_frame_1"]
        candidate["quic_connection_0_initial_frames_0"] = "crypto:0:1000,padding:10"
        differences, gaps, _ = self.check(candidate)
        self.assertTrue(differences["quic_first_datagram"])
        self.assertTrue(differences["h3_control_frames"])
        self.assertTrue(differences["quic_initial_layout"])
        self.assertEqual(gaps, {})

    def test_a_firefox_layout_difference_stays_a_known_gap(self):
        candidate = dict(BROWSER)
        candidate["quic_connection_0_initial_frames_0"] = "crypto:0:1000,padding:10"
        differences, gaps, _ = self.check(candidate, "firefox")
        self.assertNotIn("quic_initial_layout", differences)
        self.assertTrue(gaps["quic_initial_layout"])

    def test_checks_without_retained_evidence_are_named(self):
        differences, gaps, unchecked = wire_checks(
            BROWSER, [SimpleNamespace(values={})], "chrome"
        )
        self.assertEqual((differences, gaps), ({}, {}))
        self.assertEqual(
            unchecked,
            ["quic_first_datagram", "quic_initial_layout", "h3_control_frames"],
        )
