"""Installed recipe metadata and its link to the original catalog owner."""

import dataclasses
import unittest
from typing import get_type_hints

from phantom_http import (
    Error,
    EvidenceReference,
    LayerEvidence,
    ObservedProfileIdentity,
    PeerProfileIdentity,
    Profile,
    ProfileCatalogEntry,
)
from test_client import PROFILE
from test_compact_profiles import ja3


class ProfileCatalogMetadataTests(unittest.TestCase):
    def test_installed_entries_resolve_ids_and_fixed_selectors_in_order(self):
        entries = Profile.catalog_entries()
        ids = tuple(entry.id for entry in entries)
        self.assertIsInstance(entries, tuple)
        self.assertEqual(ids, tuple(Profile.catalog_ids()))
        self.assertEqual(ids, tuple(sorted(set(ids))))
        self.assertEqual(len({entry.selector for entry in entries}), len(entries))
        for entry in entries:
            with self.subTest(id=entry.id):
                self.assertIsInstance(entry, ProfileCatalogEntry)
                self.assertEqual(Profile.catalog_entry(entry.id), entry)
                self.assertEqual(Profile.catalog_entry(entry.selector), entry)
                self.assertEqual(
                    len({layer.layer for layer in entry.layers}), len(entry.layers)
                )
                self.assertEqual(
                    len(set(entry.available_contexts)), len(entry.available_contexts)
                )
                if entry.default_context is not None:
                    self.assertIn(entry.default_context, entry.available_contexts)

        earlier = Profile.catalog_entry("firefox-157-windows-r2")
        newer = Profile.catalog_entry("firefox-157-windows-r3")
        self.assertEqual(earlier.id, "firefox/157.0/windows-11-26200/r2")
        self.assertEqual(newer.id, "firefox/157.0/windows-11-26200/r3")
        self.assertEqual((earlier.revision, newer.revision), (2, 3))
        for missing in ("CHROME-154-WINDOWS", "chrome-154", "firefox-157-windows"):
            with self.subTest(missing=missing), self.assertRaises(Error) as caught:
                Profile.catalog_entry(missing)
            self.assertEqual(caught.exception.kind, "unknown_profile")

    def test_observed_metadata_preserves_source_builds_and_limits(self):
        entry = Profile.catalog_entry("chrome-154-macos")
        self.assertEqual(entry.id, "chrome/154.0.8037.95/macos-15.5-arm64/r1")
        self.assertEqual(
            (entry.browser, entry.platform, entry.version),
            ("chrome", "macos", "154.0.8037.95"),
        )
        self.assertEqual(
            entry.identity,
            ObservedProfileIdentity(
                "154.0.8037.95", "macos-15.5-arm64", "arm64", "desktop"
            ),
        )
        tcp = entry.evidence("tcp")
        self.assertIsInstance(tcp, LayerEvidence)
        self.assertEqual(tcp.support, "configured")
        self.assertEqual(tcp.limitations, ("Only keepalive idle time is set",))
        self.assertEqual(
            tcp.references,
            (
                EvidenceReference(
                    "source",
                    "https://chromium.googlesource.com/chromium/src/+/154.0.8037.58/net/socket/tcp_socket_posix.cc",
                    "154.0.8037.58",
                ),
                EvidenceReference(
                    "recipe",
                    "crates/phantom-profile/src/browser/chrome.rs",
                    "154.0.8037.95",
                ),
            ),
        )
        self.assertEqual(
            entry.evidence("udp"), LayerEvidence("udp", "unavailable", (), ())
        )
        self.assertIs(entry.evidence("tcp"), tcp)

    def test_partial_recipes_keep_absence_and_peer_provenance_distinct(self):
        firefox = Profile.catalog_entry("firefox-156-android")
        self.assertEqual(firefox.identity.environment, "emulator")
        self.assertIsNone(firefox.identity.architecture)
        self.assertEqual(firefox.evidence("tcp_tls").support, "configured")
        self.assertEqual(firefox.evidence("http3").support, "unavailable")
        hints = firefox.evidence("client_hints")
        self.assertEqual(hints.support, "intentionally_absent")
        self.assertEqual(hints.references[0].kind, "recipe")

        peer = Profile.catalog_entry("chrome-155-linux")
        self.assertEqual((peer.browser, peer.platform), ("chrome", "linux"))
        self.assertEqual(
            peer.identity,
            PeerProfileIdentity(
                "httpcloak",
                "3a426f92c44af452a249b388a16ae3720097e50a",
                "chrome-155-linux",
                "155.0.0.0",
            ),
        )
        self.assertEqual(peer.version, peer.identity.release)
        self.assertEqual(
            [
                (source.kind, source.build)
                for source in peer.evidence("tcp_tls").references
            ],
            [("external_source", "1.7.3"), ("peer_capture", "1.7.3")],
        )

    def test_contexts_match_catalog_selection(self):
        entry = Profile.catalog_entry("chrome-154-windows")
        self.assertEqual(entry.default_context, "navigation")
        self.assertEqual(
            entry.available_contexts,
            ("navigation", "fetch_no_store", "fetch", "fetch_upload"),
        )
        browser = Profile.browser(entry.selector)
        default = Profile.from_catalog(entry.id, context=entry.default_context)
        self.assertEqual(browser.export_json(), default.export_json())
        for record in Profile.catalog_entries():
            for context in record.available_contexts:
                with self.subTest(profile=record.id, context=context):
                    selected = Profile.from_catalog(record.id, context=context)
                    self.assertEqual(selected.catalog_metadata, record)

        partial = Profile.catalog_entry("firefox-156-android")
        self.assertIsNone(partial.default_context)
        self.assertEqual(partial.available_contexts, ())
        raw = Profile.from_catalog(partial.selector)
        self.assertEqual(raw.catalog_metadata, partial)
        with self.assertRaises(Error) as caught:
            Profile.browser(partial.selector)
        self.assertEqual(caught.exception.kind, "context_unavailable")
        with self.assertRaises(Error) as caught:
            Profile.from_catalog(partial.id, context="navigation")
        self.assertEqual(caught.exception.kind, "context_unavailable")
        with self.assertRaises(Error) as caught:
            Profile.from_catalog(entry.id, context="unknown")
        self.assertEqual(caught.exception.kind, "invalid_context")

    def test_independent_profiles_do_not_inherit_catalog_evidence(self):
        profile = Profile.from_catalog(PROFILE)
        self.assertEqual(profile.catalog_metadata, Profile.catalog_entry(PROFILE))
        declared = Profile.from_declaration(
            {"base": PROFILE, "context": "fetch", "overrides": {}}
        )
        self.assertEqual(declared.inspect()["resolved_id"], PROFILE)
        for custom in (
            declared,
            Profile.import_json(profile.export_json()),
            Profile.import_ja3(ja3(), base=profile).profile,
        ):
            with self.subTest(profile=custom):
                self.assertIsNone(custom.catalog_id)
                self.assertIsNone(custom.catalog_metadata)

    def test_metadata_graph_is_frozen_and_hashable(self):
        entry = Profile.catalog_entry(PROFILE)
        self.assertEqual(hash(entry), hash(Profile.catalog_entry(entry.selector)))
        tcp = entry.evidence("tcp_tls")
        self.assertIsInstance(entry.layers, tuple)
        self.assertIsInstance(tcp.references, tuple)
        self.assertIsInstance(tcp.limitations, tuple)
        for owner, attribute, replacement in (
            (entry, "selector", "different"),
            (entry.identity, "build", "different"),
            (tcp, "support", "unavailable"),
            (tcp.references[0], "location", "different"),
        ):
            with (
                self.subTest(attribute=attribute),
                self.assertRaises(dataclasses.FrozenInstanceError),
            ):
                setattr(owner, attribute, replacement)
            self.assertTrue(get_type_hints(type(owner)))
