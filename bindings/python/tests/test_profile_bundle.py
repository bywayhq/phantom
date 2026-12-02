"""Offline bundle import and client ownership through the native parser."""

import hashlib
import json
import unittest
from collections.abc import Mapping
from dataclasses import FrozenInstanceError
from unittest.mock import patch

from phantom_http import Client, Profile, ProfileBundle, ProfileError, ProfileProvenance
from test_client import PROFILE, server
from test_upload_errors import FACADE


def envelope(entries, *, revision=7):
    return {
        "format": "phantom.profile-bundle",
        "version": 1,
        "id": "private/bundle",
        "revision": revision,
        "profiles": entries,
    }


def entry(name, document, provenance=()):
    return {"name": name, "document": document, "provenance": provenance}


class ProfileBundleFacadeTests(unittest.TestCase):
    def test_facade_keeps_immutable_values_and_forwards_original_bytes(self):
        native = object()
        document = b"\nsecret\n"
        with patch.object(
            FACADE._native,
            "parse_profile_bundle",
            return_value=(
                "private/bundle",
                7,
                "digest",
                [("private/entry", native, [("private source", "private revision")])],
            ),
            create=True,
        ) as parse:
            from _phantom_upload_error_control._profile_bundle import ProfileBundle

            for invalid in ("secret", bytearray(document), memoryview(document)):
                with self.subTest(type=type(invalid)), self.assertRaises(TypeError):
                    ProfileBundle.from_json(invalid)
            parse.assert_not_called()
            bundle = ProfileBundle.from_json(document)

        self.assertIs(parse.call_args.args[0], document)
        self.assertIs(bundle["private/entry"]._native, native)
        self.assertIs(bundle["private/entry"], bundle["private/entry"])
        self.assertNotIn("private", repr(bundle))
        with self.assertRaises(FrozenInstanceError):
            bundle.revision = 8
        with self.assertRaises(TypeError):
            bundle["new"] = bundle["private/entry"]
        (reference,) = bundle.provenance("private/entry")
        self.assertNotIn("private", repr(reference))
        with self.assertRaises(FrozenInstanceError):
            reference.source = "changed"


class ProfileBundleTests(unittest.TestCase):
    def test_round_trip_exact_names_sorted_iteration_and_byte_digest(self):
        original = Profile.from_catalog(PROFILE, context="fetch")
        document = original.describe()
        references = [{"source": "file:///offline-only", "revision": "publisher-1"}]
        data = json.dumps(
            envelope([entry("z/profile", document, references), entry("a", document)]),
            indent=2,
        ).encode()
        bundle = ProfileBundle.from_json(data)
        self.assertIsInstance(bundle, Mapping)
        self.assertEqual((bundle.id, bundle.revision), ("private/bundle", 7))
        self.assertEqual(bundle.sha256, hashlib.sha256(data).hexdigest())
        self.assertNotEqual(ProfileBundle.from_json(data + b"\n").sha256, bundle.sha256)
        self.assertEqual(len(bundle), 2)
        self.assertEqual(list(bundle), ["a", "z/profile"])
        self.assertIsNone(bundle["z/profile"].catalog_id)
        self.assertEqual(bundle["z/profile"].export_json(), original.export_json())
        self.assertEqual(
            bundle.provenance("z/profile"),
            (ProfileProvenance("file:///offline-only", "publisher-1"),),
        )
        self.assertEqual(bundle.provenance("a"), ())
        for missing in (PROFILE, "Z/profile"):
            with self.subTest(name=missing):
                with self.assertRaises(KeyError):
                    bundle[missing]
                with self.assertRaises(KeyError):
                    bundle.provenance(missing)

    def test_owned_profiles_can_select_a_named_client_context(self):
        document = Profile.from_catalog(PROFILE, context="fetch").describe()
        document["profile"]["request_contexts"]["Fetch"]["http1_fields"].insert(
            0, {"variant": "Literal", "name": "x-bundle-proof", "value": "owned"}
        )
        data = json.dumps(envelope([entry("custom", document)])).encode()
        bundled = ProfileBundle.from_json(data)["custom"]
        standalone = Profile.import_json(json.dumps(document).encode())
        for source, profile in (("bundle", bundled), ("document", standalone)):
            with (
                self.subTest(source=source),
                server() as (peer, url),
                Client(profile=profile, protocol="h1", context="fetch") as client,
                client.get(url) as response,
            ):
                self.assertEqual(response.read(max_bytes=5), b"hello")
                self.assertEqual(dict(peer.requests[0][2])["x-bundle-proof"], "owned")

    def test_native_failures_keep_the_entry_field_and_redact_supplied_values(self):
        document = Profile.from_catalog(PROFILE, context="fetch").describe()
        document["profile"]["request_template"]["restarts_for_connection_accept_ch"] = (
            "private-setting"
        )
        data = json.dumps(envelope([entry("custom", document)])).encode()
        for raw, kind, field in (
            (
                data,
                "invalid_value",
                "profiles[0].document.request_template.restarts_for_connection_accept_ch",
            ),
            (b'{"private-setting":', "malformed_json", "document"),
            (b" " * (16 * 1024 * 1024 + 1), "too_large", "document"),
        ):
            with self.subTest(kind=kind), self.assertRaises(ProfileError) as caught:
                ProfileBundle.from_json(raw)
            self.assertEqual(
                (caught.exception.kind, caught.exception.field), (kind, field)
            )
            self.assertNotIn("private-setting", str(caught.exception))
