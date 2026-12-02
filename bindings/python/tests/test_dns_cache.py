"""Custom DNS cache policy against an independent loopback HTTP peer."""

import os
import sys
import unittest
from dataclasses import FrozenInstanceError, replace
from types import SimpleNamespace

from phantom_http import (
    INHERIT,
    AsyncClient,
    Client,
    DnsAnswer,
    DnsCacheSettings,
    DnsResolver,
    Error,
    NetworkOptions,
    _native,
)
from test_settings_transport import PROFILE, peer


class DnsCacheTests(unittest.TestCase):
    def test_custom_capacity_and_clear_control_new_connections(self):
        calls = []

        def resolve(host):
            calls.append(host)
            return DnsAnswer.positive(("127.0.0.1",), ttl=60)

        settings = DnsCacheSettings(max_entries=1, ttl=0, max_unusable_addresses=2)
        with peer() as origin, DnsResolver(resolve) as resolver:
            network = NetworkOptions(dns=resolver, dns_cache=settings)
            with Client(profile=PROFILE, protocol="h1", network=network) as client:
                for host in ("first.test", "first.test", "second.test", "first.test"):
                    with client.get(f"http://{host}:{origin.server_port}/") as response:
                        self.assertEqual(response.read(max_bytes=5), b"hello")
                    client.close_idle_connections()
                self.assertEqual(calls, ["first.test", "second.test", "first.test"])

                client.clear_dns_cache()
                with client.get(f"http://first.test:{origin.server_port}/") as response:
                    self.assertEqual(response.read(max_bytes=5), b"hello")
                self.assertEqual(
                    calls, ["first.test", "second.test", "first.test", "first.test"]
                )
            self.assertEqual(len(origin.requests), 5)

    def test_negative_ttl_controls_reuse_of_caller_negative_answers(self):
        calls = []

        def resolve(host):
            calls.append(host)
            return DnsAnswer.negative("nxdomain", ttl=60)

        for ttl, queries in ((None, 2), (60, 1)):
            calls.clear()
            with (
                self.subTest(negative_ttl=ttl),
                peer() as origin,
                DnsResolver(resolve) as resolver,
            ):
                settings = DnsCacheSettings(max_entries=1, ttl=0, negative_ttl=ttl)
                network = NetworkOptions(dns=resolver, dns_cache=settings)
                with Client(profile=PROFILE, protocol="h1", network=network) as client:
                    for _ in range(2):
                        with self.assertRaises(Error):
                            client.get(f"http://missing.test:{origin.server_port}/")
                self.assertEqual(calls, ["missing.test"] * queries)
                self.assertEqual(origin.requests, [])

    def test_settings_validate_at_construction_and_client_admission(self):
        settings = DnsCacheSettings(max_entries=1, ttl=0)
        self.assertIs(NetworkOptions().dns_cache, INHERIT)
        self.assertIsNone(NetworkOptions(dns_cache=None).dns_cache)
        self.assertIs(NetworkOptions(dns_cache=settings).dns_cache, settings)
        with self.assertRaises(FrozenInstanceError):
            settings.max_entries = 2
        with self.assertRaises(TypeError):
            NetworkOptions(dns_cache={"max_entries": 1, "ttl": 0})
        for field, value, error_type in (
            ("max_entries", True, TypeError),
            ("max_entries", 0, ValueError),
            ("max_entries", 2 * sys.maxsize + 2, ValueError),
            ("ttl", True, TypeError),
            ("ttl", None, TypeError),
            ("ttl", 2**64, ValueError),
            ("min_record_ttl", -1, ValueError),
            ("stale_grace", float("inf"), ValueError),
            ("negative_ttl", float("nan"), ValueError),
            ("system_ttl", "invalid", ValueError),
            ("max_unusable_addresses", False, TypeError),
            ("max_unusable_addresses", 0, ValueError),
        ):
            with self.subTest(field=field, value=value), self.assertRaises(error_type):
                replace(settings, **{field: value})

        network = NetworkOptions(dns_cache=settings)
        object.__setattr__(settings, "ttl", -1)
        with self.assertRaisesRegex(ValueError, "ttl"):
            AsyncClient(profile=PROFILE, protocol="h1", network=network)

    def test_native_network_boundary_checks_cache_fields_independently(self):
        class NumericSubclass(int):
            def __int__(self):
                raise AssertionError("private numeric callback")

        valid = vars(DnsCacheSettings(max_entries=2, ttl=1.5))
        for field, value in (
            ("max_entries", NumericSubclass(2)),
            ("max_entries", 2 * sys.maxsize + 2),
            ("ttl", 2**64),
            ("ttl", None),
            ("min_record_ttl", -1),
            ("stale_grace", float("inf")),
            ("negative_ttl", True),
            ("system_ttl", "private\ud800"),
            ("max_unusable_addresses", 0),
        ):
            cache = SimpleNamespace(**(valid | {field: value}))
            network = SimpleNamespace(**(vars(NetworkOptions()) | {"dns_cache": cache}))
            with (
                self.subTest(field=field, value=value),
                self.assertRaises(_native.NativeError) as caught,
            ):
                _native.NativeClient(PROFILE, "h1", network=network)
            self.assertEqual(
                caught.exception.args[:2], ("input", f"invalid_dns_cache_{field}")
            )
            self.assertNotIn("private", str(caught.exception))

    @unittest.skipUnless(os.name == "posix", "Unix socket support requires POSIX")
    def test_unix_socket_rejects_custom_cache_before_opening(self):
        settings = DnsCacheSettings(max_entries=2, ttl=1)
        network = NetworkOptions(unix_socket="/unused-phantom.sock", dns_cache=settings)
        with self.assertRaises(Error) as caught:
            Client(profile=PROFILE, protocol="h1", network=network)
        self.assertEqual(caught.exception.kind, "invalid_client_configuration")
