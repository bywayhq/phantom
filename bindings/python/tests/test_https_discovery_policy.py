"""HTTPS destination discovery and checkpoint reuse through independent peers."""

import asyncio
import json
import socket
import unittest
from contextlib import contextmanager
from dataclasses import fields, replace
from types import SimpleNamespace

from phantom_http import (
    AltSvcSnapshot,
    AsyncClient,
    Error,
    HostOverride,
    NetworkOptions,
    Profile,
    SessionSnapshotError,
    TimeoutError,
    Trust,
    _native,
)
from test_alt_svc_race import bind_alternative
from test_https_records import ENDPOINT, PROFILE, HttpsRecordPeer
from test_settings_transport import ROOT, SettingsHandler, peer

ALTERNATIVE_HOST = "alternate.invalid"


class DestinationAdvertisement(SettingsHandler):
    def end_headers(self):
        if self.path == "/learn":
            authority = f"{ALTERNATIVE_HOST}:{self.server.alternative_port}"
            self.send_header("Alt-Svc", f'h3="{authority}"; ma=300')
        super().end_headers()


@contextmanager
def advertised_origin():
    with (
        peer(tls=True) as origin,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp,
    ):
        origin.RequestHandlerClass = DestinationAdvertisement
        origin.alternative_port = bind_alternative(udp)
        yield origin, udp, f"https://localhost:{origin.server_port}"


def discovery_client(network):
    return AsyncClient(
        profile=PROFILE,
        context="raw",
        timeout_ms=5000,
        trust=Trust(roots=(ROOT,)),
        network=network,
    )


def discovery_network(resolver, **options):
    return NetworkOptions(
        dns=resolver.configuration(),
        host_overrides=(
            HostOverride("localhost", ("127.0.0.1",)),
            HostOverride(ALTERNATIVE_HOST, ("127.0.0.1",)),
        ),
        max_alt_svc_origins=4,
        https_records=True,
        **options,
    )


class HttpsDiscoveryPolicyTests(unittest.IsolatedAsyncioTestCase):
    async def learn(self, client, url, resolver):
        async with await client.get(url + "/learn") as response:
            self.assertEqual(response.url, url + "/learn")
            self.assertEqual(await response.read(max_bytes=5), b"hello")
        await asyncio.wait_for(resolver.https_query.wait(), 5)
        learned = await client.export_alt_svc()
        self.assertEqual(len(learned.entries), 1)
        self.assertEqual(learned.entries[0].origin, url)
        self.assertEqual(learned.entries[0].alternative_host, ALTERNATIVE_HOST)
        await client.close_idle_connections()
        return learned

    async def reject_h2_only_alternative(self, client, url):
        with self.assertRaises(Error) as caught:
            await client.get(url + "/alternative")
        self.assertEqual(
            (caught.exception.kind, caught.exception.protocol), ("resolve", "h3")
        )

    async def test_destination_policy_queries_learned_authority_before_quic(self):
        for delay in (None, 2):
            with self.subTest(timeout=delay), advertised_origin() as (origin, udp, url):
                async with HttpsRecordPeer("tls") as resolver:
                    network = discovery_network(
                        resolver, alt_svc_https_lookup_timeout=delay
                    )
                    async with discovery_client(network) as client:
                        await self.learn(client, url, resolver)
                        if delay is None:
                            with self.assertRaises(TimeoutError):
                                await client.get(url + "/alternative", timeout_ms=1000)
                            packet, sender = await asyncio.to_thread(
                                udp.recvfrom, 65536
                            )
                            self.assertGreaterEqual(len(packet), 1200)
                            self.assertEqual(sender[0], "127.0.0.1")
                        else:
                            await self.reject_h2_only_alternative(client, url)
                            udp.setblocking(False)
                            with self.assertRaises(BlockingIOError):
                                udp.recvfrom(65536)

                    queries = [(f"_{origin.server_port}._https.localhost", 65)]
                    if delay is not None:
                        queries.append(
                            (
                                f"_{origin.alternative_port}._https.{ALTERNATIVE_HOST}",
                                65,
                            )
                        )
                    self.assertEqual([query[:2] for query in resolver.queries], queries)
                self.assertEqual([record[0] for record in origin.requests], ["/learn"])

    async def test_matching_namespace_restores_completed_destination_metadata(self):
        key = bytes(range(32))
        with advertised_origin() as (origin, _, url):
            async with HttpsRecordPeer("https") as resolver:
                network = discovery_network(
                    resolver,
                    alt_svc_https_lookup_timeout=2,
                    https_record_checkpoint_namespace="loopback/shared-answers-v1",
                )
                async with discovery_client(network) as source:
                    learned = await self.learn(source, url, resolver)
                    await self.reject_h2_only_alternative(source, url)
                    await source.import_alt_svc(learned)
                    checkpoint = await source.export_session(key)
                queries = [query[:2] for query in resolver.queries]
                self.assertEqual(
                    queries,
                    [
                        (f"_{origin.server_port}._https.localhost", 65),
                        (f"_{origin.alternative_port}._https.{ALTERNATIVE_HOST}", 65),
                    ],
                )

                different = replace(
                    network, https_record_checkpoint_namespace="loopback/other-answers"
                )
                async with discovery_client(different) as receiver:
                    sentinel = replace(
                        learned.entries[0], origin="https://retained.invalid"
                    )
                    await receiver.import_alt_svc(AltSvcSnapshot((sentinel,)))
                    prior = await receiver.export_alt_svc()
                    with self.assertRaises(SessionSnapshotError) as caught:
                        await receiver.restore_session(checkpoint, key)
                    self.assertEqual(caught.exception.kind, "incompatible")
                    after = await receiver.export_alt_svc()
                    (before_entry,) = prior.entries
                    (after_entry,) = after.entries
                    self.assertEqual(
                        replace(after_entry, expires_at_ns=before_entry.expires_at_ns),
                        before_entry,
                    )
                    # Exports reconstruct wall time from a monotonic deadline and floor to seconds.
                    self.assertLessEqual(
                        abs(after_entry.expires_at_ns - before_entry.expires_at_ns),
                        1_000_000_000,
                    )

                disabled = replace(
                    network,
                    https_records=False,
                    alt_svc_https_lookup_timeout=None,
                    https_record_checkpoint_namespace=None,
                )
                async with discovery_client(disabled) as receiver:
                    with self.assertRaises(SessionSnapshotError) as caught:
                        await receiver.restore_session(checkpoint, key)
                    self.assertEqual(caught.exception.kind, "disabled")

                async with (
                    discovery_client(network) as receiver,
                    await receiver.restore_session(checkpoint, key) as restored,
                ):
                    alternatives = (await restored.export_alt_svc()).entries
                    self.assertEqual(len(alternatives), 1)
                    self.assertEqual(alternatives[0].origin, url)
                    self.assertEqual(alternatives[0].alternative_host, ALTERNATIVE_HOST)
                    self.assertEqual(
                        alternatives[0].alternative_port, origin.alternative_port
                    )
                    self.assertEqual(await receiver.export_alt_svc(), AltSvcSnapshot())
                    await self.reject_h2_only_alternative(restored, url)
                self.assertEqual([query[:2] for query in resolver.queries], queries)
            self.assertEqual([record[0] for record in origin.requests], ["/learn"])

    def test_options_validate_and_redact_private_namespace(self):
        options = {option.name: option for option in fields(NetworkOptions)}
        self.assertTrue(options["alt_svc_https_lookup_timeout"].kw_only)
        self.assertTrue(options["https_record_checkpoint_namespace"].kw_only)
        self.assertIsNone(NetworkOptions().alt_svc_https_lookup_timeout)
        self.assertIsNone(NetworkOptions().https_record_checkpoint_namespace)
        namespace = "é" * 128
        configured = NetworkOptions(
            alt_svc_https_lookup_timeout=0.25,
            https_record_checkpoint_namespace=namespace,
        )
        self.assertEqual(configured.https_record_checkpoint_namespace, namespace)
        self.assertNotIn(namespace, repr(configured))

        for field, invalid, error_type in (
            ("alt_svc_https_lookup_timeout", True, TypeError),
            ("alt_svc_https_lookup_timeout", 0, ValueError),
            ("alt_svc_https_lookup_timeout", -1, ValueError),
            ("alt_svc_https_lookup_timeout", float("nan"), ValueError),
            ("https_record_checkpoint_namespace", 1, TypeError),
            ("https_record_checkpoint_namespace", "", ValueError),
            ("https_record_checkpoint_namespace", "é" * 129, ValueError),
            ("https_record_checkpoint_namespace", "private\u0085", ValueError),
            ("https_record_checkpoint_namespace", "private\ud800", ValueError),
        ):
            with self.subTest(field=field), self.assertRaises(error_type) as caught:
                NetworkOptions(**{field: invalid})
            self.assertIn(field, str(caught.exception))
            self.assertNotIn("private", str(caught.exception))

    def test_native_options_preserve_core_discovery_and_ech_requirements(self):
        fields = vars(NetworkOptions(dns_cache=None))
        for name, invalid in (
            ("alt_svc_https_lookup_timeout", True),
            ("alt_svc_https_lookup_timeout", 0),
            ("https_record_checkpoint_namespace", "é" * 129),
            ("https_record_checkpoint_namespace", "private\x7f"),
            ("https_record_checkpoint_namespace", "private\ud800"),
        ):
            network = SimpleNamespace(**(fields | {name: invalid}))
            with (
                self.subTest(name=name),
                self.assertRaises(_native.NativeError) as caught,
            ):
                _native.NativeClient(PROFILE, "negotiated", network=network)
            self.assertEqual(caught.exception.args[:2], ("input", f"invalid_{name}"))
            self.assertNotIn("private", str(caught.exception))

        for options in (
            {"alt_svc_https_lookup_timeout": 1},
            {"https_record_checkpoint_namespace": "configured"},
        ):
            network = NetworkOptions(dns=ENDPOINT, max_alt_svc_origins=4, **options)
            with self.subTest(options=options), self.assertRaises(Error) as caught:
                discovery_client(network)
            self.assertEqual(caught.exception.kind, "invalid_client_configuration")

        document = Profile.from_catalog(PROFILE).describe()
        document["profile"]["http3"]["tls"]["ech"] = {
            "kind": "Disabled",
            "settings": None,
        }
        profile = Profile.import_json(json.dumps(document).encode())
        network = NetworkOptions(
            dns=ENDPOINT,
            max_alt_svc_origins=4,
            https_records=True,
            alt_svc_https_lookup_timeout=1,
        )
        with self.assertRaises(Error) as caught:
            AsyncClient(profile=profile, network=network)
        self.assertEqual(caught.exception.kind, "invalid_client_configuration")
