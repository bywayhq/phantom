"""HTTPS service discovery observed by independent DoH and DoT loopback peers."""

import asyncio
import struct
import unittest
from dataclasses import replace
from types import SimpleNamespace

from phantom_http import (
    AsyncClient,
    DnsOverHttps,
    DnsResolver,
    Error,
    HostOverride,
    NetworkOptions,
    SessionSnapshotError,
    Trust,
    _native,
)
from test_dns import PROFILE, DnsPeer
from test_settings_transport import ROOT, peer

ENDPOINT = DnsOverHttps(
    endpoint="https://localhost/dns-query",
    bootstrap=("127.0.0.1",),
    timeout=2,
    max_concurrent=2,
    roots=(ROOT,),
)


class HttpsRecordPeer(DnsPeer):
    def __init__(self, transport):
        super().__init__(transport)
        self.https_query = asyncio.Event()

    def record(self, query, method=None, headers=()):
        position = 12
        labels = []
        while length := query[position]:
            position += 1
            labels.append(query[position : position + length].decode("ascii"))
            position += length
        position += 1
        kind, family = struct.unpack_from("!HH", query, position)
        if kind != 65:
            return super().record(query, method, headers)

        identity, flags, questions = struct.unpack_from("!HHH", query)
        if flags & 0x8000 or questions != 1 or family != 1:
            raise AssertionError("expected one IN HTTPS question")
        self.queries.append(
            (".".join(labels), kind, identity, len(query), method, headers)
        )
        self.https_query.set()
        # A ServiceMode record for the origin advertises h2 only.
        service = struct.pack("!HBHH", 1, 0, 1, 3) + b"\x02h2"
        return (
            struct.pack("!HHHHHH", identity, 0x8180, 1, 1, 0, 0)
            + query[12 : position + 4]
            + b"\xc0\x0c"
            + struct.pack("!HHIH", kind, family, 60, len(service))
            + service
        )


class HttpsRecordsTests(unittest.IsolatedAsyncioTestCase):
    async def test_opt_in_queries_type_65_on_the_address_endpoint(self):
        for transport in ("https", "tls"):
            for enabled in (False, True):
                with (
                    self.subTest(transport=transport, enabled=enabled),
                    peer() as warmup,
                    peer(tls=True) as origin,
                ):
                    async with HttpsRecordPeer(transport) as resolver:
                        options = {"https_records": True} if enabled else {}
                        network = NetworkOptions(
                            dns=resolver.configuration(max_concurrent=2),
                            host_overrides=(HostOverride("localhost", ("127.0.0.1",)),),
                            max_alt_svc_origins=4,
                            **options,
                        )
                        async with AsyncClient(
                            profile=PROFILE,
                            protocol="negotiated",
                            context="raw",
                            timeout_ms=5000,
                            trust=Trust(roots=(ROOT,)),
                            network=network,
                        ) as client:
                            warmup_url = warmup.url.replace(
                                "127.0.0.1", "warmup.invalid"
                            )
                            async with await client.get(
                                warmup_url, protocol="h1"
                            ) as response:
                                self.assertEqual(
                                    await response.read(max_bytes=5), b"hello"
                                )
                            origin_url = origin.url.replace("127.0.0.1", "localhost")
                            async with await client.get(
                                origin_url + "/selected"
                            ) as response:
                                self.assertEqual(response.url, origin_url + "/selected")
                                self.assertEqual(
                                    await response.read(max_bytes=5), b"hello"
                                )
                            if enabled:
                                await asyncio.wait_for(resolver.https_query.wait(), 5)

                        expected = [("warmup.invalid", 1)]
                        if enabled:
                            expected.append(
                                (f"_{origin.server_port}._https.localhost", 65)
                            )
                        self.assertEqual(
                            [query[:2] for query in resolver.queries], expected
                        )
                        self.assertEqual(resolver.connections, 1)
                    self.assertEqual(len(warmup.requests), 1)
                    self.assertEqual(
                        [path for path, *_ in origin.requests], ["/selected"]
                    )
                    self.assertEqual(
                        dict(origin.requests[0][2])["Host"],
                        f"localhost:{origin.server_port}",
                    )

    def test_policy_requires_encrypted_endpoint_and_alt_svc_store(self):
        self.assertFalse(NetworkOptions().https_records)
        with self.assertRaisesRegex(TypeError, "https_records"):
            NetworkOptions(https_records=1)

        def unexpected_lookup(_host):
            self.fail("discovery must reject caller DNS before using it")

        with DnsResolver(unexpected_lookup) as resolver:
            for dns in (None, resolver):
                with self.subTest(dns=dns), self.assertRaises(Error) as caught:
                    AsyncClient(
                        profile=PROFILE,
                        network=NetworkOptions(
                            dns=dns, https_records=True, max_alt_svc_origins=4
                        ),
                    )
                self.assertEqual(
                    caught.exception.kind, "https_records_requires_encrypted_dns"
                )

        with self.assertRaises(Error) as caught:
            AsyncClient(
                profile=PROFILE,
                network=NetworkOptions(dns=ENDPOINT, https_records=True),
            )
        self.assertEqual(caught.exception.kind, "invalid_client_configuration")

        for configuration, kind in (
            (replace(ENDPOINT, roots=(b"private",)), "invalid_dns_roots"),
            (replace(ENDPOINT, max_concurrent=2**62), "invalid_dns_limits"),
        ):
            with self.subTest(kind=kind), self.assertRaises(Error) as caught:
                AsyncClient(
                    profile=PROFILE,
                    network=NetworkOptions(
                        dns=configuration, https_records=True, max_alt_svc_origins=4
                    ),
                )
            self.assertEqual(caught.exception.kind, kind)
            self.assertNotIn("private", str(caught.exception))

    def test_native_validation_preserves_exact_booleans_and_der_bytes(self):
        settings = vars(NetworkOptions(dns_cache=None, max_alt_svc_origins=4))
        invalid_root = SimpleNamespace(
            **(vars(ENDPOINT) | {"_kind": "https", "roots": (bytearray(ROOT),)})
        )
        for changes, kind in (
            ({"https_records": 1}, "invalid_https_records"),
            ({"https_records": None}, "invalid_https_records"),
            ({"https_records": True}, "https_records_requires_encrypted_dns"),
            ({"https_records": True, "dns": invalid_root}, "invalid_dns_roots"),
        ):
            network = SimpleNamespace(**(settings | changes))
            with (
                self.subTest(kind=kind),
                self.assertRaises(_native.NativeError) as caught,
            ):
                _native.NativeClient(PROFILE, "negotiated", network=network)
            self.assertEqual(caught.exception.args[:2], ("input", kind))

    async def test_discovery_retains_the_core_checkpoint_contract(self):
        network = NetworkOptions(dns=ENDPOINT, max_alt_svc_origins=4)
        key = bytes(32)
        async with AsyncClient(profile=PROFILE, network=network) as disabled:
            checkpoint = await disabled.export_session(key)
        async with AsyncClient(
            profile=PROFILE, network=replace(network, https_records=True)
        ) as enabled:
            with self.assertRaises(SessionSnapshotError) as caught:
                await enabled.export_session(key)
            self.assertEqual(caught.exception.kind, "unsupported")
            with self.assertRaises(SessionSnapshotError) as caught:
                await enabled.restore_session(checkpoint, key)
            self.assertEqual(caught.exception.kind, "incompatible")
            self.assertTrue(await enabled.export_session_tickets(key))
