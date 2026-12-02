"""CONNECT-UDP configuration and an independently observed H1 proxy leg."""

import asyncio
import json
import os
import sys
import tempfile
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

from connect_udp_h1_peer import AUTHORIZATION, ConnectUdpH1Peer
from phantom_http import AsyncClient, ConnectUdpProxy, Error, Header, Trust, _native
from test_client import PROFILE
from test_settings_transport import ROOT

TEMPLATE = "https://private.test/.well-known/masque/udp/{target_host}/{target_port}/"


class ConnectUdpProxyFacadeTests(unittest.TestCase):
    def test_one_native_owner_preserves_order_and_redacts_configuration(self):
        owned = object()
        with patch.object(
            _native, "connect_udp_route", return_value=owned, create=True
        ) as build:
            route = ConnectUdpProxy(
                TEMPLATE,
                transport="h2",
                username="private-user",
                password="private-password",
                headers=iter(
                    (
                        Header("X-First", b"one", sensitive=True),
                        ("X-Second", "middle"),
                        ("X-First", "two"),
                    )
                ),
                tunnel_limits=(2, 3),
            )
        build.assert_called_once_with(
            TEMPLATE,
            "h2",
            "private-user",
            "private-password",
            [
                ("X-First", b"one", True),
                ("X-Second", b"middle", False),
                ("X-First", b"two", False),
            ],
            (2, 3),
        )
        self.assertIs(route._native, owned)
        self.assertNotIn("private", repr(route))
        self.assertNotIn("X-First", repr(route))
        with self.assertRaises(FrozenInstanceError):
            route.transport = "h1"

    def test_invalid_inputs_fail_before_ownership(self):
        with patch.object(_native, "connect_udp_route", create=True) as build:
            for options, error in (
                ({"transport": "negotiated"}, ValueError),
                ({"username": "private-user"}, ValueError),
                ({"tunnel_limits": (True, 1)}, TypeError),
                ({"tunnel_limits": (1, 0)}, ValueError),
                ({"headers": [("X", b"x" * 65536)]}, ValueError),
            ):
                with self.subTest(error=error), self.assertRaises(error) as caught:
                    ConnectUdpProxy(TEMPLATE, **options)
                self.assertNotIn("private", str(caught.exception))
            build.assert_not_called()


class ConnectUdpProxyNativeTests(unittest.TestCase):
    def test_core_configuration_failures_retain_typed_redacted_kinds(self):
        for template, options, kind in (
            (
                "http://private.test/route/{target_host}/{target_port}",
                {},
                "connect_udp_unsupported_scheme",
            ),
            (
                "https://private.test/route/{target_host}",
                {},
                "connect_udp_missing_variable",
            ),
            (
                TEMPLATE,
                {"username": "private:user", "password": "private-password"},
                "connect_udp_invalid_credentials",
            ),
            (
                TEMPLATE,
                {"tunnel_limits": (sys.maxsize, 1)},
                "connect_udp_invalid_limits",
            ),
        ):
            with self.subTest(kind=kind), self.assertRaises(Error) as caught:
                ConnectUdpProxy(template, **options)
            self.assertEqual(
                (caught.exception.category, caught.exception.kind), ("input", kind)
            )
            self.assertNotIn("private", str(caught.exception))
        self.assertEqual(ConnectUdpProxy(TEMPLATE).transport, "h3")
        self.assertEqual(ConnectUdpProxy(TEMPLATE, transport="h2").transport, "h2")

    def test_native_boundary_rejects_malformed_and_oversized_fields(self):
        for template, transport, limits, kind in (
            (b"private", "h3", None, "connect_udp_invalid_template"),
            ("x" * 65537, "h3", None, "connect_udp_invalid_template"),
            (TEMPLATE, "h4", None, "connect_udp_invalid_transport"),
            (TEMPLATE, "h3", (True, 1), "connect_udp_invalid_limits"),
        ):
            with (
                self.subTest(kind=kind),
                self.assertRaises(_native.NativeError) as caught,
            ):
                _native.connect_udp_route(template, transport, None, None, [], limits)
            self.assertEqual(caught.exception.args[:2], ("input", kind))
            self.assertNotIn("private", str(caught.exception))


class ConnectUdpProxyWireTests(unittest.IsolatedAsyncioTestCase):
    async def test_h1_upgrade_relays_h3_and_preserves_route_owner(self):
        with tempfile.TemporaryDirectory(prefix="phantom-connect-udp-") as temporary:
            directory = Path(temporary)
            origin = await asyncio.create_subprocess_exec(
                os.environ["PHANTOM_H3_PEER_PYTHON"],
                os.environ["PHANTOM_HEADER_H3_PEER_SCRIPT"],
                "--directory",
                str(directory),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                self.assertEqual(
                    json.loads(await asyncio.wait_for(origin.stdout.readline(), 10)),
                    {"event": "ready"},
                )
                ready = json.loads((directory / "ready.json").read_bytes())
                async with ConnectUdpH1Peer(urlsplit(ready["url"]).port) as peer:
                    route = ConnectUdpProxy(
                        peer.template,
                        transport="h1",
                        username="user",
                        password="pass",
                        headers=[
                            ("X-First", "one"),
                            ("X-Second", "middle"),
                            ("X-First", "two"),
                        ],
                        tunnel_limits=(2, 2),
                    )
                    async with AsyncClient(
                        profile=PROFILE,
                        protocol="h3",
                        proxy=route,
                        timeout_ms=10000,
                        trust=Trust(
                            roots=(bytes(ready["root_der"]),),
                            proxy_roots=(ROOT,),
                        ),
                    ) as client:
                        for path, options in (("/one", {}), ("/two", {"proxy": route})):
                            async with await client.get(
                                ready["url"] + path, **options
                            ) as response:
                                self.assertEqual(response.protocol, "h3")
                                self.assertEqual(
                                    await response.read(max_bytes=2), b"ok"
                                )
                        origin.stdin.write(b"stop\n")
                        await origin.stdin.drain()
                        origin.stdin.close()
                        _, stderr = await asyncio.wait_for(origin.communicate(), 10)
                        self.assertEqual(origin.returncode, 0, stderr.decode())
                    self.assertGreater(peer.sends, 0)
                    self.assertEqual(len(peer.requests), 2)
                    common = [
                        (b"connection", b"Upgrade"),
                        (b"upgrade", b"connect-udp"),
                        (b"capsule-protocol", b"?1"),
                        (b"x-first", b"one"),
                        (b"x-second", b"middle"),
                        (b"x-first", b"two"),
                    ]
                    for index, (alpn, request, fields) in enumerate(peer.requests):
                        self.assertEqual(alpn, "http/1.1")
                        self.assertEqual(request, b"GET " + peer.target + b" HTTP/1.1")
                        self.assertEqual(fields[0][0], b"host")
                        self.assertEqual(
                            fields[1:],
                            common
                            + (
                                [(b"proxy-authorization", AUTHORIZATION)]
                                if index
                                else []
                            ),
                        )
            finally:
                if origin.returncode is None:
                    origin.kill()
                    await origin.communicate()

    async def test_wrong_inner_protocol_and_h2_outer_mismatch_never_try_h1(self):
        async with ConnectUdpH1Peer(1) as peer:
            route = ConnectUdpProxy(peer.template, transport="h2")
            async with AsyncClient(
                profile=PROFILE, trust=Trust(proxy_roots=(ROOT,)), timeout_ms=5000
            ) as client:
                for protocol, kind in (
                    ("h1", "unsupported_route"),
                    ("negotiated", "unsupported_route"),
                    ("h3", "proxy"),
                ):
                    with (
                        self.subTest(protocol=protocol),
                        self.assertRaises(Error) as caught,
                    ):
                        await client.get(
                            "https://127.0.0.1:1/resource",
                            protocol=protocol,
                            proxy=route,
                        )
                    self.assertEqual(caught.exception.kind, kind)
            self.assertEqual(peer.requests, [])
            self.assertEqual(peer.sends, 0)
