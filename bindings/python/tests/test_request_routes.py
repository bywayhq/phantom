"""Per-request routing and protocol against independent loopback peers."""

import asyncio
import unittest

from phantom_http import AsyncClient, Client, Error, Proxy, TimeoutError
from test_http2 import H2Peer
from test_settings_transport import PROFILE, peer


class SyncRequestRouteTests(unittest.TestCase):
    def test_proxy_inheritance_direct_and_authenticated_override(self):
        with (
            peer() as origin,
            peer() as default,
            peer(basic_auth=True) as alternate,
            Client(profile=PROFILE, protocol="h1", proxy=default.url) as client,
        ):
            url = origin.url + "/resource"
            for options in (
                {},
                {"proxy": None},
                {"proxy": Proxy(alternate.url, username="user", password="pass")},
                {},
            ):
                with client.get(url, **options) as response:
                    self.assertEqual(response.read(max_bytes=5), b"hello")

        self.assertEqual([request[0] for request in origin.requests], ["/resource"])
        self.assertEqual([request[0] for request in default.requests], [url, url])
        self.assertEqual([request[0] for request in alternate.requests], [url, url])
        self.assertEqual(
            [
                dict(request[2]).get("Proxy-Authorization")
                for request in alternate.requests
            ],
            [None, "Basic dXNlcjpwYXNz"],
        )


class AsyncRequestRouteTests(unittest.IsolatedAsyncioTestCase):
    async def test_protocol_and_route_overrides_are_local_to_each_request(self):
        with H2Peer() as h2, peer() as h1, peer() as proxy:
            async with AsyncClient(
                profile=PROFILE, protocol="h1", proxy=proxy.url
            ) as client:

                async def read(url, **options):
                    async with client.stream("GET", url, **options) as response:
                        return response.protocol, await response.read(max_bytes=5)

                self.assertEqual(
                    await asyncio.gather(
                        read(h2.url + "/override", protocol="h2", proxy=None),
                        read(h1.url + "/inherit"),
                    ),
                    [("h2", b"hello"), ("h1", b"hello")],
                )
                self.assertEqual(
                    await read(h1.url + "/next", protocol="negotiated", proxy=None),
                    ("h1", b"hello"),
                )
                self.assertEqual(await read(h1.url + "/still-h1"), ("h1", b"hello"))

        self.assertEqual([request[1] for request in h2.requests], [b"/override"])
        self.assertEqual([request[0] for request in h1.requests], ["/next"])
        self.assertEqual(
            [request[0] for request in proxy.requests],
            [h1.url + "/inherit", h1.url + "/still-h1"],
        )

    async def test_invalid_selection_and_zero_timeout_fail_before_io(self):
        with peer() as origin:
            async with AsyncClient(profile=PROFILE, protocol="h1") as client:
                with self.assertRaises(Error) as invalid:
                    await client.get(origin.url, protocol="unknown")
                self.assertEqual(invalid.exception.kind, "invalid_protocol")
                with self.assertRaises(Error) as proxy:
                    await client.get(origin.url, proxy="unsupported://127.0.0.1")
                self.assertEqual(proxy.exception.kind, "invalid_proxy_scheme")
                with self.assertRaises(TimeoutError) as timeout:
                    await client.get(origin.url, protocol="h2", timeout_ms=0)
                self.assertEqual(timeout.exception.protocol, "h2")

        self.assertEqual(origin.requests, [])
