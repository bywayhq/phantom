"""Typed proxy overrides through each public streaming opening."""

import asyncio
import socket
import unittest
from types import SimpleNamespace
from urllib.parse import urlsplit

from phantom_http import (
    INHERIT,
    AsyncClient,
    Client,
    ConnectUdpProxy,
    Header,
    HttpProxy,
    Proxy,
    SseError,
    Trust,
    WebSocketError,
    _native,
)
from test_event_source import EventSourceHandler, configure
from test_event_source_facade import Source
from test_settings_transport import ROOT
from test_settings_transport import peer as proxy_peer
from test_websocket import PROFILE
from test_websocket import peer as websocket_peer
from test_websocket_facade import Socket
from test_websocket_routes import ConnectHandler, echo


class TypedOpeningFacadeTests(unittest.IsolatedAsyncioTestCase):
    async def test_existing_arguments_and_typed_handle_are_forwarded(self):
        sockets, sources = [], []

        async def websocket(*args, **kwargs):
            sockets.append((args, kwargs))
            return Socket()

        async def event_source(*_, **kwargs):
            sources.append(kwargs)
            return Source()

        client = AsyncClient._from_native(
            SimpleNamespace(
                websocket=websocket, event_source=event_source, cookies=object()
            )
        )
        route = HttpProxy("https://proxy.invalid", transport="h2")
        for proxy, inherit, legacy, extra in (
            (INHERIT, True, (None, None, None), {}),
            (None, False, (None, None, None), {}),
            ("http://legacy.invalid", False, ("http://legacy.invalid", None, None), {}),
            (
                Proxy("http://legacy.invalid", "fixture", "secret"),
                False,
                ("http://legacy.invalid", "fixture", "secret"),
                {},
            ),
            (route, False, (None, None, None), {"route": route._native}),
        ):
            async with client.websocket("ws://origin.invalid", proxy=proxy):
                pass
            async with client.event_source(
                "https://origin.invalid", protocol="h1", proxy=proxy
            ):
                pass
            ws_args, ws_options = sockets[-1]
            self.assertEqual(ws_args[10:14], (inherit, *legacy))
            self.assertEqual(ws_options, extra)
            sse_options = sources[-1]
            self.assertIs(sse_options["inherit_proxy"], inherit)
            self.assertEqual(
                tuple(
                    sse_options[name]
                    for name in ("proxy", "proxy_username", "proxy_password")
                ),
                legacy,
            )
            self.assertEqual(
                {name: sse_options[name] for name in ("route",) if name in sse_options},
                extra,
            )


class SyncTypedOpeningTests(unittest.TestCase):
    def test_both_sync_openings_use_the_typed_connect_fields(self):
        with (
            proxy_peer() as tunnel,
            websocket_peer(echo) as (socket_url, _),
            proxy_peer(tls=True) as origin,
        ):
            tunnel.RequestHandlerClass = ConnectHandler
            origin.RequestHandlerClass = EventSourceHandler
            origin.records = []
            configure(origin, b"data: routed\n\n")
            route = HttpProxy(
                tunnel.url,
                connect_headers=[Header("X-Opening-Route", b"typed")],
            )
            with Client(
                profile=PROFILE,
                context="raw",
                trust=Trust(roots=(ROOT,)),
                timeout_ms=5000,
            ) as client:
                with client.websocket(socket_url, proxy=route) as stream:
                    stream.send("probe")
                    self.assertEqual(stream.recv(), "probe")
                with client.event_source(
                    origin.url, protocol="h1", proxy=route
                ) as source:
                    self.assertEqual(next(source).data, "routed")

        self.assertEqual(
            [row[0] for row in tunnel.requests],
            [urlsplit(socket_url).netloc, urlsplit(origin.url).netloc],
        )
        self.assertEqual(
            [dict(row[2]).get("X-Opening-Route") for row in tunnel.requests],
            ["typed", "typed"],
        )


class AsyncTypedOpeningTests(unittest.IsolatedAsyncioTestCase):
    async def test_reconnecting_source_and_websocket_keep_the_client_default(self):
        with (
            proxy_peer() as default,
            proxy_peer() as tunnel,
            websocket_peer(echo) as (socket_url, _),
            proxy_peer(tls=True) as origin,
        ):
            tunnel.RequestHandlerClass = ConnectHandler
            origin.RequestHandlerClass = EventSourceHandler
            origin.records = []
            configure(origin, b"id: 7\ndata: first\n\n", b"data: second\n\n")
            route = HttpProxy(
                tunnel.url, connect_headers=[("X-Opening-Route", "typed")]
            )
            async with AsyncClient(
                profile=PROFILE,
                context="raw",
                proxy=default.url,
                trust=Trust(roots=(ROOT,)),
                timeout_ms=5000,
            ) as client:
                async with client.event_source(
                    origin.url + "/events",
                    protocol="h1",
                    proxy=route,
                    initial_retry=0,
                    max_reconnects=1,
                ) as source:
                    self.assertEqual((await anext(source)).data, "first")
                    self.assertEqual((await anext(source)).data, "second")
                    self.assertEqual(source.reconnects, 1)
                async with client.websocket(socket_url, proxy=route) as stream:
                    await stream.send("probe")
                    self.assertEqual(await stream.recv(), "probe")
                async with await client.get("http://origin.invalid/check") as response:
                    self.assertEqual(await response.read(max_bytes=5), b"hello")

        authority = urlsplit(origin.url).netloc
        self.assertEqual(
            [row[0] for row in tunnel.requests],
            [authority, authority, urlsplit(socket_url).netloc],
        )
        self.assertEqual(
            [dict(row[2]).get("X-Opening-Route") for row in tunnel.requests],
            ["typed", "typed", "typed"],
        )
        self.assertEqual([row[0] for row in origin.records], ["/events", "/events"])
        self.assertEqual(
            {name.lower(): value for name, value in origin.records[1][1]}[
                "last-event-id"
            ],
            "7",
        )
        self.assertEqual(
            [row[0] for row in default.requests], ["http://origin.invalid/check"]
        )

    async def test_exact_unsupported_openings_and_native_conflicts_have_no_io(self):
        with socket.socket() as proxy_socket, socket.socket() as origin_socket:
            for listener in (proxy_socket, origin_socket):
                listener.bind(("127.0.0.1", 0))
                listener.listen()
                listener.setblocking(False)
            proxy_host = f"127.0.0.1:{proxy_socket.getsockname()[1]}"
            origin_host = f"127.0.0.1:{origin_socket.getsockname()[1]}"
            ws_url = f"wss://{origin_host}"
            sse_url = f"https://{origin_host}"
            route = HttpProxy(f"http://{proxy_host}")
            udp_route = ConnectUdpProxy(
                f"https://{proxy_host}/.well-known/masque/udp/{{target_host}}/{{target_port}}/",
                transport="h1",
            )
            async with AsyncClient(
                profile=PROFILE, context="raw", timeout_ms=1000
            ) as client:
                for protocol, proxy in (("h3", route), ("h1", udp_route)):
                    with self.assertRaises(WebSocketError) as socket_failure:
                        await client.websocket(ws_url, protocol=protocol, proxy=proxy)
                    self.assertEqual(socket_failure.exception.kind, "unsupported_route")

                    with self.assertRaises(SseError) as source_failure:
                        await client.event_source(
                            sse_url, protocol=protocol, proxy=proxy, max_reconnects=0
                        )
                    self.assertEqual(source_failure.exception.kind, "request")
                    self.assertEqual(
                        source_failure.exception.original.kind, "unsupported_route"
                    )

                websocket = client.websocket(ws_url, proxy=route)
                event_source = client.event_source(sse_url, protocol="h1", proxy=route)
                for inherit, legacy in ((True, None), (False, route.url)):
                    ws_arguments = (
                        *websocket._arguments[:10],
                        inherit,
                        legacy,
                        None,
                        None,
                        False,
                    )
                    with self.assertRaises(_native.NativeError) as caught:
                        client._native.websocket(*ws_arguments, route=route._native)
                    self.assertEqual(
                        caught.exception.args[:2], ("input", "invalid_websocket_proxy")
                    )

                    with self.assertRaises(_native.NativeError) as caught:
                        client._native.event_source(
                            sse_url,
                            "h1",
                            **{
                                **event_source._options,
                                "inherit_proxy": inherit,
                                "proxy": legacy,
                            },
                        )
                    self.assertEqual(
                        caught.exception.args[:2], ("input", "invalid_sse_proxy")
                    )

            for listener in (proxy_socket, origin_socket):
                with self.assertRaises(asyncio.TimeoutError):
                    await asyncio.wait_for(
                        asyncio.get_running_loop().sock_accept(listener), timeout=0.05
                    )
