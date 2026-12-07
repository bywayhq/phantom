"""Installed-wheel tests for the caller-owned TCP connector."""

import asyncio
import unittest
from urllib.parse import urlsplit

from phantom_http import (
    AsyncClient,
    AsyncTcpConnector,
    Client,
    ConnectTarget,
    Error,
    TimeoutError,
    TimeoutOverrides,
    Trust,
    WebSocketError,
)
from test_client import PROFILE, server
from test_http2 import H2Peer
from test_settings_transport import ROOT
from test_websocket import peer as websocket_peer


class Stream:
    def __init__(self, reader, writer):
        self.reader = reader
        self.writer = writer
        self.closes = 0

    async def read(self, maximum):
        return await self.reader.read(maximum)

    async def write(self, data):
        self.writer.write(data)
        await self.writer.drain()

    async def write_eof(self):
        self.writer.write_eof()

    async def aclose(self):
        self.closes += 1
        self.writer.close()
        await self.writer.wait_closed()


class TcpConnectorTests(unittest.IsolatedAsyncioTestCase):
    async def test_pool_and_forks_keep_distinct_stream_owners(self):
        calls = []
        streams = []

        async def connect(target, label):
            calls.append((target, label, asyncio.get_running_loop()))
            stream = Stream(*await asyncio.open_connection("127.0.0.1", target.port))
            streams.append(stream)
            return stream

        async def first(target):
            return await connect(target, "first")

        async def replacement(target):
            return await connect(target, "replacement")

        with server() as (peer, url):
            authority = urlsplit(url).netloc.replace("127.0.0.1", "origin.invalid")
            endpoint = f"http://{authority}"
            loop = asyncio.get_running_loop()
            async with AsyncClient(
                profile=PROFILE, protocol="h1", tcp_connector=AsyncTcpConnector(first)
            ) as client:
                async with (
                    client.fork() as fork,
                    client.fork(tcp_connector=AsyncTcpConnector(replacement)) as child,
                ):
                    for owner in (client, client, fork, child):
                        response = await owner.get(endpoint)
                        self.assertEqual(await response.read(max_bytes=5), b"hello")
                    self.assertEqual([stream.closes for stream in streams], [0, 0, 0])
                self.assertEqual([stream.closes for stream in streams], [0, 1, 1])
                response = await client.get(endpoint)
                self.assertEqual(await response.read(max_bytes=5), b"hello")
            self.assertEqual([stream.closes for stream in streams], [1, 1, 1])
            target = ConnectTarget("origin.invalid", urlsplit(url).port)
            self.assertEqual(
                calls,
                [
                    (target, "first", loop),
                    (target, "first", loop),
                    (target, "replacement", loop),
                ],
            )
            self.assertTrue(
                all(
                    dict(headers)["Host"] == authority
                    for _, _, headers in peer.requests
                )
            )

    async def test_plaintext_pairs_keep_tls_name_alpn_and_h2_authority(self):
        for protocol in ("h2", "negotiated"):
            with self.subTest(protocol=protocol), H2Peer(tls=True) as peer:
                target_seen = []
                port = urlsplit(peer.url).port

                async def connect(target, targets=target_seen, port=port):
                    targets.append(target)
                    return await asyncio.open_connection("127.0.0.1", port)

                async with AsyncClient(
                    profile=PROFILE,
                    protocol=protocol,
                    trust=Trust(roots=(ROOT,)),
                    tcp_connector=AsyncTcpConnector(connect),
                ) as client:
                    for _ in range(2):
                        response = await client.get(f"https://localhost:{port}/")
                        self.assertEqual(response.protocol, "h2")
                        self.assertEqual(await response.read(max_bytes=5), b"hello")
                self.assertEqual(target_seen, [ConnectTarget("localhost", port)])
                self.assertEqual(
                    [dict(fields)[b":authority"] for fields in peer.headers],
                    [f"localhost:{port}".encode()] * 2,
                )

    async def test_cancelled_open_closes_a_late_stream_and_conserves_credit(self):
        entered = asyncio.Event()
        cancelled = asyncio.Event()
        release = asyncio.Event()
        streams = []
        calls = 0

        async def connect(target):
            nonlocal calls
            calls += 1
            if calls == 1:
                entered.set()
                try:
                    await asyncio.Future()
                except asyncio.CancelledError:
                    cancelled.set()
                    await release.wait()
            stream = Stream(*await asyncio.open_connection("127.0.0.1", target.port))
            streams.append(stream)
            return stream

        with server() as (_, url):
            async with AsyncClient(
                profile=PROFILE,
                protocol="h1",
                tcp_connector=AsyncTcpConnector(connect, max_concurrent=1),
            ) as client:
                pending = asyncio.create_task(client.get(url))
                await asyncio.wait_for(entered.wait(), 3)
                pending.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await pending
                try:
                    await asyncio.wait_for(cancelled.wait(), 3)
                    next_request = asyncio.create_task(client.get(url))
                    await asyncio.sleep(0)
                    self.assertEqual(calls, 1)
                finally:
                    release.set()
                response = await asyncio.wait_for(next_request, 5)
                self.assertEqual(await response.read(max_bytes=5), b"hello")
            self.assertEqual([stream.closes for stream in streams], [1, 1])

    async def test_connect_deadline_cancels_callback_and_shutdown_joins_it(self):
        finished = asyncio.Event()

        async def connect(_):
            try:
                await asyncio.Future()
            finally:
                finished.set()

        async with AsyncClient(
            profile=PROFILE,
            protocol="h1",
            tcp_connector=AsyncTcpConnector(connect),
        ) as client:
            with self.assertRaises(TimeoutError) as result:
                await client.get(
                    "http://origin.invalid/", timeouts=TimeoutOverrides(connect=0.2)
                )
            self.assertEqual(result.exception.timeout_phase, "connect")
        self.assertTrue(finished.is_set())

    async def test_abort_cancels_blocked_write_and_waits_for_exactly_one_close(self):
        blocked = asyncio.Event()
        cancelled = asyncio.Event()
        closing = asyncio.Event()
        finish_close = asyncio.Event()
        requests = []

        class BlockedStream:
            async def read(self, maximum):
                await asyncio.Future()

            async def write(self, data):
                requests.append(len(data))
                blocked.set()
                try:
                    await asyncio.Future()
                finally:
                    cancelled.set()

            async def write_eof(self):
                raise AssertionError("unexpected half-close")

            async def aclose(self):
                self.closes = getattr(self, "closes", 0) + 1
                if not cancelled.is_set():
                    raise AssertionError("close overlapped the write")
                closing.set()
                await finish_close.wait()

        stream = BlockedStream()

        async def connect(_):
            return stream

        client = AsyncClient(
            profile=PROFILE,
            protocol="h1",
            http1_write_strategy="queued",
            tcp_connector=AsyncTcpConnector(connect),
        )
        request = asyncio.create_task(
            client.put("http://origin.invalid/", body=b"x" * (128 * 1024))
        )
        try:
            await asyncio.wait_for(blocked.wait(), 3)
            self.assertEqual(len(requests), 1)
            self.assertLessEqual(requests[0], 64 * 1024)
            with self.assertRaises(TimeoutError) as result:
                await client.abort(timeout_ms=400)
            self.assertEqual(result.exception.kind, "shutdown_timeout")
            await asyncio.wait_for(closing.wait(), 3)
            self.assertEqual(stream.closes, 1)
        finally:
            finish_close.set()
            await client.abort()
            await asyncio.gather(request, return_exceptions=True)
        self.assertEqual(stream.closes, 1)

    async def test_blocked_write_resumes_without_losing_or_duplicating_bytes(self):
        entered = asyncio.Event()
        release = asyncio.Event()
        sizes = []
        streams = []
        payload = bytes(range(256)) * 1024

        class GatedStream(Stream):
            async def write(self, data):
                sizes.append(len(data))
                if len(sizes) == 1:
                    entered.set()
                    await release.wait()
                await super().write(data)

        async def connect(target):
            stream = GatedStream(
                *await asyncio.open_connection("127.0.0.1", target.port)
            )
            streams.append(stream)
            return stream

        with server() as (_, url):
            async with AsyncClient(
                profile=PROFILE,
                protocol="h1",
                http1_write_strategy="queued",
                tcp_connector=AsyncTcpConnector(connect),
            ) as client:
                request = asyncio.create_task(client.put(url, body=payload))
                try:
                    await asyncio.wait_for(entered.wait(), 3)
                    await asyncio.sleep(0)
                    self.assertEqual(len(sizes), 1)
                    self.assertFalse(request.done())
                finally:
                    release.set()
                response = await asyncio.wait_for(request, 5)
                self.assertEqual(await response.read(max_bytes=len(payload)), payload)
            self.assertGreater(len(sizes), 1)
            self.assertLessEqual(max(sizes), 64 * 1024)
            self.assertEqual([stream.closes for stream in streams], [1])

    async def test_cleanup_error_is_reported_once_with_original(self):
        original = RuntimeError("private cleanup fixture")
        streams = []

        class CloseFailure(Stream):
            async def aclose(self):
                await super().aclose()
                raise original

        async def connect(target):
            stream = CloseFailure(
                *await asyncio.open_connection("127.0.0.1", target.port)
            )
            streams.append(stream)
            return stream

        with server() as (_, url):
            client = AsyncClient(
                profile=PROFILE, protocol="h1", tcp_connector=AsyncTcpConnector(connect)
            )
            response = await client.get(url)
            self.assertEqual(await response.read(max_bytes=5), b"hello")
            with self.assertRaises(Error) as caught:
                await client.close()
            self.assertEqual(caught.exception.kind, "tcp_connector_cleanup")
            self.assertIs(caught.exception.original, original)
            self.assertNotIn(str(original), str(caught.exception))
            await client.close()
            self.assertEqual([stream.closes for stream in streams], [1])

    async def test_read_failure_retains_original_after_head(self):
        original = OSError("private fixture error")

        class BrokenRead:
            replied = False
            closes = 0

            async def read(self, maximum):
                if self.replied:
                    raise original
                self.replied = True
                return b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\na"

            async def write(self, _):
                pass

            async def write_eof(self):
                pass

            async def aclose(self):
                self.closes += 1

        stream = BrokenRead()

        async def connect(_):
            return stream

        async with AsyncClient(
            profile=PROFILE, protocol="h1", tcp_connector=AsyncTcpConnector(connect)
        ) as client:
            response = await client.get("http://origin.invalid/")
            with self.assertRaises(Error) as caught:
                await response.read(max_bytes=8)
            self.assertIs(caught.exception.original, original)
            self.assertNotIn(str(original), str(caught.exception))
        self.assertEqual(stream.closes, 1)

    async def test_callback_error_is_redacted_but_keeps_original(self):
        original = OSError("private fixture error")

        async def connect(_):
            raise original

        async with AsyncClient(
            profile=PROFILE, protocol="h1", tcp_connector=AsyncTcpConnector(connect)
        ) as client:
            with self.assertRaises(Error) as http:
                await client.get("http://origin.invalid/")
            self.assertIs(http.exception.original, original)
            with self.assertRaises(WebSocketError) as websocket:
                await client.websocket("ws://origin.invalid/")
            self.assertIs(websocket.exception.original, original)
            for failure in (http.exception, websocket.exception):
                self.assertNotIn(str(original), str(failure))

    async def test_event_source_and_websocket_open_through_the_connector(self):
        opened = []
        streams = []

        async def connect(target):
            opened.append(target)
            stream = Stream(*await asyncio.open_connection(target.host, target.port))
            streams.append(stream)
            return stream

        connector = AsyncTcpConnector(connect)
        with H2Peer(event_stream=True) as peer:
            async with (
                AsyncClient(profile=PROFILE, tcp_connector=connector) as client,
                client.event_source(
                    peer.url + "/events", protocol="h2", max_reconnects=0
                ) as source,
            ):
                self.assertEqual((await anext(source)).data, "hello")

        def echo(connection):
            connection.send(connection.recv())

        with websocket_peer(echo) as (url, _):
            async with (
                AsyncClient(profile=PROFILE, tcp_connector=connector) as client,
                client.websocket(url) as socket,
            ):
                await socket.send("hello")
                self.assertEqual(await socket.recv(), "hello")
        self.assertEqual(len(opened), 2)
        self.assertEqual([stream.closes for stream in streams], [1, 1])

    async def test_incompatible_routes_and_protocol_fail_before_callback(self):
        calls = []

        async def connect(target):
            calls.append(target)
            raise AssertionError("unexpected callback")

        connector = AsyncTcpConnector(connect)
        for options in ({"protocol": "h3"}, {"proxy": "http://proxy.invalid:3128"}):
            with self.subTest(options=options), self.assertRaises(Error):
                AsyncClient(profile=PROFILE, tcp_connector=connector, **options)
        async with AsyncClient(profile=PROFILE, tcp_connector=connector) as client:
            with self.assertRaises(Error):
                await client.get(
                    "http://origin.invalid/", proxy="http://proxy.invalid:3128"
                )
            with self.assertRaises(Error):
                await client.get("https://origin.invalid/", protocol="h3")
        async with AsyncClient(profile=PROFILE) as client:
            with self.assertRaises(Error):
                client.fork(tcp_connector=connector)
        self.assertEqual(calls, [])
        with self.assertRaises(TypeError):
            Client(profile=PROFILE, tcp_connector=connector)

    async def test_wrong_loop_is_rejected_without_closing_the_client(self):
        with server() as (_, url):

            async def connect(target):
                return await asyncio.open_connection("127.0.0.1", target.port)

            async with AsyncClient(
                profile=PROFILE, protocol="h1", tcp_connector=AsyncTcpConnector(connect)
            ) as client:
                response = await client.get(url)
                self.assertEqual(await response.read(max_bytes=5), b"hello")

                async def other_loop():
                    for operation in (client.get(url), client.abort()):
                        with self.assertRaises(Error) as caught:
                            await operation
                        self.assertEqual(
                            caught.exception.kind, "tcp_connector_wrong_loop"
                        )

                await asyncio.to_thread(lambda: asyncio.run(other_loop()))
                self.assertFalse(client.is_closed)
                response = await client.get(url)
                self.assertEqual(await response.read(max_bytes=5), b"hello")
