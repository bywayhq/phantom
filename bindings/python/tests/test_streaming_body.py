"""Bounded producer replay and terminal trailers against a loopback HTTP peer."""

import asyncio
import threading
import unittest

from phantom_http import (
    AsyncClient,
    Client,
    Error,
    Header,
    RedirectPolicy,
    StreamingBody,
    _native,
)
from test_uploads import PROFILE, Handler, server


class TrailerHandler(Handler):
    def do_POST(self):
        self.connection.settimeout(5)
        if self.headers.get("Transfer-Encoding") != "chunked":
            raise AssertionError("expected chunked request trailers")
        body = bytearray()
        trailers = []
        while True:
            line = self.rfile.readline(32)
            if not line:
                return
            size = int(line, 16)
            if size == 0:
                break
            if size + len(body) > 65536:
                raise AssertionError("oversized fixture body")
            data = self.rfile.read(size)
            if len(data) != size or self.rfile.read(2) != b"\r\n":
                return
            body.extend(data)
        while (line := self.rfile.readline(32769)) != b"\r\n":
            if not line:
                return
            if len(trailers) == 100:
                raise AssertionError("oversized fixture trailers")
            trailers.append(line)
        self.server.records.append(
            (self.path, self.headers.get("Trailer"), bytes(body), tuple(trailers))
        )
        if self.path == "/redirect":
            self.send_response(307)
            self.send_header("Location", "/replayed")
            self.send_header("Content-Length", "0")
        else:
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.path != "/redirect":
            self.wfile.write(body)
        self.wfile.flush()
        self.close_connection = True


class StreamingBodyOptionsTests(unittest.TestCase):
    def test_declaration_is_bounded_without_pulling_source(self):
        def unused():
            raise AssertionError("stream was pulled during construction")
            yield b""

        for options, error in (
            ({"replay_limit": True}, TypeError),
            ({"replay_limit": -1}, ValueError),
            ({"replay_limit": 2**128}, ValueError),
            ({"trailer_names": "private"}, TypeError),
            ({"trailer_names": ["private"]}, ValueError),
            ({"trailers": lambda: ()}, ValueError),
            ({"trailer_names": ["private"], "trailers": "private"}, TypeError),
            ({"trailer_names": ("x",) * 101, "trailers": lambda: ()}, ValueError),
        ):
            with self.subTest(error=error), self.assertRaises(error) as caught:
                StreamingBody(unused(), **options)
            self.assertNotIn("private", str(caught.exception))
        body = StreamingBody(
            unused(),
            replay_limit=0,
            trailer_names=iter(("Private-Repeat", "Private-Repeat")),
            trailers=lambda: (),
        )
        self.assertEqual(body.trailer_names, ("Private-Repeat", "Private-Repeat"))
        self.assertEqual(body.replay_limit, 0)
        self.assertNotIn("Private", repr(body))

    def test_native_validates_limits_and_declarations_before_use(self):
        for kwargs, kind in (
            ({"replay_limit": True}, "invalid_upload_replay_limit"),
            ({"replay_limit": 2**128}, "invalid_upload_replay_limit"),
            ({"trailer_names": ("invalid secret",)}, "invalid_upload_trailer_names"),
            ({"trailer_names": ("x",) * 101}, "upload_trailers_limit"),
        ):
            with (
                self.subTest(kind=kind),
                self.assertRaises(_native.NativeError) as caught,
            ):
                _native.NativeUpload(**kwargs)
            self.assertEqual(caught.exception.args[:2], ("input", kind))
            self.assertNotIn("secret", repr(caught.exception))

    def test_sync_callback_runs_once_on_caller_thread_after_exhaustion(self):
        caller = threading.get_ident()
        order = []

        def source():
            order.append(("pull", threading.get_ident()))
            yield b"abc"
            order.append(("exhausted", threading.get_ident()))

        def trailers():
            order.append(("trailers", threading.get_ident()))
            return [("x-final", "done")]

        body = StreamingBody(source(), trailer_names=["X-Final"], trailers=trailers)
        with (
            server(TrailerHandler) as (peer, url),
            Client(profile=PROFILE, protocol="h1", timeout_ms=5000) as client,
        ):
            with client.post(url, body=body, body_length=3) as response:
                self.assertEqual(response.read(max_bytes=3), b"abc")
            with self.assertRaises(ValueError):
                client.post(url, body=body)
        self.assertEqual(
            order, [(step, caller) for step in ("pull", "exhausted", "trailers")]
        )
        self.assertEqual(
            peer.records, [("/", "X-Final", b"abc", (b"X-Final: done\r\n",))]
        )


class AsyncStreamingBodyTests(unittest.IsolatedAsyncioTestCase):
    async def test_buffered_redirect_replays_body_and_ordered_trailers_once(self):
        events = []

        async def source():
            for data in (b"ab", b"", b"cd"):
                events.append(data)
                yield data
            events.append("eof")

        async def trailers():
            events.append("trailers")
            await asyncio.sleep(0)
            return [
                Header("x-repeat", b"first", sensitive=True),
                ("x-repeat", b"last"),
                ("x-middle", b"middle"),
            ]

        with server(TrailerHandler) as (peer, url):
            async with AsyncClient(
                profile=PROFILE,
                protocol="h1",
                timeout_ms=5000,
                redirect_policy=RedirectPolicy.limited(1),
            ) as client:
                body = StreamingBody(
                    source(),
                    replay_limit=4,
                    trailer_names=("X-Repeat", "X-Middle", "X-Repeat"),
                    trailers=trailers,
                )
                async with await client.post(url + "/redirect", body=body) as response:
                    self.assertEqual(await response.read(max_bytes=4), b"abcd")
                    self.assertEqual(response.redirects_followed, 1)
        self.assertEqual(events, [b"ab", b"", b"cd", "eof", "trailers"])
        tail = (b"X-Repeat: first\r\n", b"X-Middle: middle\r\n", b"X-Repeat: last\r\n")
        self.assertEqual(
            peer.records,
            [
                ("/redirect", "X-Repeat, X-Middle", b"abcd", tail),
                ("/replayed", "X-Repeat, X-Middle", b"abcd", tail),
            ],
        )

    async def test_replay_cap_exhaustion_keeps_first_request_complete(self):
        async def source():
            yield b"ab"
            yield b"cd"

        with server() as (peer, url):
            async with AsyncClient(
                profile=PROFILE,
                protocol="h1",
                timeout_ms=5000,
                redirect_policy=RedirectPolicy.limited(1),
            ) as client:
                with self.assertRaises(Error) as caught:
                    await client.post(
                        url + "/redirect",
                        body=StreamingBody(source(), replay_limit=2),
                        body_length=4,
                    )
                self.assertEqual(caught.exception.kind, "request_body")
        self.assertEqual(
            [(path, body) for path, _, body in peer.records], [("/redirect", b"abcd")]
        )

    async def test_cancelling_terminal_callback_settles_it_without_trailers(self):
        pending = asyncio.Event()
        stopped = asyncio.Event()

        async def source():
            yield b"abc"

        async def trailers():
            pending.set()
            try:
                await asyncio.Future()
            finally:
                stopped.set()

        with server(TrailerHandler) as (peer, url):
            async with AsyncClient(
                profile=PROFILE, protocol="h1", timeout_ms=5000
            ) as client:
                body = StreamingBody(
                    source(), trailer_names=["x-final"], trailers=trailers
                )
                task = asyncio.create_task(client.post(url, body=body))
                try:
                    await asyncio.wait_for(pending.wait(), 5)
                finally:
                    task.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await task
                self.assertTrue(stopped.is_set())
        self.assertEqual(peer.records, [])

    async def test_mismatched_and_oversized_terminal_values_are_redacted(self):
        async def source():
            yield b"x"

        with server(TrailerHandler) as (peer, url):
            async with AsyncClient(
                profile=PROFILE, protocol="h1", timeout_ms=5000
            ) as client:
                for name, value in (
                    ("x-other", b"secret"),
                    ("x-final", b"secret" * 6000),
                ):
                    with self.subTest(name=name), self.assertRaises(Error) as caught:
                        await client.post(
                            url,
                            body=StreamingBody(
                                source(),
                                trailer_names=["x-final"],
                                trailers=lambda name=name, value=value: [(name, value)],
                            ),
                        )
                    self.assertEqual(caught.exception.kind, "request_body")
                    self.assertNotIn("secret", str(caught.exception))
        self.assertEqual(peer.records, [])
