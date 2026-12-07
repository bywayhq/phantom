"""Incremental response readers against independent chunked HTTP/1 peers."""

import asyncio
import threading
import unittest

from phantom_http import (
    AsyncClient,
    BodyLimitExceeded,
    Client,
    DecodeError,
    Error,
    ResponseHeader,
    ResponseTrailers,
    TimeoutError,
    TimeoutOverrides,
)
from test_client import OPTIONS
from test_response_trailers import chunk
from test_uploads import Handler as UploadHandler
from test_uploads import server

TRAILERS = ResponseTrailers("complete", (ResponseHeader("X-End", b"done", False),))


class Handler(UploadHandler):
    def do_GET(self):
        self.connection.settimeout(5)
        head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
        for value in self.server.content_types:
            head += b"Content-Type: " + value + b"\r\n"
        self.wfile.write(head + b"\r\n")
        for data in self.server.chunks:
            self.wfile.write(chunk(data))
        release = getattr(self.server, "release", None)
        if release is not None and not release.wait(5):
            raise AssertionError("reader did not release the peer")
        self.wfile.write(b"0\r\nX-End: done\r\n\r\n")


class AsyncTextStreamTests(unittest.IsolatedAsyncioTestCase):
    async def test_decodes_split_boms_and_code_points_with_whatwg_labels(self):
        with server(Handler) as (peer, origin):
            async with AsyncClient(**OPTIONS) as client:
                for content_types, chunks, expected in (
                    ((), (b"a", b"\xe2\x82", b"\xacb"), "a€b"),
                    (
                        (b"Text/Plain; Charset=ISO-8859-1",),
                        (b"\x80\x96",),
                        "€–",
                    ),
                    (
                        (b"text/plain; charset=windows-1252",),
                        (b"\xef", b"\xbb\xbf", b"caf\xc3", b"\xa9"),
                        "café",
                    ),
                    (
                        (b"text/plain; charset=windows-1252",),
                        (b"\xff", b"\xfeA\x00=\xd8", b"\x00\xde"),
                        "A😀",
                    ),
                ):
                    with self.subTest(content_types=content_types, chunks=chunks):
                        peer.content_types = content_types
                        peer.chunks = chunks
                        response = await client.get(origin)
                        self.assertEqual(
                            [text async for text in response.iter_text(1)],
                            list(expected),
                        )
                        self.assertEqual(response.trailers, TRAILERS)

    async def test_lines_handle_empty_unterminated_and_split_crlf(self):
        with server(Handler) as (peer, origin):
            async with AsyncClient(**OPTIONS) as client:
                peer.content_types = ()
                for data, expected in (
                    (b"", []),
                    (b"\r\n", [""]),
                    (b"\n\n", ["", ""]),
                    (
                        "\r\nfirst\rsecond\n\nthird\r\nlast\u2028line".encode(),
                        ["", "first", "second", "", "third", "last\u2028line"],
                    ),
                ):
                    peer.chunks = (data,) if data else ()
                    for chunk_size in (1, 65536):
                        with self.subTest(data=data, chunk_size=chunk_size):
                            response = await client.get(origin)
                            self.assertEqual(
                                [
                                    line
                                    async for line in response.iter_lines(chunk_size)
                                ],
                                expected,
                            )
                            self.assertEqual(response.trailers, TRAILERS)

    async def test_bad_metadata_leaves_the_unread_body_available(self):
        with server(Handler) as (peer, origin):
            async with AsyncClient(**OPTIONS) as client:
                data = b"\xef\xbb\xbfprivate body"
                peer.chunks = (data,)
                for content_types, kind in (
                    ((b"text/plain; charset=private-charset",), "unsupported_charset"),
                    ((b"text/plain; charset=",), "invalid_content_type"),
                    ((b"text/plain", b"text/plain"), "invalid_content_type"),
                ):
                    with self.subTest(content_types=content_types):
                        peer.content_types = content_types
                        response = await client.get(origin)
                        with self.assertRaises(DecodeError) as caught:
                            await anext(response.iter_text(1))
                        self.assertEqual(caught.exception.kind, kind)
                        self.assertEqual(caught.exception.protocol, "h1")
                        self.assertNotIn("private", str(caught.exception))
                        self.assertEqual(response.trailers.state, "pending")
                        self.assertEqual(await response.read(max_bytes=len(data)), data)
                        self.assertEqual(response.trailers, TRAILERS)

    async def test_eof_decode_failure_retains_only_validated_wire_trailers(self):
        with server(Handler) as (peer, origin):
            async with AsyncClient(**OPTIONS) as client:
                peer.content_types = ()
                for data, trailers in (
                    (b"valid\xc3", TRAILERS),
                    (b"valid\xffleft", ResponseTrailers("unavailable", None)),
                ):
                    peer.chunks = (data,)
                    response = await client.get(origin)
                    text = response.iter_text(1)
                    self.assertEqual(await anext(text), "v")
                    self.assertEqual(response.trailers.state, "pending")
                    with self.assertRaises(DecodeError) as caught:
                        async for _ in text:
                            pass
                    self.assertEqual(caught.exception.kind, "text_decode")
                    self.assertEqual(response.trailers, trailers)

    async def test_line_cap_counts_utf8_bytes_and_allows_empty_lines_at_zero(self):
        with server(Handler) as (peer, origin):
            async with AsyncClient(**OPTIONS) as client:
                peer.content_types = (b"text/plain; charset=ISO-8859-1",)
                peer.chunks = (b"\r\n", b"\x80", b"\r\n")
                response = await client.get(origin)
                self.assertEqual(
                    [line async for line in response.iter_lines(1, max_line_bytes=3)],
                    ["", "€"],
                )
                response = await client.get(origin)
                lines = response.iter_lines(1, max_line_bytes=2)
                self.assertEqual(await anext(lines), "")
                with self.assertRaises(BodyLimitExceeded) as caught:
                    await anext(lines)
                self.assertEqual(caught.exception.kind, "text_line_limit")
                self.assertEqual(response.trailers.state, "unavailable")

                peer.chunks = (b"\r",)
                response = await client.get(origin)
                self.assertEqual(
                    [line async for line in response.iter_lines(1, max_line_bytes=0)],
                    [""],
                )

    async def test_text_owns_the_body_between_chunks_and_cancellation_abandons_it(self):
        with server(Handler) as (peer, origin):
            peer.content_types = ()
            peer.chunks = (b"a",)
            peer.release = threading.Event()
            try:
                async with AsyncClient(**OPTIONS) as client:
                    response = await client.get(origin)
                    text = response.iter_text(1)
                    self.assertEqual(await anext(text), "a")
                    with self.assertRaises(Error) as caught:
                        await response.read_chunk(1)
                    self.assertEqual(caught.exception.kind, "body_consumed")
                    self.assertEqual(response.trailers.state, "pending")
                    pending = asyncio.create_task(anext(text))
                    await asyncio.sleep(0)
                    self.assertFalse(pending.done())
                    pending.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await pending
                    self.assertEqual(response.trailers.state, "unavailable")
            finally:
                peer.release.set()

    async def test_explicit_close_does_not_flush_an_unterminated_line(self):
        with server(Handler) as (peer, origin):
            peer.content_types = ()
            peer.chunks = (b"first\nunfinished",)
            peer.release = threading.Event()
            try:
                async with AsyncClient(**OPTIONS) as client:
                    response = await client.get(origin)
                    lines = response.iter_lines()
                    self.assertEqual(await anext(lines), "first")
                    response.close()
                    with self.assertRaises(Error) as caught:
                        await anext(lines)
                    self.assertEqual(caught.exception.kind, "body_closed")
                    self.assertEqual(response.trailers.state, "unavailable")
            finally:
                peer.release.set()

    async def test_reading_lines_preserves_the_request_total_deadline(self):
        with server(Handler) as (peer, origin):
            peer.content_types = ()
            peer.chunks = (b"first\nunfinished",)
            peer.release = threading.Event()
            try:
                async with AsyncClient(**OPTIONS) as client:
                    response = await client.get(
                        origin, timeouts=TimeoutOverrides(total=0.5)
                    )
                    lines = response.iter_lines()
                    self.assertEqual(await anext(lines), "first")
                    with self.assertRaises(TimeoutError) as caught:
                        await anext(lines)
                    self.assertEqual(caught.exception.timeout_phase, "total")
                    self.assertEqual(response.trailers.state, "unavailable")
            finally:
                peer.release.set()


class SyncTextStreamTests(unittest.TestCase):
    def test_sync_text_rejects_partial_raw_read_and_streams_a_fresh_response(self):
        with server(Handler) as (peer, origin), Client(**OPTIONS) as client:
            peer.content_types = (b"text/plain; charset=ISO-8859-1",)
            peer.chunks = (b"a\x80",)
            response = client.get(origin)
            raw = response.iter_bytes(1)
            self.assertEqual(next(raw), b"a")
            with self.assertRaises(Error) as caught:
                next(response.iter_text(1))
            self.assertEqual(caught.exception.kind, "body_consumed")
            self.assertEqual(list(raw), [b"\x80"])
            self.assertEqual(list(client.get(origin).iter_text(1)), ["a", "€"])

    def test_sync_line_close_abandons_pending_trailers(self):
        with server(Handler) as (peer, origin), Client(**OPTIONS) as client:
            peer.content_types = ()
            peer.chunks = (b"first\r",)
            peer.release = threading.Event()
            try:
                response = client.get(origin)
                lines = response.iter_lines(1)
                self.assertEqual(next(lines), "first")
                self.assertEqual(response.trailers.state, "pending")
                lines.close()
                self.assertEqual(response.trailers.state, "unavailable")
            finally:
                peer.release.set()
