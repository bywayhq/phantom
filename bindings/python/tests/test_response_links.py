"""Link fields preserve header and parameter order without claiming the body."""

import threading
import unittest
from dataclasses import FrozenInstanceError
from unittest.mock import patch

from phantom_http import (
    AsyncClient,
    Client,
    Link,
    LinkParameter,
    LinkParseError,
    ResponseHeader,
    ResponseHeaders,
    _native,
)
from test_client import OPTIONS
from test_uploads import Handler as UploadHandler
from test_uploads import server

FIRST = (
    b'<../page?q=%2F>; REL="Next link"; rel=ignored; anchor="../context"; '
    b'title="caf\xe9"; title=""; link'
)
SECOND = b"</last>; title*=UTF-8''caf%C3%A9; flag, <#section>"
BUDGET = len(FIRST) + len(SECOND) + 1
EXPECTED = (
    Link(
        "../page?q=%2F",
        (
            LinkParameter("REL", b"Next link"),
            LinkParameter("rel", b"ignored"),
            LinkParameter("anchor", b"../context"),
            LinkParameter("title", b"caf\xe9"),
            LinkParameter("title", b""),
            LinkParameter("link", None),
        ),
        ("Next", "link"),
        "../context",
    ),
    Link(
        "/last",
        (LinkParameter("title*", b"UTF-8''caf%C3%A9"), LinkParameter("flag", None)),
        (),
        None,
    ),
    Link("#section", (), (), None),
)


class Handler(UploadHandler):
    def do_GET(self):
        self.wfile.write(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nLink: "
            + FIRST
            + b"\r\nX-Adjacent: unrelated\r\nlInK: "
            + SECOND
            + b"\r\n\r\n"
        )
        if self.server.release_body.wait(5):
            self.wfile.write(b"hello")


class LinkFacadeTests(unittest.TestCase):
    def test_budget_validation_and_forwarding_order(self):
        headers = ResponseHeaders(
            (
                ResponseHeader("Link", FIRST, False),
                ResponseHeader("X-Adjacent", b"unrelated", False),
                ResponseHeader("lInK", SECOND, False),
            )
        )
        with patch.object(
            _native, "parse_response_links", return_value=[], create=True
        ) as parse:
            for invalid in (True, 1.0, None, "1"):
                with self.subTest(invalid=invalid), self.assertRaises(TypeError):
                    headers.links(max_bytes=invalid)
            for invalid in (-1, 2**128):
                with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                    headers.links(max_bytes=invalid)
            parse.assert_not_called()
            self.assertEqual(headers.links(max_bytes=BUDGET), ())
            self.assertEqual(tuple(parse.call_args.args[0]), (FIRST, SECOND))
            self.assertEqual(parse.call_args.args[1], BUDGET)


class LinkParserTests(unittest.TestCase):
    def test_ordered_parser_errors_and_redaction(self):
        malformed = b"</ok>, x-private"
        headers = ResponseHeaders(
            (
                ResponseHeader("Link", FIRST, False),
                ResponseHeader("link", malformed, False),
                ResponseHeader("Link", SECOND, False),
            )
        )
        budget = len(FIRST) + 1 + len(malformed)
        for maximum, expected in (
            (budget - 1, ("input_too_large", 1, 0)),
            (budget, ("invalid_syntax", 1, 7)),
        ):
            with (
                self.subTest(maximum=maximum),
                self.assertRaises(LinkParseError) as caught,
            ):
                headers.links(max_bytes=maximum)
            error = caught.exception
            self.assertEqual(
                (error.kind, error.value_index, error.byte_offset), expected
            )
            self.assertNotIn("x-private", str(error))
            self.assertNotIn("x-private", repr(error))
            self.assertTrue(error.__suppress_context__)

    def test_native_consumes_only_values_through_the_budget_failure(self):
        def values():
            yield b""
            yield b""
            raise AssertionError("parser requested a value past its budget")

        with self.assertRaises(_native.NativeLinkParseError) as caught:
            _native.parse_response_links(values(), 0)
        self.assertEqual(caught.exception.args, ("input_too_large", 1, 0))
        self.assertEqual(ResponseHeaders().links(max_bytes=0), ())

    def test_sync_reads_body_after_successful_and_failed_link_parsing(self):
        with server(Handler) as (peer, origin), Client(**OPTIONS) as client:
            peer.release_body = threading.Event()
            with client.get(origin) as response:
                try:
                    with self.assertRaises(LinkParseError) as caught:
                        response.headers.links(max_bytes=BUDGET - 1)
                    self.assertEqual(caught.exception.kind, "input_too_large")
                    self.assertEqual(caught.exception.value_index, 1)
                    links = response.headers.links(max_bytes=BUDGET)
                    self.assertEqual(links, EXPECTED)
                    self.assertEqual(response.trailers.state, "pending")
                finally:
                    peer.release_body.set()
                self.assertEqual(response.read(max_bytes=5), b"hello")
        self.assertEqual(response.headers.links(max_bytes=BUDGET), EXPECTED)
        self.assertTrue(links[1].parameters[0].is_extended)
        self.assertFalse(links[1].parameters[1].is_extended)
        self.assertEqual(links[0].first_parameter("TITLE").value, b"caf\xe9")
        self.assertIsNone(links[0].first_parameter("LINK"))
        self.assertTrue(links[0].has_relation("LINK"))
        self.assertFalse(links[0].has_relation("LINK"))
        self.assertFalse(links[0].has_relation("ignored"))
        with self.assertRaises(FrozenInstanceError):
            links[0].target = "/changed"
        with self.assertRaises(FrozenInstanceError):
            links[0].parameters[0].value = b"changed"
        self.assertNotIn("page", repr(links))
        self.assertNotIn("title", repr(links))


class AsyncLinkParserTests(unittest.IsolatedAsyncioTestCase):
    async def test_async_header_parse_is_independent_of_body_progress(self):
        with server(Handler) as (peer, origin):
            peer.release_body = threading.Event()
            async with (
                AsyncClient(**OPTIONS) as client,
                client.stream("GET", origin) as response,
            ):
                try:
                    self.assertEqual(response.headers.links(max_bytes=BUDGET), EXPECTED)
                    self.assertEqual(response.trailers.state, "pending")
                finally:
                    peer.release_body.set()
                self.assertEqual(await response.read(max_bytes=5), b"hello")
