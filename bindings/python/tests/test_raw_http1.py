"""Bounded HTTP/1.1 imports exercised through independent loopback peers."""

import asyncio
import sys
import unittest

from phantom_http import (
    AsyncClient,
    AttemptBudget,
    Client,
    RawRequestError,
    RedirectPolicy,
    _native,
)
from test_uploads import PROFILE, Handler, server


class ProxyRedirect(Handler):
    def do_POST(self):
        self.connection.settimeout(5)
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.records.append((self.path, list(self.headers.raw_items()), body))
        if self.path == "http://first.example/first?x=%2f":
            self.send_response(307)
            self.send_header("Location", "http://second.example/second")
        else:
            self.send_response(204)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True


class RawHttp1Tests(unittest.TestCase):
    def test_sync_import_replays_body_through_request_proxy(self):
        destination = "http://first.example/first?x=%2f"
        redirected = "http://second.example/second"
        payload = b"\x00\r\n\xff"
        message = (
            b"POST /first?x=%2f HTTP/1.1\r\nHost: first.example\r\n"
            b"Authorization: test-placeholder\r\nContent-Length: 4\r\n\r\n" + payload
        )
        budget = AttemptBudget(2)
        with (
            server(ProxyRedirect) as (proxy, proxy_url),
            Client(profile=PROFILE, context="raw", timeout_ms=5000) as client,
            client.request_from_http1(
                destination,
                message,
                maximum_bytes=len(message),
                proxy=proxy_url,
                redirect_policy=RedirectPolicy.limited(1),
                redirect_history_limit=1,
                budget=budget,
            ) as response,
        ):
            self.assertEqual((response.status, response.protocol), (204, "h1"))
            self.assertEqual(response.url, redirected)
            self.assertEqual(response.redirects_followed, 1)
            self.assertEqual(len(response.redirect_history.entries), 1)
            self.assertEqual(response.read(max_bytes=0), b"")
        self.assertEqual(budget.remaining, 0)
        self.assertEqual(
            [path for path, _, _ in proxy.records], [destination, redirected]
        )
        self.assertEqual([body for _, _, body in proxy.records], [payload, payload])
        self.assertEqual(
            [
                any(name.lower() == "authorization" for name, _ in fields)
                for _, fields, _ in proxy.records
            ],
            [True, False],
        )

    def test_invalid_messages_are_redacted_and_never_spend_an_attempt(self):
        marker = b"private-placeholder"
        budget = AttemptBudget(1)
        with server() as (peer, origin):
            host = origin.removeprefix("http://").encode("ascii")
            message = (
                b"POST /one?x=%2f HTTP/1.1\r\nHost: "
                + host
                + b"\r\nX-Private: "
                + marker
                + b"\r\nContent-Length: 0\r\n\r\n"
            )
            url = origin + "/one?x=%2f"
            with Client(profile=PROFILE, base_url=origin, timeout_ms=5000) as client:
                for destination, raw, maximum, kind in (
                    (url, message, len(message) - 1, "input_too_large"),
                    (url, message, 0, "input_too_large"),
                    (url, b"", 0, "invalid_syntax"),
                    ("/one?x=%2f", message, len(message), "invalid_destination"),
                    (origin + "/one?x=%2F", message, len(message), "target_mismatch"),
                    (
                        url,
                        message.replace(b"HTTP/1.1", b"HTTP/1.0"),
                        len(message),
                        "unsupported_version",
                    ),
                    (
                        url,
                        message.replace(host, b"other.test"),
                        len(message),
                        "host_mismatch",
                    ),
                    (
                        url,
                        message.replace(b"Length: 0", b"Length: 1"),
                        len(message),
                        "body_length_mismatch",
                    ),
                ):
                    with (
                        self.subTest(kind=kind),
                        self.assertRaises(RawRequestError) as caught,
                    ):
                        client.request_from_http1(
                            destination, raw, maximum_bytes=maximum, budget=budget
                        )
                    error = caught.exception
                    self.assertEqual(
                        (error.category, error.kind, error.protocol),
                        ("raw_request", kind, "h1"),
                    )
                    self.assertNotIn(marker.decode("ascii"), repr(error))
                    self.assertIsNone(error.original)
        self.assertEqual(peer.records, [])
        self.assertEqual(budget.remaining, 1)

    def test_require_exact_bytes_and_explicit_usize_bound(self):
        class BytesSubclass(bytes):
            pass

        class IntSubclass(int):
            pass

        url = "http://invalid.test/"
        with Client(profile=PROFILE) as client:
            for message, maximum, error in (
                (bytearray(), 0, TypeError),
                (BytesSubclass(), 0, TypeError),
                (b"", True, TypeError),
                (b"", IntSubclass(0), TypeError),
                (b"", -1, ValueError),
                (b"", 2 * sys.maxsize + 2, ValueError),
            ):
                with (
                    self.subTest(message=type(message), maximum=maximum),
                    self.assertRaises(error),
                ):
                    client.request_from_http1(url, message, maximum_bytes=maximum)
            with self.assertRaises(TypeError):
                client.request_from_http1(url, b"")
            with self.assertRaisesRegex(TypeError, "unsupported raw HTTP/1.1"):
                client.request_from_http1(url, b"", maximum_bytes=0, params={"x": 1})
            with self.assertRaises(RawRequestError) as caught:
                client.request_from_http1(url, b"", maximum_bytes=2 * sys.maxsize + 1)
            self.assertEqual(caught.exception.kind, "invalid_syntax")


class AsyncRawHttp1Tests(unittest.IsolatedAsyncioTestCase):
    async def test_import_preserves_order_bytes_and_hooks_with_h2_client(self):
        payload = b"\x00\r\n\xff"
        seen = []

        async def observe(context):
            await asyncio.sleep(0)
            self.assertEqual(context.method, "POST")
            self.assertTrue(all(field.sensitive for field in context.headers))
            seen.extend((field.name, field.value) for field in context.headers)

        def inherited_hook(_):
            self.fail("inherited hook should be bypassed")

        with server() as (peer, origin):
            host = origin.removeprefix("http://").encode("ascii")
            message = (
                b"POST /send?x=%2f HTTP/1.1\r\nX-First: first\r\nHost: "
                + host
                + b"\r\nContent-Length: 4\r\nx-repeat: one\r\nX-Repeat: two\r\n"
                b"X-Bytes: \x80\xff\r\n\r\n" + payload
            )
            async with AsyncClient(
                profile=PROFILE,
                protocol="h2",
                context="raw",
                timeout_ms=5000,
                header_hooks=(inherited_hook,),
            ) as client:
                response = await client.request_from_http1(
                    origin + "/send?x=%2f",
                    message,
                    maximum_bytes=len(message),
                    header_hooks=(observe,),
                    without_client_hooks=True,
                )
                self.assertEqual(response.protocol, "h1")
                self.assertEqual(await response.read(max_bytes=len(payload)), payload)
        self.assertEqual(len(peer.records), 1)
        path, fields, body = peer.records[0]
        self.assertEqual((path, body), ("/send?x=%2f", payload))
        self.assertEqual(
            [
                (name, value.encode("latin-1"))
                for name, value in fields
                if name.lower().startswith("x-")
            ],
            [
                ("X-First", b"first"),
                ("x-repeat", b"one"),
                ("X-Repeat", b"two"),
                ("X-Bytes", b"\x80\xff"),
            ],
        )
        self.assertEqual(
            [
                (name.lower(), value)
                for name, value in seen
                if name.lower() == "x-repeat"
            ],
            [("x-repeat", b"one"), ("x-repeat", b"two")],
        )

    async def test_native_rejects_raw_input_bypassing_the_facade(self):
        native = _native.NativeClient(PROFILE, "h1")
        for raw, kind in (
            ([b"", 0], "invalid_raw_http1"),
            ((b"",), "invalid_raw_http1"),
            ((bytearray(), 0), "invalid_raw_http1_message"),
            ((b"", True), "invalid_raw_http1_maximum_bytes"),
            ((b"", -1), "invalid_raw_http1_maximum_bytes"),
            ((b"", 2 * sys.maxsize + 2), "invalid_raw_http1_maximum_bytes"),
        ):
            with (
                self.subTest(raw=raw),
                self.assertRaises(_native.NativeError) as caught,
            ):
                await native.request(
                    {
                        "method": None,
                        "url": "http://invalid.test/",
                        "headers": [],
                        "raw_http1": raw,
                    }
                )
            self.assertEqual(caught.exception.args[:2], ("input", kind))
