"""HTTP/1 write choices preserve public request order and framing."""

import ssl
import unittest
from unittest.mock import patch

from phantom_http import AsyncClient, Client, Trust, _native
from test_convenience_facade import NativeClient
from test_request_bodies import Handler
from test_settings_transport import FIXTURES, ROOT, peer
from test_uploads import PROFILE, server

STRATEGIES = ("automatic", "queued")
BODY = bytes(range(256)) * 64
HEADERS = (
    ("X-Repeat", "first"),
    ("X-Middle", "opaque"),
    ("x-repeat", "last"),
)
TRAILERS = (
    ("X-Trailer", "first"),
    ("x-trailer", "last"),
)


class StringSubclass(str):
    pass


class StrategyValidationTests(unittest.TestCase):
    def test_only_the_nondefault_strategy_adds_a_native_constructor_keyword(self):
        calls = []

        def construct(*args, **kwargs):
            calls.append((args, kwargs))
            return NativeClient()

        with patch.object(_native, "NativeClient", construct):
            for client_type in (AsyncClient, Client):
                for settings, expected in (
                    ({}, {}),
                    ({"http1_write_strategy": "automatic"}, {}),
                    (
                        {"http1_write_strategy": "queued"},
                        {"http1_write_strategy": "queued"},
                    ),
                ):
                    with self.subTest(client=client_type, settings=settings):
                        client = client_type(profile=PROFILE, **settings)
                        self.assertEqual(len(calls[-1][0]), 14)
                        self.assertEqual(calls[-1][1], expected)
                        if isinstance(client, Client):
                            client.close()

    def test_public_clients_reject_values_before_constructing_the_native_client(self):
        for client_type in (AsyncClient, Client):
            for value, error in (
                (None, TypeError),
                (True, TypeError),
                (1, TypeError),
                (b"queued", TypeError),
                (StringSubclass("queued"), TypeError),
                ("Queued", ValueError),
                ("queued ", ValueError),
                ("private-unknown-strategy", ValueError),
            ):
                with self.subTest(client=client_type, type=type(value)):
                    with (
                        patch.object(_native, "NativeClient") as native,
                        self.assertRaisesRegex(
                            error, "http1_write_strategy"
                        ) as failure,
                    ):
                        client_type(profile=PROFILE, http1_write_strategy=value)
                    native.assert_not_called()
                    self.assertNotIn("private-unknown-strategy", str(failure.exception))

    def test_native_constructor_checks_exact_strings_and_redacts_invalid_values(self):
        for token in STRATEGIES:
            native = _native.NativeClient(PROFILE, "h1", http1_write_strategy=token)
            native.abort()
        for value in (
            True,
            1,
            b"queued",
            StringSubclass("queued"),
            "Queued",
            "queued\ud800",
            "private-unknown-strategy",
        ):
            with (
                self.subTest(type=type(value)),
                self.assertRaises(_native.NativeError) as failure,
            ):
                _native.NativeClient(PROFILE, "h1", http1_write_strategy=value)
            self.assertEqual(
                failure.exception.args[:2], ("input", "invalid_http1_write_strategy")
            )
            self.assertNotIn("private-unknown-strategy", str(failure.exception))


def assert_writes(test, requests, expected_headers, expected_trailers):
    test.assertEqual([record[1] for record in requests], ["/fixed", "/chunked"])
    for _, path, headers, body, trailers in requests:
        test.assertEqual(body, BODY)
        test.assertEqual(
            [
                field
                for field in headers
                if field[0].lower() in ("x-repeat", "x-middle")
            ],
            list(expected_headers),
        )
        length = [value for name, value in headers if name.lower() == "content-length"]
        codings = [
            value for name, value in headers if name.lower() == "transfer-encoding"
        ]
        if path == "/fixed":
            test.assertEqual(length, [str(len(BODY))])
            test.assertEqual(codings, [])
            test.assertEqual(trailers, [])
        else:
            test.assertEqual(length, [])
            test.assertEqual(codings, ["chunked"])
            test.assertEqual(
                trailers,
                [f"{name}: {value}\r\n".encode() for name, value in expected_trailers],
            )


class ExactStrategyTests(unittest.TestCase):
    def test_sync_exact_http1_preserves_fixed_and_chunked_requests(self):
        for strategy in STRATEGIES:
            with (
                self.subTest(strategy=strategy),
                server(Handler) as (origin, url),
                Client(
                    profile=PROFILE,
                    protocol="h1",
                    context="raw",
                    timeout_ms=5000,
                    http1_write_strategy=strategy,
                ) as client,
            ):
                for path, trailers in (("/fixed", ()), ("/chunked", TRAILERS)):
                    with client.post(
                        url + path, headers=HEADERS, body=BODY, trailers=trailers
                    ) as response:
                        self.assertEqual(response.protocol, "h1")
                        self.assertEqual(response.read(max_bytes=0), b"")
                assert_writes(self, origin.records, HEADERS, TRAILERS)


class NegotiatedStrategyTests(unittest.IsolatedAsyncioTestCase):
    async def test_async_negotiated_tls_http1_preserves_fixed_and_chunked_requests(
        self,
    ):
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(FIXTURES / "certificate.pem", FIXTURES / "key.pem")
        tls.set_alpn_protocols(["http/1.1"])
        headers = tuple((name.lower(), value) for name, value in HEADERS)
        trailers = tuple((name.lower(), value) for name, value in TRAILERS)
        for strategy in STRATEGIES:
            with self.subTest(strategy=strategy), peer(tls_context=tls) as origin:
                origin.RequestHandlerClass = Handler
                origin.records = []
                async with AsyncClient(
                    profile=PROFILE,
                    protocol="negotiated",
                    context="raw",
                    trust=Trust(roots=(ROOT,)),
                    timeout_ms=5000,
                    http1_write_strategy=strategy,
                ) as client:
                    for path, trailing in (("/fixed", ()), ("/chunked", trailers)):
                        async with await client.post(
                            origin.url + path,
                            headers=headers,
                            body=BODY,
                            trailers=trailing,
                        ) as response:
                            self.assertEqual(response.protocol, "h1")
                            self.assertEqual(await response.read(max_bytes=0), b"")
                assert_writes(self, origin.records, headers, trailers)
