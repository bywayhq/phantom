"""Typed HTTP proxy routes against independent loopback peers."""

import hashlib
import unittest
from dataclasses import FrozenInstanceError
from types import SimpleNamespace
from unittest.mock import patch
from urllib.request import parse_http_list, parse_keqv_list

import phantom_http
from phantom_http import (
    INHERIT,
    AsyncClient,
    Client,
    Error,
    Header,
    HttpProxy,
    Proxy,
    Trust,
)
from test_convenience_facade import NativeClient
from test_http2 import H2Peer
from test_settings_transport import ROOT, peer
from test_uploads import PROFILE, Handler, server

TARGET = "http://target.invalid"


def sha256(text):
    return hashlib.sha256(text.encode("ascii")).hexdigest()


class DigestProxyHandler(Handler):
    def do_GET(self):
        self.connection.settimeout(5)
        authorization = self.headers.get("Proxy-Authorization")
        if authorization is None:
            self.server.records.append((self.path, None, self.client_address))
            self.send_response(407)
            self.send_header(
                "Proxy-Authenticate",
                'Digest realm="loopback", nonce="test-nonce", algorithm=SHA-256, qop="auth"',
            )
            self.send_header("Content-Length", "0")
            self.end_headers()
            self.wfile.flush()
            return

        if not authorization.startswith("Digest "):
            raise AssertionError("expected the configured Digest scheme")
        fields = parse_keqv_list(parse_http_list(authorization[len("Digest ") :]))
        expected = {
            "algorithm": "SHA-256",
            "username": "fixture",
            "realm": "loopback",
            "nonce": "test-nonce",
            "uri": self.path,
            "qop": "auth",
        }
        if any(fields.get(name) != value for name, value in expected.items()):
            raise AssertionError("incorrect Digest challenge fields")
        user_hash = sha256("fixture:loopback:fixture-password")
        common = f"{user_hash}:test-nonce:{fields['nc']}:{fields['cnonce']}:auth"
        if fields["response"] != sha256(f"{common}:{sha256(f'GET:{self.path}')}"):
            raise AssertionError("incorrect Digest response")
        proof = sha256(f"{common}:{sha256(f':{self.path}')}")
        self.server.records.append((self.path, fields["nc"], self.client_address))
        self.send_response(200)
        self.send_header("Content-Length", "5")
        self.send_header(
            "Proxy-Authentication-Info",
            f'rspauth="{proof}", qop=auth, cnonce="{fields["cnonce"]}", nc={fields["nc"]}',
        )
        self.end_headers()
        self.wfile.write(b"hello")
        self.wfile.flush()


class EarlyConnectHandler(Handler):
    rbufsize = 0

    def do_CONNECT(self):
        self.connection.settimeout(5)
        first_record = self.rfile.read(1)
        self.server.records.append(
            (self.path, list(self.headers.raw_items()), first_record)
        )
        self.send_response(502)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.flush()
        self.close_connection = True


class HttpProxyFacadeTests(unittest.IsolatedAsyncioTestCase):
    async def test_native_owner_is_created_once_and_only_typed_calls_pass_route(self):
        owner = object()
        native = NativeClient()
        constructors = []
        factories = []

        def create_route(*inputs):
            factories.append(inputs)
            return owner

        def create_client(*args, **kwargs):
            constructors.append((args, kwargs))
            return native

        fields = [
            Header("X-First", "secret-header", sensitive=True),
            ("x-first", b"two"),
        ]
        with (
            patch.object(
                phantom_http._native,
                "NativeRoute",
                SimpleNamespace(http=create_route),
                create=True,
            ),
            patch.object(phantom_http._native, "NativeClient", create_client),
        ):
            route = HttpProxy(
                "https://proxy.invalid",
                transport="h2",
                auth="digest",
                username="fixture-user",
                password="fixture-password",
                connect_headers=iter(fields),
            )
            fields.clear()
            self.assertEqual(
                route.connect_headers,
                (
                    Header("X-First", b"secret-header", sensitive=True),
                    Header("x-first", b"two"),
                ),
            )
            self.assertNotIn("proxy.invalid", repr(route))
            self.assertNotIn("fixture-user", repr(route))
            self.assertNotIn("fixture-password", repr(route))
            self.assertNotIn("secret-header", repr(route))
            with self.assertRaises(FrozenInstanceError):
                route.url = "http://changed.invalid"

            async with AsyncClient(profile=PROFILE, proxy=route) as client:
                args, kwargs = constructors[-1]
                self.assertEqual(len(args), 14)
                self.assertEqual((args[3], args[9], args[10]), (None, None, None))
                self.assertEqual(kwargs, {"route": owner})

                expected = [
                    (route, {"route": owner}),
                    (INHERIT, {}),
                    (None, {"proxy": (None, None, None)}),
                    (
                        "http://legacy.invalid",
                        {"proxy": ("http://legacy.invalid", None, None)},
                    ),
                    (
                        Proxy("socks5://legacy.invalid", "user", "pass"),
                        {
                            "proxy": ("socks5://legacy.invalid", "user", "pass"),
                        },
                    ),
                ]
                for proxy, options in expected:
                    async with await client.get(TARGET, proxy=proxy):
                        fields = native.calls[-1]
                        routing = {
                            key: fields[key]
                            for key in ("proxy", "route")
                            if key in fields
                        }
                        self.assertEqual(routing, options)
                request = client.build_request("GET", TARGET, proxy=route)
                async with await client.send(request):
                    fields = native.calls[-1]
                    self.assertIs(fields["route"], owner)
                    self.assertNotIn("proxy", fields)
        self.assertEqual(
            factories,
            [
                (
                    "https://proxy.invalid",
                    "h2",
                    "digest",
                    "fixture-user",
                    "fixture-password",
                    [("X-First", b"secret-header", True), ("x-first", b"two", False)],
                    False,
                )
            ],
        )

    async def test_invalid_configuration_is_rejected_without_constructing_native_route(
        self,
    ):
        with patch.object(
            phantom_http._native,
            "NativeRoute",
            SimpleNamespace(http=lambda *_: self.fail("unexpected native factory")),
            create=True,
        ):
            for kwargs, failure in (
                ({"transport": "h3"}, ValueError),
                ({"auth": "unknown"}, ValueError),
                ({"auth": "digest"}, ValueError),
                ({"username": "fixture"}, ValueError),
                ({"username": 2, "password": "fixture"}, TypeError),
                ({"speculative_tls": 1}, TypeError),
                ({"speculative_tls": True, "transport": "h2"}, ValueError),
                ({"connect_headers": (("X", "a") for _ in range(257))}, ValueError),
            ):
                with self.assertRaises(failure):
                    HttpProxy("https://proxy.invalid", **kwargs)


class HttpProxyWireTests(unittest.TestCase):
    def test_sha256_digest_forwarding_reuses_authenticated_route(self):
        with server(DigestProxyHandler) as (proxy, url):
            typed = HttpProxy(
                url, auth="digest", username="fixture", password="fixture-password"
            )
            with Client(
                profile=PROFILE, protocol="h1", proxy=typed, timeout_ms=5000
            ) as client:
                with client.get(TARGET + "/first?escaped=%2f") as response:
                    self.assertEqual(response.read(max_bytes=5), b"hello")
                request = client.build_request("GET", TARGET + "/second", proxy=typed)
                with client.send(request) as response:
                    self.assertEqual(response.read(max_bytes=5), b"hello")

        self.assertEqual(
            [(path, count) for path, count, _ in proxy.records],
            [
                (TARGET + "/first?escaped=%2f", None),
                (TARGET + "/first?escaped=%2f", "00000001"),
                (TARGET + "/second", "00000002"),
            ],
        )
        self.assertEqual(len({connection for _, _, connection in proxy.records}), 1)

    def test_basic_remains_challenge_driven_without_speculation(self):
        with peer(basic_auth=True) as proxy:
            route = HttpProxy(proxy.url, username="user", password="pass", auth="basic")
            with (
                Client(profile=PROFILE, protocol="h1", timeout_ms=5000) as client,
                client.get(TARGET + "/basic", proxy=route) as response,
            ):
                self.assertEqual(response.read(max_bytes=5), b"hello")

        self.assertEqual(
            [record[0] for record in proxy.requests], [TARGET + "/basic"] * 2
        )
        self.assertEqual(
            [
                {name.lower(): value for name, value in record[2]}.get(
                    "proxy-authorization"
                )
                for record in proxy.requests
            ],
            [None, "Basic dXNlcjpwYXNz"],
        )

    def test_explicit_connect_fields_precede_authorization_and_speculative_tls(self):
        with server(EarlyConnectHandler) as (proxy, url):
            route = HttpProxy(
                url,
                username="user",
                password="pass",
                connect_headers=[
                    ("X-First", "a"),
                    ("X-Second", b"b"),
                    ("x-first", "c"),
                ],
                speculative_tls=True,
            )
            with Client(
                profile=PROFILE, protocol="h1", proxy=route, timeout_ms=5000
            ) as client:
                with self.assertRaises(Error) as rejected:
                    client.get("https://target.invalid:443/")
                self.assertEqual(rejected.exception.kind, "proxy")

        self.assertEqual(len(proxy.records), 1)
        authority, headers, first_record = proxy.records[0]
        self.assertEqual(authority, "target.invalid:443")
        self.assertEqual(
            headers,
            [
                ("Host", "target.invalid:443"),
                ("X-First", "a"),
                ("X-Second", "b"),
                ("x-first", "c"),
                ("Proxy-Authorization", "Basic dXNlcjpwYXNz"),
            ],
        )
        self.assertEqual(first_record, b"\x16")

    def test_native_calls_reject_a_route_and_legacy_proxy_together(self):
        route = HttpProxy("http://127.0.0.1:1")
        with self.assertRaises(phantom_http._native.NativeError) as failure:
            phantom_http._native.NativeClient(
                PROFILE, "h1", proxy=route.url, route=route._native
            )
        self.assertEqual(failure.exception.args[1], "proxy_and_route")

        with (
            Client(profile=PROFILE, protocol="h1") as client,
            self.assertRaises(phantom_http._native.NativeError) as failure,
        ):
            client._async._native.request(
                {
                    "method": "GET",
                    "url": TARGET,
                    "headers": [],
                    "proxy": (None, None, None),
                    "route": route._native,
                }
            )
        self.assertEqual(failure.exception.args[1], "proxy_and_route")

    def test_h2_without_tls_and_invalid_native_inputs_are_redacted(self):
        for url, kwargs, kind in (
            (
                "http://proxy.invalid",
                {"transport": "h2"},
                "invalid_http_proxy_transport",
            ),
            ("http://:fixture-secret@proxy.invalid", {}, "invalid_http_proxy"),
            (
                "https://proxy.invalid",
                {"username": "u:fixture-secret", "password": "p"},
                "invalid_proxy_credentials",
            ),
            ("https://proxy.invalid/" + "x" * 65536, {}, "invalid_http_proxy"),
        ):
            with self.assertRaises(Error) as failure:
                HttpProxy(url, **kwargs)
            self.assertEqual(failure.exception.kind, kind)
            self.assertNotIn("fixture-secret", str(failure.exception))


class AsyncHttpProxyWireTests(unittest.IsolatedAsyncioTestCase):
    async def test_h2_https_forward_proxy_reuses_one_tls_connection_across_call_styles(
        self,
    ):
        with H2Peer(tls=True) as proxy:
            route = HttpProxy(proxy.url, transport="h2")
            async with AsyncClient(
                profile=PROFILE,
                protocol="h2",
                proxy=route,
                timeout_ms=5000,
                trust=Trust(proxy_roots=(ROOT,)),
            ) as client:
                async with await client.get(TARGET + "/default") as response:
                    self.assertEqual(await response.read(max_bytes=5), b"hello")
                async with client.stream(
                    "GET", TARGET + "/override", proxy=route
                ) as response:
                    self.assertEqual(response.protocol, "h2")
                    self.assertEqual(await response.read(max_bytes=5), b"hello")
                prepared = client.build_request(
                    "GET", TARGET + "/prepared", proxy=route
                )
                async with await client.send(prepared) as response:
                    self.assertEqual(await response.read(max_bytes=5), b"hello")

        self.assertFalse(proxy.premature_close)
        self.assertEqual(
            proxy.requests, [(1, b"/default"), (3, b"/override"), (5, b"/prepared")]
        )
        for fields in proxy.headers:
            self.assertEqual(dict(fields)[b":scheme"], b"http")
            self.assertEqual(dict(fields)[b":authority"], b"target.invalid")
