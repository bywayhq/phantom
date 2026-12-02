"""Typed SOCKS routes preserve credentials and origin address forms on the wire."""

import socket
import threading
import unittest
from dataclasses import FrozenInstanceError
from types import SimpleNamespace
from unittest.mock import patch

from phantom_http import (
    AsyncClient,
    Client,
    Error,
    HostOverride,
    NetworkOptions,
    Proxy,
    Socks4Proxy,
    Socks5Proxy,
    _native,
)
from phantom_http._proxy import _proxy_fields
from test_settings_transport import PROFILE, SocksPeer

ORIGIN = "http://origin.invalid:8123/path"
NETWORK = NetworkOptions(
    host_overrides=(HostOverride("origin.invalid", ("127.0.0.9",)),)
)


class AddressPeer:
    """Observe one loopback SOCKS4 or unauthenticated SOCKS5 TCP request."""

    def __init__(self, scheme):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.listener.settimeout(5)
        self.url = f"{scheme}://127.0.0.1:{self.listener.getsockname()[1]}"
        self.socks4 = scheme in ("socks4", "socks4a")
        self.destination = None
        self.user_id = None
        self.http = None
        self.failure = None
        self.worker = threading.Thread(target=self.run, daemon=True)

    def __enter__(self):
        self.worker.start()
        return self

    def __exit__(self, _, error, __):
        self.worker.join(5)
        self.listener.close()
        if error is None:
            if self.worker.is_alive():
                raise AssertionError("SOCKS peer did not stop")
            if self.failure is not None:
                raise self.failure

    def run(self):
        try:
            stream, _ = self.listener.accept()
            with stream, stream.makefile("rb") as reader:
                stream.settimeout(5)

                def exact(count):
                    data = reader.read(count)
                    if len(data) != count:
                        raise AssertionError("incomplete SOCKS exchange")
                    return data

                def cstring():
                    data = bytearray()
                    for _ in range(256):
                        byte = exact(1)
                        if byte == b"\x00":
                            return bytes(data)
                        data.extend(byte)
                    raise AssertionError("unterminated SOCKS4 field")

                if self.socks4:
                    if exact(2) != b"\x04\x01":
                        raise AssertionError("expected SOCKS4 CONNECT")
                    port = int.from_bytes(exact(2), "big")
                    address = exact(4)
                    self.user_id = cstring()
                    domain = cstring() if address == b"\x00\x00\x00\x01" else None
                    self.destination = address, domain, port
                    stream.sendall(b"\x00\x5a\x00\x00\x00\x00\x00\x00")
                else:
                    if exact(3) != b"\x05\x01\x00":
                        raise AssertionError("expected SOCKS5 no-auth greeting")
                    stream.sendall(b"\x05\x00")
                    if exact(4) != b"\x05\x01\x00\x01":
                        raise AssertionError("expected SOCKS5 IPv4 CONNECT")
                    self.destination = exact(4), int.from_bytes(exact(2), "big")
                    stream.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
                self.http = reader.readline(4097)
                remaining = 4096 - len(self.http)
                while True:
                    line = reader.readline(remaining + 1)
                    remaining -= len(line)
                    if remaining < 0 or not line:
                        raise AssertionError(
                            "incomplete or oversized HTTP request head"
                        )
                    if line == b"\r\n":
                        break
                stream.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                )
        except Exception as error:
            self.failure = error


class SocksRouteFacadeTests(unittest.TestCase):
    def test_typed_routes_hold_one_native_route_and_legacy_inputs_keep_their_shape(
        self,
    ):
        v4, v5 = object(), object()
        calls = []

        def socks4(url, user_id):
            calls.append((url, user_id))
            return v4

        def socks5(url, username, password):
            calls.append((url, username, password))
            return v5

        with patch.object(
            _native,
            "NativeRoute",
            SimpleNamespace(socks4=socks4, socks5=socks5),
            create=True,
        ):
            route4 = Socks4Proxy("socks4a://private.test", user_id="private-id")
            route5 = Socks5Proxy(
                "socks5h://private.test",
                username="private-user",
                password="private-pass",
            )
            for route, native in ((route4, v4), (route5, v5)):
                self.assertEqual(_proxy_fields(route), (None, native))
                self.assertEqual(
                    _proxy_fields(route, allow_inherit=True), (None, native)
                )
                self.assertNotIn("private", repr(route))
                with self.assertRaises(FrozenInstanceError):
                    route.url = "different"
            self.assertEqual(
                calls,
                [
                    ("socks4a://private.test", "private-id"),
                    ("socks5h://private.test", "private-user", "private-pass"),
                ],
            )
            with self.assertRaises(TypeError):
                Socks4Proxy("socks4://localhost", user_id=b"wrong")
            with self.assertRaises(ValueError):
                Socks5Proxy("socks5://localhost", username="private-user")
            self.assertEqual(len(calls), 2)

        url = "socks5://127.0.0.1"
        self.assertEqual(_proxy_fields(url), ((url, None, None), None))
        self.assertEqual(
            _proxy_fields(Proxy(url, "user", "pass")), ((url, "user", "pass"), None)
        )


class SocksRouteNativeTests(unittest.TestCase):
    def test_core_schemes_and_credential_rules_fail_with_redacted_errors(self):
        for factory, url, options, kind in (
            (Socks4Proxy, "socks5://private.test", {}, "invalid_socks4_proxy"),
            (Socks5Proxy, "socks4a://private.test", {}, "invalid_socks5_proxy"),
            (
                Socks5Proxy,
                "socks5://user:private@localhost",
                {},
                "invalid_socks5_proxy",
            ),
            (Socks4Proxy, "socks4a://private.test/path", {}, "invalid_socks4_proxy"),
            (
                Socks4Proxy,
                "socks4://private.test",
                {"user_id": "private\0id"},
                "invalid_socks4_user_id",
            ),
            (
                Socks4Proxy,
                "socks4://private.test",
                {"user_id": "é" * 128},
                "invalid_socks4_user_id",
            ),
            (
                Socks5Proxy,
                "socks5h://private.test",
                {"username": "private", "password": ""},
                "invalid_proxy_credentials",
            ),
            (
                Socks5Proxy,
                "socks5://private.test",
                {"username": "private", "password": "é" * 128},
                "invalid_proxy_credentials",
            ),
        ):
            with self.subTest(kind=kind), self.assertRaises(Error) as caught:
                factory(url, **options)
            self.assertEqual(
                (caught.exception.category, caught.exception.kind), ("input", kind)
            )
            self.assertNotIn("private", repr(caught.exception))

        self.assertIsNotNone(Socks4Proxy("socks4a://localhost", user_id="")._native)
        self.assertIsNotNone(
            Socks5Proxy(
                "socks5://localhost", username="é" * 127 + "a", password="p"
            )._native
        )

    def test_native_boundary_checks_types_and_bounds_before_copying(self):
        for method, values, kind in (
            (
                _native.NativeRoute.socks4,
                (b"socks4://private.test",),
                "invalid_socks4_proxy",
            ),
            (
                _native.NativeRoute.socks5,
                ("socks5://" + "a" * 65536,),
                "invalid_socks5_proxy",
            ),
            (
                _native.NativeRoute.socks4,
                ("socks4a://private.test", object()),
                "invalid_socks4_user_id",
            ),
            (
                _native.NativeRoute.socks5,
                ("socks5h://private.test", "private"),
                "proxy_credentials_pair",
            ),
        ):
            with (
                self.subTest(kind=kind),
                self.assertRaises(_native.NativeError) as caught,
            ):
                method(*values)
            self.assertEqual(caught.exception.args[:2], ("input", kind))
            self.assertNotIn("private", repr(caught.exception))

    def test_sync_default_socks4_and_request_override_socks4a_keep_user_id(self):
        with (
            AddressPeer("socks4") as local,
            AddressPeer("socks4a") as remote,
            Client(
                profile=PROFILE,
                protocol="h1",
                proxy=Socks4Proxy(local.url, user_id="local-é"),
                network=NETWORK,
                timeout_ms=4000,
            ) as client,
        ):
            with client.get(ORIGIN) as response:
                self.assertEqual(response.read(max_bytes=2), b"ok")
            with client.get(
                ORIGIN, proxy=Socks4Proxy(remote.url, user_id="remote-é")
            ) as response:
                self.assertEqual(response.read(max_bytes=2), b"ok")
        self.assertEqual(local.user_id, "local-é".encode())
        self.assertEqual(remote.user_id, "remote-é".encode())
        self.assertEqual(local.destination, (b"\x7f\x00\x00\x09", None, 8123))
        self.assertEqual(
            remote.destination, (b"\x00\x00\x00\x01", b"origin.invalid", 8123)
        )
        for peer in (local, remote):
            self.assertEqual(peer.http, b"GET /path HTTP/1.1\r\n")


class AsyncSocksRouteTests(unittest.IsolatedAsyncioTestCase):
    async def test_socks5_local_ipv4_and_authenticated_remote_name(self):
        with AddressPeer("socks5") as local, SocksPeer() as remote:
            async with AsyncClient(
                profile=PROFILE, protocol="h1", network=NETWORK, timeout_ms=4000
            ) as client:
                async with await client.get(
                    ORIGIN, proxy=Socks5Proxy(local.url)
                ) as response:
                    self.assertEqual(await response.read(max_bytes=2), b"ok")
                route = Socks5Proxy(remote.url, username="user", password="pass")
                async with client.stream("GET", ORIGIN, proxy=route) as response:
                    self.assertEqual(await response.read(max_bytes=5), b"hello")
        self.assertEqual(local.destination, (b"\x7f\x00\x00\x09", 8123))
        self.assertEqual(local.http, b"GET /path HTTP/1.1\r\n")
        self.assertEqual(remote.credentials, (b"user", b"pass"))
        self.assertEqual(remote.destination, (b"origin.invalid", 8123))
