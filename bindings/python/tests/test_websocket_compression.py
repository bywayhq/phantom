"""WebSocket compression across the public facades and on the loopback wire."""

import asyncio
import base64
import hashlib
import http.client
import socket
import threading
import unittest
import zlib
from contextlib import contextmanager
from dataclasses import FrozenInstanceError

from phantom_http import (
    AsyncClient,
    Client,
    NegotiatedPerMessageDeflate,
    PerMessageDeflate,
    _native,
)
from test_websocket import PROFILE, peer

_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_TAIL = b"\x00\x00\xff\xff"
_OFFER_HEADER = "Sec-WebSocket-Extensions"


def _exact(reader, count):
    data = reader.read(count)
    if len(data) != count:
        raise AssertionError("incomplete WebSocket frame")
    return data


def _read_binary(reader):
    flags, length = _exact(reader, 2)
    if flags & 0xBF != 0x82 or not length & 0x80:
        raise AssertionError("expected a final masked binary WebSocket frame")
    length &= 0x7F
    if length == 126:
        length = int.from_bytes(_exact(reader, 2), "big")
    if length > 8192:
        raise AssertionError("oversized fixture frame")
    mask = _exact(reader, 4)
    data = _exact(reader, length)
    return bool(flags & 0x40), bytes(byte ^ mask[i % 4] for i, byte in enumerate(data))


@contextmanager
def _wire_peer(selection):
    offers, frames, errors = [], [], []
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(5)

        def run():
            try:
                connection, _ = listener.accept()
                with connection, connection.makefile("rb") as reader:
                    connection.settimeout(5)
                    if reader.readline(256) != b"GET / HTTP/1.1\r\n":
                        raise AssertionError("unexpected WebSocket request line")
                    headers = http.client.parse_headers(reader)
                    offers.append(headers.get(_OFFER_HEADER))
                    accept = base64.b64encode(
                        hashlib.sha1(
                            (headers["Sec-WebSocket-Key"] + _GUID).encode("ascii"),
                            usedforsecurity=False,
                        ).digest()
                    )
                    connection.sendall(
                        b"HTTP/1.1 101 Switching Protocols\r\n"
                        b"Connection: Upgrade\r\nUpgrade: websocket\r\n"
                        b"Sec-WebSocket-Accept: " + accept + b"\r\n"
                        b"Sec-WebSocket-Extensions: " + selection + b"\r\n\r\n"
                    )
                    frames.extend((_read_binary(reader), _read_binary(reader)))
                    compressed, data = frames[-1]
                    echo = (
                        zlib.decompressobj(-15).decompress(data + _TAIL)
                        if compressed
                        else data
                    )
                    encoder = zlib.compressobj(wbits=-15)
                    encoded = (
                        encoder.compress(echo) + encoder.flush(zlib.Z_SYNC_FLUSH)
                    )[:-4]
                    if len(encoded) >= 126:
                        raise AssertionError("oversized compressed echo")
                    connection.sendall(bytes((0xC2, len(encoded))) + encoded)
            except Exception as error:
                errors.append(error)

        worker = threading.Thread(target=run, daemon=True)
        worker.start()
        try:
            yield f"ws://127.0.0.1:{listener.getsockname()[1]}/", offers, frames
        finally:
            worker.join(6)
            if worker.is_alive():
                raise AssertionError("WebSocket wire peer did not stop")
            if errors:
                raise errors[0]


class CompressionOptionsTests(unittest.TestCase):
    def test_options_are_bounded_ordered_and_frozen(self):
        values = ["client_max_window_bits", ("server_max_window_bits", 9)]
        options = PerMessageDeflate(offer_parameters=iter(values))
        values.clear()
        self.assertEqual(
            options.offer_parameters,
            ("client_max_window_bits", ("server_max_window_bits", 9)),
        )
        with self.assertRaises(FrozenInstanceError):
            options.compression_level = 9

        for kwargs, expected in (
            ({"offer_parameters": "secret"}, TypeError),
            ({"offer_parameters": ["secret"]}, ValueError),
            ({"offer_parameters": [("server_no_context_takeover", 8)]}, ValueError),
            ({"offer_parameters": ["server_max_window_bits"]}, ValueError),
            ({"offer_parameters": [("server_max_window_bits", True)]}, TypeError),
            ({"offer_parameters": [("client_max_window_bits", 16)]}, ValueError),
            (
                {
                    "offer_parameters": [
                        "client_max_window_bits",
                        ("client_max_window_bits", 8),
                    ]
                },
                ValueError,
            ),
            ({"client_encoder_window_bits": 7}, ValueError),
            ({"compression_level": True}, TypeError),
            ({"compression_level": 10}, ValueError),
            ({"compress_empty_messages": 1}, TypeError),
        ):
            with (
                self.subTest(expected=expected),
                self.assertRaises(expected) as failure,
            ):
                PerMessageDeflate(**kwargs)
            self.assertNotIn("secret", str(failure.exception))

    def test_native_validation_rejects_before_connecting(self):
        with socket.create_server(("127.0.0.1", 0)) as listener:
            listener.setblocking(False)
            url = f"ws://127.0.0.1:{listener.getsockname()[1]}/"
            with Client(profile=PROFILE, context="raw") as client:
                with self.assertRaises(TypeError):
                    client.websocket(url, permessage_deflate=1)
                for options, kind in (
                    (((), False, 6, True), ("input", "invalid_websocket_compression")),
                    (
                        ((("secret", None),), 15, 6, True),
                        ("input", "invalid_websocket_compression"),
                    ),
                    (
                        (
                            (
                                ("client_max_window_bits", 8),
                                ("client_max_window_bits", None),
                            ),
                            15,
                            6,
                            True,
                        ),
                        ("websocket", "invalid_request"),
                    ),
                ):
                    with (
                        self.subTest(kind=kind),
                        self.assertRaises(_native.NativeError) as failure,
                    ):
                        client._async._native.websocket(
                            url,
                            "h1",
                            [],
                            8192,
                            8192,
                            1,
                            True,
                            None,
                            None,
                            0,
                            compression=options,
                        )
                    self.assertEqual(failure.exception.args[:2], kind)
                    self.assertNotIn("secret", repr(failure.exception))
            with self.assertRaises(BlockingIOError):
                listener.accept()


class AsyncCompressionTests(unittest.IsolatedAsyncioTestCase):
    async def test_disabled_default_empty_and_declined_offers(self):
        offers = []

        def observe(_, request):
            offers.append(request.headers.get(_OFFER_HEADER))

        cases = (
            {},
            {"permessage_deflate": False},
            {"permessage_deflate": True},
            {"permessage_deflate": PerMessageDeflate()},
            {"permessage_deflate": PerMessageDeflate(offer_parameters=())},
        )
        for options in cases:
            with peer(
                lambda connection: connection.recv(timeout=5), process_request=observe
            ) as (url, finished):
                async with (
                    AsyncClient(profile=PROFILE, context="raw") as client,
                    client.websocket(url, **options) as websocket,
                ):
                    self.assertIsNone(websocket.negotiated_permessage_deflate)
                self.assertTrue(await asyncio.to_thread(finished.wait, 5))
        self.assertEqual(
            offers,
            [
                None,
                None,
                "permessage-deflate; client_max_window_bits",
                "permessage-deflate; client_max_window_bits",
                "permessage-deflate",
            ],
        )

    async def test_ordered_typed_offer_negotiates_with_independent_peer(self):
        offers = []

        def echo(connection):
            offers.append(connection.request.headers[_OFFER_HEADER])
            connection.send(connection.recv(timeout=5))

        policy = PerMessageDeflate(
            offer_parameters=(
                ("server_max_window_bits", 11),
                "client_no_context_takeover",
                "client_max_window_bits",
                "server_no_context_takeover",
            ),
            client_encoder_window_bits=10,
        )
        with peer(echo, compression="deflate") as (url, _):
            async with (
                AsyncClient(profile=PROFILE, context="raw") as client,
                client.websocket(url, permessage_deflate=policy) as websocket,
            ):
                self.assertEqual(
                    websocket.negotiated_permessage_deflate,
                    NegotiatedPerMessageDeflate(True, True, 11, 10),
                )
                await websocket.send("compressible text " * 128)
                self.assertEqual(await websocket.recv(), "compressible text " * 128)
        self.assertEqual(
            offers,
            [
                "permessage-deflate; server_max_window_bits=11; client_no_context_takeover; "
                "client_max_window_bits; server_no_context_takeover"
            ],
        )


class SyncCompressionTests(unittest.TestCase):
    def test_encoder_level_and_empty_message_rule_on_wire(self):
        data = b"abc" * 512
        sizes = []
        selection = (
            b"permessage-deflate; client_no_context_takeover; client_max_window_bits=10"
        )
        for level, compress_empty in ((0, False), (9, True)):
            policy = PerMessageDeflate(
                offer_parameters=(
                    "client_no_context_takeover",
                    ("client_max_window_bits", 10),
                ),
                compression_level=level,
                compress_empty_messages=compress_empty,
            )
            with (
                _wire_peer(selection) as (url, offers, frames),
                Client(profile=PROFILE, context="raw") as client,
            ):
                websocket = client.websocket(url, permessage_deflate=policy)
                try:
                    self.assertEqual(
                        websocket.negotiated_permessage_deflate,
                        NegotiatedPerMessageDeflate(False, True, 15, 10),
                    )
                    websocket.send(b"")
                    websocket.send(data)
                    self.assertEqual(websocket.recv(), data)
                finally:
                    websocket.abort()
            self.assertEqual(
                offers,
                [
                    "permessage-deflate; client_no_context_takeover; client_max_window_bits=10"
                ],
            )
            self.assertEqual(frames[0][0], compress_empty)
            self.assertEqual(len(frames[0][1]), int(compress_empty))
            self.assertTrue(frames[1][0])
            sizes.append(len(frames[1][1]))
        self.assertGreater(sizes[0], len(data))
        self.assertLess(sizes[1], len(data) // 10)
