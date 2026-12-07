"""An exact HTTP/3 alternative keeps the request origin on the wire."""

import asyncio
import json
import os
import socket
import tempfile
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path
from urllib.parse import urlsplit

from phantom_http import (
    AltSvcAlternative,
    AsyncClient,
    AttemptBudget,
    Error,
    HostOverride,
    NetworkOptions,
    Profile,
    RetryPolicy,
    Timeouts,
    Trust,
    _native,
)
from test_client import PROFILE, server
from test_http2 import H2Peer
from test_settings_transport import ROOT


class AltSvcAlternativeTests(unittest.TestCase):
    def test_shape_is_bounded_frozen_and_redacted(self):
        alternative = AltSvcAlternative("private.test", 443)
        self.assertEqual(alternative._native_fields(), ("private.test", 443))
        self.assertNotIn("private.test", repr(alternative))
        with self.assertRaises(FrozenInstanceError):
            alternative.host = "replacement.test"
        for host, port, error in (
            (False, 443, TypeError),
            ("", 443, ValueError),
            ("\N{LATIN SMALL LETTER E WITH ACUTE}.test", 443, ValueError),
            ("x" * 256, 443, ValueError),
            ("private.test", True, TypeError),
            ("private.test", 0, ValueError),
            ("private.test", 65536, ValueError),
        ):
            with self.subTest(error=error), self.assertRaises(error) as caught:
                AltSvcAlternative(host, port)
            self.assertNotIn("private.test", str(caught.exception))


class ExplicitHttp3Tests(unittest.IsolatedAsyncioTestCase):
    async def test_wrong_protocol_and_bad_destination_fail_before_io(self):
        with server() as (origin, url):
            https = url.replace("http://", "https://")
            budget = AttemptBudget(3)
            async with AsyncClient(profile=PROFILE, protocol="h1") as client:
                for protocol, host, kind in (
                    ("h1", "private.test", "protocol_unavailable"),
                    ("negotiated", "private.test", "protocol_unavailable"),
                    ("h3", "Private.test", "invalid_authority"),
                    ("h3", "[::1]", "invalid_authority"),
                ):
                    with (
                        self.subTest(protocol=protocol, kind=kind),
                        self.assertRaises(Error) as caught,
                    ):
                        await client.get(
                            https,
                            protocol=protocol,
                            budget=budget,
                            alt_svc_alternative=AltSvcAlternative(host, 443),
                        )
                    self.assertEqual(caught.exception.kind, kind)
                    self.assertNotIn(host, str(caught.exception))
                for value, kind in (
                    (["private.test", 443], "invalid_alt_svc_alternative"),
                    (("private.test",), "invalid_alt_svc_alternative"),
                    (("x" * 256, 443), "invalid_alt_svc_host"),
                    (("private.test", True), "invalid_alt_svc_port"),
                    (("private.test", 0), "invalid_alt_svc_port"),
                    (("private.test", 65536), "invalid_alt_svc_port"),
                ):
                    with (
                        self.subTest(kind=kind),
                        self.assertRaises(_native.NativeError) as caught,
                    ):
                        client._native.request(
                            {
                                "method": "GET",
                                "url": https,
                                "headers": [],
                                "protocol": "h3",
                                "alt_svc_alternative": value,
                            }
                        )
                    self.assertEqual(caught.exception.args[:2], ("input", kind))
                    self.assertNotIn("private.test", str(caught.exception))
            self.assertEqual(budget.remaining, 3)
            self.assertEqual(origin.requests, [])

    async def test_connection_timeout_to_pinned_alternative_never_falls_back(self):
        with (
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent,
            H2Peer(tls=True) as origin,
        ):
            for attempt in range(4):
                try:
                    silent.bind(("127.0.0.1", 0))
                    break
                except OSError as error:
                    # A failed Windows bind may have advanced past a reserved range.
                    if getattr(error, "winerror", None) != 10055 or attempt == 3:
                        raise
            silent.setblocking(False)
            alternative = AltSvcAlternative("127.0.0.1", silent.getsockname()[1])
            async with AsyncClient(
                profile=PROFILE,
                protocol="h3",
                trust=Trust(roots=(ROOT,)),
                timeouts=Timeouts(connect=1, total=5),
                retry_policy=RetryPolicy(http2_fallback=True),
            ) as client:
                # The origin can answer over HTTP/2, making fallback observable.
                with self.assertRaises(Error) as caught:
                    await client.get(
                        origin.url + "/pinned", alt_svc_alternative=alternative
                    )
                self.assertEqual(
                    (
                        caught.exception.kind,
                        caught.exception.protocol,
                        caught.exception.timeout_phase,
                    ),
                    ("timeout", "h3", "connect"),
                )
                initial, _ = silent.recvfrom(2048)
                self.assertGreaterEqual(len(initial), 1200)
                async with await client.get(
                    origin.url + "/control", protocol="h2"
                ) as response:
                    self.assertEqual(await response.read(max_bytes=5), b"hello")
            self.assertEqual([path for _, path in origin.requests], [b"/control"])

    async def test_pinned_peer_sees_origin_authority_alt_used_and_h3_slot(self):
        with tempfile.TemporaryDirectory(prefix="phantom-pinned-h3-") as temporary:
            directory = Path(temporary)
            peer = await asyncio.create_subprocess_exec(
                os.environ["PHANTOM_H3_PEER_PYTHON"],
                os.environ["PHANTOM_EVENTS_H3_PEER_SCRIPT"],
                "--directory",
                str(directory),
                "--reject",
                "initial",
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            async def event(name):
                self.assertEqual(
                    json.loads(await asyncio.wait_for(peer.stdout.readline(), 10)),
                    {"event": name},
                )

            def receipt(name):
                data = (directory / name).read_bytes()
                self.assertLessEqual(len(data), 65536)
                return json.loads(data)

            try:
                await event("ready")
                ready = receipt("ready.json")
                port = urlsplit(ready["url"]).port
                alternative = AltSvcAlternative("alternative.test", port)
                document = Profile.from_catalog(PROFILE, context="fetch").describe()
                profile = document["profile"]
                profile["client_hints"] = None
                profile["http3"]["request"]["alt_used"] = "Append"
                profile["request_template"].update(
                    http1_fields=[],
                    http2_fields=[],
                    http3_fields=[
                        {"variant": "Caller", "name": "x-h3-slot", "required": True},
                        {"variant": "AltUsed"},
                    ],
                    requested_client_hint_placement=False,
                    restarts_for_connection_accept_ch=False,
                )
                profile = Profile.import_json(json.dumps(document).encode())
                with server() as (origin, _):
                    authority = f"localhost:{origin.server_port}"
                    url = f"https://{authority}"
                    async with AsyncClient(
                        profile=profile,
                        protocol="h2",
                        context="profile",
                        trust=Trust(roots=(bytes(ready["root_der"]),)),
                        network=NetworkOptions(
                            host_overrides=(
                                HostOverride("alternative.test", ("127.0.0.1",)),
                            )
                        ),
                        timeout_ms=10000,
                        retry_policy=RetryPolicy(http2_fallback=True),
                    ) as client:
                        for path, status, body in (
                            ("/events", 403, b"private"),
                            ("/reuse", 200, b"ok"),
                        ):
                            prepared = client.build_request(
                                "GET",
                                url + path,
                                protocol="h3",
                                alt_svc_alternative=alternative,
                                slot_headers=[("x-h3-slot", "pinned")],
                                headers=[("accept", "text/event-stream")],
                            )
                            async with await client.send(prepared) as response:
                                self.assertEqual(
                                    (response.status, response.protocol), (status, "h3")
                                )
                                self.assertEqual(response.url, url + path)
                                self.assertEqual(
                                    await response.read(max_bytes=len(body)), body
                                )
                            await event("rejected" if status == 403 else "complete")
                    self.assertEqual(origin.requests, [])
                seen = receipt("result.json")
                self.assertEqual(seen["connections"], 1)
                self.assertEqual(
                    [item["path"] for item in seen["requests"]], ["/events", "/reuse"]
                )
                for item in seen["requests"]:
                    fields = dict(item["headers"])
                    self.assertEqual(fields[":authority"], authority)
                    self.assertEqual(fields["alt-used"], f"alternative.test:{port}")
                    self.assertEqual(fields["x-h3-slot"], "pinned")
                peer.stdin.write(b"stop\n")
                await peer.stdin.drain()
                peer.stdin.close()
                _, stderr = await asyncio.wait_for(peer.communicate(), 10)
                self.assertEqual(peer.returncode, 0, stderr.decode())
            finally:
                if peer.returncode is None:
                    peer.kill()
                    await peer.communicate()
