"""HTTP/3 early-data overrides and independently observed resumption."""

import asyncio
import inspect
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from phantom_http import (
    AsyncClient,
    Client,
    Error,
    NetworkOptions,
    Profile,
    Trust,
    _native,
)
from test_client import PROFILE


class EarlyDataOptionsTests(unittest.TestCase):
    def test_keyword_only_option_preserves_explicit_boolean_and_omission(self):
        parameter = inspect.signature(NetworkOptions).parameters["http3_early_data"]
        self.assertIs(parameter.kind, inspect.Parameter.KEYWORD_ONLY)
        self.assertIsNone(parameter.default)
        for value in (True, False, None):
            self.assertIs(
                NetworkOptions(http3_early_data=value).http3_early_data, value
            )
        for value in (1, 0, "private", object()):
            with self.subTest(type=type(value)), self.assertRaises(TypeError) as caught:
                NetworkOptions(http3_early_data=value)
            self.assertNotIn("private", str(caught.exception))

    def test_native_boundary_rejects_non_booleans(self):
        options = vars(NetworkOptions()).copy()
        for value in (1, 0, "private"):
            options["http3_early_data"] = value
            with (
                self.subTest(value_type=type(value)),
                self.assertRaises(_native.NativeError) as caught,
            ):
                _native.NativeClient(PROFILE, "h1", network=SimpleNamespace(**options))
            self.assertEqual(
                caught.exception.args[:2], ("input", "invalid_http3_early_data")
            )
            self.assertNotIn("private", repr(caught.exception))

    def test_enabling_requires_http3_and_session_tickets(self):
        base = Profile.from_catalog(PROFILE)
        for incompatible in ("http3", "tickets"):
            document = base.describe()
            profile = document["profile"]
            if incompatible == "http3":
                profile["http3"] = None
            else:
                profile["http3"]["quic_transport"]["early_data"] = False
                profile["http3"]["tls"]["session_tickets"] = {
                    "enabled": False,
                    "tcp_per_origin": None,
                }
            owned = Profile.import_json(json.dumps(document).encode())
            with (
                self.subTest(incompatible=incompatible),
                self.assertRaises(Error) as caught,
            ):
                Client(profile=owned, network=NetworkOptions(http3_early_data=True))
            self.assertEqual(caught.exception.kind, "invalid_client_configuration")
            with Client(profile=owned, network=NetworkOptions(http3_early_data=False)):
                pass


class EarlyDataWireTests(unittest.IsolatedAsyncioTestCase):
    async def test_safe_get_uses_early_data_only_under_the_effective_policy(self):
        with tempfile.TemporaryDirectory(prefix="phantom-early-data-") as temporary:
            directory = Path(temporary)
            peer_script = Path(__file__).with_name("http3_early_data_peer.py")
            peer = await asyncio.create_subprocess_exec(
                os.environ["PHANTOM_H3_PEER_PYTHON"],
                str(peer_script),
                "--directory",
                str(directory),
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                ready = await asyncio.wait_for(peer.stdout.readline(), 10)
                self.assertEqual(ready.strip(), b"ready")
                port = int((directory / "port").read_text(encoding="ascii"))
                trust = Trust(roots=((directory / "ca.der").read_bytes(),))
                document = Profile.from_catalog(PROFILE).describe()
                document["profile"]["http3"]["quic_transport"]["early_data"] = False
                disabled_profile = Profile.import_json(json.dumps(document).encode())
                cases = (
                    ("profile", PROFILE, None, True),
                    ("enabled", disabled_profile, True, True),
                    ("disabled", PROFILE, False, False),
                )
                expected = []
                for case, profile, override, enabled in cases:
                    async with AsyncClient(
                        profile=profile,
                        protocol="h3",
                        network=NetworkOptions(http3_early_data=override),
                        trust=trust,
                        timeout_ms=8000,
                    ) as client:
                        for path, resumed, early in (
                            (f"/{case}/warm", False, False),
                            (f"/{case}/resumed", True, enabled),
                        ):
                            async with await client.get(
                                f"https://127.0.0.1:{port}{path}"
                            ) as response:
                                self.assertEqual(response.protocol, "h3")
                                self.assertEqual(
                                    await response.read(max_bytes=2), b"ok"
                                )
                            expected.append(
                                {
                                    "path": path,
                                    "resumed": resumed,
                                    "accepted": early,
                                    "early_stream": early,
                                }
                            )
                            if not resumed:
                                await client.refresh_connections()
                peer.stdin.write(b"stop\n")
                await peer.stdin.drain()
                peer.stdin.close()
                _, error = await asyncio.wait_for(peer.communicate(), 10)
                self.assertEqual(peer.returncode, 0, error.decode(errors="replace"))
                self.assertEqual(
                    json.loads((directory / "result.json").read_bytes()), expected
                )
            finally:
                if peer.returncode is None:
                    peer.kill()
                    await peer.communicate()
