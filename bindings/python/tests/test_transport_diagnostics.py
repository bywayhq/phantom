"""Opt-in transport diagnostics against independent TLS and QUIC peers."""

import asyncio
import json
import os
import re
import ssl
import stat
import tempfile
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from phantom_http import (
    AsyncClient,
    Client,
    Error,
    TlsKeyLog,
    TransportDiagnostics,
    Trust,
    _native,
)
from test_settings_transport import FIXTURES, PROFILE, ROOT, peer

NSS_LINE = re.compile(rb"[A-Z0-9_]+ [0-9a-fA-F]{64} [0-9a-fA-F]+")


def tls_context():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(FIXTURES / "certificate.pem", FIXTURES / "key.pem")
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["http/1.1"])
    return context


class TransportDiagnosticsTests(unittest.TestCase):
    def test_options_own_paths_and_bound_the_queue(self):
        calls = []

        class PathOnce:
            def __fspath__(self):
                calls.append("conversion")
                return "private-directory"

        path = PathOnce()
        settings = TransportDiagnostics(key_log_capacity=65536, qlog_dir=path)
        self.assertEqual(settings.qlog_dir, "private-directory")
        self.assertNotIn("private-directory", repr(settings))
        settings._validate()
        self.assertEqual(len(calls), 1)
        self.assertIsNone(TransportDiagnostics().key_log_capacity)
        with self.assertRaises(FrozenInstanceError):
            settings.key_log_capacity = 1

        for kwargs, category in (
            ({"key_log_capacity": True}, TypeError),
            ({"key_log_capacity": 0}, ValueError),
            ({"key_log_capacity": 65537}, ValueError),
            ({"qlog_dir": b"private"}, TypeError),
            ({"qlog_dir": ""}, ValueError),
            ({"qlog_dir": "private\x00path"}, ValueError),
            ({"qlog_dir": "private\ud800"}, ValueError),
            ({"qlog_dir": "é" * 32769}, ValueError),
        ):
            with (
                self.subTest(field=next(iter(kwargs))),
                self.assertRaises(category) as caught,
            ):
                TransportDiagnostics(**kwargs)
            self.assertNotIn("private", str(caught.exception))

    def test_default_tls_client_ignores_sslkeylogfile(self):
        with tempfile.TemporaryDirectory(
            prefix="phantom-python-diagnostics-"
        ) as temporary:
            ignored = Path(temporary) / "ignored.log"
            with (
                patch.dict(os.environ, {"SSLKEYLOGFILE": str(ignored)}),
                peer(tls_context=tls_context()) as origin,
            ):
                for settings in (None, TransportDiagnostics()):
                    with Client(
                        profile=PROFILE,
                        protocol="h1",
                        trust=Trust(roots=(ROOT,)),
                        transport_diagnostics=settings,
                    ) as client:
                        with client.get(origin.url) as response:
                            self.assertEqual(response.read(max_bytes=5), b"hello")
                        self.assertIsNone(client.key_log)
                self.assertEqual(len(origin.requests), 2)
            self.assertFalse(ignored.exists())

    def test_tls_fork_shares_the_bounded_queue_and_file_open_failure_keeps_it(self):
        with tempfile.TemporaryDirectory(prefix="phantom-python-key-log-") as temporary:
            directory = Path(temporary)
            settings = TransportDiagnostics(key_log_capacity=1)
            options = {
                "profile": PROFILE,
                "protocol": "h1",
                "trust": Trust(roots=(ROOT,)),
                "transport_diagnostics": settings,
            }
            existing = directory / "explicit.log"
            existing.write_bytes(b"# existing\n")
            if os.name == "posix":
                existing.chmod(0o640)
            expected_mode = stat.S_IMODE(existing.stat().st_mode)
            with (
                peer(tls_context=tls_context()) as origin,
                Client(**options) as client,
                client.fork() as fork,
                Client(**options) as independent,
            ):
                with fork.get(origin.url) as response:
                    self.assertEqual(response.read(max_bytes=5), b"hello")
                log = client.key_log
                self.assertIsInstance(log, TlsKeyLog)
                self.assertGreater(log.dropped_line_count, 0)
                self.assertEqual(
                    fork.key_log.dropped_line_count, log.dropped_line_count
                )
                self.assertEqual(independent.key_log.dropped_line_count, 0)
                fresh = directory / "fresh.log"
                self.assertEqual(independent.key_log.write_pending(fresh), 0)
                if os.name == "posix":
                    self.assertEqual(stat.S_IMODE(fresh.stat().st_mode) & 0o077, 0)

                missing = directory / "private-directory" / "cannot-open.log"
                with self.assertRaises(Error) as caught:
                    log.write_pending(missing)
                self.assertEqual(
                    (caught.exception.category, caught.exception.kind),
                    ("io", "file_io"),
                )
                self.assertNotIn("private-directory", str(caught.exception))

                self.assertEqual(log.write_pending(existing), 1)
                self.assertEqual(fork.key_log.write_pending(existing), 0)
                self.assertEqual(stat.S_IMODE(existing.stat().st_mode), expected_mode)
                prefix, *lines = existing.read_bytes().splitlines()
                self.assertTrue(prefix == b"# existing")
                self.assertEqual(len(lines), 1)
                self.assertTrue(NSS_LINE.fullmatch(lines[0]) is not None)
                self.assertEqual(len(origin.requests), 1)

    def test_native_input_validation_does_not_coerce(self):
        for options, kind in (
            (SimpleNamespace(), "invalid_transport_diagnostics"),
            (
                SimpleNamespace(key_log_capacity=True, qlog_dir=None),
                "invalid_key_log_capacity",
            ),
            (
                SimpleNamespace(key_log_capacity=65537, qlog_dir=None),
                "invalid_key_log_capacity",
            ),
            (
                SimpleNamespace(key_log_capacity=2**128, qlog_dir=None),
                "invalid_key_log_capacity",
            ),
            (
                SimpleNamespace(key_log_capacity=None, qlog_dir="private\x00path"),
                "invalid_qlog_dir",
            ),
        ):
            with (
                self.subTest(kind=kind),
                self.assertRaises(_native.NativeError) as caught,
            ):
                _native.NativeClient(PROFILE, "h1", transport_diagnostics=options)
            self.assertEqual(caught.exception.args[:2], ("input", kind))
            self.assertNotIn("private", str(caught.exception))

        with Client(
            profile=PROFILE,
            transport_diagnostics=TransportDiagnostics(key_log_capacity=1),
        ) as client:
            for path in (b"private", "", "private\ud800", "é" * 32769):
                with self.assertRaises(_native.NativeError) as caught:
                    client.key_log._native.write_pending(path)
                self.assertEqual(
                    caught.exception.args[:2], ("input", "invalid_key_log_path")
                )
                self.assertNotIn("private", str(caught.exception))

    @unittest.skipUnless(
        os.name == "posix" and Path("/dev/full").is_char_device(),
        "requires a full device",
    )
    def test_failed_sink_write_consumes_one_line_and_leaves_later_lines_queued(self):
        with (
            tempfile.TemporaryDirectory(
                prefix="phantom-python-key-write-"
            ) as temporary,
            peer(tls_context=tls_context()) as origin,
            Client(
                profile=PROFILE,
                protocol="h1",
                trust=Trust(roots=(ROOT,)),
                transport_diagnostics=TransportDiagnostics(key_log_capacity=16),
            ) as client,
        ):
            with client.get(origin.url) as response:
                self.assertEqual(response.read(max_bytes=5), b"hello")
            log = client.key_log
            with self.assertRaises(Error) as caught:
                log.write_pending("/dev/full")
            self.assertEqual(caught.exception.kind, "file_io")
            self.assertEqual(log.dropped_line_count, 0)
            self.assertEqual(log.write_pending(Path(temporary) / "remaining.log"), 4)


class Http3TransportDiagnosticsTests(unittest.IsolatedAsyncioTestCase):
    async def test_qlog_and_tls_key_log_follow_real_quic_setup(self):
        with tempfile.TemporaryDirectory(prefix="phantom-python-qlog-") as temporary:
            directory = Path(temporary)
            qlogs = directory / "qlogs"
            qlogs.mkdir()
            process = await asyncio.create_subprocess_exec(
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
                record = await asyncio.wait_for(process.stdout.readline(), 10)
                self.assertEqual(json.loads(record), {"event": name})

            try:
                await event("ready")
                ready = json.loads((directory / "ready.json").read_bytes())
                url = ready["url"]
                options = {
                    "profile": PROFILE,
                    "protocol": "h3",
                    "context": "raw",
                    "timeout_ms": 10000,
                    "trust": Trust(roots=(bytes(ready["root_der"]),)),
                }
                missing = directory / "private-missing"
                async with AsyncClient(
                    **options,
                    transport_diagnostics=TransportDiagnostics(qlog_dir=missing),
                ) as unopened:
                    self.assertIsNone(unopened.key_log)
                    with self.assertRaises(Error) as caught:
                        await unopened.get(url + "/events")
                    self.assertEqual(caught.exception.kind, "http3")
                    self.assertNotIn("private-missing", str(caught.exception))
                self.assertFalse(missing.exists())

                async with AsyncClient(
                    **options,
                    transport_diagnostics=TransportDiagnostics(
                        key_log_capacity=16, qlog_dir=qlogs
                    ),
                ) as client:
                    headers = (("accept", "text/event-stream"),)
                    async with await client.get(
                        url + "/events", headers=headers
                    ) as response:
                        self.assertEqual(
                            (response.protocol, response.status), ("h3", 403)
                        )
                        await response.read(max_bytes=7)
                    await event("rejected")
                    async with await client.get(url + "/reuse") as response:
                        self.assertEqual(await response.read(max_bytes=2), b"ok")
                    await event("complete")
                    log = client.key_log
                    path = directory / "quic-key-log.nss"
                    count = await log.awrite_pending(path)
                    self.assertGreater(count, 0)
                    self.assertEqual(await log.awrite_pending(path), 0)
                    lines = path.read_bytes().splitlines()
                    self.assertEqual(len(lines), count)
                    self.assertTrue(
                        all(NSS_LINE.fullmatch(line) is not None for line in lines)
                    )

                    process.stdin.write(b"stop\n")
                    await process.stdin.drain()
                    await asyncio.wait_for(process.communicate(), 10)
                    self.assertEqual(process.returncode, 0)

                receipt = json.loads((directory / "result.json").read_bytes())
                self.assertEqual(receipt["connections"], 1)
                self.assertEqual(
                    [row["path"] for row in receipt["requests"]], ["/events", "/reuse"]
                )
                paths = list(qlogs.glob("phantom-*.sqlog"))
                self.assertEqual(len(paths), 1)

                async def complete():
                    while True:
                        with paths[0].open("rb") as output:
                            data = output.read(1024 * 1024)
                        if (
                            data.startswith(b"\x1e")
                            and data.endswith(b"\n")
                            and all(
                                marker in data
                                for marker in (
                                    b'"qlog_version"',
                                    b"packet_sent",
                                    b"packet_received",
                                )
                            )
                        ):
                            return
                        await asyncio.sleep(0.05)

                await asyncio.wait_for(complete(), 10)
            finally:
                if process.returncode is None:
                    process.kill()
                    await process.communicate()
