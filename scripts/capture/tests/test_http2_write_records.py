import argparse
import asyncio
import contextlib
import io
import os
import re
import socket
import ssl
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from hpack import Encoder

from scripts.capture import http2_write_records as records
from scripts.capture.http2_session import CONNECTION_PREFACE, HOSTNAME
from scripts.capture.http2_write_records import Connection, Frame, Launch, Run, WriteLog

FIXTURES = Path(__file__).resolve().parents[3] / "fixtures/http2"
CHROME_FIXTURE = FIXTURES / "chrome/159.0.8154.113/macos-15.5-arm64/write-records.txt"
FIREFOX_FIXTURE = FIXTURES / "firefox/161.0.1/macos-15.5-arm64/write-records.txt"
SAFARI_FIXTURE = FIXTURES / "safari/18.5/macos-15.5-arm64/write-records.txt"


def frame(kind: int, flags: int, stream: int, payload: bytes) -> bytes:
    return (
        len(payload).to_bytes(3, "big")
        + bytes([kind, flags])
        + stream.to_bytes(4, "big")
        + payload
    )


def part_lines(log: WriteLog) -> list[list[str]]:
    return [[part.line() for part in record.parts] for record in log.records]


class WriteLogTests(unittest.TestCase):
    def test_one_record_holds_the_preface_and_several_whole_frames(self) -> None:
        log = WriteLog()
        log.feed(
            CONNECTION_PREFACE
            + frame(0x4, 0, 0, bytes(24))
            + frame(0x8, 0, 0, bytes(4)),
            1.5,
            87,
        )

        self.assertEqual(
            log.records[0].line(), "ms:1.500,tls_record:87,plaintext:70,parts:3"
        )
        self.assertEqual(
            part_lines(log),
            [
                [
                    "type:PREFACE,bytes:24,extent:whole",
                    "type:SETTINGS,flags:0x00,stream:0,length:24,bytes:33,extent:whole",
                    "type:WINDOW_UPDATE,flags:0x00,stream:0,length:4,bytes:13,"
                    "extent:whole",
                ]
            ],
        )
        self.assertEqual(len(log.frames), 2)

    def test_each_whole_frame_in_its_own_record(self) -> None:
        log = WriteLog()
        log.feed(CONNECTION_PREFACE, 0.0, 41)
        log.feed(frame(0x1, 0x25, 1, b"\x82\x84"), 1.0, 28)
        log.feed(frame(0x4, 0x1, 0, b""), 2.0, 26)

        self.assertEqual(
            part_lines(log),
            [
                ["type:PREFACE,bytes:24,extent:whole"],
                ["type:HEADERS,flags:0x25,stream:1,length:2,bytes:11,extent:whole"],
                ["type:SETTINGS,flags:0x01,stream:0,length:0,bytes:9,extent:whole"],
            ],
        )

    def test_frame_split_across_three_records_has_start_middle_and_end(self) -> None:
        data = CONNECTION_PREFACE + frame(0x0, 0x1, 3, b"x" * 100)
        log = WriteLog()
        log.feed(data[:60], 0.0, 77)
        log.feed(data[60:90], 0.0, 47)
        log.feed(data[90:], 0.0, 60)

        data_part = "type:DATA,flags:0x01,stream:3,length:100"
        self.assertEqual(
            part_lines(log),
            [
                [
                    "type:PREFACE,bytes:24,extent:whole",
                    f"{data_part},bytes:36,extent:start",
                ],
                [f"{data_part},bytes:30,extent:middle"],
                [f"{data_part},bytes:43,extent:end"],
            ],
        )
        self.assertEqual(len(log.frames), 1)

    def test_frame_header_split_across_records_names_the_frame_in_both(self) -> None:
        data = frame(0x6, 0, 0, bytes(8)) + frame(0x3, 0, 5, bytes(4))
        log = WriteLog()
        log.feed(CONNECTION_PREFACE + data[:4], 0.0, 45)
        log.feed(data[4:20], 0.0, 33)
        log.feed(data[20:], 0.0, 27)

        ping = "type:PING,flags:0x00,stream:0,length:8"
        reset = "type:RST_STREAM,flags:0x00,stream:5,length:4"
        self.assertEqual(
            part_lines(log),
            [
                ["type:PREFACE,bytes:24,extent:whole", f"{ping},bytes:4,extent:start"],
                [f"{ping},bytes:13,extent:end", f"{reset},bytes:3,extent:start"],
                [f"{reset},bytes:10,extent:end"],
            ],
        )

    def test_preface_split_across_records_is_attributed_to_both(self) -> None:
        log = WriteLog()
        log.feed(CONNECTION_PREFACE[:10], 0.0, 27)
        log.feed(CONNECTION_PREFACE[10:] + frame(0x4, 0, 0, b""), 0.0, 40)

        self.assertEqual(
            part_lines(log),
            [
                ["type:PREFACE,bytes:10,extent:start"],
                [
                    "type:PREFACE,bytes:14,extent:end",
                    "type:SETTINGS,flags:0x00,stream:0,length:0,bytes:9,extent:whole",
                ],
            ],
        )

    def test_unfinished_frame_header_is_reported_as_incomplete(self) -> None:
        log = WriteLog()
        log.feed(CONNECTION_PREFACE + b"\x00\x00\x08\x06", 0.0, 45)

        self.assertEqual(part_lines(log)[0][1], "type:INCOMPLETE,bytes:4,extent:start")
        self.assertEqual(log.frames, [])

    def test_unknown_frame_type_is_written_as_hex(self) -> None:
        log = WriteLog()
        log.feed(CONNECTION_PREFACE + frame(0xFA, 0, 0, b"ab"), 0.0, 52)

        self.assertEqual(
            part_lines(log)[0][1],
            "type:0xfa,flags:0x00,stream:0,length:2,bytes:11,extent:whole",
        )

    def test_reserved_stream_bit_is_dropped(self) -> None:
        log = WriteLog()
        log.feed(CONNECTION_PREFACE + b"\x00\x00\x00\x00\x01\x80\x00\x00\x07", 0.0, 50)

        self.assertIn("stream:7,", part_lines(log)[0][1])

    def test_rejects_an_invalid_preface_as_soon_as_it_differs(self) -> None:
        with self.assertRaisesRegex(ValueError, "preface"):
            WriteLog().feed(b"GET /", 0.0, 22)

    def test_rejects_a_frame_longer_than_the_advertised_maximum(self) -> None:
        log = WriteLog()
        header = (records.MAX_FRAME_BYTES + 1).to_bytes(3, "big") + bytes(6)
        with self.assertRaisesRegex(ValueError, "frame exceeds"):
            log.feed(CONNECTION_PREFACE + header, 0.0, 50)

    def test_record_count_is_bounded(self) -> None:
        log = WriteLog()
        log.feed(CONNECTION_PREFACE, 0.0, 41)
        log.records.extend(log.records * (records.MAX_RECORDS - 1))
        with self.assertRaisesRegex(ValueError, "record limit"):
            log.feed(frame(0x4, 0x1, 0, b""), 0.0, 26)

    def test_frame_count_is_bounded(self) -> None:
        log = WriteLog()
        log.feed(CONNECTION_PREFACE, 0.0, 41)
        log.frames.extend([Frame()] * records.MAX_FRAMES)
        with self.assertRaisesRegex(ValueError, "frame limit"):
            log.feed(frame(0x4, 0x1, 0, b""), 0.0, 26)

    def test_data_lengths_lists_one_stream_in_wire_order(self) -> None:
        log = WriteLog()
        log.feed(
            CONNECTION_PREFACE
            + frame(0x0, 0, 3, b"a" * 7)
            + frame(0x0, 0, 5, b"b" * 9),
            0.0,
            90,
        )
        log.feed(frame(0x0, 0x1, 3, b"c" * 2), 0.0, 28)

        self.assertEqual(log.data_lengths(3), [7, 2])


def options(**changes: object) -> argparse.Namespace:
    values = {
        "browser": "chrome",
        "browser_path": Path("chrome"),
        "headful": True,
        "client": None,
        "client_version": "159.0.8154.113",
        "operating_system": "macOS 15.5 24F74 arm64",
        "listen": "127.0.0.1",
        "repeat": 3,
        "run_timeout": 30.0,
        "output_dir": Path("unused"),
    }
    values.update(changes)
    return argparse.Namespace(**values)


def finished_run() -> Run:
    log = WriteLog()
    log.feed(CONNECTION_PREFACE + frame(0x4, 0, 0, bytes(6)), 12.25, 56)
    log.feed(frame(0x1, 0x4, 3, b"\x82") + frame(0x0, 0, 3, b"a" * 5), 20.0, 41)
    log.feed(frame(0x0, 0x1, 3, b"b" * 3), 21.5, 29)
    run = Run("0123456789abcdef")
    run.connections.append(Connection("TLSv1.3", log))
    run.connections.append(Connection("TLSv1.3", WriteLog()))
    run.upload_connection = run.connections[0]
    run.upload_stream = 3
    return run


LAUNCH = Launch(
    mode="headful",
    arguments="--flag https://server.phantom.test:<port>/start?run=<token>",
)


class FixtureTests(unittest.TestCase):
    def test_fixture_lists_each_record_and_its_parts_in_order(self) -> None:
        with (
            mock.patch.object(records.time, "time", return_value=1798460000.9),
            mock.patch.object(records, "capture_tool", return_value="python test"),
        ):
            text = records.fixture(options(), LAUNCH, [finished_run()])

        self.assertEqual(
            text,
            "format=phantom-http2-write-records-v1\n"
            "captured_at_unix=1798460000\n"
            "client=Google Chrome\n"
            "client_version=159.0.8154.113\n"
            "operating_system=macOS 15.5 24F74 arm64\n"
            "hostname=server.phantom.test\n"
            "launch_mode=headful\n"
            "launch_arguments=--flag "
            "https://server.phantom.test:<port>/start?run=<token>\n"
            "firefox_preferences=none\n"
            "profile_files=none\n"
            "capture_tool=python test\n"
            "upload_body_bytes=100000\n"
            "server_initial_window_size=16777216\n"
            "server_connection_window_increment=16777216\n"
            "server_max_frame_size=16384\n"
            "repeat_count=1\n"
            "run_0_h2_connection_count=2\n"
            "run_0_upload_connection=0\n"
            "run_0_upload_stream=3\n"
            "run_0_upload_data_lengths=5,3\n"
            "run_0_connection_0_tls_version=TLSv1.3\n"
            "run_0_connection_0_record_count=3\n"
            "run_0_connection_0_frame_count=4\n"
            "run_0_connection_0_record_0=ms:12.250,tls_record:56,plaintext:39,"
            "parts:2\n"
            "run_0_connection_0_record_0_part_0=type:PREFACE,bytes:24,extent:whole\n"
            "run_0_connection_0_record_0_part_1=type:SETTINGS,flags:0x00,stream:0,"
            "length:6,bytes:15,extent:whole\n"
            "run_0_connection_0_record_1=ms:20.000,tls_record:41,plaintext:24,"
            "parts:2\n"
            "run_0_connection_0_record_1_part_0=type:HEADERS,flags:0x04,stream:3,"
            "length:1,bytes:10,extent:whole\n"
            "run_0_connection_0_record_1_part_1=type:DATA,flags:0x00,stream:3,"
            "length:5,bytes:14,extent:whole\n"
            "run_0_connection_0_record_2=ms:21.500,tls_record:29,plaintext:12,"
            "parts:1\n"
            "run_0_connection_0_record_2_part_0=type:DATA,flags:0x01,stream:3,"
            "length:3,bytes:12,extent:whole\n"
            "run_0_connection_1_tls_version=TLSv1.3\n"
            "run_0_connection_1_record_count=0\n"
            "run_0_connection_1_frame_count=0\n",
        )

    def test_fixture_numbers_repeated_runs_and_holds_no_token(self) -> None:
        text = records.fixture(options(), LAUNCH, [finished_run(), finished_run()])

        self.assertIn("repeat_count=2\n", text)
        self.assertIn("run_1_connection_0_record_2_part_0=type:DATA", text)
        self.assertNotIn("0123456789abcdef", text)

    def test_fixture_names_the_host_the_browser_opened(self) -> None:
        _url, launch = records.safari_launch(4433, "0123456789abcdef")
        text = records.fixture(
            options(browser="safari", browser_path=None, client_version="18.5"),
            launch,
            [finished_run()],
        )

        self.assertIn("client=Safari\n", text)
        self.assertIn("hostname=127.0.0.1\n", text)
        self.assertIn("launch_mode=headful\n", text)

    def test_fixture_requires_a_recorded_upload(self) -> None:
        run = finished_run()
        run.upload_connection = None
        with self.assertRaisesRegex(ValueError, "upload"):
            records.fixture(options(), LAUNCH, [run])

    def test_fixture_rejects_metadata_that_would_break_a_line(self) -> None:
        with self.assertRaisesRegex(ValueError, "client"):
            records.fixture(
                options(client="chrome\nformat=x"), LAUNCH, [finished_run()]
            )

    def test_page_uploads_the_body_then_requests_done(self) -> None:
        body = records.page("token").decode()
        self.assertIn("fetch('/upload?run=token'", body)
        self.assertIn("new Uint8Array(100000)", body)
        self.assertLess(body.index("/upload"), body.index("/done?run=token"))


class OptionTests(unittest.TestCase):
    def test_accepts_the_defaults(self) -> None:
        records.validate_options(options())

    def test_rejects_a_listener_that_is_not_loopback(self) -> None:
        for listen in ("0.0.0.0", "192.0.2.1", "::"):
            with self.assertRaisesRegex(ValueError, "loopback"):
                records.validate_options(options(listen=listen))

    def test_rejects_repeat_counts_outside_the_limit(self) -> None:
        for repeat in (0, -1, records.MAX_RUNS + 1):
            with self.assertRaisesRegex(ValueError, "repeat"):
                records.validate_options(options(repeat=repeat))

    def test_rejects_run_timeouts_that_are_not_finite_and_positive(self) -> None:
        for timeout in (0.0, -1.0, float("inf"), float("nan")):
            with self.assertRaisesRegex(ValueError, "run timeout"):
                records.validate_options(options(run_timeout=timeout))

    def test_rejects_metadata_outside_printable_ascii(self) -> None:
        with self.assertRaisesRegex(ValueError, "operating_system"):
            records.validate_options(options(operating_system="macOS\n15"))

    def test_browser_path_is_required_except_for_safari(self) -> None:
        with self.assertRaisesRegex(ValueError, "--browser-path is required"):
            records.validate_options(options(browser_path=None))
        records.validate_options(options(browser="safari", browser_path=None))
        with self.assertRaisesRegex(ValueError, "omit --browser-path"):
            records.validate_options(options(browser="safari"))

    def test_safari_requires_the_ipv4_loopback_listener(self) -> None:
        with self.assertRaisesRegex(ValueError, "--listen 127.0.0.1"):
            records.validate_options(
                options(browser="safari", browser_path=None, listen="::1")
            )

    def test_cli_reports_an_invalid_option_before_any_capture(self) -> None:
        stderr = io.StringIO()
        with (
            mock.patch.object(records, "capture") as capture,
            contextlib.redirect_stderr(stderr),
            self.assertRaises(SystemExit),
        ):
            records.main(
                [
                    "--browser=chrome",
                    "--browser-path=chrome",
                    "--client-version=1",
                    "--listen=0.0.0.0",
                    "--output-dir=unused",
                ]
            )
        capture.assert_not_called()
        self.assertIn("loopback", stderr.getvalue())


class LaunchTests(unittest.TestCase):
    def test_chromium_maps_the_hostname_and_trusts_only_the_leaf_key(self) -> None:
        certificate = records.generate_certificate()
        plan, url, launch = records.browser_launch(
            options(), certificate, 4433, "0123456789abcdef"
        )

        self.assertEqual(
            url, "https://server.phantom.test:4433/start?run=0123456789abcdef"
        )
        self.assertIn(
            "--host-resolver-rules=MAP server.phantom.test 127.0.0.1, "
            "EXCLUDE localhost",
            plan.extra_arguments,
        )
        self.assertIn(
            "--ignore-certificate-errors-spki-list=" + certificate.spki_sha256_base64,
            plan.extra_arguments,
        )
        self.assertFalse(plan.headless)
        self.assertEqual(launch.mode, "headful")
        self.assertIn(":<port>/start?run=<token>", launch.arguments)
        self.assertIn("spki-list=<certificate-spki>", launch.arguments)
        for secret in (certificate.spki_sha256_base64, "4433", "0123456789abcdef"):
            self.assertNotIn(secret, launch.arguments)

    def test_firefox_trusts_the_leaf_in_its_temporary_profile_only(self) -> None:
        certificate = records.generate_certificate()
        plan, _url, launch = records.browser_launch(
            options(browser="firefox", headful=False), certificate, 4433, "token"
        )

        self.assertEqual(
            plan.profile_files,
            (
                (
                    "cert_override.txt",
                    records.firefox_cert_override(HOSTNAME, 4433, certificate),
                ),
            ),
        )
        self.assertIn(("network.dns.localDomains", HOSTNAME), plan.firefox_preferences)
        self.assertEqual(launch.mode, "headless")
        self.assertIn("network.dns.localDomains", launch.firefox_preferences)
        self.assertEqual(launch.profile_files, "cert_override.txt")

    def test_safari_opens_the_listener_by_address_through_webdriver(self) -> None:
        url, launch = records.safari_launch(4433, "0123456789abcdef")

        self.assertEqual(url, "https://127.0.0.1:4433/start?run=0123456789abcdef")
        self.assertEqual(launch.mode, "headful")
        self.assertEqual(launch.hostname, "127.0.0.1")
        self.assertIn("/usr/bin/safaridriver -p <driver-port>", launch.arguments)
        self.assertIn("acceptInsecureCerts=true", launch.arguments)
        self.assertIn("'https://127.0.0.1:<port>/start?run=<token>'", launch.arguments)
        for secret in ("4433", "0123456789abcdef"):
            self.assertNotIn(secret, launch.arguments)


class FakeWebDriver:
    """Answers WebDriver commands in place of `safaridriver`."""

    def __init__(self, version: str = "18.5", refusals: int = 0) -> None:
        self.version = version
        self.refusals = refusals
        self.commands: list[tuple[str, str, object]] = []

    async def __call__(self, port: int, method: str, path: str, payload=None):
        self.commands.append((method, path, payload))
        if (method, path) != ("POST", "/session"):
            return None
        if self.refusals:
            self.refusals -= 1
            raise records.WebDriverError(
                500,
                "session not created",
                "The Safari instance is already paired with another WebDriver session.",
            )
        return {
            "sessionId": "A1/B2",
            "capabilities": {
                "browserName": "Safari",
                "browserVersion": self.version,
                "acceptInsecureCerts": True,
            },
        }


class SafariDriverTests(unittest.IsolatedAsyncioTestCase):
    def driver(self) -> records.SafariDriver:
        driver = records.SafariDriver()
        driver.port = 4444
        return driver

    async def test_session_navigates_then_is_deleted(self) -> None:
        webdriver = FakeWebDriver()
        with mock.patch.object(records, "webdriver_request", webdriver):
            async with self.driver().session("https://127.0.0.1:1/start", "18.5"):
                self.assertEqual(len(webdriver.commands), 2)

        capabilities = webdriver.commands[0][2]["capabilities"]["alwaysMatch"]
        self.assertEqual(capabilities["browserName"], "safari")
        self.assertIs(capabilities["acceptInsecureCerts"], True)
        self.assertEqual(
            webdriver.commands[1:],
            [
                ("POST", "/session/A1%2FB2/url", {"url": "https://127.0.0.1:1/start"}),
                ("DELETE", "/session/A1%2FB2", None),
            ],
        )

    async def test_another_safari_version_fails_before_navigation(self) -> None:
        webdriver = FakeWebDriver(version="18.4")
        with (
            mock.patch.object(records, "webdriver_request", webdriver),
            self.assertRaisesRegex(ValueError, "reports version 18.4, not 18.5"),
        ):
            async with self.driver().session("https://127.0.0.1:1/start", "18.5"):
                self.fail("the session must not open")

        self.assertEqual(
            [command[:2] for command in webdriver.commands],
            [("POST", "/session"), ("DELETE", "/session/A1%2FB2")],
        )

    async def test_new_session_waits_while_safari_is_paired_elsewhere(self) -> None:
        webdriver = FakeWebDriver(refusals=2)
        with (
            mock.patch.object(records, "webdriver_request", webdriver),
            mock.patch.object(records.asyncio, "sleep", mock.AsyncMock()) as sleep,
        ):
            value = await self.driver().new_session()

        self.assertEqual(value["sessionId"], "A1/B2")
        self.assertEqual(len(webdriver.commands), 3)
        self.assertEqual(sleep.await_count, 2)

    async def test_new_session_reports_other_refusals_at_once(self) -> None:
        async def refuse(port, method, path, payload=None):
            raise records.WebDriverError(
                500, "session not created", "Allow remote automation is off"
            )

        with (
            mock.patch.object(records, "webdriver_request", refuse),
            self.assertRaisesRegex(records.WebDriverError, "remote automation"),
        ):
            await self.driver().new_session()


def retained(path: Path) -> tuple[dict[str, str], dict[str, list[list[str]]]]:
    """Return a fixture's fields and, per connection, each record's part types."""
    fields = dict(
        line.split("=", 1) for line in path.read_text(encoding="ascii").splitlines()
    )
    connections: dict[str, list[list[str]]] = {}
    for key, value in fields.items():
        match = re.fullmatch(r"(run_\d+_connection_\d+)_record_\d+_part_(\d+)", key)
        if match is None:
            continue
        parts = dict(item.split(":", 1) for item in value.split(","))
        record_list = connections.setdefault(match[1], [])
        if match[2] == "0":
            record_list.append([])
        record_list[-1].append(f"{parts['type']}:{parts['extent']}")
    return fields, connections


class RetainedFixtureTests(unittest.TestCase):
    OPENING = ["PREFACE:whole", "SETTINGS:whole", "WINDOW_UPDATE:whole"]

    def test_chrome_writes_one_opening_record_then_one_frame_per_record(self) -> None:
        fields, connections = retained(CHROME_FIXTURE)

        self.assertEqual(fields["format"], records.FORMAT)
        self.assertEqual(fields["launch_mode"], "headful")
        self.assertEqual(fields["repeat_count"], "3")
        self.assertTrue(connections)
        for record_list in connections.values():
            self.assertEqual(record_list[0], self.OPENING)
            for parts in record_list[1:]:
                self.assertEqual(len(parts), 1)
                self.assertTrue(parts[0].endswith(":whole"))
        # A connection that already holds the server's SETTINGS sends six
        # frames that each fill a 16,384-byte record, then the remainder.
        self.assertEqual(
            fields["run_1_upload_data_lengths"],
            "16375,16375,16375,16375,16375,16375,1750",
        )

    def test_firefox_writes_each_headers_frame_with_a_window_update(self) -> None:
        fields, connections = retained(FIREFOX_FIXTURE)

        self.assertEqual(fields["launch_mode"], "headful")
        self.assertEqual(len(connections), 3)
        for record_list in connections.values():
            self.assertEqual(record_list[0], self.OPENING)
            self.assertEqual(record_list[1], ["SETTINGS:whole"])
            for parts in record_list[2:]:
                self.assertIn(
                    parts, (["HEADERS:whole", "WINDOW_UPDATE:whole"], ["DATA:whole"])
                )
        lengths = {fields[f"run_{run}_upload_data_lengths"] for run in range(3)}
        self.assertEqual(
            lengths, {"1489,16000,14720,1296,16000,15472,544,16000,16000,16,208,2255"}
        )

    def test_safari_writes_data_frames_across_full_records(self) -> None:
        fields, connections = retained(SAFARI_FIXTURE)

        self.assertEqual(fields["client"], "Safari")
        self.assertEqual(fields["launch_mode"], "headful")
        self.assertEqual(fields["hostname"], "127.0.0.1")
        self.assertEqual(len(connections), 3)
        # The first HEADERS frame may share the opening record.
        openings = set()
        for name, record_list in connections.items():
            opening = record_list[0]
            self.assertEqual(opening[:3], self.OPENING)
            self.assertIn(opening[3:], ([], ["HEADERS:whole"]))
            openings.add(len(opening))
            self.assertEqual(record_list[1], ["SETTINGS:whole"])
            data = [parts for parts in record_list if parts[0].startswith("DATA")]
            self.assertEqual(
                data,
                [
                    ["DATA:whole", "DATA:start"],
                    *([["DATA:end", "DATA:start"]] * 5),
                    ["DATA:end"],
                ],
            )
            first = record_list.index(data[0])
            for parts in record_list[2:first] + record_list[first + 7 :]:
                self.assertEqual(parts, ["HEADERS:whole"])
            sizes = [
                fields[f"{name}_record_{first + offset}"].split(",")[2]
                for offset in range(7)
            ]
            self.assertEqual(sizes, ["plaintext:16384"] * 6 + ["plaintext:1759"])
        self.assertEqual(openings, {3, 4})
        lengths = {fields[f"run_{run}_upload_data_lengths"] for run in range(3)}
        self.assertEqual(lengths, {"16374,16374,16374,16374,16374,16374,1756"})

    def test_fixtures_hold_no_request_token_or_certificate(self) -> None:
        for path in (CHROME_FIXTURE, FIREFOX_FIXTURE, SAFARI_FIXTURE):
            text = path.read_text(encoding="ascii")
            self.assertEqual(text.count("run=<token>"), text.count("run="))
            self.assertNotIn("BEGIN", text)
            self.assertNotRegex(text, r"spki-list=[A-Za-z0-9+/]")


def headers(encoder: Encoder, stream: int, method: str, path: str, end: bool) -> bytes:
    block = encoder.encode(
        [
            (":method", method),
            (":scheme", "https"),
            (":authority", HOSTNAME),
            (":path", path),
        ]
    )
    return frame(0x1, 0x5 if end else 0x4, stream, block)


def scripted_writes(token: str) -> list[bytes]:
    """Client writes with known record boundaries; each is under one record."""
    encoder = Encoder()
    body = records.UPLOAD_BYTES
    writes = [
        CONNECTION_PREFACE
        + frame(0x4, 0, 0, b"")
        + frame(0x8, 0, 0, bytes(3) + b"\x01"),
        headers(encoder, 1, "GET", f"/start?run={token}", True),
        frame(0x4, 0x1, 0, b""),
        headers(encoder, 3, "POST", f"/upload?run={token}", False)
        + frame(0x0, 0, 3, bytes(1000)),
    ]
    # One DATA frame of 16,384 payload bytes is 16,393 bytes, so its last
    # nine bytes are written as a second record.
    split = frame(0x0, 0, 3, bytes(16384))
    writes.extend((split[:16384], split[16384:]))
    left = body - 1000 - 16384
    while left:
        size = min(left, 16375)
        left -= size
        writes.append(frame(0x0, 0 if left else 0x1, 3, bytes(size)))
    writes.append(headers(encoder, 5, "GET", f"/done?run={token}", True))
    return writes


def scripted_client(
    port: int, writes: list[bytes], closed: threading.Event, alpn: str = "h2"
) -> None:
    """Send `writes`, then hold the connection until `closed` or the peer's EOF."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_alpn_protocols([alpn])
    with (
        socket.create_connection(("127.0.0.1", port), timeout=10) as plain,
        context.wrap_socket(plain, server_hostname=HOSTNAME) as tls,
    ):
        for write in writes:
            tls.sendall(write)
        tls.settimeout(0.05)
        while not closed.is_set():
            try:
                if not tls.recv(65536):
                    return
            except TimeoutError:
                continue
            except OSError:
                return


class ScriptedClientTests(unittest.IsolatedAsyncioTestCase):
    def drive(self, writes=scripted_writes):
        @contextlib.asynccontextmanager
        async def client(port: int, token: str, _certificate):
            closed = threading.Event()
            task = asyncio.create_task(
                asyncio.to_thread(scripted_client, port, writes(token), closed)
            )
            try:
                yield
            finally:
                closed.set()
                await task

        return client

    def session(self, writes=scripted_writes):
        """Stand in for the browser: read the port and token from the URL."""
        client = self.drive(writes)

        def open_session(_plan, url: str):
            parts = urlsplit(url)
            return client(parts.port, parse_qs(parts.query)["run"][0], None)

        return open_session

    async def test_records_match_the_writes_of_a_scripted_client(self) -> None:
        run = await records.capture_run("127.0.0.1", 10.0, self.drive())

        self.assertEqual(len(run.connections), 1)
        connection = run.connections[0]
        self.assertEqual(connection.tls_version, "TLSv1.3")
        log = connection.log
        self.assertEqual(
            [record.plaintext for record in log.records],
            [len(write) for write in scripted_writes(run.token)],
        )
        # A TLS 1.3 record adds the content type and a 16-byte tag.
        self.assertTrue(
            all(record.tls_record == record.plaintext + 17 for record in log.records)
        )
        lines = part_lines(log)
        self.assertEqual(
            lines[0],
            [
                "type:PREFACE,bytes:24,extent:whole",
                "type:SETTINGS,flags:0x00,stream:0,length:0,bytes:9,extent:whole",
                "type:WINDOW_UPDATE,flags:0x00,stream:0,length:4,bytes:13,extent:whole",
            ],
        )
        self.assertEqual(len(lines[1]), 1)
        self.assertTrue(lines[1][0].startswith("type:HEADERS,flags:0x05,stream:1,"))
        self.assertEqual(
            lines[2],
            ["type:SETTINGS,flags:0x01,stream:0,length:0,bytes:9,extent:whole"],
        )
        self.assertTrue(lines[3][0].startswith("type:HEADERS,flags:0x04,stream:3,"))
        self.assertEqual(
            lines[3][1],
            "type:DATA,flags:0x00,stream:3,length:1000,bytes:1009,extent:whole",
        )
        split = "type:DATA,flags:0x00,stream:3,length:16384"
        self.assertEqual(lines[4], [f"{split},bytes:16384,extent:start"])
        self.assertEqual(lines[5], [f"{split},bytes:9,extent:end"])
        self.assertEqual(
            lines[6],
            ["type:DATA,flags:0x00,stream:3,length:16375,bytes:16384,extent:whole"],
        )
        self.assertEqual(
            lines[-2],
            ["type:DATA,flags:0x01,stream:3,length:741,bytes:750,extent:whole"],
        )
        self.assertTrue(lines[-1][0].startswith("type:HEADERS,flags:0x05,stream:5,"))
        self.assertIs(run.upload_connection, connection)
        self.assertEqual(run.upload_stream, 3)
        self.assertEqual(
            log.data_lengths(3), [1000, 16384, 16375, 16375, 16375, 16375, 16375, 741]
        )

    async def test_capture_writes_one_fixture_for_the_repeated_runs(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "new"
            stderr = io.StringIO()
            with (
                mock.patch.object(records, "browser_session", self.session()),
                contextlib.redirect_stderr(stderr),
            ):
                await records.capture(
                    options(repeat=2, run_timeout=10.0, output_dir=output)
                )
            text = (output / "write-records.txt").read_text(encoding="ascii")

        self.assertIn("repeat_count=2\n", text)
        self.assertIn("launch_mode=headful\n", text)
        self.assertIn(":<port>/start?run=<token>'\n", text)
        for run in ("run_0", "run_1"):
            self.assertIn(
                f"{run}_upload_data_lengths="
                "1000,16384,16375,16375,16375,16375,16375,741\n",
                text,
            )
            self.assertIn(f"{run}_connection_0_record_count=13\n", text)

    async def test_incomplete_upload_times_out_and_writes_no_fixture(self) -> None:
        def short(token: str) -> list[bytes]:
            return scripted_writes(token)[:5]

        with tempfile.TemporaryDirectory() as directory:
            stderr = io.StringIO()
            with (
                mock.patch.object(records, "browser_session", self.session(short)),
                contextlib.redirect_stderr(stderr),
                self.assertRaises(TimeoutError),
            ):
                await records.capture(
                    options(repeat=1, run_timeout=0.5, output_dir=Path(directory))
                )
            written = await asyncio.to_thread(os.listdir, directory)
        self.assertEqual(written, [])
        self.assertIn("connection_0_record_count=5", stderr.getvalue())

    async def test_done_before_the_whole_upload_fails_the_run(self) -> None:
        def early(token: str) -> list[bytes]:
            writes = scripted_writes(token)
            return [*writes[:4], writes[-1]]

        stderr = io.StringIO()
        with (
            contextlib.redirect_stderr(stderr),
            self.assertRaisesRegex(ValueError, "upload"),
        ):
            await records.capture_run("127.0.0.1", 10.0, self.drive(early))
        self.assertIn("upload_bytes_received=1000\n", stderr.getvalue())

    async def test_invalid_preface_fails_the_run(self) -> None:
        with (
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaisesRegex(ValueError, "preface"),
        ):
            await records.capture_run(
                "127.0.0.1", 10.0, self.drive(lambda _token: [b"GET / HTTP/1.1\r\n"])
            )

    async def test_rejected_certificate_is_named_when_the_run_times_out(self) -> None:
        def verifying(port: int, _writes: list[bytes], _closed) -> None:
            context = ssl.create_default_context()
            with (
                socket.create_connection(("127.0.0.1", port), timeout=10) as plain,
                contextlib.suppress(ssl.SSLError),
                context.wrap_socket(plain, server_hostname=HOSTNAME),
            ):
                pass

        stderr = io.StringIO()
        with (
            mock.patch(f"{__name__}.scripted_client", verifying),
            contextlib.redirect_stderr(stderr),
            self.assertRaises(TimeoutError),
        ):
            await records.capture_run("127.0.0.1", 0.5, self.drive())

        self.assertIn("partial_h2_connections=0\n", stderr.getvalue())
        # The server reads the client's alert, or on Windows a reset that
        # overtakes it. Either names the handshake the client ended.
        self.assertRegex(
            stderr.getvalue(),
            "tls_handshake_failures=([A-Z0-9_]*ALERT|Connection[A-Za-z]+Error)",
        )

    async def test_connection_without_h2_is_not_recorded(self) -> None:
        def http1_then_h2(port: int, writes: list[bytes], closed) -> None:
            h2_client(port, [b"GET / HTTP/1.1\r\n\r\n"], closed, "http/1.1")
            h2_client(port, writes, closed)

        h2_client = scripted_client
        with mock.patch(f"{__name__}.scripted_client", http1_then_h2):
            run = await records.capture_run("127.0.0.1", 10.0, self.drive())

        self.assertEqual(len(run.connections), 1)

    async def test_capture_run_refuses_a_listener_that_is_not_loopback(self) -> None:
        with self.assertRaisesRegex(ValueError, "loopback"):
            await records.capture_run("0.0.0.0", 1.0, self.drive())


class RecordChannelTests(unittest.TestCase):
    def test_rejects_a_tls_record_longer_than_the_protocol_allows(self) -> None:
        with self.assertRaisesRegex(ValueError, "TLS record"):
            records.record_length(b"\x17\x03\x03\xff\xff")
        self.assertEqual(records.record_length(b"\x17\x03\x03\x40\x11"), 0x4011)


if __name__ == "__main__":
    unittest.main()
