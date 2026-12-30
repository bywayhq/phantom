"""Record how a browser groups HTTP/2 frames into TLS records.

The browser opens `/start` over TLS (ALPN `h2`) on a loopback listener. Safari
is driven through `safaridriver`; the other browsers are launched directly. The
page uploads a 100,000-byte body with `fetch` to `/upload`, then requests
`/done`. The listener reads the client's TLS records one at a time, so it
knows which bytes of the HTTP/2 stream each record carried.

The fixture keeps, for each connection, every client application-data record
in order: its length on the wire, its plaintext length, and the connection
preface and frames it holds, whole or in part. No frame payload is written.
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import platform
import secrets
import socket
import ssl
import sys
import time
from collections.abc import AsyncIterator, Callable, Sequence
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from dataclasses import dataclass, field
from importlib import metadata
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit

from .browser_launch import (
    CLIENT_NAMES,
    DESKTOP_CHROMIUM_BROWSERS,
    BrowserDriver,
    LaunchPlan,
    render_preferences,
)
from .fixture_file import write_text_fixture
from .http2_preface_ping import (
    FRAME_TYPES,
    PEER_DISCONNECT,
    SUPPORTED,
    capture_tool,
    resolver_address,
    validate_metadata,
)
from .http2_session import (
    CONNECTION_PREFACE,
    HOSTNAME,
    READ_SIZE,
    Certificate,
    generate_certificate,
    server_context,
    validate_duration,
)
from .http2_websocket import firefox_cert_override
from .safari_webdriver import DRIVER as SAFARI_DRIVER
from .safari_webdriver import WebDriverError
from .safari_webdriver import request as webdriver_request

FORMAT = "phantom-http2-write-records-v1"
FIXTURE_NAME = "write-records.txt"
UPLOAD_BYTES = 100_000
# Large enough that flow control never interrupts the upload, so the record
# sizes show the browser's own write grouping.
SERVER_WINDOW = 1 << 24
MAX_RUNS = 16
MAX_CONNECTIONS = 32
MAX_RECORDS = 4096
MAX_FRAMES = 4096
# The server leaves its inbound HTTP/2 MAX_FRAME_SIZE at the 16 KiB default.
MAX_FRAME_BYTES = 16 * 1024
# RFC 5246 section 6.2.3: a TLS 1.2 ciphertext is at most 2^14 + 2048 bytes.
# RFC 8446 section 5.2 lowers the bound to 2^14 + 256 for TLS 1.3.
MAX_TLS_RECORD_BYTES = 16 * 1024 + 2048
TLS_RECORD_HEADER_BYTES = 5
FRAME_HEADER_BYTES = 9
DATA = 0x0
SETTLE_SECONDS = 0.5
CLEANUP_SECONDS = 5.0
BROWSERS = (*DESKTOP_CHROMIUM_BROWSERS, "firefox", "safari")
# Safari has no per-launch name mapping, so it opens the listener by address.
# `SafariSession` accepts this address only.
SAFARI_LISTEN = "127.0.0.1"
# Safari 18.5 stays paired with a `safaridriver` process for about 10.5
# seconds after that process ends, and refuses a session from another one.
SAFARI_SESSION_SECONDS = 30.0
SAFARI_READY_SECONDS = 10.0


def page(token: str) -> bytes:
    return (
        "<!doctype html><meta charset=utf-8>"
        '<link rel=icon href="data:,">'
        "<script>"
        f"fetch('/upload?run={token}', {{method: 'POST', cache: 'no-store', "
        f"body: new Uint8Array({UPLOAD_BYTES})}})"
        f".then(() => fetch('/done?run={token}', {{cache: 'no-store'}}));"
        "</script>\n"
    ).encode()


@dataclass
class Frame:
    """One frame header; the fields are unset until all nine bytes arrive."""

    kind: int | None = None
    flags: int = 0
    stream: int = 0
    length: int = 0


@dataclass
class Part:
    """The bytes of one record that belong to the preface or to one frame."""

    frame: Frame | None
    size: int
    first: bool
    last: bool = False

    @property
    def extent(self) -> str:
        if self.first:
            return "whole" if self.last else "start"
        return "end" if self.last else "middle"

    def line(self) -> str:
        if self.frame is None:
            items = ["type:PREFACE"]
        elif self.frame.kind is None:
            items = ["type:INCOMPLETE"]
        else:
            frame = self.frame
            items = [
                f"type:{FRAME_TYPES.get(frame.kind, f'0x{frame.kind:02x}')}",
                f"flags:0x{frame.flags:02x}",
                f"stream:{frame.stream}",
                f"length:{frame.length}",
            ]
        items.extend((f"bytes:{self.size}", f"extent:{self.extent}"))
        return ",".join(items)


@dataclass
class Record:
    milliseconds: float
    tls_record: int
    plaintext: int
    parts: list[Part] = field(default_factory=list)

    def line(self) -> str:
        return (
            f"ms:{self.milliseconds:.3f},tls_record:{self.tls_record},"
            f"plaintext:{self.plaintext},parts:{len(self.parts)}"
        )


class WriteLog:
    """Attributes each record's plaintext to the preface and frames it holds.

    Only the preface and frame headers are inspected; payload bytes are
    counted and dropped.
    """

    def __init__(self) -> None:
        self.records: list[Record] = []
        self.frames: list[Frame] = []
        self.preface_seen = 0
        self.header = bytearray()
        self.frame: Frame | None = None
        self.payload_left = 0

    def feed(self, plaintext: bytes, milliseconds: float, tls_record: int) -> None:
        """Add one record: its plaintext and its length on the wire."""
        if len(self.records) >= MAX_RECORDS:
            raise ValueError("connection exceeds the record limit")
        record = Record(milliseconds, tls_record, len(plaintext))
        self.records.append(record)
        offset = 0
        while offset < len(plaintext):
            if self.preface_seen < len(CONNECTION_PREFACE):
                offset = self._preface(record, plaintext, offset)
            elif self.frame is None or self.frame.kind is None:
                offset = self._header(record, plaintext, offset)
            else:
                offset = self._payload(record, plaintext, offset)

    def _preface(self, record: Record, plaintext: bytes, offset: int) -> int:
        size = min(len(CONNECTION_PREFACE) - self.preface_seen, len(plaintext) - offset)
        expected = CONNECTION_PREFACE[self.preface_seen : self.preface_seen + size]
        if plaintext[offset : offset + size] != expected:
            raise ValueError("client sent an invalid HTTP/2 connection preface")
        part = Part(None, size, first=self.preface_seen == 0)
        self.preface_seen += size
        part.last = self.preface_seen == len(CONNECTION_PREFACE)
        record.parts.append(part)
        return offset + size

    def _header(self, record: Record, plaintext: bytes, offset: int) -> int:
        if self.frame is None:
            self.frame = Frame()
        size = min(FRAME_HEADER_BYTES - len(self.header), len(plaintext) - offset)
        part = self._part(record, self.frame, size, first=not self.header)
        self.header.extend(plaintext[offset : offset + size])
        if len(self.header) == FRAME_HEADER_BYTES:
            frame = self.frame
            frame.length = int.from_bytes(self.header[0:3], "big")
            if frame.length > MAX_FRAME_BYTES:
                raise ValueError("frame exceeds the advertised maximum frame size")
            if len(self.frames) >= MAX_FRAMES:
                raise ValueError("connection exceeds the frame limit")
            frame.kind, frame.flags = self.header[3], self.header[4]
            frame.stream = int.from_bytes(self.header[5:9], "big") & 0x7FFF_FFFF
            self.frames.append(frame)
            self.header.clear()
            self.payload_left = frame.length
            if not self.payload_left:
                part.last = True
                self.frame = None
        return offset + size

    def _payload(self, record: Record, plaintext: bytes, offset: int) -> int:
        size = min(self.payload_left, len(plaintext) - offset)
        part = self._part(record, self.frame, size, first=False)
        self.payload_left -= size
        if not self.payload_left:
            part.last = True
            self.frame = None
        return offset + size

    @staticmethod
    def _part(record: Record, frame: Frame, size: int, *, first: bool) -> Part:
        """Extend the record's part for `frame`, or start one."""
        if record.parts and record.parts[-1].frame is frame:
            part = record.parts[-1]
            part.size += size
        else:
            part = Part(frame, size, first)
            record.parts.append(part)
        return part

    def data_lengths(self, stream: int) -> list[int]:
        """Payload lengths of the DATA frames on `stream`, in wire order."""
        return [
            frame.length
            for frame in self.frames
            if frame.kind == DATA and frame.stream == stream
        ]


def record_length(header: bytes) -> int:
    """Return the body length a five-byte TLS record header announces."""
    length = int.from_bytes(header[3:5], "big")
    if length > MAX_TLS_RECORD_BYTES:
        raise ValueError("TLS record exceeds the protocol's length limit")
    return length


class RecordChannel:
    """TLS over memory BIOs, fed one client record at a time.

    Decrypting after each record ties the plaintext to the record that
    carried it, which a stream-oriented TLS socket does not expose.
    """

    def __init__(self, context: ssl.SSLContext, reader, writer) -> None:
        self.reader = reader
        self.writer = writer
        self.incoming = ssl.MemoryBIO()
        self.outgoing = ssl.MemoryBIO()
        self.tls = context.wrap_bio(self.incoming, self.outgoing, server_side=True)

    async def _feed_record(self) -> int | None:
        """Pass one whole record to TLS; return its body length, or None at EOF."""
        try:
            header = await self.reader.readexactly(TLS_RECORD_HEADER_BYTES)
            length = record_length(header)
            body = await self.reader.readexactly(length)
        except asyncio.IncompleteReadError:
            return None
        self.incoming.write(header + body)
        return length

    async def handshake(self) -> bool:
        """Complete the handshake; return False if the client left first."""
        while True:
            try:
                self.tls.do_handshake()
            except ssl.SSLWantReadError:
                await self.flush()
                if await self._feed_record() is None:
                    return False
                continue
            await self.flush()
            return True

    async def read(self) -> tuple[int, bytes] | None:
        """Return the next record that holds application data, or None at EOF."""
        while True:
            length = await self._feed_record()
            if length is None:
                return None
            plaintext = bytearray()
            try:
                while chunk := self.tls.read(MAX_TLS_RECORD_BYTES):
                    plaintext.extend(chunk)
            except ssl.SSLWantReadError:
                pass
            except ssl.SSLZeroReturnError:
                return None
            await self.flush()
            if plaintext:
                return length, bytes(plaintext)

    async def flush(self) -> None:
        pending = self.outgoing.read()
        if pending:
            self.writer.write(pending)
            await self.writer.drain()

    async def write(self, data: bytes) -> None:
        if data:
            self.tls.write(data)
            await self.flush()


@dataclass
class Connection:
    tls_version: str
    log: WriteLog


@dataclass
class Run:
    token: str
    started: float = field(default_factory=time.perf_counter)
    connections: list[Connection] = field(default_factory=list)
    handshake_failures: list[str] = field(default_factory=list)
    upload_connection: Connection | None = None
    upload_stream: int | None = None
    upload_received: int = 0
    upload_complete: bool = False
    done: asyncio.Event = field(default_factory=asyncio.Event)
    failure: BaseException | None = field(default=None, repr=False)
    stopping: bool = False
    completion: asyncio.TimerHandle | None = field(default=None, repr=False)

    def now(self) -> float:
        return time.perf_counter() - self.started

    def fail(self, error: BaseException) -> None:
        if self.failure is None:
            self.failure = error
        self.done.set()

    def complete(self) -> None:
        # Records the browser writes while it is closed are not retained.
        self.stopping = True
        self.done.set()

    def owns(self, target: bytes) -> bool:
        """Whether a request target carries this run's token."""
        try:
            parts = urlsplit(target.decode("ascii"))
            query = parse_qs(parts.query, keep_blank_values=True, max_num_fields=16)
        except ValueError:
            return False
        return (
            not parts.scheme
            and not parts.netloc
            and b"#" not in target
            and query.get("run") == [self.token]
        )


def respond(connection, stream: int, status: int, content_type: bytes, body: bytes):
    connection.send_headers(
        stream,
        [
            (b":status", str(status).encode()),
            (b"content-type", content_type),
            (b"content-length", str(len(body)).encode()),
            (b"cache-control", b"no-store"),
        ],
    )
    connection.send_data(stream, body, end_stream=True)


async def serve(run: Run, context: ssl.SSLContext, reader, writer) -> None:
    import h2.events
    from h2.config import H2Configuration
    from h2.connection import H2Connection
    from h2.settings import SettingCodes, Settings

    channel = RecordChannel(context, reader, writer)
    try:
        if not await channel.handshake():
            # A clean handshake EOF can come from an unused speculative connection.
            return
    except ssl.SSLError as error:
        # A browser that does not trust the certificate ends the handshake
        # with an alert. The run then times out and reports these.
        run.handshake_failures.append(error.reason or type(error).__name__)
        return
    except PEER_DISCONNECT as error:
        # On Windows the client's close can reset the connection before its
        # alert is read. It is still a handshake that the client ended.
        run.handshake_failures.append(type(error).__name__)
        return
    if channel.tls.selected_alpn_protocol() != "h2":
        return
    if len(run.connections) >= MAX_CONNECTIONS:
        raise ValueError("run exceeds the connection limit")
    recorded = Connection(channel.tls.version() or "unknown", WriteLog())
    run.connections.append(recorded)

    connection = H2Connection(H2Configuration(client_side=False, header_encoding=None))
    # Advertise the stream window in the first SETTINGS frame: a later
    # SETTINGS frame would add a second acknowledgement to the client's writes.
    connection.local_settings = Settings(
        client=False,
        initial_values={
            **dict(connection.local_settings),
            SettingCodes.INITIAL_WINDOW_SIZE: SERVER_WINDOW,
        },
    )
    connection.initiate_connection()
    connection.increment_flow_control_window(SERVER_WINDOW)
    await channel.write(connection.data_to_send())

    while True:
        record = await channel.read()
        if record is None or run.stopping:
            return
        tls_record, plaintext = record
        recorded.log.feed(plaintext, run.now() * 1000, tls_record)
        for event in connection.receive_data(plaintext):
            if isinstance(event, h2.events.RequestReceived):
                answer_request(run, recorded, connection, event)
            elif isinstance(event, h2.events.DataReceived):
                if (
                    recorded is run.upload_connection
                    and event.stream_id == run.upload_stream
                ):
                    run.upload_received += len(event.data)
                    if run.upload_received > UPLOAD_BYTES:
                        raise ValueError("upload exceeds the page's body length")
            elif (
                isinstance(event, h2.events.StreamEnded)
                and recorded is run.upload_connection
                and event.stream_id == run.upload_stream
            ):
                if run.upload_received != UPLOAD_BYTES:
                    raise ValueError(f"upload ended after {run.upload_received} bytes")
                run.upload_complete = True
                respond(connection, event.stream_id, 200, b"text/plain", b"ok")
        await channel.write(connection.data_to_send())


def answer_request(run: Run, recorded: Connection, connection, event) -> None:
    headers = dict(event.headers)
    target = headers.get(b":path", b"")
    method = headers.get(b":method")
    path = target.split(b"?", 1)[0]
    stream = event.stream_id
    if not run.owns(target):
        respond(connection, stream, 404, b"text/plain", b"not found")
    elif (method, path) == (b"GET", b"/start"):
        respond(connection, stream, 200, b"text/html; charset=utf-8", page(run.token))
    elif (method, path) == (b"POST", b"/upload"):
        if run.upload_connection is not None:
            raise ValueError("browser sent the upload more than once")
        run.upload_connection = recorded
        run.upload_stream = stream
    elif (method, path) == (b"GET", b"/done"):
        if not run.upload_complete:
            raise ValueError("browser requested /done before the upload finished")
        respond(connection, stream, 200, b"text/plain", b"ok")
        if run.completion is None:
            # Leave time for frames the browser writes after the response.
            run.completion = asyncio.get_running_loop().call_later(
                SETTLE_SECONDS, run.complete
            )
    else:
        respond(connection, stream, 404, b"text/plain", b"not found")


class RecordServer:
    """One loopback listener and the connections it accepted."""

    def __init__(self, run: Run, context: ssl.SSLContext) -> None:
        self.run = run
        self.context = context
        self.listener: asyncio.Server | None = None
        self.port: int | None = None
        self.accepted = 0
        self.handlers: set[asyncio.Task] = set()
        self.writers: set[asyncio.StreamWriter] = set()

    async def start(self, host: str) -> None:
        if not ipaddress.ip_address(host).is_loopback:
            raise ValueError("the capture listener must be a loopback address")
        self.listener = await asyncio.start_server(
            self.handle, host, 0, limit=READ_SIZE
        )
        self.port = self.listener.sockets[0].getsockname()[1]

    async def handle(self, reader, writer) -> None:
        self.handlers.add(asyncio.current_task())
        self.writers.add(writer)
        try:
            self.accepted += 1
            if self.accepted > MAX_CONNECTIONS:
                raise ValueError("run exceeds the connection limit")
            if not self.run.stopping:
                await serve(self.run, self.context, reader, writer)
        except PEER_DISCONNECT:
            pass
        except Exception as error:
            self.run.fail(error)
        finally:
            writer.transport.abort()

    async def close(self) -> None:
        self.run.stopping = True
        if self.run.completion is not None:
            self.run.completion.cancel()
        if self.listener is None:
            return
        self.listener.close()
        for writer in self.writers:
            writer.transport.abort()
        if self.handlers:
            _, pending = await asyncio.wait(self.handlers, timeout=CLEANUP_SECONDS)
            if pending:
                for handler in pending:
                    handler.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
                raise TimeoutError("capture connections did not stop")
        await asyncio.wait_for(self.listener.wait_closed(), CLEANUP_SECONDS)


@dataclass(frozen=True)
class Launch:
    """How the browser was started, as the fixture records it."""

    mode: str
    arguments: str
    firefox_preferences: str = "none"
    profile_files: str = "none"
    hostname: str = HOSTNAME


def browser_launch(
    args: argparse.Namespace, certificate: Certificate, port: int, token: str
) -> tuple[LaunchPlan, str, Launch]:
    """Return the launch plan, the page URL, and the launch as recorded."""
    url = f"https://{HOSTNAME}:{port}/start?run={token}"
    if args.browser == "firefox":
        plan = LaunchPlan(
            browser="firefox",
            executable=args.browser_path,
            headless=not args.headful,
            firefox_preferences=(
                ("network.dns.localDomains", HOSTNAME),
                (
                    "network.dns.disableIPv6",
                    ipaddress.ip_address(args.listen).version == 4,
                ),
                ("network.http.http3.enable", False),
            ),
            profile_files=(
                (
                    "cert_override.txt",
                    firefox_cert_override(HOSTNAME, port, certificate),
                ),
            ),
        )
    else:
        plan = LaunchPlan(
            browser=args.browser,
            executable=args.browser_path,
            headless=not args.headful,
            extra_arguments=(
                f"--host-resolver-rules=MAP {HOSTNAME} "
                f"{resolver_address(args.listen)}, EXCLUDE localhost",
                "--ignore-certificate-errors-spki-list="
                + certificate.spki_sha256_base64,
                "--disable-quic",
            ),
        )
    arguments = (
        plan.recorded_arguments(url)
        .replace(certificate.spki_sha256_base64, "<certificate-spki>")
        .replace(f":{port}", ":<port>")
        .replace(token, "<token>")
    )
    return (
        plan,
        url,
        Launch(
            mode=plan.launch_mode,
            arguments=arguments,
            firefox_preferences=render_preferences(plan.firefox_preferences) or "none",
            profile_files=",".join(name for name, _ in plan.profile_files) or "none",
        ),
    )


def browser_session(plan: LaunchPlan, url: str) -> AbstractAsyncContextManager:
    """Own one browser on `url` for the length of an `async with` block."""
    return BrowserDriver(plan, url)


def safari_launch(port: int, token: str) -> tuple[str, Launch]:
    """Return the page URL for Safari and the launch as recorded."""
    return (
        f"https://{SAFARI_LISTEN}:{port}/start?run={token}",
        Launch(
            mode="headful",
            arguments=(
                f"{SAFARI_DRIVER.as_posix()} -p <driver-port>; each run: WebDriver new "
                "session browserName=safari acceptInsecureCerts=true "
                "pageLoadStrategy=normal, navigate "
                f"'https://{SAFARI_LISTEN}:<port>/start?run=<token>'"
            ),
            hostname=SAFARI_LISTEN,
        ),
    )


class SafariDriver:
    """One `safaridriver` process, which serves every run of a capture.

    Each run has its own WebDriver session, so its own automation window.
    The process is shared because Safari refuses a session from a second
    process for several seconds after the first one ends.
    """

    def __init__(self) -> None:
        self.process: asyncio.subprocess.Process | None = None
        self.port: int | None = None

    async def start(self) -> None:
        with socket.socket() as reservation:
            reservation.bind((SAFARI_LISTEN, 0))
            self.port = reservation.getsockname()[1]
        self.process = await asyncio.create_subprocess_exec(
            str(SAFARI_DRIVER),
            "-p",
            str(self.port),
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        deadline = time.monotonic() + SAFARI_READY_SECONDS
        while True:
            if self.process.returncode is not None:
                raise RuntimeError("safaridriver exited before it was ready")
            try:
                status = await webdriver_request(self.port, "GET", "/status")
            except OSError:
                status = None
            if isinstance(status, dict) and status.get("ready") is True:
                return
            if time.monotonic() >= deadline:
                raise TimeoutError("safaridriver did not become ready")
            await asyncio.sleep(0.05)

    async def stop(self) -> None:
        process = self.process
        if process is None or process.returncode is not None:
            return
        process.terminate()
        try:
            await asyncio.wait_for(process.wait(), CLEANUP_SECONDS)
        except asyncio.TimeoutError:
            process.kill()
            await asyncio.wait_for(process.wait(), CLEANUP_SECONDS)

    async def new_session(self) -> dict:
        """Create a session, waiting while Safari is still paired elsewhere."""
        deadline = time.monotonic() + SAFARI_SESSION_SECONDS
        while True:
            try:
                value = await webdriver_request(
                    self.port,
                    "POST",
                    "/session",
                    {
                        "capabilities": {
                            "alwaysMatch": {
                                "browserName": "safari",
                                "acceptInsecureCerts": True,
                                "pageLoadStrategy": "normal",
                            }
                        }
                    },
                )
            except WebDriverError as error:
                paired = "already paired" in str(error)
                if not paired or time.monotonic() >= deadline:
                    raise
                await asyncio.sleep(1.0)
                continue
            if not isinstance(value, dict):
                raise ValueError("safaridriver returned no session")
            return value

    @asynccontextmanager
    async def session(self, url: str, version: str) -> AsyncIterator[None]:
        """Own one automation window on `url` for an `async with` block.

        The session fails unless Safari reports `version` and confirms that
        it accepts the listener's certificate.
        """
        value = await self.new_session()
        identity = value.get("sessionId")
        if not isinstance(identity, str) or not identity:
            raise ValueError("safaridriver returned no session identity")
        path = "/session/" + quote(identity, safe="")
        try:
            capabilities = value.get("capabilities")
            if not isinstance(capabilities, dict):
                raise ValueError("safaridriver returned no capabilities")
            if capabilities.get("browserVersion") != version:
                raise ValueError(
                    f"Safari reports version {capabilities.get('browserVersion')}, "
                    f"not {version}"
                )
            if capabilities.get("acceptInsecureCerts") is not True:
                raise ValueError("Safari did not confirm acceptInsecureCerts")
            await webdriver_request(self.port, "POST", path + "/url", {"url": url})
            yield
        finally:
            await webdriver_request(self.port, "DELETE", path)


def report_partial(run: Run) -> None:
    print(f"partial_h2_connections={len(run.connections)}", file=sys.stderr)
    failures = ",".join(run.handshake_failures) or "none"
    print(f"tls_handshake_failures={failures}", file=sys.stderr)
    print(f"upload_bytes_received={run.upload_received}", file=sys.stderr)
    for line in connection_lines("", run):
        print(line, file=sys.stderr)


def connection_lines(prefix: str, run: Run) -> list[str]:
    lines = []
    for index, connection in enumerate(run.connections):
        name = f"{prefix}connection_{index}"
        log = connection.log
        lines.append(f"{name}_tls_version={connection.tls_version}")
        lines.append(f"{name}_record_count={len(log.records)}")
        lines.append(f"{name}_frame_count={len(log.frames)}")
        for number, record in enumerate(log.records):
            lines.append(f"{name}_record_{number}={record.line()}")
            lines.extend(
                f"{name}_record_{number}_part_{position}={part.line()}"
                for position, part in enumerate(record.parts)
            )
    return lines


async def capture_run(
    listen: str,
    timeout: float,
    drive: Callable[[int, str, Certificate], AbstractAsyncContextManager],
) -> Run:
    """Record one browser session; `drive(port, token, certificate)` owns it."""
    if not ipaddress.ip_address(listen).is_loopback:
        raise ValueError("the capture listener must be a loopback address")
    certificate = generate_certificate()
    run = Run(secrets.token_hex(8))
    server = RecordServer(run, server_context(certificate))
    primary: BaseException | None = None
    try:
        await server.start(listen)
        async with drive(server.port, run.token, certificate):
            try:
                await asyncio.wait_for(run.done.wait(), timeout)
            except asyncio.TimeoutError:
                raise TimeoutError(
                    f"the browser did not finish the upload within {timeout:g} s"
                ) from None
            if run.failure is not None:
                raise run.failure
    except BaseException as error:
        primary = error
    try:
        await server.close()
    except BaseException as error:
        if primary is None:
            raise
        print(f"cleanup_failure={type(error).__name__}: {error}", file=sys.stderr)
    if primary is not None:
        report_partial(run)
        raise primary
    return run


def fixture(args: argparse.Namespace, launch: Launch, runs: Sequence[Run]) -> str:
    client = args.client or {**CLIENT_NAMES, "safari": "Safari"}[args.browser]
    for name, value in (
        ("client", client),
        ("client_version", args.client_version),
        ("operating_system", args.operating_system),
        ("launch_mode", launch.mode),
        ("launch_arguments", launch.arguments),
        ("firefox_preferences", launch.firefox_preferences),
        ("profile_files", launch.profile_files),
    ):
        validate_metadata(name, value)

    lines = [
        f"format={FORMAT}",
        f"captured_at_unix={int(time.time())}",
        f"client={client}",
        f"client_version={args.client_version}",
        f"operating_system={args.operating_system}",
        f"hostname={launch.hostname}",
        f"launch_mode={launch.mode}",
        f"launch_arguments={launch.arguments}",
        f"firefox_preferences={launch.firefox_preferences}",
        f"profile_files={launch.profile_files}",
        f"capture_tool={capture_tool()}",
        f"upload_body_bytes={UPLOAD_BYTES}",
        f"server_initial_window_size={SERVER_WINDOW}",
        f"server_connection_window_increment={SERVER_WINDOW}",
        f"server_max_frame_size={MAX_FRAME_BYTES}",
        f"repeat_count={len(runs)}",
    ]
    for index, run in enumerate(runs):
        upload = run.upload_connection
        if upload is None or run.upload_stream is None:
            raise ValueError("no HTTP/2 connection carried the upload")
        prefix = f"run_{index}_"
        lengths = ",".join(map(str, upload.log.data_lengths(run.upload_stream)))
        lines.extend(
            (
                f"{prefix}h2_connection_count={len(run.connections)}",
                f"{prefix}upload_connection={run.connections.index(upload)}",
                f"{prefix}upload_stream={run.upload_stream}",
                f"{prefix}upload_data_lengths={lengths}",
            )
        )
        lines.extend(connection_lines(prefix, run))
    return "\n".join(lines) + "\n"


async def capture(args: argparse.Namespace) -> None:
    validate_options(args)
    launch: Launch | None = None
    safari = SafariDriver() if args.browser == "safari" else None

    def drive(port: int, token: str, certificate: Certificate):
        nonlocal launch
        if safari is not None:
            url, launch = safari_launch(port, token)
            return safari.session(url, args.client_version)
        plan, url, launch = browser_launch(args, certificate, port, token)
        return browser_session(plan, url)

    runs = []
    try:
        if safari is not None:
            await safari.start()
        for index in range(args.repeat):
            run = await capture_run(args.listen, args.run_timeout, drive)
            runs.append(run)
            print(
                f"run {index}: {len(run.connections)} HTTP/2 connections in "
                f"{run.now():.1f} s",
                file=sys.stderr,
            )
    finally:
        if safari is not None:
            await safari.stop()
    text = fixture(args, launch, runs)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    path = args.output_dir / FIXTURE_NAME
    write_text_fixture(path, text)
    print(f"wrote {path}", file=sys.stderr)


def validate_options(args: argparse.Namespace) -> None:
    if not ipaddress.ip_address(args.listen).is_loopback:
        raise ValueError("the capture listener must be a loopback address")
    if not 1 <= args.repeat <= MAX_RUNS:
        raise ValueError(f"--repeat must be between 1 and {MAX_RUNS}")
    validate_duration(args.run_timeout, "run timeout", positive=True)
    if args.browser == "safari":
        if args.browser_path is not None:
            raise ValueError(
                f"Safari is driven by {SAFARI_DRIVER.as_posix()}; omit --browser-path"
            )
        if args.listen != SAFARI_LISTEN:
            raise ValueError(f"Safari requires --listen {SAFARI_LISTEN}")
    elif args.browser_path is None:
        raise ValueError(f"--browser-path is required for {args.browser}")
    for name in ("client", "client_version", "operating_system"):
        value = getattr(args, name)
        if value is not None:
            validate_metadata(name, value)


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--browser", choices=BROWSERS, required=True)
    parser.add_argument("--browser-path", type=Path)
    parser.add_argument("--headful", action="store_true")
    parser.add_argument("--client")
    parser.add_argument("--client-version", required=True)
    parser.add_argument("--operating-system", default=platform.platform())
    parser.add_argument("--listen", default="127.0.0.1")
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--run-timeout", type=float, default=30.0)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        validate_options(args)
    except ValueError as error:
        parser.error(str(error))
    for package, version in SUPPORTED.items():
        if metadata.version(package) != version:
            parser.error(f"{package} {version} is required")
    asyncio.run(capture(args))


if __name__ == "__main__":
    main()
