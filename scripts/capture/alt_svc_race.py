"""Capture Chromium Alt-Svc racing decisions against loopback H2 and H3 origins.

One run serves `HOSTNAME` over TLS/TCP (ALPN `h2`) and QUIC/UDP on the same
port number, loads a scripted page in a fresh browser profile with a Chrome
NetLog, and records server-side connection and request times. The page learns
`Alt-Svc: h3=":<port>"` from `/learn` and then issues scripted requests; the
server can retire every connection so the next request needs a new one.

The QUIC listener's behavior is the scenario's variable: it serves H3, drops
every datagram, presents a certificate the browser does not accept, or offers
no common ALPN. A scenario can also list QUIC-only alternatives on ports of
their own ahead of the origin's port in `Alt-Svc`, to see which one the
browser uses. With `--observe-images`, fixtures also retain ordered fields and
initial HEADERS priority for the page's HTTP/2 image request. NetLogs stay
wherever `--netlog-dir` points.
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import math
import platform
import random
import socket
import ssl
import statistics
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import h2.events
import h2.exceptions
from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.buffer import Buffer
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import SMALLEST_MAX_DATAGRAM_SIZE, QuicConfiguration
from aioquic.quic.events import (
    ConnectionTerminated,
    HandshakeCompleted,
    QuicEvent,
)
from aioquic.quic.packet import QuicPacketType, pull_quic_header
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.errors import ErrorCodes

from .browser_failures import CleanupFailures
from .browser_launch import BrowserDriver, LaunchPlan
from .browser_remote import (
    RemoteConnection,
    RemoteSocket,
    chromium_endpoint,
    request_browser_close,
    wait_for_endpoint,
)
from .chrome_netlog import NetLog, RaceObservation, broken_until_seconds, observe_races
from .fixture_file import write_text_fixture
from .http2_analysis import Priority
from .http2_session import (
    MAX_HEADER_FIELDS,
    MAX_REQUEST_HEAD,
    Certificate,
    generate_certificate,
    server_context,
)
from .reserved_ports import open_past_reserved_ports

FORMAT = "phantom-alt-svc-race-v1"
HOSTNAME = "server.phantom.test"
WRONG_HOSTNAME = "wrong.phantom.test"
UNSUPPORTED_ALPN = "phantom-unsupported"
DECOY_FORCE_QUIC_PORT = 9
ALT_SVC_MAX_AGE = 86400
READ_SIZE = 64 * 1024
MAX_RUN_CONNECTIONS = 32
MAX_RUN_UDP_PEERS = 32
MAX_RUN_REQUESTS = 512
MAX_PAGE_RESULTS = 512
MAX_REQUEST_TARGET = 64 * 1024
MAX_PORT_ATTEMPTS = 64
RACE_WINDOW_MS = 1000
EXIT_WAIT_SECONDS = 60.0
CLEANUP_WAIT_SECONDS = 5.0
CANDIDATE_PORTS = (20000, 40000)
QUIC_MODES = ("serve", "blackhole", "bad-certificate", "bad-alpn")
# A 1x1 transparent GIF: `/hold` keeps the page's load event pending.
HOLD_BODY = bytes.fromhex(
    "47494638396101000100800000000000ffffff21f90401000000002c00000000"
    "010001000002024401003b"
)


@dataclass(frozen=True)
class Scenario:
    name: str
    question: str
    quic: str
    # Page steps in order: `learn`, `learn-retire`, `retire`, `fetch:<name>`,
    # or `wait:<milliseconds>`.
    steps: tuple[str, ...]
    # QUIC modes of alternatives on ports of their own, which `Alt-Svc` lists
    # in this order before the origin's own port.
    earlier_alternatives: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for mode in (self.quic, *self.earlier_alternatives):
            if mode not in QUIC_MODES:
                raise ValueError(f"unsupported QUIC mode: {mode}")
        for step in self.steps:
            kind, _, argument = step.partition(":")
            if kind in {"learn", "learn-retire", "retire"} and not argument:
                continue
            if kind == "fetch" and argument.isalnum():
                continue
            if kind == "wait" and argument.isdigit():
                continue
            raise ValueError(f"unsupported page step: {step}")

    @property
    def page_milliseconds(self) -> int:
        return sum(
            int(step.partition(":")[2]) for step in self.steps if step[:5] == "wait:"
        )


SCENARIOS = {
    scenario.name: scenario
    for scenario in (
        Scenario(
            "race-after-learning",
            "First new connection after learning h3 on a fresh profile",
            "serve",
            ("learn-retire", "wait:300", "fetch:r1", "wait:500", "fetch:r2"),
        ),
        Scenario(
            "race-after-quic-worked",
            "New connection after QUIC already worked and its sessions closed",
            "serve",
            (
                "learn-retire",
                "wait:300",
                "fetch:r1",
                "wait:500",
                "retire",
                "wait:500",
                "fetch:r2",
            ),
        ),
        Scenario(
            "udp-blackhole",
            "When TCP starts and whether a blackholed alternative is marked broken",
            "blackhole",
            (
                "learn-retire",
                "wait:300",
                "fetch:r1",
                "wait:15000",
                "retire",
                "wait:300",
                "fetch:r2",
            ),
        ),
        Scenario(
            "quic-bad-certificate",
            "Whether a QUIC certificate failure marks the alternative broken",
            "bad-certificate",
            (
                "learn-retire",
                "wait:300",
                "fetch:r1",
                "wait:2000",
                "retire",
                "wait:300",
                "fetch:r2",
            ),
        ),
        Scenario(
            "quic-bad-alpn",
            "Whether a QUIC ALPN failure marks the alternative broken",
            "bad-alpn",
            (
                "learn-retire",
                "wait:300",
                "fetch:r1",
                "wait:2000",
                "retire",
                "wait:300",
                "fetch:r2",
            ),
        ),
        Scenario(
            "broken-backoff",
            "Brokenness lifetime, expiry, and the lifetime after a second failure",
            "blackhole",
            (
                "learn-retire",
                "wait:300",
                "fetch:r1",
                # r2 runs about 290 s after the first mark and r3 about 305 s
                # after it; the blackholed QUIC job fails after 4 s.
                "wait:293700",
                "retire",
                "wait:300",
                "fetch:r2",
                "wait:15000",
                "retire",
                "wait:300",
                "fetch:r3",
                "wait:6000",
            ),
        ),
        Scenario(
            "existing-h2-session",
            "Same-page requests while an H2 session exists when h3 is learned",
            "serve",
            ("learn", "wait:300", "fetch:r1", "wait:500", "fetch:r2", "fetch:r3"),
        ),
        Scenario(
            "two-alternatives",
            "Which of two serving h3 alternatives a new connection uses",
            "serve",
            ("learn-retire", "wait:300", "fetch:r1", "wait:500", "fetch:r2"),
            ("serve",),
        ),
        Scenario(
            "first-alternative-blackholed",
            "Whether a failed first alternative leads to the second one",
            "serve",
            (
                "learn-retire",
                "wait:300",
                "fetch:r1",
                "wait:15000",
                "retire",
                "wait:300",
                "fetch:r2",
            ),
            ("blackhole",),
        ),
    )
}


def render_page(scenario: Scenario) -> bytes:
    """Return the scripted page; results report to `/done` as JSON."""
    steps = json.dumps(list(scenario.steps))
    script = (
        "const steps = " + steps + ";\n"
        "const results = [];\n"
        "(async () => {\n"
        "  for (const step of steps) {\n"
        "    const [kind, argument] = step.split(':');\n"
        "    if (kind === 'wait') {\n"
        "      await new Promise((resolve) => setTimeout(resolve, Number(argument)));\n"
        "      continue;\n"
        "    }\n"
        "    const path = kind === 'fetch' ? '/r/' + argument : '/' + kind;\n"
        "    const url = new URL(path, location.href).href;\n"
        "    const started = performance.now();\n"
        "    let status = 0;\n"
        "    try {\n"
        "      const response = await fetch(url, {cache: 'no-store'});\n"
        "      status = response.status;\n"
        "      await response.text();\n"
        "    } catch (error) {\n"
        "      status = -1;\n"
        "    }\n"
        "    const entries = performance.getEntriesByName(url);\n"
        "    const entry = entries[entries.length - 1];\n"
        "    results.push({step, status,\n"
        "      protocol: entry ? entry.nextHopProtocol : '',\n"
        "      elapsed_ms: Math.round(performance.now() - started)});\n"
        "  }\n"
        "  await fetch('/done?results=' + encodeURIComponent(JSON.stringify(results)),\n"
        "    {cache: 'no-store'});\n"
        "})();\n"
    )
    return (
        "<!doctype html><meta charset=utf-8><title>alt-svc race</title>"
        '<img src="/hold" alt="">'
        f"<script>{script}</script>"
    ).encode()


# -- Server-side records ----------------------------------------------------


@dataclass(frozen=True)
class H2ImageRequest:
    connection: int
    stream_id: int
    headers: tuple[tuple[bytes, bytes], ...]
    # Only the priority carried by this request's HEADERS frame, not later updates.
    headers_priority: Priority | None


@dataclass
class RequestRecord:
    received_ms: float
    transport: str
    connection: int
    path: str


@dataclass
class TcpRecord:
    index: int
    accepted_ms: float
    tls_ms: float | None = None
    alpn: str | None = None
    requests: int = 0
    retired_ms: float | None = None
    closed_ms: float | None = None
    failure: str | None = None


@dataclass
class UdpPeerRecord:
    index: int
    first_datagram_ms: float
    datagrams: int = 0
    handshake_ms: float | None = None
    requests: int = 0
    closed_ms: float | None = None
    close_reason: str | None = None
    # `origin` for the origin's own port, `earlier-<n>` for an alternative
    # `Alt-Svc` lists before it.
    listener: str = "origin"


@dataclass
class RunRecord:
    """Everything one browser run did, in milliseconds since the run began."""

    started_wall: float
    started_counter: float
    tcp: list[TcpRecord] = field(default_factory=list)
    udp: dict[tuple[str, tuple[str, int]], UdpPeerRecord] = field(default_factory=dict)
    requests: list[RequestRecord] = field(default_factory=list)
    images: list[H2ImageRequest] | None = None
    page_results: list[dict[str, object]] | None = None
    done: asyncio.Event = field(default_factory=asyncio.Event)
    remote_disconnect: BaseException | None = None

    def now(self) -> float:
        return round((time.perf_counter() - self.started_counter) * 1000, 3)

    def wall_ms(self, relative_ms: float) -> float:
        return self.started_wall * 1000 + relative_ms

    def udp_peer(
        self, address: tuple[str, int], listener: str = "origin"
    ) -> UdpPeerRecord:
        key = (listener, address)
        peer = self.udp.get(key)
        if peer is None:
            peer = UdpPeerRecord(
                index=len(self.udp), first_datagram_ms=self.now(), listener=listener
            )
            self.udp[key] = peer
        return peer


def new_run() -> RunRecord:
    return RunRecord(started_wall=time.time(), started_counter=time.perf_counter())


# -- Shared request routing ---------------------------------------------------


@dataclass(frozen=True)
class Response:
    status: int
    content_type: bytes | None = None
    body: bytes = b""
    alt_svc: bool = False


class Origin:
    """Routes requests for one scenario and owns connection retirement."""

    def __init__(
        self,
        scenario: Scenario,
        port: int,
        earlier_ports: Sequence[int] = (),
        *,
        observe_images: bool = False,
    ) -> None:
        self.scenario = scenario
        self.port = port
        self.observe_images = observe_images
        self.earlier_ports = tuple(earlier_ports)
        self.page = render_page(scenario)
        self.run: RunRecord | None = None
        self.retirers: list[Callable[[], None]] = []
        self.holds: list[Callable[[Response], None]] = []
        self.finished = asyncio.Event()
        self.connections = 0
        self.failure: BaseException | None = None

    @property
    def alt_svc_value(self) -> bytes:
        return alt_svc_value((*self.earlier_ports, self.port)).encode()

    def begin(self, run: RunRecord) -> None:
        self.run = run
        run.images = [] if self.observe_images else None
        self.retirers.clear()
        self.holds.clear()
        self.finished.clear()
        self.connections = 0
        self.failure = None

    def fail(self, error: BaseException) -> None:
        if self.failure is None:
            self.failure = error

        self.finished.set()

    def connection_available(self) -> bool:
        if self.failure is not None:
            return False

        if self.connections >= MAX_RUN_CONNECTIONS:
            self.fail(ValueError("race capture exceeds the per-run connection limit"))
            return False

        return True

    def admit_connection(self) -> bool:
        if not self.connection_available():
            return False

        self.connections += 1
        return True

    def request(
        self,
        transport: str,
        connection: int,
        target: str,
        respond: Callable[[Response], None],
        retire_own: Callable[[], None],
    ) -> None:
        run = self.run
        if run is None:
            respond(Response(503))
            return

        if self.failure is not None:
            return

        if len(run.requests) >= MAX_RUN_REQUESTS:
            self.fail(ValueError("race capture exceeds the per-run request limit"))
            return

        # Both transports decode the wire target as Latin-1, one byte per character.
        if len(target) > MAX_REQUEST_TARGET:
            self.fail(ValueError("race request target exceeds the 64 KiB limit"))
            return

        try:
            parts = urlsplit(target)
        except ValueError as error:
            self.fail(error)
            return

        run.requests.append(RequestRecord(run.now(), transport, connection, parts.path))
        if parts.path == "/start":
            respond(Response(200, b"text/html; charset=utf-8", self.page))
        elif parts.path == "/hold":
            if run.done.is_set():
                respond(hold_response())
            else:
                self.holds.append(respond)
        elif parts.path in {"/learn", "/learn-retire"}:
            respond(Response(200, b"text/plain", b"learn", alt_svc=True))
            if parts.path == "/learn-retire":
                retire_own()
        elif parts.path == "/retire":
            respond(Response(200, b"text/plain", b"retire", alt_svc=True))
            for retire in list(self.retirers):
                retire()
        elif parts.path.startswith("/r/"):
            respond(Response(200, b"text/plain", b"ok", alt_svc=True))
        elif parts.path == "/done":
            # The target bound also bounds query parsing and the decoded JSON input.
            try:
                results = parse_qs(parts.query).get("results", ["[]"])[0]
                page_results = json.loads(results)
            except (ValueError, RecursionError) as error:
                self.fail(error)
                return

            if not isinstance(page_results, list):
                self.fail(ValueError("race page results must be an array"))
                return

            if len(page_results) > MAX_PAGE_RESULTS:
                self.fail(
                    ValueError("race page results exceed the per-run result limit")
                )
                return

            if any(not isinstance(result, dict) for result in page_results):
                self.fail(ValueError("race page results must contain objects"))
                return

            run.page_results = page_results
            respond(Response(204))
            run.done.set()
            for hold in self.holds:
                hold(hold_response())
            self.holds.clear()
            self.finished.set()
        else:
            respond(Response(404))

    def response_headers(self, response: Response) -> list[tuple[bytes, bytes]]:
        headers = [(b":status", str(response.status).encode())]
        if response.content_type is not None:
            headers.append((b"content-type", response.content_type))
        headers.append((b"content-length", str(len(response.body)).encode()))
        headers.append((b"cache-control", b"no-store"))
        if response.alt_svc:
            headers.append((b"alt-svc", self.alt_svc_value))
        return headers


def alt_svc_value(ports: Sequence[int | str]) -> str:
    """One `h3` entry per port, in the order given."""
    return ", ".join(f'h3=":{port}"; ma={ALT_SVC_MAX_AGE}' for port in ports)


def hold_response() -> Response:
    return Response(200, b"image/gif", HOLD_BODY)


# -- TLS/TCP origin -----------------------------------------------------------


class TlsStream:
    """Server-side TLS over memory BIOs on an accepted TCP stream."""

    def __init__(
        self,
        context: ssl.SSLContext,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        self.reader = reader
        self.writer = writer
        self.incoming = ssl.MemoryBIO()
        self.outgoing = ssl.MemoryBIO()
        self.tls = context.wrap_bio(self.incoming, self.outgoing, server_side=True)
        # Only the native handshake call or its partial-peer EOF establishes this cause.
        self.peer_handshake_failure: ConnectionError | ssl.SSLError | None = None

    async def handshake(self) -> str | None:
        while True:
            try:
                self.tls.do_handshake()
            except ssl.SSLWantReadError:
                pass
            except ssl.SSLError as error:
                self.peer_handshake_failure = error
                raise
            else:
                self.flush()
                return self.tls.selected_alpn_protocol()

            self.flush()
            data = await self.read_raw()
            if not data:
                error = ConnectionError("client closed during the TLS handshake")
                self.peer_handshake_failure = error
                raise error

            self.incoming.write(data)

    async def read_raw(self) -> bytes:
        try:
            return await self.reader.read(READ_SIZE)
        except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
            return b""

    async def read(self) -> bytes:
        while True:
            try:
                data = self.tls.read(READ_SIZE)
            except ssl.SSLWantReadError:
                self.flush()
                raw = await self.read_raw()
                if not raw:
                    return b""
                self.incoming.write(raw)
                continue
            except ssl.SSLZeroReturnError:
                data = b""
            self.flush()
            return data

    def write(self, data: bytes) -> None:
        if data:
            self.tls.write(data)
            self.flush()

    def flush(self) -> None:
        pending = self.outgoing.read()
        if pending and not self.writer.transport.is_closing():
            self.writer.write(pending)


class Http2Origin:
    """TLS listener that serves `Origin` over H2 and records each connection."""

    def __init__(self, origin: Origin, certificate: Certificate) -> None:
        self.origin = origin
        self.context = server_context(certificate)
        self.server: asyncio.base_events.Server | None = None
        self.writers: set[asyncio.StreamWriter] = set()
        self.handlers: dict[asyncio.Task[None], asyncio.StreamWriter] = {}
        self.writer_closures: dict[asyncio.StreamWriter, asyncio.Task[None] | None] = {}
        self.server_closure: asyncio.Task[None] | None = None
        self.accept_failures: list[BaseException] = []
        self.response_failures: list[Exception] = []
        self.retirement_failures: list[Exception] = []
        self.closing = False
        self.admission_stopped = False
        self.rejection_abort_failed = False

    async def start(self, sock: socket.socket) -> None:
        self.server = await asyncio.start_server(
            self.accept, sock=sock, start_serving=False
        )
        await self.server.start_serving()

    def accept(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        if not self.origin.admit_connection():
            if not self.admission_stopped and self.server is not None:
                self.admission_stopped = True
                try:
                    self.server.close()
                except BaseException as error:
                    self.accept_failures.append(error)

            try:
                writer.transport.abort()
            except BaseException as error:
                if not self.rejection_abort_failed:
                    self.rejection_abort_failed = True
                    self.accept_failures.append(error)

                # An abort failure leaves the real accepted writer owned by cleanup.
                self.writers.add(writer)
                self.retain_writer(writer)

            return

        self.writers.add(writer)
        self.retain_writer(writer)

        if self.closing:
            # A queued accept after shutdown starts no new handler. Its abort
            # is synchronous; closure beyond the close budget stays owned.
            try:
                writer.transport.abort()
            except BaseException as error:
                self.accept_failures.append(error)
            return

        operation = self.handle(reader, writer)
        try:
            task = asyncio.create_task(operation)
        except BaseException as error:
            operation.close()
            self.accept_failures.append(error)
            try:
                writer.transport.abort()
            except BaseException as cleanup:
                self.accept_failures.append(cleanup)
            return

        self.handlers[task] = writer

    def retain_writer(self, writer: asyncio.StreamWriter) -> None:
        if self.writer_closures.get(writer) is not None:
            return

        self.writer_closures[writer] = None
        operation = writer.wait_closed()
        try:
            task = asyncio.create_task(operation)
        except BaseException as error:
            operation.close()
            self.accept_failures.append(error)
            return

        self.writer_closures[writer] = task

    def collect_closed(self, failures: list[BaseException]) -> None:
        failures.extend(self.response_failures)
        self.response_failures.clear()
        failures.extend(self.retirement_failures)
        self.retirement_failures.clear()

        for task in list(self.handlers):
            if not task.done():
                continue

            try:
                task.result()
            except BaseException as error:
                failures.append(error)
            del self.handlers[task]

        for writer, task in list(self.writer_closures.items()):
            if task is None or not task.done():
                continue

            try:
                task.result()
            except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError):
                pass
            except BaseException as error:
                failures.append(error)
            del self.writer_closures[writer]
            self.writers.discard(writer)

        if self.server_closure is not None and self.server_closure.done():
            try:
                self.server_closure.result()
            except BaseException as error:
                failures.append(error)
            self.server_closure = None

        failures.extend(self.accept_failures)
        self.accept_failures.clear()

    async def close(self) -> None:
        self.closing = True
        deadline = asyncio.get_running_loop().time() + CLEANUP_WAIT_SECONDS
        primary: BaseException | None = None
        failures: list[BaseException] = []

        def record_close_failure(error: BaseException) -> None:
            nonlocal primary
            if primary is None and not isinstance(error, Exception):
                primary = error
            else:
                failures.append(error)

        if self.server is not None:
            try:
                self.server.close()
            except BaseException as error:
                record_close_failure(error)

        writers = dict.fromkeys(
            (*self.writer_closures, *self.handlers.values(), *self.writers)
        )
        for writer in writers:
            try:
                writer.transport.abort()
            except BaseException as error:
                record_close_failure(error)
            self.retain_writer(writer)

        if self.server is not None and self.server_closure is None:
            operation = self.server.wait_closed()
            try:
                self.server_closure = asyncio.create_task(operation)
            except BaseException as error:
                operation.close()
                record_close_failure(error)

        while True:
            self.collect_closed(failures)
            pending = [
                *self.handlers,
                *(task for task in self.writer_closures.values() if task is not None),
            ]
            if self.server_closure is not None:
                pending.append(self.server_closure)

            if not pending:
                break

            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                failures.append(
                    asyncio.TimeoutError("accepted H2 cleanup exceeded its deadline")
                )
                for task in self.handlers:
                    if not task.done():
                        task.cancel()
                # No child cancellation is suppressed: a prior external
                # request cannot be distinguished reliably on Python 3.10.
                self.collect_closed(failures)
                break

            try:
                await asyncio.wait(
                    pending, timeout=remaining, return_when=asyncio.FIRST_COMPLETED
                )
            except BaseException as error:
                if primary is None:
                    primary = error
                else:
                    failures.append(error)

        if primary is None:
            interruption_index = next(
                (
                    index
                    for index, error in enumerate(failures)
                    if not isinstance(error, Exception)
                ),
                None,
            )
            if interruption_index is not None:
                primary = failures.pop(interruption_index)

        if failures:
            cleanup = (
                failures[0] if len(failures) == 1 else CaptureCleanupError(failures)
            )
            if primary is None:
                raise cleanup

            retain_capture_cleanup(primary, cleanup)

        if primary is not None:
            raise primary

    async def handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        run = self.origin.run
        if run is None:
            writer.transport.abort()
            return
        self.writers.add(writer)
        record = TcpRecord(index=len(run.tcp), accepted_ms=run.now())
        run.tcp.append(record)
        stream = TlsStream(self.context, reader, writer)
        try:
            record.alpn = await stream.handshake()
            record.tls_ms = run.now()
            if record.alpn != "h2":
                record.failure = f"alpn:{record.alpn}"
                return
            await self.serve_h2(stream, record, run)
        except (ConnectionError, ssl.SSLError) as error:
            record.failure = record.failure or type(error).__name__
            if error is not stream.peer_handshake_failure and not isinstance(
                error, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)
            ):
                raise
        except Exception as error:
            record.failure = record.failure or type(error).__name__
            raise
        finally:
            if record.closed_ms is None:
                record.closed_ms = run.now()
            self.writers.discard(writer)
            if not writer.transport.is_closing():
                writer.close()

    async def serve_h2(
        self, stream: TlsStream, record: TcpRecord, run: RunRecord
    ) -> None:
        connection = H2Connection(
            H2Configuration(
                client_side=False,
                header_encoding=None,
                normalize_inbound_headers=not self.origin.observe_images,
            )
        )
        connection.initiate_connection()
        stream.write(connection.data_to_send())
        highest_stream = 0

        def retire() -> None:
            if record.retired_ms is None and record.closed_ms is None:
                record.retired_ms = run.now()
                try:
                    stream.write(connection.data_to_send())
                    # Written beside the h2 state machine, which would otherwise
                    # refuse to answer the streams GOAWAY leaves open.
                    stream.write(goaway_frame(highest_stream))
                except (
                    ConnectionResetError,
                    ConnectionAbortedError,
                    BrokenPipeError,
                ) as error:
                    record.failure = record.failure or type(error).__name__
                except Exception as error:
                    # Retirement can run inside another connection's handler.
                    record.failure = record.failure or type(error).__name__
                    self.retirement_failures.append(error)

        self.origin.retirers.append(retire)
        try:
            while True:
                data = await stream.read()
                if not data:
                    return
                try:
                    events = connection.receive_data(data)
                except h2.exceptions.ProtocolError as error:
                    record.failure = f"h2:{type(error).__name__}"
                    return
                for event in events:
                    if isinstance(event, h2.events.RequestReceived):
                        highest_stream = max(highest_stream, event.stream_id)
                        record.requests += 1
                        self.request(connection, stream, record, event, retire)
                        if self.origin.failure is not None:
                            return
                    elif isinstance(event, h2.events.DataReceived):
                        connection.acknowledge_received_data(
                            event.flow_controlled_length, event.stream_id
                        )
                stream.write(connection.data_to_send())
                if any(isinstance(e, h2.events.ConnectionTerminated) for e in events):
                    return
        finally:
            if retire in self.origin.retirers:
                self.origin.retirers.remove(retire)

    def request(
        self,
        connection: H2Connection,
        stream: TlsStream,
        record: TcpRecord,
        event: h2.events.RequestReceived,
        retire: Callable[[], None],
    ) -> None:
        fields = dict(event.headers or [])
        target = fields.get(b":path", b"/").decode("latin-1")
        stream_id = event.stream_id
        run = self.origin.run
        images = None if run is None else run.images
        image = None
        if images is not None and target == "/hold":
            try:
                image = observe_image_request(record.index, event, self.origin.port)
            except ValueError as error:
                self.origin.fail(error)
                return

        def respond(response: Response) -> None:
            try:
                connection.send_headers(
                    stream_id,
                    self.origin.response_headers(response),
                    end_stream=not response.body,
                )
                if response.body:
                    connection.send_data(stream_id, response.body, end_stream=True)
                stream.write(connection.data_to_send())
            except h2.exceptions.StreamClosedError:
                return
            except Exception as error:
                # A held response can run inside another connection's handler.
                record.failure = record.failure or type(error).__name__
                self.response_failures.append(error)

        self.origin.request("h2", record.index, target, respond, retire)
        if images is not None and image is not None and self.origin.failure is None:
            images.append(image)


def observe_image_request(
    connection: int, event: h2.events.RequestReceived, port: int
) -> H2ImageRequest:
    headers = tuple(event.headers)
    if (
        len(headers) > MAX_HEADER_FIELDS
        or sum(len(name) + len(value) for name, value in headers) > MAX_REQUEST_HEAD
    ):
        raise ValueError("image request headers exceed the capture limit")

    required = {
        b":method": b"GET",
        b":scheme": b"https",
        b":authority": f"{HOSTNAME}:{port}".encode(),
        b":path": b"/hold",
    }
    for name, value in required.items():
        if [
            field_value for field_name, field_value in headers if field_name == name
        ] != [value]:
            raise ValueError(f"image request has an unexpected {name.decode()} field")

    authority = required[b":authority"]
    origin = b"https://" + authority
    replacements = {
        b":authority": (authority, f"{HOSTNAME}:<port>".encode()),
        b"host": (authority, f"{HOSTNAME}:<port>".encode()),
        b"referer": (origin + b"/start", f"https://{HOSTNAME}:<port>/start".encode()),
        b"origin": (origin, f"https://{HOSTNAME}:<port>".encode()),
    }
    retained = []
    for name, value in headers:
        lowered = name.lower()
        if lowered in {b"cookie", b"authorization", b"proxy-authorization"}:
            raise ValueError("refusing to retain an image credential field")

        if lowered in replacements:
            expected, replacement = replacements[lowered]
            if value != expected:
                raise ValueError(
                    f"image request has an unexpected {lowered.decode()} field"
                )
            value = replacement
        retained.append((name, value))

    priority = event.priority_updated
    observed_priority = (
        None
        if priority is None
        else Priority(priority.exclusive, priority.depends_on, priority.weight)
    )
    return H2ImageRequest(
        connection, event.stream_id, tuple(retained), observed_priority
    )


def goaway_frame(last_stream_id: int) -> bytes:
    """Return GOAWAY(NO_ERROR) naming `last_stream_id` (RFC 9113 section 6.8)."""
    payload = (last_stream_id & 0x7FFFFFFF).to_bytes(4, "big") + (
        ErrorCodes.NO_ERROR
    ).to_bytes(4, "big")
    return len(payload).to_bytes(3, "big") + bytes([0x7, 0]) + bytes(4) + payload


# -- QUIC/UDP alternative -----------------------------------------------------


class Http3Protocol(QuicConnectionProtocol):
    """One aioquic connection that serves `Origin` over H3."""

    def __init__(self, *args, origin: Origin, peers: UdpRecorder, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.origin = origin
        self.peers = peers
        self.http: H3Connection | None = None
        self.peer: UdpPeerRecord | None = None
        self.retirements: set[asyncio.TimerHandle] = set()
        self.closing = False
        self.close_failure: BaseException | None = None
        peers.protocols.add(self)

    def quic_event_received(self, event: QuicEvent) -> None:
        try:
            self.handle_quic_event(event)
        except BaseException as error:
            self.peers.retain_failure(error)

    def handle_quic_event(self, event: QuicEvent) -> None:
        run = self.origin.run
        if run is None:
            return

        if self.peer is None:
            self.peer = self.peers.peer_for(self._quic)

        if isinstance(event, HandshakeCompleted):
            if self.peer is not None:
                self.peer.handshake_ms = run.now()
            if self.origin.failure is None:
                self.http = H3Connection(self._quic)
                self.origin.retirers.append(self.retire)

        if isinstance(event, ConnectionTerminated):
            if self.peer is not None and self.peer.closed_ms is None:
                self.peer.closed_ms = run.now()
                self.peer.close_reason = f"0x{event.error_code:x}"
            if self.retire in self.origin.retirers:
                self.origin.retirers.remove(self.retire)

        if self.origin.failure is not None:
            self.close()
            return

        if self.http is None:
            return

        for http_event in self.http.handle_event(event):
            if isinstance(http_event, HeadersReceived):
                self.request(http_event)
                if self.origin.failure is not None:
                    self.close()
                    return

    def request(self, event: HeadersReceived) -> None:
        fields = dict(event.headers)
        target = fields.get(b":path", b"/").decode("latin-1")
        stream_id = event.stream_id
        http = self.http
        if http is None:
            return

        if self.peer is not None:
            self.peer.requests += 1

        def respond(response: Response) -> None:
            if self.closing or self.peers.fatal_failure is not None:
                return

            try:
                http.send_headers(
                    stream_id,
                    self.origin.response_headers(response),
                    end_stream=not response.body,
                )
                if response.body:
                    http.send_data(stream_id, response.body, end_stream=True)
                self.transmit()
            except BaseException as error:
                # A held H3 response can run inside an unrelated H2 handler.
                self.peers.retain_failure(error)

        index = self.peer.index if self.peer is not None else -1
        listener = self.peers.listener
        transport = "h3" if listener == "origin" else f"h3-{listener}"
        self.origin.request(transport, index, target, respond, self.retire)

    def retire(self) -> None:
        if self.closing or self.peers.fatal_failure is not None:
            return

        # The retiring response is flushed before CONNECTION_CLOSE(NO_ERROR).
        def close_retired() -> None:
            self.retirements.discard(handle)
            self.close()

        try:
            handle = asyncio.get_running_loop().call_later(0.05, close_retired)
            self.retirements.add(handle)
        except BaseException as error:
            self.peers.retain_failure(error)

    def datagram_received(self, data, addr) -> None:
        if self.close_failure is not None:
            return

        try:
            super().datagram_received(data, addr)
        except BaseException as error:
            if self.closing:
                self.close_failure = error
                self.origin.finished.set()
            else:
                self.peers.retain_failure(error)

    def _handle_timer(self) -> None:
        if self.close_failure is not None:
            return

        try:
            super()._handle_timer()
        except BaseException as error:
            if self.closing:
                self.close_failure = error
                self.origin.finished.set()
            else:
                self.peers.retain_failure(error)

    def transmit(self) -> None:
        if self.close_failure is not None:
            return

        try:
            super().transmit()
        except BaseException as error:
            if self.closing:
                self.close_failure = error
                self.origin.finished.set()
            else:
                self.peers.retain_failure(error)

    def close(self, *args, **kwargs) -> None:
        if self.closing:
            return

        self.closing = True
        failures = []
        for handle in list(self.retirements):
            try:
                handle.cancel()
            except BaseException as error:
                failures.append(error)
            else:
                self.retirements.discard(handle)

        try:
            super().close(*args, **kwargs)
        except BaseException as error:
            self.close_failure = error
            self.origin.finished.set()

        if failures:
            if self.close_failure is not None:
                failures.insert(0, self.close_failure)

            self.close_failure = CaptureCleanupError(failures)
            self.origin.finished.set()

    def stop_callbacks(self) -> None:
        failures = []
        for handle in list(self.retirements):
            try:
                handle.cancel()
            except BaseException as error:
                failures.append(error)
            else:
                self.retirements.discard(handle)

        for name in ("_timer", "_transmit_task"):
            handle = getattr(self, name)
            if handle is None:
                continue

            try:
                handle.cancel()
            except BaseException as error:
                failures.append(error)
            else:
                setattr(self, name, None)

        if self._timer is None:
            self._timer_at = None

        if failures:
            raise CaptureCleanupError(failures)


class UdpRecorder:
    """Records datagram arrival and counts per client address on one listener."""

    def __init__(self, origin: Origin, listener: str = "origin") -> None:
        self.origin = origin
        self.listener = listener
        self.addresses: dict[bytes, tuple[str, int]] = {}
        self.protocols: set[Http3Protocol] = set()
        self.failures: list[BaseException] = []
        self.fatal_failure: BaseException | None = None

    def retain_failure(self, error: BaseException) -> None:
        if self.fatal_failure is not None:
            return

        self.fatal_failure = error
        if self.origin.failure is None:
            self.origin.fail(error)
        elif error is not self.origin.failure:
            self.failures.append(error)

        # Closing QUIC retains its finite termination timer, but stops packet parsing.
        for protocol in self.protocols:
            protocol.close()

    def datagram(self, address: tuple[str, int]) -> bool:
        run = self.origin.run
        if run is None:
            return False

        address = address[:2]
        key = (self.listener, address)
        if key not in run.udp:
            if self.origin.failure is not None:
                return False

            if len(run.udp) >= MAX_RUN_UDP_PEERS:
                self.origin.fail(ValueError("race capture exceeds the UDP peer limit"))
                return False

        run.udp_peer(address, self.listener).datagrams += 1
        return True

    def peer_for(self, quic) -> UdpPeerRecord | None:
        run = self.origin.run
        address = getattr(quic, "_network_paths", None)
        if run is None or not address:
            return None
        return run.udp.get((self.listener, tuple(address[0].addr[:2])))


class BlackholeProtocol(asyncio.DatagramProtocol):
    def __init__(self, recorder: UdpRecorder, owner: UdpAlternative) -> None:
        self.recorder = recorder
        self.owner = owner

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.owner.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:
        self.recorder.datagram(addr)


def quic_configuration(mode: str, certificate: Certificate) -> QuicConfiguration:
    alpn = [UNSUPPORTED_ALPN] if mode == "bad-alpn" else H3_ALPN
    # Keep every datagram within 1200 bytes: no path MTU discovery.
    configuration = QuicConfiguration(
        is_client=False,
        alpn_protocols=alpn,
        max_datagram_size=SMALLEST_MAX_DATAGRAM_SIZE,
    )
    chosen = (
        generate_certificate(WRONG_HOSTNAME)
        if mode == "bad-certificate"
        else certificate
    )
    load_certificate(configuration, chosen)
    return configuration


def load_certificate(
    configuration: QuicConfiguration, certificate: Certificate
) -> None:
    import tempfile

    with tempfile.TemporaryDirectory(prefix="phantom-capture-cert-") as directory:
        certificate_path = Path(directory) / "certificate.pem"
        key_path = Path(directory) / "key.pem"
        certificate_path.write_bytes(certificate.certificate_pem)
        key_path.write_bytes(certificate.private_key_pem)
        configuration.load_cert_chain(certificate_path, key_path)


class UdpAlternative:
    def __init__(
        self,
        origin: Origin,
        certificate: Certificate,
        mode: str,
        listener: str = "origin",
    ) -> None:
        self.origin = origin
        self.certificate = certificate
        self.mode = mode
        self.recorder = UdpRecorder(origin, listener)
        self.transport: asyncio.DatagramTransport | None = None
        self.server = None

    async def start(self, sock: socket.socket) -> None:
        loop = asyncio.get_running_loop()
        if self.mode == "blackhole":
            self.transport, _ = await loop.create_datagram_endpoint(
                lambda: BlackholeProtocol(self.recorder, self), sock=sock
            )
            return
        host, port = sock.getsockname()[:2]
        # aioquic binds its own socket; release the reservation immediately
        # before it rebinds the same loopback port.
        sock.close()
        recorder = self.recorder
        origin = self.origin

        def create_protocol(*values, **kwargs):
            if not origin.admit_connection():
                raise origin.failure

            return Http3Protocol(*values, origin=origin, peers=recorder, **kwargs)

        self.server = await serve(
            host,
            port,
            configuration=quic_configuration(self.mode, self.certificate),
            create_protocol=create_protocol,
        )
        received = self.server.datagram_received

        def tap(data: bytes, addr) -> None:
            try:
                if not self.accepts_datagram(data) or not recorder.datagram(addr):
                    return

                received(data, addr)
            except BaseException as error:
                recorder.retain_failure(error)

        self.server.datagram_received = tap

    def accepts_datagram(self, data: bytes) -> bool:
        if self.recorder.fatal_failure is not None:
            return False

        try:
            header = pull_quic_header(
                Buffer(data=data),
                host_cid_length=self.server._configuration.connection_id_length,
            )
        except ValueError:
            return True

        # Gate only a candidate new connection, before aioquic allocates it.
        # Existing CIDs still route when all lifetime admission slots are used.
        if (
            header.destination_cid not in self.server._protocols
            and len(data) >= SMALLEST_MAX_DATAGRAM_SIZE
            and header.packet_type == QuicPacketType.INITIAL
            and header.version in self.server._configuration.supported_versions
        ):
            return self.origin.connection_available()

        return True

    def close(self) -> None:
        failures = []
        if self.transport is not None:
            try:
                self.transport.close()
            except BaseException as error:
                failures.append(error)

        if self.server is not None:
            try:
                self.server.close()
            except BaseException as error:
                failures.append(error)
            finally:
                for protocol in list(self.recorder.protocols):
                    if protocol.close_failure is not None:
                        failures.append(protocol.close_failure)
                        protocol.close_failure = None

                    try:
                        protocol.stop_callbacks()
                    except BaseException as error:
                        failures.append(error)
                    else:
                        self.recorder.protocols.discard(protocol)

        if failures:
            if len(failures) == 1:
                raise failures[0]

            raise CaptureCleanupError(failures)


def reserve_ports(
    host: str, candidates: Sequence[int] | None = None
) -> tuple[socket.socket, socket.socket]:
    """Bind UDP first, then TCP on the same port number.

    Windows reserves UDP and TCP port ranges independently, and an ephemeral
    UDP choice often collides with a TCP exclusion, so candidates come from a
    fixed range outside the dynamic ports.
    """
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    ports = (
        candidates
        if candidates is not None
        else random.sample(range(*CANDIDATE_PORTS), MAX_PORT_ATTEMPTS)
    )
    for port in ports:
        udp = socket.socket(family, socket.SOCK_DGRAM)
        tcp = None
        primary = None
        retry = False
        try:
            tcp = socket.socket(family, socket.SOCK_STREAM)
            try:
                udp.bind((host, port))
                tcp.bind((host, port))
            except OSError as error:
                primary = error
                retry = True
            else:
                tcp.listen(64)
                tcp.setblocking(False)
                udp.setblocking(False)
                return udp, tcp
        except BaseException as error:
            primary = error

        failures = []
        for sock in (udp, tcp):
            if sock is None:
                continue

            try:
                sock.close()
            except BaseException as error:
                failures.append(error)

        if failures:
            cleanup = (
                failures[0] if len(failures) == 1 else CaptureCleanupError(failures)
            )
            retain_capture_cleanup(primary, cleanup)
            raise primary

        if not retry:
            raise primary

    raise OSError("no loopback port is free for both UDP and TCP")


async def bind_udp(host: str) -> socket.socket:
    """A loopback UDP socket on a port the system picks, past reserved blocks."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET

    async def open_at(address: str, port: int) -> socket.socket:
        sock = socket.socket(family, socket.SOCK_DGRAM)
        try:
            sock.bind((address, port))
            sock.setblocking(False)
            return sock
        except BaseException as error:
            primary = error

        try:
            sock.close()
        except BaseException as cleanup:
            retain_capture_cleanup(primary, cleanup)

        raise primary

    return await open_past_reserved_ports(open_at, host, 0)


# -- Run orchestration ----------------------------------------------------------


def chromium_extra_arguments(
    listen_host: str, spki: str, netlog: Path | str
) -> tuple[str, ...]:
    return (
        "--enable-quic",
        # Every other name fails to resolve, so browser background traffic
        # never leaves the machine and never teaches QUIC state.
        f"--host-resolver-rules=MAP {HOSTNAME} {listen_host}, MAP * ~NOTFOUND",
        f"--ignore-certificate-errors-spki-list={spki}",
        # QUIC rejects certificates from unknown roots unless the host is
        # named here (proof_verifier_chromium.cc). The decoy port is never
        # requested, so the capture's own origin is not forced onto QUIC.
        f"--origin-to-force-quic-on={HOSTNAME}:{DECOY_FORCE_QUIC_PORT}",
        f"--log-net-log={netlog}",
        "--net-log-capture-mode=Everything",
        "--dump-dom",
    )


@dataclass(frozen=True)
class RunResult:
    run: RunRecord
    port: int
    netlog: Path
    launch_arguments: str
    exited_gracefully: bool


class CaptureCleanupError(Exception):
    """Ordered failures from independent race-capture cleanup operations."""

    def __init__(self, failures: Sequence[BaseException]) -> None:
        self.failures = tuple(failures)
        super().__init__(
            f"race capture cleanup failed in {len(self.failures)} operations"
        )

        self.__cause__ = self.failures[0]


class RemoteCloseCleanupError(CleanupFailures):
    """Retain the remote owner when a headful close cannot retire it."""

    def __init__(
        self,
        primary: BaseException | None,
        cleanup: tuple[BaseException, ...],
        owner: RemoteConnection | RemoteSocket,
    ) -> None:
        self.owner = owner
        super().__init__(primary, cleanup, "headful browser close cleanup failed")


async def close_headful_browser(profile: Path, browser: str, run: RunRecord) -> None:
    """Close the owned browser over its fresh loopback remote endpoint."""
    endpoint = await wait_for_endpoint(chromium_endpoint, profile)
    socket = await RemoteSocket.connect(endpoint)
    connection = None
    primary = None
    cleanup = []

    async def ignore(_: dict) -> None:
        return None

    try:
        connection = RemoteConnection(socket)
        connection.start(ignore)
        run.remote_disconnect = await request_browser_close(connection, browser)
    except BaseException as error:
        primary = error
    if connection is not None:
        try:
            await connection.close()
        except BaseException as error:
            cleanup.append(error)
    else:
        try:
            socket.close()
        except BaseException as error:
            cleanup.append(error)
        try:
            await asyncio.wait_for(socket.writer.wait_closed(), CLEANUP_WAIT_SECONDS)
        except BaseException as error:
            cleanup.append(error)
    cleanup = tuple(error for error in cleanup if error is not primary)
    if cleanup:
        failure = RemoteCloseCleanupError(primary, cleanup, connection or socket)
        failure.raise_interruption()
        if primary is None:
            raise failure from cleanup[0]
        retain_capture_cleanup(primary, failure)
    if primary is not None:
        raise primary


async def capture_run(
    scenario: Scenario,
    *,
    listen_host: str,
    browser: str,
    executable: Path | None,
    headless: bool,
    netlog: Path,
    timeout: float,
    observe_images: bool = False,
) -> RunResult:
    if not math.isfinite(timeout):
        raise ValueError("capture timeout must be finite")

    with capture_exception_handler():
        sockets: list[socket.socket] = []
        udp_owners: list[tuple[UdpAlternative, socket.socket]] = []
        tcp: Http2Origin | None = None
        tcp_socket: socket.socket | None = None
        primary: BaseException | None = None
        failures: list[BaseException] = []

        try:
            certificate = generate_certificate(HOSTNAME)
            udp_socket, tcp_socket = reserve_ports(listen_host)
            sockets.extend((udp_socket, tcp_socket))
            port = tcp_socket.getsockname()[1]
            earlier_sockets = []
            for _ in scenario.earlier_alternatives:
                sock = await bind_udp(listen_host)
                sockets.append(sock)
                earlier_sockets.append(sock)

            earlier_ports = [sock.getsockname()[1] for sock in earlier_sockets]
            origin = Origin(
                scenario, port, earlier_ports, observe_images=observe_images
            )
            tcp = Http2Origin(origin, certificate)
            udp = UdpAlternative(origin, certificate, scenario.quic)
            udp_owners.append((udp, udp_socket))
            earlier = []
            for number, mode in enumerate(scenario.earlier_alternatives):
                alternative = UdpAlternative(
                    origin, certificate, mode, f"earlier-{number}"
                )
                udp_owners.append((alternative, earlier_sockets[number]))
                earlier.append(alternative)

            run = new_run()
            origin.begin(run)
            await udp.start(udp_socket)
            for alternative, sock in zip(earlier, earlier_sockets, strict=True):
                await alternative.start(sock)
            await tcp.start(tcp_socket)

            url = f"https://{HOSTNAME}:{port}/start"
            extra = chromium_extra_arguments(
                listen_host, certificate.spki_sha256_base64, netlog
            )
            if not headless:
                extra += (
                    "--remote-debugging-address=127.0.0.1",
                    "--remote-debugging-port=0",
                )
            plan = LaunchPlan(browser, executable, headless, extra)
            recorded = plan.recorded_arguments(url).replace(
                certificate.spki_sha256_base64, "<certificate-spki>"
            )
            recorded = recorded.replace(str(netlog), "<netlog>")
            exited = False
            async with BrowserDriver(plan, url) as driver:
                await asyncio.wait_for(origin.finished.wait(), timeout=timeout)
                if origin.failure is not None or any(
                    owner.recorder.failures
                    or any(
                        protocol.close_failure is not None
                        for protocol in owner.recorder.protocols
                    )
                    for owner, _ in udp_owners
                ):
                    # Leave original failures with their owners until cleanup.
                    process = None
                else:
                    process = driver.browser.process if driver.browser else None

                if process is not None:
                    if not headless:
                        if driver.browser.profile is None:
                            raise RuntimeError("the browser has no remote profile")
                        await close_headful_browser(
                            driver.browser.profile, browser, run
                        )
                    # `--dump-dom` exits after the load event; a graceful exit
                    # writes the NetLog's closing polled data.
                    exited = await wait_for_exit(process, EXIT_WAIT_SECONDS)
                    if not headless and not exited:
                        raise TimeoutError(
                            "headful browser did not exit after remote close"
                        )
                await asyncio.sleep(0.5)
        except BaseException as error:
            primary = error

        transferred = set()
        for alternative, sock in udp_owners:
            if alternative.transport is not None:
                transferred.add(sock)

            try:
                alternative.close()
            except BaseException as error:
                failures.append(error)

        if tcp is not None:
            if tcp.server is not None:
                transferred.add(tcp_socket)

            try:
                await asyncio.wait_for(tcp.close(), CLEANUP_WAIT_SECONDS)
            except BaseException as error:
                failures.append(error)

        # Transports close their sockets asynchronously, especially on Windows.
        # Direct closure belongs only to reservations that were never transferred.
        for sock in sockets:
            if sock in transferred:
                continue

            try:
                sock.close()
            except BaseException as error:
                failures.append(error)

        if tcp is not None and tcp.origin.failure is not None:
            failures.append(tcp.origin.failure)

        for alternative, _ in udp_owners:
            failures.extend(alternative.recorder.failures)
            alternative.recorder.failures.clear()

        if failures:
            if primary is None and len(failures) > 1:
                interruption_index = next(
                    (
                        index
                        for index, error in enumerate(failures)
                        if not isinstance(error, Exception)
                    ),
                    None,
                )

                if interruption_index is not None:
                    primary = failures[interruption_index]
                    failures = (
                        failures[:interruption_index]
                        + failures[interruption_index + 1 :]
                    )

            cleanup = (
                failures[0] if len(failures) == 1 else CaptureCleanupError(failures)
            )
            if primary is None:
                raise cleanup

            retain_capture_cleanup(primary, cleanup)

        if primary is not None:
            raise primary

        if not headless:
            if not exited:
                raise RuntimeError("headful browser exit was not observed")
            if not NetLog.load(netlog).complete:
                raise ValueError(
                    "headful browser NetLog is incomplete after remote close"
                )
        return RunResult(run, port, netlog, recorded, exited)


def retain_capture_cleanup(primary: BaseException, cleanup: BaseException) -> None:
    """Retain cleanup without replacing an existing initiating error chain."""
    primary.capture_cleanup_failure = cleanup
    pending = [cleanup]
    visited = set()
    while pending:
        error = pending.pop()
        if error is primary:
            return

        if error is None or id(error) in visited:
            continue

        visited.add(id(error))
        pending.extend((error.__cause__, error.__context__))

    current = primary
    seen = {id(cleanup)}
    while id(current) not in seen:
        seen.add(id(current))
        previous = (
            current.__cause__ if current.__cause__ is not None else current.__context__
        )
        if previous is None:
            current.__cause__ = cleanup
            return

        current = previous


class _CaptureExceptionHandler:
    def __init__(
        self, previous: Callable[[asyncio.AbstractEventLoop, dict], None] | None
    ) -> None:
        self.previous = previous
        self.active = True

    def previous_active_handler(
        self,
    ) -> Callable[[asyncio.AbstractEventLoop, dict], None] | None:
        previous = self.previous
        while isinstance(previous, _CaptureExceptionHandler) and not previous.active:
            previous = previous.previous

        return previous

    def __call__(self, loop: asyncio.AbstractEventLoop, context: dict) -> None:
        if self.active and isinstance(
            context.get("exception"), (ConnectionResetError, ConnectionAbortedError)
        ):
            return

        previous = self.previous_active_handler()
        if previous is None:
            loop.default_exception_handler(context)
        else:
            previous(loop, context)


@contextmanager
def capture_exception_handler() -> Iterator[None]:
    """Keep filtering until the last active scope restores the caller's handler."""
    loop = asyncio.get_running_loop()
    handler = _CaptureExceptionHandler(loop.get_exception_handler())
    loop.set_exception_handler(handler)
    try:
        yield
    finally:
        handler.active = False
        if loop.get_exception_handler() is handler:
            loop.set_exception_handler(handler.previous_active_handler())


def ignore_peer_resets(loop: asyncio.AbstractEventLoop, context: dict) -> None:
    """Drop Windows proactor noise from browser sockets closed during shutdown."""
    if isinstance(
        context.get("exception"), (ConnectionResetError, ConnectionAbortedError)
    ):
        return
    loop.default_exception_handler(context)


async def wait_for_exit(process, seconds: float) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return True
        await asyncio.sleep(0.1)
    return False


# -- Derived observations ---------------------------------------------------------


@dataclass(frozen=True)
class RunSummary:
    """Per-run decisions derived from server records and the NetLog."""

    run: int
    page: tuple[tuple[str, int, str], ...]
    requests: tuple[tuple[str, str], ...]
    tcp_connections: int
    idle_tcp_connections: int
    udp_peers: int
    server_first_tcp_minus_first_udp_ms: float | None
    races: tuple[RaceObservation, ...]
    netlog_complete: bool
    broken_lifetimes_s: tuple[int, ...]
    # Per UDP listener that saw datagrams: name, peers, datagrams, requests.
    udp_listeners: tuple[tuple[str, int, int, int], ...] = ()
    images: tuple[H2ImageRequest, ...] | None = None


def summarize_run(index: int, result: RunResult, netlog: NetLog) -> RunSummary:
    run = result.run
    page = tuple(
        (
            str(entry.get("step")),
            int(entry.get("status", 0)),
            str(entry.get("protocol")),
        )
        for entry in run.page_results or ()
    )
    learned = next(
        (
            request.received_ms
            for request in run.requests
            if request.path in {"/learn", "/learn-retire"}
        ),
        None,
    )
    first_udp = min((peer.first_datagram_ms for peer in run.udp.values()), default=None)
    gap = None
    if learned is not None and first_udp is not None and first_udp > learned:
        # Only a TCP connection opened by the same race counts; a main job
        # that reused an idle preconnected socket opens none.
        first_tcp = min(
            (
                tcp.accepted_ms
                for tcp in run.tcp
                if first_udp <= tcp.accepted_ms <= first_udp + RACE_WINDOW_MS
            ),
            default=None,
        )
        if first_tcp is not None:
            gap = round(first_tcp - first_udp, 3)
    requests = tuple(
        (request.path, request.transport)
        for request in run.requests
        if request.path.startswith("/r/")
    )
    # Controllers before learning and the browser's own favicon fetch carry no
    # racing decision; the scripted requests after learning do.
    races = tuple(
        race
        for race in observe_races(netlog, HOSTNAME, result.port)
        if race.alt_svc_broken is not None and race.path != "/favicon.ico"
    )
    marks = [
        race.end_ms
        for race in races
        if race.end_ms is not None and "failed" in race.alternative_outcome
    ]
    lifetimes = tuple(broken_until_seconds(netlog, marks[-1])) if marks else ()
    return RunSummary(
        run=index,
        page=page,
        requests=requests,
        tcp_connections=len(run.tcp),
        idle_tcp_connections=sum(1 for tcp in run.tcp if tcp.requests == 0),
        udp_peers=len(run.udp),
        server_first_tcp_minus_first_udp_ms=gap,
        races=races,
        netlog_complete=netlog.complete,
        broken_lifetimes_s=lifetimes,
        udp_listeners=udp_listeners(run),
        images=None if run.images is None else tuple(run.images),
    )


def udp_listeners(run: RunRecord) -> tuple[tuple[str, int, int, int], ...]:
    """Per UDP listener that saw datagrams: name, peers, datagrams, requests."""
    totals: dict[str, list[int]] = {}
    for peer in run.udp.values():
        total = totals.setdefault(peer.listener, [0, 0, 0])
        total[0] += 1
        total[1] += peer.datagrams
        total[2] += peer.requests
    return tuple(
        (name, total[0], total[1], total[2]) for name, total in sorted(totals.items())
    )


def spread(values: Sequence[float]) -> str:
    if not values:
        return "none"
    ordered = sorted(values)
    return (
        f"min:{ordered[0]:g},median:{statistics.median(ordered):g},"
        f"max:{ordered[-1]:g},values:{'/'.join(f'{value:g}' for value in ordered)}"
    )


def render_fixture(
    scenario: Scenario,
    summaries: Sequence[RunSummary],
    *,
    client: str,
    client_version: str,
    operating_system: str,
    launch_mode: str,
    launch_arguments: str,
    listen_host: str,
) -> str:
    lines = [
        f"format={FORMAT}",
        f"captured_at_unix={int(time.time())}",
        f"client={client}",
        f"client_version={client_version}",
        f"operating_system={operating_system}",
        f"hostname={HOSTNAME}",
        f"listen_address={listen_host}",
        f"launch_mode={launch_mode}",
        f"launch_arguments={launch_arguments}",
        f"scenario={scenario.name}",
        f"quic_listener={scenario.quic}",
        f"page_steps={','.join(scenario.steps)}",
    ]
    if scenario.earlier_alternatives:
        lines.append(
            f"earlier_quic_listeners={','.join(scenario.earlier_alternatives)}"
        )
    ports = [f"<earlier-{n}-port>" for n in range(len(scenario.earlier_alternatives))]
    lines += [
        f"alt_svc={alt_svc_value((*ports, '<port>'))}",
        f"runs={len(summaries)}",
    ]
    for summary in summaries:
        prefix = f"run_{summary.run}"
        lines.append(
            f"{prefix}_page="
            + ";".join(
                f"{step}>{status}>{protocol}" for step, status, protocol in summary.page
            )
        )
        lines.append(
            f"{prefix}_server_requests="
            + ";".join(f"{path}>{transport}" for path, transport in summary.requests)
        )
        if summary.images is not None:
            lines.append(f"{prefix}_image_h2_count={len(summary.images)}")
        for index, image in enumerate(summary.images or ()):
            key = f"{prefix}_image_h2_{index}"
            lines += [
                f"{key}_connection={image.connection}",
                f"{key}_stream={image.stream_id}",
                f"{key}_header_count={len(image.headers)}",
            ]
            for position, (name, value) in enumerate(image.headers):
                lines.append(
                    f"{key}_header_{position}=name_hex:{name.hex()},value_hex:{value.hex()}"
                )
            priority = image.headers_priority
            lines.append(
                f"{key}_initial_headers_priority="
                + (
                    "none"
                    if priority is None
                    else f"exclusive:{str(priority.exclusive).lower()},"
                    f"depends_on:{priority.depends_on},weight:{priority.weight}"
                )
            )
        lines.append(
            f"{prefix}_connections=tcp:{summary.tcp_connections},"
            f"idle_tcp:{summary.idle_tcp_connections},udp_peers:{summary.udp_peers}"
        )
        if scenario.earlier_alternatives:
            lines.append(
                f"{prefix}_udp_listeners="
                + ";".join(
                    f"{name}>peers:{peers},datagrams:{datagrams},requests:{requests}"
                    for name, peers, datagrams, requests in summary.udp_listeners
                )
            )
        lines.append(f"{prefix}_netlog_complete={str(summary.netlog_complete).lower()}")
        if summary.server_first_tcp_minus_first_udp_ms is not None:
            lines.append(
                f"{prefix}_server_first_tcp_minus_first_udp_ms="
                f"{summary.server_first_tcp_minus_first_udp_ms:g}"
            )
        for number, race in enumerate(summary.races):
            lines.append(f"{prefix}_controller_{number}={race.render()}")
        lines.append(
            f"{prefix}_broken_lifetime_s="
            + ("/".join(str(value) for value in summary.broken_lifetimes_s) or "none")
        )
    lines.extend(aggregate_lines(summaries))
    return "\n".join(lines) + "\n"


def race_label(path: str) -> str:
    return path.rsplit("/", 1)[-1] or "root"


def aggregate_lines(summaries: Sequence[RunSummary]) -> list[str]:
    """Summarize, per request path, each controller that raced a new QUIC session."""
    by_path: dict[str, list[RaceObservation]] = {}
    for summary in summaries:
        for race in summary.races:
            if race.quic_first_packet_ms is not None:
                by_path.setdefault(race_label(race.path), []).append(race)
    lines = []
    for label, races in by_path.items():
        prefix = f"aggregate_race_{label}"
        lines.append(f"{prefix}_controllers={len(races)}")
        for name, values in (
            (
                "main_job_wait_ms",
                [r.main_job_wait_ms for r in races if r.main_job_wait_ms is not None],
            ),
            (
                "main_resumed_ms",
                [r.main_resumed_ms for r in races if r.main_resumed_ms is not None],
            ),
            (
                "tcp_minus_quic_first_packet_ms",
                [
                    r.tcp_minus_quic_start_ms
                    for r in races
                    if r.tcp_minus_quic_start_ms is not None
                ],
            ),
        ):
            lines.append(f"{prefix}_{name}={spread(values)}")
        for name in ("bound_job", "main_outcome", "alternative_outcome"):
            counts: dict[str, int] = {}
            for race in races:
                value = getattr(race, name)
                counts[value] = counts.get(value, 0) + 1
            lines.append(
                f"{prefix}_{name}="
                + ",".join(f"{key}:{count}" for key, count in sorted(counts.items()))
            )
    gaps = [
        summary.server_first_tcp_minus_first_udp_ms
        for summary in summaries
        if summary.server_first_tcp_minus_first_udp_ms is not None
    ]
    lines.append(f"aggregate_server_first_tcp_minus_first_udp_ms={spread(gaps)}")
    lifetimes = [value for summary in summaries for value in summary.broken_lifetimes_s]
    lines.append(f"aggregate_broken_lifetime_s={spread(lifetimes)}")
    return lines


# -- Command line ------------------------------------------------------------------


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--browser", choices=("chrome", "edge"), default="chrome")
    parser.add_argument("--browser-path", type=Path, required=True)
    parser.add_argument("--client-version", required=True)
    parser.add_argument("--operating-system", default=platform.platform())
    parser.add_argument("--listen", default="127.0.0.1")
    parser.add_argument("--headful", action="store_true")
    parser.add_argument("--scenario", nargs="+", default=["all"])
    parser.add_argument("--repeat", type=int, default=10)
    parser.add_argument("--netlog-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument(
        "--observe-images",
        action="store_true",
        help="retain HTTP/2 image request fields",
    )
    args = parser.parse_args()
    if args.repeat <= 0:
        parser.error("--repeat must be positive")

    if not math.isfinite(args.timeout):
        parser.error("--timeout must be finite")

    if not ipaddress.ip_address(args.listen).is_loopback:
        parser.error("the capture listener must be a loopback address")
    names = list(SCENARIOS) if args.scenario == ["all"] else args.scenario
    for name in names:
        if name not in SCENARIOS:
            parser.error(f"unknown scenario: {name}")
    args.netlog_dir.mkdir(parents=True, exist_ok=True)
    for name in names:
        scenario = SCENARIOS[name]
        summaries = []
        arguments = ""
        for index in range(args.repeat):
            netlog_path = args.netlog_dir / f"{name}-{index}.json"
            result = asyncio.run(
                capture_run(
                    scenario,
                    listen_host=args.listen,
                    browser=args.browser,
                    executable=args.browser_path,
                    headless=not args.headful,
                    netlog=netlog_path,
                    timeout=args.timeout + scenario.page_milliseconds / 1000,
                    observe_images=args.observe_images,
                )
            )
            arguments = result.launch_arguments
            netlog = NetLog.load(netlog_path)
            summary = summarize_run(index, result, netlog)
            summaries.append(summary)
            print(
                f"{name} run {index}: "
                + "; ".join(race.render() for race in summary.races),
                flush=True,
            )
        fixture = render_fixture(
            scenario,
            summaries,
            client="Google Chrome" if args.browser == "chrome" else "Microsoft Edge",
            client_version=args.client_version,
            operating_system=args.operating_system,
            launch_mode="headful" if args.headful else "headless",
            launch_arguments=arguments,
            listen_host=args.listen,
        )
        if args.output_dir is None:
            print(fixture, end="")
        else:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            write_text_fixture(args.output_dir / f"{name}.txt", fixture)


if __name__ == "__main__":
    main()
