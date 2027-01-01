"""Record a browser's connection fingerprint from one launch.

One run serves `server.phantom.test` on one loopback port number, over TLS/TCP
(ALPN `h2` and `http/1.1`) and over QUIC (`h3`), and serves plaintext
HTTP/1.1 on a second port. The browser opens `/`, whose response asks for
every user-agent client hint with `Accept-CH` and `Critical-CH`. The page
fetches `/fetch`; the server answers with `Alt-Svc` naming the QUIC listener,
then sends GOAWAY, so the next navigation (`/next`) needs a new connection
and can take the learned `h3` alternative. That page fetches `/fetch` again
and navigates to `/plain` on the plaintext port, whose page fetches `/done`.

Each run writes one `format=phantom-snapshot-v1` file. The lines under the
`tls.` and `quic_client_hello.` prefixes are complete `phantom-client-hello-v2`
and `phantom-quic-client-hello-v1` fixtures; `--split` writes them out.

Version 1 gained the `quic_connection_<i>_initial_datagram_*` lines without a
new format number: no snapshot had been retained without them, and a snapshot
that lacks them is still read, by `--split` and by `snapshot_compare`. It
gained the `quic_connection_<i>_control_frame_*` and
`quic_connection_<i>_stream_event_*` lines the same way; retained snapshots
without them are still read. So did `quic_connection_<i>_initial_frames_*`,
which list the frames of the Initial packet that leads each first-flight
datagram, in wire order.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import errno
import secrets
import socket
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from importlib import metadata
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .android_device import ANDROID_BROWSERS
from .browser_failures import CleanupFailures
from .browser_launch import (
    CHROMIUM_BROWSERS,
    CLIENT_NAMES,
    DESKTOP_CHROMIUM_BROWSERS,
    BrowserDriver,
    LaunchPlan,
    add_browser_switch_option,
    check_browser_switches,
    render_preferences,
)
from .client_hints import (
    USER_AGENT_HINTS,
    HintRun,
    Navigation,
    derived_hints,
    is_hint,
    validate_value,
)
from .cookie_crumbs import (
    CaptureMetadata,
    RequestRecord,
    capture_tool,
    check_field,
    content_type,
    encoder_insert_count,
    encoder_stream,
    firefox_cert_override,
    h2_request_lines,
    h3_request_lines,
    milliseconds,
    validate_metadata_value,
)
from .fixture_file import write_text_fixture
from .http2_analysis import HeaderBlock, analyze_http2, frame_details
from .http2_session import (
    CONNECTION_PREFACE,
    HOSTNAME,
    MAX_CLIENT_HELLO,
    CaptureLimitError,
    Certificate,
    ClientHello,
    ConnectionRecord,
    PlainChannel,
    TlsChannel,
    generate_certificate,
    peer_disconnected,
    server_context,
    validate_duration,
)
from .http3_wire import (
    CONTROL_STREAM,
    capture_request_snapshot,
    first_frame,
    pull_varint,
    unidirectional_stream,
)
from .quic_crypto import validate_protected_packet
from .quic_resumption import QUIC_TRANSPORT_PARAMETERS, parse_client_hello

# The Initial datagram lines were added within version 1; see the module
# docstring.
FORMAT = "phantom-snapshot-v1"
SUPPORTED = {"h2": "4.4.1", "hpack": "4.2.0", "aioquic": "1.10.0"}
HOST = "127.0.0.1"
BROWSERS = (*DESKTOP_CHROMIUM_BROWSERS, "firefox", *ANDROID_BROWSERS)
# QUIC rejects a certificate from an unknown root unless
# `--origin-to-force-quic-on` names its host (see alt_svc_race.py). Port 9 is
# never requested, so every QUIC connection comes from the learned Alt-Svc.
DECOY_FORCE_QUIC_PORT = 9
MAX_REQUEST_HEAD = 64 * 1024
MAX_REQUESTS = 32
MAX_STREAM_CAPTURE = 1024 * 1024
MAX_INITIAL_DATAGRAMS = 8
MAX_CONTROL_FRAMES = 32
MAX_CONTROL_FRAME_PAYLOAD = 256
MAX_STREAM_EVENTS = 64
# Initial packet type bits by QUIC version: v1 (RFC 9000) and v2 (RFC 9369).
INITIAL_PACKET_TYPES = {0x0000_0001: 0, 0x6B33_43CF: 1}
MAX_PORT_ATTEMPTS = 64
RETIRE_DRAIN_SECONDS = 1.0
MAX_CONNECTIONS = 128
MAX_ACTIVE_CONNECTIONS = 32
MAX_QUIC_STREAMS = 128
MAX_RUN_CAPTURE = 8 * 1024 * 1024
MAX_RUNS = 128
CLEANUP_SECONDS = 10.0
# A browser that fails its first navigation before sending it can load the
# page again by itself, and a reload carries `cache-control`. Such a run does
# not show the navigation the capture is for.
RELOADED = ("first_navigation", "reload")
PARTIAL_MARKERS = {("timed_out", "true"), ("http3", "not-used"), RELOADED}
# How often `capture` repeats a run whose first navigation was a reload.
RELOAD_RETRIES = 2
# Prefixes that hold a complete fixture of an existing format, and the file
# `--split` writes each to.
DROP_IN_SECTIONS = {
    "tls": "client-hello.txt",
    "quic_client_hello": "quic-client-hello.txt",
}
# The HTTP/3 startup lines `chrome_http3.py` writes before its evidence.
H3_HEADER_KEYS = {
    "format",
    "captured_at_unix",
    "client",
    "client_version",
    "operating_system",
    "hostname",
    "listen_address",
    "launch_mode",
    "launch_arguments",
    "capture_tool",
}


def page(script: str) -> bytes:
    return (
        "<!doctype html><meta charset=utf-8>"
        '<link rel=icon href="data:,">'
        f"<script>(async () => {{{script}}})();</script>\n"
    ).encode()


def fetch_then(token: str, destination: str, *, before: str = "") -> bytes:
    return page(
        f'{before}const r = await fetch("/fetch?run={token}", {{cache: "no-store"}});'
        f'await r.text(); location.replace("{destination}");'
    )


# The loads `--priority-probe` adds to the HTTP/3 `/next` page, one at a time
# in this order. Each asks for `/probe?run=<token>&p=<name>`.
PRIORITY_PROBES = ("high", "low", "image", "script", "style")


def priority_probe_script(token: str) -> str:
    """Request each PRIORITY_PROBES load and wait for it to settle."""

    def target(name: str) -> str:
        return f"/probe?run={token}&p={name}"

    def element(tag: str, attribute: str, name: str, setup: str = "") -> str:
        return (
            "await new Promise((done) => {"
            f'const e = document.createElement("{tag}");{setup}'
            "e.onload = e.onerror = done;"
            f'e.{attribute} = "{target(name)}";document.head.appendChild(e);'
            "});"
        )

    return (
        f'await (await fetch("{target("high")}", '
        '{cache: "no-store", priority: "high"})).text();'
        f'await (await fetch("{target("low")}", '
        '{cache: "no-store", priority: "low"})).text();'
        + element("img", "src", "image")
        + element("script", "src", "script")
        + element("link", "href", "style", 'e.rel = "stylesheet";')
    )


# -- Recorded state --------------------------------------------------------


@dataclass
class RecordedClientHello(ClientHello):
    """A ClientHello tap that also keeps the raw bytes of its records."""

    raw: bytearray = field(default_factory=bytearray)
    run: SnapshotRun | None = field(default=None, repr=False)
    data_after_hello: bool = False

    def feed(self, data: bytes) -> None:
        self.data_after_hello |= self.complete and bool(data)
        if not self.complete:
            if len(self.raw) + len(data) > MAX_CLIENT_HELLO:
                raise CaptureLimitError("ClientHello exceeds the capture limit")
            if self.run is not None:
                self.run.retain(len(data))
            self.raw.extend(data)
        super().feed(data)


class SnapshotTlsChannel(TlsChannel):
    def __init__(self, *args) -> None:
        super().__init__(*args)
        self.record.client_hello = RecordedClientHello(run=self.run)


@dataclass
class QuicRecord:
    """Client stream bytes and startup evidence of one QUIC connection."""

    accepted: float
    streams: dict[int, bytearray] = field(default_factory=dict)
    received: int = 0
    # The client datagrams seen so far, and for the first MAX_STREAM_EVENTS
    # deliveries of stream data: the datagram that completed the delivery,
    # the stream, and the byte count. Deliveries keep the order of the STREAM
    # frames in a datagram, so they show which stream the client wrote first.
    datagrams: int = 0
    stream_events: list[tuple[int, int, int]] = field(default_factory=list)
    alpn: str | None = None
    quic_version: int | None = None
    client_hello: bytes | None = None
    server_qpack_max_table_capacity: int | None = None
    server_qpack_blocked_streams: int | None = None
    # The first request's HEADERS frame and QPACK stream prefixes when it
    # was decoded, and its decoded fields.
    first_request: object | None = None
    first_headers: list[tuple[bytes, bytes]] | None = None
    # The client's datagrams that start with an Initial packet, in arrival
    # order, up to MAX_INITIAL_DATAGRAMS.
    initial_datagrams: list[InitialDatagram] = field(default_factory=list)
    failure: str | None = None


@dataclass(frozen=True)
class InitialDatagram:
    """The size and header of one client datagram led by an Initial packet."""

    size: int
    version: int
    destination_cid_length: int
    source_cid_length: int
    # The Initial packet's frames in wire order, when the keys of the
    # connection's first Destination Connection ID open it.
    frames: str | None = field(default=None, compare=False)


def initial_datagram(data: bytes) -> InitialDatagram | None:
    """Return the header lengths of a datagram whose first packet is an Initial.

    The packet type bits sit outside header protection. QUIC v1 marks an
    Initial with type 0, and QUIC v2 (RFC 9369) with type 1.
    """
    if len(data) < 7 or not data[0] & 0x80:
        return None
    version = int.from_bytes(data[1:5], "big")
    packet_type = (data[0] & 0x30) >> 4
    if packet_type != INITIAL_PACKET_TYPES.get(version):
        return None
    destination = data[5]
    if len(data) < 7 + destination:
        return None
    return InitialDatagram(len(data), version, destination, data[6 + destination])


def control_frame_lines(prefix: str, streams: dict[int, bytearray]) -> list[str]:
    """List the complete frames the client wrote on its HTTP/3 control stream.

    The run's whole control stream is read, so a frame that follows SETTINGS,
    such as a reserved frame or an RFC 9218 PRIORITY_UPDATE, is recorded with
    the request it accompanies. At most MAX_CONTROL_FRAMES frames are listed,
    each with at most MAX_CONTROL_FRAME_PAYLOAD payload bytes.
    """
    data = unidirectional_stream(streams, CONTROL_STREAM)
    field = pull_varint(data, 0)
    frames = []
    offset = field[1] if field else len(data)
    while len(frames) < MAX_CONTROL_FRAMES:
        kind = pull_varint(data, offset)
        if kind is None:
            break
        length = pull_varint(data, offset + kind[1])
        if length is None:
            break
        start = offset + kind[1] + length[1]
        if start + length[0] > len(data):
            break
        payload = data[start : start + length[0]]
        frames.append(
            f"type:0x{kind[0]:x},length:{length[0]},"
            f"payload_hex:{payload[:MAX_CONTROL_FRAME_PAYLOAD].hex() or 'none'}"
        )
        offset = start + length[0]
    return [
        f"{prefix}_control_frame_count={len(frames)}",
        *(
            f"{prefix}_control_frame_{number}={frame}"
            for number, frame in enumerate(frames)
        ),
    ]


def initial_frames(data: bytes, original_cid: bytes) -> str | None:
    """List the frames of the Initial packet that leads a client datagram.

    The keys come from the Destination Connection ID of the connection's first
    Initial (RFC 9001 section 5.2), so a datagram sent after the server chose
    another one still opens. Returns None for a packet they do not open or a
    frame this reader does not know.
    """
    from aioquic.quic.crypto import CryptoError, CryptoPair

    header = initial_datagram(data)
    if header is None:
        return None
    offset = 7 + header.destination_cid_length + header.source_cid_length
    token = pull_varint(data, offset)
    if token is None:
        return None
    offset += token[1] + token[0]
    length = pull_varint(data, offset)
    if length is None:
        return None
    offset += length[1]
    packet = data[: offset + length[0]]
    try:
        validate_protected_packet(packet, offset)
        keys = CryptoPair()
        keys.setup_initial(cid=original_cid, is_client=False, version=header.version)
        payload = keys.decrypt_packet(packet, offset, 0)[1]
    except (CryptoError, ValueError):
        return None
    return frame_list(payload)


def frame_list(payload: bytes) -> str | None:
    """Name each frame of an Initial payload, merging adjacent PADDING bytes."""
    frames = []
    offset = padding = 0
    while offset < len(payload):
        kind = payload[offset]
        offset += 1
        if kind == 0x00:
            padding += 1
            continue
        if padding:
            frames.append(f"padding:{padding}")
            padding = 0
        if kind == 0x01:
            frames.append("ping")
        elif kind == 0x06:
            start = pull_varint(payload, offset)
            if start is None:
                return None
            offset += start[1]
            size = pull_varint(payload, offset)
            if size is None:
                return None
            offset += size[1] + size[0]
            frames.append(f"crypto:{start[0]}:{size[0]}")
        else:
            # ACK and CONNECTION_CLOSE do not occur before the server answers.
            return None
    if padding:
        frames.append(f"padding:{padding}")
    return ",".join(frames)


def initial_datagram_line(datagram: InitialDatagram) -> str:
    return (
        f"size:{datagram.size},version:0x{datagram.version:08x},"
        f"destination_cid_length:{datagram.destination_cid_length},"
        f"source_cid_length:{datagram.source_cid_length}"
    )


@dataclass
class Request:
    protocol: str
    record: RequestRecord


@dataclass
class SnapshotRun:
    token: str
    port: int
    plain_port: int
    observation_seconds: float
    clock: Callable[[], float] = time.perf_counter
    # Whether the HTTP/3 `/next` page also makes the PRIORITY_PROBES loads.
    priority_probe: bool = False
    started: float = field(init=False)
    connections: list[ConnectionRecord] = field(default_factory=list)
    quic_connections: list[QuicRecord] = field(default_factory=list)
    requests: list[Request] = field(default_factory=list)
    finished: float | None = None
    timed_out: bool = False
    done: asyncio.Event = field(default_factory=asyncio.Event)
    failures: list[BaseException] = field(default_factory=list, repr=False)
    owners: list[object] = field(default_factory=list, repr=False)
    observation_timer: asyncio.TimerHandle | None = field(default=None, repr=False)
    retained: int = field(default=0, repr=False)

    def __post_init__(self) -> None:
        validate_duration(self.observation_seconds, "observation time")
        self.started = self.clock()

    def now(self) -> float:
        return self.clock() - self.started

    def retain(self, size: int) -> None:
        if self.retained + size > MAX_RUN_CAPTURE:
            raise ValueError("snapshot run exceeds the aggregate capture limit")
        self.retained += size

    def failed(self, error: BaseException) -> None:
        if all(previous is not error for previous in self.failures):
            self.failures.append(error)
        self.done.set()

    def check(self) -> None:
        raise_snapshot_failures(None, tuple(self.failures))
        if any(not owner.finished for owner in self.owners):
            raise RuntimeError("snapshot has unfinished connection owners")

    def classify(self, target: bytes) -> str:
        if (
            not target.startswith(b"/")
            or target.startswith(b"//")
            or b"#" in target
            or any(byte <= 0x20 or byte == 0x7F for byte in target)
        ):
            return "other"
        text = target.decode("latin-1")
        try:
            parts = urlsplit(text)
        except ValueError:
            return "other"
        if parts.scheme or parts.netloc:
            return "other"
        if parse_qs(parts.query, keep_blank_values=True).get("run") != [self.token]:
            return "other"
        return {
            "/": "start",
            "/fetch": "fetch",
            "/next": "next",
            "/plain": "plain",
            "/done": "done",
            **({"/probe": "probe"} if self.priority_probe else {}),
        }.get(parts.path, "other")

    def record(self, protocol: str, request: RequestRecord) -> None:
        if len(self.requests) >= MAX_REQUESTS:
            raise ValueError("run exceeds the request limit")
        self.requests.append(Request(protocol, request))
        if request.kind == "done" and self.finished is None:
            self.finished = self.now()
            self.observation_timer = asyncio.get_running_loop().call_later(
                self.observation_seconds, self.done.set
            )

    def response(
        self, kind: str, listener: str
    ) -> tuple[int, bytes, list[tuple[bytes, bytes]]]:
        """Return the status, body, and extra fields for one request."""
        extra = []
        # Alt-Svc is withheld from `/` so that its fetch stays on HTTP/2.
        if listener != "plain" and kind != "start":
            extra.append((b"alt-svc", f'h3=":{self.port}"; ma=86400'.encode()))
        if kind == "start":
            hints = ", ".join(USER_AGENT_HINTS).encode()
            extra.extend([(b"accept-ch", hints), (b"critical-ch", hints)])
            return 200, fetch_then(self.token, f"/next?run={self.token}"), extra
        if kind == "next":
            # Firefox can load `/next` over TCP while it validates the
            # alternative; loading it once more gives an HTTP/3 navigation.
            repeats = sum(r.record.kind == "next" for r in self.requests)
            if listener == "tls" and repeats < 2:
                destination = f"/next?run={self.token}"
            else:
                destination = f"http://{HOST}:{self.plain_port}/plain?run={self.token}"
            before = ""
            if self.priority_probe and listener == "quic":
                before = priority_probe_script(self.token)
            return 200, fetch_then(self.token, destination, before=before), extra
        if kind == "plain":
            script = f'await fetch("/done?run={self.token}", {{cache: "no-store"}});'
            return 200, page(script), extra
        if kind in {"fetch", "done", "probe"}:
            return 200, b"ok", extra
        return 404, b"", extra


def response_fields(
    status: int, body: bytes, extra: Sequence[tuple[bytes, bytes]]
) -> list[tuple[bytes, bytes]]:
    return [
        (b":status", str(status).encode()),
        (b"content-type", content_type(body)),
        (b"content-length", str(len(body)).encode()),
        (b"cache-control", b"no-store"),
        *extra,
    ]


# -- TCP: TLS (h2, http/1.1) and plaintext HTTP/1.1 ------------------------


class SnapshotFailures(CleanupFailures):
    """Keep initiating and independent cleanup failures on their owners."""

    def __init__(
        self, primary: BaseException | None, cleanup: tuple[BaseException, ...]
    ) -> None:
        super().__init__(primary, cleanup, "snapshot cleanup failed")
        for error in cleanup:
            self.add_note(f"{type(error).__name__}: {error}")


def raise_snapshot_failures(
    primary: BaseException | None, cleanup: tuple[BaseException, ...]
) -> None:
    if not cleanup:
        if primary is not None:
            raise primary
        return

    if primary is None and len(cleanup) == 1:
        raise cleanup[0]

    failure = SnapshotFailures(primary, cleanup)
    failure.raise_interruption(include_other_base_exceptions=True)

    raise failure from primary


async def retire(channel: PlainChannel) -> None:
    """Half-close, then read until the client closes.

    Closing a Windows socket with unread input sends RST, which can discard
    the response the browser has not read yet.
    """
    if channel.writer.can_write_eof():
        channel.writer.write_eof()

    drain_failure = None

    async def drain() -> None:
        nonlocal drain_failure
        received = 0
        try:
            while data := await channel.read_raw():
                received += len(data)
                if received > MAX_STREAM_CAPTURE:
                    raise ValueError("snapshot retirement exceeds the drain limit")
        except BaseException as error:
            drain_failure = error
            raise

    try:
        await asyncio.wait_for(drain(), RETIRE_DRAIN_SECONDS)
    except asyncio.TimeoutError:
        pass
    except asyncio.CancelledError as error:
        if error.__context__ is not drain_failure or drain_failure is None:
            raise
    except OSError as error:
        if not peer_disconnected(error):
            raise
        return

    if drain_failure is not None and not isinstance(
        drain_failure, asyncio.CancelledError
    ):
        raise drain_failure


async def serve_http1(channel, run: SnapshotRun, index: int, listener: str) -> None:
    buffer = bytearray()
    while True:
        end = buffer.find(b"\r\n\r\n")
        if end < 0:
            if len(buffer) > MAX_REQUEST_HEAD:
                raise ValueError("snapshot request exceeds the header limit")
            data = await channel.read()
            if not data:
                return
            buffer.extend(data)
            continue
        if end + 4 > MAX_REQUEST_HEAD:
            raise ValueError("snapshot request exceeds the header limit")
        lines = bytes(buffer[:end]).split(b"\r\n")
        del buffer[: end + 4]
        parts = lines[0].split(b" ")
        kind = run.classify(parts[1] if len(parts) == 3 else b"")
        record = RequestRecord(index, run.now(), kind, None, lines[0], lines[1:])
        run.record("http/1.1", record)
        status, body, extra = run.response(kind, listener)
        fields = response_fields(status, body, extra)[1:]
        # A TLS HTTP/1.1 connection is retired after `/fetch`, as HTTP/2 is.
        closing = listener == "tls" and kind == "fetch"
        if closing:
            fields.append((b"connection", b"close"))
        response = [f"HTTP/1.1 {status} Status".encode()]
        response.extend(name + b": " + value for name, value in fields)
        await channel.write(b"\r\n".join(response) + b"\r\n\r\n" + body)
        if closing:
            await retire(channel)
            return


async def serve_http2(channel, run: SnapshotRun, index: int) -> None:
    import h2.events
    import h2.exceptions
    from h2.config import H2Configuration
    from h2.connection import H2Connection

    connection = H2Connection(H2Configuration(client_side=False, header_encoding=None))
    connection.initiate_connection()
    await channel.write(connection.data_to_send())
    while True:
        data = await channel.read()
        if not data:
            return
        try:
            events = connection.receive_data(data)
        except h2.exceptions.ProtocolError as error:
            channel.record.failure = f"h2:{type(error).__name__}"
            try:
                await channel.write(connection.data_to_send())
            except BaseException as cleanup:
                raise_snapshot_failures(error, (cleanup,))
            raise
        fetched = None
        for event in events:
            if isinstance(event, h2.events.RequestReceived):
                kind = run.classify(dict(event.headers).get(b":path", b""))
                run.record("h2", RequestRecord(index, run.now(), kind, event.stream_id))
                status, body, extra = run.response(kind, "tls")
                connection.send_headers(
                    event.stream_id,
                    response_fields(status, body, extra),
                    end_stream=not body,
                )
                if body:
                    connection.send_data(event.stream_id, body, end_stream=True)
                if kind == "fetch":
                    fetched = event.stream_id
            elif isinstance(event, h2.events.ConnectionTerminated):
                await channel.write(connection.data_to_send())
                return
        if fetched is not None:
            # GOAWAY makes the next navigation open a new connection, which
            # can take the Alt-Svc alternative from the `/fetch` response.
            connection.close_connection(last_stream_id=fetched)
            await channel.write(connection.data_to_send())
            await retire(channel)
            return
        await channel.write(connection.data_to_send())


class SnapshotTcpProtocol(asyncio.StreamReaderProtocol):
    """Register an accepted stream before scheduling its serving task."""

    def __init__(self, owner, listener):
        self.owner = owner
        self.listener = listener
        self.transport = None
        self.writer = None
        self.task = None
        self.close_task = None
        self.retired = asyncio.get_running_loop().create_future()
        super().__init__(asyncio.StreamReader(), self.connected)
        self.stream_closed = self._get_close_waiter(None)
        self.closed_observed = False

    def connection_made(self, transport):
        self.transport = transport
        if self.owner.finished:
            self.owner.finished = False
            self.owner.failed(
                RuntimeError("snapshot TCP callback arrived after cleanup")
            )
        try:
            super().connection_made(transport)
        except BaseException as error:
            self.owner.failed(error)
            try:
                transport.abort()
            except BaseException as cleanup:
                self.owner.failed(cleanup)
                try:
                    transport.close()
                except BaseException as failure:
                    self.owner.failed(failure)

    def connected(self, reader, writer):
        self.writer = writer
        if self.owner.stopping or self.owner.run.failures:
            try:
                writer.transport.abort()
            except BaseException as error:
                self.owner.failed(error)
                try:
                    writer.close()
                except BaseException as cleanup:
                    self.owner.failed(cleanup)
            return
        operation = self.owner.handle(self.listener, reader, writer)
        try:
            self.task = asyncio.create_task(operation)
        except BaseException as error:
            self.owner.failed(error)
            try:
                operation.close()
            except BaseException as cleanup:
                self.owner.failed(cleanup)

    def connection_lost(self, error):
        if error is not None and not peer_disconnected(error):
            self.owner.failed(error)
        try:
            super().connection_lost(error)
        except BaseException as failure:
            self.owner.failed(failure)
        finally:
            if not self.retired.done():
                self.retired.set_result(None)


class TcpListeners:
    """The TLS listener on the shared port and a plaintext HTTP/1.1 listener."""

    def __init__(self, run: SnapshotRun, certificate: Certificate) -> None:
        self.run = run
        self.context = server_context(certificate)
        # Without tickets every connection offers a fresh ClientHello;
        # tls_resumption.py records resumption.
        self.context.num_tickets = 0
        self.servers: list[asyncio.base_events.Server] = []
        self.waiters = {}
        self.closed = set()
        self.observed = set()
        self.protocols = []
        self.stopping = False
        self.finished = False
        run.owners.append(self)

    async def start(self, tls_socket: socket.socket, plain_socket: socket.socket):
        loop = asyncio.get_running_loop()
        for listener, sock in (("tls", tls_socket), ("plain", plain_socket)):
            server = await loop.create_server(
                lambda name=listener: self.new_protocol(name),
                sock=sock,
                start_serving=False,
            )
            self.servers.append(server)
            ready = loop.create_future()
            operation = self.wait_listener(server, ready)
            try:
                task = asyncio.create_task(operation)
            except BaseException as error:
                try:
                    operation.close()
                except BaseException as cleanup:
                    raise_snapshot_failures(error, (cleanup,))
                raise
            self.waiters[server] = task
            task.add_done_callback(
                lambda completed, signal=ready: self.listener_finished(
                    completed, signal
                )
            )
            await ready
            raise_snapshot_failures(None, tuple(self.run.failures))
            await server.start_serving()

    async def wait_listener(self, server, ready):
        def registered():
            if not ready.done():
                ready.set_result(None)

        # The callback cannot run until the original waiter has entered.
        asyncio.get_running_loop().call_soon(registered)
        try:
            await server.wait_closed()
        except BaseException as error:
            self.failed(error)
        else:
            self.observed.add(server)

    def listener_finished(self, task, ready):
        try:
            task.result()
        except BaseException as error:
            self.failed(error)
        if not ready.done():
            ready.set_result(None)

    def new_protocol(self, listener):
        try:
            protocol = SnapshotTcpProtocol(self, listener)
            self.protocols.append(protocol)
            active = sum(not item.retired.done() for item in self.protocols)
            if len(self.protocols) > MAX_CONNECTIONS or active > MAX_ACTIVE_CONNECTIONS:
                self.failed(ValueError("snapshot exceeds the TCP connection limit"))
            return protocol
        except BaseException as error:
            self.failed(error)
            raise

    def failed(self, error):
        self.run.failed(error)
        self.stopping = True
        for server in self.servers:
            try:
                server.close()
            except BaseException as cleanup:
                self.run.failed(cleanup)
            else:
                self.closed.add(server)

    async def wait_stream_closed(self, protocol):
        if protocol.writer is not None:
            try:
                await protocol.writer.wait_closed()
            except OSError as error:
                if not peer_disconnected(error):
                    self.failed(error)
            except BaseException as error:
                self.failed(error)
        # Stream setup can fail before a writer exists. Its original close
        # future still carries the native connection_lost outcome.
        try:
            await asyncio.shield(protocol.stream_closed)
        except OSError as error:
            if not peer_disconnected(error):
                self.failed(error)
            protocol.closed_observed = True
        except BaseException as error:
            self.failed(error)
            protocol.closed_observed = (
                protocol.stream_closed.done() and not protocol.stream_closed.cancelled()
            )
        else:
            protocol.closed_observed = True

    def stop(self):
        self.stopping = True
        for server in self.servers:
            try:
                server.close()
            except BaseException as error:
                self.run.failed(error)
            else:
                self.closed.add(server)

    async def close(self, deadline) -> None:
        self.stop()
        loop = asyncio.get_running_loop()
        cancelling = False
        while True:
            for protocol in self.protocols:
                if protocol.transport is not None and not protocol.retired.done():
                    try:
                        protocol.transport.abort()
                    except BaseException as error:
                        self.failed(error)
                        try:
                            protocol.transport.close()
                        except BaseException as cleanup:
                            self.failed(cleanup)
                if protocol.close_task is not None:
                    continue
                operation = self.wait_stream_closed(protocol)
                try:
                    protocol.close_task = asyncio.create_task(operation)
                except BaseException as error:
                    self.failed(error)
                    try:
                        operation.close()
                    except BaseException as cleanup:
                        self.failed(cleanup)

            tasks = set(self.waiters.values())
            for protocol in self.protocols:
                tasks.add(protocol.retired)
                tasks.update(
                    task
                    for task in (protocol.task, protocol.close_task)
                    if task is not None
                )
            pending = {task for task in tasks if not task.done()}
            if not pending:
                self.finished = all(
                    protocol.close_task is not None and protocol.closed_observed
                    for protocol in self.protocols
                ) and all(
                    server in self.closed and server in self.observed
                    for server in self.servers
                )
                break
            wait_deadline = deadline if cancelling else deadline - 1.0
            try:
                await asyncio.wait(
                    pending,
                    timeout=max(0, wait_deadline - loop.time()),
                    return_when=asyncio.FIRST_COMPLETED,
                )
            except BaseException as error:
                self.failed(error)
            if loop.time() < wait_deadline:
                continue
            self.failed(TimeoutError("snapshot TCP cleanup exceeded its deadline"))
            for protocol in self.protocols:
                if protocol.task is not None and not protocol.task.done():
                    protocol.task.cancel()
            if not cancelling and loop.time() < deadline:
                cancelling = True
                continue
            break

        for task in self.waiters.values():
            if task.done():
                try:
                    task.result()
                except BaseException as error:
                    self.failed(error)
        for protocol in self.protocols:
            for task in (protocol.task, protocol.close_task):
                if task is not None and task.done():
                    try:
                        task.result()
                    except BaseException as error:
                        self.failed(error)

    async def handle(self, listener: str, reader, writer) -> None:
        record = ConnectionRecord(listener=listener, accepted=self.run.now())
        self.run.connections.append(record)
        index = len(self.run.connections) - 1
        channel = None
        try:
            if listener == "plain":
                record.protocol = "http/1.1"
                channel = PlainChannel(reader, writer, record, self.run.now, self.run)
                await serve_http1(channel, self.run, index, "plain")
                return
            channel = SnapshotTlsChannel(
                self.context, reader, writer, record, self.run.now, self.run
            )
            await channel.handshake()
            record.protocol = record.alpn or "http/1.1"
            if record.alpn == "h2":
                await serve_http2(channel, self.run, index)
            else:
                await serve_http1(channel, self.run, index, "tls")
        except BaseException as error:
            record.failure = record.failure or type(error).__name__
            hello = record.client_hello
            empty_preconnect = isinstance(hello, RecordedClientHello) and not hello.raw
            complete_hello = (
                isinstance(hello, RecordedClientHello)
                and hello.complete
                and not hello.data_after_hello
                and not hello.records
                and hello.handshake[:1] == b"\x01"
                and len(hello.handshake)
                == 4 + int.from_bytes(hello.handshake[1:4], "big")
            )
            # A browser can abandon a preconnect before writing or after a
            # complete ClientHello, then use another connection.
            # Keep its failure; only the completed page ends the observation.
            read_error = reader.exception()
            peer_closed = (
                reader.at_eof() if read_error is None else peer_disconnected(read_error)
            )
            closed_handshake = (
                isinstance(channel, TlsChannel)
                and type(error) is ConnectionError
                and error is channel.peer_handshake_failure
                and error.errno is None
                and peer_closed
                and (
                    empty_preconnect
                    or complete_hello
                    or (self.stopping and writer.is_closing())
                )
            )
            if not closed_handshake and (
                channel is None or error is not channel.peer_io_failure
            ):
                self.failed(error)
        finally:
            try:
                writer.close()
            except BaseException as error:
                self.failed(error)


# -- QUIC and HTTP/3 -------------------------------------------------------


def quic_protocol(run: SnapshotRun, owner):
    from aioquic.asyncio import QuicConnectionProtocol
    from aioquic.h3.connection import H3Connection, Setting
    from aioquic.h3.events import HeadersReceived
    from aioquic.quic.events import ProtocolNegotiated, StreamDataReceived

    class SnapshotQuicProtocol(QuicConnectionProtocol):
        def __init__(self, *args, **kwargs) -> None:
            super().__init__(*args, **kwargs)
            self.owner = owner
            self.observed_closed = False
            self.original_cid: bytes | None = None
            owner.protocols.append(self)
            self.record = QuicRecord(run.now())
            self.index = len(run.quic_connections)
            run.quic_connections.append(self.record)
            self.http: H3Connection | None = None
            active = sum(not protocol._closed.is_set() for protocol in owner.protocols)
            if (
                len(owner.protocols) > MAX_CONNECTIONS
                or active > MAX_ACTIVE_CONNECTIONS
            ):
                owner.failed(ValueError("snapshot exceeds the QUIC connection limit"))

        def datagram_received(self, data, addr) -> None:
            try:
                self.record.datagrams += 1
                if len(self.record.initial_datagrams) < MAX_INITIAL_DATAGRAMS:
                    datagram = initial_datagram(bytes(data))
                    if datagram is not None:
                        if self.original_cid is None:
                            self.original_cid = bytes(
                                data[6 : 6 + datagram.destination_cid_length]
                            )
                        frames = initial_frames(bytes(data), self.original_cid)
                        self.record.initial_datagrams.append(
                            replace(datagram, frames=frames)
                        )
                super().datagram_received(data, addr)
            except BaseException as error:
                self.failed(error)

        def failed(self, error):
            self.record.failure = self.record.failure or type(error).__name__
            self.owner.failed(error)

        def _handle_timer(self):
            try:
                super()._handle_timer()
            except BaseException as error:
                self.failed(error)

        def transmit(self):
            try:
                super().transmit()
            except BaseException as error:
                self.failed(error)

        def quic_event_received(self, event) -> None:
            if self.owner.stopping:
                return
            try:
                self.handle(event)
            except BaseException as error:
                self.failed(error)

        def handle(self, event) -> None:
            record = self.record
            if isinstance(event, ProtocolNegotiated):
                record.alpn = event.alpn_protocol
                record.quic_version = self._quic._version
                # Set by quic_resumption.install_hooks.
                record.client_hello = getattr(
                    self._quic.tls, "_phantom_client_hello", None
                )
                self.http = H3Connection(self._quic)
                sent = self.http.sent_settings or {}
                record.server_qpack_max_table_capacity = sent.get(
                    Setting.QPACK_MAX_TABLE_CAPACITY, 0
                )
                record.server_qpack_blocked_streams = sent.get(
                    Setting.QPACK_BLOCKED_STREAMS, 0
                )
            if isinstance(event, StreamDataReceived):
                record.received += len(event.data)
                if record.received > MAX_STREAM_CAPTURE:
                    raise ValueError("connection exceeds the capture limit")
                if (
                    event.stream_id not in record.streams
                    and len(record.streams) >= MAX_QUIC_STREAMS
                ):
                    raise ValueError(
                        "snapshot QUIC connection exceeds the stream limit"
                    )
                run.retain(len(event.data))
                stream = record.streams.setdefault(event.stream_id, bytearray())
                stream.extend(event.data)
                if len(record.stream_events) < MAX_STREAM_EVENTS:
                    record.stream_events.append(
                        (record.datagrams, event.stream_id, len(event.data))
                    )
            if self.http is None:
                return
            for http_event in self.http.handle_event(event):
                if isinstance(http_event, HeadersReceived):
                    self.request(http_event)

        def request(self, event) -> None:
            headers = [(bytes(name), bytes(value)) for name, value in event.headers]
            if self.record.first_request is None:
                self.record.first_request = capture_request_snapshot(
                    self.record.streams, event.stream_id
                )
                self.record.first_headers = headers
            kind = run.classify(dict(headers).get(b":path", b""))
            run.record(
                "h3",
                RequestRecord(
                    self.index,
                    run.now(),
                    kind,
                    event.stream_id,
                    decoded=headers,
                    qpack_inserts=encoder_insert_count(
                        encoder_stream(self.record.streams)
                    ),
                ),
            )
            status, body, extra = run.response(kind, "quic")
            assert self.http is not None
            self.http.send_headers(
                event.stream_id,
                response_fields(status, body, extra),
                end_stream=not body,
            )
            if body:
                self.http.send_data(event.stream_id, body, end_stream=True)
            self.transmit()

    return SnapshotQuicProtocol


def quic_server(run: SnapshotRun, configuration):
    from aioquic.asyncio.server import QuicServer

    class SnapshotQuicServer(QuicServer):
        def __init__(self):
            self.protocols = []
            self.waits = {}
            self.stopping = False
            self.finished = False
            self.retired = asyncio.get_running_loop().create_future()
            super().__init__(
                configuration=configuration, create_protocol=quic_protocol(run, self)
            )
            run.owners.append(self)

        def failed(self, error):
            run.failed(error)
            self.stopping = True

        def datagram_received(self, data, addr):
            if self.stopping or run.failures:
                return
            try:
                super().datagram_received(data, addr)
            except BaseException as error:
                self.failed(error)

        def error_received(self, error):
            # The listening socket stays usable after Windows reports ICMP
            # for a datagram sent to a browser port that has since closed.
            if sys.platform == "win32" and getattr(error, "winerror", None) == 10054:
                return
            self.failed(error)

        def connection_lost(self, error):
            if error is not None:
                self.failed(error)
            if not self.retired.done():
                self.retired.set_result(None)

        async def wait_protocol(self, protocol):
            try:
                await protocol.wait_closed()
            except BaseException as error:
                self.failed(error)
            else:
                protocol.observed_closed = True

        def stop(self):
            self.stopping = True
            for protocol in self.protocols:
                if protocol in self.waits:
                    continue
                try:
                    protocol.close()
                except BaseException as error:
                    self.failed(error)
                operation = self.wait_protocol(protocol)
                try:
                    self.waits[protocol] = asyncio.create_task(operation)
                except BaseException as error:
                    self.failed(error)
                    try:
                        operation.close()
                    except BaseException as cleanup:
                        self.failed(cleanup)

        async def close(self, deadline):
            self.stop()
            loop = asyncio.get_running_loop()
            while True:
                tasks = set(self.waits.values())
                pending = {task for task in tasks if not task.done()}
                if not pending:
                    break
                remaining = deadline - 1.0 - loop.time()
                if remaining <= 0:
                    self.failed(
                        TimeoutError("snapshot QUIC cleanup exceeded its deadline")
                    )
                    break
                try:
                    await asyncio.wait(
                        pending, timeout=remaining, return_when=asyncio.FIRST_COMPLETED
                    )
                except BaseException as error:
                    self.failed(error)

            if self._transport is None:
                self.failed(
                    RuntimeError("snapshot QUIC transport acquisition was not observed")
                )
            else:
                # A pending Windows datagram write can prevent close() from
                # delivering connection_lost; observe the original abort.
                try:
                    self._transport.abort()
                except BaseException as error:
                    self.failed(error)
                    try:
                        self._transport.close()
                    except BaseException as cleanup:
                        self.failed(cleanup)
                while not self.retired.done():
                    remaining = deadline - loop.time()
                    if remaining <= 0:
                        self.failed(
                            TimeoutError("snapshot UDP cleanup exceeded its deadline")
                        )
                        break
                    try:
                        await asyncio.wait({self.retired}, timeout=remaining)
                    except BaseException as error:
                        self.failed(error)

            self.finished = (
                self._transport is not None
                and self.retired.done()
                and all(protocol.observed_closed for protocol in self.protocols)
            )

            for protocol in self.protocols:
                task = self.waits.get(protocol)
                if task is not None and task.done():
                    try:
                        task.result()
                    except BaseException as error:
                        self.failed(error)
                # Retire callbacks without fabricating native completion.
                for attribute in ("_timer", "_transmit_task"):
                    handle = getattr(protocol, attribute)
                    if handle is not None:
                        try:
                            handle.cancel()
                        except BaseException as error:
                            self.failed(error)
                        else:
                            setattr(protocol, attribute, None)

    return SnapshotQuicServer()


def validate_secure_port(port: int | None) -> None:
    if port is not None and (type(port) is not int or not 1 <= port <= 65535):
        raise ValueError("secure_port must be an integer between 1 and 65535")


def reserve_shared_port(
    secure_port: int | None = None,
) -> tuple[socket.socket, socket.socket]:
    """Bind TCP and UDP on one available loopback port number.

    Disperse candidates below the usual ephemeral ranges, as the Rust shared
    port helper does. Sequential Windows ephemeral ports can keep both
    protocols inside excluded blocks for the entire retry budget. An explicit
    port is attempted once, with its original acquisition failure preserved.
    """
    validate_secure_port(secure_port)
    first_port, span, stride = 20_000, 12_768, 7_919
    seed = secrets.randbelow(span) if secure_port is None else 0
    attempts = MAX_PORT_ATTEMPTS if secure_port is None else 1
    for attempt in range(attempts):
        owned = []
        binding = False
        try:
            tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            owned.append(tcp)
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            owned.append(udp)
            first, second = (tcp, udp) if attempt % 2 == 0 else (udp, tcp)
            binding = True
            port = (
                first_port + (seed + attempt * stride) % span
                if secure_port is None
                else secure_port
            )
            first.bind((HOST, port))
            second.bind((HOST, port))
            binding = False
            tcp.listen(64)
            tcp.setblocking(False)
            udp.setblocking(False)
            return tcp, udp
        except BaseException as error:
            cleanup = []
            for sock in reversed(owned):
                try:
                    sock.close()
                except BaseException as failure:
                    cleanup.append(failure)
            if cleanup:
                raise_snapshot_failures(error, tuple(cleanup))
            refused = isinstance(error, OSError) and (
                error.errno == errno.EADDRINUSE
                or getattr(error, "winerror", None) in {10013, 10055}
            )
            if (
                secure_port is not None
                or not binding
                or not refused
                or attempt + 1 == MAX_PORT_ATTEMPTS
            ):
                raise


@contextlib.asynccontextmanager
async def serving(
    certificate: Certificate,
    token: str,
    observation: float,
    *,
    secure_port: int | None = None,
    priority_probe: bool = False,
):
    """Serve one run: TLS and QUIC on one port number, plaintext on another."""
    from aioquic.h3.connection import H3_ALPN
    from aioquic.quic.configuration import SMALLEST_MAX_DATAGRAM_SIZE, QuicConfiguration

    from .quic_resumption import install_hooks, load_certificate

    validate_duration(observation, "observation time")
    sockets = []
    run = None
    restore = None
    primary = None
    try:
        tcp, udp = reserve_shared_port(secure_port)
        sockets.extend((tcp, udp))
        plain = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sockets.append(plain)
        plain.bind((HOST, 0))
        plain.listen(64)
        plain.setblocking(False)
        run = SnapshotRun(
            token,
            tcp.getsockname()[1],
            plain.getsockname()[1],
            observation,
            priority_probe=priority_probe,
        )
        listeners = TcpListeners(run, certificate)
        # Keep every datagram within 1200 bytes: no path MTU discovery.
        configuration = QuicConfiguration(
            is_client=False,
            alpn_protocols=H3_ALPN,
            max_datagram_size=SMALLEST_MAX_DATAGRAM_SIZE,
        )
        load_certificate(configuration, certificate)
        restore = install_hooks(accept_early_data=True)
        await listeners.start(tcp, plain)
        quic = quic_server(run, configuration)
        await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: quic,
            sock=udp,
        )
        yield run
    except BaseException as error:
        primary = error
    finally:
        cleanup = []
        if run is not None:
            if primary is not None:
                run.failed(primary)
            if run.observation_timer is not None:
                try:
                    run.observation_timer.cancel()
                except BaseException as error:
                    run.failed(error)
            deadline = asyncio.get_running_loop().time() + CLEANUP_SECONDS
            for owner in run.owners:
                try:
                    owner.stop()
                except BaseException as error:
                    run.failed(error)
            for owner in run.owners:
                try:
                    await owner.close(deadline)
                except BaseException as error:
                    run.failed(error)
                if not owner.finished:
                    run.failed(
                        RuntimeError("snapshot connection cleanup is incomplete")
                    )
            cleanup.extend(error for error in run.failures if error is not primary)
        for sock in reversed(sockets):
            try:
                sock.close()
            except BaseException as error:
                cleanup.append(error)
        if restore is not None:
            try:
                restore()
            except BaseException as error:
                cleanup.append(error)
        raise_snapshot_failures(primary, tuple(cleanup))


# -- Rendering -------------------------------------------------------------


def client_hello_records(raw: bytes) -> list[bytes]:
    """Split the TLS records that carry the first handshake message."""
    records = []
    handshake = bytearray()
    offset = 0
    while offset + 5 <= len(raw) and raw[offset] == 22:
        end = offset + 5 + int.from_bytes(raw[offset + 3 : offset + 5], "big")
        if end > len(raw):
            break
        records.append(bytes(raw[offset:end]))
        handshake.extend(raw[offset + 5 : end])
        offset = end
        if len(handshake) >= 4 and len(handshake) >= 4 + int.from_bytes(
            handshake[1:4], "big"
        ):
            return records
    raise ValueError("the tapped bytes hold no complete ClientHello")


def hello_message(records: Sequence[bytes]) -> bytes:
    handshake = b"".join(record[5:] for record in records)
    return handshake[: 4 + int.from_bytes(handshake[1:4], "big")]


def u16_list(body: bytes) -> list[int]:
    return [int.from_bytes(body[i : i + 2], "big") for i in range(0, len(body) - 1, 2)]


def summary_lines(message: bytes) -> list[str]:
    """The summary fields in `capture_client_hello`'s order and spelling."""
    shape = parse_client_hello(message)

    def body(kind: int) -> bytes:
        return shape.extension(kind) or b""

    def u16s(values: Sequence[int]) -> str:
        return ",".join(f"0x{value:04x}" for value in values)

    alpn = body(0x0010)[2:]
    protocols = []
    while alpn:
        protocols.append(alpn[1 : 1 + alpn[0]].hex())
        alpn = alpn[1 + alpn[0] :]
    formats = body(0x000B) or bytes(1)
    name = body(0x0000)
    return [
        f"legacy_version=0x{int.from_bytes(message[4:6], 'big'):04x}",
        f"cipher_suites={u16s(shape.cipher_suites)}",
        f"extension_types={u16s(shape.extension_types)}",
        f"supported_groups={u16s(u16_list(body(0x000A)[2:]))}",
        "ec_point_formats="
        + ",".join(f"0x{value:02x}" for value in formats[1 : 1 + formats[0]]),
        f"signature_algorithms={u16s(u16_list(body(0x000D)[2:]))}",
        f"alpn_protocols_hex={','.join(protocols)}",
        f"supported_versions={u16s(u16_list(body(0x002B)[1:]))}",
        f"key_share_groups={u16s(shape.key_share_groups())}",
        f"server_name_hex={name[5:].hex() if len(name) > 5 else ''}",
    ]


def tls_lines(run: SnapshotRun, capture: CaptureMetadata) -> list[str]:
    """The first complete TCP ClientHello as a `phantom-client-hello-v2` fixture."""
    for record in run.connections:
        hello = record.client_hello
        if isinstance(hello, RecordedClientHello) and hello.complete:
            records = client_hello_records(bytes(hello.raw))
            break
    else:
        raise ValueError("no TCP connection carried a complete ClientHello")
    summary = summary_lines(hello_message(records))
    hostname = bytes.fromhex(summary[-1].split("=", 1)[1]).decode("ascii", "replace")
    lines = [
        "format=phantom-client-hello-v2",
        f"captured_at_unix={int(time.time())}",
        f"browser={capture.client}",
        f"browser_version={capture.client_version}",
        f"operating_system={capture.operating_system}",
        f"hostname={hostname}",
        f"listen_address={HOST}:{run.port}",
        f"launch_mode={capture.launch_mode}",
        f"launch_arguments={capture.launch_arguments}",
        f"record_count={len(records)}",
        *(f"record_{i}_hex={record.hex()}" for i, record in enumerate(records)),
        *summary,
    ]
    return [f"tls.{line}" for line in lines]


def http2_lines(run: SnapshotRun, analyses: dict) -> list[str]:
    """Client frames of the first HTTP/2 connection; startup ones in raw form."""
    index, record = next(
        (i, r)
        for i, r in enumerate(run.connections)
        if r.protocol == "h2" and r.client_chunks
    )
    stream = record.client_stream()
    if not stream.startswith(CONNECTION_PREFACE):
        raise ValueError("client stream does not start with the H2 preface")
    startup = []
    offset = len(CONNECTION_PREFACE)
    # The frames before the first HEADERS, as `capture_http2_tls` keeps them.
    while offset + 9 <= len(stream) and stream[offset + 3] != 0x1:
        end = offset + 9 + int.from_bytes(stream[offset : offset + 3], "big")
        startup.append(stream[offset:end])
        offset = end
    analyses.setdefault(index, analyze_http2(record))
    client = [f for f in analyses[index].frames if f.direction == "client"]
    settings = next(f for f in client if f.type_name == "SETTINGS")
    window = next(
        (f for f in client if f.type_name == "WINDOW_UPDATE" and f.stream_id == 0),
        None,
    )
    lines = [
        f"connection={index}",
        f"preface_hex={CONNECTION_PREFACE.hex()}",
        f"frame_count={len(startup)}",
        *(f"frame_{i}_hex={frame.hex()}" for i, frame in enumerate(startup)),
        "initial_settings="
        + ",".join(
            f"0x{int.from_bytes(settings.payload[i : i + 2], 'big'):04x}:"
            f"{int.from_bytes(settings.payload[i + 2 : i + 6], 'big')}"
            for i in range(0, len(settings.payload) - 5, 6)
        ),
        "connection_window_update="
        + ("none" if window is None else frame_details(window)[0].split(":")[1]),
        f"client_frame_count={len(client)}",
    ]
    for position, frame in enumerate(client):
        details = "".join(f",{item}" for item in frame_details(frame))
        lines.append(
            f"client_frame_{position}=type:{frame.type_name},"
            f"flags:0x{frame.flags:02x},stream:{frame.stream_id}{details}"
        )
    return [f"h2.{line}" for line in lines]


def h3_lines(run: SnapshotRun, capture: CaptureMetadata) -> list[str]:
    """The QUIC ClientHello fixture and the first HTTP/3 connection's startup.

    The startup lines are those of `phantom-http3-client-startup-v2` without
    its header. They are not a startup fixture: the first request is the
    script navigation to `/next`, not a first command-line navigation.
    """
    from .chrome_http3 import Capture

    record = next(r for r in run.quic_connections if r.first_request is not None)
    if record.client_hello is None:
        raise ValueError("the QUIC connection's ClientHello was not recorded")
    request = record.first_request
    state = Capture(
        complete=asyncio.Event(),
        metadata=argparse.Namespace(
            client=capture.client,
            client_version=capture.client_version,
            operating_system=capture.operating_system,
            hostname=HOSTNAME,
            listen=f"{HOST}:{run.port}",
            launch_mode=capture.launch_mode,
            launch_arguments=capture.launch_arguments,
        ),
        streams=record.streams,
        transport_parameters=parse_client_hello(record.client_hello).extension(
            QUIC_TRANSPORT_PARAMETERS
        ),
        request_stream_id=request.stream_id,
        request_headers_frame=request.headers_frame,
        request_headers_payload=request.headers_payload,
        request_qpack_encoder_stream_prefix=request.qpack_encoder_stream_prefix,
        request_qpack_decoder_stream_prefix=request.qpack_decoder_stream_prefix,
        headers=record.first_headers,
        server_qpack_max_table_capacity=record.server_qpack_max_table_capacity,
        server_qpack_blocked_streams=record.server_qpack_blocked_streams,
        alpn=record.alpn,
        quic_version=record.quic_version,
        client_hello=record.client_hello,
    )
    frame = first_frame(unidirectional_stream(record.streams, 0), has_stream_type=True)
    if frame is None or frame[0] != 0x4:
        raise ValueError("HTTP/3 control stream did not start with SETTINGS")
    state.settings_frame, state.settings_payload = frame[1], frame[2]
    lines = [
        f"quic_client_hello.{line}"
        for line in state.client_hello_fixture().split("\n")
        if line
    ]
    for line in state.fixture().splitlines():
        if line.split("=", 1)[0] not in H3_HEADER_KEYS:
            lines.append(f"h3.{line}")
    return lines


def h2_block(run: SnapshotRun, record: RequestRecord, analyses: dict) -> HeaderBlock:
    if record.connection not in analyses:
        analyses[record.connection] = analyze_http2(run.connections[record.connection])
    return next(
        block
        for block in analyses[record.connection].client_headers
        if block.stream_id == record.stream_id
    )


def request_fields(
    run: SnapshotRun, request: Request, analyses: dict
) -> list[tuple[bytes, bytes]]:
    record = request.record
    if request.protocol == "h3":
        return list(record.decoded)
    if request.protocol == "h2":
        return [
            (item.name, item.value)
            for item in h2_block(run, record, analyses).fields
            if item.name is not None and item.value is not None
        ]
    return [
        (name.strip(), value.strip())
        for name, _, value in (line.partition(b":") for line in record.header_lines)
    ]


def request_lines(key: str, run: SnapshotRun, request: Request, analyses) -> list[str]:
    record = request.record
    stream = "none" if record.stream_id is None else str(record.stream_id)
    lines = [
        f"{key}=protocol:{request.protocol},connection:{record.connection},"
        f"stream:{stream},kind:{record.kind},"
        f"received_ms:{milliseconds(record.received)}"
    ]
    if request.protocol == "h2":
        block = h2_block(run, record, analyses)
        priority = block.priority
        lines.append(
            f"{key}_headers=flags:0x{block.flags:02x},priority:"
            + (
                "none"
                if priority is None
                else f"exclusive:{str(priority.exclusive).lower()},"
                f"depends_on:{priority.depends_on},weight:{priority.weight}"
            )
        )
        lines.extend(h2_request_lines(key, run, record, analyses))
    elif request.protocol == "h3":
        quic = run.quic_connections[record.connection]
        capacity = quic.server_qpack_max_table_capacity or 0
        lines.extend(h3_request_lines(key, run, record, record.decoded, capacity))
    else:
        fields = request_fields(run, request, analyses)
        for name, value in fields:
            check_field(name, value)
        lines.append(f"{key}_line_hex={record.request_line.hex()}")
        lines.append(f"{key}_field_order=" + ",".join(n.decode() for n, _ in fields))
        lines.append(f"{key}_header_count={len(record.header_lines)}")
        lines.extend(
            f"{key}_header_{position}={line.hex()}"
            for position, line in enumerate(record.header_lines)
        )
    return lines


def hint_lines(run: SnapshotRun, analyses: dict) -> list[str]:
    """Client hints as `phantom-client-hints-v2` lines.

    The first navigation carries the default hints. The second is Chromium's
    `Critical-CH` retry of `/` when there is one, otherwise `/next`, which
    carries the hints the origin asked for with `Accept-CH`.
    """
    starts = [r for r in run.requests if r.record.kind == "start"]
    following = [r for r in run.requests if r.record.kind == "next"]
    if not starts or (len(starts) == 1 and not following):
        raise ValueError("the run has no second navigation to derive hints from")
    second, source = (
        (starts[1], "critical-ch-retry") if len(starts) > 1 else (following[0], "next")
    )

    def navigation(request: Request) -> Navigation:
        fields = request_fields(run, request, analyses)
        return Navigation(
            tuple(name for name, _ in fields),
            tuple(
                (name.lower().decode("ascii"), value)
                for name, value in fields
                if is_hint(name, USER_AGENT_HINTS)
            ),
        )

    hint_run = HintRun(
        run.token, USER_AGENT_HINTS, navigation(starts[0]), navigation(second)
    )
    hints = derived_hints([hint_run])
    return [
        f"hints_second_navigation={source}",
        f"hints_second_protocol={second.protocol}",
        f"hint_count={len(hints)}",
        *(
            f"hint_{index}={delivery}|{name}|{validate_value(value)}"
            for index, (delivery, name, value) in enumerate(hints)
        ),
    ]


def first_navigation_lines(run: SnapshotRun, analyses: dict) -> list[str]:
    """Mark a run whose first navigation arrived as a reload."""
    first = next((r for r in run.requests if r.record.kind == "start"), None)
    if first is None or not any(
        name.lower() == b"cache-control"
        for name, _ in request_fields(run, first, analyses)
    ):
        return []
    return ["=".join(RELOADED)]


def evidence(key: str, render: Callable[[], list[str]]) -> list[str]:
    """Render one part of a run; a part that does not parse is noted, not fatal.

    A timed-out run keeps whatever arrived, which can end mid-frame.
    """
    try:
        return render()
    except (ValueError, KeyError, IndexError, StopIteration, RuntimeError) as error:
        message = " ".join(str(error).split())
        return [f"{key}_error={type(error).__name__}: {message}"]


def render_snapshot(run: SnapshotRun, capture: CaptureMetadata) -> str:
    run.check()
    capture.validate()

    http3 = any(record.first_request for record in run.quic_connections)
    lines = [
        f"format={FORMAT}",
        f"captured_at_unix={int(time.time())}",
        f"client={capture.client}",
        f"client_version={capture.client_version}",
        f"operating_system={capture.operating_system}",
        f"hostname={HOSTNAME}",
        f"listen_address={capture.listen_address}",
        f"launch_mode={capture.launch_mode}",
        f"launch_arguments={capture.launch_arguments}",
        f"firefox_preferences={capture.firefox_preferences}",
        f"profile_files={capture.profile_files}",
        f"capture_tool={capture_tool()}",
        f"timed_out={str(run.timed_out).lower()}",
        f"finished_ms={milliseconds(run.finished)}",
        f"http3={'used' if http3 else 'not-used'}",
        f"tcp_connection_count={len(run.connections)}",
    ]
    for index, record in enumerate(run.connections):
        hello = record.client_hello
        lines.append(
            f"tcp_connection_{index}=listener:{record.listener},"
            f"accepted_ms:{milliseconds(record.accepted)},"
            f"protocol:{record.protocol or 'none'},"
            f"client_hello:{'complete' if hello and hello.complete else 'none'},"
            f"failure:{record.failure or 'none'}"
        )
    lines.append(f"quic_connection_count={len(run.quic_connections)}")
    for index, record in enumerate(run.quic_connections):
        lines.append(
            f"quic_connection_{index}=accepted_ms:{milliseconds(record.accepted)},"
            f"alpn:{record.alpn or 'none'},"
            f"client_hello:{'complete' if record.client_hello else 'none'},"
            f"failure:{record.failure or 'none'}"
        )
        lines.append(
            f"quic_connection_{index}_initial_datagram_count="
            f"{len(record.initial_datagrams)}"
        )
        for number, datagram in enumerate(record.initial_datagrams):
            lines.append(
                f"quic_connection_{index}_initial_datagram_{number}="
                + initial_datagram_line(datagram)
            )
        lines.extend(
            f"quic_connection_{index}_initial_frames_{number}={datagram.frames}"
            for number, datagram in enumerate(record.initial_datagrams)
            if datagram.frames is not None
        )
        lines.append(
            f"quic_connection_{index}_stream_event_count={len(record.stream_events)}"
        )
        lines.extend(
            f"quic_connection_{index}_stream_event_{number}="
            f"datagram:{datagram},stream:{stream},length:{length}"
            for number, (datagram, stream, length) in enumerate(record.stream_events)
        )
        lines.extend(
            evidence(
                f"quic_connection_{index}_control_frames",
                lambda i=index, r=record: control_frame_lines(
                    f"quic_connection_{i}", r.streams
                ),
            )
        )
    analyses: dict = {}
    lines.append(f"request_count={len(run.requests)}")
    for index, request in enumerate(run.requests):
        key = f"request_{index}"
        lines.extend(
            evidence(key, lambda k=key, r=request: request_lines(k, run, r, analyses))
        )
    lines.extend(
        evidence("first_navigation", lambda: first_navigation_lines(run, analyses))
    )
    lines.extend(evidence("hints", lambda: hint_lines(run, analyses)))
    lines.extend(evidence("tls", lambda: tls_lines(run, capture)))
    lines.extend(evidence("h2", lambda: http2_lines(run, analyses)))
    if http3:
        lines.extend(evidence("h3", lambda: h3_lines(run, capture)))
    return "\n".join(lines) + "\n"


def problems(text: str) -> list[str]:
    """What makes a snapshot partial.

    A timeout, no HTTP/3, a reloaded first navigation, or unparsed parts.
    """
    found = []
    for line in text.splitlines():
        key, _, value = line.partition("=")
        if key.endswith("_error") or (key, value) in PARTIAL_MARKERS:
            found.append(line)
    return found


def split_snapshot(text: str) -> dict[str, str]:
    """Return each complete fixture a snapshot embeds, keyed by file name."""
    sections: dict[str, list[str]] = {}
    for line in text.splitlines():
        prefix, dot, rest = line.partition(".")
        if dot and prefix in DROP_IN_SECTIONS:
            sections.setdefault(DROP_IN_SECTIONS[prefix], []).append(rest)
    return {name: "\n".join(lines) + "\n" for name, lines in sections.items()}


# -- Launch ----------------------------------------------------------------


def launch_plan(
    browser: str,
    executable: Path,
    headless: bool,
    port: int,
    plain_port: int,
    certificate: Certificate,
    *,
    disable_field_trial_config: bool = False,
) -> LaunchPlan:
    """The launch of one run; an Android one opens its page with an intent.

    On Android the resolver rule's 127.0.0.1 becomes the emulator's route to
    host loopback, which carries TCP and UDP alike, and `adb reverse` carries
    the device's own 127.0.0.1 to the listeners that page scripts name.
    """
    android = browser in ANDROID_BROWSERS
    options: dict = {}
    if android:
        options = {
            "android_entry": "intent",
            "android_reverse_ports": (port, plain_port),
        }
    if browser in CHROMIUM_BROWSERS:
        return LaunchPlan(
            browser,
            executable,
            headless,
            (
                "--enable-quic",
                f"--origin-to-force-quic-on={HOSTNAME}:{DECOY_FORCE_QUIC_PORT}",
                # Every other name fails to resolve, so background traffic
                # never leaves the machine; the listener's own address, which
                # `/plain` uses, is left alone.
                f"--host-resolver-rules=MAP {HOSTNAME} {HOST}, MAP * ~NOTFOUND, "
                f"EXCLUDE {HOST}",
                "--ignore-certificate-errors-spki-list="
                + certificate.spki_sha256_base64,
                *(
                    ("--disable-field-trial-config",)
                    if disable_field_trial_config
                    else ()
                ),
            ),
            **options,
        )
    if browser == "opera-android":
        # Opera for Android takes no switches: it opens `localhost` through
        # `adb reverse` and stops at the certificate.
        return LaunchPlan(browser, executable, headless, **options)
    preferences = (
        ("network.dns.localDomains", HOSTNAME),
        ("network.dns.disableIPv6", True),
        ("network.http.http3.enable", True),
        # The overridden test certificate counts as a third-party root,
        # which otherwise makes Firefox close HTTP/3.
        ("network.http.http3.disable_when_third_party_roots_found", False),
    )
    if android:
        # GeckoView takes no profile files, so no certificate override.
        return LaunchPlan(
            browser, executable, headless, firefox_preferences=preferences, **options
        )
    return LaunchPlan(
        "firefox",
        executable,
        headless,
        firefox_preferences=preferences,
        profile_files=(
            ("cert_override.txt", firefox_cert_override(HOSTNAME, port, certificate)),
        ),
    )


def page_url(browser: str, port: int, token: str) -> str:
    host = "localhost" if browser == "opera-android" else HOSTNAME
    return f"https://{host}:{port}/?run={token}"


async def capture_run(args: argparse.Namespace, certificate: Certificate) -> str:
    validate_capture_options(args)
    token = secrets.token_hex(8)
    async with serving(
        certificate,
        token,
        args.observation,
        secure_port=getattr(args, "secure_port", None),
        priority_probe=getattr(args, "priority_probe", False),
    ) as run:
        plan = launch_plan(
            args.browser,
            args.browser_path,
            not args.headful,
            run.port,
            run.plain_port,
            certificate,
            disable_field_trial_config=getattr(
                args, "disable_field_trial_config", False
            ),
        )
        if switches := getattr(args, "browser_switch", None):
            plan = replace(plan, extra_arguments=(*plan.extra_arguments, *switches))
        url = page_url(args.browser, run.port, token)
        async with BrowserDriver(plan, url):
            try:
                await asyncio.wait_for(
                    run.done.wait(), timeout=args.run_timeout + args.observation
                )
            except asyncio.TimeoutError:
                run.timed_out = True
    capture = CaptureMetadata(
        client=CLIENT_NAMES[args.browser],
        client_version=args.client_version,
        operating_system=args.operating_system,
        listen_address=f"tls+quic {HOST}:{run.port} plain {HOST}:{run.plain_port}",
        launch_mode=plan.launch_mode,
        launch_arguments=plan.recorded_arguments(url)
        .replace(certificate.spki_sha256_base64, "<certificate-spki>")
        .replace(f":{run.port}", ":<port>")
        .replace(token, "<token>"),
        firefox_preferences=render_preferences(plan.firefox_preferences) or "none",
        profile_files=",".join(name for name, _ in plan.profile_files) or "none",
    )
    return render_snapshot(run, capture)


async def capture(args: argparse.Namespace) -> int:
    from .alt_svc_race import capture_exception_handler

    validate_capture_options(args)
    with capture_exception_handler():
        certificate = generate_certificate()
        args.output_dir.mkdir(parents=True, exist_ok=True)
        partial = False
        for index in range(1, args.repeat + 1):
            for attempt in range(1, RELOAD_RETRIES + 2):
                began = time.perf_counter()
                text = await capture_run(args, certificate)
                if "=".join(RELOADED) not in text.splitlines():
                    break
                if attempt > RELOAD_RETRIES:
                    # Still a reload: the sample is written, and is partial.
                    break
                # Keep what the browser sent, outside the numbered samples.
                discarded = args.output_dir / f"reloaded-{index}-{attempt}.txt"
                write_text_fixture(discarded, text)
                print(
                    f"run {index}: the browser reloaded its first navigation; "
                    f"kept {discarded} and repeating the run",
                    file=sys.stderr,
                )
            path = args.output_dir / f"snapshot-{index}.txt"
            write_text_fixture(path, text)
            found = problems(text)
            partial |= bool(found)
            print(
                f"run {index}: {time.perf_counter() - began:.1f} s -> {path}",
                *found,
                sep="\n  ",
                file=sys.stderr,
            )
        return 1 if partial and not args.allow_partial else 0


def validate_capture_options(args: argparse.Namespace) -> None:
    validate_secure_port(getattr(args, "secure_port", None))
    if getattr(args, "disable_field_trial_config", False) and args.browser != "chrome":
        raise ValueError("--disable-field-trial-config requires --browser chrome")
    if not 1 <= args.repeat <= MAX_RUNS:
        raise ValueError(f"--repeat must be between 1 and {MAX_RUNS}")

    validate_duration(args.run_timeout, "--run-timeout", positive=True)
    validate_duration(args.observation, "--observation")
    validate_duration(
        args.run_timeout + args.observation, "combined capture wait", positive=True
    )

    validate_metadata_value(args.client_version, "client_version")
    validate_metadata_value(args.operating_system, "operating_system")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--browser", choices=BROWSERS)
    parser.add_argument("--browser-path", type=Path)
    parser.add_argument("--client-version")
    parser.add_argument("--operating-system")
    parser.add_argument("--headful", action="store_true")
    parser.add_argument(
        "--disable-field-trial-config",
        action="store_true",
        help="disable Chrome's compiled-in testing field trials",
    )
    parser.add_argument(
        "--priority-probe",
        action="store_true",
        help="also fetch with high and low priority and load an image, a "
        "script and a stylesheet from the HTTP/3 /next page, as kind `probe`",
    )
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument(
        "--secure-port",
        type=int,
        help="bind TLS and QUIC to this exact loopback port instead of choosing one",
    )
    parser.add_argument("--run-timeout", type=float, default=20.0)
    parser.add_argument("--observation", type=float, default=0.3)
    parser.add_argument(
        "--allow-partial",
        action="store_true",
        help="exit 0 even when a run timed out, missed HTTP/3, or has *_error lines",
    )
    add_browser_switch_option(parser)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument(
        "--split",
        type=Path,
        metavar="SNAPSHOT",
        help="write the complete fixtures a snapshot embeds into --output-dir",
    )
    args = parser.parse_args(argv)
    check_browser_switches(parser, args)
    if args.split is not None:
        args.output_dir.mkdir(parents=True, exist_ok=True)
        for name, body in split_snapshot(args.split.read_text("utf-8")).items():
            write_text_fixture(args.output_dir / name, body)
        return 0
    for option in ("browser", "browser_path", "client_version", "operating_system"):
        if getattr(args, option) is None:
            parser.error(f"--{option.replace('_', '-')} is required")
    try:
        validate_capture_options(args)
    except ValueError as error:
        parser.error(str(error))
    for package, version in SUPPORTED.items():
        if metadata.version(package) != version:
            parser.error(f"{package} {version} is required")
    # Proactor transport shutdown can fail after connection_lost and before
    # detaching the stream from its server, leaving wait_closed pending.
    loop_factory = asyncio.SelectorEventLoop if sys.platform == "win32" else None
    with asyncio.Runner(loop_factory=loop_factory) as runner:
        return runner.run(capture(args))


if __name__ == "__main__":
    sys.exit(main())
