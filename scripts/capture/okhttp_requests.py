"""Record the requests OkHttp on an Android emulator sends to a loopback server.

The tool starts the app in `android/okhttp` through adb and serves it over TLS
with a throwaway certificate. For each connection it keeps the ClientHello
records and the decrypted bytes the client sent, then writes the HTTP/1.1
request heads, or the HTTP/2 SETTINGS, window updates and HPACK
representations read from them.

With `--reconnect` the app drops its pooled connection after each request, so
later ClientHellos show whether it offers the server's session ticket. The
server uses the platform's TLS 1.3, ALPN `h2` or `http/1.1` only.
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import subprocess
import time
from pathlib import Path

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import StreamEnded

from .fixture_file import write_text_fixture
from .http2_analysis import analyze_http2
from .http2_session import (
    HOSTNAME,
    ConnectionRecord,
    TlsChannel,
    generate_certificate,
    server_context,
)

FORMAT = "phantom-okhttp-requests-v1"
PACKAGE = "test.phantom.okhttpcapture"
EMULATOR_HOST_LOOPBACK = "10.0.2.2"
ALPN = {"h2": "h2", "h1": "http/1.1"}
RESPONSE_BODY = b"ok"
MAX_WIRE = 256 * 1024
SETTLE_SECONDS = 1.0


class RecordingChannel(TlsChannel):
    """A channel that also keeps the client's TLS records as they arrived."""

    def __init__(self, *args) -> None:
        super().__init__(*args)
        self.hello = bytearray()
        self.wire = bytearray()
        # How the client ended the connection: with a `close_notify` alert,
        # by ending the TCP stream without one, or not while it was served.
        self.close = "open"
        self.stream_ended = False

    async def read_raw(self) -> bytes:
        data = await super().read_raw()
        if len(self.wire) + len(data) > MAX_WIRE:
            raise ValueError("connection exceeds the capture limit")
        self.wire.extend(data)
        self.stream_ended = not data
        if not self.record.client_hello.complete:
            self.hello.extend(data)
        return data

    async def read(self) -> bytes:
        data = await super().read()
        if not data:
            self.close = "tcp_end" if self.stream_ended else "close_notify"
        return data


def record_lengths(wire: bytes) -> str:
    """List each TLS record's content type and length, in arrival order."""
    records = []
    offset = 0
    while offset + 5 <= len(wire):
        length = int.from_bytes(wire[offset + 3 : offset + 5], "big")
        records.append(f"{wire[offset]}:{length}")
        offset += 5 + length
    return ",".join(records)


async def serve_http1(channel: TlsChannel, done: asyncio.Semaphore) -> None:
    buffered = bytearray()
    while data := await channel.read():
        buffered.extend(data)
        while b"\r\n\r\n" in buffered:
            head, _, rest = buffered.partition(b"\r\n\r\n")
            buffered = bytearray(rest)
            await channel.write(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n" + RESPONSE_BODY
            )
            done.release()


async def serve_http2(channel: TlsChannel, done: asyncio.Semaphore) -> None:
    connection = H2Connection(H2Configuration(client_side=False))
    connection.initiate_connection()
    await channel.write(connection.data_to_send())
    while data := await channel.read():
        for event in connection.receive_data(data):
            if isinstance(event, StreamEnded):
                connection.send_headers(
                    event.stream_id, [(":status", "200"), ("content-length", "2")]
                )
                connection.send_data(event.stream_id, RESPONSE_BODY, end_stream=True)
                done.release()
        await channel.write(connection.data_to_send())


def request_lines(prefix: str, protocol: str, record: ConnectionRecord) -> list[str]:
    received = b"".join(data for _, data in record.client_chunks)
    lines = [f"{prefix}_client_hex={received.hex()}"]
    if protocol == "h1":
        for index, head in enumerate(received.split(b"\r\n\r\n")[:-1]):
            request, *fields = head.decode("ascii").split("\r\n")
            lines.append(f"{prefix}_request_{index}_line={request}")
            lines += [
                f"{prefix}_request_{index}_field_{position}={field}"
                for position, field in enumerate(fields)
            ]
        return lines
    analysis = analyze_http2(record)
    for index, frame in enumerate(
        frame for frame in analysis.frames if frame.direction == "client"
    ):
        lines.append(
            f"{prefix}_frame_{index}={frame.type_name},flags:{frame.flags:#04x},"
            f"stream:{frame.stream_id},payload:{frame.payload.hex()}"
        )
    for block in analysis.client_headers:
        stream = f"{prefix}_stream_{block.stream_id}"
        lines.append(f"{stream}_priority={'present' if block.priority else 'none'}")
        for position, item in enumerate(block.fields):
            if item.name is None:
                lines.append(f"{stream}_field_{position}=size_update,{item.index}")
                continue
            lines.append(
                f"{stream}_field_{position}={item.name.decode('ascii')}: "
                f"{item.value.decode('ascii')} [{item.representation},"
                f"index:{item.index},name_huffman:{item.name_huffman},"
                f"value_huffman:{item.value_huffman}]"
            )
    return lines


def adb(args: argparse.Namespace, *command: str) -> None:
    subprocess.run(
        [args.adb, "-s", args.serial, "shell", *command],
        check=True,
        capture_output=True,
        timeout=60,
    )


async def capture(args: argparse.Namespace) -> None:
    address = ipaddress.ip_address(args.listen)
    if not address.is_loopback:
        raise SystemExit("the capture listener must be loopback")
    certificate = generate_certificate()
    context = server_context(certificate)
    context.set_alpn_protocols([ALPN[args.protocol]])
    records: list[ConnectionRecord] = []
    served = asyncio.Semaphore(0)
    failures: list[BaseException] = []
    writers: set[asyncio.StreamWriter] = set()
    channels: dict[int, RecordingChannel] = {}

    async def accept(reader, writer) -> None:
        record = ConnectionRecord("tls", time.monotonic())
        records.append(record)
        writers.add(writer)
        channel = RecordingChannel(context, reader, writer, record, time.monotonic)
        channels[len(records) - 1] = channel
        try:
            await channel.handshake()
            serve = serve_http2 if args.protocol == "h2" else serve_http1
            await serve(channel, served)
        except ConnectionError:
            pass
        except Exception as error:
            failures.append(error)
        finally:
            writers.discard(writer)
            writer.close()

    server = await asyncio.start_server(accept, args.listen, 0)
    port = server.sockets[0].getsockname()[1]
    url = f"https://{HOSTNAME}:{port}/phantom-probe"
    command = [
        "am", "start", "-W", "-n", f"{PACKAGE}/.CaptureActivity",
        "--es", "url", url,
        "--ei", "requests", str(args.requests),
        "--ez", "trust_all", "true",
        "--ez", "close", str(args.reconnect).lower(),
    ]  # fmt: skip
    try:
        await asyncio.to_thread(adb, args, "am", "force-stop", PACKAGE)
        await asyncio.to_thread(adb, args, *command)
        async with asyncio.timeout(args.timeout):
            for _ in range(args.requests):
                await served.acquire()
        # Let the app close what it dropped before it is stopped.
        await asyncio.sleep(SETTLE_SECONDS)
        closes = {index: channel.close for index, channel in channels.items()}
    except TimeoutError:
        raise failures[0] if failures else TimeoutError("no request arrived") from None
    finally:
        await asyncio.to_thread(adb, args, "am", "force-stop", PACKAGE)
        server.close()
        for writer in list(writers):
            writer.close()
        await server.wait_closed()
    if failures:
        raise failures[0]

    lines = [
        f"format={FORMAT}",
        f"captured_at_unix={int(time.time())}",
        "client=OkHttp",
        f"client_version={args.client_version}",
        f"operating_system={args.operating_system}",
        f"hostname={HOSTNAME}",
        f"listen_address={args.listen}:{port}",
        f"emulator_route={EMULATOR_HOST_LOOPBACK}",
        "launch_mode=android-app",
        f"launch_arguments={' '.join(command)}",
        f"protocol={ALPN[args.protocol]}",
        f"requests={args.requests}",
        f"reconnect={str(args.reconnect).lower()}",
        f"connection_count={len(records)}",
    ]
    for index, record in enumerate(records):
        prefix = f"connection_{index}"
        channel = channels[index]
        lines.append(f"{prefix}_client_hello_records_hex={channel.hello.hex()}")
        lines.append(f"{prefix}_client_records={record_lengths(channel.wire)}")
        lines.append(f"{prefix}_client_close={closes[index]}")
        lines.append(f"{prefix}_alpn={record.alpn}")
        lines += request_lines(prefix, args.protocol, record)
    write_text_fixture(args.output, "\n".join(lines) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--adb", required=True)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--protocol", choices=sorted(ALPN), required=True)
    parser.add_argument("--requests", type=int, default=3, choices=range(1, 9))
    parser.add_argument("--reconnect", action="store_true")
    parser.add_argument("--listen", default="127.0.0.1")
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--client-version", required=True)
    parser.add_argument("--operating-system", required=True)
    parser.add_argument("--output", type=Path, required=True)
    asyncio.run(capture(parser.parse_args()))


if __name__ == "__main__":
    main()
