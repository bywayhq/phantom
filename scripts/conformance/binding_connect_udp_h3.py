"""Serve controlled HTTP/3 responses behind the Go binding CONNECT-UDP peer."""

import argparse
import asyncio
import base64
import json
from pathlib import Path

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated
from aioquic_versions import serve_past_reserved_ports
from loopback_tls import generate_loopback_certificate


def write_json(path, value):
    temporary = path.with_suffix(".next")
    temporary.write_text(json.dumps(value), encoding="utf-8")
    temporary.replace(path)


class Origin(QuicConnectionProtocol):
    def __init__(self, *args, record, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = None
        self.record = record

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated):
            self.http = H3Connection(self._quic)
        if self.http is None:
            return
        for message in self.http.handle_event(event):
            if not isinstance(message, HeadersReceived):
                continue
            headers = dict(message.headers)
            method = headers.get(b":method", b"").decode("ascii")
            path = headers.get(b":path", b"").decode("ascii")
            last_id = headers.get(b"last-event-id", b"").decode("ascii")
            self.record(
                {
                    "method": method,
                    "path": path,
                    "last_event_id": last_id,
                    "has_proxy_authorization": b"proxy-authorization" in headers,
                }
            )
            status, content, body = b"404", b"text/plain", b""
            if method == "GET":
                if path == "/resource":
                    status, body = b"200", b"via-proxy"
                elif path == "/stream":
                    status, content, body = (
                        b"200",
                        b"text/event-stream",
                        b"data: via-proxy\n\n",
                    )
                elif path == "/events" and not last_id:
                    status, content, body = (
                        b"200",
                        b"text/event-stream",
                        b"id: first\nretry: 0\ndata: via-proxy\n\n",
                    )
                elif path == "/events" and last_id == "first":
                    status = b"204"
            self.http.send_headers(
                message.stream_id,
                [(b":status", status), (b"content-type", content)],
                end_stream=not body,
            )
            if body:
                self.http.send_data(message.stream_id, body, end_stream=True)
            self.transmit()


async def run(directory):
    certificate = generate_loopback_certificate(directory)
    configuration = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    configuration.load_cert_chain(
        certificate.certificate_pem, certificate.private_key_pem
    )
    requests = []
    ledger = directory / "origin.json"
    write_json(ledger, requests)

    def record(request):
        requests.append(request)
        write_json(ledger, requests)

    server = await serve_past_reserved_ports(
        lambda: serve(
            "127.0.0.1",
            0,
            configuration=configuration,
            create_protocol=lambda *a, **kw: Origin(*a, record=record, **kw),
        )
    )
    try:
        port = server._transport.get_extra_info("sockname")[1]
        write_json(
            directory / "ready.json",
            {
                "port": port,
                "root_der": base64.b64encode(certificate.root_der.read_bytes()).decode(
                    "ascii"
                ),
            },
        )
        stopped = asyncio.Event()
        loop = asyncio.get_running_loop()

        def check_stop():
            if (directory / "stop").exists():
                stopped.set()
            else:
                loop.call_later(0.02, check_stop)

        check_stop()
        await stopped.wait()
    finally:
        server.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    asyncio.run(run(parser.parse_args().directory))
