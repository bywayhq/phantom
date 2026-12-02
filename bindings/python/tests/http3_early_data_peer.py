"""Independent loopback HTTP/3 peer with tickets and 0-RTT observations."""

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import HandshakeCompleted, ProtocolNegotiated
from aioquic.quic.logger import QuicLogger

sys.path.insert(0, str(Path(os.environ["PHANTOM_H3_PEER_SCRIPT"]).resolve().parent))
from aioquic_versions import serve_past_reserved_ports  # noqa: E402
from binding_events_h3 import stop_command  # noqa: E402
from loopback_tls import generate_loopback_certificate  # noqa: E402


class Protocol(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.trace = self._quic._quic_logger
        self.http = None
        self.handshake = None
        self.handshake_complete = asyncio.Event()
        self.request = None

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated):
            self.http = H3Connection(self._quic)
        if isinstance(event, HandshakeCompleted):
            self.handshake = event.session_resumed, event.early_data_accepted
            self.handshake_complete.set()
        if self.http is None:
            return
        for message in self.http.handle_event(event):
            if isinstance(message, HeadersReceived):
                fields = dict(message.headers)
                if self.request is not None or fields[b":method"] != b"GET":
                    raise AssertionError("expected one GET per HTTP/3 connection")
                self.request = fields[b":path"].decode("ascii"), message.stream_id
                self.http.send_headers(message.stream_id, [(b":status", b"200")])
                self.http.send_data(message.stream_id, b"ok", end_stream=True)
                self.transmit()

    def receipt(self):
        path, stream_id = self.request
        resumed, accepted = self.handshake
        early_stream = any(
            frame["frame_type"] == "stream"
            and frame["stream_id"] == stream_id
            and frame["raw"]["length"] > 0
            for event in self.trace.to_dict()["events"]
            if event["name"] == "quic:packet_received"
            and event["data"]["header"]["packet_type"] == "0RTT"
            for frame in event["data"]["frames"]
        )
        return {
            "path": path,
            "resumed": resumed,
            "accepted": accepted,
            "early_stream": early_stream,
        }


async def run(directory):
    certificate = generate_loopback_certificate(directory)
    configuration = QuicConfiguration(
        is_client=False, alpn_protocols=H3_ALPN, quic_logger=QuicLogger()
    )
    configuration.load_cert_chain(
        certificate.certificate_pem, certificate.private_key_pem
    )
    tickets = {}
    protocols = []
    failure = asyncio.get_running_loop().create_future()

    def new_protocol(*args, **kwargs):
        if len(protocols) == 8:
            raise AssertionError("unexpected additional QUIC connection")
        protocol = Protocol(*args, **kwargs)
        protocols.append(protocol)
        return protocol

    def failed_callback(_, context):
        if not failure.done():
            failure.set_result(
                context.get("exception") or RuntimeError(context["message"])
            )

    loop = asyncio.get_running_loop()
    loop.set_exception_handler(failed_callback)
    server = await serve_past_reserved_ports(
        lambda: serve(
            "127.0.0.1",
            0,
            configuration=configuration,
            create_protocol=new_protocol,
            session_ticket_fetcher=lambda key: tickets.pop(key, None),
            session_ticket_handler=lambda ticket: tickets.__setitem__(
                ticket.ticket, ticket
            ),
        )
    )
    command = stop_command()
    try:
        port = server._transport.get_extra_info("sockname")[1]
        (directory / "port").write_text(str(port), encoding="ascii")
        print("ready", flush=True)
        done, _ = await asyncio.wait(
            (command, failure), timeout=30, return_when=asyncio.FIRST_COMPLETED
        )
        if failure in done:
            raise failure.result()
        if command not in done or command.result().strip() != "stop":
            raise TimeoutError("missing controlled shutdown")
        await asyncio.wait_for(
            asyncio.gather(*(p.handshake_complete.wait() for p in protocols)), 5
        )
        (directory / "result.json").write_text(
            json.dumps([protocol.receipt() for protocol in protocols]), encoding="ascii"
        )
    finally:
        command.cancel()
        server.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    asyncio.run(run(parser.parse_args().directory))
