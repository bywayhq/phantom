"""Record the packet numbers a Chromium browser's QUIC client sends.

An aioquic server on loopback decrypts the client's packets and writes each
one's space, number and encoded number length, in arrival order. With
``--silent`` the server sends nothing back, so the client's probe timeouts
are recorded too. `python -m scripts.capture.quic_packet_numbers --help`.
"""

import argparse
import asyncio
import tempfile
import time
from pathlib import Path

from .fixture_file import write_text_fixture
from .http2_session import HOSTNAME, generate_certificate

FORMAT = "phantom-quic-packet-numbers-v1"
# Packets kept from each connection.
KEPT = 12
SPACES = ("Initial", "0-RTT", "Handshake", "Retry")


async def record(args: argparse.Namespace) -> str:
    from aioquic.asyncio import QuicConnectionProtocol, serve
    from aioquic.h3.connection import H3Connection
    from aioquic.h3.events import HeadersReceived
    from aioquic.quic import crypto
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.connection import QuicConnection
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    connections: dict[int, list[str]] = {}
    current: list[int] = []
    receive = QuicConnection.receive_datagram
    decrypt = crypto.CryptoContext.decrypt_packet

    def receive_datagram(self, *arguments, **keywords):
        current[:] = [id(self)]
        return receive(self, *arguments, **keywords)

    def decrypt_packet(self, *arguments):
        result = decrypt(self, *arguments)
        header, number = result[0], result[2]
        space = SPACES[(header[0] >> 4) & 3] if header[0] & 0x80 else "1-RTT"
        connections.setdefault(current[0], []).append(
            f"space:{space},number:{number},length:{(header[0] & 3) + 1}"
        )
        return result

    class Page(QuicConnectionProtocol):
        http = None

        def quic_event_received(self, event):
            self.http = self.http or H3Connection(self._quic)
            for received in self.http.handle_event(event):
                if isinstance(received, HeadersReceived):
                    self.http.send_headers(received.stream_id, [(b":status", b"200")])
                    self.http.send_data(received.stream_id, b"ok", True)
            self.transmit()

    certificate = generate_certificate()
    configuration = QuicConfiguration(is_client=False, alpn_protocols=["h3"])
    configuration.certificate = x509.load_pem_x509_certificate(
        certificate.certificate_pem
    )
    configuration.private_key = serialization.load_pem_private_key(
        certificate.private_key_pem, None
    )
    QuicConnection.receive_datagram = receive_datagram
    crypto.CryptoContext.decrypt_packet = decrypt_packet
    captured_at = int(time.time())
    try:
        server = await serve(
            "127.0.0.1", 0, configuration=configuration, create_protocol=Page
        )
        port = server._transport.get_extra_info("sockname")[1]
        if args.silent:
            server._transport.sendto = lambda *_arguments: None
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
            browser = await asyncio.create_subprocess_exec(
                args.browser_path,
                "--headless=new",
                f"--user-data-dir={profile}",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-background-networking",
                "--disable-component-update",
                "--use-mock-keychain",
                "--no-proxy-server",
                "--enable-quic",
                f"--origin-to-force-quic-on={HOSTNAME}:{port}",
                f"--host-resolver-rules=MAP {HOSTNAME} 127.0.0.1, "
                "MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
                "--ignore-certificate-errors-spki-list="
                + certificate.spki_sha256_base64,
                f"https://{HOSTNAME}:{port}/",
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            try:
                await asyncio.sleep(args.seconds)
            finally:
                browser.terminate()
                await asyncio.wait_for(browser.wait(), 30)
        server.close()
    finally:
        QuicConnection.receive_datagram = receive
        crypto.CryptoContext.decrypt_packet = decrypt

    lines = [
        f"format={FORMAT}",
        f"captured_at_unix={captured_at}",
        f"client={args.client}",
        f"client_version={args.client_version}",
        f"operating_system={args.operating_system}",
        "launch_mode=headless",
        f"server={'silent' if args.silent else 'answers'}",
        f"quic_connection_count={len(connections)}",
    ]
    for index, packets in enumerate(connections.values()):
        lines.extend(
            f"quic_connection_{index}_packet_{position}={packet}"
            for position, packet in enumerate(packets[:KEPT])
        )
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--browser-path", required=True)
    parser.add_argument("--client", default="Google Chrome")
    parser.add_argument("--client-version", required=True)
    parser.add_argument("--operating-system", required=True)
    parser.add_argument("--silent", action="store_true")
    parser.add_argument("--seconds", type=float, default=8.0)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    write_text_fixture(args.output, asyncio.run(record(args)))


if __name__ == "__main__":
    main()
