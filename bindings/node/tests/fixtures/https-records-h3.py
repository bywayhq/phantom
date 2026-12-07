"""Serve HTTPS over TCP and QUIC on one loopback port for record discovery."""

import asyncio
import base64
import errno
import json
import os
import ssl
import sys
from contextlib import suppress
from datetime import datetime, timedelta, timezone
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def identities(host, directory):
    ca_key = ec.generate_private_key(ec.SECP256R1())
    server_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Phantom Test CA")])
    server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    now = datetime.now(timezone.utc)

    def certificate(subject, key, ca):
        return (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(
                x509.BasicConstraints(ca=ca, path_length=None), critical=True
            )
        )

    root = certificate(ca_name, ca_key, True).sign(ca_key, hashes.SHA256())
    leaf = (
        certificate(server_name, server_key, False)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    cert_path = directory / "certificate.pem"
    key_path = directory / "key.pem"
    cert_path.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        server_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return root.public_bytes(serialization.Encoding.DER), cert_path, key_path


class QuicOrigin(QuicConnectionProtocol):
    def __init__(self, *args, host, fail, **kwargs):
        super().__init__(*args, **kwargs)
        self.host = host
        self.fail = fail
        self.http = None

    def connection_made(self, transport):
        super().connection_made(transport)
        port = transport.get_extra_info("sockname")[1]
        self.authority = f"{self.host}:{port}".encode("ascii")

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated):
            self.http = H3Connection(self._quic)
        if self.http is None:
            return
        try:
            for message in self.http.handle_event(event):
                if not isinstance(message, HeadersReceived):
                    continue
                fields = dict(message.headers)
                if (
                    fields.get(b":method") != b"GET"
                    or fields.get(b":path") != b"/probe"
                    or fields.get(b":authority") != self.authority
                    or b"alt-used" in fields
                ):
                    raise ValueError("unexpected HTTP/3 origin request")
                self.http.send_headers(
                    message.stream_id,
                    [(b":status", b"200"), (b"content-length", b"4")],
                )
                self.http.send_data(message.stream_id, b"quic", end_stream=True)
                self.transmit()
        except Exception as error:
            self.fail(error)
            self.close(error_code=0x102)


async def bind_pair(tcp_handler, tls, quic, host, fail):
    create_protocol = partial(QuicOrigin, host=host, fail=fail)
    for attempt in range(16):
        # Spread fallbacks below the ephemeral range, as in shared_port.rs.
        # Consecutive UDP ephemeral ports can share a Windows TCP exclusion.
        candidate = (
            0 if attempt == 0 else 20_000 + (os.getpid() + 7919 * attempt) % 12_768
        )
        udp = None
        try:
            udp = await serve(
                "127.0.0.1",
                candidate,
                configuration=quic,
                create_protocol=create_protocol,
            )
            port = udp._transport.get_extra_info("sockname")[1]
            tcp = await asyncio.start_server(tcp_handler, "127.0.0.1", port, ssl=tls)
            return tcp, udp, port
        except OSError as error:
            if udp is not None:
                udp.close()
            unavailable = error.errno in {errno.EADDRINUSE, errno.EACCES, errno.ENOBUFS}
            unavailable |= getattr(error, "winerror", None) in {10013, 10048, 10055}
            if not unavailable or attempt == 15:
                raise


async def run(host, directory):
    root, certificate, key = identities(host, directory)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.set_alpn_protocols(["http/1.1"])
    tls.load_cert_chain(certificate, key)
    quic = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    quic.load_cert_chain(certificate, key)
    failure = asyncio.get_running_loop().create_future()

    def fail(error):
        if not failure.done():
            failure.set_result(error)

    async def tcp_handler(reader, writer):
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            if not head.startswith(b"GET /probe HTTP/1.1\r\n"):
                raise ValueError("unexpected TCP origin request")
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\ntcp"
            )
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        except Exception as error:
            fail(error)
        finally:
            writer.close()
            with suppress(ConnectionError):
                await writer.wait_closed()

    tcp, udp, port = await bind_pair(tcp_handler, tls, quic, host, fail)
    print(
        json.dumps({"port": port, "rootDer": base64.b64encode(root).decode("ascii")}),
        flush=True,
    )
    stopped = asyncio.create_task(asyncio.to_thread(sys.stdin.readline))
    try:
        await asyncio.wait({stopped, failure}, return_when=asyncio.FIRST_COMPLETED)
        if failure.done():
            raise failure.result()
    finally:
        udp.close()
        tcp.close()
        await tcp.wait_closed()


if __name__ == "__main__":
    with TemporaryDirectory(prefix="phantom-node-discovery-") as directory:
        # The Windows proactor can stall while closing the TLS and UDP transports.
        loop_factory = asyncio.SelectorEventLoop if sys.platform == "win32" else None
        with asyncio.Runner(loop_factory=loop_factory) as runner:
            runner.run(run(sys.argv[1], Path(directory)))
