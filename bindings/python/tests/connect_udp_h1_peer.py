"""Loopback TLS Upgrade peer relaying CONNECT-UDP DATAGRAM capsules."""

import asyncio
import contextlib
import ssl

from test_settings_transport import FIXTURES

AUTHORIZATION = b"Basic dXNlcjpwYXNz"
UPGRADED = (
    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
    b"Upgrade: connect-udp\r\nCapsule-Protocol: ?1\r\n\r\n"
)
CHALLENGE = (
    b"HTTP/1.1 407 Proxy Authentication Required\r\n"
    b'Proxy-Authenticate: Basic realm="loopback"\r\n'
    b"Content-Length: 0\r\nConnection: close\r\n\r\n"
)
MAX_DATAGRAM = 8192
DISCONNECTS = (ConnectionAbortedError, ConnectionResetError, BrokenPipeError)


async def read_varint(reader):
    first = (await reader.readexactly(1))[0]
    width = 1 << (first >> 6)
    trailing = await reader.readexactly(width - 1)
    return int.from_bytes(bytes((first & 0x3F,)) + trailing, "big")


class DatagramRelay(asyncio.DatagramProtocol):
    def __init__(self, writer, failures):
        self.writer = writer
        self.failures = failures

    def datagram_received(self, data, _):
        if self.writer.is_closing():
            return
        if len(data) > MAX_DATAGRAM:
            self.failures.append(AssertionError("response datagram exceeded the bound"))
            self.writer.close()
            return
        size = len(data) + 1
        length = (size | 0x4000).to_bytes(2, "big") if size >= 64 else bytes((size,))
        self.writer.write(b"\x00" + length + b"\x00" + data)

    def error_received(self, error):
        self.failures.append(error)
        self.writer.close()


class ConnectUdpH1Peer:
    def __init__(self, origin_port):
        self.origin = ("127.0.0.1", origin_port)
        self.target = f"/.well-known/masque/udp/127.0.0.1/{origin_port}/".encode()
        self.requests = []
        self.failures = []
        self.sends = 0
        self.active = {}

    async def __aenter__(self):
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(FIXTURES / "certificate.pem", FIXTURES / "key.pem")
        tls.set_alpn_protocols(["http/1.1"])
        self.server = await asyncio.start_server(
            self.handle, "127.0.0.1", 0, ssl=tls, ssl_handshake_timeout=5
        )
        port = self.server.sockets[0].getsockname()[1]
        self.template = (
            f"https://127.0.0.1:{port}/.well-known/masque/udp/"
            "{target_host}/{target_port}/"
        )
        return self

    async def __aexit__(self, _, error, __):
        self.server.close()
        pending = tuple(self.active.items())
        for _, writer in pending:
            writer.close()
        await self.server.wait_closed()
        await asyncio.wait_for(
            asyncio.gather(*(task for task, _ in pending)), timeout=5
        )
        if error is None and self.failures:
            raise AssertionError(f"CONNECT-UDP peer failures: {self.failures!r}")

    async def handle(self, reader, writer):
        task = asyncio.current_task()
        self.active[task] = writer
        relay = None
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            request, *headers = head[:-4].split(b"\r\n")
            alpn = writer.get_extra_info("ssl_object").selected_alpn_protocol()
            fields = [
                (name.lower(), value.strip())
                for name, _, value in (line.partition(b":") for line in headers)
            ]
            self.requests.append((alpn, request, fields))
            if request != b"GET " + self.target + b" HTTP/1.1":
                raise AssertionError("unexpected CONNECT-UDP request target")
            if dict(fields).get(b"proxy-authorization") != AUTHORIZATION:
                writer.write(CHALLENGE)
                await writer.drain()
                return
            loop = asyncio.get_running_loop()
            for attempt in range(4):
                try:
                    relay, _ = await loop.create_datagram_endpoint(
                        lambda: DatagramRelay(writer, self.failures),
                        local_addr=("127.0.0.1", 0),
                        remote_addr=self.origin,
                    )
                    break
                except OSError as error:
                    # Windows moves past a reserved block after a failed port-0 bind.
                    if getattr(error, "winerror", None) != 10055 or attempt == 3:
                        raise
            writer.write(UPGRADED)
            await writer.drain()
            while True:
                capsule_type = await read_varint(reader)
                size = await read_varint(reader)
                if size > MAX_DATAGRAM + 1:
                    raise AssertionError("request capsule exceeded the bound")
                data = await reader.readexactly(size)
                if capsule_type != 0 or data[:1] != b"\x00":
                    raise AssertionError(
                        "expected a DATAGRAM capsule with context zero"
                    )
                relay.sendto(data[1:])
                self.sends += 1
        except asyncio.IncompleteReadError as error:
            if error.partial:
                self.failures.append(error)
        except DISCONNECTS:
            pass
        except Exception as error:
            self.failures.append(error)
        finally:
            if relay is not None:
                relay.close()
            writer.close()
            try:
                with contextlib.suppress(*DISCONNECTS):
                    await writer.wait_closed()
            except Exception as error:
                self.failures.append(error)
            finally:
                self.active.pop(task, None)
