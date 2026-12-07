"""Caller-owned plaintext streams for async HTTP connections."""

from __future__ import annotations

import asyncio
import errno
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from functools import partial
from threading import Lock
from typing import Protocol, TypeAlias
from weakref import WeakValueDictionary

from . import _native
from ._errors import _call


@dataclass(frozen=True, slots=True)
class ConnectTarget:
    """The URL host and effective port, before any TLS or HTTP setup."""

    host: str
    port: int


class AsyncByteStream(Protocol):
    """A plaintext byte stream with independent read and write directions.

    One read and one write can run concurrently on the owning event loop.
    For every new connection, return a fresh stream and transfer ownership to
    Phantom. Phantom closes the stream after the connection is retired.
    If the stream is invalid or already owned, Phantom rejects the result
    without closing it.
    """

    def read(self, maximum: int, /) -> Awaitable[bytes]:
        """Read at most maximum bytes. Return empty bytes only at EOF."""
        ...

    def write(self, data: bytes, /) -> Awaitable[None]:
        """Write all bytes and wait for the stream's flow control."""
        ...

    def write_eof(self) -> Awaitable[None]:
        """Close the write direction while allowing reads to continue."""
        ...

    def aclose(self) -> Awaitable[None]:
        """Close the complete stream and wait for cleanup."""
        ...


_Connect: TypeAlias = Callable[
    [ConnectTarget],
    Awaitable[AsyncByteStream | tuple[asyncio.StreamReader, asyncio.StreamWriter]],
]


class AsyncTcpConnector:
    """Open plaintext streams for one or more async clients.

    A client's callbacks run on the event loop that first uses its connector.
    Keep the loop running through client shutdown so streams can settle.
    max_concurrent bounds concurrent opening callbacks per client. Callbacks
    should unwind on cancellation. Late streams that can be adopted are closed.
    """

    def __init__(self, connect: _Connect, *, max_concurrent: int = 8) -> None:
        if not callable(connect):
            raise TypeError("connect must be an async callable")
        if type(max_concurrent) is not int or not 1 <= max_concurrent <= 1024:
            raise ValueError("max_concurrent must be an integer between 1 and 1024")
        self._native = _call(
            _native.NativeTcpConnector, _Callbacks(connect).dispatch, max_concurrent
        )


class _AsyncioStream:
    def __init__(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self._reader = reader
        self._writer = writer

    async def read(self, maximum: int, /) -> bytes:
        return await self._reader.read(maximum)

    async def write(self, data: bytes, /) -> None:
        self._writer.write(data)
        await self._writer.drain()

    async def write_eof(self) -> None:
        if not self._writer.can_write_eof():
            raise OSError(errno.EOPNOTSUPP, "stream does not support write EOF")
        await self._writer.drain()
        self._writer.write_eof()

    async def aclose(self) -> None:
        self._writer.close()
        await self._writer.wait_closed()


class _Stream:
    def __init__(self, stream: AsyncByteStream, identities: tuple[int, ...]) -> None:
        self._stream = stream
        self._identities = identities
        self._active: set[asyncio.Task[object]] = set()
        self._closing = False
        self._closed = asyncio.Event()

    @contextmanager
    def _io(self) -> Iterator[None]:
        if self._closing:
            raise OSError(errno.EBADF, "stream is closed")
        task = asyncio.current_task()
        if task is None:
            raise RuntimeError("stream I/O has no owning task")
        self._active.add(task)
        try:
            yield
        finally:
            self._active.remove(task)

    async def read(self, maximum: int, /) -> bytes:
        with self._io():
            data = await self._stream.read(maximum)
            if type(data) is not bytes:
                raise TypeError("stream read must return bytes")
            if len(data) > maximum:
                raise ValueError("stream read exceeded the requested size")
            return data

    async def write(self, data: bytes, /) -> None:
        with self._io():
            completion: Awaitable[object] = self._stream.write(data)
            if await completion is not None:
                raise TypeError("stream write must return None after writing all bytes")

    async def write_eof(self) -> None:
        with self._io():
            await self._stream.write_eof()

    async def aclose(self) -> None:
        if self._closing:
            await self._closed.wait()
            return
        self._closing = True
        try:
            if self._active:
                await asyncio.gather(*self._active, return_exceptions=True)
            await self._stream.aclose()
        finally:
            with _STREAM_CLAIMS_LOCK:
                for identity in self._identities:
                    del _STREAM_CLAIMS[identity]
            self._closed.set()


_STREAM_CLAIMS: WeakValueDictionary[int, _Stream] = WeakValueDictionary()
_STREAM_CLAIMS_LOCK = Lock()


def _claim(
    result: AsyncByteStream | tuple[asyncio.StreamReader, asyncio.StreamWriter],
) -> _Stream:
    stream: AsyncByteStream
    identities: tuple[int, ...]
    if isinstance(result, tuple):
        if len(result) != 2:
            raise TypeError(
                "connect must return a byte stream or an asyncio stream pair"
            )
        reader, writer = result
        if not isinstance(reader, asyncio.StreamReader) or not isinstance(
            writer, asyncio.StreamWriter
        ):
            raise TypeError(
                "connect must return a byte stream or an asyncio stream pair"
            )
        if writer.get_extra_info("ssl_object") is not None or writer.is_closing():
            raise ValueError("connect must return an open plaintext stream")
        stream = _AsyncioStream(reader, writer)
        identities = (id(reader), id(writer))
    else:
        if any(
            not callable(getattr(result, method, None))
            for method in ("read", "write", "write_eof", "aclose")
        ):
            raise TypeError(
                "connect must return a byte stream or an asyncio stream pair"
            )
        stream = result
        identities = (id(result),)
    owned = _Stream(stream, identities)
    with _STREAM_CLAIMS_LOCK:
        if any(identity in _STREAM_CLAIMS for identity in identities):
            raise ValueError("connect must return a fresh stream")
        for identity in identities:
            _STREAM_CLAIMS[identity] = owned
    return owned


class _Operation(Protocol):
    @property
    def cancelled(self) -> bool: ...

    def set_cancel(self, cancel: Callable[[], object], /) -> None: ...
    def complete(self, result: object, /) -> None: ...
    def fail(self, error: BaseException, /) -> None: ...


class _Callbacks:
    def __init__(self, connect: _Connect) -> None:
        self._connect = connect
        self._tasks: set[asyncio.Task[None]] = set()

    def dispatch(self, operation: _Operation, kind: str, *args: object) -> None:
        coroutine = self._run(operation, kind, args)
        try:
            task = asyncio.create_task(coroutine)
        except BaseException as error:
            coroutine.close()
            operation.fail(error)
            return
        self._tasks.add(task)
        task.add_done_callback(partial(self._finished, operation))
        operation.set_cancel(task.cancel)

    def _finished(self, operation: _Operation, task: asyncio.Task[None]) -> None:
        self._tasks.discard(task)
        if task.cancelled():
            operation.fail(asyncio.CancelledError())
            return
        # Retrieve exceptions raised by the native completion itself.
        task.result()

    async def _run(
        self, operation: _Operation, kind: str, args: tuple[object, ...]
    ) -> None:
        try:
            if operation.cancelled:
                raise asyncio.CancelledError
            result: object = None
            match kind, args:
                case "open", (str() as host, int() as port):
                    result = _claim(await self._connect(ConnectTarget(host, port)))
                case "read", (_Stream() as stream, int() as maximum):
                    result = await stream.read(maximum)
                case "write", (_Stream() as stream, bytes() as data):
                    await stream.write(data)
                case "write_eof", (_Stream() as stream,):
                    await stream.write_eof()
                case "close", (_Stream() as stream,):
                    await stream.aclose()
                case _:
                    raise RuntimeError("invalid native connector operation")
        except BaseException as error:
            operation.fail(error)
        else:
            operation.complete(result)
