"""Single-producer request bodies with explicit bounded replay and trailers."""

import inspect
import sys
from _thread import LockType
from collections.abc import AsyncIterable, Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from threading import Lock
from typing import TypeAlias

from . import _upload
from ._request import _Headers, _NativeField, _request_fields

_TrailerCallback: TypeAlias = Callable[[], _Headers | Awaitable[_Headers]]


@dataclass(frozen=True, slots=True, init=False, eq=False)
class StreamingBody:
    """An iterable consumed by one logical request.

    replay_limit bounds the data bytes Rust keeps for a later attempt. When
    the limit is exceeded, the first attempt can still send the whole body.
    Supply trailer_names and trailers together. The callback runs once after
    exhaustion and its fields follow the wire order declared by trailer_names.
    """

    replay_limit: int | None
    trailer_names: tuple[str, ...] = field(repr=False)
    _source: Iterable[bytes] | AsyncIterable[bytes] = field(repr=False)
    _trailers: _TrailerCallback | None = field(repr=False)
    _claimed: LockType = field(repr=False)

    def __init__(
        self,
        source: Iterable[bytes] | AsyncIterable[bytes],
        *,
        replay_limit: int | None = None,
        trailer_names: Iterable[str] = (),
        trailers: _TrailerCallback | None = None,
    ) -> None:
        if isinstance(source, (str, bytes, bytearray)) or not isinstance(
            source, (Iterable, AsyncIterable)
        ):
            raise TypeError("StreamingBody source must be an iterable of bytes chunks")
        if replay_limit is not None:
            if type(replay_limit) is not int:
                raise TypeError("replay_limit must be an integer")
            if not 0 <= replay_limit <= sys.maxsize * 2 + 1:
                raise ValueError("replay_limit must fit a nonnegative native size")
        if isinstance(trailer_names, (str, bytes)):
            raise TypeError("trailer_names must be an iterable of field names")
        names: list[str] = []
        remaining = 32768
        for name in trailer_names:
            if len(names) == 100:
                raise ValueError("trailer_names exceed 100 fields")
            if type(name) is not str:
                raise TypeError("trailer names must be strings")
            if not name or not name.isascii():
                raise ValueError("trailer names must be nonempty ASCII")
            remaining -= len(name)
            if remaining < 0:
                raise ValueError("trailer_names exceed 32768 bytes")
            names.append(name)
        if bool(names) != (trailers is not None):
            raise ValueError("supply nonempty trailer_names and trailers together")
        if trailers is not None and not callable(trailers):
            raise TypeError("trailers must be callable")
        object.__setattr__(self, "replay_limit", replay_limit)
        object.__setattr__(self, "trailer_names", tuple(names))
        object.__setattr__(self, "_source", source)
        object.__setattr__(self, "_trailers", trailers)
        object.__setattr__(self, "_claimed", Lock())

    def _open(self, body_length: int | None, *, synchronous: bool) -> _upload.Upload:
        source = self._source
        if synchronous:
            if not isinstance(source, Iterable):
                raise TypeError("Client requires a synchronous StreamingBody source")
            source = _upload.SyncSource(source)
        elif not isinstance(source, AsyncIterable):
            raise TypeError("AsyncClient requires an asynchronous StreamingBody source")

        callback = self._trailers
        terminal: Callable[[], Awaitable[list[_NativeField]]] | None = None
        if callback is not None:

            async def fields() -> list[_NativeField]:
                result = callback()
                if inspect.isawaitable(result):
                    if synchronous:
                        if inspect.iscoroutine(result):
                            result.close()
                        raise TypeError("Client trailers callback must be synchronous")
                    result = await result
                ordered, _ = _request_fields(result, ())
                return ordered

            terminal = fields

        if not self._claimed.acquire(blocking=False):
            raise ValueError("StreamingBody has already been used")
        try:
            return _upload.Upload(
                source,
                body_length,
                replay_limit=self.replay_limit,
                trailer_names=self.trailer_names,
                terminal=terminal,
            )
        except BaseException:
            self._claimed.release()
            raise
