"""Response metadata, body readers and terminal cleanup."""

from __future__ import annotations

import asyncio
import codecs
import json as _json
import re
import sys
from collections.abc import (
    AsyncGenerator,
    AsyncIterator,
)
from contextlib import asynccontextmanager
from dataclasses import dataclass
from dataclasses import field as _field
from typing import (
    TYPE_CHECKING,
    Literal,
    TypeVar,
    cast,
    overload,
)

from typing_extensions import Self

from . import _native, _upload
from ._errors import (
    BodyLimitExceeded,
    DecodeError,
    Error,
    TimeoutError,
    _call,
    _primary_error,
    _upload_error,
)
from ._links import Link, _parse_links
from ._sse import _DEFAULT_SSE_LIMITS, AsyncEventStream, SseLimits

if TYPE_CHECKING:
    from ._sync import Response

_LINE_ENDING = re.compile(r"\r\n?|\n")


@dataclass(frozen=True)
class RedirectHop:
    """One followed redirect; URL fields are omitted from repr."""

    from_url: str = _field(repr=False)
    to_url: str = _field(repr=False)
    method: str
    next_method: str
    status: int


@dataclass(frozen=True)
class RedirectHistory:
    """First retained hops and the count of later omitted redirects."""

    entries: tuple[RedirectHop, ...]
    omitted_hops: int


@dataclass(frozen=True)
class ResponseHeader:
    """One ordered received field with an owned byte value."""

    name: str
    value: bytes = _field(repr=False)
    # False also covers protocols whose decoder omits sensitivity markers.
    sensitive: bool


_Default = TypeVar("_Default")


class ResponseHeaders(tuple[ResponseHeader, ...]):
    """Ordered raw fields with case-insensitive lookups; duplicates stay separate."""

    @overload
    def get(self, name: str) -> bytes | None: ...

    @overload
    def get(self, name: str, default: _Default) -> bytes | _Default: ...

    def get(
        self, name: str, default: _Default | None = None
    ) -> bytes | _Default | None:
        """Return the first matching raw value, or default when absent."""
        if not isinstance(name, str):
            raise TypeError("header name must be str")
        key = name.lower()
        return next(
            (field.value for field in self if field.name.lower() == key), default
        )

    def get_list(self, name: str) -> list[bytes]:
        """Return all matching raw values in received order, without joining them."""
        if not isinstance(name, str):
            raise TypeError("header name must be str")
        key = name.lower()
        return [field.value for field in self if field.name.lower() == key]

    def links(self, *, max_bytes: int) -> tuple[Link, ...]:
        """Parse ordered Link fields within a byte limit including separators."""
        return _parse_links(
            (field.value for field in self if field.name.lower() == "link"),
            max_bytes,
        )


@dataclass(frozen=True)
class ResponseTrailers:
    """Non-draining snapshot; only complete has fields, possibly an empty tuple."""

    state: Literal["pending", "unavailable", "complete"]
    headers: tuple[ResponseHeader, ...] | None


def _headers(native: _native.NativeResponse) -> ResponseHeaders:
    return ResponseHeaders(ResponseHeader(*field) for field in native.headers)


def _redirect_history(native: _native.NativeResponse) -> RedirectHistory | None:
    retained = native.redirect_history
    if retained is None:
        return None
    entries, omitted = retained
    return RedirectHistory(tuple(RedirectHop(*hop) for hop in entries), omitted)


def _trailers(native: _native.NativeResponse) -> ResponseTrailers:
    state, headers = _call(lambda: native.trailers)
    if state not in ("pending", "unavailable", "complete"):
        raise Error("response", "unsupported_response_trailers")
    return ResponseTrailers(
        cast(Literal["pending", "unavailable", "complete"], state),
        None
        if headers is None
        else tuple(ResponseHeader(*field) for field in headers),
    )


@dataclass(frozen=True, slots=True)
class BufferedResponse:
    """An immutable response snapshot with its complete body in memory."""

    status: int
    protocol: str
    url: str = _field(repr=False)
    headers: ResponseHeaders = _field(repr=False)
    content: bytes = _field(repr=False)
    trailers: ResponseTrailers = _field(repr=False)
    redirects_followed: int
    connection_setup_retries: int
    redirect_history: RedirectHistory | None
    decoded_content_codings: tuple[str, ...]

    @classmethod
    def _from_native(
        cls, native: _native.NativeResponse, content: bytes
    ) -> BufferedResponse:
        return cls(
            status=native.status,
            protocol=native.protocol,
            url=native.url,
            headers=_headers(native),
            content=content,
            trailers=_trailers(native),
            redirects_followed=native.redirects_followed,
            connection_setup_retries=native.connection_setup_retries,
            redirect_history=_redirect_history(native),
            decoded_content_codings=tuple(native.decoded_content_codings),
        )

    @classmethod
    def _from_response(
        cls, response: Response | AsyncResponse, content: bytes
    ) -> BufferedResponse:
        return cls(
            status=response.status,
            protocol=response.protocol,
            url=response.url,
            headers=response.headers,
            content=content,
            trailers=response.trailers,
            redirects_followed=response.redirects_followed,
            connection_setup_retries=response.connection_setup_retries,
            redirect_history=response.redirect_history,
            decoded_content_codings=response.decoded_content_codings,
        )

    @property
    def status_code(self) -> int:
        return self.status

    def raise_for_status(self) -> None:
        """Raise for HTTP 4xx/5xx while retaining this snapshot on the error."""
        from ._sync import HTTPStatusError

        if 400 <= self.status < 600:
            raise HTTPStatusError(self)

    def check_status(self) -> Self:
        """Raise for HTTP 4xx/5xx or return this response unchanged."""
        self.raise_for_status()
        return self

    def text(self, *, encoding: str = "utf-8", errors: str = "strict") -> str:
        """Decode the stored bytes with a Python codec and error policy."""
        _validate_text_codec(encoding, errors, self.protocol)
        return _decode_text(self.content, encoding, errors, self.protocol)

    def json(self) -> object:
        """Parse the stored bytes with Python's JSON decoder."""
        return _decode_json(self.content, self.protocol)


def _read_limit(max_bytes: int) -> int:
    if not isinstance(max_bytes, int) or max_bytes < 0:
        raise ValueError("max_bytes must be a nonnegative integer")
    return min(max_bytes, sys.maxsize)


def _validate_text_codec(encoding: str, errors: str, protocol: str) -> None:
    try:
        codecs.lookup(encoding)
        codecs.lookup_error(errors)
    except LookupError:
        raise DecodeError("response", "encoding", protocol) from None


def _decode_text(body: bytes, encoding: str, errors: str, protocol: str) -> str:
    try:
        return body.decode(encoding, errors)
    except (UnicodeError, LookupError):
        raise DecodeError("response", "text_decode", protocol) from None


def _decode_json(body: bytes, protocol: str) -> object:
    try:
        return cast(object, _json.loads(body))
    except (ValueError, RecursionError):
        raise DecodeError("response", "json_decode", protocol) from None


class AsyncResponse:
    """An owned response body. Close it when you stop reading."""

    def __init__(
        self, native: _native.NativeResponse, upload: _upload.Upload | None = None
    ) -> None:
        self._native = native
        self._upload = upload
        self.status = native.status
        self.protocol = native.protocol
        self.headers = _headers(native)

    @property
    def url(self) -> str:
        """The effective URL reported by the HTTP client."""
        return self._native.url

    @property
    def redirects_followed(self) -> int:
        return self._native.redirects_followed

    @property
    def connection_setup_retries(self) -> int:
        """Caller-enabled connection-setup retries, excluding protocol replays."""
        return self._native.connection_setup_retries

    @property
    def redirect_history(self) -> RedirectHistory | None:
        return _redirect_history(self._native)

    @property
    def decoded_content_codings(self) -> tuple[str, ...]:
        """Recorded application order; this does not imply body completion."""
        return tuple(self._native.decoded_content_codings)

    @property
    def trailers(self) -> ResponseTrailers:
        """Retained fields after validated EOF, without reading the body."""
        return _trailers(self._native)

    @property
    def status_code(self) -> int:
        return self.status

    def raise_for_status(self) -> None:
        """Raise for HTTP 4xx/5xx without consuming or closing the body."""
        from ._sync import HTTPStatusError

        if 400 <= self.status < 600:
            raise HTTPStatusError(self)

    def check_status(self) -> Self:
        """Raise for HTTP 4xx/5xx or return this response unchanged."""
        self.raise_for_status()
        return self

    def close(self) -> None:
        if self._upload is not None:
            self._upload.check_loop()
        _call(self._native.close)
        if self._upload is not None:
            self._upload.close()

    def events(self, *, limits: SseLimits = _DEFAULT_SSE_LIMITS) -> AsyncEventStream:
        """Consume an unread 200 text/event-stream response without reconnecting.

        Invalid metadata leaves the body readable. A previous byte read or event
        conversion is rejected without disturbing its current reader.
        """
        if not isinstance(limits, SseLimits):
            raise TypeError("limits must be SseLimits")
        native = _call(
            self._native.events, limits.max_line_bytes, limits.max_event_bytes
        )
        return AsyncEventStream(self, native)

    async def aclose(self, *, timeout_ms: int = 5000) -> None:
        """Abort the body and settle cooperative producer cleanup."""
        if self._upload is not None:
            self._upload.check_wait()
        self.close()
        if self._upload is not None:
            if not await self._upload.wait(timeout_ms):
                raise TimeoutError("request", "shutdown_timeout", self.protocol)
            self._check_upload()

    def _check_upload(self) -> None:
        if self._upload is not None and (
            self._upload.error is not None or self._upload.cleanup_error is not None
        ):
            raise _upload_error(self._upload) from None

    async def _close_after_error(self, error: BaseException) -> BaseException:
        primary = _primary_error(error)
        if (
            isinstance(primary, Error)
            and primary.category == "input"
            and primary.kind in ("concurrent_body_read", "body_consumed")
        ):
            # The rejected call never acquired the other read's body lease.
            return primary
        try:
            await self.aclose()
        except BaseException as cleanup:
            return _primary_error(error, self._upload, cleanup)
        return _primary_error(error, self._upload)

    async def read_chunk(self, maximum: int = 65536) -> bytes | None:
        """Read at most maximum bytes (1 through 1 MiB), or None at EOF."""
        try:
            chunk = await self._native.read_chunk(maximum)
            if chunk is None:
                await self.aclose()
            self._check_upload()
            return chunk
        except asyncio.CancelledError as error:
            try:
                self.close()
            except BaseException as cleanup:
                raise _primary_error(error, self._upload, cleanup) from None
            raise _primary_error(error, self._upload) from None
        except BaseException as error:
            raise await self._close_after_error(error) from None

    async def iter_bytes(self, chunk_size: int = 65536) -> AsyncGenerator[bytes, None]:
        try:
            while (chunk := await self.read_chunk(chunk_size)) is not None:
                yield chunk
        except BaseException as error:
            raise await self._close_after_error(error) from None
        else:
            await self.aclose()

    async def iter_text(self, chunk_size: int = 65536) -> AsyncGenerator[str, None]:
        """Decode an unread body using its charset and any Unicode BOM.

        Decoding is strict and defaults to UTF-8. Each source read is capped
        at chunk_size bytes (1 through 1 MiB). Close the iterator or response
        when stopping early.
        """
        async with self._text_stream(chunk_size) as stream:
            while (chunk := await stream.next_text()) is not None:
                self._check_upload()
                yield chunk

    async def iter_lines(
        self, chunk_size: int = 65536, *, max_line_bytes: int = 1024 * 1024
    ) -> AsyncGenerator[str, None]:
        """Decode lines delimited by CR, LF or CRLF, omitting the delimiters.

        max_line_bytes limits each line's UTF-8 byte length, including an
        unterminated last line. Empty lines count as zero bytes.
        """
        if type(max_line_bytes) is not int or max_line_bytes < 0:
            raise ValueError("max_line_bytes must be a nonnegative integer")

        parts: list[str] = []
        line_bytes = 0
        skip_lf = False

        def append(text: str) -> None:
            nonlocal line_bytes
            line_bytes += len(text) if text.isascii() else len(text.encode("utf-8"))
            if line_bytes > max_line_bytes:
                raise BodyLimitExceeded("response", "text_line_limit", self.protocol)
            if text:
                parts.append(text)

        async with self._text_stream(chunk_size) as stream:
            while (chunk := await stream.next_text()) is not None:
                self._check_upload()
                offset = int(skip_lf and chunk.startswith("\n"))
                for ending in _LINE_ENDING.finditer(chunk, offset):
                    append(chunk[offset : ending.start()])
                    line = "".join(parts)
                    parts.clear()
                    line_bytes = 0
                    offset = ending.end()
                    yield line
                skip_lf = chunk.endswith("\r")
                append(chunk[offset:])
        if parts:
            yield "".join(parts)

    @asynccontextmanager
    async def _text_stream(
        self, chunk_size: int
    ) -> AsyncIterator[_native.NativeTextStream]:
        stream = _call(self._native.text_stream, chunk_size)
        try:
            yield stream
        except BaseException as error:
            raise await self._close_after_error(error) from None
        else:
            await self.aclose()

    async def read(self, *, max_bytes: int) -> bytes:
        """Collect up to max_bytes; close on completion or a body failure."""
        maximum = _read_limit(max_bytes)
        try:
            body = await self._native.read(maximum)
        except BaseException as error:
            raise await self._close_after_error(error) from None
        await self.aclose()
        return body

    async def text(
        self, *, max_bytes: int, encoding: str = "utf-8", errors: str = "strict"
    ) -> str:
        """Collect and decode remaining bytes with an explicit input limit."""
        _validate_text_codec(encoding, errors, self.protocol)
        body = await self.read(max_bytes=max_bytes)
        return _decode_text(body, encoding, errors, self.protocol)

    async def json(self, *, max_bytes: int) -> object:
        """Collect and parse remaining bytes using Python's JSON decoder."""
        body = await self.read(max_bytes=max_bytes)
        return _decode_json(body, self.protocol)

    async def __aenter__(self) -> AsyncResponse:
        return self

    async def __aexit__(
        self, _: object, error: BaseException | None, __: object
    ) -> None:
        if error is not None:
            raise await self._close_after_error(error) from None
        await self.aclose()
