"""Immutable settings mapped directly to the native client."""

from __future__ import annotations

import math
import sys
from dataclasses import dataclass, field
from enum import Enum
from typing import Literal, TypeAlias

from ._redirect import AsyncRedirectCallback


class _Inherit(Enum):
    VALUE = "inherit"


INHERIT = _Inherit.VALUE
_Http1WriteStrategy: TypeAlias = Literal["automatic", "queued"]
_TimeoutValue: TypeAlias = float | None | _Inherit
_TimeoutFields: TypeAlias = list[tuple[str, float | None]]


def _seconds(value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError("timeout durations must be seconds as int or float")
    try:
        result = float(value)
    except OverflowError:
        raise ValueError("timeout durations must be finite and nonnegative") from None
    if not math.isfinite(result) or result < 0:
        raise ValueError("timeout durations must be finite and nonnegative")
    return result


@dataclass(frozen=True, kw_only=True)
class Timeouts:
    """Client phase limits in seconds. None disables a limit; zero is finite."""

    pool_admission: float | None = None
    connect: float | None = None
    response_head: float | None = None
    read_idle: float | None = None
    total: float | None = None

    def __post_init__(self) -> None:
        self._native_fields()

    def _native_fields(self) -> _TimeoutFields:
        return [
            (name, None if value is None else _seconds(value))
            for name, value in (
                ("pool_admission", self.pool_admission),
                ("connect", self.connect),
                ("response_head", self.response_head),
                ("read_idle", self.read_idle),
                ("total", self.total),
            )
        ]


@dataclass(frozen=True, kw_only=True)
class TimeoutOverrides:
    """Per-request limits: INHERIT, disabled None, or finite seconds incl. zero."""

    pool_admission: _TimeoutValue = INHERIT
    connect: _TimeoutValue = INHERIT
    response_head: _TimeoutValue = INHERIT
    read_idle: _TimeoutValue = INHERIT
    total: _TimeoutValue = INHERIT

    def __post_init__(self) -> None:
        self._native_fields()

    def _native_fields(self) -> _TimeoutFields:
        return [
            (name, None if value is None else _seconds(value))
            for name, value in (
                ("pool_admission", self.pool_admission),
                ("connect", self.connect),
                ("response_head", self.response_head),
                ("read_idle", self.read_idle),
                ("total", self.total),
            )
            if not isinstance(value, _Inherit)
        ]


@dataclass(frozen=True)
class Proxy:
    """An explicit proxy URI and optional separately supplied credentials."""

    url: str = field(repr=False)
    username: str | None = field(default=None, repr=False)
    password: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.url, str):
            raise TypeError("proxy URL must be a string")
        if (self.username is None) != (self.password is None):
            raise ValueError("proxy username and password must be supplied together")
        if self.username is not None and (
            not isinstance(self.username, str) or not isinstance(self.password, str)
        ):
            raise TypeError("proxy credentials must be strings")


@dataclass(frozen=True, kw_only=True)
class Trust:
    """DER roots and optional leaf DER-SPKI SHA-256 pins, with verification enabled."""

    roots: tuple[bytes, ...] = field(default=(), repr=False)
    proxy_roots: tuple[bytes, ...] = field(default=(), repr=False)
    server_spki_pins: tuple[bytes, ...] | None = field(default=None, repr=False)
    proxy_server_spki_pins: tuple[bytes, ...] | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        for name, values in (("roots", self.roots), ("proxy_roots", self.proxy_roots)):
            if not isinstance(values, tuple) or any(
                not isinstance(value, bytes) for value in values
            ):
                raise TypeError(f"{name} must be a tuple of DER bytes")
        for name, pins in (
            ("server_spki_pins", self.server_spki_pins),
            ("proxy_server_spki_pins", self.proxy_server_spki_pins),
        ):
            if pins is None:
                continue
            if not isinstance(pins, tuple):
                raise TypeError(f"{name} must be a tuple of 32-byte digests")
            if not 1 <= len(pins) <= 32:
                raise ValueError(f"{name} requires one to 32 supplied digests")
            if any(not isinstance(value, bytes) for value in pins):
                raise TypeError(f"{name} must be a tuple of 32-byte digests")
            if any(len(value) != 32 for value in pins):
                raise ValueError(f"{name} digests must contain exactly 32 bytes")


@dataclass(frozen=True, kw_only=True)
class SessionSharing:
    """Live state selected for sharing between independent client pools."""

    cookies: bool = False
    dns: bool = False
    client_hints: bool = False
    discovery: bool = False
    tickets: bool = False

    def __post_init__(self) -> None:
        for value in (
            self.cookies,
            self.dns,
            self.client_hints,
            self.discovery,
            self.tickets,
        ):
            if not isinstance(value, bool):
                raise TypeError("session sharing selections must be bool")


@dataclass(frozen=True)
class ContentDecoding:
    """Decode only caller-advertised codings, with an inclusive stream limit."""

    maximum_decoded_bytes: int | None = None

    def __post_init__(self) -> None:
        value = self.maximum_decoded_bytes
        if value is not None:
            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError("maximum_decoded_bytes must be an integer")
            if not 0 <= value <= 2**64 - 1:
                raise ValueError(
                    "maximum_decoded_bytes must fit an unsigned 64-bit integer"
                )

    @classmethod
    def none(cls) -> ContentDecoding:
        return cls()

    @classmethod
    def advertised(cls, maximum_decoded_bytes: int) -> ContentDecoding:
        if isinstance(maximum_decoded_bytes, bool) or not isinstance(
            maximum_decoded_bytes, int
        ):
            raise TypeError("maximum_decoded_bytes must be an integer")
        return cls(maximum_decoded_bytes)


def _redirect_count(value: int, *, positive: bool = False) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("redirect counts must be integers")
    if not (1 if positive else 0) <= value <= 2 * sys.maxsize + 1:
        raise ValueError("redirect count is outside the native unsigned size range")
    return value


@dataclass(frozen=True)
class RedirectPolicy:
    """Follow bounded redirects, stripping credential_headers across origins."""

    maximum_hops: int = 0
    credential_headers: tuple[str, ...] = field(default=(), repr=False)
    _callback: AsyncRedirectCallback | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if self._callback is not None:
            if not callable(self._callback):
                raise TypeError("redirect callback must be callable")
            _redirect_count(self.maximum_hops, positive=True)
        _redirect_count(self.maximum_hops)
        if type(self.credential_headers) is not tuple:
            raise TypeError("credential_headers must be a tuple")
        if len(self.credential_headers) > 256:
            raise ValueError("redirect credential names exceed 256 fields")
        remaining = 65536
        for name in self.credential_headers:
            if type(name) is not str:
                raise TypeError("credential_headers must contain strings")
            if len(name) > remaining:
                raise ValueError("redirect credential names exceed 65536 bytes")
            try:
                size = len(name.encode("utf-8"))
            except UnicodeError:
                raise ValueError("invalid redirect credential name") from None
            remaining -= size
            if remaining < 0:
                raise ValueError("redirect credential names exceed 65536 bytes")

    @classmethod
    def none(cls) -> RedirectPolicy:
        return cls()

    @classmethod
    def custom(
        cls,
        maximum: int,
        callback: AsyncRedirectCallback,
        *,
        credential_headers: tuple[str, ...] = (),
    ) -> RedirectPolicy:
        """Decide each validated hop; Client requires a synchronous callback.

        Callback failures retain the original exception in Error.original.
        Total deadlines and shared attempt budgets still apply.
        """
        if not callable(callback):
            raise TypeError("redirect callback must be callable")
        return cls(
            _redirect_count(maximum, positive=True), credential_headers, callback
        )

    @classmethod
    def limited(
        cls, maximum_hops: int, *, credential_headers: tuple[str, ...] = ()
    ) -> RedirectPolicy:
        return cls(_redirect_count(maximum_hops, positive=True), credential_headers)


def _retry_count(value: int, *, positive: bool = False) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("retry counts must be integers")
    if not (1 if positive else 0) <= value <= 2 * sys.maxsize + 1:
        raise ValueError("retry count is outside the native unsigned size range")
    return value


def _retry_seconds(value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError("retry durations must be seconds as int or float")
    try:
        result = float(value)
    except OverflowError:
        raise ValueError("retry durations must be finite and nonnegative") from None
    if not math.isfinite(result) or result < 0:
        raise ValueError("retry durations must be finite and nonnegative")
    return result


def _retry_schedule(delay: float, maximum_delay: float | None, jitter: bool) -> None:
    initial = _retry_seconds(delay)
    if maximum_delay is not None and _retry_seconds(maximum_delay) < initial:
        raise ValueError("retry maximum_delay must be at least delay")
    if not isinstance(jitter, bool):
        raise TypeError("full_jitter must be bool")


@dataclass(frozen=True, kw_only=True)
class ConnectionRetry:
    """Retry eligible setup failures; delays are seconds, including finite zero."""

    maximum: int
    delay: float
    maximum_delay: float | None = None
    full_jitter: bool = False

    def __post_init__(self) -> None:
        _retry_count(self.maximum, positive=True)
        _retry_schedule(self.delay, self.maximum_delay, self.full_jitter)


@dataclass(frozen=True, kw_only=True)
class StatusRetry:
    """Retry listed statuses on replayable idempotent requests."""

    statuses: tuple[int, ...]
    maximum: int
    delay: float
    maximum_delay: float | None = None
    full_jitter: bool = False
    retry_after_limit: float | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.statuses, tuple) or any(
            isinstance(status, bool) or not isinstance(status, int)
            for status in self.statuses
        ):
            raise TypeError("statuses must be a tuple of integer status codes")
        if not self.statuses or any(
            status not in (408, 425, 429, 500, 502, 503, 504)
            for status in self.statuses
        ):
            raise ValueError("unsupported retry status codes")
        _retry_count(self.maximum, positive=True)
        _retry_schedule(self.delay, self.maximum_delay, self.full_jitter)
        if self.retry_after_limit is not None:
            _retry_seconds(self.retry_after_limit)


@dataclass(frozen=True, kw_only=True)
class RetryPolicy:
    """Caller retries only; per-request settings replace the whole policy."""

    connection_failures: ConnectionRetry | None = None
    reused_connection_replay: bool = False
    unprocessed_replays: int | None = None
    status_retry: StatusRetry | None = None
    maximum_retries: int | None = None
    http2_fallback: bool = False

    def __post_init__(self) -> None:
        if self.connection_failures is not None and not isinstance(
            self.connection_failures, ConnectionRetry
        ):
            raise TypeError("connection_failures must be ConnectionRetry")
        if self.status_retry is not None and not isinstance(
            self.status_retry, StatusRetry
        ):
            raise TypeError("status_retry must be StatusRetry")
        if not isinstance(self.reused_connection_replay, bool) or not isinstance(
            self.http2_fallback, bool
        ):
            raise TypeError("replay and fallback selections must be bool")
        if self.unprocessed_replays is not None:
            _retry_count(self.unprocessed_replays, positive=True)
        if self.maximum_retries is not None:
            _retry_count(self.maximum_retries)

    @classmethod
    def none(cls) -> RetryPolicy:
        return cls()


@dataclass(frozen=True)
class Header:
    """An ordered caller header, optionally never-indexed by HTTP/2 and HTTP/3."""

    name: str
    value: str | bytes = field(repr=False)
    sensitive: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.name, str):
            raise TypeError("header names must be strings")
        if not isinstance(self.value, (str, bytes)):
            raise TypeError("header values must be str or bytes")
        if not isinstance(self.sensitive, bool):
            raise TypeError("header sensitivity must be a bool")
