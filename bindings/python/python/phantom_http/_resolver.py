"""Caller-owned DNS answers and shared resolver callbacks."""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Awaitable, Callable, Coroutine, Iterable
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import ClassVar, Literal

from . import _native
from ._configuration import _seconds
from ._errors import _call, _error

_ACTIVE: ContextVar[object | None] = ContextVar("phantom_dns_callback", default=None)


@dataclass(frozen=True, init=False)
class DnsAnswer:
    """An ordered DNS answer whose cache lifetime starts when you create it.

    Zero TTL disables caching. Positive answers contain both address families
    in your chosen order. Negative answers distinguish NXDOMAIN from no data;
    their optional TTL remains subject to the client's negative-cache policy.
    Callback exceptions are failures, rather than negative answers or fallbacks.
    """

    _native: _native.NativeDnsAnswer = field(repr=False)

    def __new__(cls) -> DnsAnswer:
        raise TypeError("use DnsAnswer.positive or DnsAnswer.negative")

    @classmethod
    def positive(cls, addresses: Iterable[str], *, ttl: float) -> DnsAnswer:
        """Keep up to 1024 IP literals and 65536 UTF-8 bytes, without sorting."""
        values: list[str] = []
        remaining = 65536
        for value in addresses:
            if len(values) == 1024:
                raise ValueError("DNS answer exceeds 1024 addresses")
            if type(value) is not str:
                raise TypeError("DNS addresses must be IP strings")
            if len(value) > remaining:
                raise ValueError("DNS answer exceeds 65536 bytes")
            try:
                remaining -= len(value.encode("utf-8"))
            except UnicodeError:
                raise ValueError("DNS addresses must be valid UTF-8") from None
            if remaining < 0:
                raise ValueError("DNS answer exceeds 65536 bytes")
            values.append(value)
        if not values:
            raise ValueError("a positive DNS answer requires an address")
        answer = object.__new__(cls)
        object.__setattr__(
            answer,
            "_native",
            _call(_native.NativeDnsAnswer.positive, tuple(values), _seconds(ttl)),
        )
        return answer

    @classmethod
    def negative(
        cls,
        kind: Literal["nxdomain", "no_data"],
        *,
        ttl: float | None = None,
    ) -> DnsAnswer:
        """Return a typed absence; omitted TTL does not request negative caching."""
        if type(kind) is not str or kind not in ("nxdomain", "no_data"):
            raise ValueError("DNS absence must be nxdomain or no_data")
        answer = object.__new__(cls)
        object.__setattr__(
            answer,
            "_native",
            _call(
                _native.NativeDnsAnswer.negative,
                kind,
                None if ttl is None else _seconds(ttl),
            ),
        )
        return answer


def _invoke_sync(
    callback: Callable[[str], DnsAnswer], lease: object, host: str
) -> _native.NativeDnsAnswer:
    token = _ACTIVE.set(lease)
    try:
        answer = callback(host)
        if inspect.isawaitable(answer):
            if inspect.iscoroutine(answer):
                answer.close()
            raise TypeError("DnsResolver callbacks must return DnsAnswer synchronously")
        if type(answer) is not DnsAnswer:
            raise TypeError("DNS callbacks must return DnsAnswer")
        return answer._native
    finally:
        _ACTIVE.reset(token)


class DnsResolver:
    """A shared synchronous resolver running on the native blocking pool.

    Attach it with NetworkOptions(dns=resolver). Admission is immediate and
    bounded across clients and forks. Timeout bounds waiting in seconds; a
    running callback keeps its slot until it actually returns. Client shutdown
    does not close the resolver. Close it after all clients have finished.
    """

    _kind: ClassVar[str] = "caller"

    def __init__(
        self,
        callback: Callable[[str], DnsAnswer],
        *,
        timeout: float = 2.0,
        max_concurrent: int = 8,
    ) -> None:
        if not callable(callback):
            raise TypeError("DNS callback must be callable")
        if inspect.iscoroutinefunction(callback):
            raise TypeError("DnsResolver requires a synchronous callback")
        timeout = _seconds(timeout)
        if timeout == 0:
            raise ValueError("DNS timeout must be positive seconds")
        if type(max_concurrent) is not int or max_concurrent <= 0:
            raise ValueError("max_concurrent must be a positive integer")
        self._native = _call(
            _native.NativeDnsResolver,
            callback,
            _invoke_sync,
            timeout,
            max_concurrent,
        )

    def __repr__(self) -> str:
        return f"DnsResolver(closed={self.is_closed})"

    @property
    def is_closed(self) -> bool:
        return self._native.is_closed

    def _validate(self) -> None:
        if self.is_closed:
            raise ValueError("DNS resolver is closed")

    def close(self, *, timeout_ms: int = 5000) -> None:
        """Stop admission and wait for actual callback exit; retry after timeout.

        Running callbacks cannot be forcibly stopped. A callback failure arriving
        after its lookup stops waiting is reported through Error.original once.
        Do not call this blocking operation from a callback or an event loop.
        """
        if type(timeout_ms) is not int or not 0 <= timeout_ms <= 2**64 - 1:
            raise ValueError("timeout_ms must be a nonnegative 64-bit integer")
        if self._native.owns(_ACTIVE.get()):
            raise RuntimeError("cannot close a DNS resolver from its callback")
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass
        else:
            raise RuntimeError("blocking DNS close cannot run on an event loop")
        self._native.stop()
        _call(self._native.wait_closed, timeout_ms)
        _call(self._native.take_error)

    def __enter__(self) -> DnsResolver:
        self._validate()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


@dataclass
class _Pending:
    task: asyncio.Task[object]
    cancelled: bool = False

    def cancel(self) -> None:
        if not self.cancelled and not self.task.done():
            self.cancelled = True
            self.task.cancel()


class _AsyncOwner:
    def __init__(self) -> None:
        self.loop = asyncio.get_running_loop()
        self.active: dict[asyncio.Task[object], _Pending] = {}
        self.closed = False

    def stop(self) -> None:
        self.closed = True
        for pending in tuple(self.active.values()):
            pending.cancel()


def _invoke_async(
    owner: _AsyncOwner,
    callback: Callable[[str], Awaitable[DnsAnswer]],
    lease: object,
    host: str,
    remaining: float,
) -> Coroutine[object, object, _native.NativeDnsAnswer | None]:
    # Include dispatch delay in the remaining native admission budget.
    deadline = owner.loop.time() + remaining

    async def run() -> _native.NativeDnsAnswer | None:
        if owner.closed or owner.loop.time() >= deadline:
            return None
        task = asyncio.current_task()
        if task is None:
            raise RuntimeError("DNS callback has no owning task")
        pending = _Pending(task)
        owner.active[task] = pending
        timer = owner.loop.call_at(deadline, pending.cancel)
        token = _ACTIVE.set(lease)
        try:
            answer = await callback(host)
            if type(answer) is not DnsAnswer:
                raise TypeError("DNS callbacks must return DnsAnswer")
            return answer._native
        except asyncio.CancelledError:
            if pending.cancelled:
                return None
            raise
        finally:
            _ACTIVE.reset(token)
            timer.cancel()
            del owner.active[task]

    return run()


class AsyncDnsResolver:
    """A shared resolver calling an async function on its creating event loop.

    Keep that loop running until aclose finishes. Clients can share this owner;
    cancelling a request or closing a client does not cancel another client's
    lookup. Each admitted lookup has its own positive timeout in seconds.
    """

    _kind: ClassVar[str] = "caller"

    def __init__(
        self,
        callback: Callable[[str], Awaitable[DnsAnswer]],
        *,
        timeout: float = 2.0,
        max_concurrent: int = 8,
    ) -> None:
        if not callable(callback):
            raise TypeError("DNS callback must be callable")
        timeout = _seconds(timeout)
        if timeout == 0:
            raise ValueError("DNS timeout must be positive seconds")
        if type(max_concurrent) is not int or max_concurrent <= 0:
            raise ValueError("max_concurrent must be a positive integer")
        self._owner = _AsyncOwner()
        self._native = _call(
            _native.NativeDnsResolver,
            callback,
            _invoke_async,
            timeout,
            max_concurrent,
            self._owner,
        )

    def __repr__(self) -> str:
        return f"AsyncDnsResolver(closed={self.is_closed})"

    @property
    def is_closed(self) -> bool:
        return self._native.is_closed

    def _validate(self) -> None:
        if self.is_closed:
            raise ValueError("DNS resolver is closed")
        if self._owner.loop.is_closed() or not self._owner.loop.is_running():
            raise RuntimeError("DNS resolver event loop is not running")

    async def aclose(self, *, timeout_ms: int = 5000) -> None:
        """Cancel callbacks once and await actual exit; retry after a timeout.

        Callback finally blocks retain admission until they finish. The first
        callback failure arriving after its lookup stops waiting is reported
        through Error.original once.
        Call aclose on the creating loop, outside the resolver's own callback.
        """
        if type(timeout_ms) is not int or not 0 <= timeout_ms <= 2**64 - 1:
            raise ValueError("timeout_ms must be a nonnegative 64-bit integer")
        if asyncio.get_running_loop() is not self._owner.loop:
            raise RuntimeError("close DNS resolver on its creating event loop")
        if asyncio.current_task() in self._owner.active or self._native.owns(
            _ACTIVE.get()
        ):
            raise RuntimeError("cannot close a DNS resolver from its callback")
        self._native.stop()
        self._owner.stop()
        try:
            await self._native.wait_closed_async(timeout_ms)
        except _native.NativeError as error:
            raise _error(error) from None
        _call(self._native.take_error)

    async def __aenter__(self) -> AsyncDnsResolver:
        self._validate()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()
