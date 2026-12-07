"""Session transfer, cookie ownership and attempt budgets."""

from __future__ import annotations

from collections.abc import (
    Callable,
    Iterable,
)
from functools import partial

from . import _native
from ._configuration import (
    Proxy,
    SessionSharing,
)
from ._errors import _call
from ._state_transfer import AltSvcSnapshot, CookieSnapshot, _ticket_bytes, _ticket_key

_NO_SHARED_STATE = SessionSharing()


def _receiving_routes(
    routes: Iterable[str | Proxy | None],
) -> list[tuple[str | None, str | None, str | None]]:
    result: list[tuple[str | None, str | None, str | None]] = []
    remaining = 32 * 1024 * 1024
    for route in routes:
        if len(result) == 256:
            raise ValueError("receiving routes exceeds 256 entries")
        if isinstance(route, str):
            route = Proxy(route)
        if route is not None and not isinstance(route, Proxy):
            raise TypeError("receiving routes must be URI strings, Proxy or None")
        if route is not None:
            for text in (route.url, route.username, route.password):
                if text is None:
                    continue
                if type(text) is not str:
                    raise TypeError("receiving route fields must be str")
                if len(text) > remaining:
                    raise ValueError("receiving route text exceeds 32 MiB")
                try:
                    remaining -= len(text.encode("utf-8"))
                except UnicodeError:
                    raise ValueError(
                        "receiving route fields must be valid UTF-8"
                    ) from None
                if remaining < 0:
                    raise ValueError("receiving route text exceeds 32 MiB")
        result.append(
            (None, None, None)
            if route is None
            else (route.url, route.username, route.password)
        )
    return result


def _checkpoint_bytes(value: bytes) -> bytes:
    if not isinstance(value, bytes):
        raise TypeError("checkpoint and key must be bytes")
    return value


class _SessionTransfer:
    def __init__(self, native: _native.NativeClient) -> None:
        self._native = native

    def export_cookies(self) -> CookieSnapshot | None:
        fields = _call(self._native.export_cookies)
        return None if fields is None else CookieSnapshot._from_fields(fields)

    def prepare_cookie_import(self, snapshot: CookieSnapshot) -> Callable[[], None]:
        if type(snapshot) is not CookieSnapshot:
            raise TypeError("snapshot must be CookieSnapshot")

        def import_snapshot() -> None:
            _call(self._native.import_cookies, snapshot._fields())

        return import_snapshot

    def export_alt_svc(self) -> AltSvcSnapshot | None:
        fields = _call(self._native.export_alt_svc)
        return None if fields is None else AltSvcSnapshot._from_fields(fields)

    def prepare_alt_svc_import(self, snapshot: AltSvcSnapshot) -> Callable[[], None]:
        if type(snapshot) is not AltSvcSnapshot:
            raise TypeError("snapshot must be AltSvcSnapshot")

        def import_snapshot() -> None:
            _call(self._native.import_alt_svc, snapshot._fields())

        return import_snapshot

    def prepare_ticket_export(self, key: bytes) -> Callable[[], bytes]:
        return partial(_call, self._native.export_session_tickets, _ticket_key(key))

    def prepare_ticket_import(
        self,
        snapshot: bytes,
        key: bytes,
        receiving_routes: Iterable[str | Proxy | None],
    ) -> Callable[[], None]:
        return partial(
            _call,
            self._native.import_session_tickets,
            _ticket_bytes(snapshot),
            _ticket_key(key),
            _receiving_routes(receiving_routes),
        )

    def prepare_export(self, key: bytes) -> Callable[[], bytes]:
        return partial(_call, self._native.export_session, _checkpoint_bytes(key))

    def prepare_restore(
        self,
        snapshot: bytes,
        key: bytes,
        receiving_routes: Iterable[str | Proxy | None],
    ) -> Callable[[], _native.NativeClient]:
        return partial(
            _call,
            self._native.restore_session,
            _checkpoint_bytes(snapshot),
            _checkpoint_bytes(key),
            _receiving_routes(receiving_routes),
        )


class AttemptBudget:
    """One allowance shared across requests and clients, including resends."""

    def __init__(self, maximum: int) -> None:
        self._native = _native.AttemptBudget(maximum)

    @property
    def remaining(self) -> int:
        return self._native.remaining

    def try_admit(self) -> None:
        """Charge an attempt outside Phantom; requests are charged already."""
        _call(self._native.try_admit)


class Cookies:
    """The client's shared, bounded cookie jar."""

    def __init__(self, native: _native.NativeCookies) -> None:
        self._native = native

    def set(self, url: str, set_cookie: str) -> None:
        _call(self._native.set, url, set_cookie)

    def for_url(self, url: str) -> str | None:
        return _call(self._native.for_url, url)

    def clear(self) -> None:
        _call(self._native.clear)

    def __len__(self) -> int:
        return len(self._native)
