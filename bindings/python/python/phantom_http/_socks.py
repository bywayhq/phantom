"""Reusable SOCKS4/4a and SOCKS5 proxy routes."""

from __future__ import annotations

from dataclasses import dataclass, field

from . import _native
from ._errors import _call


@dataclass(frozen=True, slots=True, init=False, eq=False)
class Socks4Proxy:
    """Use socks4 for local IPv4 resolution or socks4a for remote origin DNS."""

    url: str = field(repr=False)
    _native: _native.NativeRoute = field(repr=False)

    def __init__(self, url: str, *, user_id: str | None = None) -> None:
        """Prepare a SOCKS4 route with an optional NUL-free UTF-8 user ID."""
        if type(url) is not str:
            raise TypeError("proxy URL must be a string")
        if user_id is not None and type(user_id) is not str:
            raise TypeError("SOCKS4 user_id must be a string")
        native = _call(_native.NativeRoute.socks4, url, user_id)
        object.__setattr__(self, "url", url)
        object.__setattr__(self, "_native", native)


@dataclass(frozen=True, slots=True, init=False, eq=False)
class Socks5Proxy:
    """Use socks5 for local origin DNS or socks5h for remote origin DNS."""

    url: str = field(repr=False)
    _native: _native.NativeRoute = field(repr=False)

    def __init__(
        self, url: str, *, username: str | None = None, password: str | None = None
    ) -> None:
        """Prepare a SOCKS5 route and optionally offer username/password auth."""
        if type(url) is not str:
            raise TypeError("proxy URL must be a string")
        if (username is None) != (password is None):
            raise ValueError("proxy username and password must be supplied together")
        if username is not None and (
            type(username) is not str or type(password) is not str
        ):
            raise TypeError("proxy credentials must be strings")
        native = _call(_native.NativeRoute.socks5, url, username, password)
        object.__setattr__(self, "url", url)
        object.__setattr__(self, "_native", native)
