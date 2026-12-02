"""Owned proxy routes and request proxy selection."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal, TypeAlias

from . import _native
from ._configuration import Header, Proxy, _Inherit
from ._connect_udp import ConnectUdpProxy
from ._errors import _call
from ._request import _Headers, _NativeField, _request_fields
from ._socks import Socks4Proxy, Socks5Proxy


@dataclass(frozen=True, slots=True, init=False, eq=False)
class HttpProxy:
    """An HTTP or HTTPS proxy with explicit transport and authentication."""

    url: str = field(repr=False)
    transport: Literal["h1", "h2"]
    auth: Literal["basic", "digest"] | None
    connect_headers: tuple[Header, ...] | None = field(repr=False)
    speculative_tls: bool
    _native: _native.NativeRoute = field(repr=False)

    def __init__(
        self,
        url: str,
        *,
        transport: Literal["h1", "h2"] = "h1",
        auth: Literal["basic", "digest"] = "basic",
        username: str | None = None,
        password: str | None = None,
        connect_headers: _Headers | None = None,
        speculative_tls: bool = False,
    ) -> None:
        """Prepare a reusable proxy. H2 requires an HTTPS proxy URL."""
        if not isinstance(url, str):
            raise TypeError("proxy URL must be a string")
        if transport not in ("h1", "h2"):
            raise ValueError("proxy transport must be h1 or h2")
        if auth not in ("basic", "digest"):
            raise ValueError("proxy auth must be basic or digest")
        if type(speculative_tls) is not bool:
            raise TypeError("speculative_tls must be bool")
        if (username is None) != (password is None):
            raise ValueError("proxy username and password must be supplied together")
        if username is not None and (
            not isinstance(username, str) or not isinstance(password, str)
        ):
            raise TypeError("proxy credentials must be strings")
        if auth == "digest" and username is None:
            raise ValueError("digest proxy auth requires credentials")
        if speculative_tls and (transport != "h1" or auth == "digest"):
            raise ValueError("speculative_tls requires h1 transport without Digest")

        ordered: list[_NativeField] | None = None
        if connect_headers is not None:
            ordered, _ = _request_fields(connect_headers, ())
        native = _call(
            _native.NativeRoute.http,
            url,
            transport,
            auth,
            username,
            password,
            ordered,
            speculative_tls,
        )
        snapshot = (
            None
            if ordered is None
            else tuple(
                Header(name, value, sensitive=sensitive)
                for name, value, sensitive in ordered
            )
        )
        object.__setattr__(self, "url", url)
        object.__setattr__(self, "transport", transport)
        object.__setattr__(self, "auth", None if username is None else auth)
        object.__setattr__(self, "connect_headers", snapshot)
        object.__setattr__(self, "speculative_tls", speculative_tls)
        object.__setattr__(self, "_native", native)


_TypedProxy: TypeAlias = HttpProxy | ConnectUdpProxy | Socks4Proxy | Socks5Proxy
_ProxyInput: TypeAlias = str | Proxy | _TypedProxy | None
_ProxyFields: TypeAlias = tuple[str | None, str | None, str | None]


def _proxy_fields(
    proxy: _ProxyInput | _Inherit, *, allow_inherit: bool = False
) -> tuple[_ProxyFields | None, _native.NativeRoute | None]:
    if isinstance(proxy, _TypedProxy):
        return None, proxy._native
    if isinstance(proxy, Proxy):
        return (proxy.url, proxy.username, proxy.password), None
    if isinstance(proxy, str) or proxy is None:
        return (proxy, None, None), None
    if allow_inherit:
        if isinstance(proxy, _Inherit):
            return None, None
        raise TypeError(
            "proxy must be str, Proxy, HttpProxy, ConnectUdpProxy, Socks4Proxy, "
            "Socks5Proxy, None or INHERIT"
        )
    raise TypeError(
        "proxy must be a URI string, Proxy, HttpProxy, ConnectUdpProxy, "
        "Socks4Proxy, Socks5Proxy or None"
    )
