"""Reusable CONNECT-UDP proxy routes for exact HTTP/3 requests."""

from __future__ import annotations

import sys
from dataclasses import dataclass, field
from typing import Literal

from . import _native
from ._errors import _call
from ._request import _Headers, _request_fields


@dataclass(frozen=True, slots=True, init=False, eq=False)
class ConnectUdpProxy:
    """An HTTPS URI template and exact outer transport for HTTP/3.

    Reuse this value to share its native pool. Basic authentication responds
    to a challenge. Ordered headers follow the core's generated fields.
    tunnel_limits is the (active, pending) tunnel allowance.
    """

    template: str = field(repr=False)
    transport: Literal["h1", "h2", "h3"]
    tunnel_limits: tuple[int, int] | None
    _native: _native.NativeRoute = field(repr=False)

    def __init__(
        self,
        template: str,
        *,
        transport: Literal["h1", "h2", "h3"] = "h3",
        username: str | None = None,
        password: str | None = None,
        headers: _Headers = (),
        tunnel_limits: tuple[int, int] | None = None,
    ) -> None:
        if type(template) is not str:
            raise TypeError("CONNECT-UDP template must be str")
        if len(template) > 65536:
            raise ValueError("CONNECT-UDP template exceeds 65536 bytes")
        if type(transport) is not str or transport not in ("h1", "h2", "h3"):
            raise ValueError("CONNECT-UDP transport must be h1, h2 or h3")
        if (username is None) != (password is None):
            raise ValueError(
                "CONNECT-UDP username and password must be supplied together"
            )
        if username is not None and password is not None:
            if type(username) is not str or type(password) is not str:
                raise TypeError("CONNECT-UDP credentials must be str")
            if len(username) + len(password) > 32768:
                raise ValueError("CONNECT-UDP credentials exceed 32768 bytes")
        if tunnel_limits is not None:
            if type(tunnel_limits) is not tuple or len(tunnel_limits) != 2:
                raise TypeError("CONNECT-UDP tunnel_limits must be a pair of integers")
            for size in tunnel_limits:
                if type(size) is not int:
                    raise TypeError("CONNECT-UDP tunnel limits must be integers")
                if not 1 <= size <= 2 * sys.maxsize + 1:
                    raise ValueError(
                        "CONNECT-UDP tunnel limits must fit a positive native size"
                    )
        ordered, _ = _request_fields(headers, ())
        native = _call(
            _native.connect_udp_route,
            template,
            transport,
            username,
            password,
            ordered,
            tunnel_limits,
        )
        object.__setattr__(self, "template", template)
        object.__setattr__(self, "transport", transport)
        object.__setattr__(self, "tunnel_limits", tunnel_limits)
        object.__setattr__(self, "_native", native)
