"""Validate a bounded HTTP/1.1 message before handing it to the core."""

from __future__ import annotations

import sys
from collections.abc import Iterable
from typing import TypedDict

from . import _header_hooks, _request_hooks
from ._configuration import (
    ContentDecoding,
    RedirectPolicy,
    RetryPolicy,
    TimeoutOverrides,
    _Inherit,
)
from ._diagnostics import RequestDiagnostics
from ._proxy import _ProxyInput
from ._request import _Headers, _RequestContext
from ._request_template import RequestTemplate
from ._session import AttemptBudget
from ._transfer import TransferControl


class _RawHttp1Options(TypedDict, total=False):
    context: _RequestContext | None
    template: RequestTemplate | None
    slot_headers: _Headers
    proxy: _ProxyInput | _Inherit
    budget: AttemptBudget | None
    timeouts: TimeoutOverrides | None
    timeout_ms: int | None
    redirect_policy: RedirectPolicy | None
    redirect_history_limit: int | None
    retry_policy: RetryPolicy | None
    content_decoding: ContentDecoding | None
    transfer_control: TransferControl | None
    diagnostics: RequestDiagnostics | None
    without_client_hooks: bool


class _AsyncRawHttp1Options(_RawHttp1Options, total=False):
    header_hooks: Iterable[_header_hooks.AsyncHeaderHook]
    request_hooks: _request_hooks.Observers | None


class _SyncRawHttp1Options(_RawHttp1Options, total=False):
    header_hooks: Iterable[_header_hooks.HeaderHook]
    request_hooks: _request_hooks.RequestHooks | None


def _raw_http1(
    message: bytes, maximum_bytes: int, options: _RawHttp1Options
) -> tuple[bytes, int]:
    if not _AsyncRawHttp1Options.__optional_keys__.issuperset(options):
        raise TypeError("unsupported raw HTTP/1.1 request option")
    if type(message) is not bytes:
        raise TypeError("message must be bytes")
    if type(maximum_bytes) is not int:
        raise TypeError("maximum_bytes must be an integer")
    if not 0 <= maximum_bytes <= 2 * sys.maxsize + 1:
        raise ValueError("maximum_bytes must fit an unsigned platform integer")
    return message, maximum_bytes
