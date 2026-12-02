"""Reusable caller input for ordinary requests."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import cast

from typing_extensions import Unpack

from ._bodies import PreparedBody
from ._configuration import Header
from ._proxy import _proxy_fields
from ._request import _Headers, _NativeField, _request_fields_with_slots
from ._request_options import (
    _DEFAULT_BODY_LIMIT,
    _JSON_UNSET,
    _Form,
    _Params,
    _prepare_request,
    _request_body_sources,
    _RequestControls,
    _validate_expect_continue,
    _validate_request_controls,
    _validate_request_template,
)


@dataclass(frozen=True, slots=True, init=False, eq=False)
class PreparedRequest:
    """An immutable request that can be sent by either style of client."""

    method: str = field(repr=False)
    url: str = field(repr=False)
    headers: tuple[Header, ...] = field(repr=False)
    trailers: tuple[Header, ...] = field(repr=False)
    slot_headers: tuple[Header, ...] = field(repr=False)
    body: bytes | PreparedBody | None = field(repr=False)
    _controls: tuple[tuple[str, object], ...] = field(repr=False)

    def __init__(self) -> None:
        raise TypeError("use Client.build_request or AsyncClient.build_request")

    def _request_controls(self) -> _RequestControls:
        return cast(_RequestControls, dict(self._controls))


def _snapshot_fields(fields: list[_NativeField]) -> tuple[Header, ...]:
    return tuple(
        Header(name, value, sensitive=sensitive) for name, value, sensitive in fields
    )


def _build_request(
    method: str,
    url: str,
    *,
    headers: _Headers = (),
    trailers: _Headers = (),
    slot_headers: _Headers = (),
    params: _Params | None = None,
    json: object = _JSON_UNSET,
    form: _Form | None = None,
    maximum_body_bytes: int = _DEFAULT_BODY_LIMIT,
    body: bytes | PreparedBody | None = None,
    **controls: Unpack[_RequestControls],
) -> PreparedRequest:
    if unsupported := controls.keys() - _RequestControls.__optional_keys__:
        name = min(unsupported)
        raise TypeError(f"build_request() got an unexpected keyword argument {name!r}")
    if not isinstance(method, str):
        raise TypeError("method must be str")
    if not isinstance(url, str):
        raise TypeError("url must be str")
    if body is not None and not isinstance(body, (bytes, PreparedBody)):
        raise TypeError("prepared request body must be bytes or PreparedBody")

    context = controls.get("context")
    _validate_request_template(controls.get("template"), context)
    if context is not None and not isinstance(context, str):
        raise TypeError("context must be str")
    protocol = controls.get("protocol")
    if protocol is not None and not isinstance(protocol, str):
        raise TypeError("protocol must be str")
    _proxy_fields(controls.get("proxy"), allow_inherit=True)
    timeout_ms = controls.get("timeout_ms")
    if timeout_ms is not None and not isinstance(timeout_ms, int):
        raise TypeError("timeout_ms must be an integer")
    _validate_expect_continue(controls.get("expect_continue_ms"))
    _validate_request_controls(
        timeout_ms=timeout_ms,
        timeouts=controls.get("timeouts"),
        content_decoding=controls.get("content_decoding"),
        retry_policy=controls.get("retry_policy"),
        transfer_control=None,
        diagnostics=None,
        redirect_policy=controls.get("redirect_policy"),
        redirect_history_limit=controls.get("redirect_history_limit"),
        alt_svc_alternative=controls.get("alt_svc_alternative"),
    )

    url, headers, encoded_body = _prepare_request(
        url, headers, body, None, params, json, form, maximum_body_bytes
    )
    _request_body_sources(encoded_body, controls.get("body_length"), None)
    ordered, trailing, slots = _request_fields_with_slots(
        headers, trailers, slot_headers
    )

    request = object.__new__(PreparedRequest)
    object.__setattr__(request, "method", method)
    object.__setattr__(request, "url", url)
    object.__setattr__(request, "headers", _snapshot_fields(ordered))
    object.__setattr__(request, "trailers", _snapshot_fields(trailing))
    object.__setattr__(request, "slot_headers", _snapshot_fields(slots))
    object.__setattr__(request, "body", encoded_body)
    object.__setattr__(request, "_controls", tuple(controls.items()))
    return request
