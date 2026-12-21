"""Request options and preparation before native dispatch."""

from __future__ import annotations

import json as _json
from collections.abc import AsyncIterable, Iterable, Mapping
from typing import TypeAlias, TypedDict, cast
from urllib.parse import urlencode

from . import _header_hooks, _multipart, _native, _request_hooks, _upload
from ._bodies import PreparedBody, StreamingMultipartBody, _encoded_maximum
from ._configuration import (
    ContentDecoding,
    Header,
    RedirectPolicy,
    RetryPolicy,
    TimeoutOverrides,
    _Inherit,
    _redirect_count,
)
from ._diagnostics import RequestDiagnostics
from ._errors import _call
from ._http3 import AltSvcAlternative
from ._proxy import _proxy_fields, _ProxyInput
from ._request import _Headers, _Protocol, _request_fields, _RequestContext, _UploadPath
from ._request_template import RequestTemplate
from ._session import AttemptBudget
from ._streaming_body import StreamingBody
from ._transfer import TransferControl

_QueryValue: TypeAlias = str | int | float | bool | None
_Params: TypeAlias = Mapping[str, _QueryValue] | Iterable[tuple[str, _QueryValue]]
_Form: TypeAlias = Mapping[str, str] | Iterable[tuple[str, str]]
_AsyncBody: TypeAlias = (
    bytes
    | PreparedBody
    | StreamingBody
    | StreamingMultipartBody
    | AsyncIterable[bytes]
    | None
)
_SyncBody: TypeAlias = (
    bytes
    | PreparedBody
    | StreamingBody
    | StreamingMultipartBody
    | Iterable[bytes]
    | None
)


class _RequestControls(TypedDict, total=False):
    context: _RequestContext | None
    template: RequestTemplate | None
    protocol: _Protocol | None
    proxy: _ProxyInput | _Inherit
    alt_svc_alternative: AltSvcAlternative | None
    expect_continue_ms: int | None
    body_length: int | None
    timeout_ms: int | None
    timeouts: TimeoutOverrides | None
    content_decoding: ContentDecoding | None
    redirect_policy: RedirectPolicy | None
    redirect_history_limit: int | None
    retry_policy: RetryPolicy | None


class _RequestContent(TypedDict, total=False):
    params: _Params | None
    json: object
    form: _Form | None
    maximum_body_bytes: int
    headers: _Headers
    slot_headers: _Headers
    trailers: _Headers


class _BuildRequestOptions(_RequestControls, _RequestContent, total=False):
    body: bytes | PreparedBody | None


class _RequestOptions(_RequestControls, _RequestContent, total=False):
    upload: _UploadPath | None
    budget: AttemptBudget | None
    transfer_control: TransferControl | None
    diagnostics: RequestDiagnostics | None
    without_client_hooks: bool


class _AsyncRequestOptions(_RequestOptions, total=False):
    request_hooks: _request_hooks.Observers | None
    header_hooks: Iterable[_header_hooks.AsyncHeaderHook]
    body: _AsyncBody


class _SyncRequestOptions(_RequestOptions, total=False):
    request_hooks: _request_hooks.RequestHooks | None
    header_hooks: Iterable[_header_hooks.HeaderHook]
    body: _SyncBody


_DEFAULT_BODY_LIMIT = 16 * 1024 * 1024
_JSON_UNSET = object()


def _query_url(url: str, params: _Params | None) -> str:
    if params is None:
        return url
    if not isinstance(url, str):
        raise TypeError("url must be str")

    pairs: Iterable[tuple[str, _QueryValue]]
    if isinstance(params, Mapping):
        pairs = cast(Mapping[str, _QueryValue], params).items()
    else:
        pairs = params
    # Append without decoding or normalizing existing escapes or relative paths.
    target, marker, fragment = url.partition("#")
    separator = (
        "?" if "?" not in target else ("" if target.endswith(("?", "&")) else "&")
    )
    encoded: list[str] = []
    size = len(url.encode("utf-8"))
    for index, pair in enumerate(pairs):
        if index >= 65536:
            raise ValueError("params exceed 65536 pairs")
        if not isinstance(pair, tuple) or len(pair) != 2:
            raise TypeError("params must contain (name, value) tuples")
        name, value = pair
        if not isinstance(name, str):
            raise TypeError("param names must be str")
        if value is None:
            continue
        if not isinstance(value, (str, int, float)):
            raise TypeError("param values must be str, int, float, bool or None")
        if isinstance(value, bool):
            value = "true" if value else "false"
        if len(name) + len(str(value)) > 65536 - size:
            raise ValueError("url and params exceed 65536 bytes")
        field = urlencode(((name, value),))
        size += len(field) + (1 if encoded else len(separator))
        if size > 65536:
            raise ValueError("url and params exceed 65536 bytes")
        encoded.append(field)
    if not encoded:
        return url

    return target + separator + "&".join(encoded) + marker + fragment


def _json_body(value: object, maximum: int) -> bytes:
    _encoded_maximum(maximum)
    output = bytearray()
    encoder = _json.JSONEncoder(
        ensure_ascii=False, allow_nan=False, separators=(",", ":")
    )
    for chunk in encoder.iterencode(value):
        if len(chunk) > maximum - len(output):
            raise ValueError("JSON body exceeds maximum_body_bytes")
        data = chunk.encode("utf-8")
        if len(data) > maximum - len(output):
            raise ValueError("JSON body exceeds maximum_body_bytes")
        output.extend(data)
    return bytes(output)


def _encoded_headers(headers: _Headers, content_type: str) -> _Headers:
    ordered, _ = _request_fields(headers, ())
    matching = [value for name, value, _ in ordered if name.lower() == "content-type"]
    if matching and matching != [content_type.encode("ascii")]:
        raise ValueError("encoded body requires one matching Content-Type header")
    if not matching:
        ordered.append(("content-type", content_type.encode("ascii"), False))
    return tuple(
        Header(name, value, sensitive=sensitive) for name, value, sensitive in ordered
    )


def _prepare_request(
    url: str,
    headers: _Headers,
    body: _AsyncBody,
    upload: _UploadPath | None,
    params: _Params | None,
    json: object,
    form: _Form | None,
    maximum_body_bytes: int,
) -> tuple[str, _Headers, _AsyncBody]:
    if (
        sum(
            (
                body is not None,
                upload is not None,
                json is not _JSON_UNSET,
                form is not None,
            )
        )
        > 1
    ):
        raise ValueError("pass only one of body, upload, json or form")
    url = _query_url(url, params)
    if json is not _JSON_UNSET:
        data = _json_body(json, maximum_body_bytes)
        body = PreparedBody._wrap(
            _call(
                _native.NativePreparedBody.encoded,
                data,
                "application/json",
                maximum_body_bytes,
            )
        )
        headers = _encoded_headers(headers, "application/json")
    elif form is not None:
        pairs = form.items() if isinstance(form, Mapping) else form
        body = PreparedBody.form(pairs, maximum_bytes=maximum_body_bytes)
        headers = _encoded_headers(headers, body.content_type)
    return url, headers, body


def _validate_expect_continue(value: int | None) -> None:
    if value is None:
        return
    if type(value) is not int:
        raise TypeError("expect_continue_ms must be an integer")
    if not 0 <= value <= 2**64 - 1:
        raise ValueError("expect_continue_ms must fit an unsigned 64-bit integer")


def _validate_request_template(
    template: RequestTemplate | None, context: _RequestContext | None
) -> None:
    if template is not None:
        if context is not None:
            raise ValueError("pass context or template, not both")
        if not isinstance(template, RequestTemplate):
            raise TypeError("template must be a RequestTemplate")


def _request_target_fields(
    *,
    protocol: _Protocol | None,
    proxy: _ProxyInput | _Inherit,
    context: _RequestContext | None,
    template: RequestTemplate | None,
    raw_http1: tuple[bytes, int] | None,
) -> _native._RequestFields:
    fields: _native._RequestFields = {}
    if raw_http1 is not None:
        fields["raw_http1"] = raw_http1
    if protocol is not None:
        fields["protocol"] = protocol
    proxy_fields, route = _proxy_fields(proxy, allow_inherit=True)
    if proxy_fields is not None:
        fields["proxy"] = proxy_fields
    if route is not None:
        fields["route"] = route

    _validate_request_template(template, context)
    if template is not None:
        fields["template"] = template._native
    if context is not None:
        fields["context"] = context
    return fields


def _validate_request_controls(
    *,
    timeout_ms: int | None,
    timeouts: TimeoutOverrides | None,
    content_decoding: ContentDecoding | None,
    retry_policy: RetryPolicy | None,
    transfer_control: TransferControl | None,
    diagnostics: RequestDiagnostics | None,
    redirect_policy: RedirectPolicy | None,
    redirect_history_limit: int | None,
    alt_svc_alternative: AltSvcAlternative | None,
) -> None:
    if timeouts is not None and not isinstance(timeouts, TimeoutOverrides):
        raise TypeError("request timeouts must be TimeoutOverrides")
    if timeout_ms is not None and timeouts is not None:
        raise ValueError("pass timeout_ms or timeouts, not both")
    if content_decoding is not None and not isinstance(
        content_decoding, ContentDecoding
    ):
        raise TypeError("content_decoding must be ContentDecoding")
    if retry_policy is not None and not isinstance(retry_policy, RetryPolicy):
        raise TypeError("retry_policy must be RetryPolicy")
    if transfer_control is not None and not isinstance(
        transfer_control, TransferControl
    ):
        raise TypeError("transfer_control must be TransferControl")
    if diagnostics is not None and not isinstance(diagnostics, RequestDiagnostics):
        raise TypeError("diagnostics must be RequestDiagnostics")
    if redirect_policy is not None and not isinstance(redirect_policy, RedirectPolicy):
        raise TypeError("redirect_policy must be RedirectPolicy")
    if redirect_history_limit is not None:
        _redirect_count(redirect_history_limit, positive=True)
    if alt_svc_alternative is not None and not isinstance(
        alt_svc_alternative, AltSvcAlternative
    ):
        raise TypeError("alt_svc_alternative must be an AltSvcAlternative")


def _request_body_sources(
    body: _AsyncBody,
    body_length: int | None,
    upload: _UploadPath | None,
) -> tuple[PreparedBody | None, AsyncIterable[bytes] | None]:
    prepared = body if isinstance(body, PreparedBody) else None
    producer = body is not None and not isinstance(
        body, (bytes, PreparedBody, StreamingBody, StreamingMultipartBody)
    )
    if body is not None and upload is not None:
        raise ValueError("pass body or upload, not both")
    if producer and not isinstance(body, AsyncIterable):
        raise TypeError(
            "AsyncClient body must be bytes, PreparedBody, StreamingBody or AsyncIterable[bytes]"
        )
    if isinstance(body, StreamingMultipartBody) and body_length is not None:
        raise ValueError("body_length is not available for streaming multipart")
    if prepared is not None and body_length is not None:
        if type(body_length) is not int or body_length != prepared.length:
            raise ValueError("body_length must equal the prepared encoded length")
    else:
        _upload.length(body_length, producer or isinstance(body, StreamingBody))
    return prepared, cast(AsyncIterable[bytes], body) if producer else None


def _set_body_fields(
    fields: _native._RequestFields,
    body: _AsyncBody,
    body_length: int | None,
    prepared: PreparedBody | None,
    pump: _upload.Upload | None,
) -> None:
    fields["body"] = None
    if isinstance(pump, _multipart.Upload):
        fields["multipart"] = pump.native
    elif prepared is not None:
        fields["prepared_body"] = prepared._native
        if body_length is not None:
            fields["body_length"] = body_length
    elif pump is not None:
        fields["producer"] = cast("_native.NativeUpload", pump.native)
    else:
        fields["body"] = cast(bytes | None, body)
