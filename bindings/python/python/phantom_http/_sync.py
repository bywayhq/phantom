"""Synchronous client/response adapters bound to one private event loop."""

from __future__ import annotations

import asyncio
import contextlib
import threading
from collections.abc import (
    AsyncGenerator,
    Callable,
    Coroutine,
    Generator,
    Iterable,
    Iterator,
)

from typing_extensions import Self, Unpack

from . import _header_hooks, _request_hooks, _storage, _upload
from ._bodies import PreparedBody, StreamingMultipartBody
from ._certificates import ClientCertificate
from ._client import _BrowserOptions
from ._configuration import (
    INHERIT,
    ContentDecoding,
    Proxy,
    RedirectPolicy,
    RetryPolicy,
    SessionSharing,
    TimeoutOverrides,
    Timeouts,
    Trust,
    _Http1WriteStrategy,
    _Inherit,
)
from ._cookie_limits import CookieLimits
from ._diagnostics import (
    RequestDiagnostics,
)
from ._environment_proxy import EnvironmentProxies
from ._errors import (
    _T,
    ClientClosed,
    Error,
    _call,
    _primary_error,
)
from ._event_source import EventSource, _SseProtocol, _SyncEventSourceOptions
from ._http3 import AltSvcAlternative
from ._network import NetworkOptions
from ._pool import PoolOptions
from ._prepared_request import PreparedRequest, _build_request
from ._profile import Profile
from ._proxy import _ProxyInput
from ._raw_request import _raw_http1, _SyncRawHttp1Options
from ._request import _Context, _Headers, _Protocol, _RequestContext, _UploadPath
from ._request_options import (
    _DEFAULT_BODY_LIMIT,
    _JSON_UNSET,
    _BuildRequestOptions,
    _Form,
    _Params,
    _SyncBody,
    _SyncRequestOptions,
)
from ._request_template import RequestTemplate
from ._resolver import AsyncDnsResolver
from ._response import (
    AsyncResponse,
    BufferedResponse,
    RedirectHistory,
    ResponseTrailers,
    _read_limit,
)
from ._session import (
    _NO_SHARED_STATE,
    AttemptBudget,
)
from ._sse import _DEFAULT_SSE_LIMITS, EventStream, SseLimits
from ._state_transfer import AltSvcSnapshot, CookieSnapshot
from ._streaming_body import StreamingBody
from ._sync_websocket import WebSocket
from ._transfer import TransferControl
from ._transport_diagnostics import TlsKeyLog, TransportDiagnostics
from ._websocket import (
    _DEFAULT_WEBSOCKET_LIMITS,
    AsyncWebSocket,
    WebSocketError,
    WebSocketLimits,
    WebSocketRetry,
    _WebSocketProtocol,
)
from ._websocket_compression import PerMessageDeflate


class HTTPStatusError(Error):
    """An explicit status check failed; the response remains readable."""

    def __init__(self, response: Response | AsyncResponse | BufferedResponse) -> None:
        super().__init__("response", "http_status", response.protocol)
        self.response = response
        self.status_code = response.status_code
        self.args = (f"response: HTTP status {self.status_code}",)


class Response:
    """Synchronous response with an owned body."""

    def __init__(self, client: Client, response: AsyncResponse) -> None:
        self._client = client
        self._response = response
        self.status = response.status
        self.protocol = response.protocol
        self.headers = response.headers

    @property
    def url(self) -> str:
        return self._response.url

    @property
    def redirects_followed(self) -> int:
        return self._response.redirects_followed

    @property
    def connection_setup_retries(self) -> int:
        return self._response.connection_setup_retries

    @property
    def redirect_history(self) -> RedirectHistory | None:
        return self._response.redirect_history

    @property
    def decoded_content_codings(self) -> tuple[str, ...]:
        return self._response.decoded_content_codings

    @property
    def trailers(self) -> ResponseTrailers:
        return self._response.trailers

    @property
    def status_code(self) -> int:
        return self.status

    def raise_for_status(self) -> None:
        """Raise for HTTP 4xx/5xx without consuming or closing the body."""
        if 400 <= self.status < 600:
            raise HTTPStatusError(self)

    def check_status(self) -> Self:
        """Raise for HTTP 4xx/5xx or return this response unchanged."""
        self.raise_for_status()
        return self

    def read(self, *, max_bytes: int) -> bytes:
        return self._client._run(lambda: self._response.read(max_bytes=max_bytes))

    def events(self, *, limits: SseLimits = _DEFAULT_SSE_LIMITS) -> EventStream:
        """Convert this unread response to a one-response event iterator."""
        self._client._check_thread_loop()
        return EventStream(self._client, self._response.events(limits=limits))

    def text(
        self, *, max_bytes: int, encoding: str = "utf-8", errors: str = "strict"
    ) -> str:
        return self._client._run(
            lambda: self._response.text(
                max_bytes=max_bytes, encoding=encoding, errors=errors
            )
        )

    def json(self, *, max_bytes: int) -> object:
        return self._client._run(lambda: self._response.json(max_bytes=max_bytes))

    def iter_bytes(self, chunk_size: int = 65536) -> Generator[bytes, None, None]:
        try:
            while (
                chunk := self._client._run(
                    lambda: self._response.read_chunk(chunk_size)
                )
            ) is not None:
                yield chunk
        except BaseException as error:
            try:
                self.close()
            except BaseException as cleanup:
                raise _primary_error(error, cleanup=cleanup) from None
            raise
        else:
            self.close()

    def iter_text(self, chunk_size: int = 65536) -> Generator[str, None, None]:
        """Decode an unread body using its charset and any Unicode BOM."""
        return self._iterate_text(self._response.iter_text(chunk_size))

    def iter_lines(
        self, chunk_size: int = 65536, *, max_line_bytes: int = 1024 * 1024
    ) -> Generator[str, None, None]:
        """Decode CR, LF or CRLF delimited lines under a UTF-8 byte limit."""
        return self._iterate_text(
            self._response.iter_lines(chunk_size, max_line_bytes=max_line_bytes)
        )

    def _iterate_text(
        self, stream: AsyncGenerator[str, None]
    ) -> Generator[str, None, None]:
        async def next_text() -> str | None:
            return await anext(stream, None)

        async def close_stream() -> None:
            await stream.aclose()

        try:
            while (text := self._client._run(next_text)) is not None:
                yield text
        except BaseException as error:
            if not self._client._loop.is_closed():
                try:
                    self._client._run(close_stream)
                except BaseException as cleanup:
                    raise _primary_error(error, cleanup=cleanup) from None
            raise

    def close(self) -> None:
        self._client._check_thread_loop()
        # Native abort remains usable after a successful client shutdown.
        _call(self._response._native.close)
        if not self._client._loop.is_closed():
            self._client._run(lambda: self._response.aclose())

    def __enter__(self) -> Response:
        return self

    def __exit__(self, _: object, error: BaseException | None, __: object) -> None:
        try:
            self.close()
        except BaseException as cleanup:
            if error is not None:
                raise _primary_error(error, cleanup=cleanup) from None
            raise


class _SyncBrowserOptions(_BrowserOptions, total=False):
    header_hooks: Iterable[_header_hooks.HeaderHook]
    request_hooks: _request_hooks.RequestHooks | None


class Client:
    """Synchronous client with ordinary HTTP header hooks.

    Use from its creating thread outside a running event loop.
    """

    _waiting_for_response = False

    @classmethod
    def browser(
        cls,
        selector: str | Profile,
        *,
        context: _Context = "profile",
        **options: Unpack[_SyncBrowserOptions],
    ) -> Client:
        """Use the selected or derived profile's template unless overridden."""
        profile = (
            selector if isinstance(selector, Profile) else Profile.browser(selector)
        )
        return cls(profile=profile, context=context, **options)

    def __init__(
        self,
        *,
        profile: str | Profile,
        protocol: _Protocol = "negotiated",
        http1_write_strategy: _Http1WriteStrategy = "automatic",
        context: _Context | None = None,
        proxy: _ProxyInput | _Inherit = INHERIT,
        environment_proxies: EnvironmentProxies | None = None,
        cookies: bool | CookieLimits = True,
        timeout_ms: int | None = None,
        base_url: str | None = None,
        trust: Trust | None = None,
        timeouts: Timeouts | None = None,
        redirect_policy: RedirectPolicy | None = None,
        retry_policy: RetryPolicy | None = None,
        client_certificate: ClientCertificate | None = None,
        client_certificates_for: tuple[tuple[str, ClientCertificate], ...] = (),
        network: NetworkOptions | None = None,
        pool: PoolOptions | None = None,
        transport_diagnostics: TransportDiagnostics | None = None,
        header_hooks: Iterable[_header_hooks.HeaderHook] = (),
        request_hooks: _request_hooks.RequestHooks | None = None,
    ) -> None:
        # Keep the public constructor seam used by applications and test doubles.
        from . import AsyncClient

        if isinstance(network, NetworkOptions) and isinstance(
            network.dns, AsyncDnsResolver
        ):
            raise TypeError("Client requires a synchronous DNS resolver")
        if (
            request_hooks is not None
            and type(request_hooks) is not _request_hooks.RequestHooks
        ):
            raise TypeError("Client request_hooks must be RequestHooks")
        self._thread = threading.get_ident()
        self._check_thread_loop()
        self._async = AsyncClient(
            profile=profile,
            protocol=protocol,
            http1_write_strategy=http1_write_strategy,
            context=context,
            proxy=proxy,
            environment_proxies=environment_proxies,
            cookies=cookies,
            timeout_ms=timeout_ms,
            base_url=base_url,
            trust=trust,
            timeouts=timeouts,
            redirect_policy=redirect_policy,
            retry_policy=retry_policy,
            client_certificate=client_certificate,
            client_certificates_for=client_certificates_for,
            network=network,
            pool=pool,
            transport_diagnostics=transport_diagnostics,
            header_hooks=header_hooks,
            request_hooks=request_hooks,
        )
        self._loop = asyncio.new_event_loop()
        self.cookies = self._async.cookies

    def _check_thread_loop(self) -> None:
        if self._thread != threading.get_ident():
            raise RuntimeError("synchronous clients belong to their creating thread")
        if self._waiting_for_response:
            raise RuntimeError("synchronous client already waiting for a response")
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return
        raise RuntimeError("use AsyncClient inside a running event loop")

    def _run(self, make_coroutine: Callable[[], Coroutine[object, object, _T]]) -> _T:
        self._check_thread_loop()
        if self._loop.is_closed():
            raise ClientClosed("request", "client_closed")
        task = self._loop.create_task(make_coroutine())
        try:
            return self._loop.run_until_complete(task)
        except KeyboardInterrupt:
            task.cancel()
            # A racing completion must not replace the original interruption.
            with contextlib.suppress(BaseException):
                self._loop.run_until_complete(task)
            raise

    @property
    def is_closed(self) -> bool:
        return self._async.is_closed

    @property
    def key_log(self) -> TlsKeyLog | None:
        """The client-owned TLS secrets queue, if enabled."""
        return self._async.key_log

    def event_source(
        self,
        url: str,
        *,
        protocol: _SseProtocol,
        **options: Unpack[_SyncEventSourceOptions],
    ) -> EventSource:
        """Open a reconnecting iterator; callbacks run on this client's loop.

        Client hooks precede source hooks on every GET. Callbacks must be
        synchronous. without_client_hooks skips inherited header callbacks only.
        redirect_policy replaces the client policy for every GET. None inherits it.
        """
        self._check_thread_loop()
        opening = self._async.event_source(url, protocol=protocol, **options)
        return EventSource(self, self._run(lambda: opening._connect(synchronous=True)))

    def websocket(
        self,
        url: str,
        *,
        protocol: _WebSocketProtocol = "h1",
        headers: _Headers = (),
        limits: WebSocketLimits = _DEFAULT_WEBSOCKET_LIMITS,
        handshake_timeout_ms: int | None | _Inherit = INHERIT,
        retry: WebSocketRetry | None = None,
        proxy: _ProxyInput | _Inherit = INHERIT,
        permessage_deflate: bool | PerMessageDeflate = False,
    ) -> WebSocket:
        """Open a socket on this client's profile and synchronous loop."""

        async def connect() -> AsyncWebSocket:
            return await self._async.websocket(
                url,
                protocol=protocol,
                headers=headers,
                limits=limits,
                handshake_timeout_ms=handshake_timeout_ms,
                retry=retry,
                proxy=proxy,
                permessage_deflate=permessage_deflate,
            )

        try:
            return WebSocket(self, self._run(connect))
        except WebSocketError as error:
            if isinstance(error.response, AsyncResponse):
                error.response = Response(self, error.response)
            raise

    def fork(self, *, sharing: SessionSharing = _NO_SHARED_STATE) -> Client:
        """Create a fork with its own synchronous loop and shutdown lifecycle."""
        self._check_thread_loop()
        client = object.__new__(Client)
        client._thread = threading.get_ident()
        client._loop = asyncio.new_event_loop()
        try:
            client._async = self._async.fork(sharing=sharing)
            client.cookies = client._async.cookies
        except BaseException:
            client._loop.close()
            raise
        return client

    def export_cookies(self) -> CookieSnapshot | None:
        """Export cookies oldest first; None means the cookie jar is disabled."""
        self._check_thread_loop()
        return self._async._session.export_cookies()

    def import_cookies(self, snapshot: CookieSnapshot) -> None:
        """Validate atomically, then merge without replacing existing cookies."""
        self._check_thread_loop()
        operation = self._async._session.prepare_cookie_import(snapshot)
        operation()

    def export_alt_svc(self) -> AltSvcSnapshot | None:
        """Export direct alternatives in LRU order; None means discovery is disabled."""
        self._check_thread_loop()
        return self._async._session.export_alt_svc()

    def import_alt_svc(self, snapshot: AltSvcSnapshot) -> None:
        """Validate atomically, then merge compatible unexpired direct alternatives."""
        self._check_thread_loop()
        operation = self._async._session.prepare_alt_svc_import(snapshot)
        operation()

    def export_session_tickets(self, key: bytes) -> bytes:
        """Export authenticated encrypted tickets using a caller-owned 32-byte key."""
        self._check_thread_loop()
        operation = self._async._session.prepare_ticket_export(key)
        return operation()

    def import_session_tickets(
        self,
        snapshot: bytes,
        key: bytes,
        *,
        receiving_routes: Iterable[str | Proxy | None] = (),
    ) -> None:
        """Replace matching ticket caches; supply routes used only by individual requests."""
        self._check_thread_loop()
        operation = self._async._session.prepare_ticket_import(
            snapshot, key, receiving_routes
        )
        operation()

    def export_session(self, key: bytes) -> bytes:
        """Export supported state without changing this client or its pools."""
        self._check_thread_loop()
        operation = self._async._session.prepare_export(key)
        return operation()

    def restore_session(
        self,
        snapshot: bytes,
        key: bytes,
        *,
        receiving_routes: Iterable[str | Proxy | None] = (),
    ) -> Client:
        """Restore a checkpoint into a new client with its own synchronous loop."""
        self._check_thread_loop()
        operation = self._async._session.prepare_restore(
            snapshot, key, receiving_routes
        )
        native = operation()
        client = object.__new__(Client)
        client._thread = threading.get_ident()
        client._loop = asyncio.new_event_loop()
        try:
            client._async = self._async._with_native(native)
            client.cookies = client._async.cookies
        except BaseException:
            client._loop.close()
            raise
        return client

    def save_session(
        self, store: _storage.SessionStore, name: str, key: bytes, *, timeout: float
    ) -> None:
        """Save encrypted state; blocking CPU/backend calls cannot be preempted."""
        self._check_thread_loop()
        deadline = _storage._deadline(name, timeout)
        key = _storage._key(key)
        snapshot = self.export_session(key)
        _storage._check(deadline)
        try:
            store.save(name, snapshot)
        except Exception as error:
            _storage._check(deadline)
            raise _storage.SessionStorageError("backend", error) from None
        _storage._check(deadline)

    def load_session(
        self,
        store: _storage.SessionStore,
        name: str,
        key: bytes,
        *,
        timeout: float,
        receiving_routes: Iterable[str | Proxy | None] = (),
    ) -> Client | None:
        """Restore independent state; a backend failure never means absence."""
        self._check_thread_loop()
        deadline = _storage._deadline(name, timeout)
        key = _storage._key(key)
        routes = tuple(receiving_routes)
        _storage._check(deadline)
        try:
            snapshot = store.load(name)
        except Exception as error:
            _storage._check(deadline)
            raise _storage.SessionStorageError("backend", error) from None
        _storage._check(deadline)
        snapshot = _storage._loaded(snapshot)
        if snapshot is None:
            return None
        restored = self.restore_session(snapshot, key, receiving_routes=routes)
        try:
            _storage._check(deadline)
        except BaseException as error:
            try:
                restored.abort()
            except BaseException as cleanup:
                raise _primary_error(error, cleanup=cleanup) from None
            raise
        return restored

    def get(self, url: str, **options: Unpack[_SyncRequestOptions]) -> Response:
        """Send GET and return the response head."""
        return self.request("GET", url, **options)

    def head(self, url: str, **options: Unpack[_SyncRequestOptions]) -> Response:
        """Send HEAD and return the response head."""
        return self.request("HEAD", url, **options)

    def post(self, url: str, **options: Unpack[_SyncRequestOptions]) -> Response:
        """Send POST and return the response head."""
        return self.request("POST", url, **options)

    def put(self, url: str, **options: Unpack[_SyncRequestOptions]) -> Response:
        """Send PUT and return the response head."""
        return self.request("PUT", url, **options)

    def patch(self, url: str, **options: Unpack[_SyncRequestOptions]) -> Response:
        """Send PATCH and return the response head."""
        return self.request("PATCH", url, **options)

    def delete(self, url: str, **options: Unpack[_SyncRequestOptions]) -> Response:
        """Send DELETE and return the response head."""
        return self.request("DELETE", url, **options)

    def options(self, url: str, **options: Unpack[_SyncRequestOptions]) -> Response:
        """Send OPTIONS and return the response head."""
        return self.request("OPTIONS", url, **options)

    def request_buffered(
        self,
        method: str,
        url: str,
        *,
        max_bytes: int,
        **options: Unpack[_SyncRequestOptions],
    ) -> BufferedResponse:
        """Send a request and collect its complete body within max_bytes."""
        maximum = _read_limit(max_bytes)
        if not options and type(self) is Client and "request" not in vars(self):
            self._check_thread_loop()
            if self._loop.is_closed():
                raise ClientClosed("request", "client_closed")
            if not self._async._needs_python_dispatch():
                # Signal handlers may run while the native wait releases the GIL.
                try:
                    self._waiting_for_response = True
                    native, content = _call(
                        self._async._native.request_buffered_sync, method, url, maximum
                    )
                finally:
                    self._waiting_for_response = False
                return BufferedResponse._from_response(AsyncResponse(native), content)
            # Hooks and outstanding uploads need the private loop.
            return self._run(
                lambda: self._async._buffered_default(
                    method, url, maximum, synchronous=True
                )
            )
        response = self.request(method, url, **options)
        content = response.read(max_bytes=maximum)
        return BufferedResponse._from_response(response, content)

    @contextlib.contextmanager
    def stream(
        self, method: str, url: str, **options: Unpack[_SyncRequestOptions]
    ) -> Iterator[Response]:
        """Open a response and close it when the context exits."""
        with self.request(method, url, **options) as response:
            yield response

    @contextlib.contextmanager
    def events(
        self,
        method: str,
        url: str,
        *,
        limits: SseLimits = _DEFAULT_SSE_LIMITS,
        **options: Unpack[_SyncRequestOptions],
    ) -> Iterator[EventStream]:
        """Read SSE using the ordinary request options, without reconnecting."""
        if not isinstance(limits, SseLimits):
            raise TypeError("limits must be SseLimits")
        with (
            self.stream(method, url, **options) as response,
            response.events(limits=limits) as events,
        ):
            yield events

    def build_request(
        self, method: str, url: str, **options: Unpack[_BuildRequestOptions]
    ) -> PreparedRequest:
        """Snapshot a reusable request without sending it."""
        return _build_request(method, url, **options)

    def send(
        self,
        request: PreparedRequest,
        *,
        budget: AttemptBudget | None = None,
        header_hooks: Iterable[_header_hooks.HeaderHook] = (),
        without_client_hooks: bool = False,
        request_hooks: _request_hooks.RequestHooks | None = None,
        transfer_control: TransferControl | None = None,
        diagnostics: RequestDiagnostics | None = None,
    ) -> Response:
        """Send a prepared request with this client's current defaults."""
        if not isinstance(request, PreparedRequest):
            raise TypeError("request must be a PreparedRequest")
        return self.request(
            request.method,
            request.url,
            headers=request.headers,
            trailers=request.trailers,
            slot_headers=request.slot_headers,
            body=request.body,
            **request._request_controls(),
            budget=budget,
            header_hooks=header_hooks,
            without_client_hooks=without_client_hooks,
            request_hooks=request_hooks,
            transfer_control=transfer_control,
            diagnostics=diagnostics,
        )

    def request(
        self,
        method: str,
        url: str,
        *,
        context: _RequestContext | None = None,
        template: RequestTemplate | None = None,
        protocol: _Protocol | None = None,
        proxy: _ProxyInput | _Inherit = INHERIT,
        alt_svc_alternative: AltSvcAlternative | None = None,
        params: _Params | None = None,
        json: object = _JSON_UNSET,
        form: _Form | None = None,
        maximum_body_bytes: int = _DEFAULT_BODY_LIMIT,
        headers: _Headers = (),
        slot_headers: _Headers = (),
        header_hooks: Iterable[_header_hooks.HeaderHook] = (),
        without_client_hooks: bool = False,
        request_hooks: _request_hooks.RequestHooks | None = None,
        trailers: _Headers = (),
        expect_continue_ms: int | None = None,
        body: _SyncBody = None,
        body_length: int | None = None,
        upload: _UploadPath | None = None,
        budget: AttemptBudget | None = None,
        timeout_ms: int | None = None,
        timeouts: TimeoutOverrides | None = None,
        content_decoding: ContentDecoding | None = None,
        redirect_policy: RedirectPolicy | None = None,
        redirect_history_limit: int | None = None,
        retry_policy: RetryPolicy | None = None,
        transfer_control: TransferControl | None = None,
        diagnostics: RequestDiagnostics | None = None,
    ) -> Response:
        """Send a request with the same options as AsyncClient.request."""
        if body is not None and not isinstance(
            body, (bytes, PreparedBody, StreamingBody, StreamingMultipartBody, Iterable)
        ):
            raise TypeError(
                "Client body must be bytes, PreparedBody, StreamingBody or Iterable[bytes]"
            )
        source = (
            _upload.SyncSource(body)
            if body is not None
            and not isinstance(
                body, (bytes, PreparedBody, StreamingBody, StreamingMultipartBody)
            )
            else body
        )
        return Response(
            self,
            self._run(
                lambda: self._async._request(
                    method,
                    url,
                    context=context,
                    template=template,
                    protocol=protocol,
                    proxy=proxy,
                    alt_svc_alternative=alt_svc_alternative,
                    params=params,
                    json=json,
                    form=form,
                    maximum_body_bytes=maximum_body_bytes,
                    headers=headers,
                    slot_headers=slot_headers,
                    header_hooks=header_hooks,
                    without_client_hooks=without_client_hooks,
                    request_hooks=request_hooks,
                    trailers=trailers,
                    expect_continue_ms=expect_continue_ms,
                    body=source,
                    body_length=body_length,
                    upload=upload,
                    budget=budget,
                    timeout_ms=timeout_ms,
                    timeouts=timeouts,
                    content_decoding=content_decoding,
                    redirect_policy=redirect_policy,
                    redirect_history_limit=redirect_history_limit,
                    retry_policy=retry_policy,
                    transfer_control=transfer_control,
                    diagnostics=diagnostics,
                    _synchronous=True,
                )
            ),
        )

    def request_from_http1(
        self,
        url: str,
        message: bytes,
        *,
        maximum_bytes: int,
        **options: Unpack[_SyncRawHttp1Options],
    ) -> Response:
        """Import one bounded HTTP/1.1 message and send it to its matching URL."""
        raw = _raw_http1(message, maximum_bytes, options)
        return Response(
            self,
            self._run(
                lambda: self._async._request(
                    None, url, _raw_http1=raw, _synchronous=True, **options
                )
            ),
        )

    def close_idle_connections(self) -> None:
        self._run(lambda: self._async.close_idle_connections())

    def refresh_connections(self) -> None:
        self._run(lambda: self._async.refresh_connections())

    def clear_session_tickets(self) -> int:
        self._check_thread_loop()
        return self._async.clear_session_tickets()

    def clear_dns_cache(self) -> None:
        self._check_thread_loop()
        self._async.clear_dns_cache()

    def clear_client_hints(self) -> None:
        self._check_thread_loop()
        self._async.clear_client_hints()

    def clear_alt_svc(self) -> None:
        self._check_thread_loop()
        self._async.clear_alt_svc()

    def clear_alt_svc_racing_history(self) -> None:
        self._check_thread_loop()
        self._async.clear_alt_svc_racing_history()

    def close(self, *, timeout_ms: int = 5000) -> None:
        """Stop new requests and wait for responses and WebSockets to finish."""
        self._check_thread_loop()
        if self._loop.is_closed():
            return
        # A failed wait keeps this loop available to finish owners and retry.
        self._run(lambda: self._async.close(timeout_ms=timeout_ms))
        self._loop.close()

    def abort(self, *, timeout_ms: int = 5000) -> None:
        """Stop active work and wait for bounded cleanup on this client's loop."""
        self._check_thread_loop()
        if self._loop.is_closed():
            return
        self._run(lambda: self._async.abort(timeout_ms=timeout_ms))
        self._loop.close()

    def __enter__(self) -> Client:
        return self

    def __exit__(self, _: object, error: BaseException | None, __: object) -> None:
        try:
            self.close()
        except BaseException as cleanup:
            if error is not None:
                raise _primary_error(error, cleanup=cleanup) from None
            raise
