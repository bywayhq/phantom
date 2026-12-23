"""Reusable async client configuration, requests and shutdown."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Iterable
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, TypedDict

from typing_extensions import Unpack

from . import _header_hooks, _native, _request_hooks, _storage, _upload
from ._bodies import StreamingMultipartBody
from ._certificates import ClientCertificate, _certificate_fields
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
from ._diagnostics import RequestDiagnostics
from ._environment_proxy import EnvironmentProxies
from ._errors import (
    Error,
    TimeoutError,
    _call,
    _error,
    _primary_error,
    _upload_error,
)
from ._event_source import _EventSourceConnect, _EventSourceOptions, _SseProtocol
from ._http3 import AltSvcAlternative
from ._network import NetworkOptions
from ._pool import PoolOptions
from ._prepared_request import PreparedRequest, _build_request
from ._profile import Profile
from ._proxy import _proxy_fields, _ProxyInput
from ._raw_request import _AsyncRawHttp1Options, _raw_http1
from ._request import (
    _Context,
    _Headers,
    _Protocol,
    _request_fields_with_slots,
    _RequestContext,
    _UploadPath,
)
from ._request_options import (
    _DEFAULT_BODY_LIMIT,
    _JSON_UNSET,
    _AsyncBody,
    _AsyncRequestOptions,
    _BuildRequestOptions,
    _Form,
    _Params,
    _prepare_request,
    _request_body_sources,
    _request_target_fields,
    _set_body_fields,
    _validate_expect_continue,
    _validate_request_controls,
)
from ._request_template import RequestTemplate
from ._response import AsyncResponse, BufferedResponse, _read_limit
from ._session import (
    _NO_SHARED_STATE,
    AttemptBudget,
    Cookies,
    _SessionTransfer,
)
from ._sse import _DEFAULT_SSE_LIMITS, AsyncEventStream, SseLimits
from ._state_transfer import AltSvcSnapshot, CookieSnapshot
from ._streaming_body import StreamingBody
from ._tcp_connector import AsyncTcpConnector
from ._transfer import TransferControl
from ._transport_diagnostics import TlsKeyLog, TransportDiagnostics
from ._websocket import (
    _DEFAULT_WEBSOCKET_LIMITS,
    WebSocketLimits,
    WebSocketRetry,
    _WebSocketConnect,
    _WebSocketProtocol,
)
from ._websocket_compression import PerMessageDeflate

if TYPE_CHECKING:
    from ._native import _RequestInput


class _ClientFields(TypedDict, total=False):
    http1_write_strategy: _Http1WriteStrategy
    route: _native.NativeRoute
    environment_proxies: _native.NativeEnvironmentProxies
    cookie_limits: CookieLimits
    redirect_credential_headers: tuple[str, ...]
    network: NetworkOptions
    pool: PoolOptions
    transport_diagnostics: TransportDiagnostics
    tcp_connector: _native.NativeTcpConnector
    server_spki_pins: tuple[bytes, ...]
    proxy_server_spki_pins: tuple[bytes, ...]


class _BrowserOptions(TypedDict, total=False):
    protocol: _Protocol
    http1_write_strategy: _Http1WriteStrategy
    proxy: _ProxyInput | _Inherit
    environment_proxies: EnvironmentProxies | None
    cookies: bool | CookieLimits
    timeout_ms: int | None
    base_url: str | None
    trust: Trust | None
    timeouts: Timeouts | None
    redirect_policy: RedirectPolicy | None
    retry_policy: RetryPolicy | None
    client_certificate: ClientCertificate | None
    client_certificates_for: tuple[tuple[str, ClientCertificate], ...]
    network: NetworkOptions | None
    pool: PoolOptions | None
    transport_diagnostics: TransportDiagnostics | None


class _AsyncBrowserOptions(_BrowserOptions, total=False):
    tcp_connector: AsyncTcpConnector | None
    header_hooks: Iterable[_header_hooks.AsyncHeaderHook]
    request_hooks: _request_hooks.Observers | None


def _shutdown_timeout(timeout_ms: int) -> None:
    if type(timeout_ms) is not int:
        raise TypeError("timeout_ms must be an integer")
    if not 0 <= timeout_ms <= 2**64 - 1:
        raise ValueError("timeout_ms must fit an unsigned 64-bit integer")


class AsyncClient:
    """Reuse connections and cookies; header_hooks apply to ordinary HTTP sends."""

    @classmethod
    def browser(
        cls,
        selector: str | Profile,
        *,
        context: _Context = "profile",
        **options: Unpack[_AsyncBrowserOptions],
    ) -> AsyncClient:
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
        tcp_connector: AsyncTcpConnector | None = None,
        pool: PoolOptions | None = None,
        transport_diagnostics: TransportDiagnostics | None = None,
        header_hooks: Iterable[_header_hooks.AsyncHeaderHook] = (),
        request_hooks: _request_hooks.Observers | None = None,
    ) -> None:
        self._request_hooks = _request_hooks._checked(request_hooks)
        self._header_hooks = _header_hooks._snapshot(header_hooks)
        self._redirect_policy = redirect_policy
        self._header_pumps: set[_header_hooks.Hooks] = set()
        self._logical_cleanup_error: Error | None = None
        self._uploads: set[_upload.Upload] = set()

        if pool is not None:
            if type(pool) is not PoolOptions:
                raise TypeError("pool must be PoolOptions")
            pool._validate()
        if network is not None:
            if type(network) is not NetworkOptions:
                raise TypeError("network must be NetworkOptions")
            network._validate()
        if transport_diagnostics is not None:
            if type(transport_diagnostics) is not TransportDiagnostics:
                raise TypeError("transport_diagnostics must be TransportDiagnostics")
            transport_diagnostics._validate()
        certificate_fields = _certificate_fields(
            client_certificate, client_certificates_for
        )
        if retry_policy is not None and not isinstance(retry_policy, RetryPolicy):
            raise TypeError("retry_policy must be RetryPolicy")
        if redirect_policy is not None and not isinstance(
            redirect_policy, RedirectPolicy
        ):
            raise TypeError("redirect_policy must be RedirectPolicy")
        if not isinstance(profile, (str, Profile)):
            raise TypeError("profile must be an exact catalog ID or Profile")
        if timeouts is not None and not isinstance(timeouts, Timeouts):
            raise TypeError("timeouts must be Timeouts")
        if timeout_ms is not None and timeouts is not None:
            raise ValueError("pass timeout_ms or timeouts, not both")
        if trust is not None and not isinstance(trust, Trust):
            raise TypeError("trust must be Trust")
        if (
            environment_proxies is not None
            and type(environment_proxies) is not EnvironmentProxies
        ):
            raise TypeError("environment_proxies must be EnvironmentProxies")
        if type(cookies) is not bool and type(cookies) is not CookieLimits:
            raise TypeError("cookies must be a bool or CookieLimits")
        if type(http1_write_strategy) is not str:
            raise TypeError("http1_write_strategy must be a string")
        if http1_write_strategy not in ("automatic", "queued"):
            raise ValueError("http1_write_strategy must be automatic or queued")

        proxy_fields, native_route = _proxy_fields(proxy, allow_inherit=True)
        proxy_uri, proxy_username, proxy_password = proxy_fields or (None, None, None)
        roots = Trust() if trust is None else trust
        client_fields: _ClientFields = {}
        if tcp_connector is not None:
            if type(tcp_connector) is not AsyncTcpConnector:
                raise TypeError("tcp_connector must be AsyncTcpConnector")
            client_fields["tcp_connector"] = tcp_connector._native
        if http1_write_strategy != "automatic":
            client_fields["http1_write_strategy"] = http1_write_strategy
        if environment_proxies is not None:
            client_fields["environment_proxies"] = environment_proxies._native
            if proxy is None:
                native_route = _native.NativeRoute.direct()
        if native_route is not None:
            client_fields["route"] = native_route
        if isinstance(cookies, CookieLimits):
            cookies._validate()
            client_fields["cookie_limits"] = cookies
        if roots.server_spki_pins is not None:
            client_fields["server_spki_pins"] = roots.server_spki_pins
        if roots.proxy_server_spki_pins is not None:
            client_fields["proxy_server_spki_pins"] = roots.proxy_server_spki_pins
        if pool is not None:
            client_fields["pool"] = pool
        if network is not None:
            client_fields["network"] = network
        if transport_diagnostics is not None:
            client_fields["transport_diagnostics"] = transport_diagnostics
        if redirect_policy is not None and redirect_policy.credential_headers:
            client_fields["redirect_credential_headers"] = (
                redirect_policy.credential_headers
            )

        self._native = _call(
            _native.NativeClient,
            profile._native if isinstance(profile, Profile) else profile,
            protocol,
            context,
            proxy_uri,
            cookies is not False,
            timeout_ms,
            base_url,
            list(roots.roots),
            list(roots.proxy_roots),
            proxy_username,
            proxy_password,
            None if timeouts is None else timeouts._native_fields(),
            None if redirect_policy is None else redirect_policy.maximum_hops,
            retry_policy,
            **certificate_fields,
            **client_fields,
        )
        self._session = _SessionTransfer(self._native)
        self.cookies = Cookies(self._native.cookies)

    @property
    def is_closed(self) -> bool:
        return self._native.is_closed

    @property
    def key_log(self) -> TlsKeyLog | None:
        """The client-owned TLS secrets queue, if enabled."""
        native = self._native.key_log
        return None if native is None else TlsKeyLog(native)

    def _track_upload(self, pump: _upload.Upload) -> None:
        self._uploads.add(pump)
        pump.settled.add_done_callback(lambda _: self._uploads.discard(pump))

    def _start_hooks(
        self,
        callbacks: tuple[_header_hooks.AsyncHeaderHook, ...],
        redirects: RedirectPolicy | None,
        observers: tuple[_request_hooks.Observers, ...],
        *,
        synchronous: bool,
        source: bool = False,
    ) -> _header_hooks.Hooks | None:
        if synchronous and any(
            isinstance(observer, _request_hooks.AsyncRequestHooks)
            for observer in observers
        ):
            raise TypeError("Client request_hooks must be RequestHooks")

        redirect = None if redirects is None else redirects._callback
        if not callbacks and redirect is None and not observers:
            return None

        hooks = _header_hooks.Hooks(
            callbacks, synchronous, redirect, source=source, observers=observers
        )
        self._header_pumps.add(hooks)
        hooks.settled.add_done_callback(lambda _: self._settle_header_hooks(hooks))
        return hooks

    def _settle_header_hooks(self, hooks: _header_hooks.Hooks) -> None:
        # A callback may fail after a cancelled send's bounded cleanup wait.
        # Retain that failure until the request or a later close observes it.
        if hooks.observers and not hooks.source:
            self._header_pumps.discard(hooks)
            if hooks.request_finished:
                if self._logical_cleanup_error is None:
                    self._logical_cleanup_error = hooks.pending_failure()
                # Transfer only the first unreported failure. A queued settled
                # callback cannot re-admit it after close has reported it.
                hooks.cleanup_error = None
                hooks.error_hook_failure = None
        elif hooks.cleanup_error is None:
            self._header_pumps.discard(hooks)

    def _finish_logical_hooks(
        self, hooks: _header_hooks.Hooks, primary: BaseException
    ) -> BaseException:
        hooks.reported(primary)
        pending = hooks.pending_failure()
        if (
            isinstance(primary, Error)
            and pending is not None
            and primary.cleanup_error is None
        ):
            primary.cleanup_error = pending
            hooks.reported(primary)
        hooks.request_finished = True
        if hooks.settled.done():
            self._settle_header_hooks(hooks)
        return primary

    @classmethod
    def _from_native(
        cls,
        native: _native.NativeClient,
        header_hooks: tuple[_header_hooks.AsyncHeaderHook, ...] = (),
        redirect_policy: RedirectPolicy | None = None,
        request_hooks: _request_hooks.Observers | None = None,
    ) -> AsyncClient:
        client = object.__new__(cls)
        client._native = native
        client._session = _SessionTransfer(native)
        client.cookies = Cookies(native.cookies)
        client._uploads = set()
        client._request_hooks = request_hooks
        client._header_hooks = header_hooks
        client._redirect_policy = redirect_policy
        client._header_pumps = set()
        client._logical_cleanup_error = None
        return client

    def _with_native(self, native: _native.NativeClient) -> AsyncClient:
        return AsyncClient._from_native(
            native, self._header_hooks, self._redirect_policy, self._request_hooks
        )

    def event_source(
        self,
        url: str,
        *,
        protocol: _SseProtocol,
        **options: Unpack[_EventSourceOptions],
    ) -> _EventSourceConnect:
        """Open a GET event source with finite reconnects on an exact protocol.

        Client hooks run before source hooks on each fresh GET, including
        reconnects. request_hooks observes that GET across redirects and retries.
        without_client_hooks skips inherited header hooks only. Header hooks
        cannot edit managed Last-Event-ID.
        redirect_policy replaces the client policy for every GET. None inherits it.
        Cancelled reads retain the source and its callback. Close it when done.
        Callbacks retain the opening task's loop and context.
        Header, redirect, request and response callback failures end reconnects.
        An error observer does not change the original failure's reconnect policy.
        SseError.original holds the request error,
        whose original preserves the Python callback exception.
        """
        return _EventSourceConnect(self, url, protocol, **options)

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
    ) -> _WebSocketConnect:
        """Open with await or async with; HTTP/1.1 is the default, as in Rust."""
        return _WebSocketConnect(
            self._native,
            url,
            protocol,
            headers,
            limits,
            handshake_timeout_ms,
            retry,
            proxy,
            permessage_deflate,
        )

    def fork(
        self,
        *,
        sharing: SessionSharing = _NO_SHARED_STATE,
        tcp_connector: AsyncTcpConnector | None = None,
    ) -> AsyncClient:
        """Create independent pools and optionally replace a custom TCP opener."""
        if not isinstance(sharing, SessionSharing):
            raise TypeError("sharing must be SessionSharing")
        sharing_flags = (
            sharing.cookies,
            sharing.dns,
            sharing.client_hints,
            sharing.discovery,
            sharing.tickets,
        )
        if tcp_connector is None:
            native = _call(self._native.fork, *sharing_flags)
        else:
            if type(tcp_connector) is not AsyncTcpConnector:
                raise TypeError("tcp_connector must be AsyncTcpConnector")
            native = _call(
                self._native.fork, *sharing_flags, tcp_connector=tcp_connector._native
            )
        return self._with_native(native)

    async def export_cookies(self) -> CookieSnapshot | None:
        """Export cookies oldest first; None means the cookie jar is disabled."""
        return await asyncio.to_thread(self._session.export_cookies)

    async def import_cookies(self, snapshot: CookieSnapshot) -> None:
        """Validate atomically, then merge without replacing existing cookies."""
        await asyncio.to_thread(self._session.prepare_cookie_import(snapshot))

    async def export_alt_svc(self) -> AltSvcSnapshot | None:
        """Export direct alternatives in LRU order; None means discovery is disabled."""
        return await asyncio.to_thread(self._session.export_alt_svc)

    async def import_alt_svc(self, snapshot: AltSvcSnapshot) -> None:
        """Validate atomically, then merge compatible unexpired direct alternatives."""
        await asyncio.to_thread(self._session.prepare_alt_svc_import(snapshot))

    async def export_session_tickets(self, key: bytes) -> bytes:
        """Export authenticated encrypted tickets using a caller-owned 32-byte key."""
        return await asyncio.to_thread(self._session.prepare_ticket_export(key))

    async def import_session_tickets(
        self,
        snapshot: bytes,
        key: bytes,
        *,
        receiving_routes: Iterable[str | Proxy | None] = (),
    ) -> None:
        """Replace matching ticket caches; supply routes used only by individual requests.

        Running native CPU work cannot be stopped by cancelling the await.
        """
        await asyncio.to_thread(
            self._session.prepare_ticket_import(snapshot, key, receiving_routes)
        )

    async def export_session(self, key: bytes) -> bytes:
        """Export encrypted state; already-running native CPU work cannot be cancelled."""
        return await asyncio.to_thread(self._session.prepare_export(key))

    async def restore_session(
        self,
        snapshot: bytes,
        key: bytes,
        *,
        receiving_routes: Iterable[str | Proxy | None] = (),
    ) -> AsyncClient:
        """Restore into independent pools using this client's compatible settings."""
        native = await asyncio.to_thread(
            self._session.prepare_restore(snapshot, key, receiving_routes)
        )
        return self._with_native(native)

    async def save_session(
        self,
        store: _storage.AsyncSessionStore,
        name: str,
        key: bytes,
        *,
        timeout: float,
    ) -> None:
        """Save encrypted state; timeout spans encoding and the caller's backend."""
        deadline = _storage._deadline(name, timeout)
        key = _storage._key(key)
        snapshot = await _storage._wait(self.export_session(key), deadline)
        await _storage._wait(
            _storage._backend(lambda: store.save(name, snapshot)), deadline
        )

    async def load_session(
        self,
        store: _storage.AsyncSessionStore,
        name: str,
        key: bytes,
        *,
        timeout: float,
        receiving_routes: Iterable[str | Proxy | None] = (),
    ) -> AsyncClient | None:
        """Restore independent state; None means the name was absent."""
        deadline = _storage._deadline(name, timeout)
        key = _storage._key(key)
        routes = tuple(receiving_routes)
        snapshot = _storage._loaded(
            await _storage._wait(_storage._backend(lambda: store.load(name)), deadline)
        )
        if snapshot is None:
            return None
        try:
            restored = await asyncio.wait_for(
                self.restore_session(snapshot, key, receiving_routes=routes),
                _storage._remaining(deadline),
            )
        except asyncio.TimeoutError:
            raise TimeoutError("session_storage", "deadline") from None
        try:
            _storage._check(deadline)
        except BaseException as error:
            try:
                await restored.abort()
            except BaseException as cleanup:
                raise _primary_error(error, cleanup=cleanup) from None
            raise
        return restored

    async def get(
        self, url: str, **options: Unpack[_AsyncRequestOptions]
    ) -> AsyncResponse:
        """Send GET and return the response head."""
        return await self.request("GET", url, **options)

    async def head(
        self, url: str, **options: Unpack[_AsyncRequestOptions]
    ) -> AsyncResponse:
        """Send HEAD and return the response head."""
        return await self.request("HEAD", url, **options)

    async def post(
        self, url: str, **options: Unpack[_AsyncRequestOptions]
    ) -> AsyncResponse:
        """Send POST and return the response head."""
        return await self.request("POST", url, **options)

    async def put(
        self, url: str, **options: Unpack[_AsyncRequestOptions]
    ) -> AsyncResponse:
        """Send PUT and return the response head."""
        return await self.request("PUT", url, **options)

    async def patch(
        self, url: str, **options: Unpack[_AsyncRequestOptions]
    ) -> AsyncResponse:
        """Send PATCH and return the response head."""
        return await self.request("PATCH", url, **options)

    async def delete(
        self, url: str, **options: Unpack[_AsyncRequestOptions]
    ) -> AsyncResponse:
        """Send DELETE and return the response head."""
        return await self.request("DELETE", url, **options)

    async def options(
        self, url: str, **options: Unpack[_AsyncRequestOptions]
    ) -> AsyncResponse:
        """Send OPTIONS and return the response head."""
        return await self.request("OPTIONS", url, **options)

    async def request_buffered(
        self,
        method: str,
        url: str,
        *,
        max_bytes: int,
        **options: Unpack[_AsyncRequestOptions],
    ) -> BufferedResponse:
        """Send a request and collect its complete body within max_bytes."""
        maximum = _read_limit(max_bytes)
        if not options and type(self) is AsyncClient and "request" not in vars(self):
            return await self._buffered_default(method, url, maximum, synchronous=False)
        response = await self.request(method, url, **options)
        content = await response.read(max_bytes=maximum)
        return BufferedResponse._from_response(response, content)

    def _needs_python_dispatch(self) -> bool:
        return bool(
            self._uploads
            or self._header_hooks
            or self._request_hooks is not None
            or self._redirect_policy is not None
        )

    async def _buffered_default(
        self, method: str, url: str, maximum: int, *, synchronous: bool
    ) -> BufferedResponse:
        if self._needs_python_dispatch():
            response = await self._request(method, url, _synchronous=synchronous)
        else:
            # Client defaults live in native code. Hooks and uploads need Python dispatch.
            try:
                native, content = await self._native.request_buffered(
                    method, url, maximum
                )
            except _native.NativeError as error:
                raise _error(error) from None
            return BufferedResponse._from_response(AsyncResponse(native), content)
        content = await response.read(max_bytes=maximum)
        return BufferedResponse._from_response(response, content)

    @asynccontextmanager
    async def stream(
        self, method: str, url: str, **options: Unpack[_AsyncRequestOptions]
    ) -> AsyncIterator[AsyncResponse]:
        """Open a response and close it when the context exits."""
        async with await self.request(method, url, **options) as response:
            yield response

    @asynccontextmanager
    async def events(
        self,
        method: str,
        url: str,
        *,
        limits: SseLimits = _DEFAULT_SSE_LIMITS,
        **options: Unpack[_AsyncRequestOptions],
    ) -> AsyncIterator[AsyncEventStream]:
        """Read SSE from one ordinary request, without automatic reconnection."""
        if not isinstance(limits, SseLimits):
            raise TypeError("limits must be SseLimits")
        async with (
            self.stream(method, url, **options) as response,
            response.events(limits=limits) as events,
        ):
            yield events

    def build_request(
        self, method: str, url: str, **options: Unpack[_BuildRequestOptions]
    ) -> PreparedRequest:
        """Snapshot a reusable request without sending it."""
        return _build_request(method, url, **options)

    async def send(
        self,
        request: PreparedRequest,
        *,
        budget: AttemptBudget | None = None,
        header_hooks: Iterable[_header_hooks.AsyncHeaderHook] = (),
        without_client_hooks: bool = False,
        request_hooks: _request_hooks.Observers | None = None,
        transfer_control: TransferControl | None = None,
        diagnostics: RequestDiagnostics | None = None,
    ) -> AsyncResponse:
        """Send a prepared request with this client's current defaults."""
        if not isinstance(request, PreparedRequest):
            raise TypeError("request must be a PreparedRequest")
        return await self.request(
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

    async def request(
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
        header_hooks: Iterable[_header_hooks.AsyncHeaderHook] = (),
        without_client_hooks: bool = False,
        request_hooks: _request_hooks.Observers | None = None,
        trailers: _Headers = (),
        expect_continue_ms: int | None = None,
        body: _AsyncBody = None,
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
    ) -> AsyncResponse:
        """Return the response head; close or read the owned body afterwards.

        params appends ordered query fields. Choose one of json, form, body or
        upload. maximum_body_bytes bounds encoded JSON and form bodies.
        context overrides the client default for this request; "raw" omits it.
        Use template to replace it with a reusable template. Supply slot_headers
        to fill declared caller fields in the effective template.
        protocol and proxy apply to this request. None for proxy selects direct routing.
        """
        return await self._request(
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
            body=body,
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
        )

    async def request_from_http1(
        self,
        url: str,
        message: bytes,
        *,
        maximum_bytes: int,
        **options: Unpack[_AsyncRawHttp1Options],
    ) -> AsyncResponse:
        """Import one bounded HTTP/1.1 message and send it to its matching URL."""
        return await self._request(
            None, url, _raw_http1=_raw_http1(message, maximum_bytes, options), **options
        )

    async def _request(
        self,
        method: str | None,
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
        header_hooks: Iterable[_header_hooks.AsyncHeaderHook] = (),
        without_client_hooks: bool = False,
        request_hooks: _request_hooks.Observers | None = None,
        trailers: _Headers = (),
        expect_continue_ms: int | None = None,
        body: _AsyncBody = None,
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
        _synchronous: bool = False,
        _raw_http1: tuple[bytes, int] | None = None,
    ) -> AsyncResponse:
        """Return the response head without collecting its body.

        Producer body_length checks demanded frames and EOF. An unread source
        suffix is not pulled after the transport finishes or abandons the body.
        """
        if type(without_client_hooks) is not bool:
            raise TypeError("without_client_hooks must be bool")
        multipart = None
        pump: _upload.Upload | None = None
        hooks: _header_hooks.Hooks | None = None
        if isinstance(body, StreamingMultipartBody):
            multipart = body._claim(not _synchronous)
            pump = multipart
            self._track_upload(pump)

        try:
            if (
                redirect_policy is None
                and self._redirect_policy is not None
                and self._redirect_policy._callback is not None
            ):
                redirect_policy = self._redirect_policy
            native_fields = _request_target_fields(
                protocol=protocol,
                proxy=proxy,
                context=context,
                template=template,
                raw_http1=_raw_http1,
            )
            url, headers, body = _prepare_request(
                url, headers, body, upload, params, json, form, maximum_body_bytes
            )
            _validate_request_controls(
                timeout_ms=timeout_ms,
                timeouts=timeouts,
                content_decoding=content_decoding,
                retry_policy=retry_policy,
                transfer_control=transfer_control,
                diagnostics=diagnostics,
                redirect_policy=redirect_policy,
                redirect_history_limit=redirect_history_limit,
                alt_svc_alternative=alt_svc_alternative,
            )
            if alt_svc_alternative is not None:
                native_fields["alt_svc_alternative"] = (
                    alt_svc_alternative._native_fields()
                )

            for active in self._uploads:
                active.check_loop()
            prepared, producer = _request_body_sources(body, body_length, upload)
            ordered, ordered_trailers, ordered_slots = _request_fields_with_slots(
                headers, trailers, slot_headers
            )
            if ordered_slots:
                native_fields["slot_headers"] = ordered_slots
            _validate_expect_continue(expect_continue_ms)

            if isinstance(body, StreamingMultipartBody) and multipart is not None:
                body._prepare(multipart)
            elif isinstance(body, StreamingBody):
                if body.trailer_names and ordered_trailers:
                    raise ValueError("use either static or streaming body trailers")
                pump = body._open(body_length, synchronous=_synchronous)
            elif producer is not None:
                pump = _upload.Upload(producer, body_length)
            if multipart is None and pump is not None:
                self._track_upload(pump)

            callbacks = _header_hooks._callbacks(
                self._header_hooks, header_hooks, without_client_hooks
            )
            hooks = self._start_hooks(
                callbacks,
                redirect_policy,
                _request_hooks._observers(self._request_hooks, request_hooks),
                synchronous=_synchronous,
            )
            if hooks is not None:
                native_fields["header_hooks"] = hooks.native

            if diagnostics is not None:
                native_fields["diagnostics"] = diagnostics._native
            if redirect_policy is not None and redirect_policy.credential_headers:
                native_fields["redirect_credential_headers"] = (
                    redirect_policy.credential_headers
                )

            _set_body_fields(native_fields, body, body_length, prepared, pump)
            if transfer_control is not None:
                native_fields["transfer_control"] = transfer_control._native
            if ordered_trailers:
                native_fields["trailers"] = ordered_trailers
            if expect_continue_ms is not None:
                native_fields["expect_continue_ms"] = expect_continue_ms

            request: _RequestInput = {
                "method": method,
                "url": url,
                "headers": ordered,
                "upload": upload,
                "budget": None if budget is None else budget._native,
                "timeout_ms": timeout_ms,
                "timeouts": None if timeouts is None else timeouts._native_fields(),
                "maximum_decoded_bytes": (
                    None
                    if content_decoding is None
                    else content_decoding.maximum_decoded_bytes
                ),
                "redirect_maximum_hops": (
                    None if redirect_policy is None else redirect_policy.maximum_hops
                ),
                "redirect_history_limit": redirect_history_limit,
                "retry_policy": retry_policy,
                **native_fields,
            }
            native = await self._native.request(request)
            if hooks is not None:
                hooks.request_finished = True
            return AsyncResponse(native, pump)
        except BaseException as error:
            if hooks is not None or pump is not None:
                try:
                    settled = set()
                    if hooks is not None:
                        hooks.close()
                        settled.add(hooks.settled)
                    if pump is not None:
                        pump.close()
                        settled.add(pump.settled)
                    _, pending = await asyncio.wait(settled, timeout=5)
                    if pending:
                        raise TimeoutError("request", "shutdown_timeout")
                except BaseException as cleanup:
                    primary = _primary_error(error, pump, cleanup)
                    if hooks is not None and hooks.observers:
                        primary = self._finish_logical_hooks(hooks, primary)
                    raise primary from None
            if hooks is not None and hooks.observers:
                raise self._finish_logical_hooks(
                    hooks, _primary_error(error, pump)
                ) from None
            hook_cleanup = None if hooks is None else hooks.cleanup_error
            primary = _primary_error(error, pump, hook_cleanup)
            if (
                hooks is not None
                and hook_cleanup is not None
                and isinstance(primary, Error)
            ):
                self._header_pumps.discard(hooks)
            raise primary from None

    async def close_idle_connections(self) -> None:
        """Release idle connections, retaining active bodies and session state."""
        try:
            await self._native.close_idle_connections()
        except _native.NativeError as error:
            raise _error(error) from None

    async def refresh_connections(self) -> None:
        """Retire current pools; active owners finish and tickets remain available."""
        try:
            await self._native.refresh_connections()
        except _native.NativeError as error:
            raise _error(error) from None

    def clear_session_tickets(self) -> int:
        return _call(self._native.clear_session_tickets)

    def clear_dns_cache(self) -> None:
        _call(self._native.clear_dns_cache)

    def clear_client_hints(self) -> None:
        _call(self._native.clear_client_hints)

    def clear_alt_svc(self) -> None:
        _call(self._native.clear_alt_svc)

    def clear_alt_svc_racing_history(self) -> None:
        _call(self._native.clear_alt_svc_racing_history)

    def _shutdown_owners(
        self,
    ) -> tuple[tuple[_header_hooks.Hooks, ...], tuple[_upload.Upload, ...]]:
        hooks = tuple(self._header_pumps)
        for hook in hooks:
            hook.check_wait()
        pumps = tuple(self._uploads)
        for pump in pumps:
            pump.check_wait()
        return hooks, pumps

    async def close(self, *, timeout_ms: int = 5000) -> None:
        """Close admission and wait for active owners within this bound.

        Admitted requests, uploads, responses and WebSockets can finish.
        A timeout or cancellation leaves that work usable.
        Finish or close them, then call close again to complete shutdown.
        """
        _shutdown_timeout(timeout_ms)
        started = asyncio.get_running_loop().time()
        hooks, pumps = self._shutdown_owners()
        try:
            await self._native.shutdown(timeout_ms)
        except _native.NativeError as error:
            raise _error(error) from None
        if pumps or hooks:
            remaining = max(
                0.0, timeout_ms / 1000 - (asyncio.get_running_loop().time() - started)
            )
            _, pending = await asyncio.wait(
                {pump.settled for pump in pumps} | {hook.settled for hook in hooks},
                timeout=remaining,
            )
            if pending:
                raise TimeoutError("request", "shutdown_timeout")
            for hook in hooks:
                if hook.observers and not hook.source:
                    self._settle_header_hooks(hook)
                elif hook.cleanup_error is not None:
                    self._header_pumps.discard(hook)
                    failure = hook.pending_failure() if hook.observers else None
                    if failure is None:
                        failure = Error("request", "header_hook_cleanup")
                        failure.original = hook.cleanup_error
                    hook.cleanup_error = None
                    hook.error_hook_failure = None
                    raise failure from None
            for pump in pumps:
                if pump.error is not None or pump.cleanup_error is not None:
                    raise _upload_error(pump) from None
        if self._logical_cleanup_error is not None:
            failure, self._logical_cleanup_error = self._logical_cleanup_error, None
            raise failure from None

    async def abort(self, *, timeout_ms: int = 5000) -> None:
        """Stop active work and wait for producer cleanup within timeout_ms.

        Cleanup that exceeds this bound remains owned. Call abort again after
        its finalizer can finish. Forked clients remain independent.
        """
        _shutdown_timeout(timeout_ms)
        hooks, pumps = self._shutdown_owners()
        _call(self._native.abort)
        for hook in hooks:
            hook.close()
        for pump in pumps:
            pump.close()
        await self.close(timeout_ms=timeout_ms)

    async def aclose(self, *, timeout_ms: int = 5000) -> None:
        """Close admission and settle active work within timeout_ms."""
        await self.close(timeout_ms=timeout_ms)

    async def __aenter__(self) -> AsyncClient:
        return self

    async def __aexit__(
        self, _: object, error: BaseException | None, __: object
    ) -> None:
        try:
            await self.aclose()
        except BaseException as cleanup:
            if error is not None:
                raise _primary_error(error, cleanup=cleanup) from None
            raise
