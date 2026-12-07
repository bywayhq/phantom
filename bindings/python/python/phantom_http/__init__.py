"""HTTP requests with explicit browser profiles and protocols."""

# Public class annotations resolve through their preserved module path.
from _thread import LockType as LockType
from collections.abc import Awaitable as Awaitable
from collections.abc import Callable as Callable
from typing import Literal as Literal

from . import _native as _native
from . import _upload as _upload
from ._bodies import MultipartPart, PreparedBody, StreamingMultipartBody
from ._certificates import ClientCertificate
from ._client import AsyncClient
from ._configuration import (
    INHERIT,
    ConnectionRetry,
    ContentDecoding,
    Header,
    Proxy,
    RedirectPolicy,
    RetryPolicy,
    SessionSharing,
    StatusRetry,
    TimeoutOverrides,
    Timeouts,
    Trust,
)
from ._connect_udp import ConnectUdpProxy
from ._cookie_limits import CookieLimits
from ._diagnostics import (
    RequestConnection,
    RequestDiagnostics,
    RequestTimeline,
    RequestTiming,
    TlsConnectionInfo,
    TlsConnectionState,
)
from ._dns import DnsOverHttps, DnsOverTls
from ._environment_proxy import EnvironmentProxies, EnvironmentProxyError
from ._errors import (
    AltSvcSnapshotError,
    AttemptBudgetExhausted,
    BodyLimitExceeded,
    ClientClosed,
    CookieSnapshotError,
    DecodeError,
    Error,
    PreparedBodyError,
    ProfileError,
    RawRequestError,
    SessionSnapshotError,
    SessionTicketError,
    SseError,
    TimeoutError,
    UploadError,
)
from ._errors import _call as _call
from ._errors import _error as _error
from ._errors import _primary_error as _primary_error
from ._errors import _upload_error as _upload_error
from ._event_source import AsyncEventSource, EventSource, LastEventId
from ._header_hooks import AsyncHeaderHook, HeaderHook, HeaderHookContext
from ._http3 import AltSvcAlternative
from ._links import Link, LinkParameter, LinkParseError
from ._network import (
    AltSvcRace,
    AltSvcRttDelay,
    DnsCacheSettings,
    HostOverride,
    NetworkOptions,
)
from ._pool import PoolOptions
from ._prepared_request import PreparedRequest
from ._profile import ImportedProfile, Profile
from ._profile_bundle import ProfileBundle, ProfileProvenance
from ._profile_catalog import (
    CaptureEnvironment,
    EvidenceKind,
    EvidenceReference,
    LayerEvidence,
    LayerSupport,
    ObservedProfileIdentity,
    PeerProfileIdentity,
    ProfileBrowser,
    ProfileCatalogEntry,
    ProfileLayer,
    ProfilePlatform,
)
from ._proxy import HttpProxy
from ._redirect import (
    AsyncRedirectCallback,
    RedirectAttempt,
    RedirectCallback,
    RedirectDecision,
)
from ._request import _request_fields as _request_fields
from ._request_hooks import (
    AsyncRequestHooks,
    RequestErrorHookContext,
    RequestHookContext,
    RequestHooks,
    ResponseHookContext,
)
from ._request_template import RequestTemplate
from ._resolver import AsyncDnsResolver, DnsAnswer, DnsResolver
from ._response import (
    AsyncResponse,
    RedirectHistory,
    RedirectHop,
    ResponseHeader,
    ResponseHeaders,
    ResponseTrailers,
)
from ._session import AttemptBudget, Cookies
from ._socks import Socks4Proxy, Socks5Proxy
from ._sse import AsyncEventStream, Event, EventStream, SseLimits
from ._state_transfer import (
    AltSvcSnapshot,
    AltSvcSnapshotEntry,
    CookieSnapshot,
    CookieSnapshotEntry,
)
from ._storage import AsyncSessionStore, SessionStorageError, SessionStore
from ._streaming_body import StreamingBody
from ._sync import Client, HTTPStatusError, Response
from ._sync_websocket import WebSocket
from ._tcp_connector import AsyncByteStream, AsyncTcpConnector, ConnectTarget
from ._transfer import TransferControl, TransferLimits, TransferSnapshot
from ._transport_diagnostics import TlsKeyLog, TransportDiagnostics
from ._websocket import (
    AsyncWebSocket,
    WebSocketClose,
    WebSocketClosed,
    WebSocketError,
    WebSocketLimits,
    WebSocketMessage,
    WebSocketPing,
    WebSocketPong,
    WebSocketRetry,
)
from ._websocket_compression import (
    NegotiatedPerMessageDeflate,
    PerMessageDeflate,
    PerMessageDeflateOfferParameter,
)

_NativeProfile = _native.NativeProfile

# Preserve the public class path for introspection and serialization.
for _public_type in (
    DnsAnswer,
    DnsResolver,
    AsyncDnsResolver,
    Error,
    TimeoutError,
    AttemptBudgetExhausted,
    ClientClosed,
    BodyLimitExceeded,
    PreparedBodyError,
    UploadError,
    ProfileError,
    RawRequestError,
    SessionSnapshotError,
    CookieSnapshot,
    CookieSnapshotEntry,
    CookieSnapshotError,
    CookieLimits,
    EnvironmentProxies,
    EnvironmentProxyError,
    AltSvcSnapshot,
    AltSvcSnapshotEntry,
    AltSvcSnapshotError,
    SessionTicketError,
    DecodeError,
    SseError,
    SseLimits,
    Event,
    EventStream,
    AsyncEventStream,
    EventSource,
    AsyncEventSource,
    LastEventId,
    HTTPStatusError,
    MultipartPart,
    StreamingBody,
    StreamingMultipartBody,
    PreparedBody,
    PreparedRequest,
    ClientCertificate,
    ConnectUdpProxy,
    HttpProxy,
    Socks4Proxy,
    Socks5Proxy,
    Profile,
    ImportedProfile,
    EvidenceReference,
    LayerEvidence,
    ObservedProfileIdentity,
    PeerProfileIdentity,
    ProfileCatalogEntry,
    RequestTemplate,
    AttemptBudget,
    Cookies,
    TlsKeyLog,
    TransportDiagnostics,
    RedirectHop,
    RedirectHistory,
    RedirectAttempt,
    RedirectDecision,
    RedirectPolicy,
    ResponseHeader,
    ResponseHeaders,
    ResponseTrailers,
    AsyncResponse,
    Response,
    AsyncClient,
    AsyncTcpConnector,
    ConnectTarget,
    Client,
    HeaderHookContext,
    RequestHooks,
    AsyncRequestHooks,
    RequestHookContext,
    ResponseHookContext,
    RequestErrorHookContext,
    WebSocket,
    AsyncWebSocket,
    WebSocketClose,
    WebSocketClosed,
    WebSocketError,
    WebSocketLimits,
    WebSocketRetry,
    WebSocketPing,
    WebSocketPong,
    PerMessageDeflate,
    NegotiatedPerMessageDeflate,
):
    _public_type.__module__ = __name__
del _public_type

__all__ = [
    "AltSvcAlternative",
    "AltSvcRace",
    "AltSvcRttDelay",
    "AltSvcSnapshot",
    "AltSvcSnapshotEntry",
    "AltSvcSnapshotError",
    "AsyncByteStream",
    "AsyncClient",
    "AsyncDnsResolver",
    "AsyncEventSource",
    "AsyncEventStream",
    "AsyncHeaderHook",
    "AsyncRedirectCallback",
    "AsyncRequestHooks",
    "AsyncResponse",
    "AsyncSessionStore",
    "AsyncTcpConnector",
    "AsyncWebSocket",
    "AttemptBudget",
    "AttemptBudgetExhausted",
    "Awaitable",
    "BodyLimitExceeded",
    "Callable",
    "CaptureEnvironment",
    "Client",
    "ClientCertificate",
    "ClientClosed",
    "ConnectTarget",
    "ConnectUdpProxy",
    "ConnectionRetry",
    "ContentDecoding",
    "CookieLimits",
    "CookieSnapshot",
    "CookieSnapshotEntry",
    "CookieSnapshotError",
    "Cookies",
    "DecodeError",
    "DnsAnswer",
    "DnsCacheSettings",
    "DnsOverHttps",
    "DnsOverTls",
    "DnsResolver",
    "EnvironmentProxies",
    "EnvironmentProxyError",
    "Error",
    "Event",
    "EventSource",
    "EventStream",
    "EvidenceKind",
    "EvidenceReference",
    "HTTPStatusError",
    "Header",
    "HeaderHook",
    "HeaderHookContext",
    "HostOverride",
    "HttpProxy",
    "INHERIT",
    "ImportedProfile",
    "LastEventId",
    "LayerEvidence",
    "LayerSupport",
    "Link",
    "LinkParameter",
    "LinkParseError",
    "Literal",
    "LockType",
    "MultipartPart",
    "NegotiatedPerMessageDeflate",
    "NetworkOptions",
    "ObservedProfileIdentity",
    "PeerProfileIdentity",
    "PerMessageDeflate",
    "PerMessageDeflateOfferParameter",
    "PoolOptions",
    "PreparedBody",
    "PreparedBodyError",
    "PreparedRequest",
    "Profile",
    "ProfileBrowser",
    "ProfileBundle",
    "ProfileCatalogEntry",
    "ProfileError",
    "ProfileLayer",
    "ProfilePlatform",
    "ProfileProvenance",
    "Proxy",
    "RawRequestError",
    "RedirectAttempt",
    "RedirectCallback",
    "RedirectDecision",
    "RedirectHistory",
    "RedirectHop",
    "RedirectPolicy",
    "RequestConnection",
    "RequestDiagnostics",
    "RequestErrorHookContext",
    "RequestHookContext",
    "RequestHooks",
    "RequestTemplate",
    "RequestTimeline",
    "RequestTiming",
    "Response",
    "ResponseHeader",
    "ResponseHeaders",
    "ResponseHookContext",
    "ResponseTrailers",
    "RetryPolicy",
    "SessionSharing",
    "SessionSnapshotError",
    "SessionStorageError",
    "SessionStore",
    "SessionTicketError",
    "Socks4Proxy",
    "Socks5Proxy",
    "SseError",
    "SseLimits",
    "StatusRetry",
    "StreamingBody",
    "StreamingMultipartBody",
    "TimeoutError",
    "TimeoutOverrides",
    "Timeouts",
    "TlsConnectionInfo",
    "TlsConnectionState",
    "TlsKeyLog",
    "TransferControl",
    "TransferLimits",
    "TransferSnapshot",
    "TransportDiagnostics",
    "Trust",
    "UploadError",
    "WebSocket",
    "WebSocketClose",
    "WebSocketClosed",
    "WebSocketError",
    "WebSocketLimits",
    "WebSocketMessage",
    "WebSocketPing",
    "WebSocketPong",
    "WebSocketRetry",
]
