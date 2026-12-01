"""HTTP requests with explicit browser profiles and protocols."""

# Public class annotations resolve through their preserved module path.
from _thread import LockType as LockType
from collections.abc import Awaitable as Awaitable
from collections.abc import Callable as Callable
from typing import Literal as Literal

from . import _native as _native
from . import _upload as _upload
from ._bodies import MultipartPart as MultipartPart
from ._bodies import PreparedBody as PreparedBody
from ._bodies import StreamingMultipartBody as StreamingMultipartBody
from ._certificates import ClientCertificate as ClientCertificate
from ._client import AsyncClient as AsyncClient
from ._configuration import INHERIT as INHERIT
from ._configuration import ConnectionRetry as ConnectionRetry
from ._configuration import ContentDecoding as ContentDecoding
from ._configuration import Header as Header
from ._configuration import Proxy as Proxy
from ._configuration import RedirectPolicy as RedirectPolicy
from ._configuration import RetryPolicy as RetryPolicy
from ._configuration import SessionSharing as SessionSharing
from ._configuration import StatusRetry as StatusRetry
from ._configuration import TimeoutOverrides as TimeoutOverrides
from ._configuration import Timeouts as Timeouts
from ._configuration import Trust as Trust
from ._diagnostics import RequestConnection as RequestConnection
from ._diagnostics import RequestDiagnostics as RequestDiagnostics
from ._diagnostics import RequestTimeline as RequestTimeline
from ._diagnostics import RequestTiming as RequestTiming
from ._diagnostics import TlsConnectionInfo as TlsConnectionInfo
from ._diagnostics import TlsConnectionState as TlsConnectionState
from ._dns import DnsOverHttps as DnsOverHttps
from ._dns import DnsOverTls as DnsOverTls
from ._errors import AltSvcSnapshotError as AltSvcSnapshotError
from ._errors import AttemptBudgetExhausted as AttemptBudgetExhausted
from ._errors import BodyLimitExceeded as BodyLimitExceeded
from ._errors import ClientClosed as ClientClosed
from ._errors import CookieSnapshotError as CookieSnapshotError
from ._errors import DecodeError as DecodeError
from ._errors import Error as Error
from ._errors import PreparedBodyError as PreparedBodyError
from ._errors import ProfileError as ProfileError
from ._errors import SessionSnapshotError as SessionSnapshotError
from ._errors import SessionTicketError as SessionTicketError
from ._errors import SseError as SseError
from ._errors import TimeoutError as TimeoutError
from ._errors import UploadError as UploadError
from ._errors import _call as _call
from ._errors import _error as _error
from ._errors import _primary_error as _primary_error
from ._errors import _upload_error as _upload_error
from ._event_source import AsyncEventSource as AsyncEventSource
from ._event_source import EventSource as EventSource
from ._event_source import LastEventId as LastEventId
from ._header_hooks import AsyncHeaderHook as AsyncHeaderHook
from ._header_hooks import HeaderHook as HeaderHook
from ._header_hooks import HeaderHookContext as HeaderHookContext
from ._network import HostOverride as HostOverride
from ._network import NetworkOptions as NetworkOptions
from ._pool import PoolOptions as PoolOptions
from ._profile import ImportedProfile as ImportedProfile
from ._profile import Profile as Profile
from ._redirect import AsyncRedirectCallback as AsyncRedirectCallback
from ._redirect import RedirectAttempt as RedirectAttempt
from ._redirect import RedirectCallback as RedirectCallback
from ._redirect import RedirectDecision as RedirectDecision
from ._request import _request_fields as _request_fields
from ._request_hooks import AsyncRequestHooks as AsyncRequestHooks
from ._request_hooks import RequestErrorHookContext as RequestErrorHookContext
from ._request_hooks import RequestHookContext as RequestHookContext
from ._request_hooks import RequestHooks as RequestHooks
from ._request_hooks import ResponseHookContext as ResponseHookContext
from ._resolver import AsyncDnsResolver as AsyncDnsResolver
from ._resolver import DnsAnswer as DnsAnswer
from ._resolver import DnsResolver as DnsResolver
from ._response import AsyncResponse as AsyncResponse
from ._response import RedirectHistory as RedirectHistory
from ._response import RedirectHop as RedirectHop
from ._response import ResponseHeader as ResponseHeader
from ._response import ResponseHeaders as ResponseHeaders
from ._response import ResponseTrailers as ResponseTrailers
from ._session import AttemptBudget as AttemptBudget
from ._session import Cookies as Cookies
from ._sse import AsyncEventStream as AsyncEventStream
from ._sse import Event as Event
from ._sse import EventStream as EventStream
from ._sse import SseLimits as SseLimits
from ._state_transfer import AltSvcSnapshot as AltSvcSnapshot
from ._state_transfer import AltSvcSnapshotEntry as AltSvcSnapshotEntry
from ._state_transfer import CookieSnapshot as CookieSnapshot
from ._state_transfer import CookieSnapshotEntry as CookieSnapshotEntry
from ._storage import AsyncSessionStore as AsyncSessionStore
from ._storage import SessionStorageError as SessionStorageError
from ._storage import SessionStore as SessionStore
from ._sync import Client as Client
from ._sync import HTTPStatusError as HTTPStatusError
from ._sync import Response as Response
from ._sync_websocket import WebSocket as WebSocket
from ._transfer import TransferControl as TransferControl
from ._transfer import TransferLimits as TransferLimits
from ._transfer import TransferSnapshot as TransferSnapshot
from ._websocket import AsyncWebSocket as AsyncWebSocket
from ._websocket import WebSocketClose as WebSocketClose
from ._websocket import WebSocketClosed as WebSocketClosed
from ._websocket import WebSocketError as WebSocketError
from ._websocket import WebSocketLimits as WebSocketLimits
from ._websocket import WebSocketMessage as WebSocketMessage
from ._websocket import WebSocketPing as WebSocketPing
from ._websocket import WebSocketPong as WebSocketPong
from ._websocket import WebSocketRetry as WebSocketRetry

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
    SessionSnapshotError,
    CookieSnapshot,
    CookieSnapshotEntry,
    CookieSnapshotError,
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
    StreamingMultipartBody,
    PreparedBody,
    ClientCertificate,
    Profile,
    ImportedProfile,
    AttemptBudget,
    Cookies,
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
):
    _public_type.__module__ = __name__
del _public_type
