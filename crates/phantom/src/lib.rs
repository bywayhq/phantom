#![doc = include_str!("docs/overview.md")]

// The standalone feature enables Serde for the cookie snapshot types when
// cookie support is also selected.
#[cfg(feature = "serde")]
use serde as _;

/// Shared byte buffer used for request and response bodies.
pub use bytes::Bytes;
/// The stream trait implemented by SSE streams and event sources.
#[cfg(feature = "sse")]
pub use futures_core::Stream;
/// HTTP request method accepted by [`Client::request_with_protocol`].
pub use http::Method;
/// HTTP response returned by [`RequestBuilder::send`].
pub use http::Response;
/// HTTP status accepted by [`StatusRetry`] and returned by [`Response::status`].
pub use http::StatusCode;
/// HTTP URI returned by [`ResponseInfo::effective_uri`].
pub use http::Uri;
/// Caller-supplied host name resolution for [`ClientBuilder::dns_resolver`].
pub use phantom_net::host_resolver::{
    AddressAnswer, AddressNegative, AddressNegativeKind, AddressResolver, DnsConfigurationToken,
};
pub use phantom_net::http1::Http1WriteStrategy;
/// An ordered HTTP CONNECT field or destination-authority placeholder.
pub use phantom_net::proxy::{
    DigestAuthError, DigestPolicy, HttpConnectHeader, HttpDigestCredentials,
};
/// An ordered request field preserving spelling, value bytes, and position.
pub use phantom_net::request::RequestHeader;
/// One declared request-trailer name retaining exact spelling and position.
pub use phantom_net::request::RequestTrailerName;
pub use phantom_net::route::ConnectedStream;
/// A TLS client certificate for [`ClientBuilder::client_certificate`] and
/// [`ClientBuilder::client_certificate_for`].
pub use phantom_net::{ClientCertificate, ClientCertificateError, ClientCertificateErrorKind};
pub use phantom_net::{ConnectTarget, TcpConnector};
pub use phantom_net::{
    ConnectionEndpointScope, RequestConnection, RequestDiagnostics, RequestTimeline,
    RequestTimelineOutcome, RequestTiming, RequestTimingOutcome, RequestTimingPhase,
    TlsConnectionInfo, TlsConnectionState,
};
pub use phantom_net::{DestinationDenied, DestinationPolicy};
pub use phantom_net::{HttpAttemptBudget, HttpAttemptBudgetExhausted};
pub use phantom_net::{InvalidAuthorization, InvalidAuthorizationKind};
/// Policy for authenticating a TLS server certificate.
pub use phantom_net::{InvalidServerSpkiPins, ServerAuthentication, ServerSpkiPins};
/// Lossless ordinary response-field order attached to each response.
pub use phantom_net::{OrderedResponseHeaders, ResponseHeader};
#[doc(inline)]
pub use phantom_net::{
    TransferControl, TransferDirection, TransferError, TransferErrorKind, TransferLimits,
    TransferSnapshot,
};

#[cfg(feature = "https-records")]
pub use alt_svc_https_policy::AltSvcHttpsPolicy;
pub use authority::RequestOrigin;
pub use body::ResponseBody;
pub use client::{Client, ClientBuilder, HttpProtocol};
pub use content_coding::{ContentCoding, ContentDecoding};
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub use content_coding::{FuzzContentDecode, fuzz_content_decode};
#[cfg(feature = "diagnostics")]
pub use diagnostics::KeyLog;
pub use environment_proxy::{EnvironmentProxies, EnvironmentProxyError, EnvironmentProxyErrorKind};
pub use error::{
    BuildError, BuildErrorKind, RequestError, RequestErrorKind, RequestReplayObservation,
};
pub use header_hook::{HeaderHookContext, HeaderHookError};
pub use link::{Link, LinkParameter, LinkParseError, LinkParseErrorKind, parse_link_headers};
pub use raw_request::{RawRequestError, RawRequestErrorKind};
pub use redirect::{
    RedirectAttempt, RedirectCallbackError, RedirectDecision, RedirectHistory, RedirectHop,
    RedirectPolicy,
};
pub use request::{PreparedRequestTemplate, RequestBuilder};
pub use request_body::{
    MultipartPart, MultipartStreamError, PreparedBodyError, PreparedBodyErrorKind,
    PreparedRequestBody, StreamingMultipartBody, StreamingMultipartPart,
};
pub use request_hook::{
    AsyncRequestHooks, RequestErrorHookContext, RequestErrorHookFailure, RequestHookContext,
    RequestHookError, RequestHooks, ResponseHookContext,
};
pub use request_slots::{RequestSlotError, RequestSlotErrorKind, RequestSlots};
#[cfg(feature = "json")]
pub use response::response_json;
#[cfg(feature = "xml")]
pub use response::response_xml;
pub use response::{
    ResponseInfo, ResponseReadError, ResponseReadErrorKind, ResponseTrailers, StatusError,
    error_for_status, response_bytes, response_text,
};
#[cfg(feature = "charset")]
pub use response::{ResponseTextDecoder, response_text_with_charset};
pub use retry::{RetryPolicy, StatusRetry, StatusRetryError};
pub use route::{
    ConnectUdpProxy, ConnectUdpProxyConfigError, ConnectUdpProxyConfigErrorKind, HttpProxy,
    ProxyConfigError, ProxyConfigErrorKind, Route, Socks4DnsMode, Socks4Proxy,
    Socks4ProxyConfigError, Socks4ProxyConfigErrorKind, Socks5DnsMode, Socks5Proxy,
    Socks5ProxyConfigError, Socks5ProxyConfigErrorKind,
};
#[cfg(all(feature = "fuzzing", feature = "https-records"))]
#[doc(hidden)]
pub use session::alt_svc::{FuzzHttpsSelection, fuzz_https_selection};
pub use session::{
    AltSvcBrokenBackoff, AltSvcOriginDelay, AltSvcPolicy, AltSvcRace, AltSvcRttDelay,
    AltSvcSnapshot, AltSvcSnapshotEntry, AltSvcSnapshotError, AltSvcSnapshotErrorKind,
    SessionSharing, SessionTicketError, SessionTicketErrorKind, SessionTicketSnapshot,
};
#[cfg(feature = "cookies")]
pub use session::{
    CookieError, CookieErrorKind, CookieJar, CookieLimits, CookieSameSite, CookieSnapshot,
    CookieSnapshotEntry, CookieSnapshotError, CookieSnapshotErrorKind, CookieSourceScheme,
};
#[cfg(feature = "session-snapshot")]
pub use session::{SessionSnapshot, SessionSnapshotError, SessionSnapshotErrorKind};
#[cfg(feature = "session-snapshot")]
pub use session::{SessionStorageError, SessionStorageErrorKind, SessionStore, SessionStoreFuture};
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub use sse::fuzz_sse_decode;
#[cfg(feature = "sse")]
pub use sse::{
    SseError, SseErrorKind, SseEvent, SseEventSource, SseHeader, SseLimits, SseRequestBuilder,
    SseStream,
};
pub use timeout::{RequestTimeoutOverrides, RequestTimeouts, TimeoutOverride, TimeoutPhase};
#[cfg(feature = "websocket-deflate")]
pub use websocket::{
    NegotiatedPerMessageDeflate, PerMessageDeflate, PerMessageDeflateOfferParameter,
};
#[cfg(feature = "websocket")]
pub use websocket::{
    WebSocket, WebSocketCloseFrame, WebSocketError, WebSocketErrorKind, WebSocketHeader,
    WebSocketLimits, WebSocketMessage, WebSocketRequestBuilder, WebSocketRetryPolicy,
};

// Compile-check the README Rust example as a doctest.
#[cfg(doctest)]
#[doc = include_str!("../../../README.md")]
struct ReadmeDoctests;

#[cfg(feature = "https-records")]
mod alt_svc_https_policy;
mod authority;
mod base_url;
mod body;
mod client;
mod content_coding;
#[cfg(feature = "diagnostics")]
mod diagnostics;
#[cfg(feature = "https-records")]
mod doh;
mod environment_proxy;
mod error;
mod header_hook;
mod link;
mod raw_request;
mod redirect;
mod request;
mod request_body;
mod request_hook;
mod request_slots;
mod response;
mod retry;
mod route;
mod session;
#[cfg(feature = "sse")]
mod sse;
mod timeout;
#[cfg(feature = "websocket")]
mod websocket;

pub mod guide;

/// Client-profile types used to configure observable wire behavior.
///
/// See [Browser profiles](crate::guide::browser_profiles) to choose connection
/// settings and request templates.
pub mod profile {
    pub use phantom_profile::{
        AlpsSettings, CertificateCompression, CipherSuite, ClientHelloExtension,
        ClientHelloExtensionOrder, ClientHint, ClientHintDelivery, ClientHintSettings,
        ClientProfile, CookiePlacement, DnsAddressFailurePolicy, DnsCacheSettings, EchGreaseAead,
        EchGreasePayloadLength, EchGreaseSettings, EchSettings, GoogleConnectionOption,
        Http1IdleTimeout, Http1Settings, Http2CookieCrumbs, Http2FieldIndexing, Http2HpackSettings,
        Http2HuffmanCoding, Http2IdleTimeout, Http2IndexingLimit, Http2NameReference,
        Http2Priority, Http2ProxyConnections, Http2PseudoHeader, Http2RejectedConnect,
        Http2RequestPriority, Http2SensitiveProxyAuthorization, Http2Setting, Http2Settings,
        Http2StaticNameIndex, Http2StreamSettings, Http2TableSizeUpdates, Http2UnindexedMatch,
        Http2Writes, Http3AltSvcValidation, Http3AltUsed, Http3AltUsedPort, Http3ClientSettings,
        Http3ConnectionReuse, Http3CookieCrumbs, Http3MisdirectedRequest, Http3PriorityUpdate,
        Http3PseudoHeader, Http3QpackDecoderStream, Http3QpackEncoderStream, Http3QpackEncoding,
        Http3QpackStreamOrder, Http3RequestSettings, Http3ReservedFrame, Http3Setting,
        Http3SettingOrder, Http3Settings, InvalidClientHintSettings, InvalidHttp1Settings,
        InvalidHttp2Settings, InvalidHttp3RequestSettings, InvalidHttp3Settings,
        InvalidProxyConnectTemplate, InvalidQuicTransportSettings, InvalidRequestTemplate,
        InvalidTcpSettings, InvalidTlsSettings, InvalidWebSocketSettings, NamedGroup,
        ProxyAuthorizationAttempt, ProxyConnectField, ProxyConnectTemplate, QuicAckFrequencyDraft,
        QuicConnectionIdLength, QuicTransportGrease, QuicTransportParameter,
        QuicTransportParameterKind, QuicTransportParameterOrder, QuicTransportSettings,
        QuicVarIntWidth, QuicVersionGrease, QuicVersionInformation, RequestField, RequestTemplate,
        SessionTicketOrder, SessionTickets, SignatureScheme, SocketOptionPolicy,
        SocksProxyDnsFeedback, SystemDnsTtlPolicy, TcpAddressAdvance, TcpAddressRacing,
        TcpAddressSelection, TcpBackupConnection, TcpKeepalive, TcpKeepalivePolicy,
        TcpKeepaliveSchedule, TcpPortRandomization, TcpSettings, TlsSettings, TlsVersion,
        TlsVersionRange, TrustAnchorIds, TrustAnchorOrder, TrustAnchorOrders, UdpSettings,
        UnknownCipherSuite, UrlTrust, ValidationErrorKind, WebSocketCleartextState,
        WebSocketConnectionPolicy, WebSocketDeflateParameter, WebSocketEmptyMessageCompression,
        WebSocketField, WebSocketNewConnection, WebSocketProxiedSession,
        WebSocketRefusedStreamRetry, WebSocketSettings, WebSocketTlsBackup,
    };

    /// Exact catalog selection, metadata and supported layers.
    pub use phantom_profile::catalog;

    /// Browser recipes and composed profiles grouped by brand and platform.
    pub use phantom_profile::browser;
}

/// Address and HTTPS-record lookups, including explicit encrypted resolvers.
///
/// [`DnsOverTls`](dns::DnsOverTls) and [`DnsOverHttps`](dns::DnsOverHttps)
/// require explicit bootstrap addresses and keep endpoint verification enabled.
/// Attach their address resolver with [`ClientBuilder::dns_resolver`]. Use
/// [`ClientBuilder::https_record_discovery`] for HTTPS records.
/// Requires the `https-records` feature.
#[cfg(feature = "https-records")]
pub mod dns {
    pub use crate::doh::{
        DnsOverHttps, DnsOverHttpsBuilder, DnsOverTls, DnsOverTlsBuilder, DohAddressFamilies,
        DohBuildError, DohBuildErrorKind, DohConfiguration, DohMethod, DotAddressFamilies,
        DotConfiguration,
    };
    #[cfg(target_os = "linux")]
    pub use phantom_net::dns::chromium_linux_resolvers;
    #[cfg(target_os = "macos")]
    pub use phantom_net::dns::chromium_macos_resolvers;
    #[cfg(windows)]
    pub use phantom_net::dns::chromium_windows_resolvers;
    pub use phantom_net::dns::{
        AliasRecord, EchCipherSuite, EchConfig, EchConfigExtension, EchConfigList,
        EchConfigListError, EchConfigListErrorKind, HttpsLookupError, HttpsLookupErrorKind,
        HttpsRecord, HttpsRecordAnswer, HttpsRecordError, HttpsRecordErrorKind, HttpsRecordLookup,
        HttpsRecordResolver, ServiceRecord, SvcParam, TargetName,
    };
}

#[cfg(feature = "fingerprint-import")]
/// Inspect, export, import and name complete custom profiles.
pub mod fingerprint;
