//! Network protocol implementations for Phantom.
//!
//! This crate owns the concrete wire mechanisms behind the `phantom-http`
//! facade: TLS connectors built from typed profiles, ordered HTTP/1.1 and
//! HTTP/2 connections, one-handshake HTTP/1.1-or-HTTP/2 selection, HTTP/3
//! over direct QUIC, SOCKS5 UDP ASSOCIATE, or CONNECT-UDP, and HTTP CONNECT,
//! forward-proxy, and SOCKS5 routing. It provides [`proxy::Http2ProxyPool`]
//! for connections to HTTP/2 proxies. The facade owns origin connection
//! pools, redirects, cookies, and retry policy.
//!
//! Applications should depend on `phantom-http`; this crate's API is internal.
//! The documented items are the ones `phantom-http` re-exports. Everything
//! else the client needs is public for it alone, hidden from documentation,
//! and can change in any release.
//! The optional `qlog` feature enables HTTP/3 qlog output, and `keylog` enables
//! NSS key logging on every TLS context. The facade exposes both through its
//! `diagnostics` feature. The optional
//! `https-records` feature adds `dns`, HTTPS DNS record lookups, and the
//! resolver dependency they need.
//!
//! Private FFI modules own native socket settings, system DNS configuration
//! and change notifications. Their safe APIs return owned data; native pointers,
//! handles and callbacks stay private.

#![deny(unsafe_code)]

mod accept_ch;
#[doc(hidden)]
pub mod address_cache;
mod attempt_budget;
mod authorization;
mod connection_diagnostics;
mod connection_identity;
mod connection_leg;
mod destination_policy;
mod direct;
#[cfg(feature = "https-records")]
pub mod dns;
pub mod host_resolver;
pub mod http1;
/// One-handshake HTTP/1.1 or HTTP/2 selection over TLS ALPN.
#[doc(hidden)]
pub mod http1_or_2;
#[doc(hidden)]
pub mod http2;
/// HTTP/3 connections and transactions over the BoringSSL-backed QUIC provider,
/// on direct UDP, SOCKS5 UDP ASSOCIATE, or CONNECT-UDP.
#[doc(hidden)]
pub mod http3;
#[cfg(all(feature = "https-records", target_os = "linux"))]
#[allow(unsafe_code, reason = "private Linux system DNS FFI boundary")]
mod linux_dns_ffi;
#[cfg(all(feature = "https-records", target_os = "macos"))]
#[allow(unsafe_code, reason = "private macOS system DNS FFI boundary")]
mod macos_dns_ffi;
/// HTTP proxy negotiation and tunneled byte streams.
pub mod proxy;
pub mod request;
#[doc(hidden)]
pub mod request_diagnostics;
mod response;
pub mod route;
mod session_tickets;
mod shutdown_timer;
// Raw libc, Winsock, IP Helper, and ntdll access is isolated here so safe code
// cannot grow new unsafe operations without crossing an explicit, reviewable
// module boundary. Linux and Android test builds compile it to run the Apple
// lookup, which their production builds never call.
#[cfg(any(
    target_vendor = "apple",
    windows,
    all(test, any(target_os = "android", target_os = "linux"))
))]
#[allow(unsafe_code, reason = "private socket FFI boundary")]
mod socket_ffi;
mod socket_options;
mod source_binding;
#[cfg(windows)]
#[allow(unsafe_code, reason = "private Windows system DNS FFI boundary")]
mod system_dns_ffi;
#[doc(hidden)]
pub mod tcp;
mod tcp_connector;
pub use tcp_connector::{ConnectTarget, TcpConnector};
pub(crate) mod tls;
mod transfer;
mod udp;

pub use attempt_budget::{HttpAttemptBudget, HttpAttemptBudgetExhausted};
pub use authorization::{InvalidAuthorization, InvalidAuthorizationKind};
pub use connection_diagnostics::{
    ConnectionEndpointScope, RequestConnection, TlsConnectionInfo, TlsConnectionState,
};
pub use destination_policy::{DestinationDenied, DestinationPolicy};
#[cfg(feature = "keylog")]
#[doc(hidden)]
pub use phantom_quic_btls::{NssKeyLogReceiver, NssKeyLogSender, nss_key_log_channel};
#[doc(hidden)]
pub use phantom_quic_btls::{QuicSessionRecordMetadata, QuicSessionStoreHeader};
pub use request_diagnostics::{
    RequestDiagnostics, RequestTimeline, RequestTimelineOutcome, RequestTiming,
    RequestTimingOutcome, RequestTimingPhase,
};
pub use response::{OrderedResponseHeaders, ResponseHeader};
#[doc(hidden)]
pub use session_tickets::{
    FrozenSessionTicketCache, PreparedSessionTicketReplacement, PreparedTcpSessionReplacement,
    RetiredSessionTicketPublications, RetiredSessionTicketReplacements,
    RetiredTcpSessionReplacements, SessionTicketCache, SessionTicketCacheOwner,
    SessionTicketGeneration, SessionTicketStoreExport, SessionTicketStoreHeader,
    TcpSessionExportRecord, TcpSessionRecordMetadata, TcpSessionStoreExport, TcpSessionStoreHeader,
};
#[doc(hidden)]
pub use shutdown_timer::run_after;
pub use source_binding::{InvalidSourceBinding, SourceBinding};
pub use tls::{
    ClientCertificate, ClientCertificateError, ClientCertificateErrorKind, InvalidServerSpkiPins,
    ServerAuthentication, ServerSpkiPins,
};
#[doc(hidden)]
pub use tls::{
    EchFailure, TlsError, TlsErrorKind, bundled_server_root_identity, draw_per_client,
    preview_client_hello,
};
#[doc(hidden)]
pub use transfer::TransferStream;
pub use transfer::{
    TransferControl, TransferDirection, TransferError, TransferErrorKind, TransferLimits,
    TransferSnapshot,
};

#[cfg(all(test, debug_assertions))]
mod connection_setup_futures;
#[cfg(test)]
mod tracing_test;
