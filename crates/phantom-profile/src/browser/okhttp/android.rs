//! OkHttp 5.5.1 TLS and HTTP/2 settings and request fields for Android.

use crate::{
    http2::Http2Settings,
    request_template::{RequestField, RequestTemplate},
    tls::TlsSettings,
};

const USER_AGENT: &str = "okhttp/5.5.1";

/// Returns OkHttp 5.5.1 TLS settings for Android, as Conscrypt sends them.
///
/// Offers ALPN `h2` and `http/1.1`, no GREASE, no encrypted ClientHello, no
/// post-quantum group and no certificate compression. Shutting a connection
/// down sends `close_notify`.
#[must_use]
pub fn v5_android_tcp_tls() -> TlsSettings {
    crate::tls::components::okhttp_5_android_tcp_tls()
}

/// Returns OkHttp 5.5.1 HTTP/2 settings.
///
/// Sends a 16 MiB stream window and the same connection window, numbers the
/// first request stream 3, and sends no HEADERS priority.
#[must_use]
pub fn v5_android_http2() -> Http2Settings {
    crate::catalog::http2_components::okhttp_5_android_http2()
}

/// Returns the fields OkHttp 5.5.1 adds to a GET with no headers of its own.
#[must_use]
pub fn v5_android_fetch_template() -> RequestTemplate {
    RequestTemplate {
        http1_fields: vec![
            RequestField::literal("Connection", "Keep-Alive"),
            RequestField::literal("Accept-Encoding", "gzip"),
            RequestField::literal("User-Agent", USER_AGENT),
        ],
        http2_fields: vec![
            RequestField::literal("accept-encoding", "gzip"),
            RequestField::literal("user-agent", USER_AGENT),
        ],
        http3_fields: None,
        http2_priority: None,
        requested_client_hint_placement: false,
        restarts_for_connection_accept_ch: false,
    }
}
