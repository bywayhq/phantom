//! Firefox 156.0.1 and 162.0.2 TCP and TLS settings for Android.

use crate::{tcp::TcpSettings, tls::TlsSettings};

/// Returns Firefox 156.0.1 TLS settings for Android.
///
/// Uses [`crate::browser::firefox::v157_tcp_tls`]'s ClientHello settings,
/// ECH GREASE sizing and direct TCP early-data policy. Offers the oldest
/// ticket first ([`crate::SessionTicketOrder::OldestFirst`]), following NSS
/// expiry ordering with Android's microsecond clock.
#[must_use]
pub fn v156_android_tcp_tls() -> TlsSettings {
    crate::tls::components::firefox_156_android_tcp_tls()
}

/// Returns Firefox 156.0.1 TCP settings for Android.
///
/// Keepalive sets idle time, the computed interval and four probes. The send
/// buffer stays unchanged. Address selection follows
/// [`crate::browser::firefox::v157_tcp`].
#[must_use]
pub fn v156_android_tcp() -> TcpSettings {
    crate::catalog::tcp_components::firefox_156_android_tcp()
}

/// Returns Firefox 162.0.2 TLS settings for Android.
///
/// Its ClientHello has the fields of [`v156_android_tcp_tls`]. The session
/// ticket order is that recipe's and was not observed again.
#[must_use]
pub fn v162_android_tcp_tls() -> TlsSettings {
    v156_android_tcp_tls()
}

/// Returns Firefox 162.0.2 TCP settings for Android.
///
/// Reuses [`v156_android_tcp`].
#[must_use]
pub fn v162_android_tcp() -> TcpSettings {
    v156_android_tcp()
}
