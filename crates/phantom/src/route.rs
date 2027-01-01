use std::{borrow::Cow, error::Error as StdError, fmt, sync::Arc};

use phantom_net::{
    ClientCertificate, ClientCertificateError,
    proxy::{
        HttpBasicCredentials, HttpConnectError, HttpConnectHeader, HttpDigestCredentials,
        HttpProxyAuthentication, HttpProxyCredentials, HttpsProxyConnector, HttpsProxyProtocol,
    },
    request::RequestHeader,
};
use phantom_profile::{ProxyConnectField, ProxyConnectTemplate};

use crate::authority::{AuthorityError, Endpoint, ParseUriError, parse_absolute_uri};

pub(crate) use connect_udp::ConnectUdpTargetError;
pub(crate) use connect_udp::ConnectUdpTicketRoute;

pub use connect_udp::{
    ConnectUdpProxy, ConnectUdpProxyConfigError, ConnectUdpProxyConfigErrorKind,
};
pub use socks4::{Socks4DnsMode, Socks4Proxy, Socks4ProxyConfigError, Socks4ProxyConfigErrorKind};
pub use socks5::{Socks5DnsMode, Socks5Proxy, Socks5ProxyConfigError, Socks5ProxyConfigErrorKind};

mod connect_udp;
mod socks4;
mod socks5;

/// Route used to establish one origin connection.
///
/// Follow [Proxies](crate::guide::proxies) for setup, credentials, and proxy DNS.
///
/// The default is [`Route::Direct`]. Set a client-wide route with
/// [`ClientBuilder::route`](crate::ClientBuilder::route) and override it for
/// one request with [`RequestBuilder::route`](crate::RequestBuilder::route).
///
/// The route you set is the route Phantom uses. When a proxy cannot be
/// reached, rejects the request, or cannot carry the request's scheme and
/// protocol, the request fails with a typed error; Phantom never retries it
/// directly or through another route. An unsupported combination of scheme,
/// protocol, and route fails before any proxy or origin I/O. Each pooled
/// connection belongs to one route, so requests on different routes never
/// share a connection.
///
/// # Examples
///
/// ```no_run
/// use phantom::profile::{browser::chrome, ClientProfile};
/// use phantom::{Client, HttpProtocol, Route, Socks5Proxy};
///
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// let profile = ClientProfile::new(chrome::v154_tcp_tls())
///     .with_http2(chrome::v154_http2());
/// let proxy = Socks5Proxy::new("socks5h://127.0.0.1:1080")?;
/// let client = Client::builder(profile).route(Route::socks5(proxy)).build()?;
///
/// // This request skips the proxy.
/// let response = client
///     .get("https://example.com/")?.protocol(HttpProtocol::Http2)
///     .route(Route::direct())
///     .send()
///     .await?;
/// # drop(response);
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum Route {
    /// Connect directly to the origin.
    #[default]
    Direct,
    /// Route through an HTTP proxy using forwarding or CONNECT as required.
    HttpProxy(HttpProxy),
    /// Tunnel TCP through a SOCKS5 proxy with explicit DNS ownership.
    Socks5(Socks5Proxy),
    /// Tunnel TCP through SOCKS4 or SOCKS4a; HTTP/3 and IPv6 targets fail.
    Socks4(Socks4Proxy),
    /// Tunnel exact HTTP/3 through an RFC 9298 CONNECT-UDP (MASQUE) proxy.
    ConnectUdp(ConnectUdpProxy),
}

/// Configured credential input only; it carries no peer or scope authority.
pub(crate) fn transfer_credential(
    route: &Route,
) -> Result<Option<btls::ssl::SessionTransferCredential>, crate::session::PreparationError> {
    match route {
        Route::Direct => Ok(None),
        Route::HttpProxy(proxy) => proxy.transfer_credential(),
        Route::Socks4(proxy) => proxy.transfer_credential(),
        Route::Socks5(proxy) => proxy.transfer_credential(),
        Route::ConnectUdp(proxy) => proxy.transfer_credential(),
    }
}

pub(crate) fn transfer_credential_error(
    error: btls::ssl::SessionTransferError,
) -> crate::session::PreparationError {
    use crate::session::PreparationError;
    match error {
        btls::ssl::SessionTransferError::TooLarge => PreparationError::TooLarge,
        btls::ssl::SessionTransferError::Allocation => PreparationError::Allocation,
        _ => PreparationError::Backend,
    }
}

impl Route {
    /// Parses a proxy URL, such as `http://user:pass@host:8080`, into a route.
    ///
    /// The scheme selects the proxy: `http` and `https` give
    /// [`HttpProxy::new`], `socks4` and `socks4a` give [`Socks4Proxy::new`],
    /// and `socks5` and `socks5h` give [`Socks5Proxy::new`]. A username and
    /// password before the host are percent-decoded and used; SOCKS4 takes a
    /// username alone, as its user ID. Use the proxy types for other options,
    /// such as HTTP/2 or Digest authentication.
    ///
    /// ```
    /// use phantom::Route;
    ///
    /// # fn main() -> Result<(), phantom::ProxyConfigError> {
    /// let route = Route::proxy("socks5h://user:p%40ss@127.0.0.1:1080")?;
    /// assert!(!format!("{route:?}").contains("p@ss"));
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`ProxyConfigError`] with the category of the failure. Neither
    /// the error nor its source repeats the URL.
    pub fn proxy(url: &str) -> Result<Self, ProxyConfigError> {
        let scheme = url
            .split_once("://")
            .map(|(scheme, _)| scheme.to_ascii_lowercase());
        match scheme.as_deref() {
            Some("socks4" | "socks4a") => {
                let (clean, credentials) = split_userinfo(url)
                    .filter(|(_, credentials)| {
                        credentials
                            .as_ref()
                            .is_none_or(|(_, password)| password.is_empty())
                    })
                    .ok_or_else(|| {
                        ProxyConfigError::without_source(
                            ProxyConfigErrorKind::InvalidCredentials,
                            "a SOCKS4 proxy URL takes a user ID and no password",
                        )
                    })?;
                let mut proxy = Socks4Proxy::new(&clean).map_err(ProxyConfigError::socks4)?;
                if let Some((user_id, _)) = credentials {
                    proxy = proxy
                        .with_user_id(user_id)
                        .map_err(ProxyConfigError::socks4)?;
                }
                Ok(Self::socks4(proxy))
            }
            Some("socks5" | "socks5h") => Socks5Proxy::new(url)
                .map(Self::socks5)
                .map_err(ProxyConfigError::socks5),
            _ => HttpProxy::new(url).map(Self::http_proxy),
        }
    }

    /// Returns a direct route.
    #[must_use]
    pub const fn direct() -> Self {
        Self::Direct
    }

    /// Returns an HTTP proxy route.
    ///
    /// Plaintext `http://` requests are forwarded: as HTTP/1.1 absolute-form
    /// requests in the proxy's default mode, and as HTTP/2 requests with
    /// `:scheme` `http` with [`HttpProxy::with_http2_transport`]. Exact
    /// HTTP/1.1, exact HTTP/2, and negotiated HTTPS requests, and `ws://` and
    /// `wss://` WebSockets, use CONNECT tunneling.
    /// Exact HTTP/3 rejects this route before I/O, because a CONNECT tunnel
    /// carries only TCP; for the same reason, negotiated requests on this
    /// route never learn an Alt-Svc HTTP/3 alternative.
    #[must_use]
    pub fn http_proxy(proxy: HttpProxy) -> Self {
        Self::HttpProxy(proxy)
    }

    /// Returns a SOCKS5 route using the proxy's configured DNS mode.
    ///
    /// HTTP/1.1, HTTP/2, and negotiated requests use an RFC 1928 CONNECT
    /// tunnel; an `http://` request stays plaintext inside it. Exact HTTP/3 and an Alt-Svc upgrade to HTTP/3 use UDP
    /// ASSOCIATE.
    #[must_use]
    pub fn socks5(proxy: Socks5Proxy) -> Self {
        Self::Socks5(proxy)
    }

    /// Returns a SOCKS4 TCP route with explicit local or proxy-owned DNS.
    ///
    /// HTTP/1.1, HTTP/2 and negotiated requests use CONNECT tunneling.
    /// HTTP/3 is unsupported; this route never learns a QUIC alternative.
    #[must_use]
    pub fn socks4(proxy: Socks4Proxy) -> Self {
        Self::Socks4(proxy)
    }

    /// Returns a CONNECT-UDP route for exact HTTP/3 requests.
    ///
    /// The proxy leg may be HTTP/3, HTTP/2, or HTTP/1.1. See
    /// [`ConnectUdpProxy`]. Exact HTTP/3 WebSockets also use this route.
    /// Other protocols and negotiated requests reject it before I/O.
    #[must_use]
    pub fn connect_udp(proxy: ConnectUdpProxy) -> Self {
        Self::ConnectUdp(proxy)
    }

    pub(crate) const fn trace_name(&self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::HttpProxy(proxy) => proxy.trace_name(),
            Self::Socks4(proxy) => match proxy.dns_mode() {
                Socks4DnsMode::Local => "socks4_local_dns",
                Socks4DnsMode::Remote => "socks4_remote_dns",
            },
            Self::Socks5(proxy) => match proxy.dns_mode() {
                Socks5DnsMode::Local => "socks5_local_dns",
                Socks5DnsMode::Remote => "socks5_remote_dns",
            },
            Self::ConnectUdp(proxy) => proxy.trace_name(),
        }
    }

    pub(crate) fn request_trace_name(&self, scheme: Option<&str>) -> &'static str {
        match (scheme, self) {
            (Some("http"), Self::HttpProxy(proxy)) if proxy.uses_http2() => "https_h2_forward",
            (Some("http"), Self::HttpProxy(proxy)) if proxy.uses_tls() => "https_forward",
            (Some("http"), Self::HttpProxy(_)) => "http_forward",
            _ => self.trace_name(),
        }
    }

    /// Returns whether a negotiated `https://` request may use this route.
    ///
    /// Negotiation needs one TLS stream to the origin whose ALPN selects H1 or
    /// H2:
    ///
    /// - [`Route::Direct`] opens that stream itself.
    /// - [`Route::Socks5`] carries it in an RFC 1928 CONNECT.
    /// - [`Route::Socks4`] carries it in a SOCKS4 CONNECT.
    /// - [`Route::HttpProxy`] carries it in an RFC 9110 section 9.3.6 CONNECT
    ///   tunnel, as a browser behind a proxy does.
    /// - [`Route::ConnectUdp`] carries only QUIC, so it has no TLS stream for
    ///   ALPN to select a protocol on.
    ///
    /// Whether the same route can also reach an HTTP/3 alternative is a
    /// separate question; see [`Self::carries_quic_alternative`].
    pub(crate) const fn carries_origin_tls_for_alpn(&self) -> bool {
        match self {
            Self::Direct | Self::Socks4(_) | Self::Socks5(_) | Self::HttpProxy(_) => true,
            Self::ConnectUdp(_) => false,
        }
    }

    /// Returns whether a negotiated request on this route may learn and dial
    /// an Alt-Svc `h3` alternative.
    ///
    /// The upgrade needs a UDP path to the advertised alternative authority
    /// over the same route that carried the advertisement:
    ///
    /// - [`Route::Direct`] sends QUIC itself.
    /// - [`Route::Socks5`] sends QUIC through RFC 1928 UDP ASSOCIATE.
    /// - [`Route::Socks4`] carries only TCP and never learns a QUIC alternative.
    /// - [`Route::HttpProxy`] carries only TCP. A CONNECT tunnel cannot carry
    ///   QUIC, so a learned alternative could never be dialed, and Phantom
    ///   does not move the request to another route instead.
    /// - [`Route::ConnectUdp`] never makes negotiated requests; see
    ///   [`Self::carries_origin_tls_for_alpn`].
    pub(crate) const fn carries_quic_alternative(&self) -> bool {
        match self {
            Self::Direct | Self::Socks5(_) => true,
            Self::HttpProxy(_) | Self::Socks4(_) | Self::ConnectUdp(_) => false,
        }
    }

    /// Returns whether an `http://` request on this route is forwarded as an
    /// HTTP/2 request, because the route is an HTTP proxy in HTTP/2 mode.
    ///
    /// Browsers that negotiate `h2` with a TLS proxy send a plaintext origin's
    /// request on that session with `:scheme` `http`, so HTTP/1.1
    /// absolute-form forwarding is not available on such a route.
    pub(crate) const fn forwards_plaintext_over_http2(&self) -> bool {
        matches!(self, Self::HttpProxy(proxy) if proxy.uses_http2())
    }

    /// Returns whether this route forwards a request for `uri` through an
    /// HTTP proxy instead of tunneling it: an `http://` request on an HTTP
    /// proxy route, in absolute form on HTTP/1.1 or with `:scheme` `http`
    /// on an HTTP/2 proxy connection.
    pub(crate) fn forwards(&self, uri: &http::Uri) -> bool {
        uri.scheme_str() == Some("http") && matches!(self, Self::HttpProxy(_))
    }

    /// Returns this route with the profile's CONNECT fields, for an HTTP
    /// proxy whose CONNECT fields the caller has not set.
    ///
    /// `request_value` returns the field of the given name that the request
    /// opening the tunnel sends.
    pub(crate) fn with_profile_connect(
        &self,
        template: Option<&ProxyConnectTemplate>,
        request_value: impl Fn(&str) -> Option<RequestHeader>,
    ) -> Option<Self> {
        match (self, template) {
            (Self::HttpProxy(proxy), Some(template)) => proxy
                .with_profile_connect(template, request_value)
                .map(Self::HttpProxy),
            _ => None,
        }
    }

    pub(crate) const fn as_http_proxy(&self) -> Option<&HttpProxy> {
        match self {
            Self::HttpProxy(proxy) => Some(proxy),
            Self::Direct | Self::Socks4(_) | Self::Socks5(_) | Self::ConnectUdp(_) => None,
        }
    }
}

/// HTTP proxy configuration for forwarding and CONNECT tunneling.
///
/// A new proxy speaks HTTP/1.1, sends no credentials, and sends a CONNECT
/// request whose only field is a leading `Host`, unless the client profile
/// has CONNECT fields
/// ([`ClientProfile::with_proxy_connect`](crate::profile::ClientProfile::with_proxy_connect)).
/// Fields set with [`Self::header`], [`Self::headers`], or
/// [`Self::connect_headers`] replace the profile's. The scheme, protocol,
/// CONNECT fields you set, credentials, and the proxy client certificate are
/// all part of the route, so
/// proxies that differ in any of them never share a pooled connection. The
/// profile's fields are not: a tunnel opened for one request serves later
/// requests on the same route, as a browser's does.
///
/// # Examples
///
/// ```
/// use phantom::{HttpProxy, Route};
///
/// # fn run() -> Result<(), Box<dyn std::error::Error>> {
/// let proxy = HttpProxy::new("https://proxy.example:8443")?
///     .with_basic_auth("proxy-user", "proxy-password")?;
/// let route = Route::http_proxy(proxy);
/// # drop(route);
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct HttpProxy {
    transport: HttpProxyTransport,
    protocol: HttpsProxyProtocol,
    endpoint: Endpoint,
    connect_headers: Vec<HttpConnectHeader>,
    /// Whether the caller set the CONNECT fields, which then win over the
    /// profile's.
    connect_headers_set: bool,
    /// The profile's CONNECT fields for one request, which replace
    /// `connect_headers` on the wire and are not part of route identity.
    profile_connect_headers: Option<Arc<[HttpConnectHeader]>>,
    credentials: Option<HttpProxyCredentials>,
    speculative_tls: bool,
    client_certificate: Option<Arc<ProxyClientIdentity>>,
}

struct ProxyClientIdentity {
    certificate: ClientCertificate,
    fingerprint: [u8; 32],
}

impl PartialEq for HttpProxy {
    fn eq(&self, other: &Self) -> bool {
        self.transport == other.transport
            && self.protocol == other.protocol
            && self.endpoint == other.endpoint
            && self.connect_headers == other.connect_headers
            && self.connect_headers_set == other.connect_headers_set
            && self.credentials == other.credentials
            && self.speculative_tls == other.speculative_tls
            && self.client_certificate_fingerprint() == other.client_certificate_fingerprint()
    }
}

impl Eq for HttpProxy {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HttpProxyTransport {
    Plaintext,
    Tls,
}

impl HttpProxy {
    pub(crate) fn encode_ticket_route(
        &self,
        e: &mut crate::session::TicketBindingEncoder,
    ) -> Result<(), crate::session::PreparationError> {
        use crate::session::PreparationError;
        e.u8(match self.transport {
            HttpProxyTransport::Plaintext => 0,
            HttpProxyTransport::Tls => 1,
        })?;
        e.u8(match (self.protocol, self.speculative_tls) {
            (HttpsProxyProtocol::Http1, false) => 0,
            (HttpsProxyProtocol::Http2, false) => 1,
            (HttpsProxyProtocol::Http1, true) => 2,
            (HttpsProxyProtocol::Http2, true) => 3,
            _ => return Err(PreparationError::Unsupported("HttpsProxyProtocol")),
        })?;
        e.text(self.endpoint.host())?;
        e.u16(self.endpoint.port())?;
        e.bool(self.connect_headers_set)?;
        e.list(&self.connect_headers, |e, header| match header {
            HttpConnectHeader::Authority { name } => {
                e.u8(0)?;
                e.text(name)
            }
            HttpConnectHeader::Field(header) => {
                e.u8(1)?;
                e.request_header(header)
            }
            HttpConnectHeader::ProxyAuthorization { name } => {
                e.u8(2)?;
                e.text(name)
            }
            _ => Err(PreparationError::Unsupported("HttpConnectHeader")),
        })?;
        // Per-request profile fields are intentionally excluded, just as in Eq.
        e.option(
            self.credentials.as_ref(),
            |e, credentials| match credentials.as_ref() {
                HttpProxyAuthentication::Basic(_) => e.u8(1),
                HttpProxyAuthentication::Digest(credentials) => {
                    e.u8(2)?;
                    e.u8(match credentials.policy() {
                        phantom_net::proxy::DigestPolicy::Sha2Only => 1,
                        phantom_net::proxy::DigestPolicy::AllowLegacyMd5 => 2,
                        _ => return Err(PreparationError::Unsupported("DigestPolicy")),
                    })
                }
            },
        )
    }
    pub(super) fn transfer_credential(
        &self,
    ) -> Result<Option<btls::ssl::SessionTransferCredential>, crate::session::PreparationError>
    {
        self.credentials
            .as_ref()
            .map(|credentials| {
                credentials
                    .as_ref()
                    .session_transfer_credential()
                    .map_err(transfer_credential_error)
            })
            .transpose()
    }

    /// Parses an HTTP or HTTPS proxy URI.
    ///
    /// The URI must use `http` or `https` and contain only an authority and
    /// optional `/`. The default port is 80 for HTTP and 443 for HTTPS.
    /// Unicode hostnames are normalized to their canonical ASCII form.
    ///
    /// A `username:password@` before the host configures Basic
    /// authentication, as [`Self::with_basic_auth`] does. Both parts are
    /// percent-decoded, so write `@` as `%40`, `:` in a username as `%3A`,
    /// and `/`, `?` and `#` as `%2F`, `%3F` and `%23`. The credentials are
    /// kept out of `Debug` output and errors.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyConfigError`] with kind:
    ///
    /// - [`ProxyConfigErrorKind::InvalidUri`] when the URI does not parse;
    /// - [`ProxyConfigErrorKind::UnsupportedScheme`] for a scheme other than
    ///   `http` or `https`;
    /// - [`ProxyConfigErrorKind::InvalidAuthority`] when the authority is
    ///   missing or has an invalid host or port;
    /// - [`ProxyConfigErrorKind::InvalidCredentials`] when the user
    ///   information cannot be decoded or breaks
    ///   [`Self::with_basic_auth`]'s rules;
    /// - [`ProxyConfigErrorKind::UnexpectedPath`] for a path other than `/`, a
    ///   query, or a fragment.
    pub fn new(uri: &str) -> Result<Self, ProxyConfigError> {
        let (clean, credentials) = split_userinfo(uri).ok_or_else(|| {
            ProxyConfigError::without_source(
                ProxyConfigErrorKind::InvalidCredentials,
                "invalid HTTP proxy credentials",
            )
        })?;
        let (transport, endpoint) = parse_http_proxy_uri(&clean)?;
        let proxy = Self {
            transport,
            protocol: HttpsProxyProtocol::Http1,
            endpoint,
            connect_headers: vec![HttpConnectHeader::authority("Host")],
            connect_headers_set: false,
            profile_connect_headers: None,
            credentials: None,
            speculative_tls: false,
            client_certificate: None,
        };
        match credentials {
            Some((username, password)) => proxy.with_basic_auth(username, password),
            None => Ok(proxy),
        }
    }

    /// Configures challenge-driven HTTP Basic proxy authentication.
    ///
    /// With ordinary setup, the first request to the proxy omits credentials.
    /// [`Self::with_speculative_tls`] sends them on the first CONNECT.
    /// After a valid Basic
    /// proxy challenge, Phantom retries once with them. A CONNECT tunnel or
    /// HTTP/1.1 forwarding retries on the challenged proxy connection when the
    /// `407` keeps it open and its body ends within
    /// [`MAX_CHALLENGE_BODY_BYTES`](phantom_net::proxy::MAX_CHALLENGE_BODY_BYTES),
    /// and on a new connection otherwise; HTTP/2 forwarding retries on the
    /// same connection. Once the proxy accepts them, the
    /// client sends them on the first attempt of later tunnels and forwarded
    /// requests through this proxy; see
    /// [`ClientBuilder::preemptive_proxy_authentication`](crate::ClientBuilder::preemptive_proxy_authentication).
    /// Basic credentials sent to a plaintext `http://` proxy have no transport
    /// confidentiality. Use an `https://` proxy for sensitive credentials.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyConfigError`] with kind
    /// [`ProxyConfigErrorKind::InvalidCredentials`] when the username is empty
    /// or contains a colon, either value contains non-ASCII or control
    /// characters, or the encoded credential field exceeds its bounded size.
    /// The complete CONNECT head is validated when the request is prepared for
    /// sending.
    pub fn with_basic_auth(
        mut self,
        username: impl AsRef<str>,
        password: impl AsRef<str>,
    ) -> Result<Self, ProxyConfigError> {
        let credentials = HttpBasicCredentials::new(username, password)
            .map_err(ProxyConfigError::invalid_credentials)?;
        if !self
            .connect_headers
            .iter()
            .any(HttpConnectHeader::is_proxy_authorization)
        {
            self.connect_headers
                .push(HttpConnectHeader::proxy_authorization(
                    "Proxy-Authorization",
                ));
        }
        self.credentials = Some(HttpProxyCredentials::Basic(credentials));
        Ok(self)
    }

    /// Uses challenge-driven Digest authentication with SHA-2 algorithms.
    ///
    /// # Errors
    /// Returns an error when the printable ASCII credentials exceed their
    /// bounds or the username is empty or contains a colon.
    pub fn with_digest_auth(
        self,
        username: &str,
        password: &str,
    ) -> Result<Self, ProxyConfigError> {
        let credentials = HttpDigestCredentials::new(username, password).map_err(|error| {
            ProxyConfigError::invalid_credentials(HttpConnectError::Digest(error))
        })?;
        Ok(self.with_digest_credentials(credentials))
    }

    /// Uses Digest credentials with their explicit algorithm policy.
    #[must_use]
    pub fn with_digest_credentials(mut self, credentials: HttpDigestCredentials) -> Self {
        if !self
            .connect_headers
            .iter()
            .any(HttpConnectHeader::is_proxy_authorization)
        {
            self.connect_headers
                .push(HttpConnectHeader::proxy_authorization(
                    "Proxy-Authorization",
                ));
        }
        self.credentials = Some(HttpProxyCredentials::Digest(credentials));
        self
    }

    /// Speaks HTTP/2 to this HTTPS proxy instead of HTTP/1.1.
    ///
    /// Tunnels are streams of shared proxy connections whose TLS handshake
    /// must select `h2`; a proxy that selects `http/1.1` or no protocol fails
    /// with a proxy error instead of falling back. Each client shares one
    /// connection per proxy and set of credentials between tunnels to
    /// different origins; past the proxy's `SETTINGS_MAX_CONCURRENT_STREAMS`
    /// a tunnel waits there until another stream ends, and after the proxy's
    /// `GOAWAY` or close the next tunnel opens a new connection, as in the
    /// browsers. [`ClientBuilder::max_http2_proxy_connections_per_route`]
    /// opts into more connections per route. The profile's
    /// [`Http2ProxyConnections`](crate::profile::Http2ProxyConnections)
    /// decides whether forwarded requests and WebSocket tunnels share it too.
    /// The proxy connection uses
    /// the client profile's TLS offer and HTTP/2 settings, and sends an
    /// RFC 9113 CONNECT with only `:method` and `:authority` pseudo-headers.
    /// The ordered CONNECT fields keep their order after those pseudo-headers,
    /// with names in HTTP/2 lowercase form; the authority placeholder becomes
    /// `:authority`, and connection-specific fields are rejected before I/O.
    /// With [`Self::with_basic_auth`], the CONNECT replay after a `407` is a
    /// new stream on the challenged proxy connection.
    ///
    /// An `http://` request with exact HTTP/2 or negotiated protocol
    /// selection is forwarded as an HTTP/2 request with `:scheme` `http` and
    /// the origin in `:authority`, on a pooled proxy connection that later
    /// requests reuse. Exact HTTP/1.1 `http://` requests fail before
    /// proxy I/O with [`RequestErrorKind::UnsupportedRoute`]. HTTPS origins
    /// may use HTTP/1.1 or HTTP/2 inside the tunnel.
    ///
    /// [`RequestErrorKind::UnsupportedRoute`]: crate::RequestErrorKind::UnsupportedRoute
    /// [`ClientBuilder::max_http2_proxy_connections_per_route`]: crate::ClientBuilder::max_http2_proxy_connections_per_route
    ///
    /// # Errors
    ///
    /// Returns [`ProxyConfigError`] with kind
    /// [`ProxyConfigErrorKind::UnsupportedTransport`] for an `http://` proxy,
    /// because Phantom does not speak cleartext HTTP/2 (h2c) to proxies.
    pub fn with_http2_transport(mut self) -> Result<Self, ProxyConfigError> {
        if self.transport != HttpProxyTransport::Tls {
            return Err(ProxyConfigError::unsupported_transport());
        }

        self.protocol = HttpsProxyProtocol::Http2;
        Ok(self)
    }

    /// Sends CONNECT together with the origin's first TLS write.
    ///
    /// Disabled by default. Enable this only for a proxy that buffers tunnel
    /// bytes before accepting CONNECT. It applies to HTTPS and secure
    /// WebSocket openings through HTTP/1.1 proxy transport, over TCP or TLS.
    /// Plaintext forwarding and plaintext WebSockets do not use it.
    ///
    /// Configured Basic credentials are sent on the first CONNECT. Any
    /// rejection closes the connection without a challenge retry. Digest
    /// authentication and HTTP/2 proxy transport fail before proxy I/O.
    /// Origin certificate verification and TLS settings remain in effect.
    #[must_use]
    pub fn with_speculative_tls(mut self, enabled: bool) -> Self {
        self.speculative_tls = enabled;
        self
    }

    /// Presents a client certificate when this HTTPS proxy requests one.
    ///
    /// The certificate authenticates the outer TLS connection. TLS to a
    /// tunneled origin continues to use the client's origin certificate policy.
    ///
    /// # Errors
    ///
    /// Returns an error for a plaintext proxy or an invalid certificate chain.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use phantom::{ClientCertificate, HttpProxy, Route};
    ///
    /// # fn run() -> Result<(), Box<dyn std::error::Error>> {
    /// let certificate = ClientCertificate::from_pem(
    ///     &std::fs::read("proxy-client-chain.pem")?,
    ///     &std::fs::read("proxy-client-key.pem")?,
    /// )?;
    /// let proxy = HttpProxy::new("https://proxy.example:8443")?
    ///     .with_client_certificate(certificate)?;
    /// let route = Route::http_proxy(proxy);
    /// # drop(route);
    /// # Ok(())
    /// # }
    /// ```
    pub fn with_client_certificate(
        mut self,
        certificate: ClientCertificate,
    ) -> Result<Self, ProxyConfigError> {
        if !self.uses_tls() {
            return Err(ProxyConfigError::without_source(
                ProxyConfigErrorKind::InvalidClientCertificate,
                "proxy client certificate requires an HTTPS proxy",
            ));
        }
        let fingerprint =
            certificate
                .certificate_chain_sha256()
                .map_err(|source| ProxyConfigError {
                    kind: ProxyConfigErrorKind::InvalidClientCertificate,
                    message: "invalid proxy client certificate chain",
                    source: Some(ProxyConfigSource::ClientCertificate(source)),
                })?;
        self.client_certificate = Some(Arc::new(ProxyClientIdentity {
            certificate,
            fingerprint,
        }));
        Ok(self)
    }

    pub(crate) fn client_certificate_fingerprint(&self) -> Option<&[u8; 32]> {
        self.client_certificate
            .as_ref()
            .map(|identity| &identity.fingerprint)
    }

    pub(crate) const fn speculative_tls(&self) -> bool {
        self.speculative_tls
    }

    /// Appends one ordered field to the CONNECT request.
    ///
    /// A literal `Host` or request-framing field is rejected before proxy I/O;
    /// use [`HttpConnectHeader::Authority`] to control `Host` placement. The
    /// route's CONNECT fields then replace the profile's.
    #[must_use]
    pub fn header(mut self, header: RequestHeader) -> Self {
        self.connect_headers.push(HttpConnectHeader::field(header));
        self.connect_headers_set = true;
        self
    }

    /// Replaces the literal CONNECT fields after the default leading `Host`.
    ///
    /// When credentials are configured, the `Proxy-Authorization`
    /// placeholder stays last. As with [`Self::header`], a literal `Host` or
    /// request-framing field is rejected before proxy I/O, and the route's
    /// CONNECT fields replace the profile's.
    #[must_use]
    pub fn headers(mut self, headers: Vec<RequestHeader>) -> Self {
        self.connect_headers_set = true;
        self.connect_headers = std::iter::once(HttpConnectHeader::authority("Host"))
            .chain(headers.into_iter().map(HttpConnectHeader::field))
            .chain(
                self.credentials
                    .is_some()
                    .then(|| HttpConnectHeader::proxy_authorization("Proxy-Authorization")),
            )
            .collect();
        self
    }

    /// Replaces the complete CONNECT field sequence.
    ///
    /// The sequence must contain exactly one
    /// [`HttpConnectHeader::Authority`] placeholder. When credentials are
    /// configured, it must also contain exactly one
    /// [`HttpConnectHeader::proxy_authorization`] placeholder. Validation
    /// happens before proxy I/O when a request is sent. The sequence
    /// replaces the profile's CONNECT fields.
    #[must_use]
    pub fn connect_headers(mut self, headers: Vec<HttpConnectHeader>) -> Self {
        self.connect_headers = headers;
        self.connect_headers_set = true;
        self
    }

    pub(crate) fn host(&self) -> &str {
        self.endpoint.host()
    }

    pub(crate) fn port(&self) -> u16 {
        self.endpoint.port()
    }

    pub(crate) const fn uses_tls(&self) -> bool {
        matches!(self.transport, HttpProxyTransport::Tls)
    }

    pub(crate) const fn uses_http2(&self) -> bool {
        matches!(self.protocol, HttpsProxyProtocol::Http2)
    }

    const fn trace_name(&self) -> &'static str {
        match (self.transport, self.protocol) {
            (HttpProxyTransport::Plaintext, _) => "http_connect",
            (HttpProxyTransport::Tls, HttpsProxyProtocol::Http2) => "https_h2_connect",
            (HttpProxyTransport::Tls, _) => "https_connect",
        }
    }

    /// Applies this route's protocol and identity to a client-owned TLS connector.
    pub(crate) fn https_connector(&self, base: &HttpsProxyConnector) -> HttpsProxyConnector {
        let connector = base.clone().with_protocol(self.protocol);
        match &self.client_certificate {
            Some(identity) => connector.with_client_certificate(&identity.certificate),
            None => connector,
        }
    }

    pub(crate) fn ordered_connect_headers(&self) -> &[HttpConnectHeader] {
        self.profile_connect_headers
            .as_deref()
            .unwrap_or(&self.connect_headers)
    }

    /// Returns this proxy with `template`'s fields for its transport, or
    /// `None` when the caller set the CONNECT fields.
    ///
    /// The HTTP/2 list starts with the authority placeholder, which HTTP/2
    /// sends as `:authority`. A [`ProxyConnectField::FromRequest`] entry takes
    /// the value and sensitivity of `request_value` for its name, and is left
    /// out when that is `None`; the
    /// credentials placeholder is left out without credentials.
    fn with_profile_connect(
        &self,
        template: &ProxyConnectTemplate,
        request_value: impl Fn(&str) -> Option<RequestHeader>,
    ) -> Option<Self> {
        if self.connect_headers_set {
            return None;
        }

        let (fields, authority) = if self.uses_http2() {
            (
                &template.http2_fields,
                Some(HttpConnectHeader::authority("host")),
            )
        } else {
            (&template.http1_fields, None)
        };
        let mut headers: Vec<HttpConnectHeader> = authority.into_iter().collect();
        for field in fields {
            match field {
                ProxyConnectField::Authority { name } => {
                    headers.push(HttpConnectHeader::authority(&**name));
                }
                ProxyConnectField::Literal { name, value } => {
                    headers.push(HttpConnectHeader::field(RequestHeader::new(
                        &**name,
                        value.as_bytes(),
                    )));
                }
                ProxyConnectField::FromRequest { name } => {
                    if let Some(field) = request_value(name) {
                        // The template's spelling, the request's value, and
                        // its sensitive marking.
                        let copied = RequestHeader::new(&**name, field.value());
                        headers.push(HttpConnectHeader::field(if field.is_sensitive() {
                            copied.sensitive()
                        } else {
                            copied
                        }));
                    }
                }
                ProxyConnectField::ProxyAuthorization { name } if self.credentials.is_some() => {
                    headers.push(HttpConnectHeader::proxy_authorization(&**name));
                }
                _ => {}
            }
        }
        let mut proxy = self.clone();
        proxy.profile_connect_headers = Some(headers.into());
        Some(proxy)
    }

    pub(crate) fn credentials(&self) -> Option<&HttpProxyCredentials> {
        self.credentials.as_ref()
    }

    pub(crate) fn authentication(&self) -> Option<HttpProxyAuthentication<'_>> {
        self.credentials.as_ref().map(HttpProxyCredentials::as_ref)
    }
}

/// A proxy URL without its user information, and the percent-decoded
/// username and password it carried.
pub(crate) type SplitProxyUrl<'a> = (Cow<'a, str>, Option<(String, String)>);

/// Splits the user information off a proxy URL.
///
/// Returns `None` when the user information cannot be decoded: a second `@`,
/// a malformed percent escape, invalid UTF-8 or a control character.
pub(crate) fn split_userinfo(url: &str) -> Option<SplitProxyUrl<'_>> {
    let Some((scheme, rest)) = url.split_once("://") else {
        return Some((Cow::Borrowed(url), None));
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let Some((userinfo, host)) = rest[..authority_end].split_once('@') else {
        return Some((Cow::Borrowed(url), None));
    };
    if host.contains('@') {
        return None;
    }
    let (username, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
    let credentials = (decode_credential(username)?, decode_credential(password)?);
    let clean = format!("{scheme}://{host}{}", &rest[authority_end..]);
    Some((Cow::Owned(clean), Some(credentials)))
}

fn decode_credential(value: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(value.len());
    let mut input = value.as_bytes().iter().copied();
    while let Some(byte) = input.next() {
        let decoded = if byte == b'%' {
            let high = char::from(input.next()?).to_digit(16)?;
            let low = char::from(input.next()?).to_digit(16)?;
            u8::try_from(high * 16 + low).ok()?
        } else {
            byte
        };
        bytes.push(decoded);
    }
    let decoded = String::from_utf8(bytes).ok()?;
    (!decoded.chars().any(char::is_control)).then_some(decoded)
}

fn parse_http_proxy_uri(value: &str) -> Result<(HttpProxyTransport, Endpoint), ProxyConfigError> {
    let uri = parse_absolute_uri(value).map_err(|error| match error {
        ParseUriError::Syntax(error) => ProxyConfigError::invalid_uri(error),
        ParseUriError::Authority(error) => ProxyConfigError::authority(error),
        ParseUriError::Fragment => ProxyConfigError::unexpected_path(),
    })?;

    let (transport, default_port) = match uri.scheme_str() {
        Some("http") => (HttpProxyTransport::Plaintext, 80),
        Some("https") => (HttpProxyTransport::Tls, 443),
        _ => return Err(ProxyConfigError::unsupported_scheme()),
    };

    let authority = uri
        .authority()
        .cloned()
        .ok_or_else(ProxyConfigError::invalid_authority)?;

    if !matches!(
        uri.path_and_query().map(|value| value.as_str()),
        None | Some("/")
    ) {
        return Err(ProxyConfigError::unexpected_path());
    }

    let endpoint = Endpoint::new(authority, default_port).map_err(ProxyConfigError::authority)?;
    Ok((transport, endpoint))
}

impl fmt::Debug for HttpProxy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpProxy")
            .field(
                "scheme",
                &match self.transport {
                    HttpProxyTransport::Plaintext => "http",
                    HttpProxyTransport::Tls => "https",
                },
            )
            .field(
                "proxy_protocol",
                &match self.protocol {
                    HttpsProxyProtocol::Http2 => "h2",
                    _ => "http/1.1",
                },
            )
            .field("authority", self.endpoint.authority())
            .field("connect_header_count", &self.connect_headers.len())
            .field("credentials_configured", &self.credentials.is_some())
            .field("speculative_tls", &self.speculative_tls)
            .field("client_certificate", &self.client_certificate.is_some())
            .finish_non_exhaustive()
    }
}

/// Stable category of proxy-configuration failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ProxyConfigErrorKind {
    /// The proxy URI is syntactically invalid.
    InvalidUri,
    /// The proxy URI scheme is unsupported.
    UnsupportedScheme,
    /// The proxy URI authority is missing or invalid.
    InvalidAuthority,
    /// The proxy URI contains a path or query.
    UnexpectedPath,
    /// The proxy username or password is invalid.
    InvalidCredentials,
    /// The requested proxy protocol cannot be used with the proxy scheme.
    UnsupportedTransport,
    /// This proxy cannot use the supplied client certificate.
    InvalidClientCertificate,
}

/// Error returned while constructing an HTTP proxy route.
///
/// Its source retains the URI, authority or credential validation error.
#[derive(Debug)]
pub struct ProxyConfigError {
    kind: ProxyConfigErrorKind,
    message: &'static str,
    source: Option<ProxyConfigSource>,
}

#[derive(Debug)]
enum ProxyConfigSource {
    Uri(http::uri::InvalidUri),
    Authority(AuthorityError),
    Credentials(Box<HttpConnectError>),
    ClientCertificate(ClientCertificateError),
    Target(ConnectUdpTargetError),
    Socks(Box<dyn StdError + Send + Sync>),
}

impl ProxyConfigSource {
    fn as_error(&self) -> &(dyn StdError + 'static) {
        match self {
            Self::Uri(error) => error,
            Self::Authority(error) => error,
            Self::Credentials(error) => error.as_ref(),
            Self::ClientCertificate(error) => error,
            Self::Target(error) => error,
            Self::Socks(error) => error.as_ref(),
        }
    }
}

impl ProxyConfigError {
    fn socks4(source: Socks4ProxyConfigError) -> Self {
        let kind = match source.kind() {
            Socks4ProxyConfigErrorKind::InvalidUri => ProxyConfigErrorKind::InvalidUri,
            Socks4ProxyConfigErrorKind::UnsupportedScheme => {
                ProxyConfigErrorKind::UnsupportedScheme
            }
            Socks4ProxyConfigErrorKind::UnexpectedPath => ProxyConfigErrorKind::UnexpectedPath,
            Socks4ProxyConfigErrorKind::InvalidAuthority => ProxyConfigErrorKind::InvalidAuthority,
            _ => ProxyConfigErrorKind::InvalidCredentials,
        };
        Self {
            kind,
            message: "invalid SOCKS4 proxy URL",
            source: Some(ProxyConfigSource::Socks(Box::new(source))),
        }
    }

    fn socks5(source: Socks5ProxyConfigError) -> Self {
        let kind = match source.kind() {
            Socks5ProxyConfigErrorKind::InvalidUri => ProxyConfigErrorKind::InvalidUri,
            Socks5ProxyConfigErrorKind::UnsupportedScheme => {
                ProxyConfigErrorKind::UnsupportedScheme
            }
            Socks5ProxyConfigErrorKind::UnexpectedPath => ProxyConfigErrorKind::UnexpectedPath,
            Socks5ProxyConfigErrorKind::InvalidAuthority => ProxyConfigErrorKind::InvalidAuthority,
            _ => ProxyConfigErrorKind::InvalidCredentials,
        };
        Self {
            kind,
            message: "invalid SOCKS5 proxy URL",
            source: Some(ProxyConfigSource::Socks(Box::new(source))),
        }
    }

    fn invalid_uri(source: http::uri::InvalidUri) -> Self {
        Self {
            kind: ProxyConfigErrorKind::InvalidUri,
            message: "invalid HTTP proxy URI",
            source: Some(ProxyConfigSource::Uri(source)),
        }
    }

    fn unsupported_scheme() -> Self {
        Self::without_source(
            ProxyConfigErrorKind::UnsupportedScheme,
            "HTTP proxy URI must use the http or https scheme",
        )
    }

    fn invalid_authority() -> Self {
        Self::without_source(
            ProxyConfigErrorKind::InvalidAuthority,
            "HTTP proxy URI must include an authority",
        )
    }

    fn authority(source: AuthorityError) -> Self {
        Self {
            kind: ProxyConfigErrorKind::InvalidAuthority,
            message: source.message(),
            source: Some(ProxyConfigSource::Authority(source)),
        }
    }

    fn unexpected_path() -> Self {
        Self::without_source(
            ProxyConfigErrorKind::UnexpectedPath,
            "HTTP proxy URI must not contain a path or query",
        )
    }

    fn invalid_credentials(source: HttpConnectError) -> Self {
        Self {
            kind: ProxyConfigErrorKind::InvalidCredentials,
            message: "invalid HTTP proxy credentials",
            source: Some(ProxyConfigSource::Credentials(Box::new(source))),
        }
    }

    fn unsupported_transport() -> Self {
        Self::without_source(
            ProxyConfigErrorKind::UnsupportedTransport,
            "HTTP/2 proxy transport requires an https proxy; cleartext h2c is unsupported",
        )
    }

    fn without_source(kind: ProxyConfigErrorKind, message: &'static str) -> Self {
        Self {
            kind,
            message,
            source: None,
        }
    }

    /// Returns the stable failure category.
    #[must_use]
    pub fn kind(&self) -> ProxyConfigErrorKind {
        self.kind
    }
}

impl fmt::Display for ProxyConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.message)
    }
}

impl StdError for ProxyConfigError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.source.as_ref().map(ProxyConfigSource::as_error)
    }
}

#[cfg(test)]
mod tests {
    use phantom_net::proxy::HttpConnectHeader;

    use super::{
        ConnectUdpProxy, HttpProxy, ProxyConfigErrorKind, Route, Socks4Proxy, Socks5Proxy,
    };

    #[test]
    fn negotiation_and_quic_alternatives_are_separate_route_capabilities()
    -> Result<(), Box<dyn std::error::Error>> {
        // Direct and SOCKS5 carry an origin TLS stream for ALPN and a UDP path
        // to an advertised alternative.
        assert!(Route::direct().carries_origin_tls_for_alpn());
        assert!(Route::direct().carries_quic_alternative());
        for uri in [
            "socks5://proxy.example:1080",
            "socks5h://proxy.example:1080",
        ] {
            let route = Route::socks5(Socks5Proxy::new(uri)?);
            assert!(route.carries_origin_tls_for_alpn(), "{uri}");
            assert!(route.carries_quic_alternative(), "{uri}");
        }

        // An HTTP proxy tunnels the origin TLS stream, whatever its transport
        // or protocol, but a CONNECT tunnel can never reach an `h3`
        // alternative.
        for proxy in [
            HttpProxy::new("http://proxy.example:8080")?,
            HttpProxy::new("https://proxy.example:8443")?,
            HttpProxy::new("https://proxy.example:8443")?.with_http2_transport()?,
        ] {
            let route = Route::http_proxy(proxy);
            assert!(route.carries_origin_tls_for_alpn(), "{route:?}");
            assert!(!route.carries_quic_alternative(), "{route:?}");
        }

        // CONNECT-UDP carries only QUIC, so ALPN has no stream to select on.
        let route = Route::connect_udp(ConnectUdpProxy::new(
            "https://proxy.example/.well-known/masque/udp/{target_host}/{target_port}/",
        )?);
        assert!(!route.carries_origin_tls_for_alpn());
        assert!(!route.carries_quic_alternative());
        Ok(())
    }

    #[test]
    fn parses_domain_ipv4_and_bracketed_ipv6_endpoints() -> Result<(), Box<dyn std::error::Error>> {
        let domain = HttpProxy::new("http://proxy.example")?;
        let secure = HttpProxy::new("https://proxy.example")?;
        let ipv4 = HttpProxy::new("http://127.0.0.1:8080")?;
        let ipv6 = HttpProxy::new("http://[::1]:3128")?;

        assert_eq!(domain.endpoint.host(), "proxy.example");
        assert_eq!(domain.endpoint.port(), 80);
        assert_eq!(secure.endpoint.port(), 443);
        assert_eq!(ipv4.endpoint.host(), "127.0.0.1");
        assert_eq!(ipv4.endpoint.port(), 8080);
        assert_eq!(ipv6.endpoint.host(), "::1");
        assert_eq!(ipv6.endpoint.port(), 3128);
        Ok(())
    }

    #[test]
    fn canonicalizes_unicode_proxy_hosts() -> Result<(), Box<dyn std::error::Error>> {
        let proxy = HttpProxy::new("https://BÜCHER.Example:8443")?;

        assert_eq!(proxy.endpoint.host(), "xn--bcher-kva.example");
        assert_eq!(
            proxy.endpoint.authority().as_str(),
            "xn--bcher-kva.example:8443"
        );
        Ok(())
    }

    #[test]
    fn proxy_transport_is_part_of_route_identity_and_tracing()
    -> Result<(), Box<dyn std::error::Error>> {
        let plaintext = HttpProxy::new("http://proxy.example:8080")?;
        let secure = HttpProxy::new("https://proxy.example:8080")?;

        assert_ne!(plaintext, secure);
        assert!(!plaintext.uses_tls());
        assert!(secure.uses_tls());
        assert_eq!(plaintext.trace_name(), "http_connect");
        assert_eq!(secure.trace_name(), "https_connect");
        Ok(())
    }

    #[test]
    fn plaintext_proxy_rejects_h2_transport_configuration() -> Result<(), Box<dyn std::error::Error>>
    {
        let error = match HttpProxy::new("http://proxy.example:8080")?.with_http2_transport() {
            Ok(_) => return Err("plaintext proxy accepted HTTP/2 transport".into()),
            Err(error) => error,
        };
        assert_eq!(error.kind(), ProxyConfigErrorKind::UnsupportedTransport);

        let default = HttpProxy::new("https://proxy.example:8443")?;
        let http2 = default.clone().with_http2_transport()?;
        assert_ne!(default, http2, "proxy protocol must separate pool routes");
        assert_eq!(default.trace_name(), "https_connect");
        assert_eq!(http2.trace_name(), "https_h2_connect");
        assert!(format!("{http2:?}").contains("proxy_protocol: \"h2\""));
        Ok(())
    }

    #[test]
    fn speculative_tls_separates_proxy_routes_and_ticket_bindings()
    -> Result<(), Box<dyn std::error::Error>> {
        let strict = HttpProxy::new("http://proxy.example:8080")?;
        let speculative = strict.clone().with_speculative_tls(true);
        assert_ne!(strict, speculative);
        assert_eq!(strict, speculative.clone().with_speculative_tls(false));
        let mut strict_binding = crate::session::TicketBindingEncoder::new();
        strict.encode_ticket_route(&mut strict_binding)?;
        let mut speculative_binding = crate::session::TicketBindingEncoder::new();
        speculative.encode_ticket_route(&mut speculative_binding)?;
        assert_ne!(strict_binding.finish(), speculative_binding.finish());
        assert!(format!("{speculative:?}").contains("speculative_tls: true"));
        Ok(())
    }

    #[test]
    fn plaintext_requests_on_a_proxy_route_trace_as_forwarding()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            Route::http_proxy(HttpProxy::new("http://proxy.example")?)
                .request_trace_name(Some("http")),
            "http_forward"
        );
        assert_eq!(
            Route::http_proxy(HttpProxy::new("https://proxy.example")?)
                .request_trace_name(Some("http")),
            "https_forward"
        );
        Ok(())
    }

    #[test]
    fn url_credentials_are_percent_decoded_into_the_route() -> Result<(), Box<dyn std::error::Error>>
    {
        let from_url = HttpProxy::new("http://a%40b:p%3Aw%2F%23@proxy.example")?;
        let explicit = HttpProxy::new("http://proxy.example")?.with_basic_auth("a@b", "p:w/#")?;
        assert_eq!(from_url, explicit);
        let socks = Socks5Proxy::new("socks5h://user:p%40ss@proxy.example")?;
        let explicit =
            Socks5Proxy::new("socks5h://proxy.example")?.with_username_password("user", "p@ss")?;
        assert_eq!(socks, explicit);
        Ok(())
    }

    #[test]
    fn a_proxy_url_selects_its_route_by_scheme() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            Route::proxy("http://user:secret@proxy.example:8080")?,
            Route::http_proxy(
                HttpProxy::new("http://proxy.example:8080")?.with_basic_auth("user", "secret")?
            )
        );
        assert_eq!(
            Route::proxy("socks5://proxy.example")?,
            Route::socks5(Socks5Proxy::new("socks5://proxy.example")?)
        );
        assert_eq!(
            Route::proxy("socks4a://user@proxy.example")?,
            Route::socks4(Socks4Proxy::new("socks4a://proxy.example")?.with_user_id("user")?)
        );
        for (url, kind) in [
            (
                "ftp://user:secret@proxy.example",
                ProxyConfigErrorKind::UnsupportedScheme,
            ),
            (
                "socks4://user:secret@proxy.example",
                ProxyConfigErrorKind::InvalidCredentials,
            ),
            (
                "socks5://user:secret@proxy.example:65536",
                ProxyConfigErrorKind::InvalidAuthority,
            ),
        ] {
            let error = Route::proxy(url)
                .err()
                .ok_or("invalid proxy URL accepted")?;
            assert_eq!(error.kind(), kind, "{url}");
            assert!(!format!("{error} {error:?}").contains("secret"));
        }
        Ok(())
    }

    #[test]
    fn rejects_paths_queries_and_other_schemes() -> Result<(), &'static str> {
        for (uri, kind) in [
            (
                "socks5://proxy.example",
                ProxyConfigErrorKind::UnsupportedScheme,
            ),
            (
                "http://proxy.example/path",
                ProxyConfigErrorKind::UnexpectedPath,
            ),
            (
                "http://proxy.example/?x=1",
                ProxyConfigErrorKind::UnexpectedPath,
            ),
            (
                "http://\u{200d}.example",
                ProxyConfigErrorKind::InvalidAuthority,
            ),
        ] {
            let error = match HttpProxy::new(uri) {
                Ok(_) => return Err("invalid proxy URI was accepted"),
                Err(error) => error,
            };
            assert_eq!(error.kind(), kind, "{uri}");
        }
        Ok(())
    }

    #[test]
    fn basic_credentials_are_validated_redacted_and_part_of_route_identity()
    -> Result<(), Box<dyn std::error::Error>> {
        let first =
            HttpProxy::new("http://proxy.example")?.with_basic_auth("alice", "first secret")?;
        let matching =
            HttpProxy::new("http://proxy.example")?.with_basic_auth("alice", "first secret")?;
        let other =
            HttpProxy::new("http://proxy.example")?.with_basic_auth("alice", "second secret")?;

        assert_eq!(first, matching);
        assert_ne!(first, other);
        assert_eq!(
            first
                .connect_headers
                .iter()
                .filter(|header| header.is_proxy_authorization())
                .count(),
            1
        );
        let debug = format!("{first:?}");
        assert!(debug.contains("credentials_configured: true"));
        assert!(!debug.contains("alice"));
        assert!(!debug.contains("first secret"));
        Ok(())
    }

    #[test]
    fn basic_credentials_reject_ambiguous_or_unsafe_values() -> Result<(), &'static str> {
        for (username, password) in [
            ("", "secret"),
            ("user:name", "secret"),
            ("user", "line\nfeed"),
            ("usér", "secret"),
            ("user", "sécret"),
        ] {
            let result = HttpProxy::new("http://proxy.example")
                .map_err(|_| "valid proxy URI was rejected")?
                .with_basic_auth(username, password);
            let error = match result {
                Ok(_) => return Err("invalid credentials were accepted"),
                Err(error) => error,
            };
            assert_eq!(error.kind(), ProxyConfigErrorKind::InvalidCredentials);
            assert!(!format!("{error:?}").contains(password));
        }

        let oversized = "p".repeat(32 * 1024);
        let result = HttpProxy::new("http://proxy.example")
            .map_err(|_| "valid proxy URI was rejected")?
            .with_basic_auth("user", &oversized);
        let error = match result {
            Ok(_) => return Err("oversized credentials were accepted"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), ProxyConfigErrorKind::InvalidCredentials);
        Ok(())
    }

    #[test]
    fn profile_connect_fields_apply_only_without_route_fields_and_keep_route_identity()
    -> Result<(), Box<dyn std::error::Error>> {
        let template = phantom_profile::browser::chrome::v154_proxy_connect();
        let user_agent = |name: &str| {
            name.eq_ignore_ascii_case("user-agent").then(|| {
                phantom_net::request::RequestHeader::new("user-agent", "agent").sensitive()
            })
        };
        let proxy = HttpProxy::new("http://proxy.example")?;
        let profiled = proxy
            .with_profile_connect(&template, user_agent)
            .ok_or("default fields were not replaced")?;
        assert_eq!(profiled, proxy, "profile fields are not route identity");
        let names: Vec<String> = profiled
            .ordered_connect_headers()
            .iter()
            .map(|header| format!("{header:?}"))
            .collect();
        assert_eq!(names.len(), 3, "{names:?}");
        assert!(names[1].contains("Proxy-Connection") && names[2].contains("User-Agent"));
        // The copied field keeps the template's spelling and the request's
        // sensitive marking.
        assert!(matches!(
            &profiled.ordered_connect_headers()[2],
            HttpConnectHeader::Field(field)
                if field.name() == "User-Agent" && field.value() == b"agent" && field.is_sensitive()
        ));

        let credentials = proxy.clone().with_basic_auth("user", "secret")?;
        let profiled = credentials
            .with_profile_connect(&template, user_agent)
            .ok_or("default fields were not replaced")?;
        assert!(
            profiled
                .ordered_connect_headers()
                .last()
                .is_some_and(HttpConnectHeader::is_proxy_authorization)
        );

        for configured in [
            proxy
                .clone()
                .header(phantom_net::request::RequestHeader::new("X-Route", "1")),
            proxy.clone().headers(Vec::new()),
            proxy.connect_headers(vec![HttpConnectHeader::authority("Host")]),
        ] {
            assert!(
                configured
                    .with_profile_connect(&template, user_agent)
                    .is_none()
            );
        }
        Ok(())
    }

    #[test]
    fn replacing_literal_fields_preserves_the_auth_placeholder()
    -> Result<(), Box<dyn std::error::Error>> {
        let proxy = HttpProxy::new("http://proxy.example")?
            .with_basic_auth("user", "secret")?
            .headers(Vec::new());

        assert!(matches!(
            proxy.connect_headers.as_slice(),
            [HttpConnectHeader::Authority { .. }, auth] if auth.is_proxy_authorization()
        ));
        Ok(())
    }
}
