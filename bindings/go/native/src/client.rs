use crate::client_certificate::ProxyCertificateId;
use crate::connect_headers::ConnectHeaders;
use crate::error::Failure;
use crate::policy::{RedirectPolicy, RequestPolicy};
use crate::timeouts::Timeouts;
use phantom::{
    Client, ConnectUdpProxy, DigestPolicy, EnvironmentProxies, EnvironmentProxyErrorKind,
    HttpAttemptBudget, HttpDigestCredentials, HttpProtocol, Method, RequestBuilder, RequestHeader,
    Route, ServerSpkiPins,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    #[serde(default)]
    profile: String,
    profile_settings: Option<u64>,
    protocol: String,
    context: Option<String>,
    #[serde(default)]
    proxy_from_environment: bool,
    #[serde(skip)]
    environment_proxies: Option<Box<EnvironmentProxies>>,
    proxy: Option<String>,
    proxy_protocol: Option<String>,
    proxy_client_certificate: Option<Box<ProxyCertificateId>>,
    connect_headers: Option<Box<ConnectHeaders>>,
    #[serde(default)]
    connect_strategy: ConnectStrategy,
    connect_udp: Option<Box<ConnectUdpConfig>>,
    base_url: Option<String>,
    network: Option<Box<crate::network::NetworkOptions>>,
    tcp_connector: Option<u64>,
    #[serde(skip)]
    tcp_owner: Option<std::sync::Arc<crate::operations::tcp_connector::Provider>>,
    pool: Option<Box<crate::pool::PoolOptions>>,
    proxy_credentials: Option<ProxyCredentials>,
    proxy_digest_credentials: Option<Box<ProxyDigestCredentials>>,
    #[serde(default)]
    additional_roots_der: Vec<Vec<u8>>,
    #[serde(default)]
    proxy_additional_roots_der: Vec<Vec<u8>>,
    server_spki_pins: Option<Vec<[u8; 32]>>,
    proxy_server_spki_pins: Option<Vec<[u8; 32]>>,
    client_certificate: Option<u64>,
    #[serde(default)]
    client_certificates_for: Vec<CertificateOrigin>,
    cookies: bool,
    #[serde(default)]
    timeouts: Timeouts,
    #[serde(default)]
    redirect_policy: RedirectPolicy,
    #[serde(default)]
    retry_policy: crate::retry::RetryPolicy,
}

impl Config {
    pub(super) fn prepare_environment_proxies(&mut self, snapshot: &[u8]) -> Result<(), Failure> {
        if self.proxy_from_environment {
            self.environment_proxies = Some(Box::new(parse_proxy_environment(snapshot)?));
        }
        Ok(())
    }

    pub(super) fn prepare_tcp_connector(
        &mut self,
        resolve: impl FnOnce(
            u64,
        ) -> Result<
            std::sync::Arc<crate::operations::tcp_connector::Provider>,
            Failure,
        >,
    ) -> Result<(), Failure> {
        if let Some(id) = self.tcp_connector {
            self.tcp_owner = Some(resolve(id)?);
        }
        Ok(())
    }
    pub(super) fn prepare_caller_dns(
        &mut self,
        resolve: impl FnOnce(u64) -> Result<phantom::AddressResolver, Failure>,
    ) -> Result<(), Failure> {
        if let Some(network) = &mut self.network {
            network.prepare_caller_dns(resolve)?;
        }
        Ok(())
    }
}

fn parse_proxy_environment(snapshot: &[u8]) -> Result<EnvironmentProxies, Failure> {
    let values = snapshot.split(|byte| *byte == 0).filter_map(|entry| {
        let separator = entry.iter().position(|byte| *byte == b'=')?;
        let name = std::str::from_utf8(&entry[..separator]).ok()?;
        // The parser rejects control characters only in selected values.
        let value = std::str::from_utf8(&entry[separator + 1..]).unwrap_or("\0");
        Some((name, value))
    });
    EnvironmentProxies::from_values(values).map_err(|error| {
        Failure::new(match error.kind() {
            EnvironmentProxyErrorKind::TooLarge => "input_limit",
            _ => "invalid_environment_proxy",
        })
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CertificateOrigin {
    origin: String,
    certificate: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProxyCredentials {
    username: String,
    password: String,
}

impl ProxyCredentials {
    pub(crate) fn new(username: String, password: String) -> Self {
        Self { username, password }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProxyDigestCredentials {
    username: String,
    password: String,
    #[serde(default)]
    allow_legacy_md5: bool,
}

impl Drop for ProxyDigestCredentials {
    fn drop(&mut self) {
        self.username.zeroize();
        self.password.zeroize();
    }
}

pub(super) enum RouteCredentials {
    Basic(ProxyCredentials),
    Digest(ProxyDigestCredentials),
}

impl RouteCredentials {
    pub(super) fn digest(username: String, password: String, allow_legacy_md5: bool) -> Self {
        Self::Digest(ProxyDigestCredentials {
            username,
            password,
            allow_legacy_md5,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ConnectUdpConfig {
    #[serde(default)]
    template: String,
    transport: Option<String>,
    credentials: Option<ProxyCredentials>,
}

#[derive(Clone, Copy)]
pub(super) enum ConnectUdpTransport {
    Http3,
    Http2,
    Http1,
}

impl ConnectUdpTransport {
    fn parse(value: Option<&str>) -> Result<Self, Failure> {
        match value {
            None | Some("" | "h3") => Ok(Self::Http3),
            Some("h2") => Ok(Self::Http2),
            Some("h1") => Ok(Self::Http1),
            _ => Err(Failure::new("invalid_connect_udp_transport")),
        }
    }

    pub(super) fn from_code(value: u64) -> Result<Option<Self>, Failure> {
        match value {
            0 => Ok(None),
            1 => Ok(Some(Self::Http3)),
            2 => Ok(Some(Self::Http2)),
            3 => Ok(Some(Self::Http1)),
            _ => Err(Failure::new("invalid_connect_udp_transport")),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Header {
    pub(super) name: String,
    pub(super) value: Vec<u8>,
    #[serde(default)]
    pub(super) sensitive: bool,
}

impl Header {
    pub(super) fn into_request(self) -> RequestHeader {
        let field = RequestHeader::new(self.name, self.value);
        if self.sensitive {
            field.sensitive()
        } else {
            field
        }
    }
}

#[derive(Clone)]
pub(super) struct NativeClient {
    pub(super) client: Client,
    protocol: String,
    pub(super) closing: bool,
    pub(super) tcp_owner: Option<std::sync::Arc<crate::operations::tcp_connector::Provider>>,
}

#[derive(Default)]
pub(super) struct RequestSelection {
    pub(super) protocol: Option<&'static str>,
    pub(super) route: Option<Route>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct SessionSharing {
    cookies: bool,
    dns: bool,
    client_hints: bool,
    discovery: bool,
    tickets: bool,
}

impl SessionSharing {
    fn core(self) -> phantom::SessionSharing {
        phantom::SessionSharing::none()
            .cookies(self.cookies)
            .dns(self.dns)
            .client_hints(self.client_hints)
            .discovery(self.discovery)
            .tickets(self.tickets)
    }
}

pub(super) fn protocol_name(protocol: HttpProtocol) -> &'static str {
    match protocol {
        HttpProtocol::Http1 => "h1",
        HttpProtocol::Http2 => "h2",
        HttpProtocol::Http3 => "h3",
        _ => "unknown",
    }
}

#[derive(Clone, Copy)]
pub(super) enum ProxyProtocol {
    Default,
    Http2,
}

impl ProxyProtocol {
    pub(super) fn parse(value: Option<&str>) -> Result<Self, Failure> {
        match value {
            None | Some("") => Ok(Self::Default),
            Some("h2") => Ok(Self::Http2),
            _ => Err(Failure::new("invalid_proxy_protocol")),
        }
    }

    pub(super) const fn from_http2_flag(http2: bool) -> Self {
        if http2 { Self::Http2 } else { Self::Default }
    }
}

#[derive(Clone, Copy, Default, Deserialize)]
pub(super) enum ConnectStrategy {
    #[default]
    #[serde(rename = "")]
    Sequential,
    #[serde(rename = "speculative_tls")]
    SpeculativeTls,
    #[serde(other)]
    Invalid,
}

impl ConnectStrategy {
    pub(super) const fn from_speculative_flag(enabled: bool) -> Self {
        if enabled {
            Self::SpeculativeTls
        } else {
            Self::Sequential
        }
    }
}

#[derive(Default)]
pub(super) struct HttpProxyOptions {
    pub(super) headers: Option<ConnectHeaders>,
    pub(super) strategy: ConnectStrategy,
    pub(super) client_certificate: Option<ProxyCertificateId>,
}

impl HttpProxyOptions {
    fn configured(&self) -> bool {
        self.headers.is_some()
            || self.client_certificate.is_some()
            || !matches!(self.strategy, ConnectStrategy::Sequential)
    }
}

fn route(
    uri: Option<&str>,
    credentials: Option<RouteCredentials>,
    protocol: ProxyProtocol,
    options: HttpProxyOptions,
) -> Result<Route, Failure> {
    let scheme = uri
        .and_then(|uri| uri.split_once("://"))
        .map(|(scheme, _)| scheme);
    if options.client_certificate.is_some() && scheme != Some("https") {
        return Err(Failure::new("invalid_proxy_client_certificate"));
    }
    let speculative = matches!(options.strategy, ConnectStrategy::SpeculativeTls);
    if speculative
        && (!matches!(scheme, Some("http" | "https"))
            || matches!(protocol, ProxyProtocol::Http2)
            || matches!(credentials, Some(RouteCredentials::Digest(_))))
    {
        return Err(Failure::new("invalid_connect_strategy"));
    }
    if options.headers.is_some() && !matches!(scheme, Some("http" | "https")) {
        return Err(Failure::new("invalid_connect_headers"));
    }
    if matches!(protocol, ProxyProtocol::Http2) && scheme != Some("https") {
        return Err(Failure::new("invalid_proxy_protocol"));
    }
    if matches!(credentials, Some(RouteCredentials::Digest(_)))
        && !matches!(scheme, Some("http" | "https"))
    {
        return Err(Failure::new("invalid_proxy_credentials"));
    }
    let Some(uri) = uri else {
        if credentials.is_some() {
            return Err(Failure::new("invalid_proxy_credentials"));
        }
        return Ok(Route::direct());
    };
    match scheme {
        Some("http" | "https") => {
            let mut proxy =
                phantom::HttpProxy::new(uri).map_err(|_| Failure::new("invalid_http_proxy"))?;
            let managed_auth = credentials.is_some();
            proxy = match credentials {
                None => proxy,
                Some(RouteCredentials::Basic(credentials)) => proxy
                    .with_basic_auth(credentials.username, credentials.password)
                    .map_err(|_| Failure::new("invalid_proxy_credentials"))?,
                Some(RouteCredentials::Digest(credentials)) => {
                    let mut digest =
                        HttpDigestCredentials::new(&credentials.username, &credentials.password)
                            .map_err(|_| Failure::new("invalid_proxy_credentials"))?;
                    if credentials.allow_legacy_md5 {
                        digest = digest.with_policy(DigestPolicy::AllowLegacyMd5);
                    }
                    proxy.with_digest_credentials(digest)
                }
            };
            if matches!(protocol, ProxyProtocol::Http2) {
                proxy = proxy
                    .with_http2_transport()
                    .map_err(|_| Failure::new("invalid_proxy_protocol"))?;
            }
            if let Some(headers) = options.headers {
                proxy = proxy.connect_headers(headers.into_headers(managed_auth)?);
            }
            if speculative {
                proxy = proxy.with_speculative_tls(true);
            }
            if let Some(certificate) = options.client_certificate {
                proxy = proxy
                    .with_client_certificate(certificate.resolve()?)
                    .map_err(|_| Failure::new("invalid_proxy_client_certificate"))?;
            }
            Ok(Route::http_proxy(proxy))
        }
        Some("socks4" | "socks4a") => {
            if credentials.is_some() {
                return Err(Failure::new("invalid_proxy_credentials"));
            }
            phantom::Socks4Proxy::new(uri)
                .map(Route::socks4)
                .map_err(|_| Failure::new("invalid_socks4_proxy"))
        }
        Some("socks5" | "socks5h") => {
            let mut proxy =
                phantom::Socks5Proxy::new(uri).map_err(|_| Failure::new("invalid_socks5_proxy"))?;
            if let Some(RouteCredentials::Basic(credentials)) = credentials {
                proxy = proxy
                    .with_username_password(credentials.username, credentials.password)
                    .map_err(|_| Failure::new("invalid_proxy_credentials"))?;
            }
            Ok(Route::socks5(proxy))
        }
        _ => Err(Failure::new("invalid_proxy_scheme")),
    }
}

fn connect_udp_route(
    template: &str,
    transport: ConnectUdpTransport,
    credentials: Option<ProxyCredentials>,
) -> Result<Route, Failure> {
    let proxy =
        ConnectUdpProxy::new(template).map_err(|_| Failure::new("invalid_connect_udp_proxy"))?;
    let mut proxy = match transport {
        ConnectUdpTransport::Http3 => proxy,
        ConnectUdpTransport::Http2 => proxy.with_http2_transport(),
        ConnectUdpTransport::Http1 => proxy.with_http1_transport(),
    };
    if let Some(credentials) = credentials {
        proxy = proxy
            .with_basic_auth(credentials.username, credentials.password)
            .map_err(|_| Failure::new("invalid_proxy_credentials"))?;
    }
    Ok(Route::connect_udp(proxy))
}

pub(super) fn selected_route(
    uri: Option<&str>,
    protocol: ProxyProtocol,
    credentials: Option<RouteCredentials>,
    connect_udp: Option<ConnectUdpTransport>,
    options: HttpProxyOptions,
) -> Result<Route, Failure> {
    if let Some(transport) = connect_udp {
        if options.configured() {
            return Err(Failure::new("conflicting_proxy_route"));
        }
        let credentials = match credentials {
            None => None,
            Some(RouteCredentials::Basic(credentials)) => Some(credentials),
            Some(RouteCredentials::Digest(_)) => {
                return Err(Failure::new("conflicting_proxy_route"));
            }
        };
        return connect_udp_route(uri.unwrap_or_default(), transport, credentials);
    }
    route(uri, credentials, protocol, options)
}

pub(super) fn configured_route(
    proxy: Option<&str>,
    protocol: Option<&str>,
    credentials: Option<ProxyCredentials>,
    digest: Option<ProxyDigestCredentials>,
    connect_udp: Option<ConnectUdpConfig>,
    options: HttpProxyOptions,
) -> Result<Route, Failure> {
    if let Some(config) = connect_udp {
        if proxy.is_some()
            || protocol.is_some()
            || credentials.is_some()
            || digest.is_some()
            || options.configured()
        {
            return Err(Failure::new("conflicting_proxy_route"));
        }
        return connect_udp_route(
            &config.template,
            ConnectUdpTransport::parse(config.transport.as_deref())?,
            config.credentials,
        );
    }
    if matches!(options.strategy, ConnectStrategy::Invalid) {
        return Err(Failure::new("invalid_connect_strategy"));
    }
    let credentials = match (credentials, digest) {
        (Some(_), Some(_)) => return Err(Failure::new("invalid_proxy_credentials")),
        (Some(basic), None) => Some(RouteCredentials::Basic(basic)),
        (None, Some(digest)) => Some(RouteCredentials::Digest(digest)),
        (None, None) => None,
    };
    route(proxy, credentials, ProxyProtocol::parse(protocol)?, options)
}

impl NativeClient {
    pub(super) fn restored(&self, client: Client) -> Self {
        Self {
            client,
            protocol: self.protocol.clone(),
            closing: false,
            tcp_owner: self.tcp_owner.clone(),
        }
    }

    pub(super) fn fork(&self, sharing: SessionSharing) -> Self {
        Self {
            client: self.client.fork(sharing.core()),
            protocol: self.protocol.clone(),
            closing: false,
            tcp_owner: self.tcp_owner.clone(),
        }
    }

    pub(super) fn fork_with_connector(
        &self,
        sharing: SessionSharing,
        owner: std::sync::Arc<crate::operations::tcp_connector::Provider>,
    ) -> Result<Self, Failure> {
        Ok(Self {
            client: self
                .client
                .fork_with_tcp_connector(sharing.core(), owner.connector())
                .map_err(Failure::from)?,
            protocol: self.protocol.clone(),
            closing: false,
            tcp_owner: Some(owner),
        })
    }

    pub(super) fn new(config: Config) -> Result<Self, Failure> {
        if config.tcp_owner.is_some()
            && config
                .network
                .as_ref()
                .is_some_and(|network| network.has_unix_socket())
        {
            return Err(Failure::new("invalid_network_options"));
        }
        if config.client_certificates_for.len() > 256 {
            return Err(Failure::new("input_limit"));
        }
        if !matches!(config.protocol.as_str(), "h1" | "h2" | "h3" | "negotiated") {
            return Err(Failure::new("invalid_protocol"));
        }
        let owner = match (config.profile.is_empty(), config.profile_settings) {
            (true, Some(id)) => Some(crate::profile::get(id)?),
            (false, None) => None,
            _ => return Err(Failure::new("invalid_profile_selection")),
        };
        let profile = match owner.as_deref() {
            Some(owner) => owner.selected(config.context.as_deref())?,
            None => crate::profile::named(&config.profile, config.context.as_deref())?,
        };
        let mut builder = match config.network {
            Some(network) => (*network).apply(profile)?,
            None => Client::builder(profile),
        };
        let explicit_route = config.proxy.is_some() || config.connect_udp.is_some();
        let route = configured_route(
            config.proxy.as_deref(),
            config.proxy_protocol.as_deref(),
            config.proxy_credentials,
            config.proxy_digest_credentials.map(|digest| *digest),
            config.connect_udp.map(|proxy| *proxy),
            HttpProxyOptions {
                headers: config.connect_headers.map(|headers| *headers),
                strategy: config.connect_strategy,
                client_certificate: config
                    .proxy_client_certificate
                    .map(|certificate| *certificate),
            },
        )?;
        if explicit_route || config.environment_proxies.is_none() {
            builder = builder.route(route);
        }
        if let Some(proxies) = config.environment_proxies {
            builder = builder.environment_proxies(*proxies);
        }
        if let Some(owner) = &config.tcp_owner {
            builder = builder.tcp_connector(owner.connector());
        }
        if let Some(pool) = config.pool {
            builder = (*pool).apply(builder)?;
        }
        if let Some(base_url) = config.base_url {
            builder = builder.base_url(&base_url).map_err(Failure::from)?;
        }
        for root in config.additional_roots_der {
            builder = builder.add_root_certificate_der(root);
        }
        for root in config.proxy_additional_roots_der {
            builder = builder.add_proxy_root_certificate_der(root);
        }
        if let Some(digests) = config.server_spki_pins {
            let pins = ServerSpkiPins::new(digests)
                .map_err(|_| Failure::new("invalid_server_spki_pins"))?;
            builder = builder.server_spki_pins(pins);
        }
        if let Some(digests) = config.proxy_server_spki_pins {
            let pins = ServerSpkiPins::new(digests)
                .map_err(|_| Failure::new("invalid_proxy_server_spki_pins"))?;
            builder = builder.proxy_server_spki_pins(pins);
        }
        if config.cookies {
            builder = builder.cookies();
        }
        if let Some(id) = config.client_certificate {
            builder = builder.client_certificate(crate::client_certificate::get(id)?);
        }
        for mapping in config.client_certificates_for {
            builder = builder.client_certificate_for(
                &mapping.origin,
                crate::client_certificate::get(mapping.certificate)?,
            );
        }
        builder = builder
            .request_timeouts(config.timeouts.defaults())
            .retry_policy(config.retry_policy.core()?)
            .redirect_policy(config.redirect_policy.core()?);
        let client = builder.build().map_err(Failure::from)?;
        Ok(Self {
            client,
            protocol: config.protocol,
            closing: false,
            tcp_owner: config.tcp_owner,
        })
    }

    pub(super) fn request(
        &self,
        method: &str,
        url: &str,
        headers: Vec<Header>,
        budget: Option<HttpAttemptBudget>,
        policy: RequestPolicy,
        selection: RequestSelection,
    ) -> Result<RequestBuilder, Failure> {
        if self.closing {
            return Err(Failure::new("client_closed"));
        }
        let method =
            Method::from_bytes(method.as_bytes()).map_err(|_| Failure::new("invalid_method"))?;
        let protocol = match selection.protocol {
            Some(protocol) => protocol,
            None => self.protocol.as_str(),
        };
        let request = match protocol {
            "h1" => self
                .client
                .request_with_protocol(HttpProtocol::Http1, method, url),
            "h2" => self
                .client
                .request_with_protocol(HttpProtocol::Http2, method, url),
            "h3" => self
                .client
                .request_with_protocol(HttpProtocol::Http3, method, url),
            "negotiated" => self.client.request(method, url),
            _ => return Err(Failure::new("invalid_protocol")),
        };
        let mut request = request
            .map_err(Failure::from)?
            .headers(headers.into_iter().map(Header::into_request).collect());
        if let Some(budget) = budget {
            request = request.attempt_budget(budget);
        }
        if let Some(route) = selection.route {
            request = request.route(route);
        }
        policy.apply(request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn environment_proxy_validates_only_selected_snapshot_values() {
        let ignored = b"REQUEST_METHOD=\0HTTP_PROXY=\xff\0";
        assert!(parse_proxy_environment(ignored).is_ok());
        let selected = b"https_proxy=\xff\0HTTPS_PROXY=http://127.0.0.1:8080\0";
        assert_eq!(
            parse_proxy_environment(selected)
                .err()
                .map(|error| error.kind),
            Some("invalid_environment_proxy")
        );
    }

    const CONNECT_UDP_TEMPLATE: &str =
        "https://proxy.example:8443/.well-known/masque/udp/{target_host}/{target_port}/";

    #[test]
    fn cold_client_rejects_an_incompatible_or_unknown_connect_strategy()
    -> Result<(), serde_json::Error> {
        use serde_json::json;

        for (extra, kind) in [
            (json!({}), "invalid_connect_strategy"),
            (json!({"proxy": ""}), "invalid_connect_strategy"),
            (
                json!({"proxy": "socks5://proxy.example"}),
                "invalid_connect_strategy",
            ),
            (
                json!({"proxy": "https://proxy.example", "proxy_protocol": "h2"}),
                "invalid_connect_strategy",
            ),
            (
                json!({"proxy": "http://proxy.example", "proxy_digest_credentials": {
                    "username": "user", "password": "pass"
                }}),
                "invalid_connect_strategy",
            ),
            (
                json!({"connect_udp": {"template": CONNECT_UDP_TEMPLATE}}),
                "conflicting_proxy_route",
            ),
            (
                json!({"connect_udp": {"template": CONNECT_UDP_TEMPLATE}, "connect_strategy": "unknown"}),
                "conflicting_proxy_route",
            ),
            (
                json!({"proxy": "http://proxy.example", "connect_strategy": "sequential"}),
                "invalid_connect_strategy",
            ),
        ] {
            let mut config = json!({
                "profile": "chrome/154.0.8037.97/windows-11-26200/r1",
                "protocol": "h1", "cookies": false, "connect_strategy": "speculative_tls",
            });
            for (key, value) in extra.as_object().into_iter().flatten() {
                config[key] = value.clone();
            }
            let error = NativeClient::new(serde_json::from_value(config)?).err();
            assert_eq!(error.map(|error| error.kind), Some(kind));
        }
        Ok(())
    }

    #[test]
    fn cold_digest_credentials_require_an_explicit_ordinary_proxy() -> Result<(), serde_json::Error>
    {
        use serde_json::json;

        for (proxy, extra, kind) in [
            (None, json!({}), "invalid_proxy_credentials"),
            (Some(""), json!({}), "invalid_proxy_credentials"),
            (
                Some("socks5://proxy.example"),
                json!({}),
                "invalid_proxy_credentials",
            ),
            (Some("https://"), json!({}), "invalid_http_proxy"),
            (
                Some("https://proxy.example"),
                json!({"proxy_credentials": {"username": "user", "password": "pass"}}),
                "invalid_proxy_credentials",
            ),
            (
                None,
                json!({"connect_udp": {"template": CONNECT_UDP_TEMPLATE}}),
                "conflicting_proxy_route",
            ),
        ] {
            let mut command = extra;
            command["profile"] = json!("chrome/154.0.8037.97/windows-11-26200/r1");
            command["protocol"] = json!("h1");
            command["cookies"] = json!(false);
            command["proxy"] = json!(proxy);
            command["proxy_digest_credentials"] = json!({"username": "user", "password": "pass"});
            let config = serde_json::from_value(command)?;
            assert_eq!(
                NativeClient::new(config).err().map(|error| error.kind),
                Some(kind)
            );
        }
        Ok(())
    }

    #[test]
    fn digest_policy_defaults_to_sha2_and_is_part_of_the_route_identity()
    -> Result<(), Box<dyn std::error::Error>> {
        let proxy = "https://proxy.example:8443";
        let digest_route = |digest| -> Result<Route, Box<dyn std::error::Error>> {
            configured_route(
                Some(proxy),
                Some("h2"),
                None,
                Some(digest),
                None,
                HttpProxyOptions::default(),
            )
            .map_err(|error| error.kind.into())
        };
        let default = digest_route(serde_json::from_str(
            r#"{"username":"user","password":"pass"}"#,
        )?)?;
        let sha2 = HttpDigestCredentials::new("user", "pass")?;
        assert_eq!(sha2.policy(), DigestPolicy::Sha2Only);
        let expected_proxy = phantom::HttpProxy::new(proxy)?.with_http2_transport()?;
        assert_eq!(
            default,
            Route::http_proxy(expected_proxy.with_digest_credentials(sha2))
        );
        let legacy = digest_route(serde_json::from_str(
            r#"{"username":"user","password":"pass","allow_legacy_md5":true}"#,
        )?)?;
        assert_ne!(legacy, default);
        let invalid: ProxyDigestCredentials =
            serde_json::from_str(r#"{"username":"bad:user","password":"pass"}"#)?;
        assert_eq!(
            configured_route(
                Some(proxy),
                Some("h2"),
                None,
                Some(invalid),
                None,
                HttpProxyOptions::default(),
            )
            .err()
            .map(|error| error.kind),
            Some("invalid_proxy_credentials"),
        );
        Ok(())
    }

    #[test]
    fn cold_connect_udp_rejects_conflicting_routes_and_invalid_options()
    -> Result<(), serde_json::Error> {
        use serde_json::json;

        for (connect_udp, ordinary, expected) in [
            (json!({}), json!({}), "invalid_connect_udp_proxy"),
            (
                json!({"template": "https://proxy.example/no-variables"}),
                json!({}),
                "invalid_connect_udp_proxy",
            ),
            (
                json!({"template": CONNECT_UDP_TEMPLATE, "transport": "h4"}),
                json!({}),
                "invalid_connect_udp_transport",
            ),
            (
                json!({"template": CONNECT_UDP_TEMPLATE, "credentials": {"username": "bad:user", "password": "secret"}}),
                json!({}),
                "invalid_proxy_credentials",
            ),
            (
                json!({"template": CONNECT_UDP_TEMPLATE}),
                json!({"proxy": "https://ordinary.example"}),
                "conflicting_proxy_route",
            ),
            (
                json!({"template": CONNECT_UDP_TEMPLATE}),
                json!({"proxy_protocol": "h2"}),
                "conflicting_proxy_route",
            ),
            (
                json!({"template": CONNECT_UDP_TEMPLATE}),
                json!({"proxy_credentials": {"username": "user", "password": "secret"}}),
                "conflicting_proxy_route",
            ),
        ] {
            let mut command = ordinary;
            command["profile"] = json!("chrome/154.0.8037.97/windows-11-26200/r1");
            command["protocol"] = json!("h3");
            command["cookies"] = json!(false);
            command["connect_udp"] = connect_udp;
            let config = serde_json::from_value(command)?;
            assert_eq!(
                NativeClient::new(config).err().map(|error| error.kind),
                Some(expected)
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn cloned_native_client_keeps_the_configured_connect_udp_route()
    -> Result<(), Box<dyn std::error::Error>> {
        let client = |transport: &str| -> Result<NativeClient, Box<dyn std::error::Error>> {
            let config = serde_json::from_value(serde_json::json!({
                "profile": "chrome/154.0.8037.97/windows-11-26200/r1",
                "protocol": "h3",
                "cookies": false,
                "connect_udp": {"template": CONNECT_UDP_TEMPLATE, "transport": transport},
            }))?;
            NativeClient::new(config).map_err(|error| error.kind.into())
        };
        let source = client("h3")?;
        let clone = source.clone();
        let key = [11; 32];
        let snapshot = source.client.export_session(&key)?;
        let _ = clone.client.restore_session(&snapshot, &key, &[])?;
        let wrong_transport = client("h2")?;
        assert_eq!(
            wrong_transport
                .client
                .restore_session(&snapshot, &key, &[])
                .err()
                .map(|error| error.kind()),
            Some(phantom::SessionSnapshotErrorKind::Incompatible),
        );
        Ok(())
    }

    #[test]
    fn proxy_protocol_selects_a_distinct_https_route_and_preserves_errors() -> Result<(), Failure> {
        let uri = Some("https://proxy.example:8443");
        let credentials = || {
            Some(RouteCredentials::Basic(ProxyCredentials::new(
                "user".into(),
                "pass".into(),
            )))
        };
        let default = route(
            uri,
            credentials(),
            ProxyProtocol::parse(None)?,
            HttpProxyOptions::default(),
        )?;
        assert_eq!(
            default,
            route(
                uri,
                credentials(),
                ProxyProtocol::parse(Some(""))?,
                HttpProxyOptions::default(),
            )?
        );
        let h2 = ProxyProtocol::parse(Some("h2"))?;
        let selected = route(uri, credentials(), h2, HttpProxyOptions::default())?;
        assert_ne!(selected, default);
        assert!(format!("{selected:?}").contains("proxy_protocol: \"h2\""));
        assert_eq!(
            ProxyProtocol::parse(Some("h1"))
                .err()
                .map(|error| error.kind),
            Some("invalid_proxy_protocol")
        );
        for (uri, kind) in [
            (None, "invalid_proxy_protocol"),
            (Some(""), "invalid_proxy_protocol"),
            (Some("http://proxy.example"), "invalid_proxy_protocol"),
            (
                Some("socks5://proxy.example:1080"),
                "invalid_proxy_protocol",
            ),
            (Some("https://"), "invalid_http_proxy"),
            (Some("https://proxy.example/path"), "invalid_http_proxy"),
        ] {
            assert_eq!(
                route(uri, None, h2, HttpProxyOptions::default())
                    .err()
                    .map(|error| error.kind),
                Some(kind)
            );
        }
        assert_eq!(
            route(
                uri,
                Some(RouteCredentials::Basic(ProxyCredentials::new(
                    "bad:user".into(),
                    "secret".into()
                ))),
                h2,
                HttpProxyOptions::default(),
            )
            .err()
            .map(|error| error.kind),
            Some("invalid_proxy_credentials")
        );
        Ok(())
    }

    #[test]
    fn cold_client_rejects_invalid_proxy_protocol() -> Result<(), serde_json::Error> {
        for (proxy, protocol) in [(None, "h2"), (Some("https://proxy.example"), "unknown")] {
            let config = serde_json::from_value(serde_json::json!({
                "profile": "chrome/154.0.8037.97/windows-11-26200/r1",
                "protocol": "h1",
                "cookies": false,
                "proxy": proxy,
                "proxy_protocol": protocol,
            }))?;
            assert_eq!(
                NativeClient::new(config).err().map(|error| error.kind),
                Some("invalid_proxy_protocol")
            );
        }
        Ok(())
    }

    #[test]
    fn native_pin_policies_reject_empty_and_oversized_supplied_sets()
    -> Result<(), serde_json::Error> {
        for (field, kind) in [
            ("server_spki_pins", "invalid_server_spki_pins"),
            ("proxy_server_spki_pins", "invalid_proxy_server_spki_pins"),
        ] {
            for count in [0, 33] {
                let mut value = serde_json::json!({
                    "profile": "chrome/154.0.8037.97/windows-11-26200/r1",
                    "protocol": "h1",
                    "cookies": false,
                });
                value[field] = serde_json::json!(vec![[0_u8; 32]; count]);
                let config: Config = serde_json::from_value(value)?;
                assert_eq!(
                    NativeClient::new(config).err().map(|error| error.kind),
                    Some(kind)
                );
            }
            for length in [31, 33] {
                let mut value = serde_json::json!({
                    "profile": "chrome/154.0.8037.97/windows-11-26200/r1",
                    "protocol": "h1",
                    "cookies": false,
                });
                value[field] = serde_json::json!([vec![0_u8; length]]);
                assert!(serde_json::from_value::<Config>(value).is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn sharing_flags_match_core_and_reject_unknown_fields() -> Result<(), serde_json::Error> {
        assert_eq!(
            serde_json::from_str::<SessionSharing>("{}")?.core(),
            phantom::SessionSharing::none()
        );
        let sharing = serde_json::from_str::<SessionSharing>(
            r#"{"cookies":true,"dns":true,"client_hints":true,"discovery":true,"tickets":true}"#,
        )?;
        assert_eq!(
            sharing.core(),
            phantom::SessionSharing::none()
                .cookies(true)
                .dns(true)
                .client_hints(true)
                .discovery(true)
                .tickets(true)
        );
        assert!(serde_json::from_str::<SessionSharing>(r#"{"extra":false}"#).is_err());
        Ok(())
    }
}
