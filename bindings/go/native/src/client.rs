use crate::error::Failure;
use crate::policy::{RedirectPolicy, RequestPolicy};
use crate::timeouts::Timeouts;
use phantom::{
    Client, HttpAttemptBudget, HttpProtocol, Method, RequestBuilder, RequestHeader, Route,
    ServerSpkiPins,
};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Config {
    #[serde(default)]
    profile: String,
    profile_settings: Option<u64>,
    protocol: String,
    context: Option<String>,
    proxy: Option<String>,
    base_url: Option<String>,
    network: Option<Box<crate::network::NetworkOptions>>,
    tcp_connector: Option<u64>,
    #[serde(skip)]
    tcp_owner: Option<std::sync::Arc<crate::operations::tcp_connector::Provider>>,
    pool: Option<Box<crate::pool::PoolOptions>>,
    proxy_credentials: Option<ProxyCredentials>,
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

pub(super) fn route(
    uri: Option<&str>,
    credentials: Option<ProxyCredentials>,
) -> Result<Route, Failure> {
    let Some(uri) = uri else {
        if credentials.is_some() {
            return Err(Failure::new("invalid_proxy_credentials"));
        }
        return Ok(Route::direct());
    };
    match uri.split_once("://").map(|(scheme, _)| scheme) {
        Some("http" | "https") => {
            let mut proxy =
                phantom::HttpProxy::new(uri).map_err(|_| Failure::new("invalid_http_proxy"))?;
            if let Some(credentials) = credentials {
                proxy = proxy
                    .with_basic_auth(credentials.username, credentials.password)
                    .map_err(|_| Failure::new("invalid_proxy_credentials"))?;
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
            if let Some(credentials) = credentials {
                proxy = proxy
                    .with_username_password(credentials.username, credentials.password)
                    .map_err(|_| Failure::new("invalid_proxy_credentials"))?;
            }
            Ok(Route::socks5(proxy))
        }
        _ => Err(Failure::new("invalid_proxy_scheme")),
    }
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
        }
        .route(route(config.proxy.as_deref(), config.proxy_credentials)?);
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
    ) -> Result<RequestBuilder, Failure> {
        if self.closing {
            return Err(Failure::new("client_closed"));
        }
        let method =
            Method::from_bytes(method.as_bytes()).map_err(|_| Failure::new("invalid_method"))?;
        let request = match self.protocol.as_str() {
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
        policy.apply(request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
