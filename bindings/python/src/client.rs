use std::{sync::Arc, time::Duration};

use phantom::{Client, HttpAttemptBudget, HttpProtocol, SessionSharing};
use pyo3::{
    prelude::*,
    types::{PyBytes, PyList, PyString},
};

use crate::{
    client_certificate::{self, NativeClientCertificate},
    configuration, cookie_limits,
    environment_proxy::NativeEnvironmentProxies,
    error,
    header_hook::NativeHeaderHooks,
    http1_write,
    lifecycle::Lifecycle,
    network, pool, profile,
    proxy_route::NativeRoute,
    runtime, session,
    tcp_connector::{Connector, NativeTcpConnector},
    transport_diagnostics::{self, NativeTlsKeyLog},
};

mod request;

pub(super) fn protocol_name(protocol: HttpProtocol) -> &'static str {
    match protocol {
        HttpProtocol::Http1 => "h1",
        HttpProtocol::Http2 => "h2",
        HttpProtocol::Http3 => "h3",
        _ => "unknown",
    }
}

#[pyclass]
pub(super) struct AttemptBudget {
    inner: HttpAttemptBudget,
}

#[pymethods]
impl AttemptBudget {
    #[new]
    fn new(maximum: usize) -> Self {
        Self {
            inner: HttpAttemptBudget::new(maximum),
        }
    }
    #[getter]
    fn remaining(&self) -> usize {
        self.inner.remaining()
    }
    fn try_admit(&self) -> PyResult<()> {
        self.inner
            .try_admit()
            .map_err(|_| error::input("attempt_budget_exhausted"))
    }
}

#[pyclass]
pub(super) struct NativeCookies {
    client: Client,
}

#[pymethods]
impl NativeCookies {
    fn set(&self, url: &str, set_cookie: &str) -> PyResult<()> {
        self.client
            .cookie_jar()
            .ok_or_else(|| error::input("cookies_disabled"))?
            .set_cookie(url, set_cookie)
            .map_err(|_| error::input("invalid_cookie"))
    }
    fn for_url(&self, url: &str) -> PyResult<Option<String>> {
        self.client
            .cookie_jar()
            .ok_or_else(|| error::input("cookies_disabled"))?
            .request_value(url)
            .map_err(|_| error::input("invalid_cookie_url"))
    }
    fn clear(&self) -> PyResult<()> {
        self.client
            .cookie_jar()
            .ok_or_else(|| error::input("cookies_disabled"))?
            .clear();
        Ok(())
    }
    fn __len__(&self) -> usize {
        self.client.cookie_jar().map_or(0, phantom::CookieJar::len)
    }
}

#[pyclass]
pub(super) struct NativeClient {
    client: Client,
    protocol: String,
    lifecycle: Arc<Lifecycle>,
    tcp_connector: Option<Arc<Connector>>,
}

#[pymethods]
impl NativeClient {
    #[new]
    #[pyo3(signature = (profile, protocol, context=None, proxy=None, cookies=true, timeout_ms=None, base_url=None, roots=Vec::new(), proxy_roots=Vec::new(), proxy_username=None, proxy_password=None, timeouts=None, redirect_maximum_hops=None, retry_policy=None, server_spki_pins=None, proxy_server_spki_pins=None, client_certificate=None, client_certificates_for=None, network=None, pool=None, redirect_credential_headers=None, *, route=None, environment_proxies=None, cookie_limits=None, http1_write_strategy=None, transport_diagnostics=None, tcp_connector=None))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        profile: &Bound<'_, PyAny>,
        protocol: &str,
        context: Option<&str>,
        proxy: Option<&str>,
        cookies: bool,
        timeout_ms: Option<u64>,
        base_url: Option<&str>,
        roots: Vec<Vec<u8>>,
        proxy_roots: Vec<Vec<u8>>,
        proxy_username: Option<&str>,
        proxy_password: Option<&str>,
        timeouts: Option<configuration::TimeoutFields>,
        redirect_maximum_hops: Option<usize>,
        retry_policy: Option<configuration::RetrySettings>,
        server_spki_pins: Option<&Bound<'_, PyAny>>,
        proxy_server_spki_pins: Option<&Bound<'_, PyAny>>,
        client_certificate: Option<PyRef<'_, NativeClientCertificate>>,
        client_certificates_for: Option<&Bound<'_, PyAny>>,
        network: Option<&Bound<'_, PyAny>>,
        pool: Option<&Bound<'_, PyAny>>,
        redirect_credential_headers: Option<&Bound<'_, PyAny>>,
        route: Option<&NativeRoute>,
        environment_proxies: Option<&NativeEnvironmentProxies>,
        cookie_limits: Option<&Bound<'_, PyAny>>,
        http1_write_strategy: Option<&Bound<'_, PyAny>>,
        transport_diagnostics: Option<&Bound<'_, PyAny>>,
        tcp_connector: Option<&NativeTcpConnector>,
    ) -> PyResult<Self> {
        let mut network = network::parse(network)?;
        let pool = pool::parse(pool)?;
        let http1_write_strategy = http1_write_strategy.map(http1_write::parse).transpose()?;
        let transport_diagnostics = transport_diagnostics::parse(transport_diagnostics)?;
        let cookie_limits = cookie_limits::parse(cookie_limits)?;
        if !cookies && cookie_limits.is_some() {
            return Err(error::input("cookie_limits_require_cookies"));
        }
        let client_certificates_for = client_certificate::origins(client_certificates_for)?;
        let server_spki_pins =
            configuration::server_pins(server_spki_pins, "invalid_server_spki_pins")?;
        let proxy_server_spki_pins =
            configuration::server_pins(proxy_server_spki_pins, "invalid_proxy_server_spki_pins")?;
        runtime::initialize()?;
        if !matches!(protocol, "h1" | "h2" | "h3" | "negotiated") {
            return Err(error::input("invalid_protocol"));
        }
        if tcp_connector.is_some() && protocol == "h3" {
            return Err(error::input("tcp_connector_requires_tcp"));
        }
        let tcp_connector = tcp_connector.map(NativeTcpConnector::owner);
        let profile = profile::select(profile, context)?;
        let resolver = network.prepare_dns(&profile)?;
        // The Python API decodes only what a request asks for.
        let mut builder = Client::builder(profile)
            .content_decoding(phantom::ContentDecoding::none())
            // Redirects are followed only when the arguments ask.
            .redirect_policy(phantom::RedirectPolicy::none())
            .request_timeouts(configuration::client_timeouts(timeout_ms, timeouts)?);
        if let Some(strategy) = http1_write_strategy {
            builder = builder.http1_write_strategy(strategy);
        }
        let has_proxy_fields =
            proxy.is_some() || proxy_username.is_some() || proxy_password.is_some();
        if let Some(route) = route {
            if has_proxy_fields {
                return Err(error::input("proxy_and_route"));
            }
            builder = builder.route(route.inner.clone());
        } else if environment_proxies.is_none() || has_proxy_fields {
            builder = builder.route(configuration::route(proxy, proxy_username, proxy_password)?);
        }
        if let Some(proxies) = environment_proxies {
            builder = builder.environment_proxies(proxies.inner.clone());
        }
        if let Some(resolver) = resolver {
            builder = builder.dns_resolver(resolver);
        }
        if let Some(policy) = configuration::redirect_policy(
            redirect_maximum_hops,
            redirect_credential_headers,
            None,
        )? {
            builder = builder.redirect_policy(policy);
        }
        if let Some(policy) = retry_policy {
            builder = builder.retry_policy(configuration::retry_policy(policy)?);
        }
        if let Some(base_url) = base_url {
            builder = builder
                .base_url(base_url)
                .map_err(|_| error::input("invalid_base_url"))?;
        }
        if let Some(pins) = server_spki_pins {
            builder = builder.server_spki_pins(pins);
        }
        if let Some(pins) = proxy_server_spki_pins {
            builder = builder.proxy_server_spki_pins(pins);
        }
        if let Some(certificate) = client_certificate {
            builder = builder.client_certificate(certificate.inner.clone());
        }
        for (origin, certificate) in client_certificates_for {
            builder = builder.client_certificate_for(&origin, certificate);
        }
        for root in roots {
            builder = builder.add_root_certificate_der(root);
        }
        for root in proxy_roots {
            builder = builder.add_proxy_root_certificate_der(root);
        }
        if let Some(limits) = cookie_limits {
            builder = builder.cookie_jar(phantom::CookieJar::with_limits(limits));
        } else if cookies {
            builder = builder.cookies();
        }
        if let Some(connector) = &tcp_connector {
            builder = builder.tcp_connector(connector.connector());
        }
        let builder = pool.apply(network.apply(builder)?);
        let client = transport_diagnostics
            .apply(builder)
            .build()
            .map_err(client_certificate::build_error)?;
        Ok(Self {
            client,
            protocol: protocol.to_owned(),
            lifecycle: Arc::default(),
            tcp_connector,
        })
    }

    #[getter]
    fn cookies(&self) -> NativeCookies {
        NativeCookies {
            client: self.client.clone(),
        }
    }

    #[getter]
    fn key_log(&self) -> Option<NativeTlsKeyLog> {
        NativeTlsKeyLog::from_client(&self.client)
    }

    #[getter]
    fn is_closed(&self) -> bool {
        self.lifecycle.is_closed() || self.client.is_closed()
    }

    #[pyo3(signature = (cookies, dns, client_hints, discovery, tickets, *, tcp_connector=None))]
    fn fork(
        &self,
        cookies: bool,
        dns: bool,
        client_hints: bool,
        discovery: bool,
        tickets: bool,
        tcp_connector: Option<&NativeTcpConnector>,
    ) -> PyResult<Self> {
        let sharing = SessionSharing::none()
            .cookies(cookies)
            .dns(dns)
            .client_hints(client_hints)
            .discovery(discovery)
            .tickets(tickets);
        let tcp_connector = tcp_connector.map(NativeTcpConnector::owner).or_else(|| {
            self.tcp_connector
                .as_ref()
                .map(|connector| connector.fork())
        });
        let client = match &tcp_connector {
            Some(connector) => self
                .client
                .fork_with_tcp_connector(sharing, connector.connector())
                .map_err(client_certificate::build_error)?,
            None => self.client.fork(sharing),
        };
        Ok(Self {
            client,
            protocol: self.protocol.clone(),
            lifecycle: Arc::default(),
            tcp_connector,
        })
    }

    fn export_session(&self, py: Python<'_>, key: &Bound<'_, PyBytes>) -> PyResult<Vec<u8>> {
        session::export(py, &self.client, key)
    }

    fn export_cookies(&self, py: Python<'_>) -> PyResult<Option<Vec<session::cookies::Fields>>> {
        session::cookies::export(py, &self.client)
    }

    fn import_cookies(&self, py: Python<'_>, entries: &Bound<'_, PyList>) -> PyResult<()> {
        session::cookies::import(py, &self.client, entries)
    }

    fn export_alt_svc(&self, py: Python<'_>) -> PyResult<Option<Vec<session::alt_svc::Fields>>> {
        session::alt_svc::export(py, &self.client)
    }

    fn import_alt_svc(&self, py: Python<'_>, entries: &Bound<'_, PyList>) -> PyResult<()> {
        session::alt_svc::import(py, &self.client, entries)
    }

    fn export_session_tickets(
        &self,
        py: Python<'_>,
        key: &Bound<'_, PyBytes>,
    ) -> PyResult<Vec<u8>> {
        session::tickets::export(py, &self.client, key)
    }

    fn import_session_tickets(
        &self,
        py: Python<'_>,
        snapshot: &Bound<'_, PyBytes>,
        key: &Bound<'_, PyBytes>,
        receiving_routes: &Bound<'_, PyList>,
    ) -> PyResult<()> {
        session::tickets::import(py, &self.client, snapshot, key, receiving_routes)
    }

    fn restore_session(
        &self,
        py: Python<'_>,
        snapshot: &Bound<'_, PyBytes>,
        key: &Bound<'_, PyBytes>,
        receiving_routes: session::Routes,
    ) -> PyResult<Self> {
        Ok(Self {
            client: session::restore(py, &self.client, snapshot, key, receiving_routes)?,
            protocol: self.protocol.clone(),
            lifecycle: Arc::default(),
            tcp_connector: None,
        })
    }

    fn request<'py>(
        &self,
        py: Python<'py>,
        input: request::Input<'py>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.bind_tcp_connector(py)?;
        crate::runtime::future_into_py(py, input.prepare(self)?.send())
    }

    #[pyo3(signature = (method, url, maximum))]
    fn request_buffered<'py>(
        &self,
        py: Python<'py>,
        method: Option<Bound<'py, PyString>>,
        url: Bound<'py, PyString>,
        maximum: usize,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.bind_tcp_connector(py)?;
        let dispatch = request::prepare_buffered(self, method, url, maximum)?;
        runtime::future_into_py(py, dispatch)
    }

    #[pyo3(signature = (method, url, maximum))]
    fn request_buffered_sync<'py>(
        &self,
        py: Python<'py>,
        method: Option<Bound<'py, PyString>>,
        url: Bound<'py, PyString>,
        maximum: usize,
    ) -> PyResult<(crate::response::NativeResponse, phantom::Bytes)> {
        self.bind_tcp_connector(py)?;
        let dispatch = request::prepare_buffered(self, method, url, maximum)?;
        runtime::wait_for_response(py, dispatch)
    }

    #[pyo3(signature = (url, protocol, headers, maximum_frame_bytes, maximum_message_bytes, maximum_fragments, inherit_handshake_timeout, handshake_timeout_ms, maximum_connection_failures, retry_delay_ms, inherit_proxy=true, proxy=None, proxy_username=None, proxy_password=None, permessage_deflate=false, *, route=None, compression=None))]
    #[allow(clippy::too_many_arguments)]
    fn websocket<'py>(
        &self,
        py: Python<'py>,
        url: &str,
        protocol: &str,
        headers: &Bound<'py, PyList>,
        maximum_frame_bytes: &Bound<'py, PyAny>,
        maximum_message_bytes: &Bound<'py, PyAny>,
        maximum_fragments: &Bound<'py, PyAny>,
        inherit_handshake_timeout: bool,
        handshake_timeout_ms: Option<&Bound<'py, PyAny>>,
        maximum_connection_failures: Option<&Bound<'py, PyAny>>,
        retry_delay_ms: &Bound<'py, PyAny>,
        inherit_proxy: bool,
        proxy: Option<&str>,
        proxy_username: Option<&str>,
        proxy_password: Option<&str>,
        permessage_deflate: bool,
        route: Option<&NativeRoute>,
        compression: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.bind_tcp_connector(py)?;
        crate::websocket::connect(
            &self.client,
            self.lifecycle.admit("websocket")?,
            py,
            url,
            protocol,
            headers,
            maximum_frame_bytes,
            maximum_message_bytes,
            maximum_fragments,
            inherit_handshake_timeout,
            handshake_timeout_ms,
            maximum_connection_failures,
            retry_delay_ms,
            inherit_proxy,
            proxy,
            proxy_username,
            proxy_password,
            permessage_deflate,
            route,
            compression,
        )
    }

    #[pyo3(signature = (url, protocol, headers, last_event_id_slot, maximum_line_bytes, maximum_event_bytes, idle_timeout, initial_retry, min_retry, max_reconnects, timeouts, inherit_proxy, proxy, proxy_username, proxy_password, header_hooks=None, redirect_maximum_hops=None, redirect_credential_headers=None, *, route=None))]
    #[allow(clippy::too_many_arguments)]
    fn event_source<'py>(
        &self,
        py: Python<'py>,
        url: &str,
        protocol: &str,
        headers: Option<&Bound<'_, PyList>>,
        last_event_id_slot: Option<usize>,
        maximum_line_bytes: usize,
        maximum_event_bytes: usize,
        idle_timeout: Option<&Bound<'_, PyAny>>,
        initial_retry: &Bound<'_, PyAny>,
        min_retry: Option<&Bound<'_, PyAny>>,
        max_reconnects: &Bound<'_, PyAny>,
        timeouts: Option<configuration::TimeoutFields>,
        inherit_proxy: bool,
        proxy: Option<&str>,
        proxy_username: Option<&str>,
        proxy_password: Option<&str>,
        header_hooks: Option<PyRef<'_, NativeHeaderHooks>>,
        redirect_maximum_hops: Option<usize>,
        redirect_credential_headers: Option<&Bound<'_, PyAny>>,
        route: Option<&NativeRoute>,
    ) -> PyResult<Bound<'py, PyAny>> {
        self.bind_tcp_connector(py)?;
        crate::event_source::connect(
            py,
            &self.client,
            &self.lifecycle,
            url,
            protocol,
            headers,
            last_event_id_slot,
            maximum_line_bytes,
            maximum_event_bytes,
            idle_timeout,
            initial_retry,
            min_retry,
            max_reconnects,
            timeouts,
            inherit_proxy,
            proxy,
            proxy_username,
            proxy_password,
            header_hooks,
            redirect_maximum_hops,
            redirect_credential_headers,
            route,
        )
    }

    fn close_idle_connections<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        self.check_tcp_connector_loop(py)?;
        let client = self.client.clone();
        crate::runtime::future_into_py(py, async move {
            client.close_idle_connections().await;
            Ok(())
        })
    }

    fn refresh_connections<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        self.check_tcp_connector_loop(py)?;
        let client = self.client.clone();
        crate::runtime::future_into_py(py, async move {
            client.refresh_connections().await;
            Ok(())
        })
    }

    fn clear_session_tickets(&self) -> PyResult<usize> {
        self.client
            .clear_session_tickets()
            .map_err(|_| error::input("session_tickets"))
    }

    fn clear_dns_cache(&self) {
        self.client.clear_dns_cache();
    }

    fn clear_client_hints(&self) {
        self.client.clear_client_hints();
    }

    fn clear_alt_svc(&self) {
        self.client.clear_alt_svc();
    }

    fn clear_alt_svc_racing_history(&self) {
        self.client.clear_alt_svc_racing_history();
    }

    fn shutdown<'py>(&self, py: Python<'py>, timeout_ms: u64) -> PyResult<Bound<'py, PyAny>> {
        let deadline = tokio::time::Instant::now()
            .checked_add(Duration::from_millis(timeout_ms))
            .ok_or_else(|| error::input("invalid_timeout"))?;
        self.check_tcp_connector_loop(py)?;
        self.lifecycle.close();
        let client = self.client.clone();
        let lifecycle = Arc::clone(&self.lifecycle);
        let connector = self.tcp_connector.clone();
        crate::runtime::future_into_py(py, async move {
            tokio::time::timeout_at(deadline, async {
                lifecycle.drained().await;
                client.shutdown().await;
                if let Some(connector) = connector {
                    connector.drained().await?;
                }
                Ok(())
            })
            .await
            .map_err(|_| error::input("shutdown_timeout"))?
        })
    }

    fn abort(&self, py: Python<'_>) -> PyResult<()> {
        self.check_tcp_connector_loop(py)?;
        self.lifecycle.abort();
        Ok(())
    }
}

impl NativeClient {
    fn bind_tcp_connector(&self, py: Python<'_>) -> PyResult<()> {
        if let Some(connector) = &self.tcp_connector {
            connector.bind(py)?;
        }
        Ok(())
    }

    fn check_tcp_connector_loop(&self, py: Python<'_>) -> PyResult<()> {
        if let Some(connector) = &self.tcp_connector {
            connector.check_loop(py)?;
        }
        Ok(())
    }
}
