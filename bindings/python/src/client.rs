use std::{num::NonZeroUsize, path::PathBuf, sync::Arc, time::Duration};

use phantom::{
    Client, HttpAttemptBudget, HttpProtocol, Method, RequestBuilder, RequestSlotErrorKind,
    SessionSharing,
};
use pyo3::{
    prelude::*,
    types::{PyBytes, PyInt, PyList, PyString, PyTuple},
};

use crate::{
    client_certificate::{self, NativeClientCertificate},
    configuration, cookie_limits,
    diagnostics::NativeRequestDiagnostics,
    environment_proxy::NativeEnvironmentProxies,
    error,
    header_hook::{Guard as HeaderHookGuard, NativeHeaderHooks},
    http1_write,
    lifecycle::Lifecycle,
    network, pool,
    prepared_body::NativePreparedBody,
    profile::{self, NativeRequestTemplate},
    proxy_route::NativeRoute,
    request_fields, runtime, session,
    streaming_multipart::NativeStreamingMultipart,
    transfer::NativeTransferControl,
    transport_diagnostics::{self, NativeTlsKeyLog},
    upload::NativeUpload,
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

fn pin_alt_svc(request: RequestBuilder, value: &Bound<'_, PyAny>) -> PyResult<RequestBuilder> {
    let fields = value
        .cast_exact::<PyTuple>()
        .map_err(|_| error::input("invalid_alt_svc_alternative"))?;
    if fields.len() != 2 {
        return Err(error::input("invalid_alt_svc_alternative"));
    }
    let host = fields.get_item(0)?;
    let host = host
        .cast_exact::<PyString>()
        .map_err(|_| error::input("invalid_alt_svc_host"))?;
    if !(1..=255).contains(&host.len()?) {
        return Err(error::input("invalid_alt_svc_host"));
    }
    let host = host
        .to_str()
        .map_err(|_| error::input("invalid_alt_svc_host"))?;
    if !host.is_ascii() {
        return Err(error::input("invalid_alt_svc_host"));
    }
    let port = fields.get_item(1)?;
    let port = port
        .cast_exact::<PyInt>()
        .map_err(|_| error::input("invalid_alt_svc_port"))?
        .extract::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| error::input("invalid_alt_svc_port"))?;
    Ok(request.alt_svc_alternative(host, port))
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
}

#[pymethods]
impl NativeClient {
    #[new]
    #[pyo3(signature = (profile, protocol, context=None, proxy=None, cookies=true, timeout_ms=None, base_url=None, roots=Vec::new(), proxy_roots=Vec::new(), proxy_username=None, proxy_password=None, timeouts=None, redirect_maximum_hops=None, retry_policy=None, server_spki_pins=None, proxy_server_spki_pins=None, client_certificate=None, client_certificates_for=None, network=None, pool=None, redirect_credential_headers=None, *, route=None, environment_proxies=None, cookie_limits=None, http1_write_strategy=None, transport_diagnostics=None))]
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
        let profile = profile::select(profile, context)?;
        let resolver = network.prepare_dns(&profile)?;
        let mut builder = Client::builder(profile)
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
        let builder = pool.apply(network.apply(builder)?);
        let client = transport_diagnostics
            .apply(builder)
            .build()
            .map_err(client_certificate::build_error)?;
        Ok(Self {
            client,
            protocol: protocol.to_owned(),
            lifecycle: Arc::default(),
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

    fn fork(
        &self,
        cookies: bool,
        dns: bool,
        client_hints: bool,
        discovery: bool,
        tickets: bool,
    ) -> Self {
        Self {
            client: self.client.fork(
                SessionSharing::none()
                    .cookies(cookies)
                    .dns(dns)
                    .client_hints(client_hints)
                    .discovery(discovery)
                    .tickets(tickets),
            ),
            protocol: self.protocol.clone(),
            lifecycle: Arc::default(),
        }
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
        })
    }

    #[pyo3(signature = (method, url, headers, body=None, upload=None, budget=None, timeout_ms=None, timeouts=None, maximum_decoded_bytes=None, redirect_maximum_hops=None, redirect_history_limit=None, retry_policy=None, producer=None, transfer_control=None, trailers=None, expect_continue_ms=None, prepared_body=None, body_length=None, diagnostics=None, multipart=None, redirect_credential_headers=None, context=None, header_hooks=None, *, protocol=None, proxy=None, template=None, slot_headers=None, alt_svc_alternative=None, route=None))]
    #[allow(clippy::too_many_arguments)]
    fn request<'py>(
        &self,
        py: Python<'py>,
        method: &str,
        url: &str,
        headers: &Bound<'py, PyList>,
        body: Option<Vec<u8>>,
        upload: Option<PathBuf>,
        budget: Option<PyRef<'_, AttemptBudget>>,
        timeout_ms: Option<u64>,
        timeouts: Option<configuration::TimeoutFields>,
        maximum_decoded_bytes: Option<u64>,
        redirect_maximum_hops: Option<usize>,
        redirect_history_limit: Option<usize>,
        retry_policy: Option<configuration::RetrySettings>,
        producer: Option<PyRef<'py, NativeUpload>>,
        transfer_control: Option<PyRef<'_, NativeTransferControl>>,
        trailers: Option<&Bound<'py, PyList>>,
        expect_continue_ms: Option<Bound<'_, PyAny>>,
        prepared_body: Option<PyRef<'py, NativePreparedBody>>,
        body_length: Option<Bound<'_, PyAny>>,
        diagnostics: Option<PyRef<'_, NativeRequestDiagnostics>>,
        multipart: Option<PyRef<'py, NativeStreamingMultipart>>,
        redirect_credential_headers: Option<&Bound<'_, PyAny>>,
        context: Option<&str>,
        header_hooks: Option<PyRef<'_, NativeHeaderHooks>>,
        protocol: Option<&str>,
        proxy: Option<configuration::ProxyFields>,
        template: Option<&NativeRequestTemplate>,
        slot_headers: Option<&Bound<'py, PyList>>,
        alt_svc_alternative: Option<&Bound<'py, PyAny>>,
        route: Option<&NativeRoute>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let admission = self.lifecycle.admit("request")?;
        let started = tokio::time::Instant::now();
        let body = request::Body::new(
            body,
            upload,
            producer,
            prepared_body,
            multipart,
            body_length,
        )?;
        let method =
            Method::from_bytes(method.as_bytes()).map_err(|_| error::input("invalid_method"))?;
        let protocol = protocol.unwrap_or(&self.protocol);
        let mut request = match protocol {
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
            _ => return Err(error::input("invalid_protocol")),
        }
        .map_err(error::request)?;
        if let Some(alternative) = alt_svc_alternative {
            request = pin_alt_svc(request, alternative)?;
        }
        if let Some(route) = route {
            if proxy.is_some() {
                return Err(error::input("proxy_and_route"));
            }
            request = request.route(route.inner.clone());
        } else if let Some((uri, username, password)) = &proxy {
            request = request.route(configuration::route(
                uri.as_deref(),
                username.as_deref(),
                password.as_deref(),
            )?);
        }
        request = match (context, template) {
            (Some(_), Some(_)) => return Err(error::input("context_and_template")),
            (None, Some(template)) => request.template(&template.inner),
            (None, None) => request,
            (Some("raw"), None) => request.without_template(),
            (Some(context), None) => request
                .context(profile::template_kind(context)?)
                .map_err(error::request)?,
        };
        let (headers, trailers, slot_headers) =
            request_fields::headers_with_slots(headers, trailers, slot_headers)?;
        let redirect_owner = header_hooks
            .as_ref()
            .filter(|hooks| hooks.redirects)
            .map(|hooks| Arc::clone(&hooks.owner));
        let hook_guard = if let Some(hooks) = header_hooks {
            if hooks.owner.is_source() {
                return Err(error::input("invalid_request_header_hooks"));
            }
            if hooks.logical != 0 {
                request = request.async_request_hooks(crate::header_hook::LogicalHooks {
                    owner: Arc::clone(&hooks.owner),
                    phases: hooks.logical,
                });
            }
            let reserved = (
                trailers.len(),
                trailers
                    .iter()
                    .map(|header| header.name().len() + header.value().len())
                    .sum(),
            );
            for index in 0..hooks.count {
                let owner = Arc::clone(&hooks.owner);
                request = request.async_header_hook(move |context| {
                    let owner = Arc::clone(&owner);
                    Box::pin(async move { owner.run(index, context, reserved).await })
                });
            }
            Some(HeaderHookGuard(Some(Arc::clone(&hooks.owner))))
        } else {
            None
        };
        request = request.headers(headers).trailers(trailers);
        if let Some(wait) = request_fields::expect_wait(expect_continue_ms)? {
            request = request.expect_continue(wait);
        }
        if let Some(budget) = budget {
            request = request.attempt_budget(budget.inner.clone());
        }
        if let Some(control) = transfer_control {
            request = request.transfer_control(control.inner.clone());
        }
        let overrides = configuration::request_timeouts(timeout_ms, timeouts)?;
        let total = overrides
            .resolve(self.client.request_timeouts())
            .total_duration();
        // A ready send may beat an asynchronously polled zero timeout.
        if total.is_some_and(|duration| duration.is_zero()) {
            return Err(error::total_timeout(Some(protocol)));
        }
        let deadline = if body.is_streaming() {
            total
                .map(|duration| {
                    started
                        .checked_add(duration)
                        .ok_or_else(|| error::input("invalid_timeout"))
                })
                .transpose()?
        } else {
            None
        };
        request = request.timeouts(overrides);
        if let Some(maximum) = maximum_decoded_bytes {
            request = request.content_decoding(phantom::ContentDecoding::advertised(maximum));
        }
        if let Some(policy) = configuration::redirect_policy(
            redirect_maximum_hops,
            redirect_credential_headers,
            redirect_owner,
        )? {
            request = request.redirect_policy(policy);
        }
        if let Some(maximum) = redirect_history_limit {
            request = request.redirect_history(
                NonZeroUsize::new(maximum)
                    .ok_or_else(|| error::input("invalid_redirect_history_limit"))?,
            );
        }
        if let Some(policy) = retry_policy {
            request = request.retry_policy(configuration::retry_policy(policy)?);
        }
        if !slot_headers.is_empty() {
            request = request
                .fill_slots(|slots| {
                    slot_headers
                        .into_iter()
                        .try_for_each(|header| slots.fill(header))
                })
                .map_err(|error| {
                    error::input(match error.kind() {
                        RequestSlotErrorKind::Undeclared => "request_slot_undeclared",
                        RequestSlotErrorKind::AlreadyFilled => "request_slot_already_filled",
                        RequestSlotErrorKind::InvalidValue => "request_slot_invalid_value",
                        _ => "request_slot",
                    })
                })?;
        }
        let (mut request, upload) = body.attach(request)?;
        if let Some(diagnostics) = diagnostics {
            diagnostics.attach(&mut request)?;
        }
        request::Dispatch {
            request,
            upload,
            deadline,
            timeouts: overrides,
            hook_guard,
            protocol: protocol.to_owned(),
        }
        .send(py, admission)
    }

    #[pyo3(signature = (url, protocol, headers, maximum_frame_bytes, maximum_message_bytes, maximum_fragments, inherit_handshake_timeout, handshake_timeout_ms, maximum_connection_failures, retry_delay_ms, inherit_proxy=true, proxy=None, proxy_username=None, proxy_password=None, permessage_deflate=false, *, route=None))]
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
    ) -> PyResult<Bound<'py, PyAny>> {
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
        let client = self.client.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            client.close_idle_connections().await;
            Ok(())
        })
    }

    fn refresh_connections<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let client = self.client.clone();
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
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
        self.lifecycle.close();
        let client = self.client.clone();
        let lifecycle = Arc::clone(&self.lifecycle);
        pyo3_async_runtimes::tokio::future_into_py(py, async move {
            tokio::time::timeout_at(deadline, async {
                lifecycle.drained().await;
                client.shutdown().await;
            })
            .await
            .map_err(|_| error::input("shutdown_timeout"))
        })
    }

    fn abort(&self) {
        self.lifecycle.abort();
    }
}
