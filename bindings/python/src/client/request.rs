use std::{num::NonZeroUsize, path::PathBuf, sync::Arc};

use phantom::{
    HttpProtocol, Method, RequestBuilder, RequestSlotErrorKind, RequestTimeoutOverrides,
    TimeoutOverride,
};
use pyo3::{
    prelude::*,
    types::{PyInt, PyList, PyString, PyTuple},
};
use tokio::time::Instant;

use super::{AttemptBudget, NativeClient};
use crate::{
    configuration,
    diagnostics::NativeRequestDiagnostics,
    error,
    header_hook::{Guard as HeaderHookGuard, NativeHeaderHooks},
    lifecycle::Admission,
    prepared_body::NativePreparedBody,
    profile::{self, NativeRequestTemplate},
    proxy_route::NativeRoute,
    raw_request, request_fields,
    response::NativeResponse,
    streaming_multipart::{self, NativeStreamingMultipart},
    transfer::NativeTransferControl,
    upload::{FileBody, NativeUpload, UploadOwner},
};

#[derive(FromPyObject)]
#[pyo3(from_item_all)]
pub(super) struct Input<'py> {
    method: Option<Bound<'py, PyString>>,
    url: Bound<'py, PyString>,
    headers: Bound<'py, PyList>,
    #[pyo3(default)]
    protocol: Option<Bound<'py, PyString>>,
    #[pyo3(default)]
    proxy: Option<configuration::ProxyFields>,
    #[pyo3(default)]
    route: Option<PyRef<'py, NativeRoute>>,
    #[pyo3(default)]
    context: Option<Bound<'py, PyString>>,
    #[pyo3(default)]
    template: Option<PyRef<'py, NativeRequestTemplate>>,
    #[pyo3(default)]
    slot_headers: Option<Bound<'py, PyList>>,
    #[pyo3(default)]
    alt_svc_alternative: Option<Bound<'py, PyAny>>,
    #[pyo3(default)]
    raw_http1: Option<Bound<'py, PyAny>>,

    #[pyo3(default)]
    body: Option<Vec<u8>>,
    #[pyo3(default)]
    upload: Option<PathBuf>,
    #[pyo3(default)]
    producer: Option<PyRef<'py, NativeUpload>>,
    #[pyo3(default)]
    prepared_body: Option<PyRef<'py, NativePreparedBody>>,
    #[pyo3(default)]
    multipart: Option<PyRef<'py, NativeStreamingMultipart>>,
    #[pyo3(default)]
    body_length: Option<Bound<'py, PyAny>>,
    #[pyo3(default)]
    trailers: Option<Bound<'py, PyList>>,
    #[pyo3(default)]
    expect_continue_ms: Option<Bound<'py, PyAny>>,

    #[pyo3(default)]
    budget: Option<PyRef<'py, AttemptBudget>>,
    #[pyo3(default)]
    timeout_ms: Option<u64>,
    #[pyo3(default)]
    timeouts: Option<configuration::TimeoutFields>,
    #[pyo3(default)]
    maximum_decoded_bytes: Option<u64>,
    #[pyo3(default)]
    redirect_maximum_hops: Option<usize>,
    #[pyo3(default)]
    redirect_history_limit: Option<usize>,
    #[pyo3(default)]
    redirect_credential_headers: Option<Bound<'py, PyAny>>,
    #[pyo3(default)]
    retry_policy: Option<configuration::RetrySettings>,
    #[pyo3(default)]
    transfer_control: Option<PyRef<'py, NativeTransferControl>>,
    #[pyo3(default)]
    diagnostics: Option<PyRef<'py, NativeRequestDiagnostics>>,
    #[pyo3(default)]
    header_hooks: Option<PyRef<'py, NativeHeaderHooks>>,
}

fn request_builder(
    native: &NativeClient,
    method: Option<&str>,
    url: &str,
    protocol: Option<&str>,
) -> PyResult<(RequestBuilder, &'static str)> {
    let method = method
        .and_then(|method| Method::from_bytes(method.as_bytes()).ok())
        .ok_or_else(|| error::input("invalid_method"))?;
    let protocol = match protocol.unwrap_or(&native.protocol) {
        "h1" => HttpProtocol::Http1,
        "h2" => HttpProtocol::Http2,
        "h3" => HttpProtocol::Http3,
        "negotiated" => {
            let request = native.client.request(method, url).map_err(error::request)?;
            return Ok((request, "negotiated"));
        }
        _ => return Err(error::input("invalid_protocol")),
    };
    let request = native
        .client
        .request(method, url)
        .map_err(error::request)?
        .protocol(protocol);
    Ok((request, super::protocol_name(protocol)))
}

fn total_timeout(
    native: &NativeClient,
    overrides: RequestTimeoutOverrides,
    protocol: &str,
) -> PyResult<Option<std::time::Duration>> {
    let total = overrides
        .resolve(native.client.request_timeouts())
        .total_duration();
    // A ready send may beat an asynchronously polled zero timeout.
    if total.is_some_and(|duration| duration.is_zero()) {
        return Err(error::total_timeout(Some(protocol)));
    }
    Ok(total)
}

pub(super) fn prepare_buffered(
    native: &NativeClient,
    method: Option<Bound<'_, PyString>>,
    url: Bound<'_, PyString>,
    maximum: usize,
) -> PyResult<
    impl Future<Output = PyResult<(NativeResponse, phantom::Bytes)>> + Send + 'static + use<>,
> {
    let method = method.as_ref().map(PyStringMethods::to_str).transpose()?;
    let url = url.to_str()?;
    let admission = native.lifecycle.admit("request")?;
    let (request, protocol) = request_builder(native, method, url, None)?;
    total_timeout(native, RequestTimeoutOverrides::new(), protocol)?;
    // A buffered body never escapes to a streaming reader. Keep the admission
    // through EOF instead of registering a second owner with the lifecycle.
    Ok(async move {
        let aborted = admission.aborted();
        tokio::pin!(aborted);
        let response = tokio::select! {
            biased;
            () = &mut aborted => return Err(error::NativeError::new_err((
                "request", "client_closed", None::<String>, None::<String>,
            ))),
            result = request.send() => NativeResponse::new(result.map_err(error::request)?)?,
        };
        let content = tokio::select! {
            biased;
            () = aborted => return Err(error::input("body_closed")),
            result = response.collect(maximum) => result?,
        };
        Ok((response, content))
    })
}

impl Input<'_> {
    pub(super) fn prepare(self, native: &NativeClient) -> PyResult<Dispatch> {
        let Self {
            method,
            url,
            headers,
            protocol,
            proxy,
            route,
            context,
            template,
            slot_headers,
            alt_svc_alternative,
            raw_http1,
            body,
            upload,
            producer,
            prepared_body,
            multipart,
            body_length,
            trailers,
            expect_continue_ms,
            budget,
            timeout_ms,
            timeouts,
            maximum_decoded_bytes,
            redirect_maximum_hops,
            redirect_history_limit,
            redirect_credential_headers,
            retry_policy,
            transfer_control,
            diagnostics,
            header_hooks,
        } = self;
        let method = method.as_ref().map(PyStringMethods::to_str).transpose()?;
        let url = url.to_str()?;
        let protocol = protocol.as_ref().map(PyStringMethods::to_str).transpose()?;
        let context = context.as_ref().map(PyStringMethods::to_str).transpose()?;
        let admission = native.lifecycle.admit("request")?;
        let started = tokio::time::Instant::now();
        let body = Body::new(
            body,
            upload,
            producer,
            prepared_body,
            multipart,
            body_length,
        )?;
        let (mut request, protocol) = if let Some(message) = raw_http1.as_ref() {
            if method.is_some()
                || protocol.is_some()
                || !headers.is_empty()
                || trailers.is_some()
                || expect_continue_ms.is_some()
                || alt_svc_alternative.is_some()
                || !matches!(body, Body::Empty)
            {
                return Err(error::input("raw_http1_conflicting_fields"));
            }
            (raw_request::import(&native.client, url, message)?, "h1")
        } else {
            request_builder(native, method, url, protocol)?
        };
        if let Some(alternative) = alt_svc_alternative.as_ref() {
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
            request_fields::headers_with_slots(&headers, trailers.as_ref(), slot_headers.as_ref())?;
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
        if raw_http1.is_none() {
            request = request.headers(headers).trailers(trailers);
        }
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
        let total = total_timeout(native, overrides, protocol)?;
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
            redirect_credential_headers.as_ref(),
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
        Ok(Dispatch {
            admission,
            request,
            upload,
            deadline,
            timeouts: overrides,
            hook_guard,
            protocol,
        })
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

enum Body<'py> {
    Empty,
    Bytes(Vec<u8>),
    File(PathBuf),
    Producer(PyRef<'py, NativeUpload>),
    Prepared(PyRef<'py, NativePreparedBody>),
    Multipart(PyRef<'py, NativeStreamingMultipart>),
}

impl<'py> Body<'py> {
    fn new(
        bytes: Option<Vec<u8>>,
        file: Option<PathBuf>,
        producer: Option<PyRef<'py, NativeUpload>>,
        prepared: Option<PyRef<'py, NativePreparedBody>>,
        multipart: Option<PyRef<'py, NativeStreamingMultipart>>,
        length: Option<Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let body = match (bytes, file, producer, prepared, multipart) {
            (None, None, None, None, None) => Self::Empty,
            (Some(bytes), None, None, None, None) => Self::Bytes(bytes),
            (None, Some(file), None, None, None) => Self::File(file),
            (None, None, Some(producer), None, None) => Self::Producer(producer),
            (None, None, None, Some(prepared), None) => Self::Prepared(prepared),
            (None, None, None, None, Some(multipart)) => Self::Multipart(multipart),
            _ => return Err(error::input("body_and_upload")),
        };
        if let Some(length) = length {
            let length = length
                .cast_exact::<PyInt>()
                .map_err(|_| error::input("invalid_body_length"))?
                .extract::<usize>()
                .map_err(|_| error::input("invalid_body_length"))?;
            if !matches!(&body, Self::Prepared(prepared) if prepared.inner.bytes().len() == length)
            {
                return Err(error::input("invalid_body_length"));
            }
        }
        Ok(body)
    }

    fn is_streaming(&self) -> bool {
        matches!(self, Self::File(_) | Self::Producer(_) | Self::Multipart(_))
    }

    fn attach(self, request: RequestBuilder) -> PyResult<(RequestBuilder, PendingUpload)> {
        Ok(match self {
            Self::Empty => (request, PendingUpload::None),
            Self::Bytes(bytes) => (request.body(bytes), PendingUpload::None),
            Self::File(path) => (request, PendingUpload::File(path)),
            Self::Prepared(body) => (
                request
                    .prepared_body(body.inner.clone())
                    .require_declared_content_type(),
                PendingUpload::None,
            ),
            Self::Producer(producer) => {
                let owner = Arc::clone(&producer.inner);
                (
                    producer.attach(request)?,
                    PendingUpload::Stream(UploadOwner::Single(owner)),
                )
            }
            Self::Multipart(multipart) => (
                request
                    .multipart_body(multipart.inner.take_body()?)
                    .require_declared_content_type(),
                PendingUpload::Stream(UploadOwner::Multipart(Arc::clone(&multipart.inner))),
            ),
        })
    }
}

enum PendingUpload {
    None,
    File(PathBuf),
    Stream(UploadOwner),
}

pub(super) struct Dispatch {
    admission: Admission,
    request: RequestBuilder,
    upload: PendingUpload,
    deadline: Option<Instant>,
    timeouts: RequestTimeoutOverrides,
    hook_guard: Option<HeaderHookGuard>,
    protocol: &'static str,
}

impl Dispatch {
    pub(super) async fn send(self) -> PyResult<NativeResponse> {
        let Self {
            admission,
            mut request,
            upload,
            deadline,
            timeouts,
            hook_guard,
            protocol,
        } = self;
        let _hook_guard = hook_guard;
        let lifecycle = Arc::clone(admission.lifecycle());
        let send = async move {
            let upload_owner = match upload {
                PendingUpload::None => None,
                PendingUpload::File(path) => {
                    request =
                        request.streaming_body(FileBody::open(path).await.map_err(error::io)?);
                    None
                }
                PendingUpload::Stream(owner) => Some(owner),
            };
            if let Some(deadline) = deadline {
                request = request.timeouts(timeouts.total(TimeoutOverride::Limit(
                    deadline.saturating_duration_since(Instant::now()),
                )));
            }
            let response = request.send().await.map_err(|failure| {
                if matches!(upload_owner, Some(UploadOwner::Multipart(_))) {
                    streaming_multipart::request_error(failure)
                } else {
                    error::request(failure)
                }
            })?;
            let response = NativeResponse::new(response)?;
            response.watch_upload(upload_owner, deadline)?;
            response.track(&lifecycle);
            Ok(response)
        };
        let sending = async {
            if let Some(deadline) = deadline {
                tokio::time::timeout_at(deadline, send)
                    .await
                    .map_err(|_| error::total_timeout(Some(protocol)))?
            } else {
                send.await
            }
        };
        tokio::select! {
            biased;
            () = admission.aborted() => Err(error::NativeError::new_err((
                "request", "client_closed", None::<String>, None::<String>,
            ))),
            response = sending => response,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pyo3::types::PyBool;

    #[test]
    fn body_conflict_is_reported_before_an_invalid_encoded_length() -> PyResult<()> {
        Python::initialize();
        Python::attach(|py| {
            for (file, expected) in [
                (Some(PathBuf::from("unused")), "body_and_upload"),
                (None, "invalid_body_length"),
            ] {
                let length = PyBool::new(py, true).to_owned().into_any();
                let failure = Body::new(Some(Vec::new()), file, None, None, None, Some(length))
                    .err()
                    .ok_or_else(|| error::input("expected_body_validation_error"))?;
                let (category, kind, _, _): (String, String, Option<String>, Option<String>) =
                    failure.value(py).getattr("args")?.extract()?;
                assert_eq!((category.as_str(), kind.as_str()), ("input", expected));
            }
            Ok(())
        })
    }
}
