use crate::{
    error,
    lifecycle::{Lifecycle, Registration},
    upload::UploadOwner,
};
use http_body::Body;
use http_body_util::BodyExt;
use phantom::{Bytes, ResponseBody, ResponseTrailers};
use pyo3::{
    exceptions::PyMemoryError,
    prelude::*,
    types::{PyBytes, PyString},
};
use std::sync::{
    Arc, Mutex, PoisonError,
    atomic::{AtomicBool, AtomicU8, Ordering},
};
use tokio::sync::Notify;

const OPEN: u8 = 0;
const CLOSED: u8 = 1;
const EXPIRED: u8 = 2;
const ABORTED: u8 = 3;
const COMPLETE: u8 = 4;

mod sse;
mod text;
pub(super) use sse::NativeEventStream;
pub(super) use text::NativeTextStream;

struct BodyStream {
    body: ResponseBody,
    pending: Bytes,
    head: Option<http::response::Parts>,
}

impl BodyStream {
    async fn next_bytes(&mut self, maximum: usize) -> PyResult<Option<Bytes>> {
        while self.pending.is_empty() {
            let Some(frame) = self.body.frame().await else {
                return Ok(None);
            };
            if let Ok(data) = frame.map_err(error::request)?.into_data() {
                self.pending = data;
            }
        }
        let length = maximum.min(self.pending.len());
        Ok(Some(self.pending.split_to(length)))
    }
}

enum Stream {
    Body(BodyStream),
    Events(phantom::SseStream),
    Text(text::TextStream),
}
pub(super) struct BodyOwner {
    stream: Mutex<Option<Stream>>,
    trailers: Mutex<ResponseTrailers>,
    busy: AtomicBool,
    state: AtomicU8,
    changed: Notify,
    upload: Mutex<Option<UploadOwner>>,
    watchdog: Mutex<Option<tokio::task::AbortHandle>>,
    protocol: &'static str,
    registration: Mutex<Option<Registration>>,
}

impl BodyOwner {
    pub(super) fn abort(&self) {
        self.finish(ABORTED, ResponseTrailers::Unavailable);
    }

    pub(super) fn close(&self, expired: bool) {
        self.finish(
            if expired { EXPIRED } else { CLOSED },
            ResponseTrailers::Unavailable,
        );
    }

    fn finish(&self, state: u8, trailers: ResponseTrailers) -> bool {
        let mut retained = self.trailers.lock().unwrap_or_else(PoisonError::into_inner);
        if self
            .state
            .compare_exchange(OPEN, state, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return false;
        }
        *retained = trailers;
        drop(retained);
        self.registration
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Ok(mut stream) = self.stream.lock() {
            stream.take();
        }
        if let Ok(mut upload) = self.upload.lock()
            && let Some(upload) = upload.take()
        {
            upload.close();
        }
        self.changed.notify_waiters();
        if let Ok(mut task) = self.watchdog.lock()
            && let Some(task) = task.take()
        {
            task.abort();
        }
        true
    }
    fn closed_error(&self) -> PyErr {
        if self.state.load(Ordering::SeqCst) == EXPIRED {
            error::total_timeout(Some(self.protocol))
        } else {
            error::input("body_closed")
        }
    }
}
impl Drop for BodyOwner {
    fn drop(&mut self) {
        self.close(false);
        if let Ok(mut task) = self.watchdog.lock()
            && let Some(task) = task.take()
        {
            task.abort();
        }
    }
}

struct ReadLease {
    owner: Arc<BodyOwner>,
    stream: Option<Stream>,
    finished: bool,
}

impl Drop for ReadLease {
    fn drop(&mut self) {
        if !self.finished {
            self.owner.close(false);
        }
        self.owner.busy.store(false, Ordering::SeqCst);
    }
}

impl ReadLease {
    fn acquire(owner: &Arc<BodyOwner>) -> PyResult<Self> {
        owner
            .busy
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .map_err(|_| error::input("concurrent_body_read"))?;
        let mut lease = Self {
            owner: Arc::clone(owner),
            stream: None,
            finished: false,
        };
        lease.stream = owner
            .stream
            .lock()
            .map_err(|_| error::input("body_state"))?
            .take();
        Ok(lease)
    }

    fn complete(mut self) -> PyResult<()> {
        let stream = self
            .stream
            .take()
            .ok_or_else(|| error::input("body_state"))?;
        let trailers = match stream {
            Stream::Body(stream) => stream.body.into_trailers(),
            Stream::Events(stream) => stream.into_trailers(),
            Stream::Text(stream) => stream.into_trailers(),
        };
        if !self.owner.finish(COMPLETE, trailers) {
            return Err(self.owner.closed_error());
        }
        self.finished = true;
        Ok(())
    }

    fn restore(mut self) -> PyResult<()> {
        let mut slot = self
            .owner
            .stream
            .lock()
            .map_err(|_| error::input("body_state"))?;
        if self.owner.state.load(Ordering::SeqCst) == OPEN {
            *slot = self.stream.take();
        }
        self.finished = true;
        Ok(())
    }
}

fn check_chunk_size(maximum: usize) -> PyResult<()> {
    if maximum == 0 || maximum > 1024 * 1024 {
        return Err(error::input("chunk_size"));
    }
    Ok(())
}

fn check_body_limit(length: usize, remaining: usize) -> PyResult<()> {
    if length > remaining {
        return Err(error::NativeError::new_err((
            "request",
            "response_body_limit",
            None::<String>,
            None::<String>,
        )));
    }
    Ok(())
}

fn reserve_body(
    output: &mut Vec<u8>,
    length: usize,
    maximum: usize,
    expected: Option<usize>,
) -> PyResult<()> {
    if length > output.capacity() {
        // Peer lengths only guide allocation. Wait for a full chunk before
        // reserving a larger body, and grow very large responses incrementally.
        let doubled = output.capacity().saturating_mul(2);
        let target = match expected.filter(|size| *size >= length) {
            Some(size) if length >= 64 * 1024 && size <= 1024 * 1024 => size,
            Some(size) => doubled.min(size),
            None => doubled,
        };
        let capacity = length.max(target).min(maximum);
        output
            .try_reserve_exact(capacity - output.len())
            .map_err(|_| PyMemoryError::new_err("response body allocation failed"))?;
    }
    Ok(())
}

fn append_body(
    output: &mut Vec<u8>,
    bytes: &[u8],
    maximum: usize,
    expected: Option<usize>,
) -> PyResult<()> {
    check_body_limit(bytes.len(), maximum.saturating_sub(output.len()))?;
    let length = output.len() + bytes.len();
    reserve_body(output, length, maximum, expected)?;
    output.extend_from_slice(bytes);
    Ok(())
}

pub(super) fn response_info(extensions: &http::Extensions) -> PyResult<&phantom::ResponseInfo> {
    extensions.get::<phantom::ResponseInfo>().ok_or_else(|| {
        error::NativeError::new_err((
            "response",
            "response_info_unavailable",
            None::<String>,
            None::<String>,
        ))
    })
}

pub(super) fn response_protocol(version: http::Version) -> &'static str {
    match version {
        http::Version::HTTP_11 => "h1",
        http::Version::HTTP_2 => "h2",
        http::Version::HTTP_3 => "h3",
        _ => "unknown",
    }
}

pub(super) fn take_headers(
    extensions: &mut http::Extensions,
) -> PyResult<phantom::OrderedResponseHeaders> {
    extensions
        .remove::<phantom::OrderedResponseHeaders>()
        .ok_or_else(|| error::input("ordered_headers_unavailable"))
}

pub(super) type HeaderFields<'py> = Vec<(Bound<'py, PyString>, Bound<'py, PyBytes>, bool)>;
type TrailerFields<'py> = (&'static str, Option<HeaderFields<'py>>);

pub(super) fn header_fields<'py>(
    headers: &phantom::OrderedResponseHeaders,
    py: Python<'py>,
) -> HeaderFields<'py> {
    headers
        .iter()
        .map(|field| {
            (
                PyString::new(py, field.name()),
                PyBytes::new(py, field.value()),
                field.is_sensitive(),
            )
        })
        .collect()
}

type RedirectHopFields = (String, String, String, String, u16);
type RedirectHistoryFields = (Vec<RedirectHopFields>, usize);

#[pyclass]
pub(super) struct NativeResponse {
    #[pyo3(get)]
    status: u16,
    #[pyo3(get)]
    protocol: &'static str,
    #[pyo3(get)]
    url: String,
    #[pyo3(get)]
    redirects_followed: usize,
    #[pyo3(get)]
    connection_setup_retries: usize,
    #[pyo3(get)]
    decoded_content_codings: Vec<String>,
    #[pyo3(get)]
    redirect_history: Option<RedirectHistoryFields>,
    headers: phantom::OrderedResponseHeaders,
    owner: Arc<BodyOwner>,
}

impl NativeResponse {
    pub(super) async fn collect(&self, maximum: usize) -> PyResult<Bytes> {
        collect_body(Arc::clone(&self.owner), maximum).await
    }

    pub(super) fn new(response: phantom::Response<ResponseBody>) -> PyResult<Self> {
        Self::new_inner(response, None)
    }

    pub(super) fn websocket_rejection(
        response: phantom::Response<ResponseBody>,
        url: String,
    ) -> PyResult<Self> {
        Self::new_inner(response, Some(url))
    }

    fn new_inner(
        mut response: phantom::Response<ResponseBody>,
        websocket_url: Option<String>,
    ) -> PyResult<Self> {
        let status = response.status().as_u16();
        let protocol = response_protocol(response.version());
        let headers = take_headers(response.extensions_mut())?;
        // WebSocket openings neither redirect nor apply HTTP response decoding.
        let (url, info) = match websocket_url {
            Some(url) => (url, None),
            None => {
                let info = response_info(response.extensions())?;
                (info.effective_uri().to_string(), Some(info))
            }
        };
        let redirects_followed = info.map_or(0, phantom::ResponseInfo::redirects_followed);
        let connection_setup_retries = info.map_or(0, phantom::ResponseInfo::retries_performed);
        let redirect_history =
            response
                .extensions()
                .get::<phantom::RedirectHistory>()
                .map(|history| {
                    (
                        history
                            .entries()
                            .iter()
                            .map(|hop| {
                                (
                                    hop.from_uri().to_string(),
                                    hop.to_uri().to_string(),
                                    hop.method().to_string(),
                                    hop.next_method().to_string(),
                                    hop.status().as_u16(),
                                )
                            })
                            .collect(),
                        history.omitted_hops(),
                    )
                });
        let decoded_content_codings = info
            .into_iter()
            .flat_map(phantom::ResponseInfo::decoded_content_codings)
            .map(|coding| {
                match coding {
                    phantom::ContentCoding::Gzip => "gzip",
                    phantom::ContentCoding::Deflate => "deflate",
                    phantom::ContentCoding::Brotli => "br",
                    phantom::ContentCoding::Zstd => "zstd",
                    _ => "unknown",
                }
                .to_owned()
            })
            .collect();
        let (head, body) = response.into_parts();
        Ok(Self {
            status,
            protocol,
            url,
            redirects_followed,
            connection_setup_retries,
            decoded_content_codings,
            redirect_history,
            headers,
            owner: Arc::new(BodyOwner {
                stream: Mutex::new(Some(Stream::Body(BodyStream {
                    body,
                    pending: Bytes::new(),
                    head: Some(head),
                }))),
                trailers: Mutex::new(ResponseTrailers::Pending),
                busy: AtomicBool::new(false),
                state: AtomicU8::new(OPEN),
                changed: Notify::new(),
                upload: Mutex::new(None),
                watchdog: Mutex::new(None),
                protocol,
                registration: Mutex::new(None),
            }),
        })
    }
    pub(super) fn track(&self, lifecycle: &Arc<Lifecycle>) {
        let registration = lifecycle.response(Arc::downgrade(&self.owner));
        let mut retained = self
            .owner
            .registration
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if self.owner.state.load(Ordering::SeqCst) == OPEN {
            *retained = Some(registration);
        }
    }
    pub(super) fn watch_upload(
        &self,
        upload: Option<UploadOwner>,
        deadline: Option<tokio::time::Instant>,
    ) -> PyResult<()> {
        if let Some(upload) = upload {
            *self
                .owner
                .upload
                .lock()
                .map_err(|_| error::input("body_state"))? = Some(upload);
        }
        if let Some(deadline) = deadline {
            let owner = Arc::downgrade(&self.owner);
            let task = tokio::spawn(async move {
                tokio::time::sleep_until(deadline).await;
                if let Some(owner) = owner.upgrade()
                    && owner.state.load(Ordering::SeqCst) == OPEN
                {
                    owner.close(true);
                }
            });
            *self
                .owner
                .watchdog
                .lock()
                .map_err(|_| error::input("body_state"))? = Some(task.abort_handle());
        }
        Ok(())
    }
}

#[pymethods]
impl NativeResponse {
    #[getter]
    fn headers<'py>(&self, py: Python<'py>) -> HeaderFields<'py> {
        header_fields(&self.headers, py)
    }

    #[getter]
    fn trailers<'py>(&self, py: Python<'py>) -> PyResult<TrailerFields<'py>> {
        let retained = self
            .owner
            .trailers
            .lock()
            .map_err(|_| error::input("body_state"))?;
        let (state, headers) = match &*retained {
            ResponseTrailers::Pending => ("pending", None),
            ResponseTrailers::Unavailable => ("unavailable", None),
            ResponseTrailers::Complete(fields) => ("complete", Some(header_fields(fields, py))),
            _ => return Err(error::input("unsupported_response_trailers")),
        };
        Ok((state, headers))
    }

    fn close(&self) -> PyResult<()> {
        self.owner.close(false);
        Ok(())
    }

    fn events(
        &self,
        maximum_line_bytes: usize,
        maximum_event_bytes: usize,
    ) -> PyResult<NativeEventStream> {
        NativeEventStream::from_response(&self.owner, maximum_line_bytes, maximum_event_bytes)
    }

    fn text_stream(&self, chunk_size: usize) -> PyResult<NativeTextStream> {
        NativeTextStream::from_response(&self.owner, chunk_size)
    }

    fn read_chunk<'py>(&self, py: Python<'py>, maximum: usize) -> PyResult<Bound<'py, PyAny>> {
        check_chunk_size(maximum)?;
        let owner = Arc::clone(&self.owner);
        crate::runtime::future_into_py(py, async move {
            let mut lease = ReadLease::acquire(&owner)?;
            if matches!(lease.stream, Some(Stream::Events(_) | Stream::Text(_))) {
                lease.restore()?;
                return Err(error::input("body_consumed"));
            }
            let Some(Stream::Body(stream)) = lease.stream.as_mut() else {
                if matches!(owner.state.load(Ordering::SeqCst), EXPIRED | ABORTED) {
                    return Err(owner.closed_error());
                }
                return Ok(None::<Bytes>);
            };
            stream.head = None;
            let changed = owner.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if owner.state.load(Ordering::SeqCst) != OPEN {
                return Err(owner.closed_error());
            }
            let bytes = tokio::select! {
                biased;
                () = &mut changed => return Err(owner.closed_error()),
                result = stream.next_bytes(maximum) => result?,
            };
            let Some(bytes) = bytes else {
                lease.complete()?;
                return Ok(None);
            };
            lease.restore()?;
            Ok(Some(bytes))
        })
    }

    fn read<'py>(&self, py: Python<'py>, maximum: usize) -> PyResult<Bound<'py, PyAny>> {
        let owner = Arc::clone(&self.owner);
        crate::runtime::future_into_py(py, collect_body(owner, maximum))
    }
}

async fn collect_body(owner: Arc<BodyOwner>, maximum: usize) -> PyResult<Bytes> {
    let mut lease = ReadLease::acquire(&owner)?;
    if matches!(lease.stream, Some(Stream::Events(_) | Stream::Text(_))) {
        lease.restore()?;
        return Err(error::input("body_consumed"));
    }
    let Some(Stream::Body(stream)) = lease.stream.as_mut() else {
        if matches!(owner.state.load(Ordering::SeqCst), EXPIRED | ABORTED) {
            return Err(owner.closed_error());
        }
        return Ok(Bytes::new());
    };
    stream.head = None;
    let changed = owner.changed.notified();
    tokio::pin!(changed);
    changed.as_mut().enable();
    if owner.state.load(Ordering::SeqCst) != OPEN {
        return Err(owner.closed_error());
    }
    let collect = async {
        let Some(first) = stream.next_bytes(usize::MAX).await? else {
            return Ok(Bytes::new());
        };
        check_body_limit(first.len(), maximum)?;
        let Some(second) = stream.next_bytes(usize::MAX).await? else {
            return Ok(first);
        };
        check_body_limit(second.len(), maximum - first.len())?;
        let received = first.len() + second.len();
        let expected = stream
            .body
            .size_hint()
            .exact()
            .and_then(|remaining| usize::try_from(remaining).ok())
            .and_then(|remaining| remaining.checked_add(received));
        let mut output = Vec::new();
        reserve_body(&mut output, received, maximum, expected)?;
        output.extend_from_slice(&first);
        output.extend_from_slice(&second);
        drop((first, second));
        while let Some(frame) = stream.body.frame().await {
            if let Ok(data) = frame.map_err(error::request)?.into_data() {
                append_body(&mut output, &data, maximum, expected)?;
            }
        }
        Ok(Bytes::from(output))
    };
    let output = tokio::select! {
        biased;
        () = &mut changed => Err(owner.closed_error()),
        result = collect => result,
    }?;
    lease.complete()?;
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::{NativeResponse, append_body, reserve_body, response_info};
    use std::{
        io::{Read, Write},
        net::TcpListener,
        num::NonZeroUsize,
        thread,
        time::{Duration, Instant},
    };

    #[test]
    fn first_terminal_outcome_wins_over_late_deadline_or_close() {
        for (expired, expected) in [(false, super::CLOSED), (true, super::EXPIRED)] {
            let owner = super::BodyOwner {
                stream: std::sync::Mutex::new(None),
                trailers: std::sync::Mutex::new(phantom::ResponseTrailers::Pending),
                busy: std::sync::atomic::AtomicBool::new(false),
                state: std::sync::atomic::AtomicU8::new(super::OPEN),
                changed: tokio::sync::Notify::new(),
                upload: std::sync::Mutex::new(None),
                watchdog: std::sync::Mutex::new(None),
                protocol: "h2",
                registration: std::sync::Mutex::new(None),
            };
            owner.close(expired);
            owner.close(!expired);
            assert_eq!(
                owner.state.load(std::sync::atomic::Ordering::SeqCst),
                expected
            );
        }
    }

    #[test]
    fn missing_response_info_is_a_typed_error() -> pyo3::PyResult<()> {
        pyo3::Python::initialize();
        let result = response_info(&http::Extensions::new()).map(|_| ());
        assert!(result.is_err());
        pyo3::Python::attach(|py| {
            use pyo3::prelude::*;
            let error = result
                .err()
                .ok_or_else(|| crate::error::input("test_error"))?;
            assert!(error.is_instance_of::<crate::error::NativeError>(py));
            let arguments: (String, String, Option<String>, Option<String>) =
                error.value(py).getattr("args")?.extract()?;
            assert_eq!(arguments.0, "response");
            assert_eq!(arguments.1, "response_info_unavailable");
            assert_eq!((arguments.2, arguments.3), (None, None));
            Ok(())
        })
    }

    #[test]
    fn actual_followed_redirect_metadata_reaches_native_response()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        listener.set_nonblocking(true)?;
        let origin = format!("http://{}", listener.local_addr()?);
        let peer = thread::spawn(move || -> std::io::Result<()> {
            let deadline = Instant::now() + Duration::from_secs(5);
            for path in ["/start", "/finish?encoded=%2F"] {
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            if Instant::now() >= deadline {
                                return Err(std::io::ErrorKind::TimedOut.into());
                            }
                            thread::sleep(Duration::from_millis(1));
                        }
                        Err(error) => return Err(error),
                    }
                };
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(Duration::from_secs(5)))?;
                stream.set_write_timeout(Some(Duration::from_secs(5)))?;
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") && head.len() < 65536 {
                    let mut byte = [0];
                    stream.read_exact(&mut byte)?;
                    head.push(byte[0]);
                }
                assert!(head.starts_with(format!("GET {path} HTTP/1.1\r\n").as_bytes()));
                stream.write_all(if path == "/start" {
                    b"HTTP/1.1 302 Found\r\nLocation: /finish?encoded=%2F\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                })?;
            }
            Ok(())
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let outcome = runtime.block_on(async {
            let client = phantom::Client::builder(phantom_profile::browser::chrome::v154_windows())
                .route(phantom::Route::direct())
                .redirect_policy(phantom::RedirectPolicy::limited(NonZeroUsize::MIN))
                .build()?;
            let request = client
                .get(&format!("{origin}/start"))?
                .protocol(phantom::HttpProtocol::Http1);
            let response = tokio::time::timeout(Duration::from_secs(5), request.send()).await??;
            NativeResponse::new(response)
                .map_err(Into::<Box<dyn std::error::Error + Send + Sync>>::into)
        });
        peer.join().map_err(|_| "HTTP/1 peer panicked")??;
        let response = outcome?;
        assert_eq!(response.url, format!("{origin}/finish?encoded=%2F"));
        assert_eq!(response.protocol, "h1");
        assert_eq!(response.headers.as_slice()[0].name(), "Content-Length");
        assert_eq!(response.headers.as_slice()[0].value(), b"0");
        assert_eq!(response.redirects_followed, 1);
        assert_eq!(response.connection_setup_retries, 0);
        Ok(())
    }

    #[test]
    fn collection_allocates_from_received_bytes_and_accepts_exact_bound() -> pyo3::PyResult<()> {
        let mut output = Vec::new();
        append_body(&mut output, b"", usize::MAX, None)?;
        assert_eq!(output.capacity(), 0);
        append_body(&mut output, b"hello", 5, None)?;
        append_body(&mut output, b"", 5, None)?;
        assert_eq!(output, b"hello");
        Ok(())
    }

    #[test]
    fn two_initial_frames_can_already_justify_the_final_allocation() -> pyo3::PyResult<()> {
        let mut output = Vec::new();
        reserve_body(&mut output, 64 * 1024, 128 * 1024, Some(1024 * 1024))?;
        assert_eq!(output.capacity(), 128 * 1024);
        assert!(output.is_empty());
        Ok(())
    }

    #[test]
    fn known_length_guides_growth_without_overriding_the_limit() -> pyo3::PyResult<()> {
        let mut output = Vec::new();
        let expected = Some(1024 * 1024);
        append_body(&mut output, b"head", usize::MAX, expected)?;
        assert_eq!(output.capacity(), 4);
        let chunk = vec![0; 64 * 1024];
        append_body(&mut output, &chunk, 128 * 1024, expected)?;
        assert_eq!(output.capacity(), 128 * 1024);
        assert!(append_body(&mut output, &chunk, 128 * 1024, expected).is_err());

        let mut large = Vec::new();
        append_body(&mut large, &chunk, usize::MAX, Some(usize::MAX))?;
        assert_eq!(large.capacity(), chunk.len());
        append_body(&mut large, b"tail", usize::MAX, Some(1))?;
        assert!(large.ends_with(b"tail"));
        Ok(())
    }

    #[test]
    fn overflow_preserves_collected_prefix_without_appending() -> pyo3::PyResult<()> {
        let mut output = Vec::new();
        append_body(&mut output, b"he", 4, None)?;
        assert!(append_body(&mut output, b"llo", 4, None).is_err());
        assert_eq!(output, b"he");
        assert!(append_body(&mut Vec::new(), b"a", 0, None).is_err());
        Ok(())
    }
}
